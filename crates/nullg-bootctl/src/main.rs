//! CLI entrypoint for `nullg-bootctl` (and symlinked `nullg-update`).

#![forbid(unsafe_code)]

use nullg_bootctl::manager::{BootManager, StageRequest, UpdateRequest};
use nullg_bootctl::schema::ManifestProtocol;
use nullg_bootctl::sysops::RealSystemOps;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         nullg-bootctl [--esp <dir>] status [--json]\n  \
         nullg-bootctl [--esp <dir>] stage --kernel <path> --initramfs <path> [--uki <path>]\n      \
             --kernel-release <rel> --pkgbase <name> --root-uuid <uuid> --snapper-id <id>\n      \
             [--root-ro] [--extra-cmdline <str>]\n  \
         nullg-bootctl [--esp <dir>] confirm [--gen <id>] [--if-pending]\n  \
         nullg-bootctl [--esp <dir>] rollback\n  \
         nullg-bootctl [--esp <dir>] gc\n  \
         nullg-bootctl [--esp <dir>] sync-limine\n  \
         nullg-bootctl [--esp <dir>] update [--root-uuid <uuid>] [--pkgbase linux-aurora]\n      \
             [--boot-dir /boot] [--protocol linux|efi] [--root-ro] [--skip-pacman]\n  \
         nullg-update  [same flags as 'nullg-bootctl update']"
    );
}

fn invoked_as_nullg_update(argv0: Option<&str>) -> bool {
    let Some(raw) = argv0 else {
        return false;
    };
    Path::new(raw)
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("nullg-update"))
        .unwrap_or(false)
}

fn main() -> ExitCode {
    let all_args: Vec<String> = std::env::args().collect();
    let argv0 = all_args.first().map(String::as_str);
    let mut args = all_args.iter().skip(1).cloned().collect::<Vec<_>>();

    let mut esp_dir = PathBuf::from("/boot/efi");
    let mut idx = 0;
    while idx < args.len() && args[idx] == "--esp" {
        if idx + 1 >= args.len() {
            eprintln!("nullg-bootctl: --esp requires a directory");
            return ExitCode::from(2);
        }
        esp_dir = PathBuf::from(&args[idx + 1]);
        idx += 2;
    }
    args.drain(..idx);

    let (subcmd, rest): (String, &[String]) = if invoked_as_nullg_update(argv0) {
        ("update".to_owned(), &args)
    } else {
        let Some(first) = args.first() else {
            print_usage();
            return ExitCode::from(2);
        };
        (first.clone(), &args[1..])
    };

    let mgr = BootManager::new(&esp_dir, RealSystemOps::default());

    match subcmd.as_str() {
        "status" => cmd_status(&mgr, rest),
        "stage" => cmd_stage(&mgr, rest),
        "confirm" => cmd_confirm(&mgr, rest),
        "rollback" => cmd_rollback(&mgr),
        "gc" => cmd_gc(&mgr),
        "sync-limine" => cmd_sync_limine(&mgr),
        "update" => cmd_update(&mgr, rest),
        "-V" | "--version" => {
            println!("nullg-bootctl {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("nullg-bootctl: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn cmd_status(mgr: &BootManager<RealSystemOps>, args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    match mgr.status() {
        Ok(report) => {
            if as_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("nullg-bootctl: serialize status failed: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("ESP: {}", report.esp_dir);
                println!(
                    "Active Confirmed Generation: {} (Limine default_entry -> gen-{:04})",
                    report.active_confirmed_generation, report.limine_default_generation
                );
                println!(
                    "Pending Trial Generation:    {}",
                    report
                        .pending_trial_generation
                        .map(|g| format!("gen-{g:04}"))
                        .unwrap_or_else(|| "none".to_owned())
                );
                println!(
                    "LoaderEntryOneShot:          {}",
                    report.oneshot_armed.as_deref().unwrap_or("cleared")
                );
                println!(
                    "ESP Budget:                  {} / {} bytes free ({}% >= 30%: {})",
                    report.esp_free_bytes,
                    report.esp_total_bytes,
                    report.esp_free_percent,
                    report.esp_headroom_ok
                );
                println!(
                    "Stage 2 Backup:              boot.bin={} boot.bin.old={}",
                    report.stage2_boot_bin_present, report.stage2_boot_old_preserved
                );
                println!("State Well-Formed:           {}", report.state_well_formed);
                for g in &report.generations {
                    println!(
                        "  - gen-{:04}: state={:?} protocol={:?} kernel={} subvol={} ro={} snapper={} bytes={}",
                        g.generation_id,
                        g.state,
                        g.protocol,
                        g.kernel_release,
                        g.root_subvol,
                        g.root_ro,
                        g.snapper_id,
                        g.esp_bytes
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl status: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_stage(mgr: &BootManager<RealSystemOps>, args: &[String]) -> ExitCode {
    let mut pkgbase = "linux-aurora".to_owned();
    let mut kernel_release = String::new();
    let mut kernel_src: Option<PathBuf> = None;
    let mut initramfs_src: Option<PathBuf> = None;
    let mut uki_src: Option<PathBuf> = None;
    let mut root_uuid = String::new();
    let mut snapper_id: u32 = 0;
    let mut root_ro = false;
    let mut extra_cmdline = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pkgbase" if i + 1 < args.len() => {
                pkgbase = args[i + 1].clone();
                i += 2;
            }
            "--kernel-release" if i + 1 < args.len() => {
                kernel_release = args[i + 1].clone();
                i += 2;
            }
            "--kernel" if i + 1 < args.len() => {
                kernel_src = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--initramfs" if i + 1 < args.len() => {
                initramfs_src = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--uki" if i + 1 < args.len() => {
                uki_src = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--root-uuid" if i + 1 < args.len() => {
                root_uuid = args[i + 1].clone();
                i += 2;
            }
            "--snapper-id" if i + 1 < args.len() => {
                match args[i + 1].parse::<u32>() {
                    Ok(id) => snapper_id = id,
                    Err(_) => {
                        eprintln!("nullg-bootctl stage: invalid --snapper-id");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--root-ro" => {
                root_ro = true;
                i += 1;
            }
            "--extra-cmdline" if i + 1 < args.len() => {
                extra_cmdline = args[i + 1].clone();
                i += 2;
            }
            other => {
                eprintln!("nullg-bootctl stage: unknown or incomplete option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let protocol = if uki_src.is_some() {
        ManifestProtocol::Efi
    } else {
        ManifestProtocol::Linux
    };

    let req = StageRequest {
        pkgbase,
        kernel_release,
        protocol,
        kernel_src,
        initramfs_src,
        uki_src,
        root_uuid,
        snapper_id,
        root_ro,
        extra_cmdline,
        title_override: None,
    };

    match mgr.stage(&req) {
        Ok(res) => {
            println!(
                "STAGED gen-{:04} (oneshot='{}', default_entry remains gen-{:04}, fsck={})",
                res.staged_generation_id,
                res.trial_limine_entry_id,
                res.default_generation_id,
                res.fsck_exit_code
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl stage: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_confirm(mgr: &BootManager<RealSystemOps>, args: &[String]) -> ExitCode {
    let mut gen_override: Option<u32> = None;
    let mut if_pending = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--gen" if i + 1 < args.len() => match args[i + 1].parse::<u32>() {
                Ok(id) => {
                    gen_override = Some(id);
                    i += 2;
                }
                Err(_) => {
                    eprintln!("nullg-bootctl confirm: invalid --gen");
                    return ExitCode::from(2);
                }
            },
            "--if-pending" => {
                if_pending = true;
                i += 1;
            }
            other => {
                eprintln!("nullg-bootctl confirm: unknown option '{other}'");
                return ExitCode::from(2);
            }
        }
    }
    if if_pending {
        match mgr.status() {
            Ok(report) if report.pending_trial_generation.is_none() => {
                println!(
                    "NO_PENDING_TRIAL (active confirmed default remains gen-{:04})",
                    report.active_confirmed_generation
                );
                return ExitCode::SUCCESS;
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("nullg-bootctl confirm --if-pending: status failed: {e}");
                return ExitCode::from(1);
            }
        }
    }
    match mgr.confirm(gen_override) {
        Ok(res) => {
            println!(
                "CONFIRMED gen-{:04} as Limine default_entry (fsck={})",
                res.confirmed_generation_id, res.fsck_exit_code
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl confirm: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_rollback(mgr: &BootManager<RealSystemOps>) -> ExitCode {
    match mgr.rollback() {
        Ok(res) => {
            println!(
                "ROLLED BACK gen-{:04}; active confirmed default remains gen-{:04} (fsck={})",
                res.removed_trial_generation_id,
                res.active_confirmed_generation_id,
                res.fsck_exit_code
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl rollback: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_gc(mgr: &BootManager<RealSystemOps>) -> ExitCode {
    match mgr.gc_one() {
        Ok(pruned) => {
            println!("GC PRUNED safe victim gen-{pruned:04}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl gc: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_sync_limine(mgr: &BootManager<RealSystemOps>) -> ExitCode {
    match mgr.sync_limine() {
        Ok(default_gen) => {
            println!("SYNCED limine.conf deterministically (default_entry -> gen-{default_gen:04}, 0 dtb_path)");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-bootctl sync-limine: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_update(mgr: &BootManager<RealSystemOps>, args: &[String]) -> ExitCode {
    let mut pkgbase = "linux-aurora".to_owned();
    let mut boot_dir = PathBuf::from("/boot");
    let mut root_uuid = String::new();
    let mut protocol = ManifestProtocol::Linux;
    let mut skip_pacman = false;
    let mut root_ro = false;
    let mut kernel_release_override = None;
    let mut extra_cmdline = String::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pkgbase" if i + 1 < args.len() => {
                pkgbase = args[i + 1].clone();
                i += 2;
            }
            "--boot-dir" if i + 1 < args.len() => {
                boot_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--root-uuid" if i + 1 < args.len() => {
                root_uuid = args[i + 1].clone();
                i += 2;
            }
            "--protocol" if i + 1 < args.len() => {
                protocol = match args[i + 1].as_str() {
                    "linux" => ManifestProtocol::Linux,
                    "efi" => ManifestProtocol::Efi,
                    other => {
                        eprintln!("nullg-update: invalid --protocol '{other}' (expected linux|efi)");
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--kernel-release" if i + 1 < args.len() => {
                kernel_release_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--extra-cmdline" if i + 1 < args.len() => {
                extra_cmdline = args[i + 1].clone();
                i += 2;
            }
            "--root-ro" => {
                root_ro = true;
                i += 1;
            }
            "--skip-pacman" => {
                skip_pacman = true;
                i += 1;
            }
            other => {
                eprintln!("nullg-update: unknown or incomplete option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let req = UpdateRequest {
        pkgbase,
        boot_dir,
        root_uuid,
        protocol,
        skip_pacman,
        kernel_release_override,
        root_ro,
        extra_cmdline,
    };

    match mgr.update(&req) {
        Ok(res) => {
            println!(
                "UPDATE STAGED: snapshot=#{}, trial=gen-{:04} (oneshot='{}'), default=gen-{:04}",
                res.snapper_id,
                res.stage.staged_generation_id,
                res.stage.trial_limine_entry_id,
                res.stage.default_generation_id
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-update: {e}");
            ExitCode::from(1)
        }
    }
}
