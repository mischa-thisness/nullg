#![forbid(unsafe_code)]

//! Narrow privileged helper for one-click "Reboot to macOS" from `nullg-bar`.
//!
//! Invoked exclusively via `pkexec /usr/lib/nullg/nullg-reboot-macos` under
//! polkit action `org.nullg.reboot-macos` (local active `wheel` seat only).
//!
//! Security properties:
//! - `#![forbid(unsafe_code)]`, zero shell invocation, zero arbitrary arguments.
//! - Uses fixed absolute paths (`/usr/bin/aurora-bless` or `/usr/bin/asahi-bless`,
//!   and `/usr/bin/systemctl`) with a cleared, sanitized environment.
//! - Resolves the macOS startup volume deterministically and fails closed on
//!   ambiguity or NVRAM write error (never reboots if NVRAM switch failed).
//! - Sets the persistent default startup volume (`--set-boot=<name> -y`),
//!   verifies `--get-boot`, and then executes `/usr/bin/systemctl reboot`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
use nullg_bar::macos_boot::{
    parse_bless_volumes, select_macos_volume, verify_boot_target_output,
};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

fn print_usage() {
    eprintln!("nullg-reboot-macos — NullG v3.2 Apple Silicon startup-disk switcher");
    eprintln!("Usage:");
    eprintln!("  nullg-reboot-macos [--elevate] [--dry-run]");
    eprintln!("  nullg-reboot-macos --version");
}

/// Spawn `/usr/bin/pkexec /usr/lib/nullg/nullg-reboot-macos` and wait
/// synchronously so `pkexec`'s parent PID (`getppid()`) remains alive through
/// the entire polkit subject check (eliminating `niri` double-fork races).
#[cfg(target_os = "linux")]
fn run_elevated(dry_run: bool) -> Result<(), String> {
    if std::env::var_os("PKEXEC_UID").is_some() {
        return Err("--elevate cannot be invoked recursively under pkexec".to_string());
    }
    let mut cmd = Command::new("/usr/bin/pkexec");
    cmd.arg("/usr/lib/nullg/nullg-reboot-macos");
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.stdin(Stdio::null());
    let status = cmd
        .status()
        .map_err(|e| format!("failed to execute /usr/bin/pkexec: {e}"))?;
    if !status.success() {
        return Err(format!(
            "/usr/bin/pkexec /usr/lib/nullg/nullg-reboot-macos failed (exit {:?})",
            status.code()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_bless_bin() -> Result<&'static str, String> {
    for path in ["/usr/bin/aurora-bless", "/usr/bin/asahi-bless"] {
        if Path::new(path).is_file() {
            return Ok(path);
        }
    }
    Err("neither /usr/bin/aurora-bless nor /usr/bin/asahi-bless is installed".to_string())
}

#[cfg(target_os = "linux")]
fn sanitized_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    cmd
}

#[cfg(target_os = "linux")]
fn run_reboot_macos(dry_run: bool) -> Result<(), String> {
    let bless_bin = resolve_bless_bin()?;

    // 1. Discover boot volume candidates (read-only NVRAM + GPT scan).
    let list_out = sanitized_command(bless_bin)
        .arg("--list-volumes")
        .output()
        .map_err(|e| format!("failed to execute {bless_bin} --list-volumes: {e}"))?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        return Err(format!(
            "{bless_bin} --list-volumes failed (exit {:?}): {}",
            list_out.status.code(),
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&list_out.stdout);
    let candidates = parse_bless_volumes(&stdout);
    let target = select_macos_volume(&candidates)?;

    if dry_run {
        println!(
            "DRY-RUN: selected macOS volume '{}' (index {}) via {}; would set persistent default and run /usr/bin/systemctl reboot",
            target.name, target.index, bless_bin
        );
        return Ok(());
    }

    // 2. Persist macOS as the default startup volume (fail closed if NVRAM write fails).
    let set_arg = format!("--set-boot={}", target.name);
    let set_out = sanitized_command(bless_bin)
        .args([set_arg.as_str(), "-y"])
        .output()
        .map_err(|e| format!("failed to execute {bless_bin} {set_arg} -y: {e}"))?;
    if !set_out.status.success() {
        let stderr = String::from_utf8_lossy(&set_out.stderr);
        return Err(format!(
            "{bless_bin} failed to set default boot volume '{}' (exit {:?}): {}",
            target.name,
            set_out.status.code(),
            stderr.trim()
        ));
    }

    // 3. Clear any stale one-shot next-boot override so the next reboot enters macOS.
    let clear_out = sanitized_command(bless_bin)
        .arg("--clear-next")
        .output()
        .map_err(|e| format!("failed to execute {bless_bin} --clear-next: {e}"))?;
    if !clear_out.status.success() {
        let stderr = String::from_utf8_lossy(&clear_out.stderr);
        return Err(format!(
            "{bless_bin} --clear-next failed (exit {:?}): {}",
            clear_out.status.code(),
            stderr.trim()
        ));
    }

    // 4. Read back active default boot target to verify NVRAM committed cleanly.
    let get_out = sanitized_command(bless_bin)
        .arg("--get-boot")
        .output()
        .map_err(|e| format!("failed to execute {bless_bin} --get-boot: {e}"))?;
    if !get_out.status.success() {
        let stderr = String::from_utf8_lossy(&get_out.stderr);
        return Err(format!(
            "{bless_bin} --get-boot verification failed (exit {:?}): {}",
            get_out.status.code(),
            stderr.trim()
        ));
    }
    let verified = String::from_utf8_lossy(&get_out.stdout);
    if !verify_boot_target_output(&verified, &target.name) {
        return Err(format!(
            "NVRAM verification mismatch: expected '{}', got '{}'",
            target.name,
            verified.trim()
        ));
    }

    // 4. Trigger clean systemd reboot into macOS.
    let reb_out = sanitized_command("/usr/bin/systemctl")
        .arg("reboot")
        .output()
        .map_err(|e| format!("failed to execute /usr/bin/systemctl reboot: {e}"))?;
    if !reb_out.status.success() {
        let stderr = String::from_utf8_lossy(&reb_out.stderr);
        return Err(format!(
            "/usr/bin/systemctl reboot failed (exit {:?}): {}",
            reb_out.status.code(),
            stderr.trim()
        ));
    }

    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dry_run = false;
    let mut elevate = false;

    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("nullg-reboot-macos {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--dry-run" => {
                dry_run = true;
            }
            "--elevate" => {
                elevate = true;
            }
            other => {
                eprintln!("nullg-reboot-macos: rejected unexpected argument '{other}'");
                print_usage();
                return ExitCode::FAILURE;
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let res = if elevate {
            run_elevated(dry_run)
        } else {
            run_reboot_macos(dry_run)
        };
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("nullg-reboot-macos: {err}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dry_run, elevate);
        eprintln!("nullg-reboot-macos is Linux-only");
        ExitCode::FAILURE
    }
}
