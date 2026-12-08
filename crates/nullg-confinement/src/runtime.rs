//! Linux Stage 1 (`bwrap` launch) and Stage 2 (in-sandbox Landlock + `execvp`) runtime.

#[cfg(target_os = "linux")]
mod linux_runtime {
    use std::collections::HashMap;
    use std::env;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::bwrap::{build_bwrap_invocation, HostPathKind, SandboxHostView, UsrLinkKind};
    use crate::cli::{Stage1Args, Stage2Args};
    use crate::landlock_policy::{build_landlock_plan, MaskedHomeEntries};
    use crate::linux_landlock::{
        apply_landlock_plan_with_hints, current_euid, current_uid, LandlockOutcome,
    };
    use crate::linux_seccomp::apply_stage2_seccomp_filter;
    use crate::policy::{
        is_safe_resolv_run_path, is_valid_wayland_display, HomeMode, SENSITIVE_HOME_DIRS,
    };

    /// Executes Stage 1: validates host paths, builds hardened `bwrap` command, and `exec`s `bwrap`
    /// (or prints command on `--dry-run`).
    pub fn run_stage1(opts: &Stage1Args) -> Result<(), String> {
        let uid = current_uid();
        let euid = current_euid();
        if uid == 0 || euid == 0 {
            return Err("refusing to launch confined agent subshell as root (UID 0)".to_owned());
        }

        let bwrap_bin = if is_executable_file(Path::new("/usr/bin/bwrap")) {
            Some("/usr/bin/bwrap".to_owned())
        } else if command_in_path("bwrap") {
            Some("bwrap".to_owned())
        } else {
            None
        };
        if !opts.dry_run && bwrap_bin.is_none() {
            return Err(
                "bubblewrap (bwrap) not found in PATH; refusing unconfined execution".to_owned(),
            );
        }

        let home_raw = env::var("HOME")
            .map_err(|_| "HOME is unset; refusing unconfined execution".to_owned())?;
        let home_path = Path::new(&home_raw);
        if !home_path.is_dir() {
            return Err(format!("HOME directory does not exist: {home_raw}"));
        }
        let home_real = canonical_str(home_path, "HOME")?;

        let ws_path = match &opts.workspace {
            Some(w) => PathBuf::from(w),
            None => env::current_dir()
                .map_err(|e| format!("failed to determine current directory: {e}"))?,
        };
        if !ws_path.is_dir() {
            return Err(format!(
                "workspace directory does not exist: {}",
                ws_path.display()
            ));
        }
        let workspace_real = canonical_str(&ws_path, "--workspace")?;

        let self_exe_path = env::current_exe()
            .map_err(|e| format!("failed to determine nullg-confinement executable path: {e}"))?;
        let self_exe_real = canonical_str(&self_exe_path, "current_exe")?;

        let mut extra_ro_binds_real = Vec::with_capacity(opts.extra_ro_binds.len());
        for extra in &opts.extra_ro_binds {
            let p = Path::new(extra);
            if !p.exists() {
                return Err(format!("--ro-bind-extra path does not exist: {extra}"));
            }
            extra_ro_binds_real.push(canonical_str(p, "--ro-bind-extra")?);
        }

        let username = env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("uid{uid}"));
        let logname = env::var("LOGNAME")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| username.clone());
        let term = env::var("TERM")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "xterm-256color".to_owned());
        let lang = env::var("LANG")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "C.UTF-8".to_owned());
        let lc_all = env::var("LC_ALL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "C.UTF-8".to_owned());

        let default_shell_cmd = if !opts.cmd.is_empty() {
            Vec::new()
        } else if is_executable_file(Path::new("/usr/bin/bash")) {
            vec![
                "/usr/bin/bash".to_owned(),
                "--noprofile".to_owned(),
                "--norc".to_owned(),
            ]
        } else {
            vec!["/bin/sh".to_owned()]
        };

        let mut usr_links = Vec::with_capacity(4);
        for name in ["bin", "sbin", "lib", "lib64"] {
            let p = PathBuf::from(format!("/{name}"));
            let kind = match fs::symlink_metadata(&p) {
                Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&p) {
                    Ok(target) => UsrLinkKind::Symlink(target.to_string_lossy().into_owned()),
                    Err(_) => UsrLinkKind::Absent,
                },
                Ok(meta) if meta.file_type().is_dir() => UsrLinkKind::Directory,
                _ => UsrLinkKind::Absent,
            };
            usr_links.push((name.to_owned(), kind));
        }

        // Gate 0B online DNS fix: resolve `/etc/resolv.conf` if it is a symlink into `/run/...`.
        let resolv_conf_run_target = if !opts.offline {
            detect_resolv_conf_run_target()
        } else {
            None
        };

        let (wayland_display, wayland_socket_host_path) = if opts.allow_wayland {
            detect_wayland_socket(uid)
        } else {
            (None, None)
        };

        let home_p = Path::new(&home_real);
        // Only stat sensitive $HOME entries in Masked mode (Minimal uses an empty RO tmpfs $HOME).
        let sensitive_home_kinds = if opts.home_mode == HomeMode::Masked {
            SENSITIVE_HOME_DIRS
                .iter()
                .map(|rel| {
                    let target = home_p.join(rel);
                    let kind = match fs::symlink_metadata(&target) {
                        Ok(meta) if meta.file_type().is_dir() => HostPathKind::Directory,
                        Ok(meta) if meta.file_type().is_file() => HostPathKind::File,
                        _ => HostPathKind::Absent,
                    };
                    ((*rel).to_owned(), kind)
                })
                .collect()
        } else {
            Vec::new()
        };

        let host_view = SandboxHostView {
            uid,
            username,
            logname,
            term,
            lang,
            lc_all,
            home_real: home_real.clone(),
            workspace_real,
            self_exe_real,
            extra_ro_binds_real,
            default_shell_cmd,
            usr_links,
            etc_nullg_opbroker_is_dir: Path::new("/etc/nullg-opbroker").is_dir(),
            etc_sudoers_d_is_dir: Path::new("/etc/sudoers.d").is_dir(),
            etc_nftables_conf_exists: Path::new("/etc/nftables.conf").exists(),
            etc_sudoers_exists: Path::new("/etc/sudoers").exists(),
            resolv_conf_run_target,
            wayland_display,
            wayland_socket_host_path,
            home_has_gitconfig: home_p.join(".gitconfig").is_file(),
            home_has_config_git: home_p.join(".config/git").is_dir(),
            home_has_rustup: home_p.join(".rustup").is_dir(),
            home_has_elan: home_p.join(".elan").is_dir(),
            home_has_cargo_bin: home_p.join(".cargo/bin").is_dir(),
            home_has_elan_bin: home_p.join(".elan/bin").is_dir(),
            sensitive_home_kinds,
        };

        let invocation = build_bwrap_invocation(opts, &host_view).map_err(|e| e.to_string())?;

        if opts.dry_run {
            println!("{}", invocation.format_dry_run());
            return Ok(());
        }

        let exec_prog = bwrap_bin.as_deref().unwrap_or(&invocation.program);
        let err = Command::new(exec_prog)
            .args(&invocation.args)
            .exec();
        Err(format!("failed to exec bwrap: {err}"))
    }

    /// Executes Stage 2 inside the `bwrap` namespace: applies kernel Landlock (incl. ABI v6
    /// abstract Unix socket & signal scoping), installs Stage 2 seccomp-BPF, and `exec`s target.
    pub fn run_stage2(stage2: &Stage2Args) -> Result<(), String> {
        let mut dir_hints: HashMap<String, bool> = HashMap::with_capacity(192);
        let etc_entries = list_dir_names_with_hints(Path::new("/etc"), "/etc", &mut dir_hints);
        let masked_home = if stage2.home_mode == HomeMode::Masked {
            let home_p = Path::new(&stage2.home);
            Some(MaskedHomeEntries {
                home_top_level: list_dir_names_with_hints(home_p, &stage2.home, &mut dir_hints),
                config_children: list_dir_names_with_hints(
                    &home_p.join(".config"),
                    &format!("{}/.config", stage2.home),
                    &mut dir_hints,
                ),
                local_children: list_dir_names_with_hints(
                    &home_p.join(".local"),
                    &format!("{}/.local", stage2.home),
                    &mut dir_hints,
                ),
                local_share_children: list_dir_names_with_hints(
                    &home_p.join(".local/share"),
                    &format!("{}/.local/share", stage2.home),
                    &mut dir_hints,
                ),
            })
        } else {
            None
        };

        let plan = build_landlock_plan(stage2, &etc_entries, masked_home.as_ref())?;
        let outcome =
            apply_landlock_plan_with_hints(&plan, stage2.allow_landlock_fallback, &dir_hints)
                .map_err(|e| e.to_string())?;

        // Layer seccomp-BPF strictly after NoNewPrivs + Landlock to block io_uring,
        // userfaultfd, bpf, perf_event_open, process_vm_{readv,writev}, and non-ROUTE netlink.
        apply_stage2_seccomp_filter()
            .map_err(|e| format!("failed to install Stage 2 seccomp-BPF filter: {e}"))?;

        let mut cmd = Command::new(&stage2.cmd[0]);
        cmd.args(&stage2.cmd[1..]);
        if matches!(outcome, LandlockOutcome::FallbackUnrestricted) {
            cmd.env("NULLG_LANDLOCK", "0");
        }

        let err = cmd.exec();
        Err(format!("failed to exec '{}': {err}", stage2.cmd[0]))
    }

    fn canonical_str(path: &Path, label: &str) -> Result<String, String> {
        let real = fs::canonicalize(path)
            .map_err(|e| format!("failed to resolve {label} '{}': {e}", path.display()))?;
        real.to_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("{label} path is not valid UTF-8"))
    }

    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }

    fn command_in_path(name: &str) -> bool {
        let Some(paths) = env::var_os("PATH") else {
            return false;
        };
        for dir in env::split_paths(&paths) {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return true;
            }
        }
        false
    }

    fn detect_resolv_conf_run_target() -> Option<String> {
        let resolv = Path::new("/etc/resolv.conf");
        let meta = fs::symlink_metadata(resolv).ok()?;
        if !meta.file_type().is_symlink() {
            return None;
        }
        let real = fs::canonicalize(resolv).ok()?;
        if !real.is_file() {
            return None;
        }
        let real_str = real.to_str()?.to_owned();
        if is_safe_resolv_run_path(&real_str) {
            Some(real_str)
        } else {
            None
        }
    }

    fn detect_wayland_socket(uid: u32) -> (Option<String>, Option<String>) {
        let Ok(disp) = env::var("WAYLAND_DISPLAY") else {
            return (None, None);
        };
        if !is_valid_wayland_display(&disp) {
            return (None, None);
        }
        let host_xdg = env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("/run/user/{uid}"));
        let sock_path = Path::new(&host_xdg).join(&disp);
        let is_sock = fs::symlink_metadata(&sock_path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        if is_sock {
            (Some(disp), sock_path.to_str().map(str::to_owned))
        } else {
            (None, None)
        }
    }

    fn list_dir_names_with_hints(
        dir: &Path,
        prefix: &str,
        hints: &mut HashMap<String, bool>,
    ) -> Vec<String> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names = Vec::with_capacity(64);
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            // Capture non-symlink d_type hints directly from getdents64 so Landlock rule
            // registration skips ~120 redundant fstat() syscalls.
            if let Ok(ft) = entry.file_type() {
                if !ft.is_symlink() {
                    if ft.is_dir() {
                        hints.insert(format!("{prefix}/{name}"), true);
                    } else if ft.is_file() {
                        hints.insert(format!("{prefix}/{name}"), false);
                    }
                }
            }
            names.push(name);
        }
        names
    }
}

#[cfg(target_os = "linux")]
pub use linux_runtime::{run_stage1, run_stage2};

#[cfg(not(target_os = "linux"))]
pub fn run_stage1(_opts: &crate::cli::Stage1Args) -> Result<(), String> {
    Err("nullg-confinement requires Linux (bwrap + kernel Landlock); run `cargo test` for cross-platform policy verification".to_owned())
}

#[cfg(not(target_os = "linux"))]
pub fn run_stage2(_stage2: &crate::cli::Stage2Args) -> Result<(), String> {
    Err("nullg-confinement Stage 2 Landlock requires Linux".to_owned())
}
