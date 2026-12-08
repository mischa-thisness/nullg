//! Deterministic Stage 1 `bubblewrap` (`bwrap`) argument vector builder.
//!
//! Mirrors every hardening invariant of `gates/gate-0b/nullg-agent-shell.sh` and chains
//! into Stage 2 (`nullg-confinement --internal-apply-landlock ...`) inside the namespace
//! so kernel Landlock (`landlock_restrict_self`) layers directly on top of `bwrap`.

use std::fmt;

use crate::cli::Stage1Args;
use crate::policy::{
    is_forbidden_path, is_safe_resolv_run_path, is_under_usr, is_valid_wayland_display,
    normalize_posix_path, HomeMode, SENSITIVE_HOME_DIRS,
};

/// Path inside the `bwrap` namespace where `nullg-confinement` mounts itself read-only
/// when the binary is not already located under `/usr/`.
pub const SANDBOX_SELF_MOUNT_PATH: &str = "/run/.nullg-confinement-exec";

/// State of `/bin`, `/sbin`, `/lib`, `/lib64` on the host filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsrLinkKind {
    Symlink(String),
    Directory,
    Absent,
}

/// Host filesystem kind for sensitive `$HOME` mask targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPathKind {
    Directory,
    File,
    Absent,
}

/// Pure host-environment snapshot enabling deterministic cross-platform unit testing of
/// `build_bwrap_invocation` without touching real host filesystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxHostView {
    pub uid: u32,
    pub username: String,
    pub logname: String,
    pub term: String,
    pub lang: String,
    pub lc_all: String,
    pub home_real: String,
    pub workspace_real: String,
    pub self_exe_real: String,
    pub extra_ro_binds_real: Vec<String>,
    pub default_shell_cmd: Vec<String>,
    pub usr_links: Vec<(String, UsrLinkKind)>,
    pub etc_nullg_opbroker_is_dir: bool,
    pub etc_sudoers_d_is_dir: bool,
    pub etc_nftables_conf_exists: bool,
    pub etc_sudoers_exists: bool,
    /// Canonical target under `/run/...` when `/etc/resolv.conf` is a symlink to a regular file.
    pub resolv_conf_run_target: Option<String>,
    /// Optional validated Wayland display name and host socket path when `--allow-wayland` is set.
    pub wayland_display: Option<String>,
    pub wayland_socket_host_path: Option<String>,
    pub home_has_gitconfig: bool,
    pub home_has_config_git: bool,
    pub home_has_rustup: bool,
    pub home_has_elan: bool,
    pub home_has_cargo_bin: bool,
    pub home_has_elan_bin: bool,
    pub sensitive_home_kinds: Vec<(String, HostPathKind)>,
}

/// Resulting `bwrap` command-line invocation ready for `exec` or `--dry-run` printing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapInvocation {
    pub program: String,
    pub args: Vec<String>,
}

impl BwrapInvocation {
    /// Formats the invocation as a POSIX-shell-quoted single line for `--dry-run`.
    pub fn format_dry_run(&self) -> String {
        let mut out = shell_quote(&self.program);
        for arg in &self.args {
            out.push(' ');
            out.push_str(&shell_quote(arg));
        }
        out
    }
}

/// Errors produced when validating confinement launch preconditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinementError(pub String);

impl fmt::Display for ConfinementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfinementError {}

/// Builds the complete hardened `bwrap` argument vector chaining into Stage 2 Landlock.
pub fn build_bwrap_invocation(
    opts: &Stage1Args,
    host: &SandboxHostView,
) -> Result<BwrapInvocation, ConfinementError> {
    // 1. Refuse UID 0 execution fail-closed.
    if host.uid == 0 {
        return Err(ConfinementError(
            "refusing to launch confined agent subshell as root (UID 0)".to_owned(),
        ));
    }

    let home = normalize_posix_path(&host.home_real);
    let ws = normalize_posix_path(&host.workspace_real);

    if home.is_empty() || home == "/" {
        return Err(ConfinementError(
            "HOME is unset or resolves to root".to_owned(),
        ));
    }
    if is_forbidden_path(&ws, &home) {
        return Err(ConfinementError(format!(
            "refusing to bind sensitive or top-level path as RW workspace: {ws}"
        )));
    }

    let mut validated_extras = Vec::with_capacity(host.extra_ro_binds_real.len());
    for extra in &host.extra_ro_binds_real {
        let norm = normalize_posix_path(extra);
        if is_forbidden_path(&norm, &home) {
            return Err(ConfinementError(format!(
                "refusing sensitive --ro-bind-extra path: {norm}"
            )));
        }
        validated_extras.push(norm);
    }

    let target_cmd = if opts.cmd.is_empty() {
        host.default_shell_cmd.clone()
    } else {
        opts.cmd.clone()
    };
    if target_cmd.is_empty() {
        return Err(ConfinementError(
            "no command specified and no fallback shell available".to_owned(),
        ));
    }

    let mut args: Vec<String> = Vec::with_capacity(128);

    // 2. Namespace isolation, capability drop, new session, die-with-parent.
    push_all(
        &mut args,
        &[
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--cap-drop",
            "ALL",
            "--new-session",
            "--die-with-parent",
            "--hostname",
            "nullg-sandbox",
        ],
    );
    if opts.offline {
        args.push("--unshare-net".to_owned());
    }

    // 3. Scrub entire host environment via --clearenv and inject minimal safe variables only.
    let mut sandbox_path = String::from("/usr/local/bin:/usr/bin:/bin");
    if host.home_has_cargo_bin {
        sandbox_path = format!("{home}/.cargo/bin:{sandbox_path}");
    }
    if host.home_has_elan_bin {
        sandbox_path = format!("{home}/.elan/bin:{sandbox_path}");
    }

    let xdg_runtime = format!("/run/user/{}", host.uid);
    args.push("--clearenv".to_owned());
    push_setenv(&mut args, "PATH", &sandbox_path);
    push_setenv(&mut args, "HOME", &home);
    push_setenv(&mut args, "USER", &host.username);
    push_setenv(&mut args, "LOGNAME", &host.logname);
    push_setenv(&mut args, "TERM", &host.term);
    push_setenv(&mut args, "LANG", &host.lang);
    push_setenv(&mut args, "LC_ALL", &host.lc_all);
    push_setenv(&mut args, "XDG_RUNTIME_DIR", &xdg_runtime);
    push_setenv(&mut args, "XDG_CONFIG_HOME", &format!("{home}/.config"));
    push_setenv(&mut args, "XDG_CACHE_HOME", &format!("{home}/.cache"));
    push_setenv(&mut args, "XDG_DATA_HOME", &format!("{home}/.local/share"));
    push_setenv(&mut args, "CARGO_HOME", "/tmp/nullg-cargo");
    push_setenv(&mut args, "TMPDIR", "/tmp");
    push_setenv(&mut args, "NULLG_CONFINED", "1");
    push_setenv(&mut args, "NULLG_HOME_MODE", opts.home_mode.as_str());
    push_setenv(&mut args, "NULLG_WORKSPACE", &ws);
    push_setenv(&mut args, "NULLG_LANDLOCK", "1");

    // 4. Base OS read-only trees (/usr + usr-merge symlinks or RO dirs for bin/sbin/lib/lib64).
    push_ro_bind(&mut args, "/usr", "/usr");
    for (dir_name, kind) in &host.usr_links {
        let dst = format!("/{dir_name}");
        match kind {
            UsrLinkKind::Symlink(target) => {
                args.push("--symlink".to_owned());
                args.push(target.clone());
                args.push(dst);
            }
            UsrLinkKind::Directory => {
                push_ro_bind(&mut args, &dst, &dst);
            }
            UsrLinkKind::Absent => {}
        }
    }

    // 5. Read-only /etc with explicit masks over _opbroker, sudoers, and nftables.conf.
    push_ro_bind(&mut args, "/etc", "/etc");
    if host.etc_nullg_opbroker_is_dir {
        push_ro_tmpfs(&mut args, "/etc/nullg-opbroker");
    }
    if host.etc_sudoers_d_is_dir {
        push_ro_tmpfs(&mut args, "/etc/sudoers.d");
    }
    if host.etc_nftables_conf_exists {
        push_ro_bind(&mut args, "/dev/null", "/etc/nftables.conf");
    }
    if host.etc_sudoers_exists {
        push_ro_bind(&mut args, "/dev/null", "/etc/sudoers");
    }

    // 6. Fresh private virtual filesystems & isolated /run (erases host D-Bus, niri IPC,
    //    oo7-daemon, and /run/nullg-opbroker completely from the mount namespace).
    push_all(
        &mut args,
        &[
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var",
            "--dir",
            "/var/tmp",
            "--chmod",
            "1777",
            "/var/tmp",
            "--tmpfs",
            "/run",
            "--dir",
            &xdg_runtime,
            "--chmod",
            "0700",
            &xdg_runtime,
            "--tmpfs",
            "/run/nullg-opbroker",
            "--remount-ro",
            "/run/nullg-opbroker",
        ],
    );

    // 7. Online DNS fix (Gate 0B ground truth): preserve systemd-resolved's /etc/resolv.conf
    //    symlink target under /run/... as a single RO regular file without exposing host /run.
    let mut stage2_resolv: Option<String> = None;
    if !opts.offline {
        if let Some(ref resolv_real) = host.resolv_conf_run_target {
            if is_safe_resolv_run_path(resolv_real) {
                let norm_resolv = normalize_posix_path(resolv_real);
                push_ro_bind(&mut args, &norm_resolv, &norm_resolv);
                stage2_resolv = Some(norm_resolv);
            }
        }
    }

    // 8. Optional opt-in Wayland socket forwarding ONLY when explicitly requested.
    let mut stage2_wayland_sock: Option<String> = None;
    if opts.allow_wayland {
        if let (Some(ref disp), Some(ref host_sock)) =
            (&host.wayland_display, &host.wayland_socket_host_path)
        {
            if is_valid_wayland_display(disp) {
                let sandbox_sock = format!("{xdg_runtime}/{disp}");
                push_ro_bind(&mut args, host_sock, &sandbox_sock);
                push_setenv(&mut args, "WAYLAND_DISPLAY", disp);
                stage2_wayland_sock = Some(sandbox_sock);
            }
        }
    }

    // 9. Empty read-only tmpfs masks over /boot, /boot/efi, and /.snapshots.
    push_all(
        &mut args,
        &[
            "--tmpfs",
            "/boot",
            "--tmpfs",
            "/boot/efi",
            "--remount-ro",
            "/boot/efi",
            "--remount-ro",
            "/boot",
            "--tmpfs",
            "/.snapshots",
            "--remount-ro",
            "/.snapshots",
        ],
    );

    // 10. $HOME isolation: minimal (empty tmpfs + safe RO dev dotfiles/toolchains) or masked (RO).
    match opts.home_mode {
        HomeMode::Minimal => {
            args.push("--tmpfs".to_owned());
            args.push(home.clone());
            if host.home_has_gitconfig {
                let p = format!("{home}/.gitconfig");
                push_ro_bind(&mut args, &p, &p);
            }
            if host.home_has_config_git {
                let p = format!("{home}/.config/git");
                push_ro_bind(&mut args, &p, &p);
            }
            if host.home_has_rustup {
                let p = format!("{home}/.rustup");
                push_ro_bind(&mut args, &p, &p);
            }
            if host.home_has_elan {
                let p = format!("{home}/.elan");
                push_ro_bind(&mut args, &p, &p);
            }
            if host.home_has_cargo_bin {
                let p = format!("{home}/.cargo/bin");
                push_ro_bind(&mut args, &p, &p);
            }
        }
        HomeMode::Masked => {
            push_ro_bind(&mut args, &home, &home);
            // Explicitly mask every sensitive $HOME directory over the host RO home bind.
            for rel in SENSITIVE_HOME_DIRS {
                let target = format!("{home}/{rel}");
                let host_kind = host
                    .sensitive_home_kinds
                    .iter()
                    .find(|(k, _)| k == rel)
                    .map(|(_, kind)| *kind)
                    .unwrap_or(HostPathKind::Absent);

                if host_kind == HostPathKind::Directory {
                    push_ro_tmpfs(&mut args, &target);
                } else if host_kind == HostPathKind::File {
                    push_ro_bind(&mut args, "/dev/null", &target);
                }
            }
        }
    }

    // 11. Bind `nullg-confinement` itself read-only inside the sandbox if not already under `/usr`.
    let self_norm = normalize_posix_path(&host.self_exe_real);
    let self_in_sandbox = if is_under_usr(&self_norm) {
        self_norm
    } else {
        push_ro_bind(&mut args, &self_norm, SANDBOX_SELF_MOUNT_PATH);
        SANDBOX_SELF_MOUNT_PATH.to_owned()
    };

    // 12. Optional validated `--ro-bind-extra` paths.
    for extra in &validated_extras {
        push_ro_bind(&mut args, extra, extra);
    }

    // 13. Bind ONLY the explicitly authorized `--workspace` directory read-write (applied before
    //     remounting minimal `$HOME` read-only so workspaces inside `$HOME` create their mountpoint
    //     and stay RW while the entire enclosing empty `$HOME` tmpfs becomes strictly read-only,
    //     eliminating 8 redundant sensitive-dir tmpfs superblocks without weakening isolation).
    args.push("--bind".to_owned());
    args.push(ws.clone());
    args.push(ws.clone());
    if opts.home_mode == HomeMode::Minimal {
        args.push("--remount-ro".to_owned());
        args.push(home.clone());
    }
    args.push("--chdir".to_owned());
    args.push(ws.clone());

    // 14. Stage 2 self-reexec inside the bwrap namespace to apply kernel Landlock before `exec`.
    args.push("--".to_owned());
    args.push(self_in_sandbox);
    args.push("--internal-apply-landlock".to_owned());
    args.push("--workspace".to_owned());
    args.push(ws);
    args.push("--home".to_owned());
    args.push(home);
    args.push("--home-mode".to_owned());
    args.push(opts.home_mode.as_str().to_owned());
    if opts.offline {
        args.push("--offline".to_owned());
    }
    if let Some(ref resolv) = stage2_resolv {
        args.push("--resolv-conf".to_owned());
        args.push(resolv.clone());
    }
    if let Some(ref wl) = stage2_wayland_sock {
        args.push("--wayland-socket".to_owned());
        args.push(wl.clone());
    }
    for extra in &validated_extras {
        args.push("--ro-bind-extra".to_owned());
        args.push(extra.clone());
    }
    if opts.allow_landlock_fallback {
        args.push("--allow-landlock-fallback".to_owned());
    } else {
        args.push("--no-landlock-fallback".to_owned());
    }
    args.push("--".to_owned());
    args.extend(target_cmd);

    Ok(BwrapInvocation {
        program: "bwrap".to_owned(),
        args,
    })
}

fn push_all(args: &mut Vec<String>, items: &[&str]) {
    for item in items {
        args.push((*item).to_owned());
    }
}

fn push_setenv(args: &mut Vec<String>, key: &str, val: &str) {
    args.push("--setenv".to_owned());
    args.push(key.to_owned());
    args.push(val.to_owned());
}

fn push_ro_bind(args: &mut Vec<String>, src: &str, dst: &str) {
    args.push("--ro-bind".to_owned());
    args.push(src.to_owned());
    args.push(dst.to_owned());
}

fn push_ro_tmpfs(args: &mut Vec<String>, dst: &str) {
    args.push("--tmpfs".to_owned());
    args.push(dst.to_owned());
    args.push("--remount-ro".to_owned());
    args.push(dst.to_owned());
}

/// POSIX single-quote shell escaping for `--dry-run` rendering.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'='))
    {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
