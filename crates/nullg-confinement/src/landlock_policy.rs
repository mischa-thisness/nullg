//! Pure, portable Landlock ABI v1..v6+ bitmask definitions and rule-plan builder.
//!
//! Enforces defense-in-depth on top of `bwrap`:
//! - Grants Read+Exec on `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, safe `$HOME` toolchains,
//!   non-sensitive `/etc/*` entries, `/proc`, and explicit `--ro-bind-extra` paths.
//! - Grants RW+Exec+Truncate+Refer on `--workspace`, `/tmp`, and `/var/tmp`, plus RW+IoctlDev
//!   on safe `/dev/*` nodes.
//! - Grants ZERO Landlock rules for `/boot`, `/boot/efi`, `/.snapshots`, `/etc/nullg-opbroker`,
//!   `/etc/sudoers`, `/etc/sudoers.d`, `/etc/nftables.conf`, `/run/nullg-opbroker`,
//!   `/run/user/$UID/bus`, `/run/user/$UID/niri*.sock`, `~/.config/chromium`,
//!   `~/.config/Antigravity`, `~/.config/op`, `~/.local/share/keyrings`, `~/.ssh`, `~/.gnupg`,
//!   `~/.aws`, and `~/.gemini`.
//! - When ABI >= v4 and `--offline` is set, handles TCP bind/connect with zero allowed ports.

use crate::cli::Stage2Args;
use crate::policy::{
    is_forbidden_path, is_safe_resolv_run_path, is_safe_sandbox_wayland_socket,
    normalize_posix_path, HomeMode, DENIED_ETC_ENTRIES, SAFE_HOME_RO_DIRS, SAFE_HOME_RO_FILES,
};

// Linux UAPI `include/uapi/linux/landlock.h` constants (stable kernel ABI).
pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// ABI v1 filesystem access rights.
pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

// ABI v2+ filesystem access rights.
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
// ABI v3+ filesystem access rights.
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
// ABI v5+ filesystem access rights.
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

// ABI v4+ network access rights.
pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

// ABI v6+ IPC/signal scoping flags (Linux 6.12+, blocks host abstract Unix sockets & signals).
pub const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

/// Full ABI v1 filesystem access bitmask.
pub const ABI_V1_FS_ALL: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

/// Returns the complete set of filesystem rights handled for kernel Landlock `abi_version` (v1..v5).
pub fn handled_access_fs_for_abi(abi_version: u32) -> u64 {
    let mut mask = ABI_V1_FS_ALL;
    if abi_version >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi_version >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi_version >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Returns the network rights handled for `abi_version` and `offline`.
///
/// When `offline && abi_version >= 4`, handling both `BIND_TCP` and `CONNECT_TCP` with zero
/// allowed port rules denies all TCP bind/connect operations in kernel Landlock.
pub fn handled_access_net_for_abi(abi_version: u32, offline: bool) -> u64 {
    if offline && abi_version >= 4 {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    }
}

/// Returns the Landlock ABI v6+ scope bitmask blocking cross-domain abstract Unix socket
/// connections (even in online mode sharing the host network namespace) and cross-domain signals.
pub fn handled_scope_for_abi(abi_version: u32) -> u64 {
    if abi_version >= 6 {
        LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
    } else {
        0
    }
}

/// Rights valid on non-directory inodes (regular files, char/block devices, sockets).
///
/// Linux `landlock_add_rule` rejects directory-only rights on non-directory fds with `EINVAL`.
pub fn non_dir_valid_access_mask(abi_version: u32) -> u64 {
    let mut mask =
        LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE;
    if abi_version >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi_version >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

/// Access class attached to a Landlock `PathBeneath` rule entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockAccessClass {
    /// Read + Execute (binaries, libraries, `/usr`, `/etc/*`, toolchains, `--ro-bind-extra`).
    ReadExec,
    /// Read-only without execute (e.g., `/run/systemd/resolve/stub-resolv.conf`, `/dev/urandom`).
    ReadOnly,
    /// Read + Write + Truncate + IoctlDev (safe `/dev/*` nodes, optional Wayland socket).
    ReadWriteDev,
    /// Full Read + Write + Execute + directory mutation (`--workspace`, `/tmp`, `/var/tmp`).
    ReadWriteExec,
}

impl LandlockAccessClass {
    /// Computes the exact ABI-safe and inode-kind-safe Landlock bitmask for this access class.
    pub fn access_mask(self, abi_version: u32, is_dir: bool) -> u64 {
        let handled = handled_access_fs_for_abi(abi_version);
        let raw = match self {
            Self::ReadExec => {
                LANDLOCK_ACCESS_FS_READ_FILE
                    | LANDLOCK_ACCESS_FS_READ_DIR
                    | LANDLOCK_ACCESS_FS_EXECUTE
            }
            Self::ReadOnly => LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
            Self::ReadWriteDev => {
                LANDLOCK_ACCESS_FS_READ_FILE
                    | LANDLOCK_ACCESS_FS_WRITE_FILE
                    | LANDLOCK_ACCESS_FS_READ_DIR
                    | LANDLOCK_ACCESS_FS_REMOVE_FILE
                    | LANDLOCK_ACCESS_FS_MAKE_REG
                    | LANDLOCK_ACCESS_FS_TRUNCATE
                    | LANDLOCK_ACCESS_FS_IOCTL_DEV
            }
            Self::ReadWriteExec => {
                // Full workspace/tmp rights (excluding device-node creation MAKE_CHAR/MAKE_BLOCK).
                handled & !(LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK)
            }
        };

        let clamped = raw & handled;
        if is_dir {
            clamped
        } else {
            clamped & non_dir_valid_access_mask(abi_version)
        }
    }
}

/// Single planned Landlock `PathBeneath` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRuleEntry {
    pub path: String,
    pub access: LandlockAccessClass,
    /// Mandatory paths fail closed if opening/adding the rule fails; optional paths skip `ENOENT`.
    pub mandatory: bool,
}

/// Non-sensitive directory listing inside `$HOME` used only in `--home-mode masked`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaskedHomeEntries {
    pub home_top_level: Vec<String>,
    pub config_children: Vec<String>,
    pub local_children: Vec<String>,
    pub local_share_children: Vec<String>,
}

/// Complete declarative Landlock ruleset plan ready for Linux syscall execution or unit testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRulePlan {
    pub offline: bool,
    pub entries: Vec<LandlockRuleEntry>,
}

impl LandlockRulePlan {
    /// Returns `true` if any planned rule grants access to `path` or an ancestor of `path`.
    pub fn permits_path(&self, target: &str) -> bool {
        let norm_target = normalize_posix_path(target);
        self.entries.iter().any(|entry| {
            let norm_rule = normalize_posix_path(&entry.path);
            crate::policy::path_is_equal_or_under(&norm_target, &norm_rule)
        })
    }

    /// Returns `true` if any planned rule grants write access to `path` or an ancestor of `path`.
    pub fn permits_write_path(&self, target: &str) -> bool {
        let norm_target = normalize_posix_path(target);
        self.entries.iter().any(|entry| {
            matches!(
                entry.access,
                LandlockAccessClass::ReadWriteDev | LandlockAccessClass::ReadWriteExec
            ) && crate::policy::path_is_equal_or_under(
                &norm_target,
                &normalize_posix_path(&entry.path),
            )
        })
    }
}

/// Builds the complete Landlock ruleset plan for Stage 2 inside `bwrap`.
///
/// Re-validates `--workspace`, `--ro-bind-extra`, `--resolv-conf`, and `--wayland-socket`
/// against forbidden-path policies so Stage 2 is self-defending even if invoked directly.
pub fn build_landlock_plan(
    stage2: &Stage2Args,
    etc_entry_names: &[String],
    masked_home: Option<&MaskedHomeEntries>,
) -> Result<LandlockRulePlan, String> {
    let ws = normalize_posix_path(&stage2.workspace);
    let home = normalize_posix_path(&stage2.home);

    if is_forbidden_path(&ws, &home) {
        return Err(format!(
            "stage2 refusing forbidden workspace path in Landlock policy: {ws}"
        ));
    }

    let mut entries: Vec<LandlockRuleEntry> = Vec::with_capacity(64);

    // 1. Read+Exec on base OS trees.
    entries.push(LandlockRuleEntry {
        path: "/usr".to_owned(),
        access: LandlockAccessClass::ReadExec,
        mandatory: true,
    });
    for sys_dir in ["/bin", "/sbin", "/lib", "/lib64"] {
        entries.push(LandlockRuleEntry {
            path: sys_dir.to_owned(),
            access: LandlockAccessClass::ReadExec,
            mandatory: false,
        });
    }

    // 2. Read+Exec on individual non-sensitive `/etc/*` entries ONLY.
    //    Explicitly excludes nullg-opbroker, sudoers, sudoers.d, and nftables.conf so kernel
    //    Landlock enforces EACCES defense-in-depth on top of bwrap's tmpfs / /dev/null masks.
    for name in etc_entry_names {
        if name.is_empty()
            || name.contains('/')
            || DENIED_ETC_ENTRIES.iter().any(|denied| denied == name)
        {
            continue;
        }
        entries.push(LandlockRuleEntry {
            path: format!("/etc/{name}"),
            access: LandlockAccessClass::ReadExec,
            mandatory: false,
        });
    }

    // 3. Read+Exec on private `/proc` (isolated PID namespace mounted by bwrap).
    entries.push(LandlockRuleEntry {
        path: "/proc".to_owned(),
        access: LandlockAccessClass::ReadExec,
        mandatory: true,
    });

    // 4. Safe `/dev` nodes mounted by `bwrap --dev /dev`.
    for rw_dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/tty",
        "/dev/ptmx",
        "/dev/pts",
        "/dev/shm",
    ] {
        entries.push(LandlockRuleEntry {
            path: rw_dev.to_owned(),
            access: LandlockAccessClass::ReadWriteDev,
            mandatory: false,
        });
    }
    for ro_dev in ["/dev/random", "/dev/urandom"] {
        entries.push(LandlockRuleEntry {
            path: ro_dev.to_owned(),
            access: LandlockAccessClass::ReadOnly,
            mandatory: false,
        });
    }

    // 5. Online DNS fix: allow ReadOnly on the single resolved `/run/.../resolv.conf` target file
    //    (e.g., `/run/systemd/resolve/stub-resolv.conf`) without granting any other `/run` access!
    if !stage2.offline {
        if let Some(ref resolv) = stage2.resolv_conf_path {
            if !is_safe_resolv_run_path(resolv) {
                return Err(format!(
                    "stage2 refusing unsafe --resolv-conf path: {resolv}"
                ));
            }
            entries.push(LandlockRuleEntry {
                path: normalize_posix_path(resolv),
                access: LandlockAccessClass::ReadOnly,
                mandatory: false,
            });
        }
    }

    // 6. Optional opt-in Wayland socket (single socket under `/run/user/<uid>/<display>`).
    if let Some(ref wl_sock) = stage2.wayland_socket_path {
        if !is_safe_sandbox_wayland_socket(wl_sock) {
            return Err(format!(
                "stage2 refusing unsafe --wayland-socket path: {wl_sock}"
            ));
        }
        entries.push(LandlockRuleEntry {
            path: normalize_posix_path(wl_sock),
            access: LandlockAccessClass::ReadWriteDev,
            mandatory: false,
        });
    }

    // 7. Safe `$HOME` read-only entries (NEVER any sensitive directory).
    match stage2.home_mode {
        HomeMode::Minimal => {
            for rel in SAFE_HOME_RO_FILES {
                entries.push(LandlockRuleEntry {
                    path: format!("{home}/{rel}"),
                    access: LandlockAccessClass::ReadOnly,
                    mandatory: false,
                });
            }
            for rel in SAFE_HOME_RO_DIRS {
                entries.push(LandlockRuleEntry {
                    path: format!("{home}/{rel}"),
                    access: LandlockAccessClass::ReadExec,
                    mandatory: false,
                });
            }
        }
        HomeMode::Masked => {
            if let Some(scan) = masked_home {
                for name in &scan.home_top_level {
                    if matches!(
                        name.as_str(),
                        ".config" | ".local" | ".ssh" | ".gnupg" | ".aws" | ".gemini"
                    ) || name.contains('/')
                    {
                        continue;
                    }
                    entries.push(LandlockRuleEntry {
                        path: format!("{home}/{name}"),
                        access: LandlockAccessClass::ReadExec,
                        mandatory: false,
                    });
                }
                for name in &scan.config_children {
                    if matches!(name.as_str(), "chromium" | "Antigravity" | "op")
                        || name.contains('/')
                    {
                        continue;
                    }
                    entries.push(LandlockRuleEntry {
                        path: format!("{home}/.config/{name}"),
                        access: LandlockAccessClass::ReadExec,
                        mandatory: false,
                    });
                }
                for name in &scan.local_children {
                    if name == "share" || name.contains('/') {
                        continue;
                    }
                    entries.push(LandlockRuleEntry {
                        path: format!("{home}/.local/{name}"),
                        access: LandlockAccessClass::ReadExec,
                        mandatory: false,
                    });
                }
                for name in &scan.local_share_children {
                    if name == "keyrings" || name.contains('/') {
                        continue;
                    }
                    entries.push(LandlockRuleEntry {
                        path: format!("{home}/.local/share/{name}"),
                        access: LandlockAccessClass::ReadExec,
                        mandatory: false,
                    });
                }
            }
        }
    }

    // 8. Explicit `--ro-bind-extra` paths (re-checked against forbidden-path list).
    for extra in &stage2.extra_ro_binds {
        let norm_extra = normalize_posix_path(extra);
        if is_forbidden_path(&norm_extra, &home) {
            return Err(format!(
                "stage2 refusing forbidden --ro-bind-extra path: {norm_extra}"
            ));
        }
        entries.push(LandlockRuleEntry {
            path: norm_extra,
            access: LandlockAccessClass::ReadExec,
            mandatory: true,
        });
    }

    // 9. Authorized RW+Exec paths: ONLY `--workspace`, `/tmp`, and `/var/tmp`.
    entries.push(LandlockRuleEntry {
        path: ws,
        access: LandlockAccessClass::ReadWriteExec,
        mandatory: true,
    });
    entries.push(LandlockRuleEntry {
        path: "/tmp".to_owned(),
        access: LandlockAccessClass::ReadWriteExec,
        mandatory: true,
    });
    entries.push(LandlockRuleEntry {
        path: "/var/tmp".to_owned(),
        access: LandlockAccessClass::ReadWriteExec,
        mandatory: false,
    });

    Ok(LandlockRulePlan {
        offline: stage2.offline,
        entries,
    })
}
