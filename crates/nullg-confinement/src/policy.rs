//! Confinement path guards, sensitive directory lists, and POSIX path normalization.

use std::fmt;

/// `$HOME` isolation mode matching `nullg-agent-shell.sh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeMode {
    /// Empty tmpfs `$HOME` + explicit safe RO git/toolchain binds (default).
    Minimal,
    /// Read-only `$HOME` with empty RO tmpfs masks over every sensitive directory.
    Masked,
}

impl HomeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Masked => "masked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "minimal" => Some(Self::Minimal),
            "masked" => Some(Self::Masked),
            _ => None,
        }
    }
}

impl fmt::Display for HomeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// System top-level paths strictly forbidden as `--workspace` or `--ro-bind-extra`.
pub const FORBIDDEN_SYSTEM_PREFIXES: &[&str] = &[
    "/boot",
    "/etc",
    "/run",
    "/var",
    "/root",
    "/.snapshots",
    "/proc",
    "/sys",
    "/dev",
];

/// `$HOME`-relative sensitive paths strictly forbidden as `--workspace` or `--ro-bind-extra`.
pub const FORBIDDEN_HOME_REL_PREFIXES: &[&str] = &[
    ".config",
    ".config/chromium",
    ".config/Antigravity",
    ".config/op",
    ".local",
    ".local/share",
    ".local/share/keyrings",
    ".ssh",
    ".gnupg",
    ".aws",
    ".gemini",
];

/// Sensitive `$HOME`-relative directories masked with empty RO tmpfs in both `minimal` and `masked`
/// modes and denied all Landlock rules.
pub const SENSITIVE_HOME_DIRS: &[&str] = &[
    ".config/chromium",
    ".config/Antigravity",
    ".config/op",
    ".local/share/keyrings",
    ".ssh",
    ".gnupg",
    ".aws",
    ".gemini",
];

/// Safe non-secret `$HOME`-relative dotfiles/toolchains exposed read-only in `minimal` mode.
pub const SAFE_HOME_RO_FILES: &[&str] = &[".gitconfig"];
pub const SAFE_HOME_RO_DIRS: &[&str] = &[".config/git", ".rustup", ".elan", ".cargo/bin"];

/// `/etc` entries explicitly masked in `bwrap` and excluded from Landlock `/etc/*` rules.
pub const DENIED_ETC_ENTRIES: &[&str] = &[
    "nullg-opbroker",
    "sudoers",
    "sudoers.d",
    "nftables.conf",
    "shadow",
    "shadow-",
    "gshadow",
    "gshadow-",
];

/// Host environment variables guaranteed to be stripped by `--clearenv`.
pub const STRIPPED_SENSITIVE_ENV_VARS: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "NIRI_SOCKET",
    "HYPRLAND_INSTANCE_SIGNATURE",
    "SWAYSOCK",
    "WAYLAND_DISPLAY",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
];

/// Lexically normalizes a POSIX absolute path (collapsing repeated `/`, `.`, and `..`).
pub fn normalize_posix_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && *parts.last().unwrap() != ".." {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

/// Returns `true` if `candidate` equals `prefix` or is a descendant of `prefix`.
pub fn path_is_equal_or_under(candidate: &str, prefix: &str) -> bool {
    if candidate == prefix {
        return true;
    }
    if prefix == "/" {
        return candidate.starts_with('/');
    }
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` if `candidate` is forbidden as a `--workspace` or `--ro-bind-extra` target.
///
/// Mirrors and strengthens `nullg-agent-shell.sh::is_forbidden_path`.
pub fn is_forbidden_path(candidate: &str, home_real: &str) -> bool {
    let norm = normalize_posix_path(candidate);
    let home = normalize_posix_path(home_real);

    if norm.is_empty() || norm == "/" || !norm.starts_with('/') {
        return true;
    }

    for sys_prefix in FORBIDDEN_SYSTEM_PREFIXES {
        if path_is_equal_or_under(&norm, sys_prefix) {
            return true;
        }
    }

    if !home.is_empty() && home != "/" {
        if norm == home {
            return true;
        }
        for rel in FORBIDDEN_HOME_REL_PREFIXES {
            let full = format!("{home}/{rel}");
            if path_is_equal_or_under(&norm, &full) {
                return true;
            }
        }
    }

    false
}

/// Returns `true` if `path` resides strictly under `/usr/`.
pub fn is_under_usr(path: &str) -> bool {
    let norm = normalize_posix_path(path);
    norm.starts_with("/usr/")
}

/// Validates a `WAYLAND_DISPLAY` socket name (single safe filename component, no traversal).
pub fn is_valid_wayland_display(display: &str) -> bool {
    !display.is_empty()
        && display != "."
        && display != ".."
        && !display.contains('/')
        && !display.contains('\\')
        && !display.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validates that a resolved `resolv.conf` target is a safe `/run/...` regular-file path
/// (never inside `/run/nullg-opbroker` or `/run/user`).
pub fn is_safe_resolv_run_path(path: &str) -> bool {
    let norm = normalize_posix_path(path);
    norm.starts_with("/run/")
        && !path_is_equal_or_under(&norm, "/run/nullg-opbroker")
        && !path_is_equal_or_under(&norm, "/run/user")
}

/// Validates that an opt-in Wayland socket target inside the sandbox is strictly
/// `/run/user/<uid>/<socket_name>` with no traversal.
pub fn is_safe_sandbox_wayland_socket(path: &str) -> bool {
    let norm = normalize_posix_path(path);
    let Some(rest) = norm.strip_prefix("/run/user/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(uid_str) = parts.next() else {
        return false;
    };
    let Some(sock_name) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    !uid_str.is_empty()
        && uid_str.bytes().all(|b| b.is_ascii_digit())
        && is_valid_wayland_display(sock_name)
}
