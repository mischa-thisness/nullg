//! Multi-layer peer identity and sandbox-escape verification (`SO_PEERCRED` + `/proc/<pid>/*`).

use std::fmt;

/// Built-in executable basenames unconditionally blocked as secret broker peers.
const HARD_BLOCKED_BASENAMES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "chrome",
    "google-chrome",
    "google-chrome-stable",
    "electron",
    "antigravity",
    "code",
    "code-oss",
    "vscodium",
    "firefox",
    "firefox-esr",
    "brave",
    "brave-browser",
    "epiphany",
    "webkitwebprocess",
    "qtwebengineprocess",
    "zen-bin",
    "librewolf",
    "msedge",
    "opera",
    "vivaldi",
    "vivaldi-bin",
];

/// Path components identifying browser or Electron application bundles.
const HARD_BLOCKED_PATH_COMPONENTS: &[&str] = &[
    "chromium",
    "chrome",
    "google-chrome",
    "electron",
    "antigravity",
    "firefox",
    "brave-browser",
    "vscodium",
];

/// Interactive shells blocked whenever any confinement indicator is present.
const INTERACTIVE_SHELL_BASENAMES: &[&str] = &[
    "sh", "bash", "dash", "fish", "zsh", "ash", "ksh", "csh", "tcsh",
];

/// Built-in cgroup substrings identifying confined agent or container scopes.
pub const DEFAULT_DENIED_CGROUP_SUBSTRINGS: &[&str] = &[
    "nullg-agent",
    "nullg-sandbox",
    "nullg-confined",
    "antigravity-agent",
    "bwrap",
    "bubblewrap",
    "flatpak",
    "docker",
    "podman",
    "containerd",
    "lxc",
    "systemd-nspawn",
];

/// Peer credentials extracted from `SO_PEERCRED` on a Linux Unix domain socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

/// Broker's own PID and user namespace identifiers (from `/proc/self/ns/{pid,user}`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokerNamespaces {
    pub pid_ns: Option<String>,
    pub user_ns: Option<String>,
}

/// Complete peer inspection snapshot gathered from `SO_PEERCRED` and `/proc/<pid>/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInspection {
    pub creds: PeerCredentials,
    pub exe_path: Option<String>,
    pub cgroup: Option<String>,
    pub no_new_privs: Option<bool>,
    pub pid_ns: Option<String>,
    pub user_ns: Option<String>,
    /// `Some(true)` if `/proc/<pid>/environ` was readable and carried a confinement marker.
    /// `Some(false)` if readable and clean; `None` if unreadable (e.g., cross-UID `0400`).
    pub environ_confined: Option<bool>,
}

/// Policy knobs controlling peer identity and confinement verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicySettings {
    pub allow_root_peer: bool,
    pub reject_no_new_privs: bool,
    pub require_peer_exe: bool,
    pub require_peer_cgroup: bool,
    pub require_matching_namespaces: bool,
    pub denied_cgroup_substrings: Vec<String>,
}

impl Default for PeerPolicySettings {
    fn default() -> Self {
        Self {
            allow_root_peer: false,
            reject_no_new_privs: true,
            require_peer_exe: true,
            require_peer_cgroup: true,
            require_matching_namespaces: true,
            denied_cgroup_substrings: DEFAULT_DENIED_CGROUP_SUBSTRINGS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// Static, non-secret reason code for denying a broker request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    PeerCredUnavailable,
    RootPeerDenied,
    PeerExeUnreadable,
    PeerExeDeleted,
    PeerExeBlocked,
    PeerShellConfined,
    PeerCgroupUnreadable,
    PeerCgroupConfined,
    PeerNoNewPrivsSet,
    PeerStatusUnreadable,
    PeerNamespaceMismatch,
    PeerNamespaceUnreadable,
    PeerEnvConfined,
    RateLimited,
    RequestMalformed,
    InvalidSecretRef,
    NotAllowlisted,
    OpExecutionFailed,
    OpTimeout,
    OpResponseTooLarge,
}

impl DenyReason {
    /// Machine-readable static code suitable for wire responses and JSON audit logs.
    pub fn code(self) -> &'static str {
        match self {
            Self::PeerCredUnavailable => "denied_peer_cred_unavailable",
            Self::RootPeerDenied => "denied_root_peer",
            Self::PeerExeUnreadable => "denied_peer_exe_unreadable",
            Self::PeerExeDeleted => "denied_peer_exe_deleted",
            Self::PeerExeBlocked => "denied_peer_exe_blocked",
            Self::PeerShellConfined => "denied_peer_shell_confined",
            Self::PeerCgroupUnreadable => "denied_peer_cgroup_unreadable",
            Self::PeerCgroupConfined => "denied_peer_cgroup_confined",
            Self::PeerNoNewPrivsSet => "denied_peer_no_new_privs",
            Self::PeerStatusUnreadable => "denied_peer_status_unreadable",
            Self::PeerNamespaceMismatch => "denied_peer_namespace_mismatch",
            Self::PeerNamespaceUnreadable => "denied_peer_namespace_unreadable",
            Self::PeerEnvConfined => "denied_peer_env_confined",
            Self::RateLimited => "denied_rate_limit",
            Self::RequestMalformed => "denied_request_malformed",
            Self::InvalidSecretRef => "denied_invalid_ref",
            Self::NotAllowlisted => "denied_allowlist",
            Self::OpExecutionFailed => "denied_op_failed",
            Self::OpTimeout => "denied_op_timeout",
            Self::OpResponseTooLarge => "denied_op_response_too_large",
        }
    }

    /// Safe static human message (guaranteed never to contain secrets or token bytes).
    pub fn safe_message(self) -> &'static str {
        match self {
            Self::PeerCredUnavailable => "peer socket credentials unavailable",
            Self::RootPeerDenied => "root peer connections are denied by policy",
            Self::PeerExeUnreadable => "peer executable path could not be verified",
            Self::PeerExeDeleted => "peer executable has been deleted or replaced",
            Self::PeerExeBlocked => "peer executable is blocked by security policy",
            Self::PeerShellConfined => "interactive shell inside confined sandbox is denied",
            Self::PeerCgroupUnreadable => "peer cgroup could not be verified",
            Self::PeerCgroupConfined => "peer belongs to a confined sandbox cgroup",
            Self::PeerNoNewPrivsSet => "peer has NoNewPrivs enabled",
            Self::PeerStatusUnreadable => "peer /proc status could not be verified",
            Self::PeerNamespaceMismatch => "peer PID or user namespace differs from broker",
            Self::PeerNamespaceUnreadable => "peer namespace identifiers could not be verified",
            Self::PeerEnvConfined => "peer environment carries confinement marker",
            Self::RateLimited => "per-UID rate limit exceeded",
            Self::RequestMalformed => "malformed broker request",
            Self::InvalidSecretRef => "invalid or forbidden 1Password reference",
            Self::NotAllowlisted => "secret reference or caller not permitted by allowlist",
            Self::OpExecutionFailed => "secret backend execution failed",
            Self::OpTimeout => "secret backend timed out",
            Self::OpResponseTooLarge => "secret payload exceeded size limit",
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.safe_message())
    }
}

/// Extracts the POSIX basename of a path string.
pub fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Returns `true` if `exe_path` identifies a browser, Electron renderer, or blocked IDE binary.
pub fn is_hard_blocked_exe(exe_path: &str) -> bool {
    let base = path_basename(exe_path).to_ascii_lowercase();
    if HARD_BLOCKED_BASENAMES
        .iter()
        .any(|blocked| base == *blocked)
    {
        return true;
    }
    if base.starts_with("electron") || base.starts_with("chromium") || base.starts_with("antigravity")
    {
        return true;
    }
    for component in exe_path.split('/') {
        let lower = component.to_ascii_lowercase();
        if HARD_BLOCKED_PATH_COMPONENTS
            .iter()
            .any(|blocked| lower == *blocked)
            || lower.starts_with("electron")
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `exe_path` is an interactive shell (`bash`, `fish`, `sh`, etc.).
pub fn is_interactive_shell_exe(exe_path: &str) -> bool {
    let base = path_basename(exe_path).to_ascii_lowercase();
    INTERACTIVE_SHELL_BASENAMES
        .iter()
        .any(|shell| base == *shell)
}

/// Returns `true` if a `/proc/<pid>/cgroup` payload matches any confined cgroup substring.
pub fn is_confined_cgroup(cgroup_text: &str, denied_substrings: &[String]) -> bool {
    let lower = cgroup_text.to_ascii_lowercase();
    for pat in DEFAULT_DENIED_CGROUP_SUBSTRINGS {
        if lower.contains(pat) {
            return true;
        }
    }
    for pat in denied_substrings {
        let pat_lower = pat.to_ascii_lowercase();
        if !pat_lower.is_empty() && lower.contains(&pat_lower) {
            return true;
        }
    }
    false
}

/// Parses `NoNewPrivs:` from `/proc/<pid>/status`.
pub fn parse_proc_status_no_new_privs(status_text: &str) -> Option<bool> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            return match rest.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Parses NUL-delimited `/proc/<pid>/environ` bytes and returns `true` if confinement markers exist.
pub fn parse_proc_environ_confined(raw_environ: &[u8]) -> bool {
    for entry in raw_environ.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(entry) {
            if let Some(val) = s
                .strip_prefix("NULLG_CONFINED=")
                .or_else(|| s.strip_prefix("NULLG_LANDLOCK="))
            {
                let v = val.trim();
                if !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false") {
                    return true;
                }
            }
        }
    }
    false
}

/// Summarizes `/proc/<pid>/cgroup` into a concise single-line string for audit logs.
pub fn summarize_cgroup(raw_cgroup: &str) -> String {
    let mut parts = Vec::new();
    for line in raw_cgroup.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed);
        }
    }
    parts.join(";")
}

/// Evaluates all peer identity and sandbox-escape layers fail-closed.
pub fn evaluate_peer(
    peer: &PeerInspection,
    broker_ns: &BrokerNamespaces,
    policy: &PeerPolicySettings,
) -> Result<(), DenyReason> {
    // 1. Reject UID 0 fallback unless explicitly allowed in test mode.
    if peer.creds.uid == 0 && !policy.allow_root_peer {
        return Err(DenyReason::RootPeerDenied);
    }

    // 2. Check /proc/<pid>/environ confinement marker when readable.
    if peer.environ_confined == Some(true) {
        return Err(DenyReason::PeerEnvConfined);
    }

    // 3. Check /proc/<pid>/exe for deleted binaries, hard-blocked browsers/Electron, and shells.
    let exe_is_shell = match peer.exe_path.as_deref() {
        Some(exe) => {
            if exe.ends_with(" (deleted)") {
                return Err(DenyReason::PeerExeDeleted);
            }
            if is_hard_blocked_exe(exe) {
                return Err(DenyReason::PeerExeBlocked);
            }
            is_interactive_shell_exe(exe)
        }
        None => {
            if policy.require_peer_exe {
                return Err(DenyReason::PeerExeUnreadable);
            }
            false
        }
    };

    // 4. Check /proc/<pid>/cgroup against confined agent/container slices.
    let cgroup_confined = match peer.cgroup.as_deref() {
        Some(cg) => is_confined_cgroup(cg, &policy.denied_cgroup_substrings),
        None => {
            if policy.require_peer_cgroup {
                return Err(DenyReason::PeerCgroupUnreadable);
            }
            false
        }
    };
    if cgroup_confined {
        if exe_is_shell {
            return Err(DenyReason::PeerShellConfined);
        }
        return Err(DenyReason::PeerCgroupConfined);
    }

    // 5. Check /proc/<pid>/status NoNewPrivs bit.
    match peer.no_new_privs {
        Some(true) => {
            if exe_is_shell {
                return Err(DenyReason::PeerShellConfined);
            }
            if policy.reject_no_new_privs {
                return Err(DenyReason::PeerNoNewPrivsSet);
            }
        }
        Some(false) => {}
        None => {
            if policy.reject_no_new_privs {
                return Err(DenyReason::PeerStatusUnreadable);
            }
        }
    }

    // 6. Check PID and user namespace consistency with the host broker.
    if policy.require_matching_namespaces {
        check_namespace(&broker_ns.pid_ns, &peer.pid_ns, exe_is_shell)?;
        check_namespace(&broker_ns.user_ns, &peer.user_ns, exe_is_shell)?;
    }

    Ok(())
}

fn check_namespace(
    expected: &Option<String>,
    actual: &Option<String>,
    exe_is_shell: bool,
) -> Result<(), DenyReason> {
    if let Some(exp) = expected {
        match actual {
            Some(act) if act == exp => Ok(()),
            Some(_) => {
                if exe_is_shell {
                    Err(DenyReason::PeerShellConfined)
                } else {
                    Err(DenyReason::PeerNamespaceMismatch)
                }
            }
            None => Err(DenyReason::PeerNamespaceUnreadable),
        }
    } else {
        Ok(())
    }
}

/// Inspects a live Linux peer process via `/proc/<pid>/*`.
#[cfg(target_os = "linux")]
pub fn inspect_linux_peer(creds: PeerCredentials) -> PeerInspection {
    let base = format!("/proc/{}", creds.pid);

    let exe_path = std::fs::read_link(format!("{base}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let cgroup = std::fs::read_to_string(format!("{base}/cgroup"))
        .ok()
        .map(|raw| summarize_cgroup(&raw));

    let no_new_privs = std::fs::read_to_string(format!("{base}/status"))
        .ok()
        .and_then(|raw| parse_proc_status_no_new_privs(&raw));

    let pid_ns = std::fs::read_link(format!("{base}/ns/pid"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let user_ns = std::fs::read_link(format!("{base}/ns/user"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    let environ_confined = std::fs::read(format!("{base}/environ"))
        .ok()
        .map(|bytes| parse_proc_environ_confined(&bytes));

    PeerInspection {
        creds,
        exe_path,
        cgroup,
        no_new_privs,
        pid_ns,
        user_ns,
        environ_confined,
    }
}

/// Reads the broker's own `/proc/self/ns/{pid,user}` identifiers on Linux.
#[cfg(target_os = "linux")]
pub fn read_self_namespaces() -> BrokerNamespaces {
    let pid_ns = std::fs::read_link("/proc/self/ns/pid")
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let user_ns = std::fs::read_link("/proc/self/ns/user")
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    BrokerNamespaces { pid_ns, user_ns }
}
