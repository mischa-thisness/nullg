//! OOM hygiene (`OOMScoreAdjust=-900`) and deployment templates for `nullg-login`.

use auth_policy_core::{is_oom_protected, is_oom_score_valid, OOM_SCORE_REQUIRED_MAX};
use core::fmt;

/// Required maximum `oom_score_adj` value for greeter and lockscreen processes
/// on 18 GB unified-RAM Apple Silicon (`j516s`), sourced from Lean-4-verified
/// `auth-policy-core`.
pub const OOM_SCORE_ADJ_REQUIRED: i32 = OOM_SCORE_REQUIRED_MAX;

/// Embedded `greetd` configuration template (`/etc/greetd/config.toml`).
pub const TEMPLATE_GREETD_CONFIG: &str = include_str!("../templates/greetd-config.toml");

/// Embedded PAM configuration template (`/etc/pam.d/greetd`) wired to `pam_oo7.so`.
pub const TEMPLATE_PAM_GREETD: &str = include_str!("../templates/pam.d-greetd");

/// Embedded systemd drop-in template for `greetd.service` (`OOMScoreAdjust=-900`).
pub const TEMPLATE_GREETD_SYSTEMD_DROPIN: &str =
    include_str!("../templates/greetd.service.d-10-nullg.conf");

/// Embedded systemd service template for fail-closed `nullg-login lock`.
pub const TEMPLATE_LOCK_SERVICE: &str = include_str!("../templates/nullg-lock.service");

/// Embedded systemd user service template for `nullg-login sleep-guard`.
pub const TEMPLATE_SLEEP_GUARD_SERVICE: &str =
    include_str!("../templates/nullg-sleep-guard.service");

/// Error returned when OOM protection checks fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OomError {
    /// Could not read `/proc/self/oom_score_adj`.
    ReadFailed(String),
    /// Parsed value was not a valid integer in `[-1000, 1000]`.
    InvalidValue(String),
    /// Current `oom_score_adj` exceeds the `-900` protection ceiling.
    InsufficientProtection { current: i32, required_max: i32 },
}

impl fmt::Display for OomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadFailed(msg) => write!(f, "failed to read oom_score_adj: {msg}"),
            Self::InvalidValue(raw) => write!(f, "invalid oom_score_adj value: {raw:?}"),
            Self::InsufficientProtection {
                current,
                required_max,
            } => write!(
                f,
                "process oom_score_adj={current} is weaker than required <= {required_max} (configure OOMScoreAdjust=-900 in systemd unit)"
            ),
        }
    }
}

impl std::error::Error for OomError {}

/// Parse `/proc/self/oom_score_adj` textual contents using Lean-4-verified bounds.
pub fn parse_oom_score_adj(raw: &str) -> Result<i32, OomError> {
    let trimmed = raw.trim();
    let val = trimmed
        .parse::<i32>()
        .map_err(|_| OomError::InvalidValue(trimmed.to_owned()))?;
    if !is_oom_score_valid(val) {
        return Err(OomError::InvalidValue(trimmed.to_owned()));
    }
    Ok(val)
}

/// Assert that `score` satisfies Lean-4-verified `is_oom_protected` (`[-1000, -900]`).
pub fn check_oom_score_adj(score: i32) -> Result<(), OomError> {
    if is_oom_protected(score) {
        Ok(())
    } else {
        Err(OomError::InsufficientProtection {
            current: score,
            required_max: OOM_SCORE_ADJ_REQUIRED,
        })
    }
}

/// Read `/proc/self/oom_score_adj` on Linux and verify `<= -900`.
///
/// On non-Linux hosts (e.g., Windows CI), returns `Err(OomError::ReadFailed)` so
/// callers never falsely claim Linux OOM protection is active.
pub fn verify_current_process_oom_protection() -> Result<i32, OomError> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/self/oom_score_adj")
            .map_err(|e| OomError::ReadFailed(e.to_string()))?;
        let score = parse_oom_score_adj(&raw)?;
        check_oom_score_adj(score)?;
        Ok(score)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(OomError::ReadFailed(
            "/proc/self/oom_score_adj is only available on Linux".to_owned(),
        ))
    }
}

/// Validate all embedded NullG v3.2 login/lock templates against mandatory
/// policy invariants (`OOMScoreAdjust=-900`, `pam_oo7.so`, `graphical.target`,
/// pure Wayland `niri-session`, no Touch ID / XWayland).
pub fn validate_embedded_templates() -> Result<(), String> {
    if !TEMPLATE_GREETD_SYSTEMD_DROPIN.contains("OOMScoreAdjust=-900") {
        return Err("greetd drop-in missing OOMScoreAdjust=-900".to_owned());
    }
    if !TEMPLATE_GREETD_SYSTEMD_DROPIN.contains("WantedBy=graphical.target") {
        return Err("greetd drop-in missing WantedBy=graphical.target".to_owned());
    }
    if !TEMPLATE_GREETD_SYSTEMD_DROPIN.contains("KeyringMode=inherit") {
        return Err("greetd drop-in missing KeyringMode=inherit for LUKS SSO keyring handoff".to_owned());
    }
    if !TEMPLATE_PAM_GREETD.contains("pam_systemd_loadkey.so") {
        return Err("pam.d/greetd missing pam_systemd_loadkey.so for single-password boot".to_owned());
    }
    let pam_active_lines: Vec<&str> = TEMPLATE_PAM_GREETD
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if !pam_active_lines
        .iter()
        .any(|l| l.contains("/usr/bin/nullg-login clear-cryptkey"))
    {
        return Err(
            "pam.d/greetd missing active native Rust /usr/bin/nullg-login clear-cryptkey invocation"
                .to_owned(),
        );
    }
    if pam_active_lines.iter().any(|l| {
        l.contains("nullg-clear-cryptkey") || l.contains("/bin/sh") || l.contains("/bin/bash")
    }) {
        return Err(
            "pam.d/greetd must use pure-Rust /usr/bin/nullg-login clear-cryptkey (zero shell scripts)"
                .to_owned(),
        );
    }
    if !TEMPLATE_LOCK_SERVICE.contains("OOMScoreAdjust=-900") {
        return Err("nullg-lock.service missing OOMScoreAdjust=-900".to_owned());
    }
    if !TEMPLATE_LOCK_SERVICE.contains("Before=sleep.target") {
        return Err("nullg-lock.service missing Before=sleep.target ordering".to_owned());
    }
    if TEMPLATE_LOCK_SERVICE
        .lines()
        .any(|line| line.trim() == "PrivateTmp=yes")
    {
        return Err(
            "nullg-lock.service must NOT enable PrivateTmp=yes in a systemd --user unit (creates unprivileged userns breaking setuid unix_chkpwd)"
                .to_owned(),
        );
    }
    if !TEMPLATE_PAM_GREETD.contains("pam_oo7.so") {
        return Err("pam.d/greetd missing pam_oo7.so integration".to_owned());
    }
    if !TEMPLATE_GREETD_CONFIG.contains("niri-session") {
        return Err("greetd config missing niri-session command".to_owned());
    }
    if !TEMPLATE_GREETD_CONFIG.contains("nullg-login greeter") {
        return Err("greetd config missing nullg-login greeter invocation".to_owned());
    }
    if !TEMPLATE_SLEEP_GUARD_SERVICE.contains("OOMScoreAdjust=-900") {
        return Err("nullg-sleep-guard.service missing OOMScoreAdjust=-900".to_owned());
    }
    if !TEMPLATE_SLEEP_GUARD_SERVICE.contains("ManagedOOMPreference=omit") {
        return Err("nullg-sleep-guard.service missing ManagedOOMPreference=omit".to_owned());
    }
    if !TEMPLATE_SLEEP_GUARD_SERVICE.contains("/usr/bin/nullg-login sleep-guard") {
        return Err("nullg-sleep-guard.service missing /usr/bin/nullg-login sleep-guard".to_owned());
    }
    if !TEMPLATE_SLEEP_GUARD_SERVICE.contains("WantedBy=graphical-session.target") {
        return Err("nullg-sleep-guard.service missing WantedBy=graphical-session.target".to_owned());
    }
    for (name, body) in [
        ("greetd-config.toml", TEMPLATE_GREETD_CONFIG),
        ("pam.d-greetd", TEMPLATE_PAM_GREETD),
        ("greetd.service.d-10-nullg.conf", TEMPLATE_GREETD_SYSTEMD_DROPIN),
        ("nullg-lock.service", TEMPLATE_LOCK_SERVICE),
        ("nullg-sleep-guard.service", TEMPLATE_SLEEP_GUARD_SERVICE),
    ] {
        if body.contains("aurora-xart") || body.contains("pam_fprintd") {
            return Err(format!("template {name} violates password-only v0 policy"));
        }
        if body.contains("--no-sandbox") {
            return Err(format!("template {name} contains forbidden --no-sandbox"));
        }
    }
    Ok(())
}
