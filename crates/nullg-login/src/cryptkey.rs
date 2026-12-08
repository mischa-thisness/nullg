//! Zero-shell PAM kernel keyring revocation (`nullg-login clear-cryptkey`).
//!
//! Replaces the legacy `/bin/sh` + `/usr/bin/keyctl` helper with a pure-Rust
//! decision engine directly invoking the Lean-4-verified
//! `auth_policy_core::decide_cryptkey_action` policy core and issuing direct
//! Linux `SYS_keyctl` syscalls (via `linux_sys::LinuxKeyringBackend`).

use auth_policy_core::{decide_cryptkey_action, CryptkeyAction, PamSessionHook};

/// Linux kernel key type used by `systemd-cryptsetup` / `nullg-luks-sso`.
pub const CRYPTKEY_TYPE: &str = "user";

/// Linux kernel key description cached during initramfs LUKS2 unlock.
pub const CRYPTKEY_DESC: &str = "cryptsetup";

/// Abstraction over the Linux kernel `@u` user keyring for direct syscalls and
/// deterministic unit/integration testing.
pub trait KeyringBackend {
    /// Search root's `@u` user keyring for `(key_type, desc)`.
    fn find_user_key(&self, key_type: &str, desc: &str) -> Option<i32>;

    /// Immediately revoke the kernel key identified by `serial`.
    fn revoke_key(&self, serial: i32) -> Result<(), String>;
}

/// Map PAM's `PAM_TYPE` environment variable into `auth_policy_core::PamSessionHook`.
#[must_use]
pub fn parse_pam_session_hook(pam_type: Option<&str>) -> PamSessionHook {
    match pam_type.map(str::trim) {
        Some("open_session") => PamSessionHook::OpenSession,
        Some("close_session") => PamSessionHook::CloseSession,
        Some("auth") => PamSessionHook::Auth,
        _ => PamSessionHook::Other,
    }
}

/// Resolve a username's numeric UID from `/etc/passwd` contents without FFI.
#[must_use]
pub fn resolve_uid_from_passwd(passwd_contents: &str, username: &str) -> Option<u32> {
    let target = username.trim();
    if target.is_empty() {
        return None;
    }
    for raw_line in passwd_contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid_str = fields.next()?;
        if name == target {
            return uid_str.parse::<u32>().ok();
        }
    }
    None
}

/// Execute the verified LUKS2 SSO keyring revocation policy for a PAM hook call.
///
/// 1. Consults `auth_policy_core::decide_cryptkey_action` before touching the
///    kernel keyring so `greeter`, `root`, system UIDs, and non-`open_session`
///    hooks never issue a `keyctl` syscall or revoke the LUKS2 token prematurely.
/// 2. For an authentic human `open_session`, searches root's `@u` keyring for
///    `user:cryptsetup`, re-checks `decide_cryptkey_action(..., key_present)`,
///    and revokes the key immediately when present.
pub fn run_clear_cryptkey<K: KeyringBackend>(
    pam_type: Option<&str>,
    pam_user: Option<&str>,
    passwd_contents: &str,
    keyring: &K,
) -> Result<CryptkeyAction, String> {
    let hook = parse_pam_session_hook(pam_type);
    let user_trimmed = pam_user.map(str::trim).unwrap_or("");
    let is_greeter = user_trimmed == "greeter";
    // Unknown/missing user fails safe to UID 0 (Keep), preventing accidental wipes.
    let uid = resolve_uid_from_passwd(passwd_contents, user_trimmed).unwrap_or(0);

    // Pre-check policy before probing the kernel keyring.
    if decide_cryptkey_action(hook, uid, is_greeter, true) == CryptkeyAction::Keep {
        return Ok(CryptkeyAction::Keep);
    }

    let found_serial = keyring.find_user_key(CRYPTKEY_TYPE, CRYPTKEY_DESC);
    let action = decide_cryptkey_action(hook, uid, is_greeter, found_serial.is_some());
    if action == CryptkeyAction::Revoke {
        if let Some(serial) = found_serial {
            keyring.revoke_key(serial)?;
        }
    }
    Ok(action)
}
