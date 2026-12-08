//! Pure-Rust dev-only initramfs LUKS2 unlock logic (`nullg-initrd-unlock`).
//!
//! Replaces the legacy Bash + `awk` + `sleep` + `systemd-reply-password` script
//! inside the dev initramfs with a single native Rust binary governed by
//! Lean-4-verified `auth_policy_core::decide_initrd_command` and zeroized
//! direct `AF_UNIX SOCK_DGRAM` replies to systemd's ask-password socket.

use auth_policy_core::{decide_initrd_command, InitrdAction, InitrdCmdToken};
use zeroize::Zeroize;

/// Classify CLI arguments passed by TinySSH when invoked as root's restricted
/// initramfs login shell (`nullg-initrd-unlock`, `nullg-initrd-unlock status`,
/// or `nullg-initrd-unlock -c <cmd>`) and dispatch via `auth_policy_core`.
#[must_use]
pub fn classify_initrd_invocation(args: &[String], stdin_is_tty: bool) -> InitrdAction {
    let (argc_valid, token) = match args {
        [] => (true, InitrdCmdToken::Empty),
        [one] => (true, parse_cmd_token(one)),
        [flag, cmd] if flag == "-c" => (true, parse_cmd_token(cmd)),
        _ => (false, InitrdCmdToken::Other),
    };
    decide_initrd_command(argc_valid, token, stdin_is_tty)
}

#[must_use]
fn parse_cmd_token(raw: &str) -> InitrdCmdToken {
    match raw.trim() {
        "" => InitrdCmdToken::Empty,
        "status" => InitrdCmdToken::Status,
        "unlock" => InitrdCmdToken::Unlock,
        _ => InitrdCmdToken::Other,
    }
}

/// Extract the `Socket=<path>` field from a `/run/systemd/ask-password/ask.*`
/// INI file without spawning `awk` or `sed`.
#[must_use]
pub fn parse_ask_socket_from_ini(contents: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Socket=") {
            let sock = rest.trim();
            if sock.starts_with('/') && !sock.is_empty() {
                return Some(sock.to_owned());
            }
        }
    }
    None
}

/// Build the systemd `ask-password` `SOCK_DGRAM` payload (`+<passphrase>`).
///
/// Strips trailing `\r`/`\n` line terminators, rejects empty passphrases, and
/// expects callers to zeroize the returned buffer immediately after `send_to`.
pub fn build_ask_password_datagram(passphrase: &str) -> Option<Vec<u8>> {
    let trimmed = passphrase.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return None;
    }
    let mut payload = Vec::with_capacity(1 + trimmed.len());
    payload.push(b'+');
    payload.extend_from_slice(trimmed.as_bytes());
    Some(payload)
}

/// Zeroize a sensitive datagram buffer in place.
pub fn scrub_datagram(buf: &mut Vec<u8>) {
    buf.zeroize();
    buf.clear();
}
