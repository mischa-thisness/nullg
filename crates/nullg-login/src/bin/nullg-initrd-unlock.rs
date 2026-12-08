//! Pure-Rust dev-only initramfs LUKS2 unlock binary (`nullg-initrd-unlock`).
//!
//! Packed EXCLUSIVELY inside the dev-profile initramfs at:
//!   `/usr/lib/nullg/initrd/nullg-initrd-unlock`
//!
//! Zero shell scripts, zero `bash`/`awk`/`sleep`/`uname`/`systemd-reply-password`
//! subprocesses:
//! - Command allowlisting (`status` vs. `unlock` vs. `Reject`) is decided by
//!   the Lean-4-verified `auth_policy_core::decide_initrd_command`.
//! - Passphrase submission speaks systemd's `AF_UNIX SOCK_DGRAM` `+<passphrase>`
//!   ask-password protocol directly and immediately zeroizes the buffer via
//!   `zeroize::Zeroize`.

#![forbid(unsafe_code)]

use auth_policy_core::InitrdAction;
use nullg_login::initrd_unlock::classify_initrd_invocation;
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux_runtime {
    use nullg_login::initrd_unlock::{
        build_ask_password_datagram, parse_ask_socket_from_ini, scrub_datagram,
    };
    use std::fs;
    use std::io::{self, BufRead};
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode};
    use std::thread;
    use std::time::Duration;
    use zeroize::Zeroize;

    const ASK_DIR: &str = "/run/systemd/ask-password";
    const TTY_AGENT_BIN: &str = "/usr/bin/systemd-tty-ask-password-agent";

    fn is_block_device(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.file_type().is_block_device())
            .unwrap_or(false)
    }

    fn is_unix_socket(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    }

    fn mapper_unlocked() -> bool {
        if is_block_device(Path::new("/dev/mapper/root")) {
            return true;
        }
        let Ok(entries) = fs::read_dir("/dev/mapper") else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if s.starts_with("luks-") && is_block_device(&entry.path()) {
                    return true;
                }
            }
        }
        false
    }

    fn count_asks() -> usize {
        let Ok(entries) = fs::read_dir(ASK_DIR) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("ask."))
                    && e.path().is_file()
            })
            .count()
    }

    fn find_active_ask() -> Option<(PathBuf, PathBuf)> {
        let entries = fs::read_dir(ASK_DIR).ok()?;
        let mut ask_paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ask."))
                    && p.is_file()
            })
            .collect();
        ask_paths.sort();

        for ask_file in ask_paths {
            let Ok(contents) = fs::read_to_string(&ask_file) else {
                continue;
            };
            if let Some(sock_str) = parse_ask_socket_from_ini(&contents) {
                let sock_path = PathBuf::from(&sock_str);
                if is_unix_socket(&sock_path) {
                    return Some((ask_file, sock_path));
                }
            }
        }
        None
    }

    fn kernel_release() -> String {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "unknown".to_owned())
    }

    pub fn cmd_status() -> ExitCode {
        let asks = count_asks();
        let mapped = usize::from(mapper_unlocked());
        println!(
            "INITRD_READY ask_count={asks} mapper_root={mapped} kernel={}",
            kernel_release()
        );
        ExitCode::SUCCESS
    }

    pub fn cmd_unlock_pipe() -> ExitCode {
        let mut pass = String::new();
        let read_res = io::stdin().lock().read_line(&mut pass);
        if read_res.is_err() || pass.is_empty() {
            pass.zeroize();
            eprintln!("UNLOCK_ERROR empty_stdin");
            return ExitCode::from(2);
        }

        let Some(mut payload) = build_ask_password_datagram(&pass) else {
            pass.zeroize();
            eprintln!("UNLOCK_ERROR empty_passphrase");
            return ExitCode::from(2);
        };
        pass.zeroize();

        if mapper_unlocked() {
            scrub_datagram(&mut payload);
            println!("UNLOCK_ALREADY_OPEN");
            return ExitCode::SUCCESS;
        }

        // Wait up to 30 seconds (120 * 250 ms) for aurora-initrd-root / sd-encrypt
        // to register its ask-password socket.
        let mut found: Option<(PathBuf, PathBuf)> = None;
        for _ in 0..120 {
            if mapper_unlocked() {
                scrub_datagram(&mut payload);
                println!("UNLOCK_ALREADY_OPEN");
                return ExitCode::SUCCESS;
            }
            if let Some(pair) = find_active_ask() {
                found = Some(pair);
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }

        let Some((ask_file, ask_sock)) = found else {
            scrub_datagram(&mut payload);
            eprintln!("UNLOCK_TIMEOUT no_ask_password_socket");
            return ExitCode::from(4);
        };

        let send_res = UnixDatagram::unbound().and_then(|dgram| dgram.send_to(&payload, &ask_sock));
        scrub_datagram(&mut payload);
        if let Err(err) = send_res {
            eprintln!("UNLOCK_ERROR reply_password_failed ({err})");
            return ExitCode::from(1);
        }

        // Wait up to 12 seconds (48 * 250 ms) to confirm unlock succeeded vs re-prompted.
        let mut settled: u32 = 0;
        for _ in 0..48 {
            if mapper_unlocked() {
                println!("UNLOCK_OK mapper_open");
                return ExitCode::SUCCESS;
            }
            if !ask_file.is_file() {
                if settled >= 6 {
                    if count_asks() == 0 {
                        println!("UNLOCK_OK prompt_cleared");
                        return ExitCode::SUCCESS;
                    }
                    eprintln!("UNLOCK_REJECTED retry_prompt_detected");
                    return ExitCode::from(3);
                }
                settled += 1;
            }
            thread::sleep(Duration::from_millis(250));
        }

        if mapper_unlocked() {
            println!("UNLOCK_OK mapper_open");
        } else {
            println!("UNLOCK_PENDING cryptsetup_still_verifying");
        }
        ExitCode::SUCCESS
    }

    pub fn cmd_unlock_tty() -> ExitCode {
        if !Path::new(TTY_AGENT_BIN).is_file() {
            eprintln!("UNLOCK_ERROR missing_tty_agent");
            return ExitCode::from(1);
        }
        for _ in 0..60 {
            if mapper_unlocked() {
                println!("UNLOCK_ALREADY_OPEN");
                return ExitCode::SUCCESS;
            }
            if count_asks() > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        let err = Command::new(TTY_AGENT_BIN).arg("--query").exec();
        eprintln!("UNLOCK_ERROR exec_tty_agent_failed ({err})");
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    let is_tty = nullg_login::linux_sys::stdin_is_tty();
    #[cfg(not(target_os = "linux"))]
    let is_tty = false;

    match classify_initrd_invocation(&args, is_tty) {
        InitrdAction::RunStatus => {
            #[cfg(target_os = "linux")]
            {
                linux_runtime::cmd_status()
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("UNLOCK_ERROR requires_linux_initramfs");
                ExitCode::from(1)
            }
        }
        InitrdAction::RunUnlockPipe => {
            #[cfg(target_os = "linux")]
            {
                linux_runtime::cmd_unlock_pipe()
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("UNLOCK_ERROR requires_linux_initramfs");
                ExitCode::from(1)
            }
        }
        InitrdAction::RunUnlockTty => {
            #[cfg(target_os = "linux")]
            {
                linux_runtime::cmd_unlock_tty()
            }
            #[cfg(not(target_os = "linux"))]
            {
                eprintln!("UNLOCK_ERROR requires_linux_initramfs");
                ExitCode::from(1)
            }
        }
        InitrdAction::Reject => {
            eprintln!("UNLOCK_ERROR disallowed_command (only status or unlock permitted)");
            ExitCode::from(1)
        }
    }
}
