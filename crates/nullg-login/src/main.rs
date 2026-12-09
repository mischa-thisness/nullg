//! CLI entrypoint for `nullg-login` (minimal `greetd` greeter & fail-closed
//! `ext_session_lock_v1` lockscreen).

#![forbid(unsafe_code)]

use nullg_login::oom::{
    check_oom_score_adj, parse_oom_score_adj, validate_embedded_templates,
    verify_current_process_oom_protection, TEMPLATE_GREETD_CONFIG, TEMPLATE_GREETD_SYSTEMD_DROPIN,
    TEMPLATE_LOCK_SERVICE, TEMPLATE_PAM_GREETD, TEMPLATE_SLEEP_GUARD_SERVICE,
};
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         nullg-login greeter [--cmd <session_cmd>] [--sock <greetd_sock>] [--user <username>] [--auto-single-user]\n  \
         nullg-login lock [--user <username>] [--require-oom-protect] [--allow-unprotected-oom] [--require-vt-lock] [--no-vt-lock]\n  \
         nullg-login sleep-guard [--timeout-secs <1..=15>] [--dbus-sock <path>] [--require-oom-protect] [--allow-unprotected-oom]\n  \
         nullg-login clear-cryptkey [--strict]\n  \
         nullg-login check-oom [--score <int>]\n  \
         nullg-login dump-templates"
    );
}

fn cmd_check_oom(args: &[String]) -> ExitCode {
    let mut score_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--score" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login: --score requires an integer");
                    return ExitCode::from(2);
                }
                score_override = Some(args[i + 1].clone());
                i += 2;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("nullg-login: unknown option for check-oom: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let res = if let Some(raw) = score_override {
        parse_oom_score_adj(&raw).and_then(|s| check_oom_score_adj(s).map(|()| s))
    } else {
        verify_current_process_oom_protection()
    };

    match res {
        Ok(score) => {
            println!("PASS: oom_score_adj={score} (<= -900 required)");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL: {err}");
            ExitCode::from(1)
        }
    }
}

fn cmd_dump_templates() -> ExitCode {
    if let Err(err) = validate_embedded_templates() {
        eprintln!("FAIL: template invariant check failed: {err}");
        return ExitCode::from(1);
    }
    println!("=== /etc/greetd/config.toml ===\n{TEMPLATE_GREETD_CONFIG}");
    println!("=== /etc/pam.d/greetd ===\n{TEMPLATE_PAM_GREETD}");
    println!("=== /etc/systemd/system/greetd.service.d/10-nullg.conf ===\n{TEMPLATE_GREETD_SYSTEMD_DROPIN}");
    println!("=== /etc/systemd/user/nullg-lock.service ===\n{TEMPLATE_LOCK_SERVICE}");
    println!("=== /etc/systemd/user/nullg-sleep-guard.service ===\n{TEMPLATE_SLEEP_GUARD_SERVICE}");
    ExitCode::SUCCESS
}

#[cfg(target_os = "linux")]
fn cmd_greeter(args: &[String]) -> ExitCode {
    use nullg_login::greetd::{
        discover_single_human_user_from_etc_passwd, run_greeter_once, GreeterConfig,
    };
    use nullg_login::linux_sys::{connect_greetd, TtyGreeterPrompt};

    let mut cfg = GreeterConfig::default();
    let mut sock_override: Option<String> = None;
    let mut auto_single_user = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cmd" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login: --cmd requires a command");
                    return ExitCode::from(2);
                }
                cfg.session_cmd = args[i + 1]
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                i += 2;
            }
            "--sock" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login: --sock requires a socket path");
                    return ExitCode::from(2);
                }
                sock_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--user" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login: --user requires a username");
                    return ExitCode::from(2);
                }
                cfg.default_username = Some(args[i + 1].clone());
                i += 2;
            }
            "--auto-single-user" => {
                auto_single_user = true;
                i += 1;
            }
            other => {
                eprintln!("nullg-login: unknown greeter option: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if auto_single_user && cfg.default_username.is_none() {
        cfg.default_username = discover_single_human_user_from_etc_passwd();
    }

    let mut prompt = TtyGreeterPrompt;
    println!("\nNullG v3.2 — pure-Wayland login ({})", cfg.session_cmd.join(" "));
    const MAX_ATTEMPTS: usize = 5;
    for attempt in 1..=MAX_ATTEMPTS {
        let mut client = match connect_greetd(sock_override.as_deref()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("nullg-login: {e}");
                return ExitCode::from(1);
            }
        };
        match run_greeter_once(&mut client, &mut prompt, &cfg) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(
                ref e @ (nullg_login::greetd::GreetdError::AuthFailed(_)
                | nullg_login::greetd::GreetdError::InvalidSessionConfig(_)),
            ) if attempt < MAX_ATTEMPTS => {
                eprintln!("nullg-login: {e}");
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            Err(e) => {
                eprintln!("nullg-login: {e}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::from(1)
}

#[cfg(not(target_os = "linux"))]
fn cmd_greeter(_args: &[String]) -> ExitCode {
    eprintln!("nullg-login: live greetd Unix-socket greeter requires Linux (run unit/integration tests on host)");
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
fn cmd_lock(args: &[String]) -> ExitCode {
    use nullg_login::auth::PamHelperAuthBackend;
    use nullg_login::linux_sys::{LinuxVtGuard, WaylandLockBackend};
    use nullg_login::lock_state::{BestEffortVtGuard, DisabledVtGuard, LockController};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum VtPolicy {
        BestEffort,
        Strict,
        Disabled,
    }

    let mut user = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default();
    let mut require_oom = true;
    let mut vt_policy = VtPolicy::BestEffort;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--user" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login: --user requires a username");
                    return ExitCode::from(2);
                }
                user = args[i + 1].clone();
                i += 2;
            }
            "--require-oom-protect" => {
                require_oom = true;
                i += 1;
            }
            "--allow-unprotected-oom" => {
                require_oom = false;
                i += 1;
            }
            "--require-vt-lock" => {
                vt_policy = VtPolicy::Strict;
                i += 1;
            }
            "--no-vt-lock" => {
                vt_policy = VtPolicy::Disabled;
                i += 1;
            }
            other => {
                eprintln!("nullg-login: unknown lock option: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if user.is_empty() {
        eprintln!("nullg-login: unable to determine username (pass --user <username>)");
        return ExitCode::from(2);
    }

    if require_oom {
        if let Err(err) = verify_current_process_oom_protection() {
            eprintln!("nullg-login lock: refusing unprotected start: {err}");
            return ExitCode::from(1);
        }
    }

    let backend = match WaylandLockBackend::connect_env() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nullg-login lock: {e}");
            return ExitCode::from(1);
        }
    };
    let auth = PamHelperAuthBackend::default();

    let result = match vt_policy {
        VtPolicy::Strict => {
            let vt = match LinuxVtGuard::open_default() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("nullg-login lock: fail-closed (VT guard unavailable): {e}");
                    return ExitCode::from(1);
                }
            };
            let mut ctrl = LockController::new(user, backend, vt, auth);
            ctrl.run_until_unlocked()
        }
        VtPolicy::BestEffort => {
            let vt = match LinuxVtGuard::open_default() {
                Ok(v) => BestEffortVtGuard::with_guard(v),
                Err(e) => BestEffortVtGuard::unavailable(e),
            };
            let mut ctrl = LockController::new(user, backend, vt, auth);
            ctrl.run_until_unlocked()
        }
        VtPolicy::Disabled => {
            let mut ctrl = LockController::new(user, backend, DisabledVtGuard::default(), auth);
            ctrl.run_until_unlocked()
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nullg-login lock: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_lock(_args: &[String]) -> ExitCode {
    eprintln!("nullg-login: live ext_session_lock_v1 lockscreen requires Linux (run unit/integration tests on host)");
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
fn cmd_clear_cryptkey(args: &[String]) -> ExitCode {
    use nullg_login::cryptkey::run_clear_cryptkey;
    use nullg_login::linux_sys::LinuxKeyringBackend;

    let mut strict = false;
    for arg in args {
        match arg.as_str() {
            "--strict" => strict = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("nullg-login: unknown option for clear-cryptkey: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let pam_type = std::env::var("PAM_TYPE").ok();
    let pam_user = std::env::var("PAM_USER").ok();
    let passwd_contents = match std::fs::read_to_string("/etc/passwd") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nullg-login clear-cryptkey: failed to read /etc/passwd: {e}");
            return if strict {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    let backend = LinuxKeyringBackend;
    match run_clear_cryptkey(
        pam_type.as_deref(),
        pam_user.as_deref(),
        &passwd_contents,
        &backend,
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nullg-login clear-cryptkey: {err}");
            if strict {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_clear_cryptkey(_args: &[String]) -> ExitCode {
    eprintln!("nullg-login: Linux kernel keyring clear-cryptkey requires Linux");
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
fn cmd_sleep_guard(args: &[String]) -> ExitCode {
    use nullg_login::linux_sys::LinuxDbusSleepGuardBackend;
    use nullg_login::sleep_guard::{SleepGuardController, DEFAULT_SLEEP_LOCK_TIMEOUT_SECS};

    let mut timeout_secs = DEFAULT_SLEEP_LOCK_TIMEOUT_SECS;
    let mut dbus_sock = "/run/dbus/system_bus_socket".to_owned();
    let mut require_oom = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--timeout-secs" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login sleep-guard: --timeout-secs requires an integer");
                    return ExitCode::from(2);
                }
                match args[i + 1].parse::<u32>() {
                    Ok(v) => timeout_secs = v,
                    Err(_) => {
                        eprintln!("nullg-login sleep-guard: invalid --timeout-secs value");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--dbus-sock" => {
                if i + 1 >= args.len() {
                    eprintln!("nullg-login sleep-guard: --dbus-sock requires a socket path");
                    return ExitCode::from(2);
                }
                dbus_sock = args[i + 1].clone();
                i += 2;
            }
            "--require-oom-protect" => {
                require_oom = true;
                i += 1;
            }
            "--allow-unprotected-oom" => {
                require_oom = false;
                i += 1;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("nullg-login sleep-guard: unknown option: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if require_oom {
        if let Err(err) = verify_current_process_oom_protection() {
            eprintln!("nullg-login sleep-guard: refusing unprotected start: {err}");
            return ExitCode::from(1);
        }
    }

    let backend = match LinuxDbusSleepGuardBackend::connect(&dbus_sock) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("nullg-login sleep-guard: {err}");
            return ExitCode::from(1);
        }
    };

    let mut ctrl = match SleepGuardController::new(backend, timeout_secs) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("nullg-login sleep-guard: {err}");
            return ExitCode::from(2);
        }
    };

    match ctrl.run_forever() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nullg-login sleep-guard: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn cmd_sleep_guard(_args: &[String]) -> ExitCode {
    eprintln!("nullg-login: systemd-logind sleep-guard requires Linux");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(subcmd) = args.first() else {
        print_usage();
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    match subcmd.as_str() {
        "greeter" => cmd_greeter(rest),
        "lock" => cmd_lock(rest),
        "sleep-guard" => cmd_sleep_guard(rest),
        "clear-cryptkey" => cmd_clear_cryptkey(rest),
        "check-oom" => cmd_check_oom(rest),
        "dump-templates" => cmd_dump_templates(),
        "-V" | "--version" => {
            println!("nullg-login {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("nullg-login: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}
