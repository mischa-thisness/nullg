#![forbid(unsafe_code)]

use nullg_bar::config::BarConfig;
use std::path::PathBuf;

fn print_usage() {
    eprintln!("nullg-bar — NullG v3.2 pure-Rust adaptable Wayland top Action Bar");
    eprintln!("Usage:");
    eprintln!("  nullg-bar [--config <path>] [--require-oom-protect]");
    eprintln!("  nullg-bar --check-config [<path>]");
    eprintln!("  nullg-bar --version");
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path: Option<PathBuf> = None;
    let mut require_oom = false;
    let mut check_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return std::process::ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("nullg-bar {}", env!("CARGO_PKG_VERSION"));
                return std::process::ExitCode::SUCCESS;
            }
            "--require-oom-protect" => {
                require_oom = true;
            }
            "--config" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("nullg-bar: --config requires a path");
                    return std::process::ExitCode::FAILURE;
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            "--check-config" => {
                check_only = true;
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    config_path = Some(PathBuf::from(&args[i]));
                }
            }
            other => {
                eprintln!("nullg-bar: unknown argument '{other}'");
                print_usage();
                return std::process::ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    if check_only {
        let (cfg, resolved) = BarConfig::load_with_fallback(config_path.as_ref());
        println!(
            "OK: height={} notch_width={} left={:?} right={:?} source={:?}",
            cfg.height, cfg.notch_width, cfg.left_widgets, cfg.right_widgets, resolved
        );
        return std::process::ExitCode::SUCCESS;
    }

    #[cfg(target_os = "linux")]
    {
        if require_oom {
            if let Err(err) = nullg_bar::oom::check_self_oom_protection() {
                eprintln!("nullg-bar: {err}");
                return std::process::ExitCode::FAILURE;
            }
        }
        match nullg_bar::linux_sys::run_bar(config_path) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("nullg-bar: fatal error: {err}");
                std::process::ExitCode::FAILURE
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config_path, require_oom);
        eprintln!("nullg-bar Wayland runtime is Linux-only (use --check-config on host)");
        std::process::ExitCode::FAILURE
    }
}
