//! `nullg-opbroker` CLI entrypoint.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use nullg_opbroker::cli::{parse_args, usage_text, CliAction};
use nullg_opbroker::policy::load_allowlist_from_file;
use nullg_opbroker::secret::{check_no_ambient_op_env, load_token_from_file};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("nullg-opbroker: error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let action = parse_args(std::env::args().skip(1)).map_err(|e| e.to_string())?;
    let cfg = match action {
        CliAction::PrintHelp => {
            print!("{}", usage_text());
            return Ok(());
        }
        CliAction::PrintVersion => {
            println!("nullg-opbroker {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        CliAction::Run(cfg) => cfg,
    };

    // Fail closed if ambient OP_SERVICE_ACCOUNT_TOKEN or OP_SESSION_* exists in broker env.
    check_no_ambient_op_env().map_err(|e| e.to_string())?;

    // Load and validate token file (0600/0400 on Linux) into a zeroizing buffer.
    let token = load_token_from_file(&cfg.token_file).map_err(|e| e.to_string())?;

    // Load and strictly validate allowlist.toml (root-owned, non-world-writable on Linux).
    let allowlist =
        load_allowlist_from_file(&cfg.allowlist, cfg.allow_test_perms).map_err(|e| e.to_string())?;

    if cfg.validate_only {
        println!(
            "nullg-opbroker: configuration valid ({} allowlist rules, rate_limit={}/min burst={})",
            allowlist.rules.len(),
            allowlist.rate_limit.requests_per_minute,
            allowlist.rate_limit.burst
        );
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        use std::io;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        use std::time::Duration;

        use nullg_opbroker::broker::BrokerService;
        use nullg_opbroker::op_runner::OpCliFetcher;
        use nullg_opbroker::peer::read_self_namespaces;
        use nullg_opbroker::ratelimit::SystemClock;
        use nullg_opbroker::server::{bind_listener, serve_until};

        let listen_mode = cfg
            .listen_mode
            .as_ref()
            .ok_or_else(|| "missing --socket-activation or --socket".to_owned())?;

        let listener = bind_listener(listen_mode).map_err(|e| format!("listener setup failed: {e}"))?;
        let fetcher = OpCliFetcher::new(
            cfg.op_bin,
            Duration::from_millis(cfg.op_timeout_ms),
            cfg.max_response_bytes,
        );
        let broker_ns = read_self_namespaces();
        let service = BrokerService::new(
            allowlist,
            token,
            broker_ns,
            fetcher,
            SystemClock::new(),
            io::stderr(),
        )
        .map_err(|e| e.to_owned())?;

        let shutdown = Arc::new(AtomicBool::new(false));
        serve_until(listener, Arc::new(service), shutdown)
            .map_err(|e| format!("broker loop terminated: {e}"))?;
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (token, allowlist, cfg);
        Err("nullg-opbroker Unix socket daemon is only supported on Linux (run with --validate-only or `cargo test` on non-Linux hosts)".to_owned())
    }
}
