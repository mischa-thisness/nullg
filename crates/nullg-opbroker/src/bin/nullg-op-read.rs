//! Minimal `#![forbid(unsafe_code)]` Unix-socket client for `nullg-opbroker`.
//!
//! Designed to be installed at `/usr/bin/nullg-op-read` (`2755 root:nullg-opbroker`),
//! allowing allowlisted unconfined UID 1000 workflows to read explicit `op://` references
//! through `_opbroker` without ambient `OP_SERVICE_ACCOUNT_TOKEN` exposure, while
//! failing closed under `NoNewPrivs=1` / Landlock / `bwrap` inside `nullg-confinement`.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use nullg_opbroker::client::{
    client_usage_text, fetch_over_unix_socket, parse_client_args, ClientCliAction, ClientError,
};

fn main() -> ExitCode {
    let action = match parse_client_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("nullg-op-read: {e}");
            eprintln!("{}", client_usage_text().trim_end());
            return ExitCode::from(2);
        }
    };

    let cfg = match action {
        ClientCliAction::PrintHelp => {
            print!("{}", client_usage_text());
            return ExitCode::SUCCESS;
        }
        ClientCliAction::PrintVersion => {
            println!("nullg-op-read {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ClientCliAction::Run(cfg) => cfg,
    };

    let timeout = Duration::from_millis(cfg.timeout_ms);
    let secret = match fetch_over_unix_socket(&cfg.socket, &cfg.secret_ref, timeout) {
        Ok(s) => s,
        Err(ClientError::BrokerDenied { code, message }) => {
            if message.is_empty() {
                eprintln!("ERR {code}");
            } else {
                eprintln!("ERR {code} {message}");
            }
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("nullg-op-read: {e}");
            return ExitCode::from(1);
        }
    };

    if cfg.check_only {
        let len = secret.len();
        // Explicitly drop & zeroize secret payload before emitting status line.
        drop(secret);
        println!("OK ({len} bytes fetched from 1Password via _opbroker)");
        return ExitCode::SUCCESS;
    }

    let write_res = {
        let mut out = std::io::stdout().lock();
        out.write_all(secret.as_bytes()).and_then(|()| out.flush())
    };
    // Explicitly drop & zeroize secret payload immediately after stdout write.
    drop(secret);

    if let Err(e) = write_res {
        eprintln!("nullg-op-read: stdout write failed: {e}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
