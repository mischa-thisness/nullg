//! CLI argument parser for `nullg-opbroker` matching `nullg-opbroker.service`.

use std::fmt;
use std::path::PathBuf;

use crate::op_runner::{DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_OP_BIN, DEFAULT_OP_TIMEOUT_MS};

/// Listener acquisition mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenMode {
    /// Systemd socket activation (`LISTEN_FDS` / `LISTEN_PID` -> fd 3).
    SocketActivation,
    /// Direct Unix socket binding at `path` (mode `0660`) for local/CI testing.
    DirectSocket(PathBuf),
}

/// Parsed CLI configuration for `nullg-opbroker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub listen_mode: Option<ListenMode>,
    pub token_file: PathBuf,
    pub allowlist: PathBuf,
    pub op_bin: PathBuf,
    pub op_timeout_ms: u64,
    pub max_response_bytes: usize,
    pub allow_test_perms: bool,
    pub validate_only: bool,
}

/// CLI parse result separating normal config from early exit actions (`--help`, `--version`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Run(CliConfig),
    PrintHelp,
    PrintVersion,
}

/// CLI parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError(pub String);

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

/// Returns usage text for `nullg-opbroker`.
pub fn usage_text() -> &'static str {
    "\
Usage: nullg-opbroker [OPTIONS]

Options:
  --socket-activation           Accept listening socket from systemd (LISTEN_FDS/LISTEN_PID -> fd 3)
  --socket <path>               Bind Unix socket directly at <path> (mode 0660) for local/CI testing
  --token-file <path>           Path to 0600/0400 1Password service-account token file (required)
  --allowlist <path>            Path to allowlist.toml policy file (required)
  --op-bin <path>               Path to 1Password CLI binary (default: /usr/local/bin/op)
  --op-timeout-ms <ms>          Timeout for `op read` subprocess in ms (default: 10000)
  --max-response-bytes <bytes>  Maximum secret payload size in bytes (default: 65536)
  --allow-test-perms            Relax root-ownership check on allowlist.toml for local/CI tests
  --validate-only               Validate environment, token file, and allowlist then exit
  -h, --help                    Show this help message
  -V, --version                 Show version
"
}

/// Parses CLI arguments (excluding `argv[0]`). Supports both `--flag value` and `--flag=value`.
pub fn parse_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut i = 0usize;

    let mut socket_activation = false;
    let mut socket_path: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut allowlist: Option<PathBuf> = None;
    let mut op_bin = PathBuf::from(DEFAULT_OP_BIN);
    let mut op_timeout_ms = DEFAULT_OP_TIMEOUT_MS;
    let mut max_response_bytes = DEFAULT_MAX_RESPONSE_BYTES;
    let mut allow_test_perms = false;
    let mut validate_only = false;

    while i < items.len() {
        let arg = &items[i];
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };

        let mut next_val = |flag_name: &str| -> Result<String, CliError> {
            if let Some(v) = inline_val {
                Ok(v.to_owned())
            } else {
                i += 1;
                items
                    .get(i)
                    .cloned()
                    .ok_or_else(|| CliError(format!("{flag_name} requires a value")))
            }
        };

        match flag {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--socket-activation" => {
                if inline_val.is_some() {
                    return Err(CliError("--socket-activation takes no value".to_owned()));
                }
                socket_activation = true;
            }
            "--socket" => {
                socket_path = Some(PathBuf::from(next_val("--socket")?));
            }
            "--token-file" => {
                token_file = Some(PathBuf::from(next_val("--token-file")?));
            }
            "--allowlist" => {
                allowlist = Some(PathBuf::from(next_val("--allowlist")?));
            }
            "--op-bin" => {
                op_bin = PathBuf::from(next_val("--op-bin")?);
            }
            "--op-timeout-ms" => {
                let raw = next_val("--op-timeout-ms")?;
                op_timeout_ms = raw
                    .parse::<u64>()
                    .map_err(|_| CliError(format!("invalid --op-timeout-ms value: {raw}")))?;
                if op_timeout_ms == 0 {
                    return Err(CliError("--op-timeout-ms must be >= 1".to_owned()));
                }
            }
            "--max-response-bytes" => {
                let raw = next_val("--max-response-bytes")?;
                max_response_bytes = raw
                    .parse::<usize>()
                    .map_err(|_| CliError(format!("invalid --max-response-bytes value: {raw}")))?;
                if max_response_bytes == 0 {
                    return Err(CliError("--max-response-bytes must be >= 1".to_owned()));
                }
            }
            "--allow-test-perms" => {
                if inline_val.is_some() {
                    return Err(CliError("--allow-test-perms takes no value".to_owned()));
                }
                allow_test_perms = true;
            }
            "--validate-only" => {
                if inline_val.is_some() {
                    return Err(CliError("--validate-only takes no value".to_owned()));
                }
                validate_only = true;
            }
            other => {
                return Err(CliError(format!("unknown argument: {other}")));
            }
        }
        i += 1;
    }

    let listen_mode = match (socket_activation, socket_path) {
        (true, Some(_)) => {
            return Err(CliError(
                "--socket-activation and --socket are mutually exclusive".to_owned(),
            ));
        }
        (true, None) => Some(ListenMode::SocketActivation),
        (false, Some(p)) => Some(ListenMode::DirectSocket(p)),
        (false, None) => {
            if validate_only {
                None
            } else {
                return Err(CliError(
                    "must specify either --socket-activation or --socket <path>".to_owned(),
                ));
            }
        }
    };

    let token_file = token_file.ok_or_else(|| CliError("--token-file is required".to_owned()))?;
    let allowlist = allowlist.ok_or_else(|| CliError("--allowlist is required".to_owned()))?;

    Ok(CliAction::Run(CliConfig {
        listen_mode,
        token_file,
        allowlist,
        op_bin,
        op_timeout_ms,
        max_response_bytes,
        allow_test_perms,
        validate_only,
    }))
}
