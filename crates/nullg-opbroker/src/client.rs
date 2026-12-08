//! `#![forbid(unsafe_code)]` wire-protocol client and CLI parser for `nullg-op-read`.
//!
//! Connects to `nullg-opbroker`'s Unix domain socket (`/run/nullg-opbroker/broker.sock`),
//! sends a single bounded `READ <op://...>\n` request, parses the `OK <len>\n<bytes>`
//! or `ERR <code> <msg>\n` wire response, and stores secret bytes strictly inside a
//! `zeroize::Zeroizing` buffer (`SecretBytes`).

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::broker::MAX_REQUEST_BYTES;
use crate::secret::SecretBytes;

/// Default Unix domain socket path for `nullg-opbroker`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/nullg-opbroker/broker.sock";

/// Default I/O timeout in milliseconds (matches `op` network RTT headroom).
pub const DEFAULT_CLIENT_TIMEOUT_MS: u64 = 15_000;

/// Maximum secret payload length accepted from the broker (64 KiB).
pub const MAX_CLIENT_PAYLOAD_BYTES: usize = 65_536;

/// Maximum response header line length in bytes (`OK <len>\n` or `ERR <code> <msg>\n`).
pub const MAX_CLIENT_HEADER_BYTES: usize = 512;

/// Parsed CLI configuration for `nullg-op-read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub socket: PathBuf,
    pub timeout_ms: u64,
    pub check_only: bool,
    pub secret_ref: String,
}

/// CLI parse result separating normal execution from early exit flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCliAction {
    Run(ClientConfig),
    PrintHelp,
    PrintVersion,
}

/// Errors produced by `nullg-op-read` CLI parsing or wire exchange.
///
/// None of these variants ever store or format secret payload bytes.
#[derive(Debug)]
pub enum ClientError {
    InvalidArgs(String),
    InvalidRef(&'static str),
    Connect(io::Error),
    Io(io::Error),
    Timeout,
    BrokerDenied { code: String, message: String },
    MalformedHeader,
    OversizedPayload { declared: usize, max: usize },
    TruncatedPayload { expected: usize, actual: usize },
    UnsupportedPlatform,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(msg) => write!(f, "invalid arguments: {msg}"),
            Self::InvalidRef(reason) => write!(f, "invalid secret reference: {reason}"),
            Self::Connect(e) => write!(f, "failed to connect to _opbroker socket: {e}"),
            Self::Io(e) => write!(f, "socket I/O failed: {e}"),
            Self::Timeout => write!(f, "timed out waiting for _opbroker response"),
            Self::BrokerDenied { code, message } => {
                if message.is_empty() {
                    write!(f, "ERR {code}")
                } else {
                    write!(f, "ERR {code} {message}")
                }
            }
            Self::MalformedHeader => {
                write!(f, "malformed or unterminated response header from _opbroker")
            }
            Self::OversizedPayload { declared, max } => write!(
                f,
                "broker declared oversized payload ({declared} bytes > limit {max} bytes)"
            ),
            Self::TruncatedPayload { expected, actual } => write!(
                f,
                "truncated secret payload from _opbroker (received {actual} of {expected} bytes)"
            ),
            Self::UnsupportedPlatform => {
                write!(f, "Unix domain socket transport is only supported on Unix/Linux")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Usage text for `nullg-op-read`.
pub fn client_usage_text() -> &'static str {
    "\
Usage: nullg-op-read [OPTIONS] <op://vault/item/field>

Options:
  --check                Verify broker access and print byte count only (never prints secret)
  --socket <path>        Broker Unix socket path (default: /run/nullg-opbroker/broker.sock)
  --timeout-ms <ms>      Socket read/write timeout in milliseconds (default: 15000)
  -h, --help             Show this help message
  -V, --version          Show version
"
}

/// Parses CLI arguments for `nullg-op-read` (excluding `argv[0]`).
pub fn parse_client_args<I, S>(args: I) -> Result<ClientCliAction, ClientError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let mut i = 0usize;

    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut timeout_ms = DEFAULT_CLIENT_TIMEOUT_MS;
    let mut check_only = false;
    let mut secret_ref: Option<String> = None;
    let mut positional_only = false;

    while i < items.len() {
        let arg = &items[i];
        if !positional_only && arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }

        if !positional_only && arg.starts_with('-') {
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                _ => (arg.as_str(), None),
            };

            let mut next_val = |flag_name: &str| -> Result<String, ClientError> {
                if let Some(v) = inline_val {
                    Ok(v.to_owned())
                } else {
                    i += 1;
                    items
                        .get(i)
                        .cloned()
                        .ok_or_else(|| {
                            ClientError::InvalidArgs(format!("{flag_name} requires a value"))
                        })
                }
            };

            match flag {
                "-h" | "--help" => return Ok(ClientCliAction::PrintHelp),
                "-V" | "--version" => return Ok(ClientCliAction::PrintVersion),
                "--check" => {
                    if inline_val.is_some() {
                        return Err(ClientError::InvalidArgs(
                            "--check takes no value".to_owned(),
                        ));
                    }
                    check_only = true;
                }
                "--socket" => {
                    let val = next_val("--socket")?;
                    if val.is_empty() {
                        return Err(ClientError::InvalidArgs(
                            "--socket must not be empty".to_owned(),
                        ));
                    }
                    socket = PathBuf::from(val);
                }
                "--timeout-ms" => {
                    let raw = next_val("--timeout-ms")?;
                    timeout_ms = raw.parse::<u64>().map_err(|_| {
                        ClientError::InvalidArgs(format!("invalid --timeout-ms value: {raw}"))
                    })?;
                    if timeout_ms == 0 {
                        return Err(ClientError::InvalidArgs(
                            "--timeout-ms must be >= 1".to_owned(),
                        ));
                    }
                }
                other => {
                    return Err(ClientError::InvalidArgs(format!(
                        "unknown option: {other}"
                    )));
                }
            }
        } else {
            if secret_ref.is_some() {
                return Err(ClientError::InvalidArgs(
                    "expected exactly one secret reference argument".to_owned(),
                ));
            }
            secret_ref = Some(arg.clone());
        }
        i += 1;
    }

    let secret_ref = secret_ref.ok_or_else(|| {
        ClientError::InvalidArgs("missing required <op://vault/item/field> argument".to_owned())
    })?;

    Ok(ClientCliAction::Run(ClientConfig {
        socket,
        timeout_ms,
        check_only,
        secret_ref,
    }))
}

/// Validates a candidate wire request reference against control characters and framing bounds.
pub fn validate_wire_request_ref(secret_ref: &str) -> Result<(), ClientError> {
    if secret_ref.is_empty() {
        return Err(ClientError::InvalidRef("secret reference must not be empty"));
    }
    if secret_ref
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
    {
        return Err(ClientError::InvalidRef(
            "secret reference contains forbidden control characters or newlines",
        ));
    }
    // `READ <ref>\n` must fit within the broker's MAX_REQUEST_BYTES.
    let wire_len = 5usize.saturating_add(secret_ref.len()).saturating_add(1);
    if wire_len > MAX_REQUEST_BYTES {
        return Err(ClientError::InvalidRef(
            "secret reference exceeds wire request length limit",
        ));
    }
    Ok(())
}

fn map_io_err(err: io::Error) -> ClientError {
    match err.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ClientError::Timeout,
        _ => ClientError::Io(err),
    }
}

/// Executes one framed `READ <ref>\n` wire exchange over an arbitrary `Read + Write` stream.
///
/// The returned `SecretBytes` (and any partial payload buffer on truncation/timeout) is backed
/// by `zeroize::Zeroizing<Vec<u8>>` so secret bytes are wiped immediately on drop.
pub fn exchange_wire<S: Read + Write>(
    stream: &mut S,
    secret_ref: &str,
) -> Result<SecretBytes, ClientError> {
    validate_wire_request_ref(secret_ref)?;

    let request = format!("READ {secret_ref}\n");
    stream.write_all(request.as_bytes()).map_err(map_io_err)?;
    stream.flush().map_err(map_io_err)?;

    let mut reader = BufReader::new(stream);
    let mut header_buf = Zeroizing::new(Vec::with_capacity(64));
    let n = (&mut reader)
        .take((MAX_CLIENT_HEADER_BYTES as u64) + 1)
        .read_until(b'\n', &mut header_buf)
        .map_err(map_io_err)?;

    if n == 0 || header_buf.len() > MAX_CLIENT_HEADER_BYTES || !header_buf.ends_with(b"\n") {
        return Err(ClientError::MalformedHeader);
    }

    let header_str = std::str::from_utf8(&header_buf).map_err(|_| ClientError::MalformedHeader)?;
    let trimmed = header_str.trim_end_matches(['\r', '\n']);

    if let Some(len_str) = trimmed.strip_prefix("OK ") {
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ClientError::MalformedHeader);
        }
        let declared: usize = len_str.parse().map_err(|_| ClientError::MalformedHeader)?;
        if declared > MAX_CLIENT_PAYLOAD_BYTES {
            return Err(ClientError::OversizedPayload {
                declared,
                max: MAX_CLIENT_PAYLOAD_BYTES,
            });
        }

        let mut payload = Zeroizing::new(vec![0u8; declared]);
        let mut received = 0usize;
        while received < declared {
            match reader.read(&mut payload[received..]) {
                Ok(0) => {
                    return Err(ClientError::TruncatedPayload {
                        expected: declared,
                        actual: received,
                    });
                }
                Ok(chunk) => received += chunk,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io_err(e)),
            }
        }
        Ok(SecretBytes::from_zeroizing(payload))
    } else if let Some(rest) = trimmed.strip_prefix("ERR ") {
        let (code, message) = match rest.split_once(' ') {
            Some((c, m)) => (c, m),
            None => (rest, ""),
        };
        if code.is_empty() {
            return Err(ClientError::MalformedHeader);
        }
        Err(ClientError::BrokerDenied {
            code: code.to_owned(),
            message: message.to_owned(),
        })
    } else {
        Err(ClientError::MalformedHeader)
    }
}

/// Fetches a secret from `nullg-opbroker` over a Unix domain stream socket with bounded timeouts.
#[cfg(unix)]
pub fn fetch_over_unix_socket(
    socket_path: &std::path::Path,
    secret_ref: &str,
    timeout: Duration,
) -> Result<SecretBytes, ClientError> {
    use std::os::unix::net::UnixStream;

    validate_wire_request_ref(secret_ref)?;
    let mut stream = UnixStream::connect(socket_path).map_err(ClientError::Connect)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    exchange_wire(&mut stream, secret_ref)
}

#[cfg(not(unix))]
pub fn fetch_over_unix_socket(
    _socket_path: &std::path::Path,
    _secret_ref: &str,
    _timeout: Duration,
) -> Result<SecretBytes, ClientError> {
    Err(ClientError::UnsupportedPlatform)
}
