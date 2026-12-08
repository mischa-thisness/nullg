//! `greetd` JSON IPC protocol client and password-only greeter flow.
//!
//! Wire format per `greetd-ipc`:
//! - 4-byte native-endian unsigned length prefix (`u32::to_ne_bytes`)
//! - UTF-8 JSON payload of exact byte length `len`
//!
//! Hardened against oversized/malformed frames (strict `MAX_IPC_FRAME_BYTES`),
//! zeroizes serialized password frames immediately after transmission, never
//! echoes secrets, and starts pure-Wayland `niri-session` under `graphical.target`
//! so `pam_oo7.so` unlocks `oo7-daemon` automatically at login.

use crate::auth::validate_username;
use crate::secret::SecretString;
use auth_policy_core::{
    selected_unique_index, single_user_fold_init, step_single_user_fold, PasswdCandidate,
};
use core::fmt;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use zeroize::Zeroize;

/// Maximum permitted `greetd` IPC frame size (64 KiB). Any frame exceeding
/// this limit fails closed immediately without allocating unbounded memory.
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Maximum authentication challenge rounds per login attempt to prevent
/// infinite PAM/server loops.
pub const MAX_AUTH_ROUNDS: usize = 16;

/// Default Wayland compositor command launched by `nullg-login greeter`.
pub const DEFAULT_SESSION_CMD: &str = "niri-session";

/// `greetd` IPC request message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    CreateSession {
        username: String,
    },
    PostAuthMessageResponse {
        #[serde(skip_serializing_if = "Option::is_none")]
        response: Option<String>,
    },
    StartSession {
        cmd: Vec<String>,
        env: Vec<String>,
    },
    CancelSession,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CreateSession { username } => f
                .debug_struct("CreateSession")
                .field("username", username)
                .finish(),
            Self::PostAuthMessageResponse { response } => f
                .debug_struct("PostAuthMessageResponse")
                .field("response", &response.as_ref().map(|_| "<redacted>"))
                .finish(),
            Self::StartSession { cmd, env } => f
                .debug_struct("StartSession")
                .field("cmd", cmd)
                .field("env", env)
                .finish(),
            Self::CancelSession => f.write_str("CancelSession"),
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if let Self::PostAuthMessageResponse {
            response: Some(ref mut s),
        } = self
        {
            s.zeroize();
        }
    }
}

/// `greetd` authentication prompt kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMessageType {
    Visible,
    Secret,
    Info,
    Error,
}

/// `greetd` error category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorType {
    AuthError,
    Error,
}

/// `greetd` IPC response message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Success,
    Error {
        error_type: ErrorType,
        description: String,
    },
    AuthMessage {
        auth_message_type: AuthMessageType,
        auth_message: String,
    },
}

/// Errors returned by the `greetd` IPC client or greeter state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreetdError {
    /// Missing `GREETD_SOCK` environment variable or socket path.
    MissingSocketEnv,
    /// Underlying transport I/O error.
    Io(String),
    /// Frame length was zero or exceeded `MAX_IPC_FRAME_BYTES`.
    FrameTooLarge { len: usize, max: usize },
    /// Frame length was zero.
    EmptyFrame,
    /// Invalid UTF-8 or JSON payload.
    Codec(String),
    /// Invalid session parameters (empty username or command).
    InvalidSessionConfig(String),
    /// Authentication rejected by PAM/`greetd`.
    AuthFailed(String),
    /// Generic `greetd` server error.
    ServerError(String),
    /// Exceeded `MAX_AUTH_ROUNDS` challenge exchanges.
    TooManyAuthRounds,
}

impl fmt::Display for GreetdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSocketEnv => f.write_str("GREETD_SOCK is not set"),
            Self::Io(msg) => write!(f, "greetd IPC I/O error: {msg}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "greetd IPC frame size {len} exceeds limit {max}")
            }
            Self::EmptyFrame => f.write_str("greetd IPC frame length is 0"),
            Self::Codec(msg) => write!(f, "greetd IPC codec error: {msg}"),
            Self::InvalidSessionConfig(msg) => write!(f, "invalid greeter session config: {msg}"),
            Self::AuthFailed(msg) => write!(f, "authentication failed: {msg}"),
            Self::ServerError(msg) => write!(f, "greetd server error: {msg}"),
            Self::TooManyAuthRounds => write!(f, "exceeded maximum PAM challenge rounds"),
        }
    }
}

impl std::error::Error for GreetdError {}

/// Encode a single length-prefixed `greetd` IPC frame (`u32::to_ne_bytes` + JSON).
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, GreetdError> {
    let mut json = serde_json::to_vec(msg).map_err(|e| GreetdError::Codec(e.to_string()))?;
    if json.is_empty() {
        return Err(GreetdError::EmptyFrame);
    }
    if json.len() > MAX_IPC_FRAME_BYTES {
        let len = json.len();
        json.zeroize();
        return Err(GreetdError::FrameTooLarge {
            len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(json.len()).map_err(|_| GreetdError::FrameTooLarge {
        len: json.len(),
        max: MAX_IPC_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len_u32.to_ne_bytes());
    out.extend_from_slice(&json);
    json.zeroize();
    Ok(out)
}

/// Write a `Request` frame over any `Write` stream and zeroize the serialized
/// wire buffer immediately after flushing.
pub fn write_request<W: Write>(writer: &mut W, req: &Request) -> Result<(), GreetdError> {
    let mut frame = encode_frame(req)?;
    let res = writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| GreetdError::Io(e.to_string()));
    frame.zeroize();
    res
}

/// Read a length-prefixed JSON `Response` frame from any `Read` stream, failing
/// closed on zero-length, oversized, truncated, or malformed frames.
pub fn read_response<R: Read>(reader: &mut R) -> Result<Response, GreetdError> {
    read_framed_json(reader)
}

/// Generic bounded length-prefixed JSON frame reader (also useful for testing
/// server-side `Request` decoding).
pub fn read_framed_json<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, GreetdError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| GreetdError::Io(e.to_string()))?;
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Err(GreetdError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(GreetdError::FrameTooLarge {
            len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| GreetdError::Io(e.to_string()))?;
    let parsed =
        serde_json::from_slice::<T>(&payload).map_err(|e| GreetdError::Codec(e.to_string()));
    payload.zeroize();
    parsed
}

/// Stateful `greetd` IPC client over an arbitrary duplex stream (e.g.
/// `UnixStream` on Linux or an in-memory mock transport in unit tests).
pub struct GreetdClient<S> {
    stream: S,
}

impl<S: Read + Write> GreetdClient<S> {
    /// Wrap an already-connected transport stream.
    #[must_use]
    pub fn new(stream: S) -> Self {
        Self { stream }
    }

    /// Send a request and await the single correlated response.
    pub fn roundtrip(&mut self, req: &Request) -> Result<Response, GreetdError> {
        write_request(&mut self.stream, req)?;
        read_response(&mut self.stream)
    }

    /// Best-effort `CancelSession` cleanup after an error or denied login.
    pub fn cancel_session(&mut self) -> Result<Response, GreetdError> {
        self.roundtrip(&Request::CancelSession)
    }

    /// Consume the client and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Return the canonical pure-Wayland environment variables for launching
/// `niri-session` under `graphical.target` with `pam_oo7.so` (strictly ZERO
/// `DISPLAY` / XWayland variables).
#[must_use]
pub fn default_wayland_session_env() -> Vec<String> {
    vec![
        "XDG_SESSION_TYPE=wayland".to_owned(),
        "XDG_CURRENT_DESKTOP=niri".to_owned(),
        "XDG_SESSION_DESKTOP=niri".to_owned(),
        "MOZ_ENABLE_WAYLAND=1".to_owned(),
        "ELECTRON_OZONE_PLATFORM_HINT=wayland".to_owned(),
        "OZONE_PLATFORM=wayland".to_owned(),
    ]
}

/// Parse `/etc/passwd` content and return the sole regular human login account
/// (`1000 <= uid < 60000`, interactive shell not ending in `/nologin` or `/false`,
/// valid POSIX username, not `greeter`).
///
/// Cardinality and fail-closed uniqueness are decided by the Lean-4-verified
/// `auth_policy_core::step_single_user_fold` state machine: returns `None` when
/// zero or multiple eligible human users exist so multi-user systems always
/// prompt interactively.
#[must_use]
pub fn discover_single_human_user(passwd_contents: &str) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let mut fold = single_user_fold_init();

    for raw_line in passwd_contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(_pw) = fields.next() else {
            continue;
        };
        let Some(uid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let _gid = fields.next();
        let _gecos = fields.next();
        let _home = fields.next();
        let shell = fields.next().unwrap_or("").trim();

        let has_interactive_shell = !shell.is_empty()
            && !shell.ends_with("/nologin")
            && !shell.ends_with("/false")
            && shell != "nologin"
            && shell != "false";
        let valid_username = validate_username(name).is_ok();
        let is_greeter = name == "greeter";

        let idx = u32::try_from(names.len()).ok()?;
        names.push(name.to_owned());

        let cand = PasswdCandidate {
            uid,
            has_interactive_shell,
            valid_username,
            is_greeter,
        };
        fold = step_single_user_fold(fold, idx, &cand);
    }

    selected_unique_index(&fold).and_then(|idx| names.get(idx as usize).cloned())
}

/// Read `/etc/passwd` and resolve the sole human login user if exactly one exists.
#[must_use]
pub fn discover_single_human_user_from_etc_passwd() -> Option<String> {
    let contents = std::fs::read_to_string("/etc/passwd").ok()?;
    discover_single_human_user(&contents)
}

/// Interactive UI abstraction for the `greetd` greeter flow (implemented by the
/// TTY no-echo terminal frontend on Linux and by deterministic mocks in tests).
pub trait GreeterPrompt {
    /// Prompt for a visible input string (e.g. username or visible PAM prompt).
    fn prompt_visible(&mut self, prompt: &str) -> Result<String, GreetdError>;

    /// Prompt for a secret string with echo strictly disabled.
    fn prompt_secret(&mut self, prompt: &str) -> Result<SecretString, GreetdError>;

    /// Show an informational PAM message to the user.
    fn show_info(&mut self, msg: &str);

    /// Show an error message to the user.
    fn show_error(&mut self, msg: &str);
}

/// Configuration for a greeter login run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GreeterConfig {
    /// Optional pre-filled username; if `None`, prompts interactively.
    pub default_username: Option<String>,
    /// Session command argv to launch after authentication succeeds.
    pub session_cmd: Vec<String>,
    /// Environment variables passed to `StartSession`.
    pub session_env: Vec<String>,
}

impl Default for GreeterConfig {
    fn default() -> Self {
        Self {
            default_username: None,
            session_cmd: vec![DEFAULT_SESSION_CMD.to_owned()],
            session_env: default_wayland_session_env(),
        }
    }
}

/// Execute a single password-only `greetd` login transaction:
/// 1. Validate username & session config (rejects `DISPLAY=` XWayland leaks).
/// 2. `CreateSession` -> loop over PAM `AuthMessage` challenges (zero-echo
///    `Secret` prompts, zeroizing buffers immediately after send).
/// 3. On `Success`, call `StartSession` launching `niri-session` (with
///    `pam_oo7.so` having unlocked `oo7-daemon` during PAM auth/session setup).
/// 4. On ANY failure after `CreateSession`, issue `CancelSession` before
///    returning the error so no stale PAM session lingers.
pub fn run_greeter_once<S: Read + Write, P: GreeterPrompt>(
    client: &mut GreetdClient<S>,
    prompt: &mut P,
    config: &GreeterConfig,
) -> Result<(), GreetdError> {
    if config.session_cmd.is_empty() || config.session_cmd[0].trim().is_empty() {
        return Err(GreetdError::InvalidSessionConfig(
            "session_cmd must not be empty".to_owned(),
        ));
    }
    if config
        .session_env
        .iter()
        .any(|kv| kv.starts_with("DISPLAY="))
    {
        return Err(GreetdError::InvalidSessionConfig(
            "XWayland DISPLAY variable is forbidden in NullG pure-Wayland sessions".to_owned(),
        ));
    }

    let username = match &config.default_username {
        Some(u) => u.clone(),
        None => prompt.prompt_visible("nullg login: ")?,
    };
    let username = username.trim().to_owned();
    validate_username(&username)
        .map_err(|_| GreetdError::InvalidSessionConfig("invalid username".to_owned()))?;

    let mut resp = client.roundtrip(&Request::CreateSession { username })?;

    for _round in 0..MAX_AUTH_ROUNDS {
        match resp {
            Response::Success => {
                let start_res = client.roundtrip(&Request::StartSession {
                    cmd: config.session_cmd.clone(),
                    env: config.session_env.clone(),
                });
                match start_res {
                    Ok(Response::Success) => return Ok(()),
                    Ok(Response::Error {
                        error_type,
                        description,
                    }) => {
                        let _ = client.cancel_session();
                        return Err(match error_type {
                            ErrorType::AuthError => GreetdError::AuthFailed(description),
                            ErrorType::Error => GreetdError::ServerError(description),
                        });
                    }
                    Ok(Response::AuthMessage { .. }) => {
                        let _ = client.cancel_session();
                        return Err(GreetdError::ServerError(
                            "unexpected auth_message after start_session".to_owned(),
                        ));
                    }
                    Err(e) => {
                        let _ = client.cancel_session();
                        return Err(e);
                    }
                }
            }
            Response::AuthMessage {
                auth_message_type,
                auth_message,
            } => {
                let next_req = match auth_message_type {
                    AuthMessageType::Secret => {
                        let secret = match prompt.prompt_secret(&auth_message) {
                            Ok(s) => s,
                            Err(e) => {
                                let _ = client.cancel_session();
                                return Err(e);
                            }
                        };
                        Request::PostAuthMessageResponse {
                            response: Some(secret.expose_secret().to_owned()),
                        }
                    }
                    AuthMessageType::Visible => {
                        let answer = match prompt.prompt_visible(&auth_message) {
                            Ok(a) => a,
                            Err(e) => {
                                let _ = client.cancel_session();
                                return Err(e);
                            }
                        };
                        Request::PostAuthMessageResponse {
                            response: Some(answer),
                        }
                    }
                    AuthMessageType::Info => {
                        prompt.show_info(&auth_message);
                        Request::PostAuthMessageResponse { response: None }
                    }
                    AuthMessageType::Error => {
                        prompt.show_error(&auth_message);
                        Request::PostAuthMessageResponse { response: None }
                    }
                };
                match client.roundtrip(&next_req) {
                    Ok(next) => resp = next,
                    Err(e) => {
                        let _ = client.cancel_session();
                        return Err(e);
                    }
                }
            }
            Response::Error {
                error_type,
                description,
            } => {
                prompt.show_error(&description);
                let _ = client.cancel_session();
                return Err(match error_type {
                    ErrorType::AuthError => GreetdError::AuthFailed(description),
                    ErrorType::Error => GreetdError::ServerError(description),
                });
            }
        }
    }

    let _ = client.cancel_session();
    Err(GreetdError::TooManyAuthRounds)
}
