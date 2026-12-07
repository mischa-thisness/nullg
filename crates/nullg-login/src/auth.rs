//! Authentication backend abstraction for `nullg-login lock`.
//!
//! Password-only authentication (no Touch ID / biometric bypass in NullG v0).
//! On Linux, delegates verification to Linux-PAM's standard `unix_chkpwd`
//! helper over a private stdin pipe (never argv or environment variables) with
//! immediate buffer zeroization, requiring zero target `libpam.so` C headers
//! for `aarch64` cross-compilation.

use crate::secret::SecretString;
use core::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize;

/// Authentication error (never includes secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Empty or invalid username rejected before invoking backend.
    InvalidUsername,
    /// Password helper binary missing or failed to spawn.
    BackendUnavailable(String),
    /// I/O error communicating with the authentication helper.
    Io(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsername => f.write_str("invalid or empty username"),
            Self::BackendUnavailable(msg) => write!(f, "auth backend unavailable: {msg}"),
            Self::Io(msg) => write!(f, "auth backend I/O error: {msg}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Trait abstracting password verification for unit/integration testing and
/// Linux PAM execution.
pub trait AuthBackend {
    /// Verify `username` + `password`. Returns `Ok(true)` strictly when
    /// authenticated, `Ok(false)` on credential rejection, or `Err` on backend
    /// fault (all errors must fail closed!).
    fn verify_password(&self, username: &str, password: &SecretString) -> Result<bool, AuthError>;
}

/// Validate a POSIX username before passing it to any PAM/helper process.
pub fn validate_username(username: &str) -> Result<(), AuthError> {
    if username.is_empty() || username.len() > 64 {
        return Err(AuthError::InvalidUsername);
    }
    if username.starts_with('-') {
        return Err(AuthError::InvalidUsername);
    }
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(AuthError::InvalidUsername);
    }
    Ok(())
}

/// Linux PAM helper-backed password verifier (`/usr/bin/unix_chkpwd`).
#[derive(Debug, Clone)]
pub struct PamHelperAuthBackend {
    helper_path: PathBuf,
}

impl Default for PamHelperAuthBackend {
    fn default() -> Self {
        Self::new("/usr/bin/unix_chkpwd")
    }
}

impl PamHelperAuthBackend {
    /// Construct a verifier using the specified `unix_chkpwd`-compatible helper.
    #[must_use]
    pub fn new(helper_path: impl AsRef<Path>) -> Self {
        Self {
            helper_path: helper_path.as_ref().to_path_buf(),
        }
    }
}

impl AuthBackend for PamHelperAuthBackend {
    fn verify_password(&self, username: &str, password: &SecretString) -> Result<bool, AuthError> {
        validate_username(username)?;
        // Reject empty passwords unconditionally (nonull policy).
        if password.is_empty() {
            return Ok(false);
        }

        let mut child = Command::new(&self.helper_path)
            .arg(username)
            .arg("nonull")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                AuthError::BackendUnavailable(format!(
                    "{}: {}",
                    self.helper_path.display(),
                    e
                ))
            })?;

        // Write password + NUL terminator strictly over stdin pipe, then zeroize.
        let mut payload = Vec::with_capacity(password.len() + 1);
        payload.extend_from_slice(password.expose_secret().as_bytes());
        payload.push(0);

        let write_res = if let Some(mut stdin) = child.stdin.take() {
            let r = stdin.write_all(&payload);
            let _ = stdin.flush();
            drop(stdin);
            r
        } else {
            payload.zeroize();
            let _ = child.kill();
            let _ = child.wait();
            return Err(AuthError::Io("stdin pipe unavailable".to_owned()));
        };
        payload.zeroize();

        if let Err(e) = write_res {
            let _ = child.kill();
            let _ = child.wait();
            return Err(AuthError::Io(e.to_string()));
        }

        let status = child
            .wait()
            .map_err(|e| AuthError::Io(format!("wait failed: {e}")))?;

        Ok(status.success())
    }
}
