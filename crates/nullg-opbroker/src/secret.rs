//! Zeroizing secret buffers, ambient environment guards, and strict token-file loading.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// Maximum permitted size (16 KiB) for the 1Password service-account token file.
pub const MAX_TOKEN_FILE_BYTES: u64 = 16 * 1024;

/// Errors returned while validating the broker's environment or loading the service token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretLoadError {
    /// `OP_SERVICE_ACCOUNT_TOKEN` or `OP_SESSION_*` was found in the broker's ambient environment.
    AmbientOpEnvPresent(String),
    /// Token path failed metadata or I/O inspection (message contains no secret data).
    Io(String),
    /// Token path is a symlink or not a regular file.
    NotRegularFile,
    /// Token file permissions on Unix are unsafe (must be 0600 or 0400 with zero group/other bits).
    InsecurePermissions { mode: u32 },
    /// Token file exceeds `MAX_TOKEN_FILE_BYTES`.
    FileTooLarge { size: u64 },
    /// Token file is not valid UTF-8, is empty, or contains forbidden control characters.
    InvalidTokenContent(&'static str),
}

impl fmt::Display for SecretLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AmbientOpEnvPresent(var) => write!(
                f,
                "refusing to run with ambient 1Password environment variable set: {var}"
            ),
            Self::Io(msg) => write!(f, "failed to read token file: {msg}"),
            Self::NotRegularFile => {
                write!(f, "token file must be a regular non-symlink file")
            }
            Self::InsecurePermissions { mode } => write!(
                f,
                "token file has insecure mode 0o{mode:04o}; expected 0o0600 or 0o0400 with zero group/other bits"
            ),
            Self::FileTooLarge { size } => write!(
                f,
                "token file size ({size} bytes) exceeds limit ({MAX_TOKEN_FILE_BYTES} bytes)"
            ),
            Self::InvalidTokenContent(reason) => {
                write!(f, "invalid token file content: {reason}")
            }
        }
    }
}

impl std::error::Error for SecretLoadError {}

/// A UTF-8 secret token buffer that is zeroized on drop and never prints its contents.
pub struct SecretString {
    inner: Zeroizing<String>,
}

impl SecretString {
    /// Creates a new `SecretString`, validating that it is non-empty and free of control bytes.
    pub fn new(raw: String) -> Result<Self, SecretLoadError> {
        let mut buf = Zeroizing::new(raw);
        // Trim only trailing CR/LF line endings in-place to avoid allocating unzeroized copies.
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        if buf.is_empty() {
            return Err(SecretLoadError::InvalidTokenContent("token is empty"));
        }
        if buf
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f)
        {
            return Err(SecretLoadError::InvalidTokenContent(
                "token contains control characters or embedded newlines",
            ));
        }
        Ok(Self { inner: buf })
    }

    /// Exposes the raw token strictly for passing into the short-lived `op` child environment
    /// or redaction checks. Call sites MUST never log or return this slice.
    #[inline]
    pub fn expose_secret(&self) -> &str {
        self.inner.as_str()
    }

    /// Length of the secret in bytes (safe to inspect without exposing contents).
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Always false for constructed `SecretString` values.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// A binary secret payload returned by `op read`, zeroized on drop and redacted in `Debug`.
pub struct SecretBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretBytes {
    /// Wraps raw secret bytes inside a zeroizing buffer.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    /// Exposes the secret bytes strictly for writing to an authorized client Unix socket.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Length of the secret payload in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns true if the payload is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.inner.len())
    }
}

/// Verifies that no ambient 1Password credentials exist in the broker's own environment.
pub fn check_no_ambient_op_env() -> Result<(), SecretLoadError> {
    check_no_ambient_op_env_iter(std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()))
}

/// Pure testable variant checking an arbitrary iterator of environment variable names.
pub fn check_no_ambient_op_env_iter<I, S>(var_names: I) -> Result<(), SecretLoadError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for name in var_names {
        let key = name.as_ref();
        if key == "OP_SERVICE_ACCOUNT_TOKEN" || key.starts_with("OP_SESSION_") {
            return Err(SecretLoadError::AmbientOpEnvPresent(key.to_owned()));
        }
    }
    Ok(())
}

/// Pure helper validating a POSIX file mode for the service-account token file.
///
/// Requires strictly `0o0600` or `0o0400` (zero group/other bits, zero execute/setuid bits).
pub fn validate_token_file_mode(raw_mode: u32) -> Result<(), SecretLoadError> {
    let perm = raw_mode & 0o7777;
    if (perm & 0o077) != 0 || (perm != 0o0600 && perm != 0o0400) {
        return Err(SecretLoadError::InsecurePermissions { mode: perm });
    }
    Ok(())
}

/// Loads the 1Password service-account token strictly from `path`.
///
/// Enforces:
/// - Final path component must be a regular file (not a symlink, directory, or FIFO).
/// - On Unix/Linux, mode must be `0600` or `0400` with zero group/other/special bits.
/// - Bounded file size (`<= MAX_TOKEN_FILE_BYTES`).
/// - Non-empty UTF-8 token with no embedded control characters; stored in `SecretString`.
pub fn load_token_from_file(path: &Path) -> Result<SecretString, SecretLoadError> {
    let sym_meta = fs::symlink_metadata(path).map_err(|e| SecretLoadError::Io(e.to_string()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(SecretLoadError::NotRegularFile);
    }

    let file = fs::File::open(path).map_err(|e| SecretLoadError::Io(e.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| SecretLoadError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(SecretLoadError::NotRegularFile);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        validate_token_file_mode(meta.mode())?;
    }

    if meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(SecretLoadError::FileTooLarge { size: meta.len() });
    }

    let mut raw_bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    let mut bounded = file.take(MAX_TOKEN_FILE_BYTES + 1);
    bounded
        .read_to_end(&mut raw_bytes)
        .map_err(|e| SecretLoadError::Io(e.to_string()))?;

    if raw_bytes.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(SecretLoadError::FileTooLarge {
            size: raw_bytes.len() as u64,
        });
    }

    // Move bytes directly into a Zeroizing<String> without cloning raw bytes.
    let owned_vec = std::mem::take(&mut *raw_bytes);
    let raw_str = String::from_utf8(owned_vec).map_err(|err| {
        // Explicitly zeroize the invalid UTF-8 bytes before dropping.
        let mut bad = err.into_bytes();
        zeroize::Zeroize::zeroize(&mut bad);
        SecretLoadError::InvalidTokenContent("token file is not valid UTF-8")
    })?;

    SecretString::new(raw_str)
}
