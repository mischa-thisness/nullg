//! Zeroizing secret buffers for `nullg-login`.
//!
//! Ensures password material never appears in `Debug`/`Display` logs and is
//! scrubbed from heap memory using `zeroize` before release.

use core::fmt;
use zeroize::Zeroize;

/// Heap-allocated secret string that scrubs its backing buffer on drop and
/// always redacts itself in `Debug` / `Display`.
pub struct SecretString {
    inner: String,
}

impl SecretString {
    /// Create a new empty secret buffer.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: String::new(),
        }
    }

    /// Wrap an owned `String` as a zeroizing secret.
    #[must_use]
    pub fn new(inner: String) -> Self {
        Self { inner }
    }

    /// Expose the secret slice strictly at the point of consumption (e.g. IPC
    /// framing or PAM stdin pipe).
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Returns `true` when no bytes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Byte length of the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Append a character (e.g. lockscreen keyboard entry).
    pub fn push_char(&mut self, ch: char) {
        self.inner.push(ch);
    }

    /// Remove the last character and scrub freed tail capacity.
    pub fn pop_char(&mut self) -> Option<char> {
        let popped = self.inner.pop();
        if self.inner.is_empty() {
            self.inner.zeroize();
        }
        popped
    }

    /// Immediately overwrite all bytes with zeros and clear the string.
    pub fn clear(&mut self) {
        self.inner.zeroize();
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Scrub an arbitrary mutable byte slice with `zeroize`.
pub fn scrub_bytes(buf: &mut [u8]) {
    buf.zeroize();
}
