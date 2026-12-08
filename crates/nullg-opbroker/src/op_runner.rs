//! Headless `op read --no-newline <ref>` subprocess executor with scrubbed child environment,
//! strict timeout, bounded stdout, and zeroizing secret output.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::peer::DenyReason;
use crate::policy::OpSecretRef;
use crate::secret::{SecretBytes, SecretString};

/// Default path to the 1Password CLI binary.
pub const DEFAULT_OP_BIN: &str = "/usr/local/bin/op";

/// Default `op read` execution timeout in milliseconds (10 seconds).
pub const DEFAULT_OP_TIMEOUT_MS: u64 = 10_000;

/// Default maximum response payload size in bytes (64 KiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Trait abstracting secret retrieval so tests can mock `op` deterministically.
pub trait SecretFetcher: Send + Sync {
    fn fetch_secret(
        &self,
        secret_ref: &OpSecretRef,
        token: &SecretString,
    ) -> Result<SecretBytes, DenyReason>;
}

/// Real headless `op` CLI executor.
#[derive(Debug, Clone)]
pub struct OpCliFetcher {
    pub op_bin: PathBuf,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl OpCliFetcher {
    /// Creates a new `op` CLI fetcher with the given binary path, timeout, and response cap.
    pub fn new(op_bin: PathBuf, timeout: Duration, max_response_bytes: usize) -> Self {
        Self {
            op_bin,
            timeout,
            max_response_bytes,
        }
    }
}

impl SecretFetcher for OpCliFetcher {
    fn fetch_secret(
        &self,
        secret_ref: &OpSecretRef,
        token: &SecretString,
    ) -> Result<SecretBytes, DenyReason> {
        let mut cmd = Command::new(&self.op_bin);
        cmd.args(["read", "--no-newline", secret_ref.as_str()])
            .env_clear()
            .env("OP_SERVICE_ACCOUNT_TOKEN", token.expose_secret())
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", "/tmp")
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd.spawn().map_err(|_| DenyReason::OpExecutionFailed)?;

        let mut stdout = child.stdout.take().ok_or(DenyReason::OpExecutionFailed)?;
        let cap = self.max_response_bytes;

        // Drain bounded stdout concurrently so large responses never deadlock the pipe.
        let reader_handle = thread::spawn(move || -> Result<SecretBytes, DenyReason> {
            let mut buf = Vec::new();
            let mut limited = (&mut stdout).take((cap as u64).saturating_add(1));
            if limited.read_to_end(&mut buf).is_err() {
                zeroize::Zeroize::zeroize(&mut buf);
                return Err(DenyReason::OpExecutionFailed);
            }
            if buf.len() > cap {
                zeroize::Zeroize::zeroize(&mut buf);
                return Err(DenyReason::OpResponseTooLarge);
            }
            Ok(SecretBytes::new(buf))
        });

        let deadline = Instant::now() + self.timeout;
        let mut sleep_us: u64 = 100;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = reader_handle.join();
                        return Err(DenyReason::OpTimeout);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(Duration::from_micros(sleep_us).min(remaining));
                    sleep_us = (sleep_us * 2).min(5_000);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader_handle.join();
                    return Err(DenyReason::OpExecutionFailed);
                }
            }
        };

        let secret_res = reader_handle
            .join()
            .map_err(|_| DenyReason::OpExecutionFailed)?;

        if !status.success() {
            // Drop any partial stdout bytes (automatically zeroized by SecretBytes).
            drop(secret_res);
            return Err(DenyReason::OpExecutionFailed);
        }

        secret_res
    }
}
