//! Error types for `nullg-bootctl` / `nullg-update`.

use boot_policy_core::PolicyError;
use core::fmt;

/// Fail-closed error type returned by `nullg-bootctl` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootctlError {
    /// Policy invariant rejected by formally verified `boot-policy-core`.
    Policy(PolicyError),
    /// Forbidden `dtb_path` directive detected in input or rendered `limine.conf`.
    DtbPathForbidden(String),
    /// Forbidden multi-disk probe directive or broken `aurora-btrfs-v1` subvol contract.
    InvalidBootContract(String),
    /// JSON schema parsing/validation error (`manifest.json` or `state.json`).
    Schema(String),
    /// SHA-256 checksum or file presence verification failed.
    IntegrityFailed(String),
    /// `fsck.vfat -a` returned an unrecoverable exit code (`>= 2`).
    FsckFailed { exit_code: u32 },
    /// `aurora-limine-oneshot` or EFI variable backend error.
    ConfirmationBackend(String),
    /// Operation requires interactive root privileges (zero-`NOPASSWD` rule).
    PrivilegeRequired(String),
    /// External system tool (`snapper`, `btrfs`, `pacman`, etc.) failed.
    SystemTool(String),
    /// Filesystem I/O error.
    Io(String),
    /// Attempted to delete or modify a protected Stage 2 or confirmed path.
    ProtectedPath(String),
}

impl From<PolicyError> for BootctlError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

impl From<std::io::Error> for BootctlError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl fmt::Display for BootctlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "boot-policy-core rejected operation: {err:?}"),
            Self::DtbPathForbidden(msg) => write!(f, "forbidden dtb_path directive: {msg}"),
            Self::InvalidBootContract(msg) => write!(f, "boot contract violated: {msg}"),
            Self::Schema(msg) => write!(f, "schema error: {msg}"),
            Self::IntegrityFailed(msg) => write!(f, "artifact integrity check failed: {msg}"),
            Self::FsckFailed { exit_code } => {
                write!(f, "fsck.vfat -a failed closed with exit code {exit_code} (>= 2)")
            }
            Self::ConfirmationBackend(msg) => write!(f, "confirmation backend error: {msg}"),
            Self::PrivilegeRequired(msg) => write!(f, "privilege check failed closed: {msg}"),
            Self::SystemTool(msg) => write!(f, "system tool error: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::ProtectedPath(msg) => write!(f, "refused operation on protected path: {msg}"),
        }
    }
}

impl std::error::Error for BootctlError {}
