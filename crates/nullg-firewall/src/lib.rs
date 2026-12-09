//! `nullg-firewall`: Stable-Rust atomic `/etc/nftables.conf` installer backed
//! directly by Lean-4-verified `net-policy-core` (`PolicyProfile::V0Strict`).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero third-party dependencies.

#![forbid(unsafe_code)]

use core::fmt;
use net_policy_core::render::{render_nftables, RenderOptions};
use net_policy_core::{compile_policy, no_exception, PolicyProfile};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default installed base ruleset emitted by `nullg-base` from `net-policy-core`.
pub const DEFAULT_BASE_RULESET: &str = "/usr/share/nullg/nftables/nullg-v0.nft";

/// Default live `nftables` configuration path.
pub const DEFAULT_TARGET_CONF: &str = "/etc/nftables.conf";

/// Default opt-in dev drop-in directory (never enabled in public v0.1 images).
pub const DEFAULT_DEV_DROPINS_DIR: &str = "/etc/nftables.d";

/// Default `nft` binary name.
pub const DEFAULT_NFT_BIN: &str = "nft";

const DEV_DROPINS_SNIPPET: &str =
    "\n# Opt-in local bring-up drop-ins (never enabled in public v0.1 images)\ninclude \"/etc/nftables.d/*.nft\"\n";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Fail-closed error type for `nullg-apply-firewall`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallError {
    PrivilegeRequired(String),
    PolicyCompileFailed,
    BaseRulesetMismatch(String),
    UnsafePath(String),
    NftCheckFailed(String),
    NftReloadFailed(String),
    Io(String),
}

impl From<std::io::Error> for FirewallError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivilegeRequired(msg) => write!(f, "privilege check failed closed: {msg}"),
            Self::PolicyCompileFailed => {
                write!(f, "net-policy-core failed to compile canonical v0-strict AST")
            }
            Self::BaseRulesetMismatch(msg) => {
                write!(f, "base ruleset integrity mismatch: {msg}")
            }
            Self::UnsafePath(msg) => write!(f, "unsafe path rejected: {msg}"),
            Self::NftCheckFailed(msg) => write!(f, "nft -c -f validation failed: {msg}"),
            Self::NftReloadFailed(msg) => write!(f, "nft -f reload failed: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for FirewallError {}

/// Configuration for an `apply_firewall` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyConfig {
    /// Optional on-disk packaged ruleset to cross-check byte-for-byte against `net-policy-core`.
    pub base_ruleset: Option<PathBuf>,
    /// Require `base_ruleset` to exist on disk when `Some`.
    pub require_base_file: bool,
    /// Destination path (default `/etc/nftables.conf`).
    pub target_conf: PathBuf,
    /// Directory ensured when `with_dev_dropins` is enabled (default `/etc/nftables.d`).
    pub dropins_dir: PathBuf,
    /// Append `include "/etc/nftables.d/*.nft"` for opt-in local bring-up debugging.
    pub with_dev_dropins: bool,
    /// Run `nft -f <target_conf>` immediately after atomic installation.
    pub reload: bool,
    /// Validate syntax and parity only without writing `target_conf` or reloading.
    pub check_only: bool,
}

impl Default for ApplyConfig {
    fn default() -> Self {
        Self {
            base_ruleset: Some(PathBuf::from(DEFAULT_BASE_RULESET)),
            require_base_file: false,
            target_conf: PathBuf::from(DEFAULT_TARGET_CONF),
            dropins_dir: PathBuf::from(DEFAULT_DEV_DROPINS_DIR),
            with_dev_dropins: false,
            reload: false,
            check_only: false,
        }
    }
}

/// Result returned after a successful `apply_firewall` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    pub target_conf: PathBuf,
    pub bytes_rendered: usize,
    pub base_verified: bool,
    pub with_dev_dropins: bool,
    pub reloaded: bool,
    pub check_only: bool,
}

/// Host abstraction for privilege checks and `nft` invocation.
pub trait FirewallOps {
    /// Return `true` strictly when running as UID 0 outside `NULLG_CONFINED`.
    fn is_root_user(&self) -> bool;

    /// Validate a rendered `nftables` file via `nft -c -f <path>`.
    fn validate_nft(&self, path: &Path) -> Result<(), FirewallError>;

    /// Load a validated `nftables` file into the kernel via `nft -f <path>`.
    fn reload_nft(&self, path: &Path) -> Result<(), FirewallError>;
}

/// Real Linux host backend invoking `/usr/bin/nft` (or configured `nft_bin`).
#[derive(Debug, Clone)]
pub struct RealFirewallOps {
    pub nft_bin: PathBuf,
}

impl Default for RealFirewallOps {
    fn default() -> Self {
        Self {
            nft_bin: PathBuf::from(DEFAULT_NFT_BIN),
        }
    }
}

impl FirewallOps for RealFirewallOps {
    fn is_root_user(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if std::env::var_os("NULLG_CONFINED").is_some() {
                return false;
            }
            let Ok(out) = Command::new("id").arg("-u").output() else {
                return false;
            };
            out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "0"
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn validate_nft(&self, path: &Path) -> Result<(), FirewallError> {
        let out = Command::new(&self.nft_bin)
            .args(["-c", "-f"])
            .arg(path)
            .output()
            .map_err(|e| FirewallError::NftCheckFailed(format!("failed to spawn nft: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(FirewallError::NftCheckFailed(if stderr.is_empty() {
                format!("exited with {:?}", out.status.code())
            } else {
                stderr
            }))
        }
    }

    fn reload_nft(&self, path: &Path) -> Result<(), FirewallError> {
        let out = Command::new(&self.nft_bin)
            .arg("-f")
            .arg(path)
            .output()
            .map_err(|e| FirewallError::NftReloadFailed(format!("failed to spawn nft: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            Err(FirewallError::NftReloadFailed(if stderr.is_empty() {
                format!("exited with {:?}", out.status.code())
            } else {
                stderr
            }))
        }
    }
}

/// Compile and render the canonical Lean-verified `v0-strict` default-deny
/// `nftables` ruleset directly from `net-policy-core`.
pub fn render_canonical_v0(with_dev_dropins: bool) -> Result<String, FirewallError> {
    let ast = compile_policy(PolicyProfile::V0Strict, no_exception())
        .ok_or(FirewallError::PolicyCompileFailed)?;
    let opts = RenderOptions {
        flush_ruleset: true,
        tailscale_iface: "tailscale0",
        diag_iface: "thunderbolt0",
        drop_counter: false,
    };
    let mut rendered = String::new();
    render_nftables(&ast, &opts, &mut rendered).map_err(|_| FirewallError::PolicyCompileFailed)?;
    if with_dev_dropins {
        rendered.push_str(DEV_DROPINS_SNIPPET);
    }
    Ok(rendered)
}

fn reject_symlink(path: &Path, label: &str) -> Result<(), FirewallError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(FirewallError::UnsafePath(format!(
                "refusing symlink for {label} at {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Verify an on-disk base ruleset matches Lean-verified `net-policy-core` output
/// byte-for-byte (rejecting symlinks and any drift/tampering).
pub fn verify_base_ruleset(base_path: &Path, canonical_v0: &str) -> Result<(), FirewallError> {
    reject_symlink(base_path, "base ruleset")?;
    let on_disk = fs::read_to_string(base_path).map_err(|e| {
        FirewallError::BaseRulesetMismatch(format!("cannot read {}: {e}", base_path.display()))
    })?;
    if on_disk != canonical_v0 {
        return Err(FirewallError::BaseRulesetMismatch(format!(
            "{} diverges from Lean-verified net-policy-core v0-strict ruleset",
            base_path.display()
        )));
    }
    Ok(())
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn sync_parent_dir(dir: &Path) -> Result<(), FirewallError> {
    #[cfg(unix)]
    {
        let d = File::open(dir)?;
        d.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Validate and atomically install the Lean-verified `net-policy-core` ruleset.
pub fn apply_firewall(
    cfg: &ApplyConfig,
    ops: &impl FirewallOps,
) -> Result<ApplyResult, FirewallError> {
    if !cfg.check_only && !ops.is_root_user() {
        return Err(FirewallError::PrivilegeRequired(
            "root privileges required (zero-NOPASSWD interactive sudo)".to_owned(),
        ));
    }

    let canonical_base = render_canonical_v0(false)?;
    let mut base_verified = false;
    if let Some(base_path) = &cfg.base_ruleset {
        if base_path.exists() || cfg.require_base_file {
            verify_base_ruleset(base_path, &canonical_base)?;
            base_verified = true;
        }
    }

    let rendered = if cfg.with_dev_dropins {
        render_canonical_v0(true)?
    } else {
        canonical_base
    };

    reject_symlink(&cfg.target_conf, "target nftables.conf")?;
    let parent = cfg.target_conf.parent().ok_or_else(|| {
        FirewallError::UnsafePath(format!(
            "target path has no parent directory: {}",
            cfg.target_conf.display()
        ))
    })?;
    if !parent.is_dir() {
        return Err(FirewallError::UnsafePath(format!(
            "target parent directory does not exist: {}",
            parent.display()
        )));
    }

    if cfg.with_dev_dropins && !cfg.check_only {
        reject_symlink(&cfg.dropins_dir, "nftables dev drop-in dir")?;
        fs::create_dir_all(&cfg.dropins_dir)?;
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = if cfg.check_only {
        std::env::temp_dir().join(format!(".nftables.conf.nullg-check.{pid}.{seq}.tmp"))
    } else {
        parent.join(format!(".nftables.conf.nullg.{pid}.{seq}.tmp"))
    };
    let mut guard = TempFileGuard::new(tmp_path.clone());

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(rendered.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        f.sync_all()?;
    }

    ops.validate_nft(&tmp_path)?;

    if cfg.check_only {
        return Ok(ApplyResult {
            target_conf: cfg.target_conf.clone(),
            bytes_rendered: rendered.len(),
            base_verified,
            with_dev_dropins: cfg.with_dev_dropins,
            reloaded: false,
            check_only: true,
        });
    }

    fs::rename(&tmp_path, &cfg.target_conf)?;
    guard.disarm();
    sync_parent_dir(parent)?;

    if cfg.reload {
        ops.reload_nft(&cfg.target_conf)?;
    }

    Ok(ApplyResult {
        target_conf: cfg.target_conf.clone(),
        bytes_rendered: rendered.len(),
        base_verified,
        with_dev_dropins: cfg.with_dev_dropins,
        reloaded: cfg.reload,
        check_only: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(name: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "nullg-firewall-{name}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockOps {
        root: bool,
        fail_check: bool,
        fail_reload: bool,
        checked: Mutex<Vec<String>>,
        reloaded: Mutex<u32>,
    }

    impl MockOps {
        fn root_ok() -> Self {
            Self {
                root: true,
                fail_check: false,
                fail_reload: false,
                checked: Mutex::new(Vec::new()),
                reloaded: Mutex::new(0),
            }
        }
    }

    impl FirewallOps for MockOps {
        fn is_root_user(&self) -> bool {
            self.root
        }

        fn validate_nft(&self, path: &Path) -> Result<(), FirewallError> {
            let text = fs::read_to_string(path)?;
            self.checked.lock().unwrap().push(text);
            if self.fail_check {
                Err(FirewallError::NftCheckFailed("simulated syntax failure".to_owned()))
            } else {
                Ok(())
            }
        }

        fn reload_nft(&self, _path: &Path) -> Result<(), FirewallError> {
            *self.reloaded.lock().unwrap() += 1;
            if self.fail_reload {
                Err(FirewallError::NftReloadFailed("simulated reload failure".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn canonical_v0_matches_committed_overlay_nftables_conf() {
        let overlay = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("overlay")
            .join("etc")
            .join("nftables.conf");
        let on_disk = fs::read_to_string(&overlay)
            .expect("read overlay/etc/nftables.conf")
            .replace("\r\n", "\n");
        let rendered = render_canonical_v0(false).expect("render v0");
        assert_eq!(rendered, on_disk);
        assert!(rendered.contains("table inet nullg_filter"));
        assert!(rendered.contains("policy drop;"));
        assert!(!rendered.contains("include \"/etc/nftables.d/*.nft\""));
    }

    #[test]
    fn non_root_fails_closed_on_install() {
        let dir = TestDir::new("nonroot");
        let cfg = ApplyConfig {
            base_ruleset: None,
            target_conf: dir.0.join("nftables.conf"),
            dropins_dir: dir.0.join("nftables.d"),
            ..ApplyConfig::default()
        };
        let mut ops = MockOps::root_ok();
        ops.root = false;
        let err = apply_firewall(&cfg, &ops).unwrap_err();
        assert!(matches!(err, FirewallError::PrivilegeRequired(_)));
        assert!(!cfg.target_conf.exists());
    }

    #[test]
    fn tampered_base_ruleset_fails_closed() {
        let dir = TestDir::new("tamper");
        let base = dir.0.join("nullg-v0.nft");
        fs::write(&base, "flush ruleset\ntable inet evil { chain input { policy accept; } }\n")
            .unwrap();
        let cfg = ApplyConfig {
            base_ruleset: Some(base),
            require_base_file: true,
            target_conf: dir.0.join("nftables.conf"),
            dropins_dir: dir.0.join("nftables.d"),
            ..ApplyConfig::default()
        };
        let ops = MockOps::root_ok();
        let err = apply_firewall(&cfg, &ops).unwrap_err();
        assert!(matches!(err, FirewallError::BaseRulesetMismatch(_)));
        assert!(!cfg.target_conf.exists());
    }

    #[test]
    fn nft_check_failure_cleans_temp_file_and_leaves_target_untouched() {
        let dir = TestDir::new("checkfail");
        let target = dir.0.join("nftables.conf");
        fs::write(&target, "# previous good ruleset\n").unwrap();
        let cfg = ApplyConfig {
            base_ruleset: None,
            target_conf: target.clone(),
            dropins_dir: dir.0.join("nftables.d"),
            reload: true,
            ..ApplyConfig::default()
        };
        let mut ops = MockOps::root_ok();
        ops.fail_check = true;
        let err = apply_firewall(&cfg, &ops).unwrap_err();
        assert!(matches!(err, FirewallError::NftCheckFailed(_)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "# previous good ruleset\n");
        assert_eq!(*ops.reloaded.lock().unwrap(), 0);
        // Ensure zero lingering .tmp files
        let lingering: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(lingering.is_empty());
    }

    #[test]
    fn atomic_install_with_dev_dropins_and_reload() {
        let dir = TestDir::new("install");
        let base = dir.0.join("nullg-v0.nft");
        let canonical = render_canonical_v0(false).unwrap();
        fs::write(&base, &canonical).unwrap();

        let target = dir.0.join("nftables.conf");
        let dropins = dir.0.join("nftables.d");
        let cfg = ApplyConfig {
            base_ruleset: Some(base),
            require_base_file: true,
            target_conf: target.clone(),
            dropins_dir: dropins.clone(),
            with_dev_dropins: true,
            reload: true,
            check_only: false,
        };
        let ops = MockOps::root_ok();
        let res = apply_firewall(&cfg, &ops).expect("install ok");
        assert!(res.base_verified);
        assert!(res.with_dev_dropins);
        assert!(res.reloaded);
        assert!(dropins.is_dir());
        assert_eq!(*ops.reloaded.lock().unwrap(), 1);
        let written = fs::read_to_string(&target).unwrap();
        assert!(written.starts_with(&canonical));
        assert!(written.contains("include \"/etc/nftables.d/*.nft\""));
    }

    #[test]
    fn check_only_validates_without_writing_or_root() {
        let dir = TestDir::new("checkonly");
        let target = dir.0.join("nftables.conf");
        let cfg = ApplyConfig {
            base_ruleset: None,
            target_conf: target.clone(),
            dropins_dir: dir.0.join("nftables.d"),
            check_only: true,
            ..ApplyConfig::default()
        };
        let mut ops = MockOps::root_ok();
        ops.root = false;
        let res = apply_firewall(&cfg, &ops).expect("check-only ok");
        assert!(res.check_only);
        assert!(!target.exists());
        assert_eq!(ops.checked.lock().unwrap().len(), 1);
    }
}
