//! Pure-Rust ESP coexistence operations replacing legacy shell helpers:
//! - `sync_limine_efi` (replaces `/usr/lib/nullg/nullg-limine-efi-sync`)
//! - `esp_handoff_{check,apply,revert}` (replaces `/usr/lib/nullg/nullg-esp-handoff`)
//!
//! Strictly `#![forbid(unsafe_code)]`, fail-closed on symlinks and Stage 2
//! (`m1n1/`) paths, and governed by `boot_policy_core::fsck_vfat_exit_ok`.

use crate::error::BootctlError;
use crate::fs_atomic::{atomic_copy_and_hash, dir_total_bytes, is_protected_stage2_path};
use crate::limine::assert_zero_dtb_path;
use crate::manager::BootManager;
use crate::sysops::SystemOps;
use boot_policy_core::fsck_vfat_exit_ok;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Default source path for Limine's UEFI binary installed by Arch ARM `limine`.
pub const DEFAULT_LIMINE_EFI_SRC: &str = "/usr/share/limine/BOOTAA64.EFI";

/// Default pacman hook mask path silencing upstream `99-aurora-limine.hook`.
pub const DEFAULT_AURORA_HOOK_MASK: &str = "/etc/pacman.d/hooks/99-aurora-limine.hook";

/// Outcome of `nullg-bootctl sync-efi`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEfiOutcome {
    /// `ESP/NullG/state.json` does not exist; `nullg-bootctl` does not own this ESP.
    SkippedNotManaged,
    /// Source Limine UEFI binary is not present on disk.
    SkippedNoSource,
    /// `ESP/EFI/BOOT/BOOTAA64.EFI` already matches the source binary byte-for-byte.
    Unchanged { dst: PathBuf },
    /// Atomically wrote and synced the refreshed `BOOTAA64.EFI`.
    Updated {
        dst: PathBuf,
        bytes: u64,
        sha256: String,
    },
}

/// Configuration for `nullg-bootctl esp-handoff` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffConfig {
    pub hook_mask_path: PathBuf,
}

impl Default for HandoffConfig {
    fn default() -> Self {
        Self {
            hook_mask_path: PathBuf::from(DEFAULT_AURORA_HOOK_MASK),
        }
    }
}

/// Structured result of `nullg-bootctl esp-handoff --check`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffCheckReport {
    pub esp_dir: PathBuf,
    pub fsck_readonly_rc: u32,
    pub hook_mask_target: Option<String>,
    pub aurora_state_active: bool,
    pub aurora_kernel_dir_bytes: Option<u64>,
    pub boot_confirm_service: String,
}

/// Structured result of `nullg-bootctl esp-handoff --apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffApplyReport {
    pub archived_aurora_state: bool,
    pub masked_hook: PathBuf,
    pub retired_aurora_kernel_bytes: Option<u64>,
    pub enabled_boot_confirm: bool,
    pub fsck_exit_code: u32,
}

/// Structured result of `nullg-bootctl esp-handoff --revert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffRevertReport {
    pub removed_hook_mask: bool,
    pub restored_aurora_state: bool,
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), BootctlError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(BootctlError::InvalidBootContract(format!(
                "refusing symlink for {label} at {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn files_byte_equal(a: &Path, b: &Path) -> Result<bool, BootctlError> {
    let meta_a = fs::metadata(a)?;
    let meta_b = fs::metadata(b)?;
    if !meta_a.is_file() || !meta_b.is_file() || meta_a.len() != meta_b.len() {
        return Ok(false);
    }
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    let mut buf_a = [0u8; 64 * 1024];
    let mut buf_b = [0u8; 64 * 1024];
    loop {
        let na = fa.read(&mut buf_a)?;
        if na == 0 {
            return Ok(true);
        }
        let mut read_b = 0usize;
        while read_b < na {
            let nb = fb.read(&mut buf_b[read_b..na])?;
            if nb == 0 {
                return Ok(false);
            }
            read_b += nb;
        }
        if buf_a[..na] != buf_b[..na] {
            return Ok(false);
        }
    }
}

/// Refresh `ESP/EFI/BOOT/BOOTAA64.EFI` atomically on `limine` package upgrades
/// strictly when `nullg-bootctl` owns the ESP (`ESP/NullG/state.json` exists).
/// Never modifies `ESP/limine.conf`, `ESP/Aurora/`, or Stage 2 `ESP/m1n1/`.
pub fn sync_limine_efi(esp_dir: &Path, src_path: &Path) -> Result<SyncEfiOutcome, BootctlError> {
    let state_path = esp_dir.join("NullG").join("state.json");
    reject_if_symlink(&state_path, "ESP state.json")?;
    if !state_path.is_file() {
        return Ok(SyncEfiOutcome::SkippedNotManaged);
    }

    reject_if_symlink(src_path, "Limine EFI source")?;
    if !src_path.is_file() {
        return Ok(SyncEfiOutcome::SkippedNoSource);
    }

    let dst_path = esp_dir.join("EFI").join("BOOT").join("BOOTAA64.EFI");
    reject_if_symlink(&dst_path, "ESP BOOTAA64.EFI destination")?;
    if is_protected_stage2_path(&dst_path) {
        return Err(BootctlError::ProtectedPath(format!(
            "refusing to touch Stage 2 firmware path {}",
            dst_path.display()
        )));
    }

    if dst_path.is_file() && files_byte_equal(src_path, &dst_path)? {
        return Ok(SyncEfiOutcome::Unchanged { dst: dst_path });
    }

    let (bytes, sha256) = atomic_copy_and_hash(src_path, &dst_path)?;
    Ok(SyncEfiOutcome::Updated {
        dst: dst_path,
        bytes,
        sha256,
    })
}

fn verify_handoff_preconditions<S: SystemOps>(
    mgr: &BootManager<S>,
    require_no_aurora_refs: bool,
) -> Result<u32, BootctlError> {
    let esp_dir = mgr.esp_dir();
    let state_path = esp_dir.join("NullG").join("state.json");
    reject_if_symlink(&state_path, "ESP state.json")?;
    if !state_path.is_file() {
        return Err(BootctlError::Schema(format!(
            "{} missing",
            state_path.display()
        )));
    }

    let report = mgr.status()?;
    if !report.state_well_formed {
        return Err(BootctlError::InvalidBootContract(
            "nullg-bootctl reports state_well_formed != true".to_owned(),
        ));
    }
    if !report.stage2_boot_bin_present {
        return Err(BootctlError::IntegrityFailed(
            "Stage 2 m1n1/boot.bin missing".to_owned(),
        ));
    }
    if !report.stage2_boot_old_preserved {
        return Err(BootctlError::IntegrityFailed(
            "Stage 2 m1n1/boot.bin.old missing".to_owned(),
        ));
    }

    let limine_path = esp_dir.join("limine.conf");
    reject_if_symlink(&limine_path, "ESP limine.conf")?;
    if !limine_path.is_file() {
        return Err(BootctlError::IntegrityFailed(format!(
            "{} missing",
            limine_path.display()
        )));
    }
    let limine_text = fs::read_to_string(&limine_path)?;
    assert_zero_dtb_path(&limine_text)?;
    if require_no_aurora_refs && limine_text.contains("/Aurora/limine/") {
        return Err(BootctlError::InvalidBootContract(
            "ESP/limine.conf still references /Aurora/limine/; run 'nullg-bootctl sync-limine' first"
                .to_owned(),
        ));
    }

    let fsck_rc = mgr.sys().run_fsck_vfat_readonly(esp_dir)?;
    if !fsck_vfat_exit_ok(fsck_rc) {
        return Err(BootctlError::FsckFailed { exit_code: fsck_rc });
    }
    Ok(fsck_rc)
}

/// Inspect ESP ownership handoff readiness without mutating disk state.
pub fn esp_handoff_check<S: SystemOps>(
    mgr: &BootManager<S>,
    cfg: &HandoffConfig,
) -> Result<HandoffCheckReport, BootctlError> {
    if !mgr.sys().is_root_user() {
        return Err(BootctlError::PrivilegeRequired(
            "nullg-bootctl esp-handoff requires root privileges".to_owned(),
        ));
    }
    let fsck_readonly_rc = verify_handoff_preconditions(mgr, false)?;
    let esp_dir = mgr.esp_dir();
    let aurora_state = esp_dir.join("Aurora").join("limine").join("state");
    let aurora_kernel_dir = esp_dir.join("Aurora").join("limine").join("linux-aurora");
    let aurora_kernel_dir_bytes = if aurora_kernel_dir.is_dir() {
        Some(dir_total_bytes(&aurora_kernel_dir)?)
    } else {
        None
    };

    Ok(HandoffCheckReport {
        esp_dir: esp_dir.to_path_buf(),
        fsck_readonly_rc,
        hook_mask_target: mgr.sys().read_pacman_hook_mask(&cfg.hook_mask_path),
        aurora_state_active: aurora_state.is_file(),
        aurora_kernel_dir_bytes,
        boot_confirm_service: mgr.sys().boot_confirm_service_status(),
    })
}

/// Apply reversible ESP ownership handoff (`aurora-limine-update` -> `nullg-bootctl`).
pub fn esp_handoff_apply<S: SystemOps>(
    mgr: &BootManager<S>,
    cfg: &HandoffConfig,
    retire_aurora_kernel: bool,
) -> Result<HandoffApplyReport, BootctlError> {
    if !mgr.sys().is_root_user() {
        return Err(BootctlError::PrivilegeRequired(
            "nullg-bootctl esp-handoff requires root privileges".to_owned(),
        ));
    }
    verify_handoff_preconditions(mgr, retire_aurora_kernel)?;

    let esp_dir = mgr.esp_dir();
    let aurora_dir = esp_dir.join("Aurora").join("limine");
    let aurora_state = aurora_dir.join("state");
    let aurora_state_bak = aurora_dir.join("state.pre-nullg");
    reject_if_symlink(&aurora_state, "Aurora limine state")?;
    reject_if_symlink(&aurora_state_bak, "Aurora limine state backup")?;

    let mut archived_aurora_state = false;
    if aurora_state.is_file() {
        fs::rename(&aurora_state, &aurora_state_bak)?;
        archived_aurora_state = true;
    }

    mgr.sys().mask_pacman_hook(&cfg.hook_mask_path)?;

    let mut retired_aurora_kernel_bytes = None;
    if retire_aurora_kernel {
        let aurora_kernel_dir = aurora_dir.join("linux-aurora");
        reject_if_symlink(&aurora_kernel_dir, "Aurora kernel directory")?;
        if is_protected_stage2_path(&aurora_kernel_dir) {
            return Err(BootctlError::ProtectedPath(format!(
                "refusing to delete protected path {}",
                aurora_kernel_dir.display()
            )));
        }
        if aurora_kernel_dir.is_dir() {
            let reclaimed = dir_total_bytes(&aurora_kernel_dir)?;
            fs::remove_dir_all(&aurora_kernel_dir)?;
            retired_aurora_kernel_bytes = Some(reclaimed);
        }
    }

    let enabled_boot_confirm = mgr.sys().enable_boot_confirm_service()?;

    let fsck_exit_code = mgr.sys().run_fsck_vfat(esp_dir)?;
    if !fsck_vfat_exit_ok(fsck_exit_code) {
        return Err(BootctlError::FsckFailed {
            exit_code: fsck_exit_code,
        });
    }

    Ok(HandoffApplyReport {
        archived_aurora_state,
        masked_hook: cfg.hook_mask_path.clone(),
        retired_aurora_kernel_bytes,
        enabled_boot_confirm,
        fsck_exit_code,
    })
}

/// Revert ESP ownership handoff, restoring `Aurora/limine/state` and unmasking
/// `99-aurora-limine.hook`.
pub fn esp_handoff_revert<S: SystemOps>(
    mgr: &BootManager<S>,
    cfg: &HandoffConfig,
) -> Result<HandoffRevertReport, BootctlError> {
    if !mgr.sys().is_root_user() {
        return Err(BootctlError::PrivilegeRequired(
            "nullg-bootctl esp-handoff requires root privileges".to_owned(),
        ));
    }

    let removed_hook_mask = mgr.sys().unmask_pacman_hook(&cfg.hook_mask_path)?;

    let aurora_dir = mgr.esp_dir().join("Aurora").join("limine");
    let aurora_state = aurora_dir.join("state");
    let aurora_state_bak = aurora_dir.join("state.pre-nullg");
    reject_if_symlink(&aurora_state, "Aurora limine state")?;
    reject_if_symlink(&aurora_state_bak, "Aurora limine state backup")?;

    let mut restored_aurora_state = false;
    if aurora_state_bak.is_file() && !aurora_state.exists() {
        fs::rename(&aurora_state_bak, &aurora_state)?;
        restored_aurora_state = true;
    }

    mgr.sys().sync_filesystems();

    Ok(HandoffRevertReport {
        removed_hook_mask,
        restored_aurora_state,
    })
}
