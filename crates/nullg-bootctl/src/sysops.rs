//! `SystemOps` trait abstracting OS / ESP / `aurora-limine-oneshot` / `fsck.vfat` /
//! `snapper` / `pacman` interactions for deterministic testing and Linux runtime.

use crate::error::BootctlError;
use crate::fs_atomic::dir_total_bytes;
use crate::schema::gen_dir_name;
use boot_policy_core::EspBudget;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Path to Aurora's CRC32-verified U-Boot one-shot helper.
pub const AURORA_LIMINE_ONESHOT_BIN: &str = "/usr/bin/aurora-limine-oneshot";

/// Path to Limine's volatile `LoaderEntrySelected` EFI variable under efivarfs.
pub const LOADER_ENTRY_SELECTED_EFIVAR: &str =
    "/sys/firmware/efi/efivars/LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Path to Gate 0C's initrd overlayfs state file.
pub const NULLG_OVERLAYFS_STATE: &str = "/run/nullg-overlayfs/state";

/// Trait abstracting host OS commands so `BootManager` runs both against live
/// Apple Silicon hardware (`RealSystemOps`) and deterministic temp-ESP mocks.
pub trait SystemOps {
    /// Query dynamic ESP total capacity and fixed non-NullG firmware baseline bytes.
    fn esp_budget(&self, esp_dir: &Path) -> Result<EspBudget, BootctlError>;

    /// Measure bytes occupied on the ESP by a specific NullG generation directory.
    fn measure_generation_bytes(&self, esp_dir: &Path, gen_id: u32) -> Result<u64, BootctlError> {
        let dir = esp_dir.join("NullG").join(gen_dir_name(gen_id));
        dir_total_bytes(&dir)
    }

    /// Estimate bytes required on the ESP to stage candidate artifact files.
    fn estimate_artifact_bytes(&self, paths: &[&Path]) -> Result<u64, BootctlError> {
        let mut total: u64 = 4096; // manifest.json FAT32 cluster allowance
        for p in paths {
            let meta = fs::metadata(p).map_err(|e| {
                BootctlError::IntegrityFailed(format!(
                    "cannot stat staging artifact {}: {e}",
                    p.display()
                ))
            })?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(BootctlError::IntegrityFailed(format!(
                    "staging artifact {} is missing or empty",
                    p.display()
                )));
            }
            total = total.saturating_add(meta.len());
        }
        Ok(total)
    }

    /// Execute `fsck.vfat -a` against the ESP block device and return its raw exit code.
    /// Callers validate the exit code strictly with `boot_policy_core::fsck_vfat_exit_ok`.
    fn run_fsck_vfat(&self, esp_dir: &Path) -> Result<u32, BootctlError>;

    /// Arm one-shot boot entry (`aurora-limine-oneshot set <entry_id>`).
    fn oneshot_set(&self, entry_id: &str) -> Result<(), BootctlError>;

    /// Read currently armed one-shot boot entry (`aurora-limine-oneshot get`).
    fn oneshot_get(&self) -> Result<Option<String>, BootctlError>;

    /// Clear armed one-shot boot entry (`aurora-limine-oneshot clear`).
    fn oneshot_clear(&self) -> Result<(), BootctlError>;

    /// Read Limine's `LoaderEntrySelected` runtime EFI variable (UTF-16LE).
    fn read_loader_entry_selected(&self) -> Result<Option<String>, BootctlError>;

    /// Return the currently running kernel release (`uname -r`).
    fn running_kernel_release(&self) -> Result<String, BootctlError>;

    /// Discover the installed kernel release for `pkgbase` under `/usr/lib/modules/*/pkgbase`.
    /// Defaults to `None` (callers fall back to `running_kernel_release()`).
    fn installed_kernel_release(&self, _pkgbase: &str) -> Option<String> {
        None
    }

    /// Auto-detect the root filesystem UUID from `/etc/aurora/image-layout` or `findmnt`.
    fn detect_root_uuid(&self) -> Option<String> {
        None
    }

    /// Check whether `/usr/lib/modules/<kernel_release>/modules.dep` exists (lockstep check).
    fn kernel_modules_exist(&self, kernel_release: &str) -> bool;

    /// Return currently mounted rollback Snapper ID (or `0` on normal RW `subvol=root`).
    fn mounted_snapper_id(&self) -> u32;

    /// Create a read-only Snapper snapshot and return its numeric ID.
    fn create_ro_snapshot(&self, description: &str) -> Result<u32, BootctlError>;

    /// Verify a Snapper snapshot has Btrfs property `ro=true`.
    fn verify_snapshot_ro(&self, snapper_id: u32) -> Result<bool, BootctlError>;

    /// Execute interactive `pacman -Syu` package update.
    fn run_pacman_update(&self) -> Result<(), BootctlError>;

    /// Return `true` strictly when running as interactive root (zero-`NOPASSWD` rule).
    fn is_interactive_root(&self) -> bool;

    /// Return `true` when running with UID 0 (and not inside `NULLG_CONFINED`).
    fn is_root_user(&self) -> bool {
        self.is_interactive_root()
    }

    /// Execute read-only `fsck.fat -n` against the ESP block device and return its raw exit code.
    fn run_fsck_vfat_readonly(&self, esp_dir: &Path) -> Result<u32, BootctlError> {
        self.run_fsck_vfat(esp_dir)
    }

    /// Read symlink target of pacman hook mask (or `None` if unmasked).
    fn read_pacman_hook_mask(&self, hook_mask_path: &Path) -> Option<String> {
        fs::symlink_metadata(hook_mask_path)
            .ok()
            .filter(|m| m.file_type().is_symlink())
            .and_then(|_| fs::read_link(hook_mask_path).ok())
            .map(|p| p.display().to_string())
    }

    /// Mask an upstream pacman hook by symlinking `hook_mask_path` -> `/dev/null`.
    fn mask_pacman_hook(&self, hook_mask_path: &Path) -> Result<(), BootctlError> {
        #[cfg(unix)]
        {
            if let Some(parent) = hook_mask_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if let Ok(meta) = fs::symlink_metadata(hook_mask_path) {
                if meta.file_type().is_symlink() {
                    fs::remove_file(hook_mask_path)?;
                } else {
                    return Err(BootctlError::InvalidBootContract(format!(
                        "refusing to overwrite non-symlink pacman hook at {}",
                        hook_mask_path.display()
                    )));
                }
            }
            std::os::unix::fs::symlink("/dev/null", hook_mask_path)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = hook_mask_path;
            Err(BootctlError::SystemTool(
                "pacman hook masking requires Linux/Unix".to_owned(),
            ))
        }
    }

    /// Remove a pacman hook mask symlink if present. Returns `true` if removed.
    fn unmask_pacman_hook(&self, hook_mask_path: &Path) -> Result<bool, BootctlError> {
        match fs::symlink_metadata(hook_mask_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                fs::remove_file(hook_mask_path)?;
                Ok(true)
            }
            Ok(_) => Err(BootctlError::InvalidBootContract(format!(
                "refusing to remove non-symlink pacman hook at {}",
                hook_mask_path.display()
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(BootctlError::from(e)),
        }
    }

    /// Enable `nullg-boot-confirm.service` if `systemctl` is available.
    fn enable_boot_confirm_service(&self) -> Result<bool, BootctlError> {
        Ok(true)
    }

    /// Query `systemctl is-enabled nullg-boot-confirm.service`.
    fn boot_confirm_service_status(&self) -> String {
        "disabled".to_owned()
    }

    /// Flush kernel filesystem buffers (`sync`).
    fn sync_filesystems(&self) {}

    /// Return current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
    fn current_utc_timestamp(&self) -> String;
}

/// Decode an efivarfs binary blob (4-byte EFI attribute header + UTF-16LE string).
#[allow(clippy::chunks_exact_to_as_chunks)]
pub fn decode_efivar_utf16le(raw: &[u8]) -> Option<String> {
    if raw.len() <= 4 {
        return None;
    }
    let body = &raw[4..];
    let mut units = Vec::with_capacity(body.len() / 2);
    for chunk in body.chunks_exact(2) {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    let s = String::from_utf16_lossy(&units);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parse `lower_subvol=snapshots/<N>/snapshot` from `/run/nullg-overlayfs/state`.
#[must_use]
pub fn parse_mounted_snapper_id(state_text: &str) -> u32 {
    for line in state_text.lines() {
        if let Some(subvol) = line.strip_prefix("lower_subvol=") {
            let trimmed = subvol.trim().trim_start_matches('/');
            if let Some(rest) = trimmed.strip_prefix("snapshots/") {
                if let Some(id_str) = rest.strip_suffix("/snapshot") {
                    if let Ok(id) = id_str.parse::<u32>() {
                        return id;
                    }
                }
            }
        }
    }
    0
}

/// Real Linux host implementation of `SystemOps`.
#[derive(Debug, Default, Clone)]
pub struct RealSystemOps {
    pub oneshot_bin: Option<String>,
}

impl RealSystemOps {
    fn oneshot_cmd(&self) -> &str {
        self.oneshot_bin
            .as_deref()
            .unwrap_or(AURORA_LIMINE_ONESHOT_BIN)
    }
}

impl SystemOps for RealSystemOps {
    fn esp_budget(&self, esp_dir: &Path) -> Result<EspBudget, BootctlError> {
        #[cfg(target_os = "linux")]
        {
            let output = Command::new("df")
                .args(["-B1", "--output=size,used,avail"])
                .arg(esp_dir)
                .output()
                .map_err(|e| BootctlError::SystemTool(format!("df failed: {e}")))?;
            if !output.status.success() {
                return Err(BootctlError::SystemTool(format!(
                    "df exited with {:?}",
                    output.status.code()
                )));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let last_line = stdout
                .lines()
                .last()
                .ok_or_else(|| BootctlError::SystemTool("empty df output".to_owned()))?;
            let nums: Vec<u64> = last_line
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            if nums.len() < 2 {
                return Err(BootctlError::SystemTool(format!(
                    "could not parse df output: {last_line:?}"
                )));
            }
            let total_bytes = nums[0];
            let used_bytes = nums[1];
            let nullg_bytes = dir_total_bytes(&esp_dir.join("NullG"))?;
            let fixed_baseline_bytes = used_bytes.saturating_sub(nullg_bytes);
            Ok(EspBudget {
                total_bytes,
                fixed_baseline_bytes,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            use boot_policy_core::{J516S_ESP_TOTAL_BYTES, J516S_FIXED_BASELINE_BYTES};
            let _ = esp_dir;
            Ok(EspBudget {
                total_bytes: J516S_ESP_TOTAL_BYTES,
                fixed_baseline_bytes: J516S_FIXED_BASELINE_BYTES,
            })
        }
    }

    fn run_fsck_vfat(&self, esp_dir: &Path) -> Result<u32, BootctlError> {
        #[cfg(target_os = "linux")]
        {
            let dev_out = Command::new("findmnt")
                .args(["-no", "SOURCE"])
                .arg(esp_dir)
                .output()
                .map_err(|e| BootctlError::SystemTool(format!("findmnt failed: {e}")))?;
            if !dev_out.status.success() {
                return Err(BootctlError::SystemTool(format!(
                    "findmnt failed for {}",
                    esp_dir.display()
                )));
            }
            let esp_dev = String::from_utf8_lossy(&dev_out.stdout).trim().to_owned();
            if esp_dev.is_empty() {
                return Err(BootctlError::SystemTool(format!(
                    "no block device found for ESP {}",
                    esp_dir.display()
                )));
            }
            // Clear FAT dirty bit safely via sync -> umount -> fsck.vfat -a -> mount
            let _ = Command::new("sync").status();
            let umount = Command::new("umount")
                .arg(esp_dir)
                .status()
                .map_err(|e| BootctlError::SystemTool(format!("umount failed: {e}")))?;
            if !umount.success() {
                return Err(BootctlError::SystemTool(format!(
                    "umount {} failed before fsck.vfat",
                    esp_dir.display()
                )));
            }
            let fsck = Command::new("fsck.vfat")
                .args(["-a", &esp_dev])
                .status()
                .map_err(|e| BootctlError::SystemTool(format!("fsck.vfat spawn failed: {e}")));
            let remount = Command::new("mount").arg(esp_dir).status();
            let fsck_status = fsck?;
            if let Ok(ms) = remount {
                if !ms.success() {
                    return Err(BootctlError::SystemTool(format!(
                        "failed to remount {} after fsck.vfat",
                        esp_dir.display()
                    )));
                }
            } else {
                return Err(BootctlError::SystemTool(format!(
                    "failed to spawn mount for {}",
                    esp_dir.display()
                )));
            }
            Ok(fsck_status.code().unwrap_or(255) as u32)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = esp_dir;
            Err(BootctlError::SystemTool(
                "fsck.vfat -a requires Linux host".to_owned(),
            ))
        }
    }

    fn oneshot_set(&self, entry_id: &str) -> Result<(), BootctlError> {
        let status = Command::new(self.oneshot_cmd())
            .args(["set", entry_id])
            .status()
            .map_err(|e| {
                BootctlError::ConfirmationBackend(format!(
                    "{} set failed: {e}",
                    self.oneshot_cmd()
                ))
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(BootctlError::ConfirmationBackend(format!(
                "{} set exited with {:?}",
                self.oneshot_cmd(),
                status.code()
            )))
        }
    }

    fn oneshot_get(&self) -> Result<Option<String>, BootctlError> {
        let out = Command::new(self.oneshot_cmd())
            .arg("get")
            .output()
            .map_err(|e| {
                BootctlError::ConfirmationBackend(format!(
                    "{} get failed: {e}",
                    self.oneshot_cmd()
                ))
            })?;
        if !out.status.success() {
            return Ok(None);
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if val.is_empty() {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }

    fn oneshot_clear(&self) -> Result<(), BootctlError> {
        let status = Command::new(self.oneshot_cmd())
            .arg("clear")
            .status()
            .map_err(|e| {
                BootctlError::ConfirmationBackend(format!(
                    "{} clear failed: {e}",
                    self.oneshot_cmd()
                ))
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(BootctlError::ConfirmationBackend(format!(
                "{} clear exited with {:?}",
                self.oneshot_cmd(),
                status.code()
            )))
        }
    }

    fn read_loader_entry_selected(&self) -> Result<Option<String>, BootctlError> {
        let Ok(raw) = fs::read(LOADER_ENTRY_SELECTED_EFIVAR) else {
            return Ok(None);
        };
        Ok(decode_efivar_utf16le(&raw))
    }

    fn running_kernel_release(&self) -> Result<String, BootctlError> {
        let out = Command::new("uname")
            .arg("-r")
            .output()
            .map_err(|e| BootctlError::SystemTool(format!("uname -r failed: {e}")))?;
        if !out.status.success() {
            return Err(BootctlError::SystemTool("uname -r failed".to_owned()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    fn installed_kernel_release(&self, pkgbase: &str) -> Option<String> {
        let entries = fs::read_dir("/usr/lib/modules").ok()?;
        let mut matches = Vec::new();
        for entry in entries.flatten() {
            let dir = entry.path();
            let pb = dir.join("pkgbase");
            let deps = dir.join("modules.dep");
            if !pb.is_file() || !deps.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&pb) {
                if text.trim() == pkgbase {
                    if let Some(name) = entry.file_name().to_str() {
                        matches.push(name.to_owned());
                    }
                }
            }
        }
        matches.sort();
        matches.pop()
    }

    fn detect_root_uuid(&self) -> Option<String> {
        if let Ok(layout) = fs::read_to_string("/etc/aurora/image-layout") {
            for line in layout.lines() {
                if let Some(val) = line.strip_prefix("root_uuid=") {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                }
            }
        }
        let out = Command::new("findmnt").args(["-no", "UUID", "/"]).output().ok()?;
        if out.status.success() {
            let uuid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !uuid.is_empty() {
                return Some(uuid);
            }
        }
        None
    }

    fn kernel_modules_exist(&self, kernel_release: &str) -> bool {
        Path::new("/usr/lib/modules")
            .join(kernel_release)
            .join("modules.dep")
            .is_file()
    }

    fn mounted_snapper_id(&self) -> u32 {
        match fs::read_to_string(NULLG_OVERLAYFS_STATE) {
            Ok(text) => parse_mounted_snapper_id(&text),
            Err(_) => 0,
        }
    }

    fn create_ro_snapshot(&self, description: &str) -> Result<u32, BootctlError> {
        let out = Command::new("snapper")
            .args([
                "-c",
                "root",
                "create",
                "--type",
                "single",
                "--read-only",
                "--print-number",
                "--description",
                description,
            ])
            .output()
            .map_err(|e| BootctlError::SystemTool(format!("snapper create failed: {e}")))?;
        if !out.status.success() {
            return Err(BootctlError::SystemTool(format!(
                "snapper exited with {:?}",
                out.status.code()
            )));
        }
        let id = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(|e| BootctlError::SystemTool(format!("invalid snapper id: {e}")))?;
        Ok(id)
    }

    fn verify_snapshot_ro(&self, snapper_id: u32) -> Result<bool, BootctlError> {
        let snap_path = format!("/.snapshots/{snapper_id}/snapshot");
        let out = Command::new("btrfs")
            .args(["property", "get", "-ts", &snap_path, "ro"])
            .output()
            .map_err(|e| BootctlError::SystemTool(format!("btrfs property get failed: {e}")))?;
        if !out.status.success() {
            return Ok(false);
        }
        Ok(String::from_utf8_lossy(&out.stdout).contains("ro=true"))
    }

    fn run_pacman_update(&self) -> Result<(), BootctlError> {
        let status = Command::new("pacman")
            .arg("-Syu")
            .status()
            .map_err(|e| BootctlError::SystemTool(format!("pacman -Syu failed: {e}")))?;
        if status.success() {
            Ok(())
        } else {
            Err(BootctlError::SystemTool(format!(
                "pacman -Syu exited with {:?}",
                status.code()
            )))
        }
    }

    fn is_interactive_root(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::io::IsTerminal;
            // Defense-in-depth: never permit privileged updates inside a confined agent sandbox.
            if std::env::var_os("NULLG_CONFINED").is_some() {
                return false;
            }
            if !std::io::stdin().is_terminal() {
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

    fn run_fsck_vfat_readonly(&self, esp_dir: &Path) -> Result<u32, BootctlError> {
        #[cfg(target_os = "linux")]
        {
            let dev_out = Command::new("findmnt")
                .args(["-no", "SOURCE"])
                .arg(esp_dir)
                .output()
                .map_err(|e| BootctlError::SystemTool(format!("findmnt failed: {e}")))?;
            if !dev_out.status.success() {
                return Err(BootctlError::SystemTool(format!(
                    "findmnt failed for {}",
                    esp_dir.display()
                )));
            }
            let esp_dev = String::from_utf8_lossy(&dev_out.stdout).trim().to_owned();
            if esp_dev.is_empty() {
                return Err(BootctlError::SystemTool(format!(
                    "no block device found for ESP {}",
                    esp_dir.display()
                )));
            }
            let status = Command::new("fsck.fat")
                .args(["-n", &esp_dev])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|e| BootctlError::SystemTool(format!("fsck.fat -n spawn failed: {e}")))?;
            Ok(status.code().unwrap_or(255) as u32)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = esp_dir;
            Err(BootctlError::SystemTool(
                "fsck.fat -n requires Linux host".to_owned(),
            ))
        }
    }

    fn enable_boot_confirm_service(&self) -> Result<bool, BootctlError> {
        #[cfg(target_os = "linux")]
        {
            match Command::new("systemctl")
                .args(["enable", "nullg-boot-confirm.service"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            {
                Ok(status) => Ok(status.success()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(BootctlError::SystemTool(format!(
                    "systemctl enable failed: {e}"
                ))),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }

    fn boot_confirm_service_status(&self) -> String {
        #[cfg(target_os = "linux")]
        {
            if let Ok(out) = Command::new("systemctl")
                .args(["is-enabled", "nullg-boot-confirm.service"])
                .output()
            {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !s.is_empty() {
                    return s;
                }
            }
            "disabled".to_owned()
        }
        #[cfg(not(target_os = "linux"))]
        {
            "disabled".to_owned()
        }
    }

    fn sync_filesystems(&self) {
        #[cfg(target_os = "linux")]
        {
            let _ = Command::new("sync").status();
        }
    }

    fn current_utc_timestamp(&self) -> String {
        if let Ok(out) = Command::new("date")
            .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !s.is_empty() {
                    return s;
                }
            }
        }
        "1970-01-01T00:00:00Z".to_owned()
    }
}
