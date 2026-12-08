//! Atomic FAT32 staging, streaming SHA-256 verification, and Stage 2 backup
//! protection (`m1n1/boot.bin.old` / `m1n1/boot-ctxr.bin.old`).
//!
//! Zero `unsafe` code (`#![forbid(unsafe_code)]`).

use crate::error::BootctlError;
use crate::schema::{GenerationManifest, ManifestProtocol};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Stage 2 (`m1n1`/`aura`) backup status on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2Status {
    pub boot_bin_present: bool,
    pub boot_old_preserved: bool,
    pub active_name: Option<String>,
    pub backup_name: Option<String>,
}

/// Atomically write `data` to `target_path` using `<filename>.new`, `sync_all()`,
/// atomic `rename()`, and parent directory fsync on Unix.
pub fn atomic_write_file(target_path: &Path, data: &[u8]) -> Result<(), BootctlError> {
    if is_protected_stage2_path(target_path) {
        return Err(BootctlError::ProtectedPath(format!(
            "refusing to write Stage 2 firmware path {}",
            target_path.display()
        )));
    }
    let parent = target_path
        .parent()
        .ok_or_else(|| BootctlError::Io("target path has no parent directory".to_owned()))?;
    fs::create_dir_all(parent)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BootctlError::Io("invalid UTF-8 target filename".to_owned()))?;
    let tmp_path = parent.join(format!("{file_name}.new"));

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    fs::rename(&tmp_path, target_path)?;
    sync_parent_dir(parent)?;
    Ok(())
}

/// Atomically copy `src` into `dst` (via `dst.new` + `sync_all()` + `rename()`)
/// and return `(bytes_copied, sha256_hex)`.
pub fn atomic_copy_and_hash(src: &Path, dst: &Path) -> Result<(u64, String), BootctlError> {
    if is_protected_stage2_path(dst) {
        return Err(BootctlError::ProtectedPath(format!(
            "refusing to overwrite Stage 2 firmware path {}",
            dst.display()
        )));
    }
    let parent = dst
        .parent()
        .ok_or_else(|| BootctlError::Io("destination path has no parent".to_owned()))?;
    fs::create_dir_all(parent)?;

    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BootctlError::Io("invalid UTF-8 destination filename".to_owned()))?;
    let tmp_path = parent.join(format!("{file_name}.new"));

    let mut reader = File::open(src)?;
    let mut writer = File::create(&tmp_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    writer.sync_all()?;
    drop(writer);

    fs::rename(&tmp_path, dst)?;
    sync_parent_dir(parent)?;
    Ok((total, hex_lower(&hasher.finalize())))
}

/// Fsync a parent directory on Unix platforms so FAT32 directory entries are
/// persisted across sudden resets.
fn sync_parent_dir(dir: &Path) -> Result<(), BootctlError> {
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

/// Compute lowercase 64-hex SHA-256 of a file using bounded streaming reads.
pub fn sha256_file(path: &Path) -> Result<(u64, String), BootctlError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex_lower(&hasher.finalize())))
}

/// Compute lowercase 64-hex SHA-256 of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Resolve an ESP-relative path (like `"/NullG/gen-0001/Image"`) safely under `esp_dir`.
/// Rejects path traversal, NUL bytes, backslashes, and symlink components under `esp_dir`.
pub fn resolve_esp_path(esp_dir: &Path, esp_rel: &str) -> Result<PathBuf, BootctlError> {
    if !esp_rel.starts_with('/')
        || esp_rel.contains("..")
        || esp_rel.contains('\\')
        || esp_rel.contains('\0')
    {
        return Err(BootctlError::InvalidBootContract(format!(
            "unsafe ESP relative path: {esp_rel:?}"
        )));
    }
    let rel_stripped = esp_rel.trim_start_matches('/');
    if rel_stripped.is_empty() {
        return Err(BootctlError::InvalidBootContract(
            "ESP relative path cannot point to ESP root".to_owned(),
        ));
    }
    let mut cur = esp_dir.to_path_buf();
    for comp in Path::new(rel_stripped).components() {
        match comp {
            std::path::Component::Normal(part) => {
                cur.push(part);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(BootctlError::InvalidBootContract(format!(
                            "refusing symlink in ESP path: {}",
                            cur.display()
                        )));
                    }
                }
            }
            _ => {
                return Err(BootctlError::InvalidBootContract(format!(
                    "unsafe ESP path component in {esp_rel:?}"
                )));
            }
        }
    }
    Ok(cur)
}

/// Verify all artifacts referenced by `manifest` exist on `esp_dir` and match
/// their recorded 64-hex SHA-256 digests, enforcing zero CTXR double storage.
pub fn verify_manifest_artifacts(
    esp_dir: &Path,
    manifest: &GenerationManifest,
) -> Result<u64, BootctlError> {
    let mut total_bytes: u64 = 0;

    match manifest.protocol {
        ManifestProtocol::Linux => {
            if manifest.esp_uki_path.is_some() {
                return Err(BootctlError::Policy(
                    boot_policy_core::PolicyError::DuplicateArtifactOnCtxr,
                ));
            }
            let img_rel = manifest.esp_image_path.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_image_path",
                    manifest.generation_id
                ))
            })?;
            let img_sha = manifest.esp_image_sha256.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_image_sha256",
                    manifest.generation_id
                ))
            })?;
            let initrd_rel = manifest.esp_initramfs_path.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_initramfs_path",
                    manifest.generation_id
                ))
            })?;
            let initrd_sha = manifest.esp_initramfs_sha256.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_initramfs_sha256",
                    manifest.generation_id
                ))
            })?;

            let (img_bytes, initrd_bytes) = std::thread::scope(|s| {
                let h_img = s.spawn(|| verify_single_file(esp_dir, img_rel, img_sha, "Image"));
                let h_initrd =
                    s.spawn(|| verify_single_file(esp_dir, initrd_rel, initrd_sha, "initramfs.img"));
                let img_res = h_img.join().map_err(|_| {
                    BootctlError::IntegrityFailed("Image verification thread panicked".to_owned())
                })??;
                let initrd_res = h_initrd.join().map_err(|_| {
                    BootctlError::IntegrityFailed(
                        "initramfs.img verification thread panicked".to_owned(),
                    )
                })??;
                Ok::<(u64, u64), BootctlError>((img_res, initrd_res))
            })?;
            total_bytes = total_bytes.saturating_add(img_bytes).saturating_add(initrd_bytes);
        }
        ManifestProtocol::Efi => {
            if manifest.esp_image_path.is_some() || manifest.esp_initramfs_path.is_some() {
                return Err(BootctlError::Policy(
                    boot_policy_core::PolicyError::DuplicateArtifactOnCtxr,
                ));
            }
            let uki_rel = manifest.esp_uki_path.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_uki_path",
                    manifest.generation_id
                ))
            })?;
            let uki_sha = manifest.esp_uki_sha256.as_deref().ok_or_else(|| {
                BootctlError::IntegrityFailed(format!(
                    "gen {} missing esp_uki_sha256",
                    manifest.generation_id
                ))
            })?;
            total_bytes = total_bytes
                .saturating_add(verify_single_file(esp_dir, uki_rel, uki_sha, "linux.efi")?);
        }
    }

    Ok(total_bytes)
}

fn verify_single_file(
    esp_dir: &Path,
    esp_rel: &str,
    expected_sha: &str,
    label: &str,
) -> Result<u64, BootctlError> {
    if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BootctlError::IntegrityFailed(format!(
            "{label} manifest SHA-256 is malformed: {expected_sha:?}"
        )));
    }
    let full = resolve_esp_path(esp_dir, esp_rel)?;
    if !full.is_file() {
        return Err(BootctlError::IntegrityFailed(format!(
            "{label} missing on ESP at {}",
            full.display()
        )));
    }
    let (bytes, actual) = sha256_file(&full)?;
    if bytes == 0 {
        return Err(BootctlError::IntegrityFailed(format!(
            "{label} at {} is empty (0 bytes)",
            full.display()
        )));
    }
    if !actual.eq_ignore_ascii_case(expected_sha) {
        return Err(BootctlError::IntegrityFailed(format!(
            "{label} SHA-256 mismatch at {}: expected {}, got {}",
            full.display(),
            expected_sha,
            actual
        )));
    }
    Ok(bytes)
}

/// Inspect Stage 2 (`m1n1/boot.bin` + `.old` or `m1n1/boot-ctxr.bin` + `.old`).
/// Never creates, modifies, or deletes any file under `m1n1/`.
#[must_use]
pub fn check_stage2_status(esp_dir: &Path) -> Stage2Status {
    let m1n1 = esp_dir.join("m1n1");
    let ctxr = m1n1.join("boot-ctxr.bin");
    let std_bin = m1n1.join("boot.bin");

    if is_nonempty_file(&ctxr) {
        let old = m1n1.join("boot-ctxr.bin.old");
        return Stage2Status {
            boot_bin_present: true,
            boot_old_preserved: is_nonempty_file(&old),
            active_name: Some("m1n1/boot-ctxr.bin".to_owned()),
            backup_name: Some("m1n1/boot-ctxr.bin.old".to_owned()),
        };
    }

    if is_nonempty_file(&std_bin) {
        let old = m1n1.join("boot.bin.old");
        return Stage2Status {
            boot_bin_present: true,
            boot_old_preserved: is_nonempty_file(&old),
            active_name: Some("m1n1/boot.bin".to_owned()),
            backup_name: Some("m1n1/boot.bin.old".to_owned()),
        };
    }

    Stage2Status {
        boot_bin_present: false,
        boot_old_preserved: false,
        active_name: None,
        backup_name: None,
    }
}

fn is_nonempty_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

/// Returns `true` if `path` touches `m1n1/` or a `.old` Stage 2 firmware backup.
#[must_use]
pub fn is_protected_stage2_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str() {
            if s.eq_ignore_ascii_case("m1n1")
                || s.eq_ignore_ascii_case("boot.bin")
                || s.eq_ignore_ascii_case("boot.bin.old")
                || s.eq_ignore_ascii_case("boot-ctxr.bin")
                || s.eq_ignore_ascii_case("boot-ctxr.bin.old")
            {
                return true;
            }
        }
    }
    false
}

/// Measure total recursive byte size of a directory on the ESP.
pub fn dir_total_bytes(dir: &Path) -> Result<u64, BootctlError> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut sum: u64 = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            sum = sum.saturating_add(meta.len());
        } else if meta.is_dir() {
            sum = sum.saturating_add(dir_total_bytes(&entry.path())?);
        }
    }
    Ok(sum)
}

/// Safely remove a pruned/aborted NullG generation directory under `ESP/NullG/gen-XXXX`.
/// Refuses to delete anything outside `ESP/NullG/gen-*` or any protected Stage 2 path.
pub fn remove_generation_dir_safely(esp_dir: &Path, gen_id: u32) -> Result<(), BootctlError> {
    let target = esp_dir.join("NullG").join(format!("gen-{gen_id:04}"));
    if is_protected_stage2_path(&target) {
        return Err(BootctlError::ProtectedPath(format!(
            "refusing to delete protected path {}",
            target.display()
        )));
    }
    if target.exists() {
        fs::remove_dir_all(&target)?;
        if let Some(parent) = target.parent() {
            sync_parent_dir(parent)?;
        }
    }
    Ok(())
}
