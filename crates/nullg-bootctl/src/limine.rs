//! Deterministic Limine (`ESP/limine.conf`) renderer.
//!
//! Enforces every NullG v3.2 Gate 0C & `boot-policy-core` invariant:
//! - `default_entry` ALWAYS resolves via `boot_policy_core::limine_default_gen(&policy)`
//!   (NEVER an unconfirmed trial!).
//! - Emits **ZERO `dtb_path`** directives (hard error on any input/output violation).
//! - Preserves `aurora-btrfs-v1` (`rw rootflags=subvol=root` or
//!   `ro rootflags=subvol=snapshots/<snapper_id>/snapshot`), `console=tty0`,
//!   and `plymouth.ignore-serial-consoles`.
//! - Uses lockstep `kernel_path` + `module_path` for `protocol: linux`, or
//!   single `image_path` for CTXR M4+ `protocol: efi` (never duplicate raw artifacts).

use crate::error::BootctlError;
use crate::schema::{
    contains_forbidden_dtb_path, contains_multi_disk_probe, limine_entry_id, parse_root_target,
    GenerationManifest, ManifestProtocol,
};
use boot_policy_core::{limine_default_gen, BootSystemState, RootTarget};

/// Options controlling rendered `ESP/limine.conf` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimineRenderOptions {
    /// Limine menu timeout in seconds (default: `5`).
    pub timeout_secs: u32,
    /// Optional per-entry extra kernel cmdline tokens keyed by `generation_id`.
    pub extra_cmdline_by_gen: Vec<(u32, String)>,
}

impl Default for LimineRenderOptions {
    fn default() -> Self {
        Self {
            timeout_secs: 5,
            extra_cmdline_by_gen: Vec::new(),
        }
    }
}

/// Output of rendering `ESP/limine.conf`, including the exact default entry ID
/// and ordered entry IDs for `aurora-limine-oneshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedLimineConfig {
    /// Complete deterministic text of `ESP/limine.conf`.
    pub content: String,
    /// 1-based Limine `default_entry` index (always points to `active_confirmed_gen`).
    pub default_entry_index: usize,
    /// Generation ID targeted by `default_entry`.
    pub default_generation_id: u32,
    /// Ordered `(generation_id, limine_entry_id)` table matching menu order.
    pub entries: Vec<(u32, String)>,
}

/// Build the kernel `cmdline` string for a generation manifest, strictly
/// enforcing `aurora-btrfs-v1`, `console=tty0`, `plymouth.ignore-serial-consoles`,
/// zero `dtb_path`, and zero multi-disk probe tokens.
pub fn build_kernel_cmdline(
    manifest: &GenerationManifest,
    extra_cmdline: &str,
) -> Result<String, BootctlError> {
    if manifest.root_uuid.trim().is_empty() {
        return Err(BootctlError::InvalidBootContract(
            "root_uuid must not be empty".to_owned(),
        ));
    }
    if contains_forbidden_dtb_path(extra_cmdline) {
        return Err(BootctlError::DtbPathForbidden(
            "extra_cmdline contains forbidden dtb_path".to_owned(),
        ));
    }
    if contains_multi_disk_probe(extra_cmdline) {
        return Err(BootctlError::InvalidBootContract(
            "extra_cmdline contains forbidden multi-disk probe".to_owned(),
        ));
    }

    let (target, subvol_ok) = parse_root_target(manifest)?;
    if !subvol_ok {
        return Err(BootctlError::InvalidBootContract(format!(
            "aurora-btrfs-v1 contract violated: root_subvol='{}', root_ro={}, snapper_id={}",
            manifest.root_subvol, manifest.root_ro, manifest.snapper_id
        )));
    }

    let root_clause = match target {
        RootTarget::NormalRwRoot => {
            format!("root=UUID={} rw rootflags=subvol=root", manifest.root_uuid)
        }
        RootTarget::SnapshotRoOverlay => format!(
            "root=UUID={} ro rootflags=subvol=snapshots/{}/snapshot",
            manifest.root_uuid, manifest.snapper_id
        ),
    };

    let mut parts = vec![
        root_clause,
        "console=tty0".to_owned(),
        "plymouth.ignore-serial-consoles".to_owned(),
        "quiet".to_owned(),
        "loglevel=3".to_owned(),
        "rd.udev.log_level=3".to_owned(),
        "systemd.show_status=auto".to_owned(),
    ];

    let trimmed_extra = extra_cmdline.trim();
    if !trimmed_extra.is_empty() {
        for tok in trimmed_extra.split_whitespace() {
            if matches!(
                tok,
                "console=tty0"
                    | "plymouth.ignore-serial-consoles"
                    | "quiet"
                    | "loglevel=3"
                    | "rd.udev.log_level=3"
                    | "systemd.show_status=auto"
            ) {
                continue;
            }
            if tok.contains("subvol=@") {
                return Err(BootctlError::InvalidBootContract(format!(
                    "forbidden subvol=@ override in extra_cmdline: {tok}"
                )));
            }
            parts.push(tok.to_owned());
        }
    }

    Ok(parts.join(" "))
}

fn validate_esp_rel_path(label: &str, path: &str) -> Result<String, BootctlError> {
    if path.is_empty() || !path.starts_with('/') || path.contains("..") || path.contains('\n') {
        return Err(BootctlError::InvalidBootContract(format!(
            "invalid ESP path for {label}: {path:?}"
        )));
    }
    if contains_forbidden_dtb_path(path) {
        return Err(BootctlError::DtbPathForbidden(format!(
            "{label} contains forbidden dtb_path"
        )));
    }
    if contains_multi_disk_probe(path) {
        return Err(BootctlError::InvalidBootContract(format!(
            "{label} contains forbidden multi-disk probe: {path}"
        )));
    }
    Ok(format!("boot():{path}"))
}

/// Assert that rendered `limine.conf` text contains zero `dtb_path` directives.
pub fn assert_zero_dtb_path(limine_conf: &str) -> Result<(), BootctlError> {
    if contains_forbidden_dtb_path(limine_conf) {
        return Err(BootctlError::DtbPathForbidden(
            "rendered limine.conf contains forbidden dtb_path directive".to_owned(),
        ));
    }
    Ok(())
}

/// Deterministically render `ESP/limine.conf` from the verified `BootSystemState`
/// and corresponding `GenerationManifest` list.
///
/// Ordering rule:
/// - Entry `1` (`default_entry: 1`) is ALWAYS the `boot_policy_core::limine_default_gen`
///   confirmed generation!
/// - Remaining generations are ordered deterministically: pending trial next (for
///   visibility & one-shot boot via `aurora-limine-oneshot`), then older confirmed
///   fallbacks descending by `generation_id`.
pub fn render_limine_conf(
    policy: &BootSystemState,
    manifests: &[GenerationManifest],
    opts: &LimineRenderOptions,
) -> Result<RenderedLimineConfig, BootctlError> {
    let default_gen = limine_default_gen(policy);
    if default_gen == 0 {
        return Err(BootctlError::Policy(
            boot_policy_core::PolicyError::InvalidState,
        ));
    }
    // Defense-in-depth: default_entry must NEVER resolve to pending_trial_gen.
    if policy.pending_trial_gen != 0 && default_gen == policy.pending_trial_gen {
        return Err(BootctlError::InvalidBootContract(
            "default_entry resolved to pending_trial_gen".to_owned(),
        ));
    }

    let default_manifest = manifests
        .iter()
        .find(|m| m.generation_id == default_gen)
        .ok_or_else(|| {
            BootctlError::Schema(format!(
                "missing manifest for active_confirmed_gen={default_gen}"
            ))
        })?;

    // Order entries deterministically: default confirmed gen FIRST (entry 1, with
    // companion RO Rollback at entry 2 when `!root_ro && snapper_id > 0`), then
    // pending trial (if present), then older confirmed slots descending.
    let mut ordered: Vec<&GenerationManifest> = vec![default_manifest];
    let mut cross_kernel_trial = false;
    if policy.pending_trial_gen != 0 {
        let trial_manifest = manifests
            .iter()
            .find(|m| m.generation_id == policy.pending_trial_gen)
            .ok_or_else(|| {
                BootctlError::Schema(format!(
                    "missing manifest for pending_trial_gen={}",
                    policy.pending_trial_gen
                ))
            })?;
        cross_kernel_trial = trial_manifest.kernel_release != default_manifest.kernel_release;
        ordered.push(trial_manifest);
    }

    // When a pending trial upgrades the kernel release (`trial.kernel_release !=
    // confirmed.kernel_release`), `pacman -Syu` has already replaced RW `subvol=root`'s
    // `/usr/lib/modules/<old>` with `<new>`. Pin `default_entry` to entry 2 (the
    // confirmed generation's immutable lockstep RO Rollback Snap + `btrfs-overlayfs`)
    // so if the new kernel trial fails/halts, the automatic fallback boots with
    // lockstep modules (TB4, Wi-Fi, USB HID, niri) instead of a kernel/module mismatch.
    // Once confirmed or rolled back (`pending_trial_gen == 0`), `default_entry`
    // immediately returns to entry 1 (`Confirmed RW`).
    let default_entry_index = if cross_kernel_trial
        && default_manifest.protocol == ManifestProtocol::Linux
        && !default_manifest.root_ro
        && default_manifest.snapper_id > 0
    {
        2
    } else {
        1
    };

    let mut others: Vec<&GenerationManifest> = manifests
        .iter()
        .filter(|m| {
            m.generation_id != default_gen && m.generation_id != policy.pending_trial_gen
        })
        .collect();
    others.sort_by_key(|a| std::cmp::Reverse(a.generation_id));
    ordered.extend(others);

    let mut out = String::new();
    out.push_str("# Generated deterministically by nullg-bootctl (NullG v3.2)\n");
    out.push_str("# Inherits Aura/U-Boot runtime devicetree; default_entry pinned to confirmed generation.\n");
    out.push_str(&format!("timeout: {}\n", opts.timeout_secs));
    out.push_str(&format!("default_entry: {default_entry_index}\n"));
    out.push_str("remember_last_entry: no\n");

    let mut entry_table = Vec::with_capacity(ordered.len());

    for manifest in ordered {
        let title = manifest.limine_entry_title.trim();
        if title.is_empty() || title.contains('\n') || title.contains('\r') {
            return Err(BootctlError::Schema(format!(
                "invalid limine_entry_title for gen {}",
                manifest.generation_id
            )));
        }
        let expected_id = limine_entry_id(title);
        if !manifest.limine_entry_id.is_empty() && manifest.limine_entry_id != expected_id {
            return Err(BootctlError::Schema(format!(
                "limine_entry_id mismatch for gen {}: '{}' != '{}'",
                manifest.generation_id, manifest.limine_entry_id, expected_id
            )));
        }

        let extra = opts
            .extra_cmdline_by_gen
            .iter()
            .find(|(gid, _)| *gid == manifest.generation_id)
            .map(|(_, s)| s.as_str())
            .unwrap_or("");
        let cmdline = build_kernel_cmdline(manifest, extra)?;

        out.push('\n');
        out.push_str(&format!("/{title}\n"));
        match manifest.protocol {
            ManifestProtocol::Linux => {
                if manifest.esp_uki_path.is_some() {
                    return Err(BootctlError::Policy(
                        boot_policy_core::PolicyError::DuplicateArtifactOnCtxr,
                    ));
                }
                let kernel_rel = manifest.esp_image_path.as_deref().ok_or_else(|| {
                    BootctlError::Schema(format!(
                        "gen {} protocol=linux missing esp_image_path",
                        manifest.generation_id
                    ))
                })?;
                let initrd_rel = manifest.esp_initramfs_path.as_deref().ok_or_else(|| {
                    BootctlError::Schema(format!(
                        "gen {} protocol=linux missing esp_initramfs_path",
                        manifest.generation_id
                    ))
                })?;
                let kernel_uri = validate_esp_rel_path("esp_image_path", kernel_rel)?;
                let initrd_uri = validate_esp_rel_path("esp_initramfs_path", initrd_rel)?;
                out.push_str("    protocol: linux\n");
                out.push_str(&format!("    kernel_path: {kernel_uri}\n"));
                out.push_str(&format!("    module_path: {initrd_uri}\n"));
                out.push_str(&format!("    cmdline: {cmdline}\n"));

                // Zero-ESP-cost companion RO Rollback entry whenever a Normal RW Linux
                // generation pairs with a pre-update immutable Snapper snapshot.
                if !manifest.root_ro && manifest.snapper_id > 0 {
                    let mut ro_manifest = manifest.clone();
                    ro_manifest.root_ro = true;
                    ro_manifest.root_subvol =
                        format!("snapshots/{}/snapshot", manifest.snapper_id);
                    let ro_cmdline = build_kernel_cmdline(&ro_manifest, extra)?;
                    let ro_title = format!(
                        "NullG Gen {:04} RO Rollback Snap {}",
                        manifest.generation_id, manifest.snapper_id
                    );
                    out.push('\n');
                    out.push_str(&format!("/{ro_title}\n"));
                    out.push_str("    protocol: linux\n");
                    out.push_str(&format!("    kernel_path: {kernel_uri}\n"));
                    out.push_str(&format!("    module_path: {initrd_uri}\n"));
                    out.push_str(&format!("    cmdline: {ro_cmdline}\n"));
                }
            }
            ManifestProtocol::Efi => {
                if manifest.esp_image_path.is_some() || manifest.esp_initramfs_path.is_some() {
                    return Err(BootctlError::Policy(
                        boot_policy_core::PolicyError::DuplicateArtifactOnCtxr,
                    ));
                }
                let uki_rel = manifest.esp_uki_path.as_deref().ok_or_else(|| {
                    BootctlError::Schema(format!(
                        "gen {} protocol=efi missing esp_uki_path",
                        manifest.generation_id
                    ))
                })?;
                let uki_uri = validate_esp_rel_path("esp_uki_path", uki_rel)?;
                out.push_str("    protocol: efi\n");
                out.push_str(&format!("    image_path: {uki_uri}\n"));
                out.push_str(&format!("    cmdline: {cmdline}\n"));
            }
        }
        entry_table.push((manifest.generation_id, expected_id));
    }

    // Post-condition hard assertion: ZERO dtb_path directives in output!
    assert_zero_dtb_path(&out)?;

    Ok(RenderedLimineConfig {
        content: out,
        default_entry_index,
        default_generation_id: default_gen,
        entries: entry_table,
    })
}
