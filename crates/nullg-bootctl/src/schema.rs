//! Gate 0C v1 JSON schemas (`manifest.json` and `state.json`) and bidirectional
//! mapping to/from `boot-policy-core`.
//!
//! Matches `docs/gates/GATE_0C_ROLLBACK.md` lines 123–159 field-for-field.

use crate::error::BootctlError;
use boot_policy_core::{
    empty_slot, BootProtocol, BootSystemState, ConfirmationBackend, EspBudget, GenState,
    GenerationSlot, RootTarget, MAX_GENERATIONS, MIN_ESP_FREE_PCT, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};

/// Generation lifecycle state serialized in `ESP/NullG/gen-<id:04>/manifest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestState {
    Empty,
    PendingTrial,
    Confirmed,
}

impl From<GenState> for ManifestState {
    fn from(value: GenState) -> Self {
        match value {
            GenState::Empty => Self::Empty,
            GenState::PendingTrial => Self::PendingTrial,
            GenState::Confirmed => Self::Confirmed,
        }
    }
}

impl From<ManifestState> for GenState {
    fn from(value: ManifestState) -> Self {
        match value {
            ManifestState::Empty => Self::Empty,
            ManifestState::PendingTrial => Self::PendingTrial,
            ManifestState::Confirmed => Self::Confirmed,
        }
    }
}

/// Boot protocol serialized in `manifest.json` (`"linux"` or `"efi"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestProtocol {
    Linux,
    Efi,
}

impl From<BootProtocol> for ManifestProtocol {
    fn from(value: BootProtocol) -> Self {
        match value {
            BootProtocol::Linux => Self::Linux,
            BootProtocol::EfiUki => Self::Efi,
        }
    }
}

impl From<ManifestProtocol> for BootProtocol {
    fn from(value: ManifestProtocol) -> Self {
        match value {
            ManifestProtocol::Linux => Self::Linux,
            ManifestProtocol::Efi => Self::EfiUki,
        }
    }
}

/// Confirmation backend serialized in `ESP/NullG/state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmationBackendJson {
    #[serde(rename = "hybrid-ubootvar-atomic-rename")]
    HybridUbootvarAtomicRename,
    #[serde(rename = "atomic-rename-only")]
    AtomicRenameOnly,
}

impl From<ConfirmationBackend> for ConfirmationBackendJson {
    fn from(value: ConfirmationBackend) -> Self {
        match value {
            ConfirmationBackend::HybridUbootvarAtomicRename => Self::HybridUbootvarAtomicRename,
            ConfirmationBackend::AtomicRenameOnly => Self::AtomicRenameOnly,
        }
    }
}

impl From<ConfirmationBackendJson> for ConfirmationBackend {
    fn from(value: ConfirmationBackendJson) -> Self {
        match value {
            ConfirmationBackendJson::HybridUbootvarAtomicRename => Self::HybridUbootvarAtomicRename,
            ConfirmationBackendJson::AtomicRenameOnly => Self::AtomicRenameOnly,
        }
    }
}

/// Exact Gate 0C v1 schema for `ESP/NullG/gen-<id:04>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub schema_version: u32,
    pub generation_id: u32,
    pub state: ManifestState,
    pub pkgbase: String,
    pub kernel_release: String,
    pub protocol: ManifestProtocol,
    pub esp_image_path: Option<String>,
    pub esp_image_sha256: Option<String>,
    pub esp_initramfs_path: Option<String>,
    pub esp_initramfs_sha256: Option<String>,
    pub esp_uki_path: Option<String>,
    pub esp_uki_sha256: Option<String>,
    pub root_uuid: String,
    pub root_subvol: String,
    pub root_ro: bool,
    pub snapper_id: u32,
    pub limine_entry_title: String,
    pub limine_entry_id: String,
    pub created_at_utc: String,
    pub confirmed_at_utc: Option<String>,
}

/// Exact Gate 0C v1 schema for `ESP/NullG/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspCoordinatorState {
    pub schema_version: u32,
    pub active_confirmed_generation: u32,
    pub pending_trial_generation: Option<u32>,
    pub confirmation_backend: ConfirmationBackendJson,
    pub max_generations: usize,
    pub min_esp_free_percent: u64,
}

impl EspCoordinatorState {
    /// Construct a canonical v1 coordinator state.
    #[must_use]
    pub fn new(
        active_confirmed_generation: u32,
        pending_trial_generation: Option<u32>,
        backend: ConfirmationBackend,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            active_confirmed_generation,
            pending_trial_generation,
            confirmation_backend: backend.into(),
            max_generations: MAX_GENERATIONS,
            min_esp_free_percent: MIN_ESP_FREE_PCT,
        }
    }
}

/// Format the canonical generation directory name (`gen-0001`, `gen-0002`, ...).
#[must_use]
pub fn gen_dir_name(gen_id: u32) -> String {
    format!("gen-{gen_id:04}")
}

/// Convert a Limine entry title into the exact Limine 12.x BLI / `aurora-limine-oneshot`
/// entry ID convention (`common/menu.c::bli_entry_base_id`):
/// - Keeps `[0-9A-Za-z+_.@-]`
/// - Maps `'/'` to `'.'`
/// - Maps all other characters (spaces, parentheses, commas, `#`, etc.) to `'-'`
#[must_use]
pub fn limine_entry_id(title: &str) -> String {
    let trimmed = title.strip_prefix('/').unwrap_or(title);
    let mut out: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '+' | '_' | '.' | '@' | '-') {
                c
            } else if c == '/' {
                '.'
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() || out == "." || out == ".." {
        out.push('-');
    }
    out
}

/// Validate `aurora-btrfs-v1` subvolume contract for a manifest.
///
/// Permits strictly:
/// - Normal RW boot: `root_subvol == "root"` and `!root_ro` -> `RootTarget::NormalRwRoot`
/// - Rollback RO boot: `root_subvol == format!("snapshots/{}/snapshot", snapper_id)` with
///   `snapper_id > 0` and `root_ro` -> `RootTarget::SnapshotRoOverlay`
///
/// Rejects `@`, `@home`, empty subvol, or mismatched `root_ro` flags.
pub fn parse_root_target(manifest: &GenerationManifest) -> Result<(RootTarget, bool), BootctlError> {
    if manifest.root_subvol == "root" && !manifest.root_ro {
        return Ok((RootTarget::NormalRwRoot, true));
    }
    if manifest.root_ro && manifest.snapper_id > 0 {
        let expected = format!("snapshots/{}/snapshot", manifest.snapper_id);
        if manifest.root_subvol == expected {
            return Ok((RootTarget::SnapshotRoOverlay, true));
        }
    }
    Ok((
        if manifest.root_ro {
            RootTarget::SnapshotRoOverlay
        } else {
            RootTarget::NormalRwRoot
        },
        false,
    ))
}

/// Check whether a string or path contains a forbidden `dtb_path` directive.
#[must_use]
pub fn contains_forbidden_dtb_path(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("dtb_path") {
            let rest = trimmed[8..].trim_start();
            rest.starts_with(':') || rest.starts_with('=')
        } else {
            false
        }
    }) || text.to_ascii_lowercase().contains("dtb_path:")
        || text.to_ascii_lowercase().contains("dtb_path=")
}

/// Check whether a path or extra cmdline attempts forbidden multi-disk probing.
#[must_use]
pub fn contains_multi_disk_probe(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("hdd(")
        || lower.contains("odd(")
        || lower.contains("guid(")
        || lower.contains("uuid(")
        || lower.contains("multi_disk_probe")
}

/// Convert a Gate 0C v1 `GenerationManifest` plus measured ESP byte size and
/// runtime lockstep check into a `boot_policy_core::GenerationSlot`.
pub fn manifest_to_slot(
    manifest: &GenerationManifest,
    esp_bytes: u64,
    lockstep_valid: bool,
    extra_cmdline: &str,
) -> Result<GenerationSlot, BootctlError> {
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(BootctlError::Schema(format!(
            "unsupported manifest schema_version={} (expected {SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    let (root_target, preserves_root_subvol_contract) = parse_root_target(manifest)?;
    let has_raw_kernel_and_initrd =
        manifest.esp_image_path.is_some() && manifest.esp_initramfs_path.is_some();
    let has_uki = manifest.esp_uki_path.is_some();

    let combined_paths = format!(
        "{}\n{}\n{}\n{}",
        manifest.esp_image_path.as_deref().unwrap_or(""),
        manifest.esp_initramfs_path.as_deref().unwrap_or(""),
        manifest.esp_uki_path.as_deref().unwrap_or(""),
        extra_cmdline
    );

    let has_dtb_path = contains_forbidden_dtb_path(&combined_paths);
    let has_multi_disk_probe = contains_multi_disk_probe(&combined_paths);

    Ok(GenerationSlot {
        occupied: true,
        generation_id: manifest.generation_id,
        state: manifest.state.into(),
        protocol: manifest.protocol.into(),
        root_target,
        snapper_id: manifest.snapper_id,
        esp_bytes,
        has_raw_kernel_and_initrd,
        has_uki,
        lockstep_valid,
        has_dtb_path,
        has_multi_disk_probe,
        has_console_tty0: true,
        has_plymouth_ignore_serial: true,
        preserves_root_subvol_contract,
    })
}

/// Build a `boot_policy_core::BootSystemState` from `EspCoordinatorState`,
/// loaded manifests + measured ESP sizes, Stage 2 status, and ESP budget.
#[allow(clippy::too_many_arguments)]
pub fn to_policy_state(
    coord: &EspCoordinatorState,
    manifests_with_sizes: &[(GenerationManifest, u64, bool)],
    mounted_snapper_id: u32,
    stage2_boot_bin_present: bool,
    stage2_boot_old_preserved: bool,
    esp: EspBudget,
) -> Result<BootSystemState, BootctlError> {
    if coord.schema_version != SCHEMA_VERSION {
        return Err(BootctlError::Schema(format!(
            "unsupported state.json schema_version={} (expected {SCHEMA_VERSION})",
            coord.schema_version
        )));
    }
    if manifests_with_sizes.len() > MAX_GENERATIONS {
        return Err(BootctlError::Policy(
            boot_policy_core::PolicyError::MaxGenerationsReached,
        ));
    }

    let mut slots = [empty_slot(), empty_slot(), empty_slot()];
    let mut max_gen_id = coord
        .active_confirmed_generation
        .max(coord.pending_trial_generation.unwrap_or(0));

    for (idx, (manifest, esp_bytes, lockstep_valid)) in manifests_with_sizes.iter().enumerate() {
        let slot = manifest_to_slot(manifest, *esp_bytes, *lockstep_valid, "")?;
        max_gen_id = max_gen_id.max(manifest.generation_id);
        slots[idx] = slot;
    }

    let next_generation_id = max_gen_id
        .checked_add(1)
        .ok_or_else(|| BootctlError::Schema("generation_id u32 overflow".to_owned()))?;

    Ok(BootSystemState {
        schema_version: coord.schema_version,
        slots,
        active_confirmed_gen: coord.active_confirmed_generation,
        pending_trial_gen: coord.pending_trial_generation.unwrap_or(0),
        mounted_snapper_id,
        stage2_boot_bin_present,
        stage2_boot_old_preserved,
        backend: coord.confirmation_backend.into(),
        esp,
        next_generation_id,
    })
}

/// Project an updated `boot_policy_core::BootSystemState` back into updated
/// `EspCoordinatorState` and retained `GenerationManifest` records.
///
/// Updates each manifest's `state` and `confirmed_at_utc` (if promoted to
/// `Confirmed`) and drops manifests whose slots were pruned/aborted.
pub fn from_policy_state(
    policy: &BootSystemState,
    all_manifests: &[GenerationManifest],
    confirmed_timestamp_utc: Option<&str>,
) -> (EspCoordinatorState, Vec<GenerationManifest>) {
    let coord = EspCoordinatorState {
        schema_version: policy.schema_version,
        active_confirmed_generation: policy.active_confirmed_gen,
        pending_trial_generation: if policy.pending_trial_gen == 0 {
            None
        } else {
            Some(policy.pending_trial_gen)
        },
        confirmation_backend: policy.backend.into(),
        max_generations: MAX_GENERATIONS,
        min_esp_free_percent: MIN_ESP_FREE_PCT,
    };

    let mut retained = Vec::new();
    for slot in &policy.slots {
        if !slot.occupied {
            continue;
        }
        if let Some(orig) = all_manifests
            .iter()
            .find(|m| m.generation_id == slot.generation_id)
        {
            let mut updated = orig.clone();
            updated.state = slot.state.into();
            if updated.state == ManifestState::Confirmed && updated.confirmed_at_utc.is_none() {
                updated.confirmed_at_utc = confirmed_timestamp_utc.map(str::to_owned);
            }
            retained.push(updated);
        }
    }

    retained.sort_by_key(|m| m.generation_id);
    (coord, retained)
}
