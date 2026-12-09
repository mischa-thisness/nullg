//! Core `BootManager` orchestrating `boot-policy-core`, atomic ESP staging,
//! deterministic `limine.conf` rendering, `aurora-limine-oneshot`, `fsck.vfat -a`,
//! and `nullg-update`.

use crate::error::BootctlError;
use crate::fs_atomic::{
    atomic_copy_and_hash, atomic_write_file, check_stage2_status, remove_generation_dir_safely,
    verify_manifest_artifacts, Stage2Status,
};
use crate::limine::{render_limine_conf, LimineRenderOptions};
use crate::schema::{
    from_policy_state, gen_dir_name, limine_entry_id, manifest_to_slot, to_policy_state,
    EspCoordinatorState, GenerationManifest, ManifestProtocol, ManifestState,
};
use crate::sysops::SystemOps;
use boot_policy_core::{
    abort_or_rollback_trial, active_slot_count, confirm_trial, empty_slot, esp_headroom_ok,
    esp_used_bytes, fsck_vfat_exit_ok, gc_prune_one, limine_default_gen, select_gc_victim,
    stage_trial, state_well_formed, BootSystemState, ConfirmationBackend, EspBudget, PolicyError,
    SCHEMA_VERSION,
};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Inputs required to stage a new generation onto the ESP.
#[derive(Debug, Clone)]
pub struct StageRequest {
    pub pkgbase: String,
    pub kernel_release: String,
    pub protocol: ManifestProtocol,
    /// Source kernel path (`/boot/vmlinuz-linux-aurora`) for `Linux` protocol.
    pub kernel_src: Option<PathBuf>,
    /// Source initramfs path (`/boot/initramfs-linux-aurora.img`) for `Linux` protocol.
    pub initramfs_src: Option<PathBuf>,
    /// Source UKI path (`linux.efi`) for CTXR M4+ `Efi` protocol.
    pub uki_src: Option<PathBuf>,
    pub root_uuid: String,
    pub snapper_id: u32,
    pub root_ro: bool,
    pub extra_cmdline: String,
    pub title_override: Option<String>,
}

/// Inputs for the `nullg-update` (`nullg-bootctl update`) orchestrated flow.
#[derive(Debug, Clone)]
pub struct UpdateRequest {
    pub pkgbase: String,
    pub boot_dir: PathBuf,
    pub root_uuid: String,
    pub protocol: ManifestProtocol,
    /// When `true`, skips `pacman -Syu` (for pre-synced package trees or testing).
    pub skip_pacman: bool,
    /// Optional explicit kernel release override (defaults to `uname -r` or discovered release).
    pub kernel_release_override: Option<String>,
    pub root_ro: bool,
    pub extra_cmdline: String,
}

/// Structured status output emitted by `nullg-bootctl status`.
#[derive(Debug, Clone, Serialize)]
pub struct BootStatusReport {
    pub esp_dir: String,
    pub schema_version: u32,
    pub active_confirmed_generation: u32,
    pub pending_trial_generation: Option<u32>,
    pub limine_default_generation: u32,
    pub oneshot_armed: Option<String>,
    pub loader_entry_selected: Option<String>,
    pub esp_total_bytes: u64,
    pub esp_fixed_baseline_bytes: u64,
    pub esp_used_bytes: u64,
    pub esp_free_bytes: u64,
    pub esp_free_percent: u64,
    pub esp_headroom_ok: bool,
    pub stage2_boot_bin_present: bool,
    pub stage2_boot_old_preserved: bool,
    pub state_well_formed: bool,
    pub generations: Vec<GenerationSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GenerationSummary {
    pub generation_id: u32,
    pub state: ManifestState,
    pub protocol: ManifestProtocol,
    pub kernel_release: String,
    pub root_subvol: String,
    pub root_ro: bool,
    pub snapper_id: u32,
    pub esp_bytes: u64,
    pub limine_entry_id: String,
}

/// Result returned after staging a new trial generation.
#[derive(Debug, Clone)]
pub struct StageResult {
    pub staged_generation_id: u32,
    pub pruned_generation_id: Option<u32>,
    pub default_generation_id: u32,
    pub trial_limine_entry_id: String,
    pub fsck_exit_code: u32,
}

/// Result returned after confirming a booted trial generation.
#[derive(Debug, Clone)]
pub struct ConfirmResult {
    pub confirmed_generation_id: u32,
    pub fsck_exit_code: u32,
}

/// Result returned after aborting/rolling back a failed trial generation.
#[derive(Debug, Clone)]
pub struct RollbackResult {
    pub removed_trial_generation_id: u32,
    pub active_confirmed_generation_id: u32,
    pub fsck_exit_code: u32,
}

/// Result returned after `nullg-update`.
#[derive(Debug, Clone)]
pub struct UpdateResult {
    pub snapper_id: u32,
    pub stage: StageResult,
}

/// Stateful coordinator bound to an ESP directory and `SystemOps` backend.
pub struct BootManager<S> {
    esp_dir: PathBuf,
    sys: S,
}

impl<S: SystemOps> BootManager<S> {
    #[must_use]
    pub fn new(esp_dir: impl AsRef<Path>, sys: S) -> Self {
        Self {
            esp_dir: esp_dir.as_ref().to_path_buf(),
            sys,
        }
    }

    #[must_use]
    pub fn esp_dir(&self) -> &Path {
        &self.esp_dir
    }

    #[must_use]
    pub fn sys(&self) -> &S {
        &self.sys
    }

    fn state_json_path(&self) -> PathBuf {
        self.esp_dir.join("NullG").join("state.json")
    }

    fn limine_conf_path(&self) -> PathBuf {
        self.esp_dir.join("limine.conf")
    }

    fn manifest_path(&self, gen_id: u32) -> PathBuf {
        self.esp_dir
            .join("NullG")
            .join(gen_dir_name(gen_id))
            .join("manifest.json")
    }

    /// Load `ESP/NullG/state.json` and all `ESP/NullG/gen-*/manifest.json` files.
    fn load_state_and_manifests(
        &self,
        verify_trial_artifacts: bool,
    ) -> Result<(EspCoordinatorState, Vec<GenerationManifest>, BootSystemState, Stage2Status), BootctlError>
    {
        let state_path = self.state_json_path();
        if let Ok(meta) = fs::symlink_metadata(&state_path) {
            if meta.file_type().is_symlink() {
                return Err(BootctlError::InvalidBootContract(format!(
                    "refusing symlink state.json at {}",
                    state_path.display()
                )));
            }
        }
        let state_raw = fs::read_to_string(&state_path).map_err(|e| {
            BootctlError::Schema(format!(
                "failed to read {}: {e}",
                state_path.display()
            ))
        })?;
        let coord: EspCoordinatorState = serde_json::from_str(&state_raw)
            .map_err(|e| BootctlError::Schema(format!("invalid state.json: {e}")))?;

        let nullg_dir = self.esp_dir.join("NullG");
        let mut manifests = Vec::new();
        if nullg_dir.is_dir() {
            for entry in fs::read_dir(&nullg_dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if !name_str.starts_with("gen-") {
                    continue;
                }
                if entry.file_type()?.is_symlink() {
                    return Err(BootctlError::InvalidBootContract(format!(
                        "refusing symlink generation directory {}",
                        entry.path().display()
                    )));
                }
                if !entry.path().is_dir() {
                    continue;
                }
                let mf_path = entry.path().join("manifest.json");
                if let Ok(meta) = fs::symlink_metadata(&mf_path) {
                    if meta.file_type().is_symlink() {
                        return Err(BootctlError::InvalidBootContract(format!(
                            "refusing symlink manifest.json at {}",
                            mf_path.display()
                        )));
                    }
                }
                if !mf_path.is_file() {
                    continue;
                }
                let mf_raw = fs::read_to_string(&mf_path).map_err(|e| {
                    BootctlError::Schema(format!("failed to read {}: {e}", mf_path.display()))
                })?;
                let mf: GenerationManifest = serde_json::from_str(&mf_raw).map_err(|e| {
                    BootctlError::Schema(format!("invalid {}: {e}", mf_path.display()))
                })?;
                manifests.push(mf);
            }
        }
        manifests.sort_by_key(|m| m.generation_id);

        let stage2 = check_stage2_status(&self.esp_dir);
        let budget: EspBudget = self.sys.esp_budget(&self.esp_dir)?;
        let mounted_snap = self.sys.mounted_snapper_id();

        let mut manifests_with_sizes = Vec::with_capacity(manifests.len());
        for mf in &manifests {
            let is_pending = coord.pending_trial_generation == Some(mf.generation_id);
            let measured = self
                .sys
                .measure_generation_bytes(&self.esp_dir, mf.generation_id)?;
            // Always verify confirmed generations strictly; verify pending trial
            // strictly unless we are actively rolling back a corrupted trial.
            let should_verify = !is_pending || verify_trial_artifacts;
            let lockstep_valid = if should_verify {
                verify_manifest_artifacts(&self.esp_dir, mf)?;
                true
            } else {
                // During rollback, keep structural metadata valid so
                // `boot_policy_core::abort_or_rollback_trial` cleanly prunes the
                // broken pending slot while confirmed generation remains strictly verified.
                true
            };
            manifests_with_sizes.push((mf.clone(), measured.max(1), lockstep_valid));
        }

        let policy = to_policy_state(
            &coord,
            &manifests_with_sizes,
            mounted_snap,
            stage2.boot_bin_present,
            stage2.boot_old_preserved,
            budget,
        )?;

        Ok((coord, manifests, policy, stage2))
    }

    fn persist_state_and_limine(
        &self,
        coord: &EspCoordinatorState,
        policy: &BootSystemState,
        manifests: &[GenerationManifest],
        render_opts: &LimineRenderOptions,
    ) -> Result<u32, BootctlError> {
        let rendered = render_limine_conf(policy, manifests, render_opts)?;
        atomic_write_file(&self.limine_conf_path(), rendered.content.as_bytes())?;

        for mf in manifests {
            let mf_json = serde_json::to_vec_pretty(mf)
                .map_err(|e| BootctlError::Schema(format!("serialize manifest: {e}")))?;
            atomic_write_file(&self.manifest_path(mf.generation_id), &mf_json)?;
        }

        let state_json = serde_json::to_vec_pretty(coord)
            .map_err(|e| BootctlError::Schema(format!("serialize state.json: {e}")))?;
        atomic_write_file(&self.state_json_path(), &state_json)?;

        Ok(rendered.default_generation_id)
    }

    /// Inspect current boot generation status, dynamic ESP budget, and Stage 2 health.
    pub fn status(&self) -> Result<BootStatusReport, BootctlError> {
        let (coord, manifests, policy, stage2) = self.load_state_and_manifests(false)?;
        let used = esp_used_bytes(&policy).unwrap_or(policy.esp.total_bytes);
        let free = policy.esp.total_bytes.saturating_sub(used);
        let free_pct = free
            .saturating_mul(100)
            .checked_div(policy.esp.total_bytes)
            .unwrap_or(0);
        let mut generations = Vec::with_capacity(manifests.len());
        for mf in &manifests {
            let esp_bytes = self
                .sys
                .measure_generation_bytes(&self.esp_dir, mf.generation_id)?;
            generations.push(GenerationSummary {
                generation_id: mf.generation_id,
                state: mf.state,
                protocol: mf.protocol,
                kernel_release: mf.kernel_release.clone(),
                root_subvol: mf.root_subvol.clone(),
                root_ro: mf.root_ro,
                snapper_id: mf.snapper_id,
                esp_bytes,
                limine_entry_id: mf.limine_entry_id.clone(),
            });
        }

        Ok(BootStatusReport {
            esp_dir: self.esp_dir.display().to_string(),
            schema_version: coord.schema_version,
            active_confirmed_generation: coord.active_confirmed_generation,
            pending_trial_generation: coord.pending_trial_generation,
            limine_default_generation: limine_default_gen(&policy),
            oneshot_armed: self.sys.oneshot_get().ok().flatten(),
            loader_entry_selected: self.sys.read_loader_entry_selected().ok().flatten(),
            esp_total_bytes: policy.esp.total_bytes,
            esp_fixed_baseline_bytes: policy.esp.fixed_baseline_bytes,
            esp_used_bytes: used,
            esp_free_bytes: free,
            esp_free_percent: free_pct,
            esp_headroom_ok: esp_headroom_ok(policy.esp.total_bytes, used),
            stage2_boot_bin_present: stage2.boot_bin_present,
            stage2_boot_old_preserved: stage2.boot_old_preserved,
            state_well_formed: state_well_formed(&policy),
            generations,
        })
    }

    /// Stage a new trial generation via `boot_policy_core::stage_trial`, verify
    /// SHA-256 on ESP, atomically update `manifest.json`, `limine.conf`
    /// (`default_entry` remains pinned to confirmed gen!), `state.json`, arm
    /// `aurora-limine-oneshot`, and run `fsck.vfat -a`.
    pub fn stage(&self, req: &StageRequest) -> Result<StageResult, BootctlError> {
        let (_coord, existing_manifests, before_policy, _stage2) =
            self.load_state_and_manifests(true)?;

        // Check source artifacts match selected protocol (zero CTXR double storage!).
        let candidate_paths: Vec<&Path> = match req.protocol {
            ManifestProtocol::Linux => {
                if req.uki_src.is_some() {
                    return Err(BootctlError::Policy(PolicyError::DuplicateArtifactOnCtxr));
                }
                let k = req.kernel_src.as_deref().ok_or_else(|| {
                    BootctlError::IntegrityFailed("missing --kernel for linux protocol".to_owned())
                })?;
                let i = req.initramfs_src.as_deref().ok_or_else(|| {
                    BootctlError::IntegrityFailed(
                        "missing --initramfs for linux protocol".to_owned(),
                    )
                })?;
                vec![k, i]
            }
            ManifestProtocol::Efi => {
                if req.kernel_src.is_some() || req.initramfs_src.is_some() {
                    return Err(BootctlError::Policy(PolicyError::DuplicateArtifactOnCtxr));
                }
                let u = req.uki_src.as_deref().ok_or_else(|| {
                    BootctlError::IntegrityFailed("missing --uki for efi protocol".to_owned())
                })?;
                vec![u]
            }
        };

        let est_esp_bytes = self.sys.estimate_artifact_bytes(&candidate_paths)?;
        let new_gen_id = before_policy.next_generation_id;
        let gen_dir_rel = format!("/NullG/{}", gen_dir_name(new_gen_id));

        let root_subvol = if req.root_ro {
            format!("snapshots/{}/snapshot", req.snapper_id)
        } else {
            "root".to_owned()
        };
        let title = req.title_override.clone().unwrap_or_else(|| {
            if req.root_ro {
                format!(
                    "NullG Gen {new_gen_id:04} Pending Trial RO Snap {}",
                    req.snapper_id
                )
            } else {
                format!("NullG Gen {new_gen_id:04} Pending Trial RW")
            }
        });
        let entry_id = limine_entry_id(&title);

        let placeholder_sha = "0".repeat(64);
        let mut new_manifest = GenerationManifest {
            schema_version: SCHEMA_VERSION,
            generation_id: new_gen_id,
            state: ManifestState::PendingTrial,
            pkgbase: req.pkgbase.clone(),
            kernel_release: req.kernel_release.clone(),
            protocol: req.protocol,
            esp_image_path: if req.protocol == ManifestProtocol::Linux {
                Some(format!("{gen_dir_rel}/Image"))
            } else {
                None
            },
            esp_image_sha256: if req.protocol == ManifestProtocol::Linux {
                Some(placeholder_sha.clone())
            } else {
                None
            },
            esp_initramfs_path: if req.protocol == ManifestProtocol::Linux {
                Some(format!("{gen_dir_rel}/initramfs.img"))
            } else {
                None
            },
            esp_initramfs_sha256: if req.protocol == ManifestProtocol::Linux {
                Some(placeholder_sha.clone())
            } else {
                None
            },
            esp_uki_path: if req.protocol == ManifestProtocol::Efi {
                Some(format!("{gen_dir_rel}/linux.efi"))
            } else {
                None
            },
            esp_uki_sha256: if req.protocol == ManifestProtocol::Efi {
                Some(placeholder_sha)
            } else {
                None
            },
            root_uuid: req.root_uuid.clone(),
            root_subvol,
            root_ro: req.root_ro,
            snapper_id: req.snapper_id,
            limine_entry_title: title,
            limine_entry_id: entry_id.clone(),
            created_at_utc: self.sys.current_utc_timestamp(),
            confirmed_at_utc: None,
        };

        let lockstep_ok = self.sys.kernel_modules_exist(&req.kernel_release);
        let candidate_slot =
            manifest_to_slot(&new_manifest, est_esp_bytes, lockstep_ok, &req.extra_cmdline)?;

        // Formal policy check BEFORE mutating a single byte on the ESP!
        let after_policy = stage_trial(before_policy, candidate_slot)?;

        // Detect if `boot-policy-core::stage_trial` safely pruned an eligible old slot.
        let pruned_gen = before_policy
            .slots
            .iter()
            .filter(|s| s.occupied)
            .map(|s| s.generation_id)
            .find(|&gid| !after_policy.slots.iter().any(|s| s.occupied && s.generation_id == gid));

        // Copy & SHA-256 hash staged artifacts atomically onto ESP.
        // Clean up the orphaned new generation directory if any copy/verify step fails
        // before state.json / limine.conf is persisted.
        let gen_dir_abs = self.esp_dir.join("NullG").join(gen_dir_name(new_gen_id));
        let copy_and_verify = (|| -> Result<(), BootctlError> {
            match req.protocol {
                ManifestProtocol::Linux => {
                    let (_, img_sha) = atomic_copy_and_hash(
                        req.kernel_src.as_deref().expect("checked above"),
                        &gen_dir_abs.join("Image"),
                    )?;
                    let (_, initrd_sha) = atomic_copy_and_hash(
                        req.initramfs_src.as_deref().expect("checked above"),
                        &gen_dir_abs.join("initramfs.img"),
                    )?;
                    new_manifest.esp_image_sha256 = Some(img_sha);
                    new_manifest.esp_initramfs_sha256 = Some(initrd_sha);
                }
                ManifestProtocol::Efi => {
                    let (_, uki_sha) = atomic_copy_and_hash(
                        req.uki_src.as_deref().expect("checked above"),
                        &gen_dir_abs.join("linux.efi"),
                    )?;
                    new_manifest.esp_uki_sha256 = Some(uki_sha);
                }
            }
            verify_manifest_artifacts(&self.esp_dir, &new_manifest)?;
            Ok(())
        })();
        if let Err(err) = copy_and_verify {
            let _ = remove_generation_dir_safely(&self.esp_dir, new_gen_id);
            return Err(err);
        }

        let mut all_manifests = existing_manifests;
        all_manifests.push(new_manifest);
        let (next_coord, retained_manifests) = from_policy_state(&after_policy, &all_manifests, None);

        let mut render_opts = LimineRenderOptions::default();
        if !req.extra_cmdline.trim().is_empty() {
            render_opts
                .extra_cmdline_by_gen
                .push((new_gen_id, req.extra_cmdline.clone()));
        }

        let default_gen = self.persist_state_and_limine(
            &next_coord,
            &after_policy,
            &retained_manifests,
            &render_opts,
        )?;
        debug_assert_eq!(default_gen, limine_default_gen(&after_policy));

        // Remove policy-approved GC victim directory strictly AFTER new state is persisted.
        if let Some(victim_id) = pruned_gen {
            if victim_id != after_policy.active_confirmed_gen
                && victim_id != after_policy.pending_trial_gen
            {
                remove_generation_dir_safely(&self.esp_dir, victim_id)?;
            }
        }

        // Arm one-shot boot entry for hybrid confirmation backend.
        if after_policy.backend == ConfirmationBackend::HybridUbootvarAtomicRename {
            self.sys.oneshot_set(&entry_id)?;
        }

        // FAT32 hygiene via fsck.vfat -a validated through boot_policy_core::fsck_vfat_exit_ok.
        let fsck_code = self.sys.run_fsck_vfat(&self.esp_dir)?;
        if !fsck_vfat_exit_ok(fsck_code) {
            // Fail closed: disarm one-shot so corrupt/dirty FAT32 trial is not booted!
            let _ = self.sys.oneshot_clear();
            return Err(BootctlError::FsckFailed {
                exit_code: fsck_code,
            });
        }

        Ok(StageResult {
            staged_generation_id: new_gen_id,
            pruned_generation_id: pruned_gen,
            default_generation_id: default_gen,
            trial_limine_entry_id: entry_id,
            fsck_exit_code: fsck_code,
        })
    }

    /// Confirm the booted pending trial generation after verifying SHA-256
    /// integrity, kernel/modules lockstep, booted generation match, and
    /// `fsck.vfat -a` (`0 | 1`). Atomically promotes `default_entry` in
    /// `limine.conf` and `state.json`.
    pub fn confirm(&self, booted_gen_override: Option<u32>) -> Result<ConfirmResult, BootctlError> {
        // Strict verification of ALL generations including pending trial!
        let (_coord, existing_manifests, before_policy, _stage2) =
            self.load_state_and_manifests(true)?;

        let booted_gen_id = match booted_gen_override {
            Some(id) => id,
            None => {
                let selected = self
                    .sys
                    .read_loader_entry_selected()?
                    .ok_or_else(|| {
                        BootctlError::ConfirmationBackend(
                            "LoaderEntrySelected efivar unavailable and no --gen provided"
                                .to_owned(),
                        )
                    })?;
                existing_manifests
                    .iter()
                    .find(|m| m.limine_entry_id == selected)
                    .map(|m| m.generation_id)
                    .ok_or_else(|| {
                        BootctlError::ConfirmationBackend(format!(
                            "LoaderEntrySelected '{selected}' does not match any staged generation"
                        ))
                    })?
            }
        };

        // Verify running kernel matches the candidate generation's kernel_release and modules.
        if let Some(mf) = existing_manifests
            .iter()
            .find(|m| m.generation_id == booted_gen_id)
        {
            let running = self.sys.running_kernel_release()?;
            if running != mf.kernel_release {
                return Err(BootctlError::IntegrityFailed(format!(
                    "running kernel '{running}' != generation {booted_gen_id} manifest kernel '{}'",
                    mf.kernel_release
                )));
            }
            if !self.sys.kernel_modules_exist(&mf.kernel_release) {
                return Err(BootctlError::IntegrityFailed(format!(
                    "lockstep modules missing for kernel '{}'",
                    mf.kernel_release
                )));
            }
        }

        let fsck_code = self.sys.run_fsck_vfat(&self.esp_dir)?;
        let after_policy = confirm_trial(before_policy, booted_gen_id, fsck_code)?;

        let now = self.sys.current_utc_timestamp();
        let (next_coord, mut retained_manifests) =
            from_policy_state(&after_policy, &existing_manifests, Some(&now));

        // Update promoted generation title/ID cleanly if it carried pending-trial wording.
        for mf in &mut retained_manifests {
            if mf.generation_id == booted_gen_id {
                if mf.limine_entry_title.contains("Pending Trial") {
                    mf.limine_entry_title = mf
                        .limine_entry_title
                        .replace("Pending Trial", "Confirmed");
                    mf.limine_entry_id = limine_entry_id(&mf.limine_entry_title);
                } else if mf.limine_entry_title.contains("pending_trial") {
                    mf.limine_entry_title = mf
                        .limine_entry_title
                        .replace("pending_trial", "confirmed");
                    mf.limine_entry_id = limine_entry_id(&mf.limine_entry_title);
                }
            }
        }

        self.persist_state_and_limine(
            &next_coord,
            &after_policy,
            &retained_manifests,
            &LimineRenderOptions::default(),
        )?;

        let _ = self.sys.oneshot_clear();

        // Re-clean FAT dirty bit after atomic ESP writes so ESP stays spotless.
        let post_fsck = self.sys.run_fsck_vfat(&self.esp_dir)?;
        if !fsck_vfat_exit_ok(post_fsck) {
            return Err(BootctlError::FsckFailed {
                exit_code: post_fsck,
            });
        }

        Ok(ConfirmResult {
            confirmed_generation_id: booted_gen_id,
            fsck_exit_code: post_fsck,
        })
    }

    /// Abort/prune a pending or broken trial generation via
    /// `boot_policy_core::abort_or_rollback_trial`, restoring `default_entry`
    /// to `active_confirmed_gen` while preserving confirmed artifacts and
    /// `m1n1/boot.bin.old`.
    pub fn rollback(&self) -> Result<RollbackResult, BootctlError> {
        // Strictly verify confirmed generation; allow corrupted trial to be pruned!
        let (_coord, existing_manifests, before_policy, _stage2) =
            self.load_state_and_manifests(false)?;

        let trial_id = before_policy.pending_trial_gen;
        let after_policy = abort_or_rollback_trial(before_policy)?;

        // Disarm one-shot first so no reset can attempt the failed trial.
        let _ = self.sys.oneshot_clear();

        let (next_coord, retained_manifests) =
            from_policy_state(&after_policy, &existing_manifests, None);

        self.persist_state_and_limine(
            &next_coord,
            &after_policy,
            &retained_manifests,
            &LimineRenderOptions::default(),
        )?;

        if trial_id != 0 && trial_id != after_policy.active_confirmed_gen {
            remove_generation_dir_safely(&self.esp_dir, trial_id)?;
        }

        let fsck_code = self.sys.run_fsck_vfat(&self.esp_dir)?;
        if !fsck_vfat_exit_ok(fsck_code) {
            return Err(BootctlError::FsckFailed {
                exit_code: fsck_code,
            });
        }

        Ok(RollbackResult {
            removed_trial_generation_id: trial_id,
            active_confirmed_generation_id: after_policy.active_confirmed_gen,
            fsck_exit_code: fsck_code,
        })
    }

    /// Re-render `ESP/limine.conf` deterministically from verified `ESP/NullG/`
    /// state & manifests without staging or pruning any generation.
    pub fn sync_limine(&self) -> Result<u32, BootctlError> {
        let (_coord, manifests, policy, _stage2) = self.load_state_and_manifests(true)?;
        if !state_well_formed(&policy) {
            return Err(BootctlError::Policy(PolicyError::InvalidState));
        }
        let rendered = render_limine_conf(&policy, &manifests, &LimineRenderOptions::default())?;
        atomic_write_file(&self.limine_conf_path(), rendered.content.as_bytes())?;
        let fsck_code = self.sys.run_fsck_vfat(&self.esp_dir)?;
        if !fsck_vfat_exit_ok(fsck_code) {
            return Err(BootctlError::FsckFailed {
                exit_code: fsck_code,
            });
        }
        Ok(rendered.default_generation_id)
    }

    /// Prune one safe GC victim selected strictly by `boot_policy_core::select_gc_victim`.
    ///
    /// Uses `boot_policy_core::gc_prune_one` directly whenever `before_policy` is already
    /// well-formed. If external firmware growth on the ESP (such as an upstream Stage 2
    /// `m1n1/boot.bin.next` trial) temporarily pushed a multi-slot ESP below the `30%`
    /// headroom floor, removes only the `select_gc_victim`-approved superseded slot and
    /// strictly requires `boot_policy_core::state_well_formed(&after_policy)` to hold
    /// before persisting.
    pub fn gc_one(&self) -> Result<u32, BootctlError> {
        let (_coord, existing_manifests, before_policy, _stage2) =
            self.load_state_and_manifests(true)?;

        if !before_policy.stage2_boot_bin_present || !before_policy.stage2_boot_old_preserved {
            return Err(BootctlError::Policy(PolicyError::Stage2BackupMissing));
        }

        let victim_idx = select_gc_victim(&before_policy)
            .ok_or(BootctlError::Policy(PolicyError::NoSafeGcVictim))?;
        let victim_gen_id = before_policy.slots[victim_idx].generation_id;

        let after_policy = if state_well_formed(&before_policy) {
            gc_prune_one(before_policy)?
        } else {
            // Only permit headroom-recovery GC when removing the single verified safe
            // victim restores every Lean-verified invariant (`state_well_formed == true`).
            let mut recovered = before_policy;
            recovered.slots[victim_idx] = empty_slot();
            if !state_well_formed(&recovered) {
                return Err(BootctlError::Policy(PolicyError::InvalidState));
            }
            recovered
        };

        let (next_coord, retained_manifests) =
            from_policy_state(&after_policy, &existing_manifests, None);

        self.persist_state_and_limine(
            &next_coord,
            &after_policy,
            &retained_manifests,
            &LimineRenderOptions::default(),
        )?;

        remove_generation_dir_safely(&self.esp_dir, victim_gen_id)?;
        let fsck_code = self.sys.run_fsck_vfat(&self.esp_dir)?;
        if !fsck_vfat_exit_ok(fsck_code) {
            return Err(BootctlError::FsckFailed {
                exit_code: fsck_code,
            });
        }
        Ok(victim_gen_id)
    }

    /// `nullg-update` orchestrated transaction:
    /// 1. Fail closed if not running with interactive root privileges.
    /// 2. Verify existing ESP state & Stage 2 backup (recovering ESP headroom via
    ///    verified `gc_one` if an external Stage 2 trial pushed a multi-slot ESP
    ///    below 30%, and proactively pruning a superseded slot before `pacman -Syu`
    ///    when headroom margin above 30% is below 48 MiB).
    /// 3. Create pre-update RO Snapper snapshot and verify `ro=true`.
    /// 4. Run `pacman -Syu` (unless `skip_pacman`).
    /// 5. Stage new lockstep generation via `boot-policy-core`, arm
    ///    `aurora-limine-oneshot`, and enforce `fsck.vfat -a` hygiene.
    pub fn update(&self, req: &UpdateRequest) -> Result<UpdateResult, BootctlError> {
        if !self.sys.is_interactive_root() {
            return Err(BootctlError::PrivilegeRequired(
                "nullg-update requires interactive root privileges (zero-NOPASSWD policy)"
                    .to_owned(),
            ));
        }

        // Pre-flight ESP & policy check before creating snapshot or running pacman.
        let (_coord, _manifests, mut pre_policy, _stage2) = self.load_state_and_manifests(true)?;
        if pre_policy.pending_trial_gen != 0 {
            return Err(BootctlError::Policy(PolicyError::TrialAlreadyPending));
        }
        if !state_well_formed(&pre_policy) {
            if select_gc_victim(&pre_policy).is_some() {
                self.gc_one()?;
                let (_, _, refreshed, _) = self.load_state_and_manifests(true)?;
                pre_policy = refreshed;
            } else {
                return Err(BootctlError::Policy(PolicyError::InvalidState));
            }
        }
        if !state_well_formed(&pre_policy) {
            return Err(BootctlError::Policy(PolicyError::InvalidState));
        }

        // Proactively reclaim an eligible superseded slot BEFORE `pacman -Syu` on tight
        // ESPs (< 48 MiB margin above the 30% floor) so upstream Stage 2 trials such as
        // `asahi-scripts`'s `m1n1/boot.bin.next` cannot push 2 existing slots below 30%.
        if !req.skip_pacman
            && active_slot_count(&pre_policy) >= 2
            && select_gc_victim(&pre_policy).is_some()
        {
            const PROACTIVE_GC_MARGIN_BYTES: u64 = 48 * 1024 * 1024;
            let used = esp_used_bytes(&pre_policy).unwrap_or(pre_policy.esp.total_bytes);
            let free = pre_policy.esp.total_bytes.saturating_sub(used);
            let floor_30pct = pre_policy.esp.total_bytes.saturating_mul(30).div_ceil(100);
            if free.saturating_sub(floor_30pct) < PROACTIVE_GC_MARGIN_BYTES {
                self.gc_one()?;
            }
        }

        let root_uuid = if req.root_uuid.trim().is_empty() {
            self.sys.detect_root_uuid().ok_or_else(|| {
                BootctlError::InvalidBootContract(
                    "root_uuid not specified and could not be auto-detected".to_owned(),
                )
            })?
        } else {
            req.root_uuid.clone()
        };

        // 1. Pre-update RO Snapper snapshot
        let snap_desc = format!("nullg-update-pre-{}", req.pkgbase);
        let snapper_id = self.sys.create_ro_snapshot(&snap_desc)?;
        if snapper_id == 0 || !self.sys.verify_snapshot_ro(snapper_id)? {
            return Err(BootctlError::SystemTool(format!(
                "Snapper snapshot #{snapper_id} is not immutable ro=true"
            )));
        }

        // 2. Package update
        if !req.skip_pacman {
            self.sys.run_pacman_update()?;
        }

        // 3. Resolve lockstep kernel release (preferring newly installed pkgbase release)
        let kernel_release = match &req.kernel_release_override {
            Some(rel) => rel.clone(),
            None => match self.sys.installed_kernel_release(&req.pkgbase) {
                Some(installed) => installed,
                None => self.sys.running_kernel_release()?,
            },
        };
        if !self.sys.kernel_modules_exist(&kernel_release) {
            return Err(BootctlError::IntegrityFailed(format!(
                "/usr/lib/modules/{kernel_release}/modules.dep missing after update"
            )));
        }

        let (kernel_src, initramfs_src, uki_src) = match req.protocol {
            ManifestProtocol::Linux => (
                Some(req.boot_dir.join(format!("vmlinuz-{}", req.pkgbase))),
                Some(req.boot_dir.join(format!("initramfs-{}.img", req.pkgbase))),
                None,
            ),
            ManifestProtocol::Efi => (
                None,
                None,
                Some(req.boot_dir.join(format!("{}.efi", req.pkgbase))),
            ),
        };

        let stage_req = StageRequest {
            pkgbase: req.pkgbase.clone(),
            kernel_release,
            protocol: req.protocol,
            kernel_src,
            initramfs_src,
            uki_src,
            root_uuid,
            snapper_id,
            root_ro: req.root_ro,
            extra_cmdline: req.extra_cmdline.clone(),
            title_override: None,
        };

        let stage = self.stage(&stage_req)?;
        Ok(UpdateResult { snapper_id, stage })
    }
}
