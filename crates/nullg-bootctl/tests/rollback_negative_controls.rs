#![forbid(unsafe_code)]

use boot_policy_core::{
    ConfirmationBackend, EspBudget, PolicyError, J516S_ESP_TOTAL_BYTES,
    J516S_FIXED_BASELINE_BYTES, J516S_GEN_BYTES, SCHEMA_VERSION,
};
use nullg_bootctl::error::BootctlError;
use nullg_bootctl::esp_ops::{
    esp_handoff_apply, esp_handoff_check, esp_handoff_revert, sync_limine_efi, HandoffConfig,
    SyncEfiOutcome,
};
use nullg_bootctl::fs_atomic::{atomic_write_file, sha256_bytes, verify_manifest_artifacts};
use nullg_bootctl::limine::assert_zero_dtb_path;
use nullg_bootctl::manager::{BootManager, StageRequest, UpdateRequest};
use nullg_bootctl::schema::{
    gen_dir_name, limine_entry_id, ConfirmationBackendJson, EspCoordinatorState,
    GenerationManifest, ManifestProtocol, ManifestState,
};
use nullg_bootctl::sysops::{decode_efivar_utf16le, parse_mounted_snapper_id, SystemOps};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("nullg-bootctl-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockSystemOps {
    budget: Mutex<EspBudget>,
    simulated_gen_bytes: Mutex<Option<u64>>,
    fsck_exit_code: Mutex<u32>,
    oneshot: Mutex<Option<String>>,
    loader_selected: Mutex<Option<String>>,
    running_kernel: Mutex<String>,
    modules_present: Mutex<bool>,
    mounted_snapper: Mutex<u32>,
    next_snapper: Mutex<u32>,
    snapshots_ro: Mutex<bool>,
    interactive_root: Mutex<bool>,
    pacman_calls: Mutex<u32>,
    pacman_baseline_delta: Mutex<u64>,
    hook_mask: Mutex<Option<String>>,
    boot_confirm_enabled: Mutex<bool>,
}

impl MockSystemOps {
    fn j516s_511mib() -> Self {
        Self {
            budget: Mutex::new(EspBudget {
                total_bytes: J516S_ESP_TOTAL_BYTES,
                fixed_baseline_bytes: J516S_FIXED_BASELINE_BYTES,
            }),
            simulated_gen_bytes: Mutex::new(Some(J516S_GEN_BYTES)),
            fsck_exit_code: Mutex::new(0),
            oneshot: Mutex::new(None),
            loader_selected: Mutex::new(None),
            running_kernel: Mutex::new("7.3.0-1-56-ARCH".to_owned()),
            modules_present: Mutex::new(true),
            mounted_snapper: Mutex::new(0),
            next_snapper: Mutex::new(2),
            snapshots_ro: Mutex::new(true),
            interactive_root: Mutex::new(true),
            pacman_calls: Mutex::new(0),
            pacman_baseline_delta: Mutex::new(0),
            hook_mask: Mutex::new(None),
            boot_confirm_enabled: Mutex::new(false),
        }
    }

    fn esp_640mib() -> Self {
        let s = Self::j516s_511mib();
        s.budget.lock().unwrap().total_bytes = 640 * 1024 * 1024;
        s
    }

    fn set_fsck_code(&self, code: u32) {
        *self.fsck_exit_code.lock().unwrap() = code;
    }

    fn set_mounted_snapper(&self, id: u32) {
        *self.mounted_snapper.lock().unwrap() = id;
    }

    fn set_loader_selected(&self, entry_id: Option<&str>) {
        *self.loader_selected.lock().unwrap() = entry_id.map(str::to_owned);
    }

    fn set_interactive_root(&self, is_root: bool) {
        *self.interactive_root.lock().unwrap() = is_root;
    }

    fn set_running_kernel(&self, krel: &str) {
        *self.running_kernel.lock().unwrap() = krel.to_owned();
    }

    fn current_oneshot(&self) -> Option<String> {
        self.oneshot.lock().unwrap().clone()
    }
}

impl SystemOps for MockSystemOps {
    fn esp_budget(&self, _esp_dir: &Path) -> Result<EspBudget, BootctlError> {
        Ok(*self.budget.lock().unwrap())
    }

    fn measure_generation_bytes(&self, esp_dir: &Path, gen_id: u32) -> Result<u64, BootctlError> {
        if let Some(sim) = *self.simulated_gen_bytes.lock().unwrap() {
            return Ok(sim);
        }
        let dir = esp_dir.join("NullG").join(gen_dir_name(gen_id));
        nullg_bootctl::fs_atomic::dir_total_bytes(&dir)
    }

    fn estimate_artifact_bytes(&self, paths: &[&Path]) -> Result<u64, BootctlError> {
        // Still validate every source file actually exists and is non-empty!
        for p in paths {
            let meta = fs::metadata(p).map_err(|e| BootctlError::IntegrityFailed(e.to_string()))?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(BootctlError::IntegrityFailed("empty artifact".to_owned()));
            }
        }
        if let Some(sim) = *self.simulated_gen_bytes.lock().unwrap() {
            return Ok(sim);
        }
        Ok(paths.iter().map(|p| fs::metadata(p).unwrap().len()).sum::<u64>() + 4096)
    }

    fn run_fsck_vfat(&self, _esp_dir: &Path) -> Result<u32, BootctlError> {
        Ok(*self.fsck_exit_code.lock().unwrap())
    }

    fn oneshot_set(&self, entry_id: &str) -> Result<(), BootctlError> {
        *self.oneshot.lock().unwrap() = Some(entry_id.to_owned());
        Ok(())
    }

    fn oneshot_get(&self) -> Result<Option<String>, BootctlError> {
        Ok(self.oneshot.lock().unwrap().clone())
    }

    fn oneshot_clear(&self) -> Result<(), BootctlError> {
        *self.oneshot.lock().unwrap() = None;
        Ok(())
    }

    fn read_loader_entry_selected(&self) -> Result<Option<String>, BootctlError> {
        Ok(self.loader_selected.lock().unwrap().clone())
    }

    fn running_kernel_release(&self) -> Result<String, BootctlError> {
        Ok(self.running_kernel.lock().unwrap().clone())
    }

    fn kernel_modules_exist(&self, _kernel_release: &str) -> bool {
        *self.modules_present.lock().unwrap()
    }

    fn mounted_snapper_id(&self) -> u32 {
        *self.mounted_snapper.lock().unwrap()
    }

    fn create_ro_snapshot(&self, _description: &str) -> Result<u32, BootctlError> {
        let mut guard = self.next_snapper.lock().unwrap();
        let id = *guard;
        *guard += 1;
        Ok(id)
    }

    fn verify_snapshot_ro(&self, _snapper_id: u32) -> Result<bool, BootctlError> {
        Ok(*self.snapshots_ro.lock().unwrap())
    }

    fn run_pacman_update(&self) -> Result<(), BootctlError> {
        *self.pacman_calls.lock().unwrap() += 1;
        let delta = *self.pacman_baseline_delta.lock().unwrap();
        if delta > 0 {
            self.budget.lock().unwrap().fixed_baseline_bytes += delta;
        }
        Ok(())
    }

    fn is_interactive_root(&self) -> bool {
        *self.interactive_root.lock().unwrap()
    }

    fn current_utc_timestamp(&self) -> String {
        "2026-12-07T12:00:00Z".to_owned()
    }

    fn read_pacman_hook_mask(&self, _hook_mask_path: &Path) -> Option<String> {
        self.hook_mask.lock().unwrap().clone()
    }

    fn mask_pacman_hook(&self, _hook_mask_path: &Path) -> Result<(), BootctlError> {
        *self.hook_mask.lock().unwrap() = Some("/dev/null".to_owned());
        Ok(())
    }

    fn unmask_pacman_hook(&self, _hook_mask_path: &Path) -> Result<bool, BootctlError> {
        let mut g = self.hook_mask.lock().unwrap();
        Ok(g.take().is_some())
    }

    fn enable_boot_confirm_service(&self) -> Result<bool, BootctlError> {
        *self.boot_confirm_enabled.lock().unwrap() = true;
        Ok(true)
    }

    fn boot_confirm_service_status(&self) -> String {
        if *self.boot_confirm_enabled.lock().unwrap() {
            "enabled".to_owned()
        } else {
            "disabled".to_owned()
        }
    }
}

/// Seed a temp ESP with valid Stage 2 `m1n1/boot.bin` + `m1n1/boot.bin.old`
/// and confirmed baseline generation `G1` (RO Snapper snapshot #1).
fn seed_confirmed_g1_esp(esp_dir: &Path, include_boot_old: bool) -> GenerationManifest {
    let m1n1 = esp_dir.join("m1n1");
    fs::create_dir_all(&m1n1).unwrap();
    fs::write(m1n1.join("boot.bin"), b"STAGE2-ACTIVE-M1N1-PAYLOAD").unwrap();
    if include_boot_old {
        fs::write(m1n1.join("boot.bin.old"), b"STAGE2-FALLBACK-OLD-PAYLOAD").unwrap();
    }

    let g1_dir = esp_dir.join("NullG").join("gen-0001");
    fs::create_dir_all(&g1_dir).unwrap();
    let img_bytes = b"VALID-LINUX-AURORA-7.3.0-IMAGE-BYTES".repeat(64);
    let initrd_bytes = b"VALID-INITRAMFS-WITH-OVERLAY-KO-BYTES".repeat(64);
    fs::write(g1_dir.join("Image"), &img_bytes).unwrap();
    fs::write(g1_dir.join("initramfs.img"), &initrd_bytes).unwrap();

    let title = "NullG Gen 0001 (confirmed, RO snapshot #1)".to_owned();
    let entry_id = limine_entry_id(&title);
    let manifest = GenerationManifest {
        schema_version: SCHEMA_VERSION,
        generation_id: 1,
        state: ManifestState::Confirmed,
        pkgbase: "linux-aurora".to_owned(),
        kernel_release: "7.3.0-1-56-ARCH".to_owned(),
        protocol: ManifestProtocol::Linux,
        esp_image_path: Some("/NullG/gen-0001/Image".to_owned()),
        esp_image_sha256: Some(sha256_bytes(&img_bytes)),
        esp_initramfs_path: Some("/NullG/gen-0001/initramfs.img".to_owned()),
        esp_initramfs_sha256: Some(sha256_bytes(&initrd_bytes)),
        esp_uki_path: None,
        esp_uki_sha256: None,
        root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        root_subvol: "snapshots/1/snapshot".to_owned(),
        root_ro: true,
        snapper_id: 1,
        limine_entry_title: title,
        limine_entry_id: entry_id,
        created_at_utc: "2026-12-07T00:00:00Z".to_owned(),
        confirmed_at_utc: Some("2026-12-07T00:05:00Z".to_owned()),
    };

    let coord = EspCoordinatorState::new(1, None, ConfirmationBackend::HybridUbootvarAtomicRename);
    fs::write(
        g1_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(
        esp_dir.join("NullG").join("state.json"),
        serde_json::to_vec_pretty(&coord).unwrap(),
    )
    .unwrap();
    manifest
}

fn write_source_artifacts(boot_dir: &Path, suffix: &str) -> (PathBuf, PathBuf) {
    fs::create_dir_all(boot_dir).unwrap();
    let kernel = boot_dir.join(format!("vmlinuz-{suffix}"));
    let initrd = boot_dir.join(format!("initramfs-{suffix}.img"));
    fs::write(&kernel, format!("KERNEL-IMAGE-{suffix}").repeat(128)).unwrap();
    fs::write(&initrd, format!("INITRAMFS-CPIO-{suffix}").repeat(128)).unwrap();
    (kernel, initrd)
}

// ============================================================================
// 1. Exact Gate 0C v1 JSON schema compliance (GATE_0C_ROLLBACK.md lines 123-159)
// ============================================================================

#[test]
fn gate0c_v1_json_schemas_match_spec_verbatim() {
    let manifest_json = r#"{
      "schema_version": 1,
      "generation_id": 1,
      "state": "confirmed",
      "pkgbase": "linux-aurora",
      "kernel_release": "7.3.0-aurora1-37-ARCH",
      "protocol": "linux",
      "esp_image_path": "/NullG/gen-0001/Image",
      "esp_image_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "esp_initramfs_path": "/NullG/gen-0001/initramfs.img",
      "esp_initramfs_sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
      "esp_uki_path": null,
      "esp_uki_sha256": null,
      "root_uuid": "11111111-2222-3333-4444-555555555555",
      "root_subvol": "snapshots/1/snapshot",
      "root_ro": true,
      "snapper_id": 1,
      "limine_entry_title": "NullG Gen 0001 (confirmed, RO snapshot #1)",
      "limine_entry_id": "NullG-Gen-0001--confirmed--RO-snapshot--1-",
      "created_at_utc": "2026-12-07T00:00:00Z",
      "confirmed_at_utc": "2026-12-07T00:05:00Z"
    }"#;

    let mf: GenerationManifest = serde_json::from_str(manifest_json).expect("parse manifest v1");
    assert_eq!(mf.schema_version, 1);
    assert_eq!(mf.state, ManifestState::Confirmed);
    assert_eq!(mf.protocol, ManifestProtocol::Linux);
    assert_eq!(
        limine_entry_id(&mf.limine_entry_title),
        mf.limine_entry_id,
        "limine_entry_id must match aurora-limine-oneshot verbatim"
    );

    let state_json = r#"{
      "schema_version": 1,
      "active_confirmed_generation": 1,
      "pending_trial_generation": null,
      "confirmation_backend": "hybrid-ubootvar-atomic-rename",
      "max_generations": 3,
      "min_esp_free_percent": 30
    }"#;
    let st: EspCoordinatorState = serde_json::from_str(state_json).expect("parse state v1");
    assert_eq!(st.schema_version, 1);
    assert_eq!(st.active_confirmed_generation, 1);
    assert_eq!(st.pending_trial_generation, None);
    assert_eq!(
        st.confirmation_backend,
        ConfirmationBackendJson::HybridUbootvarAtomicRename
    );
    assert_eq!(st.max_generations, 3);
    assert_eq!(st.min_esp_free_percent, 30);
}

// ============================================================================
// 2. Physical j516s 511 MiB ESP (2 slots OK, 3rd rejected) vs 640 MiB (3 slots OK)
// ============================================================================

#[test]
fn j516s_511mib_esp_allows_2_slots_and_fails_closed_on_3rd_while_640mib_allows_3() {
    let tmp = TempDir::new("j516s-511mib");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let (k2, i2) = write_source_artifacts(&boot, "g2");
    let (k3, i3) = write_source_artifacts(&boot, "g3");

    let ops = MockSystemOps::j516s_511mib();
    // Mark G1's snapshot #1 mounted so GC cannot evict G1 when testing strict 3-slot capacity.
    ops.set_mounted_snapper(1);
    let mgr = BootManager::new(&esp, ops);

    // Staging 2nd slot (58 MiB + 58 MiB + 230 MiB baseline = 346 MiB / 511 MiB -> 32.3% free >= 30%)
    let stage2 = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("2nd generation MUST fit on 511 MiB j516s ESP with >= 30% free");

    assert_eq!(stage2.staged_generation_id, 2);
    assert_eq!(stage2.default_generation_id, 1, "default_entry stays pinned to confirmed G1!");
    assert!(stage2.pruned_generation_id.is_none());

    // Confirm G2
    mgr.sys().set_running_kernel("7.3.0-1-57-ARCH");
    mgr.confirm(Some(2)).expect("confirm G2 succeeds");

    // Attempt 3rd slot on 511 MiB ESP while G1 is mounted (not GC-eligible) -> MUST FAIL CLOSED!
    let err = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-58-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k3.clone()),
            initramfs_src: Some(i3.clone()),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 3,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect_err("3rd slot on 511 MiB j516s ESP must fail closed without evicting confirmed/mounted");
    assert_eq!(err, BootctlError::Policy(PolicyError::InsufficientEspHeadroom));

    // Verify neither G1 nor confirmed G2 was evicted!
    assert!(esp.join("NullG/gen-0001/manifest.json").is_file());
    assert!(esp.join("NullG/gen-0002/manifest.json").is_file());
    assert!(!esp.join("NullG/gen-0003").exists());

    // Now test 640 MiB ESP: all 3 slots fit simultaneously with >= 30% free!
    let tmp640 = TempDir::new("esp-640mib");
    let esp640 = tmp640.path().join("esp");
    seed_confirmed_g1_esp(&esp640, true);
    let ops640 = MockSystemOps::esp_640mib();
    ops640.set_mounted_snapper(1);
    let mgr640 = BootManager::new(&esp640, ops640);

    let (k2b, i2b) = write_source_artifacts(&tmp640.path().join("boot"), "g2b");
    mgr640
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2b),
            initramfs_src: Some(i2b),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("slot 2 on 640 MiB ESP");
    mgr640.sys().set_running_kernel("7.3.0-1-57-ARCH");
    mgr640.confirm(Some(2)).expect("confirm slot 2 on 640 MiB");

    let stage3 = mgr640
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-58-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k3),
            initramfs_src: Some(i3),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 3,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("3rd slot MUST succeed on 640 MiB ESP");
    assert_eq!(stage3.staged_generation_id, 3);
    assert_eq!(stage3.default_generation_id, 2);
    assert!(esp640.join("NullG/gen-0001/manifest.json").is_file());
    assert!(esp640.join("NullG/gen-0002/manifest.json").is_file());
    assert!(esp640.join("NullG/gen-0003/manifest.json").is_file());
}

// ============================================================================
// 3. Corrupt G2-broken generation rollback negative control (Gate 0C Phase 3)
// ============================================================================

#[test]
fn corrupt_g2_broken_rollback_preserves_confirmed_g1_and_stage2_old() {
    let tmp = TempDir::new("g2-broken");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    let g1_manifest = seed_confirmed_g1_esp(&esp, true);
    let stage2_old_before = fs::read(esp.join("m1n1/boot.bin.old")).unwrap();
    let (k2, i2) = write_source_artifacts(&boot, "g2-broken");

    let ops = MockSystemOps::j516s_511mib();
    let mgr = BootManager::new(&esp, ops);

    // Stage G2-broken as one-shot trial with panic=3
    let staged = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-99-BROKEN".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: "panic=3".to_owned(),
            title_override: Some("NullG Gen 0002 Broken Trial".to_owned()),
        })
        .expect("staging G2-broken succeeds before corruption");

    assert_eq!(staged.staged_generation_id, 2);
    assert_eq!(staged.default_generation_id, 1);
    assert_eq!(
        mgr.sys().current_oneshot().as_deref(),
        Some("NullG-Gen-0002-Broken-Trial")
    );

    // Verify rendered limine.conf pins default_entry: 1 to G1 RO snapshot and has ZERO dtb_path!
    let limine_before = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert_zero_dtb_path(&limine_before).expect("ZERO dtb_path");
    assert!(limine_before.contains("default_entry: 1"));
    assert!(limine_before.contains("ro rootflags=subvol=snapshots/1/snapshot"));
    assert!(limine_before.contains("console=tty0 plymouth.ignore-serial-consoles"));
    let pos_g1 = limine_before.find("/NullG Gen 0001").unwrap();
    let pos_g2 = limine_before.find("/NullG Gen 0002 Broken Trial").unwrap();
    assert!(pos_g1 < pos_g2, "Entry 1 (default_entry) MUST be confirmed G1!");

    // Fault injection: corrupt G2's initramfs.img to 4 KiB truncated garbage!
    fs::write(esp.join("NullG/gen-0002/initramfs.img"), vec![0xDEu8; 4096]).unwrap();

    // Simulate reboot: Limine consumed & cleared LoaderEntryOneShot, G2 panicked,
    // second boot automatically landed on default_entry: 1 (G1 RO snapshot)!
    mgr.sys().oneshot_clear().unwrap();
    mgr.sys()
        .set_loader_selected(Some(&g1_manifest.limine_entry_id));
    mgr.sys().set_running_kernel("7.3.0-1-56-ARCH");

    // Attempting to confirm G2 MUST FAIL CLOSED on SHA-256 mismatch!
    let confirm_err = mgr
        .confirm(Some(2))
        .expect_err("corrupt G2 initramfs must fail confirm");
    assert!(matches!(confirm_err, BootctlError::IntegrityFailed(_)));

    // Run rollback: cleans up G2-broken while G1 + m1n1/boot.bin.old stay untouched!
    let rb = mgr.rollback().expect("rollback must cleanly remove G2-broken");
    assert_eq!(rb.removed_trial_generation_id, 2);
    assert_eq!(rb.active_confirmed_generation_id, 1);
    assert!(!esp.join("NullG/gen-0002").exists(), "G2-broken must be removed");

    // Confirmed G1 artifacts pass SHA-256 and m1n1/boot.bin.old is byte-identical!
    verify_manifest_artifacts(&esp, &g1_manifest).expect("G1 artifacts intact");
    assert_eq!(fs::read(esp.join("m1n1/boot.bin.old")).unwrap(), stage2_old_before);

    let limine_after = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert_zero_dtb_path(&limine_after).expect("ZERO dtb_path after rollback");
    assert!(limine_after.contains("/NullG Gen 0001"));
    assert!(!limine_after.contains("Broken Trial"));
    assert!(mgr.sys().current_oneshot().is_none());
}

// ============================================================================
// 4. fsck.vfat -a exit codes (0 = PASS, 1 = PASS, 2/4 = FAIL CLOSED)
// ============================================================================

#[test]
fn fsck_vfat_exit_codes_zero_and_one_pass_two_and_four_fail_closed() {
    let tmp = TempDir::new("fsck-codes");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let (k2, i2) = write_source_artifacts(&boot, "fsck");

    let ops = MockSystemOps::j516s_511mib();
    // Exit 1 = dirty bit repaired -> MUST PASS!
    ops.set_fsck_code(1);
    let mgr = BootManager::new(&esp, ops);

    let staged = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("fsck exit 1 (dirty bit repaired) must PASS");
    assert_eq!(staged.fsck_exit_code, 1);

    // Confirm with fsck exit 2 -> MUST FAIL CLOSED!
    mgr.sys().set_running_kernel("7.3.0-1-57-ARCH");
    mgr.sys().set_fsck_code(2);
    assert_eq!(
        mgr.confirm(Some(2)).unwrap_err(),
        BootctlError::Policy(PolicyError::FsckFailed)
    );

    // Confirm with fsck exit 4 -> MUST FAIL CLOSED!
    mgr.sys().set_fsck_code(4);
    assert_eq!(
        mgr.confirm(Some(2)).unwrap_err(),
        BootctlError::Policy(PolicyError::FsckFailed)
    );

    // Confirm with fsck exit 0 -> MUST PASS!
    mgr.sys().set_fsck_code(0);
    let confirmed = mgr.confirm(Some(2)).expect("fsck exit 0 must PASS");
    assert_eq!(confirmed.confirmed_generation_id, 2);
    assert_eq!(confirmed.fsck_exit_code, 0);
}

// ============================================================================
// 5. Zero dtb_path, CTXR single-UKI enforcement, and Stage 2 protection
// ============================================================================

#[test]
fn dtb_path_ctxr_double_storage_and_stage2_protection_fail_closed() {
    let tmp = TempDir::new("invariants");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let (k2, i2) = write_source_artifacts(&boot, "inv");
    let uki = boot.join("linux-aurora.efi");
    fs::write(&uki, b"VALID-CTXR-UKI-PAYLOAD".repeat(64)).unwrap();

    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());

    // Injecting dtb_path via extra_cmdline MUST fail closed
    let dtb_err = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2.clone()),
            initramfs_src: Some(i2.clone()),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: "dtb_path: /dtbs/t6030-j516s.dtb".to_owned(),
            title_override: None,
        })
        .expect_err("dtb_path must be rejected");
    assert_eq!(dtb_err, BootctlError::Policy(PolicyError::DtbPathForbidden));

    // CTXR double storage (both kernel+initrd AND uki) MUST fail closed
    let dup_err = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Efi,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: Some(uki.clone()),
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect_err("CTXR double storage must be rejected");
    assert_eq!(
        dup_err,
        BootctlError::Policy(PolicyError::DuplicateArtifactOnCtxr)
    );

    // Pure CTXR M4+ Efi staging (linux.efi only) MUST succeed with zero dtb_path & image_path
    let ctxr_ok = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Efi,
            kernel_src: None,
            initramfs_src: None,
            uki_src: Some(uki),
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("single-UKI CTXR staging must succeed");
    assert_eq!(ctxr_ok.staged_generation_id, 2);
    let limine = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert_zero_dtb_path(&limine).unwrap();
    assert!(limine.contains("protocol: efi"));
    assert!(limine.contains("image_path: boot():/NullG/gen-0002/linux.efi"));

    // Protected Stage 2 path refuses overwrite
    assert!(matches!(
        atomic_write_file(&esp.join("m1n1/boot.bin.old"), b"tamper").unwrap_err(),
        BootctlError::ProtectedPath(_)
    ));

    // Missing m1n1/boot.bin.old fails closed in policy
    let tmp_no_old = TempDir::new("no-boot-old");
    let esp_no_old = tmp_no_old.path().join("esp");
    seed_confirmed_g1_esp(&esp_no_old, false);
    let mgr_no_old = BootManager::new(&esp_no_old, MockSystemOps::j516s_511mib());
    let st = mgr_no_old.status().unwrap();
    assert!(st.stage2_boot_bin_present);
    assert!(!st.stage2_boot_old_preserved);
    assert!(!st.state_well_formed);
}

// ============================================================================
// 6. nullg-update privilege gate + orchestrated update + parser helpers
// ============================================================================

#[test]
fn nullg_update_enforces_interactive_root_and_orchestrates_update() {
    let tmp = TempDir::new("update-flow");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let _ = write_source_artifacts(&boot, "linux-aurora");

    let ops = MockSystemOps::j516s_511mib();
    ops.set_interactive_root(false);
    let mgr = BootManager::new(&esp, ops);

    let req = UpdateRequest {
        pkgbase: "linux-aurora".to_owned(),
        boot_dir: boot,
        root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
        protocol: ManifestProtocol::Linux,
        skip_pacman: false,
        kernel_release_override: Some("7.3.0-1-58-ARCH".to_owned()),
        root_ro: false,
        extra_cmdline: String::new(),
    };

    // Unprivileged / non-interactive invocation MUST fail closed!
    assert!(matches!(
        mgr.update(&req).unwrap_err(),
        BootctlError::PrivilegeRequired(_)
    ));

    // Interactive root invocation with fsck exit 1 succeeds end-to-end!
    mgr.sys().set_interactive_root(true);
    mgr.sys().set_fsck_code(1);
    let res = mgr.update(&req).expect("interactive root nullg-update succeeds");
    assert_eq!(res.snapper_id, 2);
    assert_eq!(res.stage.staged_generation_id, 2);
    assert_eq!(res.stage.default_generation_id, 1);
    assert_eq!(res.stage.fsck_exit_code, 1);

    // Helper parsers: efivar UTF-16LE and /run/nullg-overlayfs/state
    let mut raw_efivar = vec![0x06, 0x00, 0x00, 0x00]; // 4-byte EFI attrs
    for u in "NullG-Gen-0001".encode_utf16() {
        raw_efivar.extend_from_slice(&u.to_le_bytes());
    }
    raw_efivar.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        decode_efivar_utf16le(&raw_efivar).as_deref(),
        Some("NullG-Gen-0001")
    );

    assert_eq!(
        parse_mounted_snapper_id("mode=rollback-overlay\nlower_subvol=snapshots/7/snapshot\n"),
        7
    );
    assert_eq!(
        parse_mounted_snapper_id("mode=normal-rw\nlower_subvol=root\n"),
        0
    );
}

// ============================================================================
// 7. Safe GC victim selection & fsck>=2 one-shot disarm on stage
// ============================================================================

#[test]
fn gc_protects_confirmed_mounted_and_trial_and_stage_disarms_oneshot_on_fsck_error() {
    let tmp = TempDir::new("gc-and-fsck-stage");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let stage2_old_before = fs::read(esp.join("m1n1/boot.bin.old")).unwrap();
    let (k2, i2) = write_source_artifacts(&boot, "gc2");

    let ops = MockSystemOps::j516s_511mib();
    ops.set_mounted_snapper(1);
    let mgr = BootManager::new(&esp, ops);

    // Only confirmed G1 exists -> GC must refuse!
    assert_eq!(
        mgr.gc_one().unwrap_err(),
        BootctlError::Policy(PolicyError::NoSafeGcVictim)
    );

    // Stage G2 while fsck returns exit 2 -> fails closed AND disarms LoaderEntryOneShot!
    mgr.sys().set_fsck_code(2);
    let fsck_err = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect_err("stage must fail closed on fsck exit 2");
    assert_eq!(fsck_err, BootctlError::FsckFailed { exit_code: 2 });
    assert!(
        mgr.sys().current_oneshot().is_none(),
        "LoaderEntryOneShot MUST be disarmed on fsck>=2 failure"
    );

    // Confirm G2 once fsck returns 0
    mgr.sys().set_fsck_code(0);
    mgr.sys().set_running_kernel("7.3.0-1-57-ARCH");
    mgr.confirm(Some(2)).expect("confirm G2 succeeds");

    // G1 is still mounted -> GC must STILL refuse!
    assert_eq!(
        mgr.gc_one().unwrap_err(),
        BootctlError::Policy(PolicyError::NoSafeGcVictim)
    );

    // Unmount G1 snapshot -> G1 is now safe GC victim!
    mgr.sys().set_mounted_snapper(0);
    let pruned = mgr.gc_one().expect("G1 should now be pruned safely");
    assert_eq!(pruned, 1);
    assert!(!esp.join("NullG/gen-0001").exists());
    assert!(esp.join("NullG/gen-0002/manifest.json").is_file());
    assert_eq!(fs::read(esp.join("m1n1/boot.bin.old")).unwrap(), stage2_old_before);
}

// ============================================================================
// 8. Track D Adversarial & Property Stress Suite
// ============================================================================

#[test]
fn adversarial_malformed_json_partial_write_recovery_and_fsck_matrix() {
    // 8a. Truncated / malformed state.json & manifest.json fail closed with zero panics.
    for (idx, bad_state) in [
        "",
        "{",
        r#"{"schema_version": 99}"#,
        r#"{"schema_version": 1, "active_confirmed_generation": "bad"}"#,
        "null",
    ]
    .iter()
    .enumerate()
    {
        let tmp = TempDir::new(&format!("bad-state-{idx}"));
        let esp = tmp.path().join("esp");
        seed_confirmed_g1_esp(&esp, true);
        fs::write(esp.join("NullG/state.json"), bad_state).unwrap();
        let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
        assert!(
            mgr.status().is_err(),
            "malformed state.json #{idx} must fail closed"
        );
    }

    for (idx, bad_mf) in [
        "",
        "{truncated",
        r#"{"schema_version": 2}"#,
        r#"{"generation_id": 1}"#,
    ]
    .iter()
    .enumerate()
    {
        let tmp = TempDir::new(&format!("bad-mf-{idx}"));
        let esp = tmp.path().join("esp");
        seed_confirmed_g1_esp(&esp, true);
        fs::write(esp.join("NullG/gen-0001/manifest.json"), bad_mf).unwrap();
        let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
        assert!(
            mgr.status().is_err(),
            "malformed manifest.json #{idx} must fail closed"
        );
    }

    // 8b. Partial write crash recovery: stale `.new` temp files on ESP are overwritten cleanly,
    // and mid-stage failure (missing initramfs) cleans up orphaned gen-0002 dir automatically.
    let tmp = TempDir::new("crash-recovery");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    fs::write(esp.join("limine.conf.new"), b"PARTIAL_CRASH_GARBAGE").unwrap();
    fs::write(esp.join("NullG/state.json.new"), b"{partial").unwrap();

    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
    let synced_default = mgr
        .sync_limine()
        .expect("sync_limine recovers cleanly over stale .new files");
    assert_eq!(synced_default, 1);
    let limine_txt = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(limine_txt.contains("remember_last_entry: no"));
    assert!(limine_txt.contains("default_entry: 1"));
    assert!(!limine_txt.to_ascii_lowercase().contains("dtb_path"));

    // Mid-stage failure when initramfs is empty (0 bytes) leaves zero orphaned gen-0002 dir.
    let (k2, i2) = write_source_artifacts(&boot, "partial");
    fs::write(&i2, b"").unwrap();
    let stage_err = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect_err("empty initramfs must fail closed");
    assert!(matches!(stage_err, BootctlError::IntegrityFailed(_)));
    assert!(!esp.join("NullG/gen-0002").exists());

    // 8c. Exhaustive fsck.vfat exit code matrix: 0|1 pass, 2..=255 fail closed & disarm oneshot.
    let (k_ok, i_ok) = write_source_artifacts(&boot, "fsck-matrix");
    for bad_code in [2u32, 3, 4, 8, 16, 127, 255] {
        let t = TempDir::new(&format!("fsck-mat-{bad_code}"));
        let e = t.path().join("esp");
        seed_confirmed_g1_esp(&e, true);
        let ops = MockSystemOps::j516s_511mib();
        ops.set_fsck_code(bad_code);
        let m = BootManager::new(&e, ops);
        let err = m
            .stage(&StageRequest {
                pkgbase: "linux-aurora".to_owned(),
                kernel_release: "7.3.0-1-57-ARCH".to_owned(),
                protocol: ManifestProtocol::Linux,
                kernel_src: Some(k_ok.clone()),
                initramfs_src: Some(i_ok.clone()),
                uki_src: None,
                root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
                snapper_id: 2,
                root_ro: false,
                extra_cmdline: String::new(),
                title_override: None,
            })
            .expect_err("fsck >= 2 must fail closed");
        assert_eq!(err, BootctlError::FsckFailed { exit_code: bad_code });
        assert!(
            m.sys().current_oneshot().is_none(),
            "oneshot must be disarmed on fsck exit {bad_code}"
        );
    }
}

#[test]
fn adversarial_esp_path_traversal_symlinks_and_companion_ro_rollback_entries() {
    use nullg_bootctl::fs_atomic::resolve_esp_path;

    let tmp = TempDir::new("symlink-and-companion");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);

    // Portable path traversal / backslash / NUL rejections.
    for bad in [
        "NullG/gen-0001/Image",
        "/NullG/../../etc/passwd",
        "/NullG\\gen-0001\\Image",
        "/NullG/gen-0001/Image\0evil",
        "/",
    ] {
        assert!(
            resolve_esp_path(&esp, bad).is_err(),
            "expected unsafe ESP path rejection for {bad:?}"
        );
    }

    // Limine 12.x BLI entry ID mapping checks.
    assert_eq!(
        limine_entry_id("NullG Gen 0002 Pending Trial RW"),
        "NullG-Gen-0002-Pending-Trial-RW"
    );
    assert_eq!(
        limine_entry_id("NullG Gen 0002 RO Rollback Snap 39"),
        "NullG-Gen-0002-RO-Rollback-Snap-39"
    );
    assert_eq!(limine_entry_id("/Sub/Entry #1"), "Sub.Entry--1");

    // Stage RW generation with snapper_id=39 -> verify zero-ESP-cost companion RO Rollback entry!
    let (k2, i2) = write_source_artifacts(&boot, "companion");
    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
    let stg = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-56-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k2),
            initramfs_src: Some(i2),
            uki_src: None,
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            snapper_id: 39,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("stage RW gen-0002");
    assert_eq!(stg.trial_limine_entry_id, "NullG-Gen-0002-Pending-Trial-RW");
    let limine_staged = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(limine_staged.contains("/NullG Gen 0002 Pending Trial RW"));
    assert!(limine_staged.contains("/NullG Gen 0002 RO Rollback Snap 39"));
    assert!(limine_staged.contains("ro rootflags=subvol=snapshots/39/snapshot"));
    assert!(!limine_staged.to_ascii_lowercase().contains("dtb_path"));

    // Confirm gen-0002 -> title transitions cleanly from Pending Trial -> Confirmed.
    mgr.confirm(Some(2)).expect("confirm gen-0002");
    let limine_confirmed = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(limine_confirmed.contains("/NullG Gen 0002 Confirmed RW"));
    assert!(limine_confirmed.contains("/NullG Gen 0002 RO Rollback Snap 39"));
    assert!(!limine_confirmed.contains("Pending Trial"));

    // Unix symlink attack checks: symlink at Image, manifest.json, or state.json fails closed!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dec = tmp.path().join("outside-target");
        fs::write(&dec, b"OUTSIDE").unwrap();

        let esp_s1 = tmp.path().join("esp-sym1");
        seed_confirmed_g1_esp(&esp_s1, true);
        fs::remove_file(esp_s1.join("NullG/gen-0001/Image")).unwrap();
        symlink(&dec, esp_s1.join("NullG/gen-0001/Image")).unwrap();
        let m1 = BootManager::new(&esp_s1, MockSystemOps::j516s_511mib());
        assert!(matches!(
            m1.status().unwrap_err(),
            BootctlError::InvalidBootContract(_)
        ));

        let esp_s2 = tmp.path().join("esp-sym2");
        seed_confirmed_g1_esp(&esp_s2, true);
        fs::remove_file(esp_s2.join("NullG/state.json")).unwrap();
        symlink(&dec, esp_s2.join("NullG/state.json")).unwrap();
        let m2 = BootManager::new(&esp_s2, MockSystemOps::j516s_511mib());
        assert!(matches!(
            m2.status().unwrap_err(),
            BootctlError::InvalidBootContract(_)
        ));
    }
}

#[test]
fn property_stress_511mib_boundary_oscillation_and_update_partial_failure() {
    let tmp = TempDir::new("prop-511mib");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let stage2_old = fs::read(esp.join("m1n1/boot.bin.old")).unwrap();
    let (k_src, i_src) = write_source_artifacts(&boot, "linux-aurora");

    let ops = MockSystemOps::j516s_511mib();
    let mgr = BootManager::new(&esp, ops);

    // 1. nullg-update partial failures (ro=false snapshot, missing modules) leave ESP untouched.
    *mgr.sys().snapshots_ro.lock().unwrap() = false;
    let err_ro = mgr
        .update(&UpdateRequest {
            pkgbase: "linux-aurora".to_owned(),
            boot_dir: boot.clone(),
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            protocol: ManifestProtocol::Linux,
            skip_pacman: true,
            kernel_release_override: None,
            root_ro: false,
            extra_cmdline: String::new(),
        })
        .expect_err("non-RO snapshot must fail update");
    assert!(matches!(err_ro, BootctlError::SystemTool(_)));
    assert_eq!(mgr.status().unwrap().pending_trial_generation, None);

    *mgr.sys().snapshots_ro.lock().unwrap() = true;
    *mgr.sys().modules_present.lock().unwrap() = false;
    let err_mod = mgr
        .update(&UpdateRequest {
            pkgbase: "linux-aurora".to_owned(),
            boot_dir: boot.clone(),
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            protocol: ManifestProtocol::Linux,
            skip_pacman: true,
            kernel_release_override: None,
            root_ro: false,
            extra_cmdline: String::new(),
        })
        .expect_err("missing lockstep modules must fail update");
    assert!(matches!(err_mod, BootctlError::IntegrityFailed(_)));
    assert_eq!(mgr.status().unwrap().pending_trial_generation, None);
    *mgr.sys().modules_present.lock().unwrap() = true;

    // 2. 40 deterministic stage -> confirm / rollback oscillation steps across 511 MiB ESP!
    // Every accepted step must preserve >=30% free ESP, <=3 slots, state_well_formed,
    // default_entry != pending_trial, 0 dtb_path, and untouched m1n1/boot.bin.old.
    for step in 0u32..40 {
        let krel = format!("7.3.0-1-{}-ARCH", 60 + step);
        let stage_res = mgr.stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: krel.clone(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k_src.clone()),
            initramfs_src: Some(i_src.clone()),
            uki_src: None,
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            snapper_id: 10 + step,
            root_ro: step % 5 == 0,
            extra_cmdline: String::new(),
            title_override: None,
        });
        let staged = stage_res.expect("511 MiB oscillation with safe GC must succeed");
        let st_mid = mgr.status().unwrap();
        assert!(st_mid.state_well_formed);
        assert!(st_mid.esp_headroom_ok);
        assert!(st_mid.esp_free_percent >= 30);
        assert!(st_mid.generations.len() <= 3);
        assert_ne!(
            st_mid.limine_default_generation,
            staged.staged_generation_id
        );
        let lim = fs::read_to_string(esp.join("limine.conf")).unwrap();
        assert_zero_dtb_path(&lim).unwrap();
        assert_eq!(fs::read(esp.join("m1n1/boot.bin.old")).unwrap(), stage2_old);

        if step % 3 == 0 {
            let rb = mgr.rollback().expect("rollback succeeds");
            assert_eq!(rb.removed_trial_generation_id, staged.staged_generation_id);
        } else {
            mgr.sys().set_running_kernel(&krel);
            let cf = mgr
                .confirm(Some(staged.staged_generation_id))
                .expect("confirm succeeds");
            assert_eq!(cf.confirmed_generation_id, staged.staged_generation_id);
        }

        let st_end = mgr.status().unwrap();
        assert!(st_end.state_well_formed);
        assert!(st_end.esp_headroom_ok);
        assert!(st_end.pending_trial_generation.is_none());
        assert_eq!(fs::read(esp.join("m1n1/boot.bin.old")).unwrap(), stage2_old);
    }
}

#[test]
fn sync_limine_efi_is_atomic_idempotent_and_preserves_limine_and_stage2() {
    let dir = TempDir::new("sync-efi");
    let esp = dir.path().join("esp");
    let src = dir.path().join("BOOTAA64.EFI");
    fs::create_dir_all(&esp).unwrap();

    // 1. Unmanaged ESP (no ESP/NullG/state.json) -> clean no-op
    fs::write(&src, b"LIMINE-EFI-V1").unwrap();
    assert_eq!(
        sync_limine_efi(&esp, &src).unwrap(),
        SyncEfiOutcome::SkippedNotManaged
    );

    // 2. Managed ESP with missing source -> clean no-op
    seed_confirmed_g1_esp(&esp, true);
    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
    mgr.sync_limine().unwrap();
    let missing_src = dir.path().join("missing.efi");
    assert_eq!(
        sync_limine_efi(&esp, &missing_src).unwrap(),
        SyncEfiOutcome::SkippedNoSource
    );

    let limine_before = fs::read(esp.join("limine.conf")).unwrap();
    let stage2_before = fs::read(esp.join("m1n1/boot.bin.old")).unwrap();

    // 3. First sync installs BOOTAA64.EFI atomically
    let res1 = sync_limine_efi(&esp, &src).unwrap();
    match res1 {
        SyncEfiOutcome::Updated { dst, bytes, sha256 } => {
            assert_eq!(dst, esp.join("EFI/BOOT/BOOTAA64.EFI"));
            assert_eq!(bytes, b"LIMINE-EFI-V1".len() as u64);
            assert_eq!(sha256, sha256_bytes(b"LIMINE-EFI-V1"));
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // 4. Repeat sync with identical bytes -> Unchanged no-op
    assert_eq!(
        sync_limine_efi(&esp, &src).unwrap(),
        SyncEfiOutcome::Unchanged {
            dst: esp.join("EFI/BOOT/BOOTAA64.EFI")
        }
    );

    // 5. Upgraded Limine binary -> Updated cleanly without touching limine.conf or m1n1/
    fs::write(&src, b"LIMINE-EFI-V2-UPGRADED").unwrap();
    let res2 = sync_limine_efi(&esp, &src).unwrap();
    assert!(matches!(res2, SyncEfiOutcome::Updated { .. }));
    assert_eq!(
        fs::read(esp.join("EFI/BOOT/BOOTAA64.EFI")).unwrap(),
        b"LIMINE-EFI-V2-UPGRADED"
    );
    assert_eq!(fs::read(esp.join("limine.conf")).unwrap(), limine_before);
    assert_eq!(fs::read(esp.join("m1n1/boot.bin.old")).unwrap(), stage2_before);
}

#[test]
fn esp_handoff_enforces_preconditions_and_roundtrips_reversibly() {
    let dir = TempDir::new("esp-handoff");
    let esp = dir.path().join("esp");
    seed_confirmed_g1_esp(&esp, true);

    let aurora_dir = esp.join("Aurora").join("limine");
    let aurora_kernel = aurora_dir.join("linux-aurora");
    fs::create_dir_all(&aurora_kernel).unwrap();
    fs::write(aurora_dir.join("state"), b"aurora-state-v1").unwrap();
    fs::write(aurora_kernel.join("vmlinuz-linux-aurora"), vec![0xAA; 4096]).unwrap();

    let cfg = HandoffConfig {
        hook_mask_path: dir.path().join("99-aurora-limine.hook"),
    };
    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
    mgr.sync_limine().unwrap();

    // 1. Non-root fails closed
    mgr.sys().set_interactive_root(false);
    assert!(matches!(
        esp_handoff_check(&mgr, &cfg).unwrap_err(),
        BootctlError::PrivilegeRequired(_)
    ));
    mgr.sys().set_interactive_root(true);

    // 2. Reject --retire-aurora-kernel if limine.conf still references /Aurora/limine/
    let limine_path = esp.join("limine.conf");
    let clean_limine = fs::read_to_string(&limine_path).unwrap();
    fs::write(
        &limine_path,
        format!("{clean_limine}\n    kernel_path: boot():/Aurora/limine/linux-aurora/Image\n"),
    )
    .unwrap();
    assert!(matches!(
        esp_handoff_apply(&mgr, &cfg, true).unwrap_err(),
        BootctlError::InvalidBootContract(_)
    ));
    fs::write(&limine_path, &clean_limine).unwrap();

    // 3. Reject forbidden dtb_path in limine.conf
    fs::write(&limine_path, format!("{clean_limine}\n    dtb_path: boot():/bad.dtb\n")).unwrap();
    assert!(matches!(
        esp_handoff_check(&mgr, &cfg).unwrap_err(),
        BootctlError::DtbPathForbidden(_)
    ));
    fs::write(&limine_path, &clean_limine).unwrap();

    // 4. Reject fsck >= 2
    mgr.sys().set_fsck_code(2);
    assert!(matches!(
        esp_handoff_check(&mgr, &cfg).unwrap_err(),
        BootctlError::FsckFailed { exit_code: 2 }
    ));
    mgr.sys().set_fsck_code(0);

    // 5. Check before apply
    let pre = esp_handoff_check(&mgr, &cfg).unwrap();
    assert!(pre.aurora_state_active);
    assert_eq!(pre.aurora_kernel_dir_bytes, Some(4096));
    assert_eq!(pre.hook_mask_target, None);

    // 6. Apply with --retire-aurora-kernel
    let applied = esp_handoff_apply(&mgr, &cfg, true).unwrap();
    assert!(applied.archived_aurora_state);
    assert_eq!(applied.retired_aurora_kernel_bytes, Some(4096));
    assert!(applied.enabled_boot_confirm);
    assert_eq!(applied.fsck_exit_code, 0);
    assert!(!aurora_dir.join("state").exists());
    assert!(aurora_dir.join("state.pre-nullg").is_file());
    assert!(!aurora_kernel.exists());

    // 7. Check after apply
    let post = esp_handoff_check(&mgr, &cfg).unwrap();
    assert!(!post.aurora_state_active);
    assert_eq!(post.aurora_kernel_dir_bytes, None);
    assert_eq!(post.hook_mask_target.as_deref(), Some("/dev/null"));
    assert_eq!(post.boot_confirm_service, "enabled");

    // 8. Revert restores Aurora state and unmasks pacman hook
    let reverted = esp_handoff_revert(&mgr, &cfg).unwrap();
    assert!(reverted.removed_hook_mask);
    assert!(reverted.restored_aurora_state);
    assert!(aurora_dir.join("state").is_file());
    assert!(!aurora_dir.join("state.pre-nullg").exists());
}

#[test]
fn esp_baseline_growth_recovery_gc_and_proactive_pre_pacman_gc_preserve_30pct_floor() {
    let dir = TempDir::new("m1n1-trial-gc");
    let esp = dir.path().join("esp");
    let boot = dir.path().join("boot");
    fs::create_dir_all(&boot).unwrap();
    let k_src = boot.join("vmlinuz-linux-aurora");
    let i_src = boot.join("initramfs-linux-aurora.img");
    fs::write(&k_src, b"KERNEL-7.3.0-57").unwrap();
    fs::write(&i_src, b"INITRAMFS-XZ-COMPRESSED").unwrap();

    seed_confirmed_g1_esp(&esp, true);
    let mgr = BootManager::new(&esp, MockSystemOps::j516s_511mib());
    // Model live j516s empirical baseline (~249 MB) + 2 slots (~54 MiB xz each)
    mgr.sys().budget.lock().unwrap().fixed_baseline_bytes = 248_830_000;
    *mgr.sys().simulated_gen_bytes.lock().unwrap() = Some(53_900_000);

    // Stage and confirm G2 so ESP holds 2 confirmed slots (G1 + G2)
    let s2 = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-56-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k_src.clone()),
            initramfs_src: Some(i_src.clone()),
            uki_src: None,
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .unwrap();
    mgr.confirm(Some(s2.staged_generation_id)).unwrap();
    assert_eq!(mgr.status().unwrap().generations.len(), 2);

    // Case 1: Simulate upstream asahi-scripts growing fixed baseline by +14 MiB
    // (m1n1/boot.bin.next) when 2 large 61.5 MB slots were present -> dips < 30%.
    *mgr.sys().simulated_gen_bytes.lock().unwrap() = Some(61_400_000);
    mgr.sys().budget.lock().unwrap().fixed_baseline_bytes = 262_840_000;
    let st_dipped = mgr.status().unwrap();
    assert!(!st_dipped.esp_headroom_ok);
    assert!(!st_dipped.state_well_formed);

    // Recovery gc_one() prunes superseded G1 (leaving confirmed G2 + m1n1/boot.bin.old intact)
    // and restores full Lean-verified state_well_formed == true (>= 30% free ESP).
    let pruned = mgr.gc_one().expect("recovery gc must prune superseded G1");
    assert_eq!(pruned, 1);
    let st_rec = mgr.status().unwrap();
    assert!(st_rec.state_well_formed);
    assert!(st_rec.esp_headroom_ok);
    assert!(st_rec.esp_free_percent >= 30);
    assert_eq!(st_rec.active_confirmed_generation, 2);

    // Case 2: Proactive pre-pacman GC on tight 511 MiB ESP when pacman -Syu adds +14 MB m1n1.next
    mgr.sys().budget.lock().unwrap().fixed_baseline_bytes = 248_830_000;
    *mgr.sys().simulated_gen_bytes.lock().unwrap() = Some(53_900_000);
    let s3 = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-56-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k_src.clone()),
            initramfs_src: Some(i_src.clone()),
            uki_src: None,
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            snapper_id: 3,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .unwrap();
    mgr.confirm(Some(s3.staged_generation_id)).unwrap();
    assert_eq!(mgr.status().unwrap().generations.len(), 2);

    *mgr.sys().pacman_baseline_delta.lock().unwrap() = 14_000_000;
    let upd = mgr
        .update(&UpdateRequest {
            pkgbase: "linux-aurora".to_owned(),
            boot_dir: boot.clone(),
            root_uuid: "678b734a-d1dc-4cf4-b3fd-910f74c0b2fa".to_owned(),
            protocol: ManifestProtocol::Linux,
            skip_pacman: false,
            kernel_release_override: Some("7.3.0-1-57-ARCH".to_owned()),
            root_ro: false,
            extra_cmdline: String::new(),
        })
        .expect("proactive pre-pacman GC must absorb +14MB m1n1 trial cleanly");
    assert_eq!(upd.stage.staged_generation_id, 4);
    assert_eq!(upd.stage.default_generation_id, 3);
    let st_final = mgr.status().unwrap();
    assert!(st_final.state_well_formed);
    assert!(st_final.esp_headroom_ok);
    assert!(st_final.esp_free_percent >= 30);
    assert_eq!(st_final.generations.len(), 2);
}

#[test]
fn cross_kernel_trial_pins_default_entry_to_lockstep_ro_rollback_and_restores_rw_on_confirm_or_rollback() {
    let tmp = TempDir::new("cross-kernel-ro-default");
    let esp = tmp.path().join("esp");
    let boot = tmp.path().join("boot");
    seed_confirmed_g1_esp(&esp, true);
    let (k_src, i_src) = write_source_artifacts(&boot, "cross-k");

    let ops = MockSystemOps::j516s_511mib();
    ops.set_running_kernel("7.3.0-1-56-ARCH");
    let mgr = BootManager::new(&esp, ops);

    // 1. Same-kernel trial keeps default_entry: 1 (Confirmed RW) and timeout: 5.
    let s_same = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-56-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k_src.clone()),
            initramfs_src: Some(i_src.clone()),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 2,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("same-kernel stage succeeds");
    assert_eq!(s_same.default_generation_id, 1);
    let conf_same = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(conf_same.contains("timeout: 5\n"), "default timeout should be 5s");
    assert!(
        conf_same.contains("default_entry: 1\n"),
        "same-kernel trial keeps default_entry: 1 (Confirmed RW)"
    );
    mgr.confirm(Some(s_same.staged_generation_id)).unwrap();

    // 2. Cross-kernel upgrade trial (7.3.0-1-56-ARCH -> 7.3.0-1-57-ARCH) MUST pin
    //    default_entry to 2 (the confirmed generation's immutable lockstep RO Rollback Snap)
    //    so a halted/failed trial kernel falls back with matching kernel modules (TB4/Wi-Fi/HID).
    let s_cross = mgr
        .stage(&StageRequest {
            pkgbase: "linux-aurora".to_owned(),
            kernel_release: "7.3.0-1-57-ARCH".to_owned(),
            protocol: ManifestProtocol::Linux,
            kernel_src: Some(k_src),
            initramfs_src: Some(i_src),
            uki_src: None,
            root_uuid: "11111111-2222-3333-4444-555555555555".to_owned(),
            snapper_id: 3,
            root_ro: false,
            extra_cmdline: String::new(),
            title_override: None,
        })
        .expect("cross-kernel stage succeeds");
    assert_eq!(s_cross.default_generation_id, 2);
    let conf_cross = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(
        conf_cross.contains("default_entry: 2\n"),
        "cross-kernel trial must pin default_entry to entry 2 (lockstep RO Rollback Snap); got:\n{conf_cross}"
    );
    assert!(conf_cross.contains("/NullG Gen 0002 RO Rollback Snap 2\n"));

    // 3. Rolling back the failed cross-kernel trial restores default_entry: 1 (Confirmed RW).
    mgr.rollback().expect("rollback clears failed cross-kernel trial");
    let conf_after_rb = fs::read_to_string(esp.join("limine.conf")).unwrap();
    assert!(
        conf_after_rb.contains("default_entry: 1\n"),
        "rollback must restore default_entry: 1 (Confirmed RW); got:\n{conf_after_rb}"
    );
}


