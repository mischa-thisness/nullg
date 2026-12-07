#![no_std]
#![forbid(unsafe_code)]

//! NullG v3.2 `#![no_std]` Verified Boot Policy Core (`boot-policy-core`).
//!
//! Zero-dependency, `#![forbid(unsafe_code)]`, loop-free integer/enum/fixed-array
//! state machine governing:
//! - Rollback monotonicity (Limine `default_entry` remains pinned to the confirmed
//!   generation during one-shot trial staging and aborts/rollbacks),
//! - Dynamic byte-level FAT32 ESP headroom (`free_bytes * 100 >= total_bytes * 30`
//!   alongside the `<= 3` generation cap, grounded in physical `j516s` 511 MiB ESP
//!   measurements),
//! - Safe garbage collection (never evicting the active confirmed generation, any
//!   pending trial generation, the currently mounted Snapper snapshot, or the active
//!   confirmed generation's Snapper snapshot),
//! - Command-line, Btrfs subvolume (`aurora-btrfs-v1`), protocol artifact (zero CTXR
//!   double storage), Stage 2 `m1n1/boot.bin.old` backup, and `fsck.vfat -a` (`0 | 1`)
//!   invariants.
//!
//! Extracted to Lean 4 via Charon + Aeneas (`--features aeneas`) into
//! `lean/Generated/BootPolicyCore.lean` and proved in `lean/Proofs/BootPolicyProofs.lean`.

/// Frozen manifest/state schema version (Gate 0C v1).
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of generation slots tracked on the ESP.
pub const MAX_GENERATIONS: usize = 3;

/// Minimum required free percentage on the FAT32 ESP (`>= 30%`).
pub const MIN_ESP_FREE_PCT: u64 = 30;

/// 1 TiB upper bound on ESP size guaranteeing `bytes * 100 <= u64::MAX` overflow-free.
pub const MAX_ESP_BYTES: u64 = 1_099_511_627_776;

/// Measured physical `j516s` (`Mac15,7`) FAT32 ESP capacity (~511 MiB).
pub const J516S_ESP_TOTAL_BYTES: u64 = 535_691_264;

/// Measured physical `j516s` fixed non-generation firmware baseline (~230 MiB:
/// `vendorfw` + `asahi` + `m1n1` + `EFI` + `ubootefi.var` + `limine.conf`).
pub const J516S_FIXED_BASELINE_BYTES: u64 = 241_172_480;

/// Measured physical `j516s` per-generation size (~58 MiB: `Image` + `initramfs.img` + `manifest.json`).
pub const J516S_GEN_BYTES: u64 = 60_817_408;

/// `fsck.vfat -a` exit code indicating no filesystem errors found.
pub const FSCK_EXIT_CLEAN: u32 = 0;

/// `fsck.vfat -a` exit code indicating recoverable errors (e.g. FAT dirty bit) were repaired.
pub const FSCK_EXIT_REPAIRED: u32 = 1;

/// Maximum `u64` value (literal constant for clean Charon/Aeneas extraction).
const U64_MAX_VAL: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;

/// Maximum `u32` value (literal constant for clean Charon/Aeneas extraction).
const U32_MAX_VAL: u32 = 0xFFFF_FFFFu32;

/// Lifecycle state of a generation slot on the ESP.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum GenState {
    Empty = 0,
    PendingTrial = 1,
    Confirmed = 2,
}

/// Boot protocol stored in a generation slot.
///
/// - `Linux`: raw `Image` + `initramfs.img` (zero `dtb_path`, zero duplicate UKI).
/// - `EfiUki`: CTXR M4+ single `linux.efi` UKI only (zero duplicate raw kernel/initrd).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum BootProtocol {
    Linux = 0,
    EfiUki = 1,
}

/// Btrfs root target preserving `aurora-btrfs-v1` (`root_subvolume=root`).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum RootTarget {
    NormalRwRoot = 0,
    SnapshotRoOverlay = 1,
}

/// Post-boot trial confirmation backend.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum ConfirmationBackend {
    HybridUbootvarAtomicRename = 0,
    AtomicRenameOnly = 1,
}

/// Policy rejection error codes (fail-closed).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum PolicyError {
    InvalidState = 1,
    InvalidSlot = 2,
    DtbPathForbidden = 3,
    MultiDiskProbeForbidden = 4,
    MissingRequiredCmdline = 5,
    SubvolContractBroken = 6,
    InsufficientEspHeadroom = 7,
    MaxGenerationsReached = 8,
    TrialAlreadyPending = 9,
    NoPendingTrial = 10,
    TrialGenMismatch = 11,
    FsckFailed = 12,
    Stage2BackupMissing = 13,
    NoSafeGcVictim = 14,
    GenerationIdNotMonotonic = 15,
    DuplicateArtifactOnCtxr = 16,
}

/// Static capacity and immutable firmware baseline of the FAT32 ESP.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct EspBudget {
    pub total_bytes: u64,
    pub fixed_baseline_bytes: u64,
}

/// Metadata and safety properties for a single ESP boot generation slot.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct GenerationSlot {
    pub occupied: bool,
    pub generation_id: u32,
    pub state: GenState,
    pub protocol: BootProtocol,
    pub root_target: RootTarget,
    pub snapper_id: u32,
    pub esp_bytes: u64,
    pub has_raw_kernel_and_initrd: bool,
    pub has_uki: bool,
    pub lockstep_valid: bool,
    pub has_dtb_path: bool,
    pub has_multi_disk_probe: bool,
    pub has_console_tty0: bool,
    pub has_plymouth_ignore_serial: bool,
    pub preserves_root_subvol_contract: bool,
}

/// Full ESP boot coordinator state modeled over the fixed 3-slot array.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct BootSystemState {
    pub schema_version: u32,
    pub slots: [GenerationSlot; 3],
    pub active_confirmed_gen: u32,
    pub pending_trial_gen: u32,
    pub mounted_snapper_id: u32,
    pub stage2_boot_bin_present: bool,
    pub stage2_boot_old_preserved: bool,
    pub backend: ConfirmationBackend,
    pub esp: EspBudget,
    pub next_generation_id: u32,
}

// ============================================================================
// Private Aeneas-Friendly Helpers
// ============================================================================

fn is_empty_state(s: GenState) -> bool {
    match s {
        GenState::Empty => true,
        GenState::PendingTrial => false,
        GenState::Confirmed => false,
    }
}

fn is_pending_state(s: GenState) -> bool {
    match s {
        GenState::Empty => false,
        GenState::PendingTrial => true,
        GenState::Confirmed => false,
    }
}

fn is_confirmed_state(s: GenState) -> bool {
    match s {
        GenState::Empty => false,
        GenState::PendingTrial => false,
        GenState::Confirmed => true,
    }
}

fn checked_add_u64(a: u64, b: u64) -> Option<u64> {
    if a <= U64_MAX_VAL - b {
        Some(a + b)
    } else {
        None
    }
}

fn saturating_add_u64(a: u64, b: u64) -> u64 {
    if a <= U64_MAX_VAL - b {
        a + b
    } else {
        U64_MAX_VAL
    }
}

fn get_slot(st: &BootSystemState, idx: usize) -> Option<GenerationSlot> {
    if idx == 0 {
        Some(st.slots[0])
    } else if idx == 1 {
        Some(st.slots[1])
    } else if idx == 2 {
        Some(st.slots[2])
    } else {
        None
    }
}

fn with_slot(st: BootSystemState, idx: usize, slot: GenerationSlot) -> BootSystemState {
    let s0 = if idx == 0 { slot } else { st.slots[0] };
    let s1 = if idx == 1 { slot } else { st.slots[1] };
    let s2 = if idx == 2 { slot } else { st.slots[2] };
    BootSystemState {
        schema_version: st.schema_version,
        slots: [s0, s1, s2],
        active_confirmed_gen: st.active_confirmed_gen,
        pending_trial_gen: st.pending_trial_gen,
        mounted_snapper_id: st.mounted_snapper_id,
        stage2_boot_bin_present: st.stage2_boot_bin_present,
        stage2_boot_old_preserved: st.stage2_boot_old_preserved,
        backend: st.backend,
        esp: st.esp,
        next_generation_id: st.next_generation_id,
    }
}

fn find_empty_slot(st: &BootSystemState) -> Option<usize> {
    if !st.slots[0].occupied {
        Some(0)
    } else if !st.slots[1].occupied {
        Some(1)
    } else if !st.slots[2].occupied {
        Some(2)
    } else {
        None
    }
}

fn slot_well_formed(
    slot: &GenerationSlot,
    pending_trial_gen: u32,
    next_generation_id: u32,
) -> bool {
    if !slot.occupied {
        slot.generation_id == 0 && is_empty_state(slot.state) && slot.esp_bytes == 0
    } else {
        let pending_ok = if is_pending_state(slot.state) {
            slot.generation_id == pending_trial_gen
        } else {
            true
        };
        slot.generation_id > 0
            && slot.generation_id < next_generation_id
            && !is_empty_state(slot.state)
            && slot.esp_bytes > 0
            && slot.esp_bytes <= MAX_ESP_BYTES
            && protocol_artifacts_valid(slot)
            && slot_cmdline_and_disk_valid(slot)
            && pending_ok
    }
}

fn fits_esp_with_extra(st: &BootSystemState, extra_bytes: u64) -> bool {
    let used = match esp_used_bytes(st) {
        Some(u) => u,
        None => return false,
    };
    let next_used = match checked_add_u64(used, extra_bytes) {
        Some(u) => u,
        None => return false,
    };
    esp_headroom_ok(st.esp.total_bytes, next_used)
}

fn validate_new_trial_slot(
    st: &BootSystemState,
    new_slot: &GenerationSlot,
) -> Result<(), PolicyError> {
    if !new_slot.occupied {
        return Err(PolicyError::InvalidSlot);
    }
    if new_slot.has_dtb_path {
        return Err(PolicyError::DtbPathForbidden);
    }
    if new_slot.has_multi_disk_probe {
        return Err(PolicyError::MultiDiskProbeForbidden);
    }
    if !new_slot.has_console_tty0 || !new_slot.has_plymouth_ignore_serial {
        return Err(PolicyError::MissingRequiredCmdline);
    }
    if !new_slot.preserves_root_subvol_contract {
        return Err(PolicyError::SubvolContractBroken);
    }
    let root_snap_ok = match new_slot.root_target {
        RootTarget::NormalRwRoot => true,
        RootTarget::SnapshotRoOverlay => new_slot.snapper_id > 0,
    };
    if !root_snap_ok {
        return Err(PolicyError::SubvolContractBroken);
    }
    if new_slot.has_raw_kernel_and_initrd && new_slot.has_uki {
        return Err(PolicyError::DuplicateArtifactOnCtxr);
    }
    if !protocol_artifacts_valid(new_slot) {
        return Err(PolicyError::InvalidSlot);
    }
    if !new_slot.lockstep_valid || new_slot.esp_bytes == 0 || new_slot.esp_bytes > MAX_ESP_BYTES {
        return Err(PolicyError::InvalidSlot);
    }
    if new_slot.generation_id == 0
        || new_slot.generation_id < st.next_generation_id
        || new_slot.generation_id == U32_MAX_VAL
    {
        return Err(PolicyError::GenerationIdNotMonotonic);
    }
    Ok(())
}

// ============================================================================
// Public Verified Policy API
// ============================================================================

/// Returns a canonical unoccupied `GenerationSlot`.
pub fn empty_slot() -> GenerationSlot {
    GenerationSlot {
        occupied: false,
        generation_id: 0,
        state: GenState::Empty,
        protocol: BootProtocol::Linux,
        root_target: RootTarget::NormalRwRoot,
        snapper_id: 0,
        esp_bytes: 0,
        has_raw_kernel_and_initrd: false,
        has_uki: false,
        lockstep_valid: false,
        has_dtb_path: false,
        has_multi_disk_probe: false,
        has_console_tty0: false,
        has_plymouth_ignore_serial: false,
        preserves_root_subvol_contract: false,
    }
}

/// Returns `true` iff `fsck.vfat -a` exit code indicates clean (`0`) or repaired (`1`).
/// Any exit code `>= 2` fails closed.
pub fn fsck_vfat_exit_ok(exit_code: u32) -> bool {
    exit_code == FSCK_EXIT_CLEAN || exit_code == FSCK_EXIT_REPAIRED
}

/// Validates single-representation protocol artifacts per slot:
/// - `Linux`: raw `Image` + `initramfs.img` only (never duplicate UKI).
/// - `EfiUki`: single `linux.efi` UKI only (never duplicate raw `Image` + `initramfs.img`).
pub fn protocol_artifacts_valid(slot: &GenerationSlot) -> bool {
    match slot.protocol {
        BootProtocol::Linux => slot.has_raw_kernel_and_initrd && !slot.has_uki,
        BootProtocol::EfiUki => slot.has_uki && !slot.has_raw_kernel_and_initrd,
    }
}

/// Validates kernel cmdline, disk probing, lockstep, and `aurora-btrfs-v1` subvolume invariants.
pub fn slot_cmdline_and_disk_valid(slot: &GenerationSlot) -> bool {
    let root_snap_ok = match slot.root_target {
        RootTarget::NormalRwRoot => true,
        RootTarget::SnapshotRoOverlay => slot.snapper_id > 0,
    };
    !slot.has_dtb_path
        && !slot.has_multi_disk_probe
        && slot.has_console_tty0
        && slot.has_plymouth_ignore_serial
        && slot.preserves_root_subvol_contract
        && slot.lockstep_valid
        && root_snap_ok
}

/// Returns the number of occupied generation slots (`0..=3`).
pub fn active_slot_count(st: &BootSystemState) -> u32 {
    let c0: u32 = if st.slots[0].occupied { 1 } else { 0 };
    let c1: u32 = if st.slots[1].occupied { 1 } else { 0 };
    let c2: u32 = if st.slots[2].occupied { 1 } else { 0 };
    c0 + c1 + c2
}

/// Saturating sum of `esp_bytes` across all occupied generation slots.
pub fn slots_esp_bytes(st: &BootSystemState) -> u64 {
    let b0 = if st.slots[0].occupied {
        st.slots[0].esp_bytes
    } else {
        0
    };
    let b1 = if st.slots[1].occupied {
        st.slots[1].esp_bytes
    } else {
        0
    };
    let b2 = if st.slots[2].occupied {
        st.slots[2].esp_bytes
    } else {
        0
    };
    saturating_add_u64(saturating_add_u64(b0, b1), b2)
}

/// Checked total bytes used on the ESP (`fixed_baseline_bytes` + occupied generation slots).
pub fn esp_used_bytes(st: &BootSystemState) -> Option<u64> {
    let b0 = if st.slots[0].occupied {
        st.slots[0].esp_bytes
    } else {
        0
    };
    let b1 = if st.slots[1].occupied {
        st.slots[1].esp_bytes
    } else {
        0
    };
    let b2 = if st.slots[2].occupied {
        st.slots[2].esp_bytes
    } else {
        0
    };
    let s0 = match checked_add_u64(st.esp.fixed_baseline_bytes, b0) {
        Some(v) => v,
        None => return None,
    };
    let s1 = match checked_add_u64(s0, b1) {
        Some(v) => v,
        None => return None,
    };
    checked_add_u64(s1, b2)
}

/// Returns `true` iff the ESP capacity is bounded (`0 < total_bytes <= MAX_ESP_BYTES`),
/// `used_bytes <= total_bytes`, and at least `MIN_ESP_FREE_PCT` (`30%`) remains free.
pub fn esp_headroom_ok(total_bytes: u64, used_bytes: u64) -> bool {
    if total_bytes == 0 || total_bytes > MAX_ESP_BYTES || used_bytes > total_bytes {
        return false;
    }
    let free_bytes = total_bytes - used_bytes;
    free_bytes * 100 >= total_bytes * MIN_ESP_FREE_PCT
}

/// Finds the slot index (`0..3`) holding an occupied generation with `generation_id == gen_id`.
pub fn find_slot_by_gen(st: &BootSystemState, gen_id: u32) -> Option<usize> {
    if gen_id == 0 {
        return None;
    }
    if st.slots[0].occupied && st.slots[0].generation_id == gen_id {
        Some(0)
    } else if st.slots[1].occupied && st.slots[1].generation_id == gen_id {
        Some(1)
    } else if st.slots[2].occupied && st.slots[2].generation_id == gen_id {
        Some(2)
    } else {
        None
    }
}

/// Returns `true` iff `st.active_confirmed_gen` refers to an occupied, valid `Confirmed` slot.
pub fn has_valid_confirmed_gen(st: &BootSystemState) -> bool {
    if st.active_confirmed_gen == 0 {
        return false;
    }
    let idx = match find_slot_by_gen(st, st.active_confirmed_gen) {
        Some(i) => i,
        None => return false,
    };
    let slot = match get_slot(st, idx) {
        Some(s) => s,
        None => return false,
    };
    slot.occupied
        && is_confirmed_state(slot.state)
        && slot.esp_bytes > 0
        && slot.esp_bytes <= MAX_ESP_BYTES
        && protocol_artifacts_valid(&slot)
        && slot_cmdline_and_disk_valid(&slot)
}

/// Full structural and safety invariant check for `BootSystemState`.
pub fn state_well_formed(st: &BootSystemState) -> bool {
    if st.schema_version != SCHEMA_VERSION {
        return false;
    }
    if !st.stage2_boot_bin_present || !st.stage2_boot_old_preserved {
        return false;
    }
    if st.esp.total_bytes == 0
        || st.esp.total_bytes > MAX_ESP_BYTES
        || st.esp.fixed_baseline_bytes > st.esp.total_bytes
    {
        return false;
    }
    let esp_ok = match esp_used_bytes(st) {
        Some(used) => esp_headroom_ok(st.esp.total_bytes, used),
        None => false,
    };
    if !esp_ok {
        return false;
    }
    if !slot_well_formed(&st.slots[0], st.pending_trial_gen, st.next_generation_id)
        || !slot_well_formed(&st.slots[1], st.pending_trial_gen, st.next_generation_id)
        || !slot_well_formed(&st.slots[2], st.pending_trial_gen, st.next_generation_id)
    {
        return false;
    }
    if st.slots[0].occupied
        && st.slots[1].occupied
        && st.slots[0].generation_id == st.slots[1].generation_id
    {
        return false;
    }
    if st.slots[0].occupied
        && st.slots[2].occupied
        && st.slots[0].generation_id == st.slots[2].generation_id
    {
        return false;
    }
    if st.slots[1].occupied
        && st.slots[2].occupied
        && st.slots[1].generation_id == st.slots[2].generation_id
    {
        return false;
    }
    if !has_valid_confirmed_gen(st) {
        return false;
    }
    if st.pending_trial_gen != 0 {
        if st.pending_trial_gen == st.active_confirmed_gen {
            return false;
        }
        let pidx = match find_slot_by_gen(st, st.pending_trial_gen) {
            Some(i) => i,
            None => return false,
        };
        let pslot = match get_slot(st, pidx) {
            Some(s) => s,
            None => return false,
        };
        if !is_pending_state(pslot.state) {
            return false;
        }
    }
    true
}

/// Returns `true` iff slot `idx` is safe to garbage-collect:
/// occupied, not `PendingTrial`, not `active_confirmed_gen`, not `pending_trial_gen`,
/// not the currently mounted Snapper snapshot, and not the active confirmed slot's Snapper snapshot.
pub fn is_slot_gc_eligible(st: &BootSystemState, idx: usize) -> bool {
    let slot = match get_slot(st, idx) {
        Some(s) => s,
        None => return false,
    };
    if !slot.occupied {
        return false;
    }
    if is_pending_state(slot.state) {
        return false;
    }
    if slot.generation_id == st.active_confirmed_gen {
        return false;
    }
    if st.pending_trial_gen != 0 && slot.generation_id == st.pending_trial_gen {
        return false;
    }
    if st.mounted_snapper_id != 0 && slot.snapper_id == st.mounted_snapper_id {
        return false;
    }
    let active_idx = match find_slot_by_gen(st, st.active_confirmed_gen) {
        Some(i) => i,
        None => return false,
    };
    let active_slot = match get_slot(st, active_idx) {
        Some(s) => s,
        None => return false,
    };
    if active_slot.snapper_id != 0 && slot.snapper_id == active_slot.snapper_id {
        return false;
    }
    true
}

/// Selects the oldest (`minimum generation_id`) safe GC victim among slots `0..3`.
pub fn select_gc_victim(st: &BootSystemState) -> Option<usize> {
    let e0 = is_slot_gc_eligible(st, 0);
    let e1 = is_slot_gc_eligible(st, 1);
    let e2 = is_slot_gc_eligible(st, 2);
    let g0 = st.slots[0].generation_id;
    let g1 = st.slots[1].generation_id;
    let g2 = st.slots[2].generation_id;

    if e0 && (!e1 || g0 <= g1) && (!e2 || g0 <= g2) {
        Some(0)
    } else if e1 && (!e2 || g1 <= g2) {
        Some(1)
    } else if e2 {
        Some(2)
    } else {
        None
    }
}

/// Prunes exactly one safe GC victim (the oldest eligible slot), preserving all safety invariants.
pub fn gc_prune_one(st: BootSystemState) -> Result<BootSystemState, PolicyError> {
    if !st.stage2_boot_bin_present || !st.stage2_boot_old_preserved {
        return Err(PolicyError::Stage2BackupMissing);
    }
    if !state_well_formed(&st) {
        return Err(PolicyError::InvalidState);
    }
    let victim = match select_gc_victim(&st) {
        Some(i) => i,
        None => return Err(PolicyError::NoSafeGcVictim),
    };
    Ok(with_slot(st, victim, empty_slot()))
}

/// Stages a new generation strictly as a one-shot `PendingTrial` without altering
/// `active_confirmed_gen` (Limine `default_entry`) or `stage2_boot_old_preserved`.
///
/// Runs at most one safe GC prune if needed for slot availability or dynamic `>= 30%`
/// ESP byte headroom, and fails closed if headroom or slot bounds cannot be satisfied.
pub fn stage_trial(
    st: BootSystemState,
    new_slot: GenerationSlot,
) -> Result<BootSystemState, PolicyError> {
    if !st.stage2_boot_bin_present || !st.stage2_boot_old_preserved {
        return Err(PolicyError::Stage2BackupMissing);
    }
    if !state_well_formed(&st) {
        return Err(PolicyError::InvalidState);
    }
    if st.pending_trial_gen != 0 {
        return Err(PolicyError::TrialAlreadyPending);
    }
    match validate_new_trial_slot(&st, &new_slot) {
        Ok(()) => {}
        Err(e) => return Err(e),
    }

    let has_free_slot = match find_empty_slot(&st) {
        Some(_) => true,
        None => false,
    };
    let fits_esp = fits_esp_with_extra(&st, new_slot.esp_bytes);

    let work_st = if !has_free_slot || !fits_esp {
        match gc_prune_one(st) {
            Ok(pruned) => pruned,
            Err(_) => {
                if !has_free_slot {
                    return Err(PolicyError::MaxGenerationsReached);
                } else {
                    return Err(PolicyError::InsufficientEspHeadroom);
                }
            }
        }
    } else {
        st
    };

    let target_idx = match find_empty_slot(&work_st) {
        Some(i) => i,
        None => return Err(PolicyError::MaxGenerationsReached),
    };

    if !fits_esp_with_extra(&work_st, new_slot.esp_bytes) {
        return Err(PolicyError::InsufficientEspHeadroom);
    }

    let staged_slot = GenerationSlot {
        occupied: true,
        generation_id: new_slot.generation_id,
        state: GenState::PendingTrial,
        protocol: new_slot.protocol,
        root_target: new_slot.root_target,
        snapper_id: new_slot.snapper_id,
        esp_bytes: new_slot.esp_bytes,
        has_raw_kernel_and_initrd: new_slot.has_raw_kernel_and_initrd,
        has_uki: new_slot.has_uki,
        lockstep_valid: new_slot.lockstep_valid,
        has_dtb_path: new_slot.has_dtb_path,
        has_multi_disk_probe: new_slot.has_multi_disk_probe,
        has_console_tty0: new_slot.has_console_tty0,
        has_plymouth_ignore_serial: new_slot.has_plymouth_ignore_serial,
        preserves_root_subvol_contract: new_slot.preserves_root_subvol_contract,
    };

    let placed = with_slot(work_st, target_idx, staged_slot);
    let next_gen_id = new_slot.generation_id + 1;

    Ok(BootSystemState {
        schema_version: placed.schema_version,
        slots: placed.slots,
        active_confirmed_gen: placed.active_confirmed_gen,
        pending_trial_gen: new_slot.generation_id,
        mounted_snapper_id: placed.mounted_snapper_id,
        stage2_boot_bin_present: placed.stage2_boot_bin_present,
        stage2_boot_old_preserved: placed.stage2_boot_old_preserved,
        backend: placed.backend,
        esp: placed.esp,
        next_generation_id: next_gen_id,
    })
}

/// Promotes the booted `pending_trial_gen` to `Confirmed` + `active_confirmed_gen`
/// strictly after verifying `fsck.vfat -a` exit code (`0 | 1`) and generation ID match.
/// Keeps the previously confirmed generation slot intact as fallback.
pub fn confirm_trial(
    st: BootSystemState,
    booted_gen_id: u32,
    fsck_code: u32,
) -> Result<BootSystemState, PolicyError> {
    if !st.stage2_boot_bin_present || !st.stage2_boot_old_preserved {
        return Err(PolicyError::Stage2BackupMissing);
    }
    if !state_well_formed(&st) {
        return Err(PolicyError::InvalidState);
    }
    if !fsck_vfat_exit_ok(fsck_code) {
        return Err(PolicyError::FsckFailed);
    }
    if st.pending_trial_gen == 0 {
        return Err(PolicyError::NoPendingTrial);
    }
    if booted_gen_id != st.pending_trial_gen {
        return Err(PolicyError::TrialGenMismatch);
    }
    let pidx = match find_slot_by_gen(&st, booted_gen_id) {
        Some(i) => i,
        None => return Err(PolicyError::InvalidState),
    };
    let pslot = match get_slot(&st, pidx) {
        Some(s) => s,
        None => return Err(PolicyError::InvalidState),
    };
    if !is_pending_state(pslot.state) {
        return Err(PolicyError::InvalidState);
    }

    let confirmed_slot = GenerationSlot {
        occupied: pslot.occupied,
        generation_id: pslot.generation_id,
        state: GenState::Confirmed,
        protocol: pslot.protocol,
        root_target: pslot.root_target,
        snapper_id: pslot.snapper_id,
        esp_bytes: pslot.esp_bytes,
        has_raw_kernel_and_initrd: pslot.has_raw_kernel_and_initrd,
        has_uki: pslot.has_uki,
        lockstep_valid: pslot.lockstep_valid,
        has_dtb_path: pslot.has_dtb_path,
        has_multi_disk_probe: pslot.has_multi_disk_probe,
        has_console_tty0: pslot.has_console_tty0,
        has_plymouth_ignore_serial: pslot.has_plymouth_ignore_serial,
        preserves_root_subvol_contract: pslot.preserves_root_subvol_contract,
    };

    let updated = with_slot(st, pidx, confirmed_slot);
    Ok(BootSystemState {
        schema_version: updated.schema_version,
        slots: updated.slots,
        active_confirmed_gen: booted_gen_id,
        pending_trial_gen: 0,
        mounted_snapper_id: updated.mounted_snapper_id,
        stage2_boot_bin_present: updated.stage2_boot_bin_present,
        stage2_boot_old_preserved: updated.stage2_boot_old_preserved,
        backend: updated.backend,
        esp: updated.esp,
        next_generation_id: updated.next_generation_id,
    })
}

/// Removes an unconfirmed / broken `pending_trial_gen` slot, clears `pending_trial_gen = 0`,
/// and leaves `active_confirmed_gen` and `stage2_boot_old_preserved` intact.
pub fn abort_or_rollback_trial(st: BootSystemState) -> Result<BootSystemState, PolicyError> {
    if !st.stage2_boot_bin_present || !st.stage2_boot_old_preserved {
        return Err(PolicyError::Stage2BackupMissing);
    }
    if !state_well_formed(&st) {
        return Err(PolicyError::InvalidState);
    }
    if st.pending_trial_gen == 0 {
        return Err(PolicyError::NoPendingTrial);
    }
    let pidx = match find_slot_by_gen(&st, st.pending_trial_gen) {
        Some(i) => i,
        None => return Err(PolicyError::InvalidState),
    };
    let cleared = with_slot(st, pidx, empty_slot());
    Ok(BootSystemState {
        schema_version: cleared.schema_version,
        slots: cleared.slots,
        active_confirmed_gen: cleared.active_confirmed_gen,
        pending_trial_gen: 0,
        mounted_snapper_id: cleared.mounted_snapper_id,
        stage2_boot_bin_present: cleared.stage2_boot_bin_present,
        stage2_boot_old_preserved: cleared.stage2_boot_old_preserved,
        backend: cleared.backend,
        esp: cleared.esp,
        next_generation_id: cleared.next_generation_id,
    })
}

/// Returns the generation ID that Limine `default_entry` MUST point to.
/// ALWAYS returns `st.active_confirmed_gen`, NEVER the unconfirmed `pending_trial_gen`.
pub fn limine_default_gen(st: &BootSystemState) -> u32 {
    st.active_confirmed_gen
}

// ============================================================================
// Unit & Property Tests (gated out during Charon/Aeneas extraction)
// ============================================================================

#[cfg(all(test, not(feature = "aeneas")))]
mod tests {
    extern crate std;

    use super::*;

    fn linux_slot(gen_id: u32, state: GenState, snapper_id: u32, esp_bytes: u64) -> GenerationSlot {
        GenerationSlot {
            occupied: true,
            generation_id: gen_id,
            state,
            protocol: BootProtocol::Linux,
            root_target: RootTarget::SnapshotRoOverlay,
            snapper_id,
            esp_bytes,
            has_raw_kernel_and_initrd: true,
            has_uki: false,
            lockstep_valid: true,
            has_dtb_path: false,
            has_multi_disk_probe: false,
            has_console_tty0: true,
            has_plymouth_ignore_serial: true,
            preserves_root_subvol_contract: true,
        }
    }

    fn uki_slot(gen_id: u32, state: GenState, snapper_id: u32, esp_bytes: u64) -> GenerationSlot {
        GenerationSlot {
            occupied: true,
            generation_id: gen_id,
            state,
            protocol: BootProtocol::EfiUki,
            root_target: RootTarget::NormalRwRoot,
            snapper_id,
            esp_bytes,
            has_raw_kernel_and_initrd: false,
            has_uki: true,
            lockstep_valid: true,
            has_dtb_path: false,
            has_multi_disk_probe: false,
            has_console_tty0: true,
            has_plymouth_ignore_serial: true,
            preserves_root_subvol_contract: true,
        }
    }

    fn j516s_initial_state() -> BootSystemState {
        BootSystemState {
            schema_version: SCHEMA_VERSION,
            slots: [
                linux_slot(1, GenState::Confirmed, 1, J516S_GEN_BYTES),
                empty_slot(),
                empty_slot(),
            ],
            active_confirmed_gen: 1,
            pending_trial_gen: 0,
            mounted_snapper_id: 1,
            stage2_boot_bin_present: true,
            stage2_boot_old_preserved: true,
            backend: ConfirmationBackend::HybridUbootvarAtomicRename,
            esp: EspBudget {
                total_bytes: J516S_ESP_TOTAL_BYTES,
                fixed_baseline_bytes: J516S_FIXED_BASELINE_BYTES,
            },
            next_generation_id: 2,
        }
    }

    #[test]
    fn j516s_511mib_two_slots_pass_three_slots_rejected_without_victim() {
        // Physical j516s 511 MiB ESP: 230 MiB baseline + 58 MiB/gen.
        let used_2 = J516S_FIXED_BASELINE_BYTES + 2 * J516S_GEN_BYTES;
        let used_3 = J516S_FIXED_BASELINE_BYTES + 3 * J516S_GEN_BYTES;
        assert!(esp_headroom_ok(J516S_ESP_TOTAL_BYTES, used_2));
        assert!(!esp_headroom_ok(J516S_ESP_TOTAL_BYTES, used_3));

        let st1 = j516s_initial_state();
        assert!(state_well_formed(&st1));
        assert_eq!(active_slot_count(&st1), 1);

        // Stage G2 -> fits cleanly (2 slots = 32.3% free >= 30%).
        let g2 = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        let st2 = stage_trial(st1, g2).expect("2nd generation must fit on j516s 511 MiB ESP");
        assert!(state_well_formed(&st2));
        assert_eq!(active_slot_count(&st2), 2);
        assert_eq!(limine_default_gen(&st2), 1);
        assert_eq!(st2.pending_trial_gen, 2);

        // Confirm G2 (fsck exit 1 = dirty bit repaired).
        let mut st2_conf = confirm_trial(st2, 2, FSCK_EXIT_REPAIRED).expect("confirm G2");
        assert!(state_well_formed(&st2_conf));
        assert_eq!(limine_default_gen(&st2_conf), 2);
        assert_eq!(st2_conf.pending_trial_gen, 0);

        // Protect G1 by keeping mounted_snapper_id = 1 -> neither G1 nor G2 can be GC'd.
        st2_conf.mounted_snapper_id = 1;
        let g3 = linux_slot(3, GenState::PendingTrial, 3, J516S_GEN_BYTES);
        assert_eq!(
            stage_trial(st2_conf, g3),
            Err(PolicyError::InsufficientEspHeadroom)
        );

        // Once booted into G2 (mounted_snapper_id = 2), G1 becomes safe GC victim,
        // so staging G3 safely prunes G1 and succeeds within 2-slot 511 MiB budget!
        st2_conf.mounted_snapper_id = 2;
        let st3 = stage_trial(st2_conf, g3).expect("staging G3 must safely GC G1 on j516s");
        assert!(state_well_formed(&st3));
        assert_eq!(active_slot_count(&st3), 2);
        assert_eq!(find_slot_by_gen(&st3, 1), None);
        assert!(find_slot_by_gen(&st3, 2).is_some());
        assert!(find_slot_by_gen(&st3, 3).is_some());
        assert_eq!(limine_default_gen(&st3), 2);
    }

    #[test]
    fn esp_640mib_three_slots_pass() {
        let esp_640_mib: u64 = 640 * 1024 * 1024;
        let used_3 = J516S_FIXED_BASELINE_BYTES + 3 * J516S_GEN_BYTES;
        assert!(esp_headroom_ok(esp_640_mib, used_3));

        let mut st = j516s_initial_state();
        st.esp.total_bytes = esp_640_mib;

        let st = stage_trial(st, linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES))
            .expect("stage G2");
        let mut st = confirm_trial(st, 2, FSCK_EXIT_CLEAN).expect("confirm G2");
        // Keep G1 mounted so GC cannot prune it; 640 MiB ESP must fit all 3 slots without GC.
        st.mounted_snapper_id = 1;

        let st = stage_trial(st, linux_slot(3, GenState::PendingTrial, 3, J516S_GEN_BYTES))
            .expect("3rd slot must fit on 640 MiB ESP");
        assert!(state_well_formed(&st));
        assert_eq!(active_slot_count(&st), 3);
        assert_eq!(limine_default_gen(&st), 2);
        assert_eq!(st.pending_trial_gen, 3);
    }

    #[test]
    fn fsck_vfat_exit_codes() {
        assert!(fsck_vfat_exit_ok(0));
        assert!(fsck_vfat_exit_ok(1));
        assert!(!fsck_vfat_exit_ok(2));
        assert!(!fsck_vfat_exit_ok(4));
        assert!(!fsck_vfat_exit_ok(8));
        assert!(!fsck_vfat_exit_ok(u32::MAX));

        let st = stage_trial(
            j516s_initial_state(),
            linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES),
        )
        .unwrap();

        assert_eq!(confirm_trial(st, 2, 2), Err(PolicyError::FsckFailed));
        assert_eq!(confirm_trial(st, 2, 4), Err(PolicyError::FsckFailed));
        assert!(confirm_trial(st, 2, 0).is_ok());
        assert!(confirm_trial(st, 2, 1).is_ok());
    }

    #[test]
    fn ctxr_double_storage_and_protocol_validation() {
        let mut bad_both = uki_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        bad_both.has_raw_kernel_and_initrd = true;
        bad_both.has_uki = true;
        assert!(!protocol_artifacts_valid(&bad_both));
        assert_eq!(
            stage_trial(j516s_initial_state(), bad_both),
            Err(PolicyError::DuplicateArtifactOnCtxr)
        );

        let mut bad_none = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        bad_none.has_raw_kernel_and_initrd = false;
        assert!(!protocol_artifacts_valid(&bad_none));
        assert_eq!(
            stage_trial(j516s_initial_state(), bad_none),
            Err(PolicyError::InvalidSlot)
        );

        let good_uki = uki_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        assert!(protocol_artifacts_valid(&good_uki));
        let staged = stage_trial(j516s_initial_state(), good_uki).expect("valid CTXR UKI");
        assert!(state_well_formed(&staged));
    }

    #[test]
    fn cmdline_disk_and_stage2_invariants_enforced() {
        let st = j516s_initial_state();

        let mut dtb = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        dtb.has_dtb_path = true;
        assert!(!slot_cmdline_and_disk_valid(&dtb));
        assert_eq!(stage_trial(st, dtb), Err(PolicyError::DtbPathForbidden));

        let mut probe = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        probe.has_multi_disk_probe = true;
        assert_eq!(
            stage_trial(st, probe),
            Err(PolicyError::MultiDiskProbeForbidden)
        );

        let mut no_tty0 = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        no_tty0.has_console_tty0 = false;
        assert_eq!(
            stage_trial(st, no_tty0),
            Err(PolicyError::MissingRequiredCmdline)
        );

        let mut no_plymouth = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        no_plymouth.has_plymouth_ignore_serial = false;
        assert_eq!(
            stage_trial(st, no_plymouth),
            Err(PolicyError::MissingRequiredCmdline)
        );

        let mut bad_subvol = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        bad_subvol.preserves_root_subvol_contract = false;
        assert_eq!(
            stage_trial(st, bad_subvol),
            Err(PolicyError::SubvolContractBroken)
        );

        let mut zero_snap_ro = linux_slot(2, GenState::PendingTrial, 0, J516S_GEN_BYTES);
        zero_snap_ro.root_target = RootTarget::SnapshotRoOverlay;
        assert_eq!(
            stage_trial(st, zero_snap_ro),
            Err(PolicyError::SubvolContractBroken)
        );

        let mut missing_s2 = st;
        missing_s2.stage2_boot_old_preserved = false;
        assert!(!state_well_formed(&missing_s2));
        assert_eq!(
            stage_trial(
                missing_s2,
                linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES)
            ),
            Err(PolicyError::Stage2BackupMissing)
        );
    }

    #[test]
    fn rollback_and_abort_preserve_confirmed_default_and_stage2() {
        let st1 = j516s_initial_state();
        let g2 = linux_slot(2, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        let st2 = stage_trial(st1, g2).expect("stage G2");

        // Even while G2 is pending trial, Limine default MUST stay pinned to G1!
        assert_eq!(limine_default_gen(&st2), 1);
        assert_eq!(st2.pending_trial_gen, 2);

        // Cannot stage a second trial while G2 is pending.
        let g3 = linux_slot(3, GenState::PendingTrial, 3, J516S_GEN_BYTES);
        assert_eq!(stage_trial(st2, g3), Err(PolicyError::TrialAlreadyPending));

        // Wrong generation ID cannot confirm G2.
        assert_eq!(
            confirm_trial(st2, 1, FSCK_EXIT_CLEAN),
            Err(PolicyError::TrialGenMismatch)
        );

        // Abort/rollback removes G2 cleanly and keeps G1 + Stage 2 backup intact.
        let st_rb = abort_or_rollback_trial(st2).expect("rollback G2");
        assert!(state_well_formed(&st_rb));
        assert_eq!(limine_default_gen(&st_rb), 1);
        assert_eq!(st_rb.pending_trial_gen, 0);
        assert_eq!(find_slot_by_gen(&st_rb, 2), None);
        assert!(find_slot_by_gen(&st_rb, 1).is_some());
        assert!(st_rb.stage2_boot_old_preserved);

        // Generation IDs remain monotonic even after rollback (cannot reuse gen_id 2).
        assert_eq!(
            stage_trial(st_rb, g2),
            Err(PolicyError::GenerationIdNotMonotonic)
        );
        // Gen 3 succeeds cleanly.
        let st3 = stage_trial(st_rb, g3).expect("stage G3 after G2 rollback");
        assert!(state_well_formed(&st3));
        assert_eq!(limine_default_gen(&st3), 1);
        assert_eq!(st3.pending_trial_gen, 3);
    }

    #[test]
    fn gc_protects_confirmed_mounted_trial_and_picks_oldest() {
        let esp_640_mib: u64 = 640 * 1024 * 1024;
        // 3 slots: G1 (Confirmed, snap 10), G5 (Confirmed, snap 50, active), G3 (Confirmed, snap 30)
        let mut st = BootSystemState {
            schema_version: SCHEMA_VERSION,
            slots: [
                linux_slot(3, GenState::Confirmed, 30, J516S_GEN_BYTES),
                linux_slot(5, GenState::Confirmed, 50, J516S_GEN_BYTES),
                linux_slot(1, GenState::Confirmed, 10, J516S_GEN_BYTES),
            ],
            active_confirmed_gen: 5,
            pending_trial_gen: 0,
            mounted_snapper_id: 50,
            stage2_boot_bin_present: true,
            stage2_boot_old_preserved: true,
            backend: ConfirmationBackend::HybridUbootvarAtomicRename,
            esp: EspBudget {
                total_bytes: esp_640_mib,
                fixed_baseline_bytes: J516S_FIXED_BASELINE_BYTES,
            },
            next_generation_id: 6,
        };
        assert!(state_well_formed(&st));

        // Slot 1 (active_confirmed_gen=5) is NOT eligible; slots 0 and 2 are eligible;
        // slot 2 has generation_id=1 < 3 so MUST be selected as oldest victim.
        assert!(!is_slot_gc_eligible(&st, 1));
        assert!(is_slot_gc_eligible(&st, 0));
        assert!(is_slot_gc_eligible(&st, 2));
        assert_eq!(select_gc_victim(&st), Some(2));

        // If mounted_snapper_id == 10, slot 2 is protected -> slot 0 becomes the victim.
        st.mounted_snapper_id = 10;
        assert!(!is_slot_gc_eligible(&st, 2));
        assert_eq!(select_gc_victim(&st), Some(0));

        // If slot 0 shares active confirmed's snapper_id (50), NO victim is eligible.
        st.slots[0].snapper_id = 50;
        assert!(!is_slot_gc_eligible(&st, 0));
        assert_eq!(select_gc_victim(&st), None);
        assert_eq!(gc_prune_one(st), Err(PolicyError::NoSafeGcVictim));

        // Pending trial slot is also never GC-eligible.
        st.slots[0].snapper_id = 30;
        st.slots[0].state = GenState::PendingTrial;
        st.pending_trial_gen = 3;
        assert!(state_well_formed(&st));
        assert!(!is_slot_gc_eligible(&st, 0));
        assert_eq!(select_gc_victim(&st), None);
    }

    #[test]
    fn property_exhaustive_short_lifecycle_preserves_invariants() {
        let esp_640_mib: u64 = 640 * 1024 * 1024;
        for &total_esp in &[J516S_ESP_TOTAL_BYTES, esp_640_mib] {
            let mut st = j516s_initial_state();
            st.esp.total_bytes = total_esp;

            for step in 2u32..=12u32 {
                assert!(state_well_formed(&st));
                let prev_confirmed = st.active_confirmed_gen;
                assert_eq!(limine_default_gen(&st), prev_confirmed);

                // Make older non-confirmed snapshots unmounted so GC can progress.
                let active_idx = find_slot_by_gen(&st, prev_confirmed).unwrap();
                st.mounted_snapper_id = st.slots[active_idx].snapper_id;

                let candidate = if step % 3 == 0 {
                    uki_slot(step, GenState::PendingTrial, step, J516S_GEN_BYTES)
                } else {
                    linux_slot(step, GenState::PendingTrial, step, J516S_GEN_BYTES)
                };

                let staged = stage_trial(st, candidate).expect("stage must succeed");
                assert!(state_well_formed(&staged));
                assert_eq!(limine_default_gen(&staged), prev_confirmed);
                assert_eq!(staged.pending_trial_gen, step);
                assert!(staged.stage2_boot_old_preserved);
                let used = esp_used_bytes(&staged).unwrap();
                assert!(esp_headroom_ok(staged.esp.total_bytes, used));
                assert!(active_slot_count(&staged) <= MAX_GENERATIONS as u32);

                if step % 2 == 0 {
                    // Confirm trial
                    let fsck = if step % 4 == 0 {
                        FSCK_EXIT_CLEAN
                    } else {
                        FSCK_EXIT_REPAIRED
                    };
                    st = confirm_trial(staged, step, fsck).expect("confirm must succeed");
                    assert!(state_well_formed(&st));
                    assert_eq!(limine_default_gen(&st), step);
                    assert_eq!(st.pending_trial_gen, 0);
                    // Previous confirmed gen still present as fallback!
                    assert!(find_slot_by_gen(&st, prev_confirmed).is_some());
                } else {
                    // Rollback broken trial
                    st = abort_or_rollback_trial(staged).expect("rollback must succeed");
                    assert!(state_well_formed(&st));
                    assert_eq!(limine_default_gen(&st), prev_confirmed);
                    assert_eq!(st.pending_trial_gen, 0);
                    assert_eq!(find_slot_by_gen(&st, step), None);
                }
            }
        }
    }

    #[test]
    fn esp_headroom_overflow_and_boundary_guards() {
        // Zero total and > MAX_ESP_BYTES must fail closed without overflow.
        assert!(!esp_headroom_ok(0, 0));
        assert!(!esp_headroom_ok(MAX_ESP_BYTES + 1, 0));
        assert!(!esp_headroom_ok(J516S_ESP_TOTAL_BYTES, J516S_ESP_TOTAL_BYTES + 1));

        // Exact 30% free boundary on 1000 bytes: used=700 -> free=300 (30%) OK, used=701 -> FAIL.
        assert!(esp_headroom_ok(1000, 700));
        assert!(!esp_headroom_ok(1000, 701));

        // 1 TiB upper bound with 70% used must not overflow u64.
        let used_70_pct = (MAX_ESP_BYTES / 10) * 7;
        assert!(esp_headroom_ok(MAX_ESP_BYTES, used_70_pct));

        // Saturating slots_esp_bytes vs checked esp_used_bytes on extreme values.
        let mut st = j516s_initial_state();
        st.slots[0].esp_bytes = u64::MAX - 10;
        st.slots[1] = linux_slot(2, GenState::Confirmed, 2, 100);
        assert_eq!(slots_esp_bytes(&st), u64::MAX);
        assert_eq!(esp_used_bytes(&st), None);
        assert!(!state_well_formed(&st));
    }

    #[test]
    fn stage_trial_forces_pending_state_and_rejects_edge_errors() {
        let st = j516s_initial_state();

        // Attempting to smuggle GenState::Confirmed via stage_trial MUST still stage PendingTrial.
        let smuggled = linux_slot(2, GenState::Confirmed, 2, J516S_GEN_BYTES);
        let staged = stage_trial(st, smuggled).expect("stage forces PendingTrial");
        assert_eq!(staged.active_confirmed_gen, 1);
        assert_eq!(staged.pending_trial_gen, 2);
        let idx2 = find_slot_by_gen(&staged, 2).unwrap();
        assert_eq!(staged.slots[idx2].state, GenState::PendingTrial);
        assert!(state_well_formed(&staged));

        // u32::MAX generation_id rejected (prevents next_generation_id overflow).
        let max_gen = linux_slot(u32::MAX, GenState::PendingTrial, 2, J516S_GEN_BYTES);
        assert_eq!(
            stage_trial(st, max_gen),
            Err(PolicyError::GenerationIdNotMonotonic)
        );

        // No pending trial errors.
        assert_eq!(
            confirm_trial(st, 1, FSCK_EXIT_CLEAN),
            Err(PolicyError::NoPendingTrial)
        );
        assert_eq!(
            abort_or_rollback_trial(st),
            Err(PolicyError::NoPendingTrial)
        );

        // Missing Stage 2 backup fails closed on gc_prune_one, confirm_trial, abort_or_rollback_trial.
        let mut no_s2 = staged;
        no_s2.stage2_boot_old_preserved = false;
        assert_eq!(
            confirm_trial(no_s2, 2, FSCK_EXIT_CLEAN),
            Err(PolicyError::Stage2BackupMissing)
        );
        assert_eq!(
            abort_or_rollback_trial(no_s2),
            Err(PolicyError::Stage2BackupMissing)
        );
        assert_eq!(gc_prune_one(no_s2), Err(PolicyError::Stage2BackupMissing));
    }
}
