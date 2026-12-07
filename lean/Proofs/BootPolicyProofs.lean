import Aeneas
import Generated.BootPolicyCore

/-!
# Proofs.BootPolicyProofs — Formal Verification of `boot-policy-core`

Mechanically proves the Gate 0C / Phase 0 safety invariants directly over the
Charon + Aeneas extracted `#![no_std]` Rust state machine in
`Generated.BootPolicyCore` (`boot_policy_core.*`) using Aeneas's total
weakest-precondition (`m ⦃ P ⦄`) calculus (simultaneously proving panic-freedom,
overflow-freedom, and termination alongside functional correctness):

1. **Rollback Monotonicity (`rollback_monotonicity`)**:
   - `stage_trial_preserves_confirmed_default`: staging a new generation leaves
     Limine `default_entry` (`active_confirmed_gen`) unchanged, preserves
     `state_well_formed` and `stage2_boot_old_preserved`, and strictly advances
     `next_generation_id`.
   - `abort_trial_preserves_confirmed`: aborting/rolling back removes the broken
     pending trial, clears `pending_trial_gen = 0`, and keeps `active_confirmed_gen`,
     `state_well_formed`, and `stage2_boot_old_preserved` intact.
   - `confirm_trial_preserves_well_formed`: promoting a booted trial requires
     `fsck.vfat -a` exit code `0 | 1`, exact generation match, preserves
     `state_well_formed` and `stage2_boot_old_preserved`, and keeps the previous
     confirmed generation intact as fallback.
2. **Dynamic ESP Quota Boundedness (`esp_quota_bounded`)**:
   - Enforces `active_slot_count ≤ 3` and dynamic byte-level headroom
     `(total_bytes - used_bytes) * 100 ≥ total_bytes * 30` overflow-free, plus
     concrete physical `j516s` (`511 MiB`) and `640 MiB` witnesses
     (`j516s_511mib_two_slots_ok`, `j516s_511mib_three_slots_rejected`,
     `esp_640mib_three_slots_ok`).
3. **GC Safety (`gc_safety`)**:
   - Never evicts `active_confirmed_gen`, `pending_trial_gen`, any `PendingTrial`
     slot, the mounted Snapper snapshot, or the active confirmed slot's Snapper
     snapshot; always selects the oldest (`minimum generation_id`) eligible victim;
     and preserves `state_well_formed` while strictly reducing ESP usage.
4. **Cmdline, Disk, Protocol, Stage 2 & `fsck.vfat` Invariants
   (`cmdline_and_disk_invariants`, `fsck_vfat_exit_ok_iff`)**:
   - Zero `dtb_path`, zero multi-disk probing, required `console=tty0` +
     `plymouth.ignore-serial-consoles`, `aurora-btrfs-v1` subvolume contract,
     lockstep kernel/initramfs validity, zero CTXR double storage, Stage 2
     `m1n1/boot.bin.old` preservation, and exact `fsck.vfat` `0 | 1` acceptance.

Zero `sorryAx`, zero `Lean.ofReduceBool`, standard axioms only
(`⊆ {propext, Classical.choice, Quot.sound}`).
-/

namespace Proofs.BootPolicyProofs

open Aeneas Aeneas.Std Result WP
open boot_policy_core

set_option maxHeartbeats 800000

-- ============================================================================
-- 1. Pure Mathematical Specification Predicates & Fixed 3-Slot Indexing
-- ============================================================================

private theorem slots_len_eq (st : BootSystemState) : st.slots.val.length = 3 :=
  st.slots.property.trans (by decide)

/-- Slot 0 projection from the fixed 3-slot array. -/
def slot0 (st : BootSystemState) : GenerationSlot :=
  st.slots.val[0]'(by have := slots_len_eq st; omega)

/-- Slot 1 projection from the fixed 3-slot array. -/
def slot1 (st : BootSystemState) : GenerationSlot :=
  st.slots.val[1]'(by have := slots_len_eq st; omega)

/-- Slot 2 projection from the fixed 3-slot array. -/
def slot2 (st : BootSystemState) : GenerationSlot :=
  st.slots.val[2]'(by have := slots_len_eq st; omega)

/-- Slot projection by `Std.Usize` index (`0`, `1`, `2`; defaults to `slot2` out of range). -/
def slotAt (st : BootSystemState) (idx : Std.Usize) : GenerationSlot :=
  if idx = 0#usize then slot0 st
  else if idx = 1#usize then slot1 st
  else slot2 st

/-- Valid slot index predicate (`0`, `1`, or `2`). -/
def ValidSlotIdx (idx : Std.Usize) : Prop :=
  idx = 0#usize ∨ idx = 1#usize ∨ idx = 2#usize

/-- Canonical empty `GenerationSlot` value matching `boot_policy_core.empty_slot`. -/
def emptySlotVal : GenerationSlot :=
  { occupied := false
    generation_id := 0#u32
    state := GenState.Empty
    protocol := BootProtocol.Linux
    root_target := RootTarget.NormalRwRoot
    snapper_id := 0#u32
    esp_bytes := 0#u64
    has_raw_kernel_and_initrd := false
    has_uki := false
    lockstep_valid := false
    has_dtb_path := false
    has_multi_disk_probe := false
    has_console_tty0 := false
    has_plymouth_ignore_serial := false
    preserves_root_subvol_contract := false }

/-- Exact ESP bytes consumed by a single slot (`0` if unoccupied). -/
def slotBytes (s : GenerationSlot) : Nat :=
  if s.occupied then s.esp_bytes.val else 0

/-- Exact mathematical ESP usage (baseline + 3 slots) as an unbounded `Nat`. -/
def rawEspUsed (st : BootSystemState) : Nat :=
  st.esp.fixed_baseline_bytes.val + slotBytes (slot0 st) + slotBytes (slot1 st) + slotBytes (slot2 st)

/-- Single-representation protocol artifact invariant (prevents CTXR double storage). -/
def ProtocolArtifactsOk (s : GenerationSlot) : Prop :=
  match s.protocol with
  | BootProtocol.Linux => s.has_raw_kernel_and_initrd = true ∧ s.has_uki = false
  | BootProtocol.EfiUki => s.has_uki = true ∧ s.has_raw_kernel_and_initrd = false

/-- Command-line, disk, lockstep, and `aurora-btrfs-v1` subvolume invariant for a slot. -/
def SlotCmdlineDiskOk (s : GenerationSlot) : Prop :=
  s.has_dtb_path = false ∧
  s.has_multi_disk_probe = false ∧
  s.has_console_tty0 = true ∧
  s.has_plymouth_ignore_serial = true ∧
  s.preserves_root_subvol_contract = true ∧
  s.lockstep_valid = true ∧
  (s.root_target = RootTarget.SnapshotRoOverlay → 0 < s.snapper_id.val)

/-- Dynamic byte-level ESP headroom invariant (`0 < total ≤ 1 TiB`, `used ≤ total`, `>= 30%` free). -/
def EspHeadroomOk (total used : Nat) : Prop :=
  0 < total ∧
  total ≤ MAX_ESP_BYTES.val ∧
  used ≤ total ∧
  (total - used) * 100 ≥ total * MIN_ESP_FREE_PCT.val

/-- Per-slot well-formedness predicate matching `boot_policy_core.slot_well_formed`. -/
def SlotWF (s : GenerationSlot) (pending_gen next_gen : Std.U32) : Prop :=
  if s.occupied = true then
    0 < s.generation_id.val ∧
    s.generation_id.val < next_gen.val ∧
    s.state ≠ GenState.Empty ∧
    0 < s.esp_bytes.val ∧
    s.esp_bytes.val ≤ MAX_ESP_BYTES.val ∧
    ProtocolArtifactsOk s ∧
    SlotCmdlineDiskOk s ∧
    (s.state = GenState.PendingTrial → s.generation_id = pending_gen)
  else
    s.generation_id = 0#u32 ∧ s.state = GenState.Empty ∧ s.esp_bytes = 0#u64

/-- Pairwise distinct `generation_id`s across all occupied slots. -/
def SlotsDistinctIds (st : BootSystemState) : Prop :=
  ((slot0 st).occupied = true → (slot1 st).occupied = true → (slot0 st).generation_id ≠ (slot1 st).generation_id) ∧
  ((slot0 st).occupied = true → (slot2 st).occupied = true → (slot0 st).generation_id ≠ (slot2 st).generation_id) ∧
  ((slot1 st).occupied = true → (slot2 st).occupied = true → (slot1 st).generation_id ≠ (slot2 st).generation_id)

/-- First-match slot lookup specification matching `boot_policy_core.find_slot_by_gen`. -/
def findSlotSpec (st : BootSystemState) (g : Std.U32) : Option Std.Usize :=
  if g = 0#u32 then none
  else if (slot0 st).occupied && ((slot0 st).generation_id == g) then some 0#usize
  else if (slot1 st).occupied && ((slot1 st).generation_id == g) then some 1#usize
  else if (slot2 st).occupied && ((slot2 st).generation_id == g) then some 2#usize
  else none

/-- Valid confirmed generation predicate matching `boot_policy_core.has_valid_confirmed_gen`. -/
def HasValidConfirmed (st : BootSystemState) : Prop :=
  st.active_confirmed_gen ≠ 0#u32 ∧
  ∃ idx, findSlotSpec st st.active_confirmed_gen = some idx ∧
    ValidSlotIdx idx ∧
    let s := slotAt st idx
    s.occupied = true ∧
    s.state = GenState.Confirmed ∧
    0 < s.esp_bytes.val ∧
    s.esp_bytes.val ≤ MAX_ESP_BYTES.val ∧
    ProtocolArtifactsOk s ∧
    SlotCmdlineDiskOk s

/-- Full well-formedness predicate matching `boot_policy_core.state_well_formed`. -/
def WellFormed (st : BootSystemState) : Prop :=
  st.schema_version = SCHEMA_VERSION ∧
  st.stage2_boot_bin_present = true ∧
  st.stage2_boot_old_preserved = true ∧
  0 < st.esp.total_bytes.val ∧
  st.esp.total_bytes.val ≤ MAX_ESP_BYTES.val ∧
  st.esp.fixed_baseline_bytes.val ≤ st.esp.total_bytes.val ∧
  rawEspUsed st ≤ U64.max ∧
  EspHeadroomOk st.esp.total_bytes.val (rawEspUsed st) ∧
  SlotWF (slot0 st) st.pending_trial_gen st.next_generation_id ∧
  SlotWF (slot1 st) st.pending_trial_gen st.next_generation_id ∧
  SlotWF (slot2 st) st.pending_trial_gen st.next_generation_id ∧
  SlotsDistinctIds st ∧
  HasValidConfirmed st ∧
  (st.pending_trial_gen ≠ 0#u32 →
    st.pending_trial_gen ≠ st.active_confirmed_gen ∧
    ∃ pidx, findSlotSpec st st.pending_trial_gen = some pidx ∧
      ValidSlotIdx pidx ∧
      (slotAt st pidx).state = GenState.PendingTrial)

/-- GC eligibility predicate matching `boot_policy_core.is_slot_gc_eligible`. -/
def GcEligible (st : BootSystemState) (idx : Std.Usize) : Prop :=
  ValidSlotIdx idx ∧
  let s := slotAt st idx
  s.occupied = true ∧
  s.state ≠ GenState.PendingTrial ∧
  s.generation_id ≠ st.active_confirmed_gen ∧
  (st.pending_trial_gen ≠ 0#u32 → s.generation_id ≠ st.pending_trial_gen) ∧
  (st.mounted_snapper_id ≠ 0#u32 → s.snapper_id ≠ st.mounted_snapper_id) ∧
  ∃ aidx, findSlotSpec st st.active_confirmed_gen = some aidx ∧
    ValidSlotIdx aidx ∧
    ((slotAt st aidx).snapper_id ≠ 0#u32 → s.snapper_id ≠ (slotAt st aidx).snapper_id)

-- ============================================================================
-- 2. Low-Level Array & Scalar Helper Lemmas
-- ============================================================================

private theorem u64_max_num : U64.max = 18446744073709551615 := by
  simp [U64.max, U64.numBits]

private theorem u64_max_val_eq : U64_MAX_VAL.val = U64.max := by
  simp [U64_MAX_VAL, U64.max, U64.numBits]

private theorem u64_val_le_max (x : Std.U64) : x.val ≤ U64.max := by
  have h := x.hBounds
  simp only [U64.max, U64.numBits] at *
  omega

private theorem u32_max_num : U32.max = 4294967295 := by
  simp [U32.max, U32.numBits]

private theorem u32_max_val_eq : U32_MAX_VAL.val = U32.max := by
  simp [U32_MAX_VAL, U32.max, U32.numBits]

private theorem u32_val_le_max (x : Std.U32) : x.val ≤ U32.max := by
  have h := x.hBounds
  simp only [U32.max, U32.numBits] at *
  omega

private theorem max_esp_val_eq : MAX_ESP_BYTES.val = 1099511627776 := by
  simp [MAX_ESP_BYTES]

private theorem min_esp_pct_val_eq : MIN_ESP_FREE_PCT.val = 30 := by
  simp [MIN_ESP_FREE_PCT]

private theorem index_slot0 (st : BootSystemState) :
    Array.index_usize st.slots 0#usize = ok (slot0 st) := by
  simp [Array.index_usize, slot0]

private theorem index_slot1 (st : BootSystemState) :
    Array.index_usize st.slots 1#usize = ok (slot1 st) := by
  simp [Array.index_usize, slot1]

private theorem index_slot2 (st : BootSystemState) :
    Array.index_usize st.slots 2#usize = ok (slot2 st) := by
  simp [Array.index_usize, slot2]

@[local step]
private theorem index_slot0_spec (st : BootSystemState) :
    Array.index_usize st.slots 0#usize ⦃ s => s = slot0 st ⦄ := by
  rw [index_slot0]; simp

@[local step]
private theorem index_slot1_spec (st : BootSystemState) :
    Array.index_usize st.slots 1#usize ⦃ s => s = slot1 st ⦄ := by
  rw [index_slot1]; simp

@[local step]
private theorem index_slot2_spec (st : BootSystemState) :
    Array.index_usize st.slots 2#usize ⦃ s => s = slot2 st ⦄ := by
  rw [index_slot2]; simp

private theorem slot0_mk (sv ac pt ms s2a s2b bk eb ng) (s0 s1 s2 : GenerationSlot) :
    slot0 (BootSystemState.mk sv (Array.make 3#usize [s0, s1, s2]) ac pt ms s2a s2b bk eb ng) = s0 := by
  simp [slot0]

private theorem slot1_mk (sv ac pt ms s2a s2b bk eb ng) (s0 s1 s2 : GenerationSlot) :
    slot1 (BootSystemState.mk sv (Array.make 3#usize [s0, s1, s2]) ac pt ms s2a s2b bk eb ng) = s1 := by
  simp [slot1]

private theorem slot2_mk (sv ac pt ms s2a s2b bk eb ng) (s0 s1 s2 : GenerationSlot) :
    slot2 (BootSystemState.mk sv (Array.make 3#usize [s0, s1, s2]) ac pt ms s2a s2b bk eb ng) = s2 := by
  simp [slot2]

private theorem slotAt_0 (st : BootSystemState) : slotAt st 0#usize = slot0 st := by
  simp [slotAt]

private theorem slotAt_1 (st : BootSystemState) : slotAt st 1#usize = slot1 st := by
  simp [slotAt]

private theorem slotAt_2 (st : BootSystemState) : slotAt st 2#usize = slot2 st := by
  simp [slotAt]

@[local step]
private theorem empty_slot_spec :
    empty_slot ⦃ s => s = emptySlotVal ⦄ := by
  simp [empty_slot, emptySlotVal]

@[local step]
private theorem is_empty_state_spec (s : GenState) :
    is_empty_state s ⦃ b => b = true ↔ s = GenState.Empty ⦄ := by
  cases s <;> simp [is_empty_state]

@[local step]
private theorem is_pending_state_spec (s : GenState) :
    is_pending_state s ⦃ b => b = true ↔ s = GenState.PendingTrial ⦄ := by
  cases s <;> simp [is_pending_state]

@[local step]
private theorem is_confirmed_state_spec (s : GenState) :
    is_confirmed_state s ⦃ b => b = true ↔ s = GenState.Confirmed ⦄ := by
  cases s <;> simp [is_confirmed_state]

@[local step]
private theorem checked_add_u64_spec (a b : Std.U64) :
    checked_add_u64 a b ⦃ o =>
      (∀ v, o = some v → v.val = a.val + b.val) ∧
      (o = none ↔ U64.max < a.val + b.val) ⦄ := by
  unfold checked_add_u64
  have hmax : U64_MAX_VAL.val = U64.max := u64_max_val_eq
  have hb : b.val ≤ U64_MAX_VAL.val := by have := u64_val_le_max b; omega
  step as ⟨diff, hdiff⟩
  by_cases hle : a ≤ diff
  · simp only [hle, ↓reduceIte]
    have hsum : a.val + b.val ≤ U64.max := by
      have : a.val ≤ diff.val := hle; omega
    step as ⟨res, hres⟩
    refine ⟨?_, ?_⟩
    · intro v hv; cases hv; exact hres
    · constructor
      · intro h; cases h
      · intro h; omega
  · simp only [hle, ↓reduceIte]
    have hgt : U64.max < a.val + b.val := by
      have : ¬ (a.val ≤ diff.val) := hle; omega
    simp [hgt]

@[local step]
private theorem saturating_add_u64_spec (a b : Std.U64) :
    saturating_add_u64 a b ⦃ v => v.val = min (a.val + b.val) U64.max ⦄ := by
  unfold saturating_add_u64
  have hmax : U64_MAX_VAL.val = U64.max := u64_max_val_eq
  have hb : b.val ≤ U64_MAX_VAL.val := by have := u64_val_le_max b; omega
  step as ⟨diff, hdiff⟩
  by_cases hle : a ≤ diff
  · simp only [hle, ↓reduceIte]
    have hsum : a.val + b.val ≤ U64.max := by
      have : a.val ≤ diff.val := hle; omega
    step as ⟨res, hres⟩
    omega
  · simp only [hle, ↓reduceIte]
    have hgt : U64.max < a.val + b.val := by
      have : ¬ (a.val ≤ diff.val) := hle; omega
    simp [hmax]; omega

@[local step]
private theorem get_slot_spec (st : BootSystemState) (idx : Std.Usize) :
    get_slot st idx ⦃ o =>
      (∀ s, o = some s → ValidSlotIdx idx ∧ s = slotAt st idx) ∧
      (o = none ↔ ¬ ValidSlotIdx idx) ⦄ := by
  unfold get_slot
  by_cases h0 : idx = 0#usize
  · subst h0; simp only [↓reduceIte]; step as ⟨s, hs⟩; simp [ValidSlotIdx, slotAt_0, hs]
  · simp only [h0, ↓reduceIte]
    by_cases h1 : idx = 1#usize
    · subst h1; simp only [↓reduceIte]; step as ⟨s, hs⟩; simp [ValidSlotIdx, slotAt_1, hs]
    · simp only [h1, ↓reduceIte]
      by_cases h2 : idx = 2#usize
      · subst h2; simp only [↓reduceIte]; step as ⟨s, hs⟩; simp [ValidSlotIdx, slotAt_2, hs]
      · simp [h0, h1, h2, ValidSlotIdx]

@[local step]
private theorem with_slot_spec (st : BootSystemState) (idx : Std.Usize) (s : GenerationSlot) :
    with_slot st idx s ⦃ st' =>
      (idx = 0#usize → st' = { st with slots := Array.make 3#usize [s, slot1 st, slot2 st] }) ∧
      (idx = 1#usize → st' = { st with slots := Array.make 3#usize [slot0 st, s, slot2 st] }) ∧
      (idx = 2#usize → st' = { st with slots := Array.make 3#usize [slot0 st, slot1 st, s] }) ⦄ := by
  unfold with_slot
  by_cases h0 : idx = 0#usize
  · subst h0; simp [index_slot1, index_slot2]
  · by_cases h1 : idx = 1#usize
    · subst h1; simp [index_slot0, index_slot2]
    · by_cases h2 : idx = 2#usize
      · subst h2; simp [index_slot0, index_slot1]
      · simp [h0, h1, h2, index_slot0, index_slot1, index_slot2]

@[local step]
private theorem find_empty_slot_spec (st : BootSystemState) :
    find_empty_slot st ⦃ o =>
      (∀ i, o = some i → ValidSlotIdx i ∧ (slotAt st i).occupied = false) ∧
      (o = none → (slot0 st).occupied = true ∧ (slot1 st).occupied = true ∧ (slot2 st).occupied = true) ⦄ := by
  unfold find_empty_slot
  step as ⟨s0, hs0⟩
  subst hs0
  cases h0 : (slot0 st).occupied
  · simp [ValidSlotIdx, slotAt_0, h0]
  · simp only [↓reduceIte]
    step as ⟨s1, hs1⟩
    subst hs1
    cases h1 : (slot1 st).occupied
    · simp [ValidSlotIdx, slotAt_1, h1]
    · simp only [↓reduceIte]
      step as ⟨s2, hs2⟩
      subst hs2
      cases h2 : (slot2 st).occupied
      · simp [ValidSlotIdx, slotAt_2, h2]
      · simp

-- ============================================================================
-- 3. Characterization Theorems for All Policy Core Predicates
-- ============================================================================

/-- Exact `fsck.vfat -a` exit code specification: accepts ONLY `0` (clean) or `1` (repaired). -/
@[local step]
theorem fsck_vfat_exit_ok_iff (exit_code : Std.U32) :
    fsck_vfat_exit_ok exit_code ⦃ b => b = true ↔ (exit_code = 0#u32 ∨ exit_code = 1#u32) ⦄ := by
  unfold fsck_vfat_exit_ok
  simp only [FSCK_EXIT_CLEAN, FSCK_EXIT_REPAIRED]
  by_cases h0 : exit_code = 0#u32
  · simp [h0]
  · simp [h0]

/-- Exact single-representation protocol artifact specification (zero CTXR double storage). -/
@[local step]
theorem protocol_artifacts_valid_iff (slot : GenerationSlot) :
    protocol_artifacts_valid slot ⦃ b => b = true ↔ ProtocolArtifactsOk slot ⦄ := by
  unfold protocol_artifacts_valid ProtocolArtifactsOk
  cases slot.protocol
  · cases slot.has_raw_kernel_and_initrd <;> cases slot.has_uki <;> simp
  · cases slot.has_raw_kernel_and_initrd <;> cases slot.has_uki <;> simp

/-- Exact command-line, disk, lockstep, and `aurora-btrfs-v1` subvolume specification. -/
@[local step]
theorem slot_cmdline_and_disk_valid_iff (slot : GenerationSlot) :
    slot_cmdline_and_disk_valid slot ⦃ b => b = true ↔ SlotCmdlineDiskOk slot ⦄ := by
  unfold slot_cmdline_and_disk_valid SlotCmdlineDiskOk
  cases hrt : slot.root_target <;>
    cases hd : slot.has_dtb_path <;>
    cases hm : slot.has_multi_disk_probe <;>
    cases hc : slot.has_console_tty0 <;>
    cases hp : slot.has_plymouth_ignore_serial <;>
    cases hs : slot.preserves_root_subvol_contract <;>
    cases hl : slot.lockstep_valid <;>
    simp

/-- Exact overflow-free dynamic ESP headroom specification (`>= 30%` free, `<= 1 TiB`). -/
@[local step]
theorem esp_headroom_ok_iff (total_bytes used_bytes : Std.U64) :
    esp_headroom_ok total_bytes used_bytes ⦃ b =>
      b = true ↔ EspHeadroomOk total_bytes.val used_bytes.val ⦄ := by
  unfold esp_headroom_ok EspHeadroomOk
  have hmax : MAX_ESP_BYTES.val = 1099511627776 := max_esp_val_eq
  have hpct : MIN_ESP_FREE_PCT.val = 30 := min_esp_pct_val_eq
  have hu64 : U64.max = 18446744073709551615 := u64_max_num
  by_cases hz : total_bytes = 0#u64
  · simp only [hz, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
    intro ⟨hpos, _⟩; simp at hpos
  · simp only [hz, ↓reduceIte]
    have hpos : 0 < total_bytes.val := by
      have : total_bytes.val ≠ 0 := fun h => hz (by cases total_bytes; apply UScalar.eq_of_val_eq; exact h)
      omega
    by_cases hgt : total_bytes > MAX_ESP_BYTES
    · simp only [hgt, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
      intro ⟨_, hle, _⟩
      have : MAX_ESP_BYTES.val < total_bytes.val := hgt
      omega
    · simp only [hgt, ↓reduceIte]
      have htot_le : total_bytes.val ≤ MAX_ESP_BYTES.val := by
        have : ¬ (MAX_ESP_BYTES.val < total_bytes.val) := hgt; omega
      by_cases hu_gt : used_bytes > total_bytes
      · simp only [hu_gt, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
        intro ⟨_, _, hle, _⟩
        have : total_bytes.val < used_bytes.val := hu_gt; omega
      · simp only [hu_gt, ↓reduceIte]
        have hu_le : used_bytes.val ≤ total_bytes.val := by
          have : ¬ (total_bytes.val < used_bytes.val) := hu_gt; omega
        step as ⟨free_bytes, hfree⟩
        have hmul1 : free_bytes.val * 100 ≤ U64.max := by omega
        step as ⟨lhs, hlhs⟩
        have hmul2 : total_bytes.val * MIN_ESP_FREE_PCT.val ≤ U64.max := by rw [hpct]; omega
        step as ⟨rhs, hrhs⟩
        simp only [decide_eq_true_eq]
        constructor
        · intro hge
          refine ⟨hpos, htot_le, hu_le, ?_⟩
          have : rhs.val ≤ lhs.val := hge
          rw [hrhs, hlhs] at this
          omega
        · intro ⟨_, _, _, hge⟩
          change rhs.val ≤ lhs.val
          rw [hrhs, hlhs]
          omega

/-- Exact active slot counter specification (`0 ≤ count ≤ 3 = MAX_GENERATIONS`). -/
@[local step]
theorem active_slot_count_spec (st : BootSystemState) :
    active_slot_count st ⦃ c =>
      c.val = (if (slot0 st).occupied then 1 else 0) +
              (if (slot1 st).occupied then 1 else 0) +
              (if (slot2 st).occupied then 1 else 0) ∧
      c.val ≤ MAX_GENERATIONS.val ⦄ := by
  unfold active_slot_count
  step as ⟨s0, hs0⟩; subst hs0
  have hc0_spec : (if (slot0 st).occupied = true then ok 1#u32 else ok 0#u32)
      ⦃ c0 => c0.val = if (slot0 st).occupied = true then 1 else 0 ⦄ := by
    cases (slot0 st).occupied <;> simp
  step with hc0_spec as ⟨c0, hc0⟩
  step as ⟨s1, hs1⟩; subst hs1
  have hc1_spec : (if (slot1 st).occupied = true then ok 1#u32 else ok 0#u32)
      ⦃ c1 => c1.val = if (slot1 st).occupied = true then 1 else 0 ⦄ := by
    cases (slot1 st).occupied <;> simp
  step with hc1_spec as ⟨c1, hc1⟩
  step as ⟨s2, hs2⟩; subst hs2
  have hc2_spec : (if (slot2 st).occupied = true then ok 1#u32 else ok 0#u32)
      ⦃ c2 => c2.val = if (slot2 st).occupied = true then 1 else 0 ⦄ := by
    cases (slot2 st).occupied <;> simp
  step with hc2_spec as ⟨c2, hc2⟩
  have hmax : U32.max = 4294967295 := u32_max_num
  have h0le : c0.val ≤ 1 := by cases h0 : (slot0 st).occupied <;> simp [h0] at hc0 <;> omega
  have h1le : c1.val ≤ 1 := by cases h1 : (slot1 st).occupied <;> simp [h1] at hc1 <;> omega
  have h2le : c2.val ≤ 1 := by cases h2 : (slot2 st).occupied <;> simp [h2] at hc2 <;> omega
  have hle01 : c0.val + c1.val ≤ U32.max := by omega
  step as ⟨s01, hs01⟩
  have hle012 : s01.val + c2.val ≤ U32.max := by omega
  step as ⟨tot, htot⟩
  have h3 : MAX_GENERATIONS.val = 3 := by simp [MAX_GENERATIONS]
  omega

/-- Exact checked ESP byte usage specification matching `rawEspUsed st`. -/
@[local step]
theorem esp_used_bytes_spec (st : BootSystemState) :
    esp_used_bytes st ⦃ o =>
      (∀ u, o = some u → u.val = rawEspUsed st) ∧
      (o = none ↔ U64.max < rawEspUsed st) ⦄ := by
  unfold esp_used_bytes rawEspUsed slotBytes
  step as ⟨s0, hs0⟩; subst hs0
  have hb0_spec : (if (slot0 st).occupied = true then ok (slot0 st).esp_bytes else ok 0#u64)
      ⦃ b0 => b0.val = if (slot0 st).occupied = true then (slot0 st).esp_bytes.val else 0 ⦄ := by
    cases (slot0 st).occupied <;> simp
  step with hb0_spec as ⟨b0, hb0⟩
  step as ⟨s1, hs1⟩; subst hs1
  have hb1_spec : (if (slot1 st).occupied = true then ok (slot1 st).esp_bytes else ok 0#u64)
      ⦃ b1 => b1.val = if (slot1 st).occupied = true then (slot1 st).esp_bytes.val else 0 ⦄ := by
    cases (slot1 st).occupied <;> simp
  step with hb1_spec as ⟨b1, hb1⟩
  step as ⟨s2, hs2⟩; subst hs2
  have hb2_spec : (if (slot2 st).occupied = true then ok (slot2 st).esp_bytes else ok 0#u64)
      ⦃ b2 => b2.val = if (slot2 st).occupied = true then (slot2 st).esp_bytes.val else 0 ⦄ := by
    cases (slot2 st).occupied <;> simp
  step with hb2_spec as ⟨b2, hb2⟩
  step as ⟨o0, ho0_some, ho0_none⟩
  cases o0 with
  | none =>
    have hgt : U64.max < st.esp.fixed_baseline_bytes.val + b0.val := ho0_none.mp rfl
    simp only [spec_ok]
    constructor
    · intro _ h; cases h
    · simp; omega
  | some v0 =>
    have hv0 : v0.val = st.esp.fixed_baseline_bytes.val + b0.val := ho0_some v0 rfl
    step as ⟨o1, ho1_some, ho1_none⟩
    cases o1 with
    | none =>
      have hgt : U64.max < v0.val + b1.val := ho1_none.mp rfl
      simp only [spec_ok]
      constructor
      · intro _ h; cases h
      · simp; omega
    | some v1 =>
      have hv1 : v1.val = v0.val + b1.val := ho1_some v1 rfl
      exact WP.spec_mono (checked_add_u64_spec v1 b2) fun o2 ⟨ho2_some, ho2_none⟩ => by
        refine ⟨fun u hu => ?_, ?_⟩
        · have := ho2_some u hu; omega
        · rw [ho2_none]; omega

@[local step]
private theorem fits_esp_with_extra_iff (st : BootSystemState) (extra_bytes : Std.U64) :
    fits_esp_with_extra st extra_bytes ⦃ b =>
      b = true ↔ (rawEspUsed st + extra_bytes.val ≤ U64.max ∧
                  EspHeadroomOk st.esp.total_bytes.val (rawEspUsed st + extra_bytes.val)) ⦄ := by
  unfold fits_esp_with_extra
  step as ⟨o, ho_some, ho_none⟩
  cases o with
  | none =>
    have hgt : U64.max < rawEspUsed st := ho_none.mp rfl
    simp only [spec_ok, Bool.false_eq_true, false_iff]
    intro ⟨hle, _⟩; omega
  | some u =>
    have hu : u.val = rawEspUsed st := ho_some u rfl
    step as ⟨o1, ho1_some, ho1_none⟩
    cases o1 with
    | none =>
      have hgt : U64.max < u.val + extra_bytes.val := ho1_none.mp rfl
      simp only [spec_ok, Bool.false_eq_true, false_iff]
      intro ⟨hle, _⟩; omega
    | some u1 =>
      have hu1 : u1.val = u.val + extra_bytes.val := ho1_some u1 rfl
      have hle : rawEspUsed st + extra_bytes.val ≤ U64.max := by
        have := u64_val_le_max u1; omega
      exact WP.spec_mono (esp_headroom_ok_iff st.esp.total_bytes u1) fun b hiff => by
        rw [hiff, hu1, hu]; simp [hle]

/-- Exact lookup specification `find_slot_by_gen st gen_id ⦃ o => o = findSlotSpec st gen_id ⦄`. -/
@[local step]
theorem find_slot_by_gen_spec (st : BootSystemState) (gen_id : Std.U32) :
    find_slot_by_gen st gen_id ⦃ o => o = findSlotSpec st gen_id ⦄ := by
  unfold find_slot_by_gen findSlotSpec
  by_cases hz : gen_id = 0#u32
  · simp [hz]
  · simp only [hz, ↓reduceIte]
    step as ⟨s0, hs0⟩; subst hs0
    cases h0 : (slot0 st).occupied
    · simp only [Bool.false_eq_true, ↓reduceIte, Bool.false_and]
      step as ⟨s1, hs1⟩; subst hs1
      cases h1 : (slot1 st).occupied
      · simp only [Bool.false_eq_true, ↓reduceIte, Bool.false_and]
        step as ⟨s2, hs2⟩; subst hs2
        cases h2 : (slot2 st).occupied
        · simp
        · by_cases g2 : (slot2 st).generation_id = gen_id <;> simp [g2]
      · simp only [↓reduceIte, Bool.true_and]
        by_cases g1 : (slot1 st).generation_id = gen_id
        · simp [g1]
        · simp only [g1, ↓reduceIte, beq_eq_false_iff_ne.mpr g1, Bool.false_eq_true]
          step as ⟨s2, hs2⟩; subst hs2
          cases h2 : (slot2 st).occupied
          · simp
          · by_cases g2 : (slot2 st).generation_id = gen_id <;> simp [g2]
    · simp only [↓reduceIte, Bool.true_and]
      by_cases g0 : (slot0 st).generation_id = gen_id
      · simp [g0]
      · simp only [g0, ↓reduceIte, beq_eq_false_iff_ne.mpr g0, Bool.false_eq_true]
        step as ⟨s1, hs1⟩; subst hs1
        cases h1 : (slot1 st).occupied
        · simp only [Bool.false_eq_true, ↓reduceIte, Bool.false_and]
          step as ⟨s2, hs2⟩; subst hs2
          cases h2 : (slot2 st).occupied
          · simp
          · by_cases g2 : (slot2 st).generation_id = gen_id <;> simp [g2]
        · simp only [↓reduceIte, Bool.true_and]
          by_cases g1 : (slot1 st).generation_id = gen_id
          · simp [g1]
          · simp only [g1, ↓reduceIte, beq_eq_false_iff_ne.mpr g1, Bool.false_eq_true]
            step as ⟨s2, hs2⟩; subst hs2
            cases h2 : (slot2 st).occupied
            · simp
            · by_cases g2 : (slot2 st).generation_id = gen_id <;> simp [g2]

private theorem findSlotSpec_some_props {st : BootSystemState} {g : Std.U32} {idx : Std.Usize}
    (h : findSlotSpec st g = some idx) :
    g ≠ 0#u32 ∧ ValidSlotIdx idx ∧ (slotAt st idx).occupied = true ∧ (slotAt st idx).generation_id = g := by
  unfold findSlotSpec at h
  by_cases hz : g = 0#u32
  · simp [hz] at h
  · simp only [hz, ↓reduceIte] at h
    by_cases h0 : ((slot0 st).occupied && ((slot0 st).generation_id == g)) = true
    · simp only [h0, ↓reduceIte, Option.some.injEq] at h
      subst h
      simp only [Bool.and_eq_true, beq_iff_eq] at h0
      exact ⟨hz, Or.inl rfl, by rw [slotAt_0]; exact h0.1, by rw [slotAt_0]; exact h0.2⟩
    · simp only [h0, Bool.false_eq_true, ↓reduceIte] at h
      by_cases h1 : ((slot1 st).occupied && ((slot1 st).generation_id == g)) = true
      · simp only [h1, ↓reduceIte, Option.some.injEq] at h
        subst h
        simp only [Bool.and_eq_true, beq_iff_eq] at h1
        exact ⟨hz, Or.inr (Or.inl rfl), by rw [slotAt_1]; exact h1.1, by rw [slotAt_1]; exact h1.2⟩
      · simp only [h1, Bool.false_eq_true, ↓reduceIte] at h
        by_cases h2 : ((slot2 st).occupied && ((slot2 st).generation_id == g)) = true
        · simp only [h2, ↓reduceIte, Option.some.injEq] at h
          subst h
          simp only [Bool.and_eq_true, beq_iff_eq] at h2
          exact ⟨hz, Or.inr (Or.inr rfl), by rw [slotAt_2]; exact h2.1, by rw [slotAt_2]; exact h2.2⟩
        · simp [h2] at h

private theorem findSlotSpec_of_distinct {st : BootSystemState} {g : Std.U32} {idx : Std.Usize}
    (hdist : SlotsDistinctIds st) (hz : g ≠ 0#u32) (hidx : ValidSlotIdx idx)
    (hocc : (slotAt st idx).occupied = true) (hgen : (slotAt st idx).generation_id = g) :
    findSlotSpec st g = some idx := by
  rcases hdist with ⟨h01, h02, h12⟩
  unfold findSlotSpec
  simp only [hz, ↓reduceIte]
  rcases hidx with rfl | rfl | rfl
  · rw [slotAt_0] at hocc hgen
    simp [hocc, hgen]
  · rw [slotAt_1] at hocc hgen
    have hn0 : ((slot0 st).occupied && ((slot0 st).generation_id == g)) = false := by
      cases hs0 : (slot0 st).occupied
      · rfl
      · simp only [Bool.true_and, beq_eq_false_iff_ne]
        intro heq; exact h01 hs0 hocc (heq.trans hgen.symm)
    simp [hn0, hocc, hgen]
  · rw [slotAt_2] at hocc hgen
    have hn0 : ((slot0 st).occupied && ((slot0 st).generation_id == g)) = false := by
      cases hs0 : (slot0 st).occupied
      · rfl
      · simp only [Bool.true_and, beq_eq_false_iff_ne]
        intro heq; exact h02 hs0 hocc (heq.trans hgen.symm)
    have hn1 : ((slot1 st).occupied && ((slot1 st).generation_id == g)) = false := by
      cases hs1 : (slot1 st).occupied
      · rfl
      · simp only [Bool.true_and, beq_eq_false_iff_ne]
        intro heq; exact h12 hs1 hocc (heq.trans hgen.symm)
    simp [hn0, hn1, hocc, hgen]

private theorem findSlotSpec_none_of_all_ne {st : BootSystemState} {g : Std.U32}
    (h0 : (slot0 st).occupied = true → (slot0 st).generation_id ≠ g)
    (h1 : (slot1 st).occupied = true → (slot1 st).generation_id ≠ g)
    (h2 : (slot2 st).occupied = true → (slot2 st).generation_id ≠ g) :
    findSlotSpec st g = none := by
  unfold findSlotSpec
  by_cases hz : g = 0#u32
  · simp [hz]
  · simp only [hz, ↓reduceIte]
    have b0 : ((slot0 st).occupied && ((slot0 st).generation_id == g)) = false := by
      cases hs0 : (slot0 st).occupied
      · rfl
      · simp [h0 hs0]
    have b1 : ((slot1 st).occupied && ((slot1 st).generation_id == g)) = false := by
      cases hs1 : (slot1 st).occupied
      · rfl
      · simp [h1 hs1]
    have b2 : ((slot2 st).occupied && ((slot2 st).generation_id == g)) = false := by
      cases hs2 : (slot2 st).occupied
      · rfl
      · simp [h2 hs2]
    simp [b0, b1, b2]

/-- Exact characterization of `has_valid_confirmed_gen`. -/
@[local step]
theorem has_valid_confirmed_gen_iff (st : BootSystemState) :
    has_valid_confirmed_gen st ⦃ b => b = true ↔ HasValidConfirmed st ⦄ := by
  unfold has_valid_confirmed_gen HasValidConfirmed
  by_cases hz : st.active_confirmed_gen = 0#u32
  · simp [hz]
  · simp only [hz, ↓reduceIte]
    step as ⟨o, ho⟩
    subst ho
    cases hf : findSlotSpec st st.active_confirmed_gen with
    | none => simp
    | some idx =>
      have ⟨_, hidx, _, _⟩ := findSlotSpec_some_props hf
      step as ⟨o1, ho1_some, ho1_none⟩
      cases o1 with
      | none => exfalso; exact (ho1_none.mp rfl) hidx
      | some s =>
        dsimp only
        have ⟨_, hs_eq⟩ := ho1_some s rfl
        subst hs_eq
        cases hocc : (slotAt st idx).occupied
        · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
          intro ⟨_, idx', hidx', _, hocc', _⟩
          have : idx' = idx := Option.some.inj hidx'.symm
          subst this; rw [hocc] at hocc'; cases hocc'
        · simp only [↓reduceIte]
          step as ⟨bconf, hbconf⟩
          cases bconf
          · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
            intro ⟨_, idx', hidx', _, _, hst, _⟩
            have : idx' = idx := Option.some.inj hidx'.symm
            subst this
            exact (by simp : (false = true) → False) (hbconf.mpr hst)
          · have hst : (slotAt st idx).state = GenState.Confirmed := hbconf.mp rfl
            simp only [↓reduceIte]
            by_cases hpos : (slotAt st idx).esp_bytes > 0#u64
            · simp only [hpos, ↓reduceIte]
              have hpos' : 0 < (slotAt st idx).esp_bytes.val := hpos
              by_cases hle : (slotAt st idx).esp_bytes ≤ MAX_ESP_BYTES
              · simp only [hle, ↓reduceIte]
                have hle' : (slotAt st idx).esp_bytes.val ≤ MAX_ESP_BYTES.val := hle
                step as ⟨bp, hbp⟩
                cases bp
                · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                  intro ⟨_, idx', hidx', _, _, _, _, _, hp, _⟩
                  have : idx' = idx := Option.some.inj hidx'.symm
                  subst this
                  exact (by simp : (false = true) → False) (hbp.mpr hp)
                · have hp : ProtocolArtifactsOk (slotAt st idx) := hbp.mp rfl
                  simp only [↓reduceIte]
                  exact WP.spec_mono (slot_cmdline_and_disk_valid_iff (slotAt st idx)) fun bc hbc => by
                    rw [hbc]
                    constructor
                    · intro hcd; exact ⟨hz, idx, rfl, hidx, hocc, hst, hpos', hle', hp, hcd⟩
                    · intro ⟨_, idx', hidx', _, _, _, _, _, _, hcd⟩
                      have : idx' = idx := Option.some.inj hidx'.symm
                      subst this; exact hcd
              · simp only [hle, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
                intro ⟨_, idx', hidx', _, _, _, _, hle', _⟩
                have : idx' = idx := Option.some.inj hidx'.symm
                subst this; exact hle hle'
            · simp only [hpos, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
              intro ⟨_, idx', hidx', _, _, _, hpos', _⟩
              have : idx' = idx := Option.some.inj hidx'.symm
              subst this; exact hpos hpos'

/-- Exact characterization of `slot_well_formed`. -/
@[local step]
theorem slot_well_formed_iff (slot : GenerationSlot) (pending_gen next_gen : Std.U32) :
    slot_well_formed slot pending_gen next_gen ⦃ b => b = true ↔ SlotWF slot pending_gen next_gen ⦄ := by
  unfold slot_well_formed SlotWF
  cases hocc : slot.occupied
  · simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases hgid : slot.generation_id = 0#u32
    · simp only [hgid, ↓reduceIte]
      step as ⟨be, hbe⟩
      cases be
      · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
        intro h
        exact (by simp : (false = true) → False) (hbe.mpr h.1)
      · have he : slot.state = GenState.Empty := hbe.mp rfl
        simp [he]
    · simp [hgid]
  · simp only [↓reduceIte]
    step as ⟨bp, hbp⟩
    have hpok_spec : (if bp = true then ok (decide (slot.generation_id = pending_gen)) else ok true)
        ⦃ pok => pok = true ↔ (slot.state = GenState.PendingTrial → slot.generation_id = pending_gen) ⦄ := by
      cases bp
      · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, true_iff]
        intro h; exact False.elim ((by simp : (false = true) → False) (hbp.mpr h))
      · have hp : slot.state = GenState.PendingTrial := hbp.mp rfl
        simp [hp]
    step with hpok_spec as ⟨pending_ok, hpok⟩
    by_cases hgpos : slot.generation_id > 0#u32
    · simp only [hgpos, ↓reduceIte]
      have hgpos' : 0 < slot.generation_id.val := hgpos
      by_cases hglt : slot.generation_id < next_gen
      · simp only [hglt, ↓reduceIte]
        have hglt' : slot.generation_id.val < next_gen.val := hglt
        step as ⟨be, hbe⟩
        cases be
        · have hne : slot.state ≠ GenState.Empty := fun h => (by simp : (false = true) → False) (hbe.mpr h)
          simp only [Bool.false_eq_true, ↓reduceIte]
          by_cases hepos : slot.esp_bytes > 0#u64
          · simp only [hepos, ↓reduceIte]
            have hepos' : 0 < slot.esp_bytes.val := hepos
            by_cases hele : slot.esp_bytes ≤ MAX_ESP_BYTES
            · simp only [hele, ↓reduceIte]
              have hele' : slot.esp_bytes.val ≤ MAX_ESP_BYTES.val := hele
              step as ⟨bpa, hbpa⟩
              cases bpa
              · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                intro ⟨_, _, _, _, _, hpa, _⟩
                exact (by simp : (false = true) → False) (hbpa.mpr hpa)
              · have hpa : ProtocolArtifactsOk slot := hbpa.mp rfl
                simp only [↓reduceIte]
                step as ⟨bcd, hbcd⟩
                cases bcd
                · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                  intro ⟨_, _, _, _, _, _, hcd, _⟩
                  exact (by simp : (false = true) → False) (hbcd.mpr hcd)
                · have hcd : SlotCmdlineDiskOk slot := hbcd.mp rfl
                  simp only [↓reduceIte, spec_ok]
                  rw [hpok]
                  exact ⟨fun h => ⟨hgpos', hglt', hne, hepos', hele', hpa, hcd, h⟩, fun h => h.2.2.2.2.2.2.2⟩
            · simp only [hele, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
              intro ⟨_, _, _, _, hele', _⟩; exact hele hele'
          · simp only [hepos, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
            intro ⟨_, _, _, hepos', _⟩; exact hepos hepos'
        · have he : slot.state = GenState.Empty := hbe.mp rfl
          simp [he]
      · simp only [hglt, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
        intro ⟨_, hglt', _⟩; exact hglt hglt'
    · simp only [hgpos, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
      intro ⟨hgpos', _⟩; exact hgpos hgpos'

/-- Helper lemma discharging the repeated tail of `state_well_formed`. -/
private theorem wf_tail_spec (st : BootSystemState) :
    (do
      let b3 ← has_valid_confirmed_gen st
      if b3 = true then
        if (st.pending_trial_gen != 0#u32) = true then
          if st.pending_trial_gen = st.active_confirmed_gen then ok false
          else
            let o1 ← find_slot_by_gen st st.pending_trial_gen
            match o1 with
            | none => ok false
            | some i =>
              let o2 ← get_slot st i
              match o2 with
              | none => ok false
              | some s =>
                let b4 ← is_pending_state s.state
                if b4 = true then ok true else ok false
        else ok true
      else ok false)
    ⦃ b =>
      b = true ↔
        (HasValidConfirmed st ∧
         (st.pending_trial_gen ≠ 0#u32 →
           st.pending_trial_gen ≠ st.active_confirmed_gen ∧
           ∃ pidx, findSlotSpec st st.pending_trial_gen = some pidx ∧
             ValidSlotIdx pidx ∧
             (slotAt st pidx).state = GenState.PendingTrial)) ⦄ := by
  step as ⟨b3, hb3⟩
  cases b3
  · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
    intro ⟨hc, _⟩; exact (by simp : (false = true) → False) (hb3.mpr hc)
  · have hc : HasValidConfirmed st := hb3.mp rfl
    simp only [↓reduceIte]
    by_cases hpz : st.pending_trial_gen = 0#u32
    · simp [hpz, hc]
    · have hpne : (st.pending_trial_gen != 0#u32) = true := bne_iff_ne.mpr hpz
      simp only [hpne, ↓reduceIte]
      by_cases hpeq : st.pending_trial_gen = st.active_confirmed_gen
      · simp only [hpeq, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
        intro ⟨hc', hpend⟩
        exact (hpend hc'.1).1 rfl
      · simp only [hpeq, ↓reduceIte]
        step as ⟨o1, ho1⟩; subst ho1
        cases hf : findSlotSpec st st.pending_trial_gen with
        | none =>
          simp only [spec_ok, Bool.false_eq_true, false_iff]
          intro ⟨_, hpend⟩
          have ⟨_, pidx, hpf, _⟩ := hpend hpz
          cases hpf
        | some idx =>
          dsimp only
          have ⟨_, hidx, _, _⟩ := findSlotSpec_some_props hf
          step as ⟨o2, ho2_some, ho2_none⟩
          cases o2 with
          | none => exfalso; exact (ho2_none.mp rfl) hidx
          | some s =>
            dsimp only
            have ⟨_, hs_eq⟩ := ho2_some s rfl
            subst hs_eq
            step as ⟨b4, hb4⟩
            cases b4
            · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
              intro ⟨_, hpend⟩
              have ⟨_, pidx, hpf, _, hpst⟩ := hpend hpz
              have : pidx = idx := Option.some.inj hpf.symm
              subst this
              exact (by simp : (false = true) → False) (hb4.mpr hpst)
            · have hpst : (slotAt st idx).state = GenState.PendingTrial := hb4.mp rfl
              simp only [↓reduceIte, spec_ok, true_iff]
              exact ⟨hc, fun _ => ⟨hpeq, idx, rfl, hidx, hpst⟩⟩

/-- Master bridge theorem: extracted `state_well_formed` holds iff `WellFormed st`. -/
@[local step]
theorem state_well_formed_iff (st : BootSystemState) :
    state_well_formed st ⦃ b => b = true ↔ WellFormed st ⦄ := by
  unfold state_well_formed
  by_cases hsch : st.schema_version = SCHEMA_VERSION
  · have hsch' : (st.schema_version != SCHEMA_VERSION) = false := by simp [hsch]
    simp only [hsch', Bool.false_eq_true, ↓reduceIte]
    cases hs2a : st.stage2_boot_bin_present
    · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
      intro hwf; have := hwf.2.1; rw [hs2a] at this; cases this
    · simp only [↓reduceIte]
      cases hs2b : st.stage2_boot_old_preserved
      · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
        intro hwf; have := hwf.2.2.1; rw [hs2b] at this; cases this
      · simp only [↓reduceIte]
        by_cases htot0 : st.esp.total_bytes = 0#u64
        · simp only [htot0, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
          intro hwf; have hpos := hwf.2.2.2.1; rw [htot0] at hpos; simp at hpos
        · simp only [htot0, ↓reduceIte]
          have htot_pos : 0 < st.esp.total_bytes.val := by
            have : st.esp.total_bytes.val ≠ 0 := fun h =>
              htot0 (UScalar.eq_of_val_eq h)
            omega
          by_cases htot_gt : st.esp.total_bytes > MAX_ESP_BYTES
          · simp only [htot_gt, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
            intro hwf
            have hle := hwf.2.2.2.2.1
            have : MAX_ESP_BYTES.val < st.esp.total_bytes.val := htot_gt; omega
          · simp only [htot_gt, ↓reduceIte]
            have htot_le : st.esp.total_bytes.val ≤ MAX_ESP_BYTES.val := by
              have : ¬ (MAX_ESP_BYTES.val < st.esp.total_bytes.val) := htot_gt; omega
            by_cases hbase_gt : st.esp.fixed_baseline_bytes > st.esp.total_bytes
            · simp only [hbase_gt, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
              intro hwf
              have hle := hwf.2.2.2.2.2.1
              have : st.esp.total_bytes.val < st.esp.fixed_baseline_bytes.val := hbase_gt; omega
            · simp only [hbase_gt, ↓reduceIte]
              have hbase_le : st.esp.fixed_baseline_bytes.val ≤ st.esp.total_bytes.val := by
                have : ¬ (st.esp.total_bytes.val < st.esp.fixed_baseline_bytes.val) := hbase_gt; omega
              step as ⟨o, ho_some, ho_none⟩
              have hesp_ok_spec :
                  (match o with
                   | none => ok false
                   | some used => esp_headroom_ok st.esp.total_bytes used)
                  ⦃ besp => besp = true ↔ (rawEspUsed st ≤ U64.max ∧ EspHeadroomOk st.esp.total_bytes.val (rawEspUsed st)) ⦄ := by
                cases o with
                | none =>
                  have hgt : U64.max < rawEspUsed st := ho_none.mp rfl
                  simp only [spec_ok, Bool.false_eq_true, false_iff]
                  intro ⟨hle, _⟩; omega
                | some used =>
                  have hused : used.val = rawEspUsed st := ho_some used rfl
                  have hraw_le : rawEspUsed st ≤ U64.max := by have := u64_val_le_max used; omega
                  exact WP.spec_mono (esp_headroom_ok_iff st.esp.total_bytes used) fun besp hiff => by
                    rw [hiff, hused]; simp [hraw_le]
              step with hesp_ok_spec as ⟨besp, hbesp⟩
              cases besp
              · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                intro hwf
                exact (by simp : (false = true) → False) (hbesp.mpr ⟨hwf.2.2.2.2.2.2.1, hwf.2.2.2.2.2.2.2.1⟩)
              · have ⟨hraw_le, hesp⟩ := hbesp.mp rfl
                simp only [↓reduceIte]
                step as ⟨s0, hs0⟩; subst hs0
                step as ⟨b0, hb0⟩
                cases b0
                · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                  intro hwf
                  exact (by simp : (false = true) → False) (hb0.mpr hwf.2.2.2.2.2.2.2.2.1)
                · have hwf0 : SlotWF (slot0 st) st.pending_trial_gen st.next_generation_id := hb0.mp rfl
                  simp only [↓reduceIte]
                  step as ⟨s1, hs1⟩; subst hs1
                  step as ⟨b1, hb1⟩
                  cases b1
                  · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                    intro hwf
                    exact (by simp : (false = true) → False) (hb1.mpr hwf.2.2.2.2.2.2.2.2.2.1)
                  · have hwf1 : SlotWF (slot1 st) st.pending_trial_gen st.next_generation_id := hb1.mp rfl
                    simp only [↓reduceIte]
                    step as ⟨s2, hs2⟩; subst hs2
                    step as ⟨b2, hb2⟩
                    cases b2
                    · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok, false_iff]
                      intro hwf
                      exact (by simp : (false = true) → False) (hb2.mpr hwf.2.2.2.2.2.2.2.2.2.2.1)
                    · have hwf2 : SlotWF (slot2 st) st.pending_trial_gen st.next_generation_id := hb2.mp rfl
                      simp only [↓reduceIte]
                      have wf_finish :
                          SlotsDistinctIds st →
                          (do
                            let b3 ← has_valid_confirmed_gen st
                            if b3 = true then
                              if (st.pending_trial_gen != 0#u32) = true then
                                if st.pending_trial_gen = st.active_confirmed_gen then ok false
                                else
                                  let o1 ← find_slot_by_gen st st.pending_trial_gen
                                  match o1 with
                                  | none => ok false
                                  | some i =>
                                    let o2 ← get_slot st i
                                    match o2 with
                                    | none => ok false
                                    | some s =>
                                      let b4 ← is_pending_state s.state
                                      if b4 = true then ok true else ok false
                              else ok true
                            else ok false)
                          ⦃ b => b = true ↔ WellFormed st ⦄ := fun hdist =>
                        WP.spec_mono (wf_tail_spec st) fun bt hbt => by
                          rw [hbt]
                          constructor
                          · intro ⟨hc, hpend⟩
                            exact ⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, hraw_le, hesp,
                                   hwf0, hwf1, hwf2, hdist, hc, hpend⟩
                          · intro hwf
                            unfold WellFormed at hwf
                            exact ⟨hwf.2.2.2.2.2.2.2.2.2.2.2.2.1, hwf.2.2.2.2.2.2.2.2.2.2.2.2.2⟩
                      cases ho0 : (slot0 st).occupied <;>
                        cases ho1 : (slot1 st).occupied <;>
                        cases ho2 : (slot2 st).occupied <;>
                        simp only [↓reduceIte, Bool.false_eq_true]
                      · exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2])
                      · exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2])
                      · exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2])
                      · by_cases hd12 : (slot1 st).generation_id = (slot2 st).generation_id
                        · rw [ite_eq_left hd12]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                          intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.2.2 ho1 ho2 hd12
                        · rw [ite_eq_right hd12]; exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2, hd12])
                      · exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2])
                      · by_cases hd02 : (slot0 st).generation_id = (slot2 st).generation_id
                        · rw [ite_eq_left hd02]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                          intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.2.1 ho0 ho2 hd02
                        · rw [ite_eq_right hd02]; exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2, hd02])
                      · by_cases hd01 : (slot0 st).generation_id = (slot1 st).generation_id
                        · rw [ite_eq_left hd01]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                          intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.1 ho0 ho1 hd01
                        · rw [ite_eq_right hd01]; exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2, hd01])
                      · by_cases hd01 : (slot0 st).generation_id = (slot1 st).generation_id
                        · rw [ite_eq_left hd01]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                          intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.1 ho0 ho1 hd01
                        · rw [ite_eq_right hd01]
                          by_cases hd02 : (slot0 st).generation_id = (slot2 st).generation_id
                          · rw [ite_eq_left hd02]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                            intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.2.1 ho0 ho2 hd02
                          · rw [ite_eq_right hd02]
                            by_cases hd12 : (slot1 st).generation_id = (slot2 st).generation_id
                            · rw [ite_eq_left hd12]; simp only [spec_ok, Bool.false_eq_true, false_iff]
                              intro hwf; unfold WellFormed SlotsDistinctIds at hwf; exact hwf.2.2.2.2.2.2.2.2.2.2.2.1.2.2 ho1 ho2 hd12
                            · rw [ite_eq_right hd12]; exact wf_finish (by unfold SlotsDistinctIds; simp [ho0, ho1, ho2, hd01, hd02, hd12])
  · have hsch' : (st.schema_version != SCHEMA_VERSION) = true := bne_iff_ne.mpr hsch
    simp only [hsch', ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
    intro hwf; exact hsch hwf.1

private theorem wf_of_state_well_formed {st : BootSystemState}
    (h : state_well_formed st ⦃ b => b = true ⦄) : WellFormed st := by
  have ⟨b, hb1, hb2⟩ := WP.spec_exists (WP.spec_and h (state_well_formed_iff st))
  exact hb2.mp hb1

private theorem state_well_formed_of_wf {st : BootSystemState}
    (hwf : WellFormed st) : state_well_formed st ⦃ b => b = true ⦄ :=
  WP.spec_mono (state_well_formed_iff st) (fun _ hiff => hiff.mpr hwf)

/-- Exact characterization of `is_slot_gc_eligible`. -/
@[local step]
theorem is_slot_gc_eligible_iff (st : BootSystemState) (idx : Std.Usize) :
    is_slot_gc_eligible st idx ⦃ b => b = true ↔ GcEligible st idx ⦄ := by
  unfold is_slot_gc_eligible GcEligible
  step as ⟨o, ho_some, ho_none⟩
  cases o with
  | none =>
    have hnv : ¬ ValidSlotIdx idx := ho_none.mp rfl
    simp [hnv]
  | some s =>
    dsimp only
    have ⟨hidx, hs_eq⟩ := ho_some s rfl
    subst hs_eq
    cases hocc : (slotAt st idx).occupied
    · simp
    · simp only [↓reduceIte]
      step as ⟨bp, hbp⟩
      cases bp
      · have hnp : (slotAt st idx).state ≠ GenState.PendingTrial := fun h =>
          (by simp : (false = true) → False) (hbp.mpr h)
        simp only [Bool.false_eq_true, ↓reduceIte]
        by_cases hact : (slotAt st idx).generation_id = st.active_confirmed_gen
        · simp [hact]
        · simp only [hact, ↓reduceIte]
          have htail :
              (do
                let o1 ← find_slot_by_gen st st.active_confirmed_gen
                match o1 with
                | none => ok false
                | some i =>
                  let o2 ← get_slot st i
                  match o2 with
                  | none => ok false
                  | some s1 =>
                    if (s1.snapper_id != 0#u32) = true then
                      if (slotAt st idx).snapper_id = s1.snapper_id then ok false else ok true
                    else ok true)
              ⦃ b =>
                b = true ↔
                  ∃ aidx, findSlotSpec st st.active_confirmed_gen = some aidx ∧
                    ValidSlotIdx aidx ∧
                    ((slotAt st aidx).snapper_id ≠ 0#u32 →
                      (slotAt st idx).snapper_id ≠ (slotAt st aidx).snapper_id) ⦄ := by
            step as ⟨o1, ho1⟩; subst ho1
            cases hf : findSlotSpec st st.active_confirmed_gen with
            | none => simp
            | some aidx =>
              dsimp only
              have ⟨_, haidx, _, _⟩ := findSlotSpec_some_props hf
              step as ⟨o2, ho2_some, ho2_none⟩
              cases o2 with
              | none => exfalso; exact (ho2_none.mp rfl) haidx
              | some s1 =>
                dsimp only
                have ⟨_, hs1⟩ := ho2_some s1 rfl
                subst hs1
                by_cases hsz : (slotAt st aidx).snapper_id = 0#u32
                · simp [hsz, haidx]
                · have hsne : ((slotAt st aidx).snapper_id != 0#u32) = true := bne_iff_ne.mpr hsz
                  simp only [hsne, ↓reduceIte]
                  by_cases hseq : (slotAt st idx).snapper_id = (slotAt st aidx).snapper_id
                  · simp only [hseq, ↓reduceIte, spec_ok, Bool.false_eq_true, false_iff]
                    intro ⟨aidx', ha', _, hne'⟩
                    have : aidx' = aidx := Option.some.inj ha'.symm
                    subst this
                    exact hne' hsz rfl
                  · simp only [hseq, ↓reduceIte, spec_ok, true_iff]
                    exact ⟨aidx, rfl, haidx, fun _ => hseq⟩
          by_cases hpz : st.pending_trial_gen = 0#u32
          · have hpz' : (st.pending_trial_gen != 0#u32) = false := by simp [hpz]
            simp only [hpz', Bool.false_eq_true, ↓reduceIte]
            by_cases hmz : st.mounted_snapper_id = 0#u32
            · have hmz' : (st.mounted_snapper_id != 0#u32) = false := by simp [hmz]
              simp only [hmz', Bool.false_eq_true, ↓reduceIte]
              exact WP.spec_mono htail fun bt hbt => by rw [hbt]; simp [hidx, hnp, hact, hpz, hmz]
            · have hmne : (st.mounted_snapper_id != 0#u32) = true := bne_iff_ne.mpr hmz
              simp only [hmne, ↓reduceIte]
              by_cases hmeq : (slotAt st idx).snapper_id = st.mounted_snapper_id
              · simp [hmeq, hmz]
              · simp only [hmeq, ↓reduceIte]
                exact WP.spec_mono htail fun bt hbt => by rw [hbt]; simp [hidx, hnp, hact, hpz, hmeq]
          · have hpne : (st.pending_trial_gen != 0#u32) = true := bne_iff_ne.mpr hpz
            simp only [hpne, ↓reduceIte]
            by_cases hpeq : (slotAt st idx).generation_id = st.pending_trial_gen
            · simp [hpeq, hpz]
            · simp only [hpeq, ↓reduceIte]
              by_cases hmz : st.mounted_snapper_id = 0#u32
              · have hmz' : (st.mounted_snapper_id != 0#u32) = false := by simp [hmz]
                simp only [hmz', Bool.false_eq_true, ↓reduceIte]
                exact WP.spec_mono htail fun bt hbt => by rw [hbt]; simp [hidx, hnp, hact, hpeq, hmz]
              · have hmne : (st.mounted_snapper_id != 0#u32) = true := bne_iff_ne.mpr hmz
                simp only [hmne, ↓reduceIte]
                by_cases hmeq : (slotAt st idx).snapper_id = st.mounted_snapper_id
                · simp [hmeq, hmz]
                · simp only [hmeq, ↓reduceIte]
                  exact WP.spec_mono htail fun bt hbt => by rw [hbt]; simp [hidx, hnp, hact, hpeq, hmeq]
      · have hp : (slotAt st idx).state = GenState.PendingTrial := hbp.mp rfl
        simp [hp]

/-- Exact characterization of `select_gc_victim`: returns `none` iff no slot is eligible,
    and `some i` iff `i` is eligible and has the minimum `generation_id` among eligible slots. -/
@[local step]
theorem select_gc_victim_spec (st : BootSystemState) :
    select_gc_victim st ⦃ o =>
      match o with
      | none => ¬ GcEligible st 0#usize ∧ ¬ GcEligible st 1#usize ∧ ¬ GcEligible st 2#usize
      | some i =>
        ValidSlotIdx i ∧
        GcEligible st i ∧
        (∀ j, ValidSlotIdx j → GcEligible st j →
          (slotAt st i).generation_id.val ≤ (slotAt st j).generation_id.val) ⦄ := by
  unfold select_gc_victim
  step as ⟨e0, he0⟩
  step as ⟨e1, he1⟩
  step as ⟨e2, he2⟩
  step as ⟨s0, hs0⟩; subst hs0
  step as ⟨s1, hs1⟩; subst hs1
  step as ⟨s2, hs2⟩; subst hs2
  cases e0 <;> cases e1 <;> cases e2
  · simp only [Bool.false_eq_true, ↓reduceIte, spec_ok]
    exact ⟨fun h => Bool.noConfusion (he0.mpr h), fun h => Bool.noConfusion (he1.mpr h), fun h => Bool.noConfusion (he2.mpr h)⟩
  · have h2 : GcEligible st 2#usize := he2.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte, spec_ok]
    refine ⟨Or.inr (Or.inr rfl), h2, fun j hj hgj => ?_⟩
    rcases hj with rfl | rfl | rfl
    · exfalso; exact (by simp : (false = true) → False) (he0.mpr hgj)
    · exfalso; exact (by simp : (false = true) → False) (he1.mpr hgj)
    · omega
  · have h1 : GcEligible st 1#usize := he1.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte, spec_ok]
    refine ⟨Or.inr (Or.inl rfl), h1, fun j hj hgj => ?_⟩
    rcases hj with rfl | rfl | rfl
    · exfalso; exact (by simp : (false = true) → False) (he0.mpr hgj)
    · omega
    · exfalso; exact (by simp : (false = true) → False) (he2.mpr hgj)
  · have h1 : GcEligible st 1#usize := he1.mp rfl
    have h2 : GcEligible st 2#usize := he2.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases h12 : (slot1 st).generation_id ≤ (slot2 st).generation_id
    · simp only [h12, ↓reduceIte, spec_ok]
      have h12' : (slot1 st).generation_id.val ≤ (slot2 st).generation_id.val := h12
      refine ⟨Or.inr (Or.inl rfl), h1, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · exfalso; exact (by simp : (false = true) → False) (he0.mpr hgj)
      · omega
      · rw [slotAt_1, slotAt_2]; exact h12'
    · simp only [h12, ↓reduceIte, spec_ok]
      have h21' : (slot2 st).generation_id.val ≤ (slot1 st).generation_id.val := by
        have : ¬ ((slot1 st).generation_id.val ≤ (slot2 st).generation_id.val) := h12; omega
      refine ⟨Or.inr (Or.inr rfl), h2, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · exfalso; exact (by simp : (false = true) → False) (he0.mpr hgj)
      · rw [slotAt_2, slotAt_1]; exact h21'
      · omega
  · have h0 : GcEligible st 0#usize := he0.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte, spec_ok]
    refine ⟨Or.inl rfl, h0, fun j hj hgj => ?_⟩
    rcases hj with rfl | rfl | rfl
    · omega
    · exfalso; exact (by simp : (false = true) → False) (he1.mpr hgj)
    · exfalso; exact (by simp : (false = true) → False) (he2.mpr hgj)
  · have h0 : GcEligible st 0#usize := he0.mp rfl
    have h2 : GcEligible st 2#usize := he2.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases h02 : (slot0 st).generation_id ≤ (slot2 st).generation_id
    · simp only [h02, ↓reduceIte, spec_ok]
      have h02' : (slot0 st).generation_id.val ≤ (slot2 st).generation_id.val := h02
      refine ⟨Or.inl rfl, h0, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · omega
      · exfalso; exact (by simp : (false = true) → False) (he1.mpr hgj)
      · rw [slotAt_0, slotAt_2]; exact h02'
    · simp only [h02, ↓reduceIte, spec_ok]
      have h20' : (slot2 st).generation_id.val ≤ (slot0 st).generation_id.val := by
        have : ¬ ((slot0 st).generation_id.val ≤ (slot2 st).generation_id.val) := h02; omega
      refine ⟨Or.inr (Or.inr rfl), h2, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · rw [slotAt_2, slotAt_0]; exact h20'
      · exfalso; exact (by simp : (false = true) → False) (he1.mpr hgj)
      · omega
  · have h0 : GcEligible st 0#usize := he0.mp rfl
    have h1 : GcEligible st 1#usize := he1.mp rfl
    simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases h01 : (slot0 st).generation_id ≤ (slot1 st).generation_id
    · simp only [h01, ↓reduceIte, spec_ok]
      have h01' : (slot0 st).generation_id.val ≤ (slot1 st).generation_id.val := h01
      refine ⟨Or.inl rfl, h0, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · omega
      · rw [slotAt_0, slotAt_1]; exact h01'
      · exfalso; exact (by simp : (false = true) → False) (he2.mpr hgj)
    · simp only [h01, ↓reduceIte, spec_ok]
      have h10' : (slot1 st).generation_id.val ≤ (slot0 st).generation_id.val := by
        have : ¬ ((slot0 st).generation_id.val ≤ (slot1 st).generation_id.val) := h01; omega
      refine ⟨Or.inr (Or.inl rfl), h1, fun j hj hgj => ?_⟩
      rcases hj with rfl | rfl | rfl
      · rw [slotAt_1, slotAt_0]; exact h10'
      · omega
      · exfalso; exact (by simp : (false = true) → False) (he2.mpr hgj)
  · have h0 : GcEligible st 0#usize := he0.mp rfl
    have h1 : GcEligible st 1#usize := he1.mp rfl
    have h2 : GcEligible st 2#usize := he2.mp rfl
    simp only [↓reduceIte]
    by_cases h01 : (slot0 st).generation_id ≤ (slot1 st).generation_id
    · simp only [h01, ↓reduceIte]
      have h01' : (slot0 st).generation_id.val ≤ (slot1 st).generation_id.val := h01
      by_cases h02 : (slot0 st).generation_id ≤ (slot2 st).generation_id
      · simp only [h02, ↓reduceIte, spec_ok]
        have h02' : (slot0 st).generation_id.val ≤ (slot2 st).generation_id.val := h02
        refine ⟨Or.inl rfl, h0, fun j hj _ => ?_⟩
        rcases hj with rfl | rfl | rfl
        · omega
        · rw [slotAt_0, slotAt_1]; exact h01'
        · rw [slotAt_0, slotAt_2]; exact h02'
      · simp only [h02, ↓reduceIte]
        have h20' : (slot2 st).generation_id.val < (slot0 st).generation_id.val := by
          have : ¬ ((slot0 st).generation_id.val ≤ (slot2 st).generation_id.val) := h02; omega
        have h12 : ¬ ((slot1 st).generation_id ≤ (slot2 st).generation_id) := by
          intro h; have : (slot1 st).generation_id.val ≤ (slot2 st).generation_id.val := h; omega
        simp only [h12, ↓reduceIte, spec_ok]
        refine ⟨Or.inr (Or.inr rfl), h2, fun j hj _ => ?_⟩
        rcases hj with rfl | rfl | rfl
        · rw [slotAt_2, slotAt_0]; omega
        · rw [slotAt_2, slotAt_1]; omega
        · omega
    · simp only [h01, ↓reduceIte]
      have h10' : (slot1 st).generation_id.val < (slot0 st).generation_id.val := by
        have : ¬ ((slot0 st).generation_id.val ≤ (slot1 st).generation_id.val) := h01; omega
      by_cases h12 : (slot1 st).generation_id ≤ (slot2 st).generation_id
      · simp only [h12, ↓reduceIte, spec_ok]
        have h12' : (slot1 st).generation_id.val ≤ (slot2 st).generation_id.val := h12
        refine ⟨Or.inr (Or.inl rfl), h1, fun j hj _ => ?_⟩
        rcases hj with rfl | rfl | rfl
        · rw [slotAt_1, slotAt_0]; omega
        · omega
        · rw [slotAt_1, slotAt_2]; exact h12'
      · simp only [h12, ↓reduceIte, spec_ok]
        have h21' : (slot2 st).generation_id.val < (slot1 st).generation_id.val := by
          have : ¬ ((slot1 st).generation_id.val ≤ (slot2 st).generation_id.val) := h12; omega
        refine ⟨Or.inr (Or.inr rfl), h2, fun j hj _ => ?_⟩
        rcases hj with rfl | rfl | rfl
        · rw [slotAt_2, slotAt_0]; omega
        · rw [slotAt_2, slotAt_1]; omega
        · omega

-- ============================================================================
-- 4. Pure Slot-Update Preservation Lemmas
-- ============================================================================

private theorem emptySlotVal_wf (pending next_gen : Std.U32) :
    SlotWF emptySlotVal pending next_gen := by
  simp [SlotWF, emptySlotVal]

private theorem esp_headroom_mono {total u1 u2 : Nat}
    (h : EspHeadroomOk total u2) (hle : u1 ≤ u2) : EspHeadroomOk total u1 := by
  rcases h with ⟨hpos, hmax, hu2, hpct⟩
  refine ⟨hpos, hmax, by omega, ?_⟩
  have : total - u2 ≤ total - u1 := by omega
  have : (total - u2) * 100 ≤ (total - u1) * 100 := Nat.mul_le_mul_right 100 this
  omega

/-- Clearing slot `victim` (when `victim` is neither `active_confirmed_gen` nor `pending_trial_gen`)
    preserves `WellFormed` and strictly decreases `rawEspUsed`. -/
private theorem clear_slot_preserves_wf {st : BootSystemState} {victim : Std.Usize}
    (hwf : WellFormed st) (hv : ValidSlotIdx victim)
    (hocc : (slotAt st victim).occupied = true)
    (hne_act : (slotAt st victim).generation_id ≠ st.active_confirmed_gen)
    (hne_pend : st.pending_trial_gen ≠ 0#u32 → (slotAt st victim).generation_id ≠ st.pending_trial_gen)
    (st' : BootSystemState)
    (hst' :
      (victim = 0#usize → st' = { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] }) ∧
      (victim = 1#usize → st' = { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] }) ∧
      (victim = 2#usize → st' = { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] })) :
    WellFormed st' ∧ rawEspUsed st' < rawEspUsed st ∧
    st'.active_confirmed_gen = st.active_confirmed_gen ∧
    st'.pending_trial_gen = st.pending_trial_gen ∧
    st'.next_generation_id = st.next_generation_id ∧
    st'.stage2_boot_bin_present = true ∧
    st'.stage2_boot_old_preserved = true := by
  rcases hwf with ⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, hraw_le, hesp,
                   hwf0, hwf1, hwf2, hdist, hconf, hpend⟩
  rcases hv with rfl | rfl | rfl
  · have hst0 := hst'.1 rfl; subst hst0
    rw [slotAt_0] at hocc hne_act hne_pend
    have hwf0_occ := hwf0; simp [SlotWF, hocc] at hwf0_occ
    have hbytes_pos : 0 < (slot0 st).esp_bytes.val := hwf0_occ.2.2.2.1
    have hraw_lt : rawEspUsed { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } < rawEspUsed st := by
      simp [rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hocc]; omega
    have hdist' : SlotsDistinctIds { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } := by
      refine ⟨by simp [slot0_mk, emptySlotVal], by simp [slot0_mk, emptySlotVal], by simp only [slot1_mk, slot2_mk]; exact hdist.2.2⟩
    have hlookup_ne : ∀ g, g ≠ (slot0 st).generation_id →
        findSlotSpec { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } g =
        findSlotSpec st g := by
      intro g hg; unfold findSlotSpec
      simp only [slot0_mk, slot1_mk, slot2_mk, emptySlotVal, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      by_cases hz : g = 0#u32
      · simp [hz]
      · simp only [hz, ↓reduceIte]
        have hn0 : ((slot0 st).occupied && ((slot0 st).generation_id == g)) = false := by
          simp [hocc, Ne.symm hg]
        simp [hn0]
    have hconf' : HasValidConfirmed { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne0 : aidx ≠ 0#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props haf
        rw [slotAt_0] at hgid; exact hne_act hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } aidx = slotAt st aidx := by
        rcases haidx with rfl | rfl | rfl
        · exact absurd rfl ha_ne0
        · simp [slotAt_1, slot1_mk]
        · simp [slotAt_2, slot2_mk]
      refine ⟨hanz, aidx, by rw [hlookup_ne _ (Ne.symm hne_act)]; exact haf, haidx,
              by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
    have hpend' : st.pending_trial_gen ≠ 0#u32 →
        st.pending_trial_gen ≠ st.active_confirmed_gen ∧
        ∃ pidx, findSlotSpec { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } st.pending_trial_gen = some pidx ∧
          ValidSlotIdx pidx ∧
          (slotAt { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } pidx).state = GenState.PendingTrial := by
      intro hpz
      have ⟨hpne, pidx, hpf, hpidx, hpst⟩ := hpend hpz
      have hp_ne0 : pidx ≠ 0#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props hpf
        rw [slotAt_0] at hgid; exact (hne_pend hpz) hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [emptySlotVal, slot1 st, slot2 st] } pidx = slotAt st pidx := by
        rcases hpidx with rfl | rfl | rfl
        · exact absurd rfl hp_ne0
        · simp [slotAt_1, slot1_mk]
        · simp [slotAt_2, slot2_mk]
      refine ⟨hpne, pidx, by rw [hlookup_ne _ (Ne.symm (hne_pend hpz))]; exact hpf, hpidx,
              by rw [hslot_eq]; exact hpst⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega,
             esp_headroom_mono hesp (by omega),
             by rw [slot0_mk]; exact emptySlotVal_wf _ _,
             by rw [slot1_mk]; exact hwf1,
             by rw [slot2_mk]; exact hwf2,
             hdist', hconf', hpend'⟩,
            hraw_lt, rfl, rfl, rfl, hs2a, hs2b⟩
  · have hst1 := hst'.2.1 rfl; subst hst1
    rw [slotAt_1] at hocc hne_act hne_pend
    have hwf1_occ := hwf1; simp [SlotWF, hocc] at hwf1_occ
    have hbytes_pos : 0 < (slot1 st).esp_bytes.val := hwf1_occ.2.2.2.1
    have hraw_lt : rawEspUsed { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } < rawEspUsed st := by
      simp [rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hocc]; omega
    have hdist' : SlotsDistinctIds { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } := by
      refine ⟨by simp [slot1_mk, emptySlotVal], by simp only [slot0_mk, slot2_mk]; exact hdist.2.1, by simp [slot1_mk, emptySlotVal]⟩
    have hlookup_ne : ∀ g, g ≠ (slot1 st).generation_id →
        findSlotSpec { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } g =
        findSlotSpec st g := by
      intro g hg; unfold findSlotSpec
      simp only [slot0_mk, slot1_mk, slot2_mk, emptySlotVal, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      by_cases hz : g = 0#u32
      · simp [hz]
      · simp only [hz, ↓reduceIte]
        have hn1 : ((slot1 st).occupied && ((slot1 st).generation_id == g)) = false := by
          simp [hocc, Ne.symm hg]
        simp [hn1]
    have hconf' : HasValidConfirmed { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne1 : aidx ≠ 1#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props haf
        rw [slotAt_1] at hgid; exact hne_act hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } aidx = slotAt st aidx := by
        rcases haidx with rfl | rfl | rfl
        · simp [slotAt_0, slot0_mk]
        · exact absurd rfl ha_ne1
        · simp [slotAt_2, slot2_mk]
      refine ⟨hanz, aidx, by rw [hlookup_ne _ (Ne.symm hne_act)]; exact haf, haidx,
              by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
    have hpend' : st.pending_trial_gen ≠ 0#u32 →
        st.pending_trial_gen ≠ st.active_confirmed_gen ∧
        ∃ pidx, findSlotSpec { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } st.pending_trial_gen = some pidx ∧
          ValidSlotIdx pidx ∧
          (slotAt { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } pidx).state = GenState.PendingTrial := by
      intro hpz
      have ⟨hpne, pidx, hpf, hpidx, hpst⟩ := hpend hpz
      have hp_ne1 : pidx ≠ 1#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props hpf
        rw [slotAt_1] at hgid; exact (hne_pend hpz) hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [slot0 st, emptySlotVal, slot2 st] } pidx = slotAt st pidx := by
        rcases hpidx with rfl | rfl | rfl
        · simp [slotAt_0, slot0_mk]
        · exact absurd rfl hp_ne1
        · simp [slotAt_2, slot2_mk]
      refine ⟨hpne, pidx, by rw [hlookup_ne _ (Ne.symm (hne_pend hpz))]; exact hpf, hpidx,
              by rw [hslot_eq]; exact hpst⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega,
             esp_headroom_mono hesp (by omega),
             by rw [slot0_mk]; exact hwf0,
             by rw [slot1_mk]; exact emptySlotVal_wf _ _,
             by rw [slot2_mk]; exact hwf2,
             hdist', hconf', hpend'⟩,
            hraw_lt, rfl, rfl, rfl, hs2a, hs2b⟩
  · have hst2 := hst'.2.2 rfl; subst hst2
    rw [slotAt_2] at hocc hne_act hne_pend
    have hwf2_occ := hwf2; simp [SlotWF, hocc] at hwf2_occ
    have hbytes_pos : 0 < (slot2 st).esp_bytes.val := hwf2_occ.2.2.2.1
    have hraw_lt : rawEspUsed { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } < rawEspUsed st := by
      simp [rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hocc]; omega
    have hdist' : SlotsDistinctIds { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } := by
      refine ⟨by simp only [slot0_mk, slot1_mk]; exact hdist.1, by simp [slot2_mk, emptySlotVal], by simp [slot2_mk, emptySlotVal]⟩
    have hlookup_ne : ∀ g, g ≠ (slot2 st).generation_id →
        findSlotSpec { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } g =
        findSlotSpec st g := by
      intro g hg; unfold findSlotSpec
      simp only [slot0_mk, slot1_mk, slot2_mk, emptySlotVal, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      by_cases hz : g = 0#u32
      · simp [hz]
      · simp only [hz, ↓reduceIte]
        have hn2 : ((slot2 st).occupied && ((slot2 st).generation_id == g)) = false := by
          simp [hocc, Ne.symm hg]
        simp [hn2]
    have hconf' : HasValidConfirmed { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne2 : aidx ≠ 2#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props haf
        rw [slotAt_2] at hgid; exact hne_act hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } aidx = slotAt st aidx := by
        rcases haidx with rfl | rfl | rfl
        · simp [slotAt_0, slot0_mk]
        · simp [slotAt_1, slot1_mk]
        · exact absurd rfl ha_ne2
      refine ⟨hanz, aidx, by rw [hlookup_ne _ (Ne.symm hne_act)]; exact haf, haidx,
              by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
    have hpend' : st.pending_trial_gen ≠ 0#u32 →
        st.pending_trial_gen ≠ st.active_confirmed_gen ∧
        ∃ pidx, findSlotSpec { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } st.pending_trial_gen = some pidx ∧
          ValidSlotIdx pidx ∧
          (slotAt { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } pidx).state = GenState.PendingTrial := by
      intro hpz
      have ⟨hpne, pidx, hpf, hpidx, hpst⟩ := hpend hpz
      have hp_ne2 : pidx ≠ 2#usize := by
        intro heq; subst heq; have ⟨_, _, _, hgid⟩ := findSlotSpec_some_props hpf
        rw [slotAt_2] at hgid; exact (hne_pend hpz) hgid
      have hslot_eq : slotAt { st with slots := Array.make 3#usize [slot0 st, slot1 st, emptySlotVal] } pidx = slotAt st pidx := by
        rcases hpidx with rfl | rfl | rfl
        · simp [slotAt_0, slot0_mk]
        · simp [slotAt_1, slot1_mk]
        · exact absurd rfl hp_ne2
      refine ⟨hpne, pidx, by rw [hlookup_ne _ (Ne.symm (hne_pend hpz))]; exact hpf, hpidx,
              by rw [hslot_eq]; exact hpst⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega,
             esp_headroom_mono hesp (by omega),
             by rw [slot0_mk]; exact hwf0,
             by rw [slot1_mk]; exact hwf1,
             by rw [slot2_mk]; exact emptySlotVal_wf _ _,
             hdist', hconf', hpend'⟩,
            hraw_lt, rfl, rfl, rfl, hs2a, hs2b⟩

-- ============================================================================
-- 5. GC Safety & `gc_prune_one` Preservation
-- ============================================================================

/-- Total specification of `gc_prune_one`: never panics, and whenever it returns `Ok st'`,
    preserves `WellFormed`, `active_confirmed_gen`, `pending_trial_gen`, `next_generation_id`,
    and Stage 2 backup while strictly reducing ESP usage. -/
@[local step]
theorem gc_prune_one_preserves_well_formed (st : BootSystemState) :
    gc_prune_one st ⦃ res =>
      ∀ st', res = core.result.Result.Ok st' →
        WellFormed st ∧ WellFormed st' ∧
        state_well_formed st' ⦃ b => b = true ⦄ ∧
        st'.active_confirmed_gen = st.active_confirmed_gen ∧
        st'.pending_trial_gen = st.pending_trial_gen ∧
        st'.next_generation_id = st.next_generation_id ∧
        st'.stage2_boot_bin_present = true ∧
        st'.stage2_boot_old_preserved = true ∧
        rawEspUsed st' < rawEspUsed st ⦄ := by
  unfold gc_prune_one
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, hbwf⟩
      cases bwf
      · simp
      · have hwf : WellFormed st := hbwf.mp rfl
        simp only [↓reduceIte]
        step as ⟨ov, hov⟩
        cases ov with
        | none => simp
        | some v =>
          rcases hov with ⟨hv_idx, ⟨_, hv_occ, _, hv_ne_act, hv_ne_pend, _⟩, _⟩
          step as ⟨es, hes⟩; subst hes
          step as ⟨st', hws0, hws1, hws2⟩
          intro st'' hres; cases hres
          have ⟨hwf', hraw_lt, hact', hpend', hnext', hs2a', hs2b'⟩ :=
            clear_slot_preserves_wf hwf hv_idx hv_occ hv_ne_act hv_ne_pend st' ⟨hws0, hws1, hws2⟩
          exact ⟨hwf, hwf', state_well_formed_of_wf hwf', hact', hpend', hnext', hs2a', hs2b', hraw_lt⟩

/-- Headline Theorem `gc_safety`:
    1. `select_gc_victim` never panics and never chooses `active_confirmed_gen`,
       `pending_trial_gen`, any `PendingTrial` slot, the mounted Snapper snapshot, or
       the active confirmed slot's Snapper snapshot; it always selects the strictly oldest
       (`minimum generation_id`) eligible slot.
    2. `gc_prune_one` never panics and preserves `state_well_formed`, `active_confirmed_gen`,
       `pending_trial_gen`, and `stage2_boot_old_preserved` while strictly reducing ESP bytes. -/
theorem gc_safety (st : BootSystemState) :
    select_gc_victim st ⦃ o =>
      ∀ idx, o = some idx →
        ValidSlotIdx idx ∧
        (slotAt st idx).occupied = true ∧
        (slotAt st idx).state ≠ GenState.PendingTrial ∧
        (slotAt st idx).generation_id ≠ st.active_confirmed_gen ∧
        (st.pending_trial_gen ≠ 0#u32 → (slotAt st idx).generation_id ≠ st.pending_trial_gen) ∧
        (st.mounted_snapper_id ≠ 0#u32 → (slotAt st idx).snapper_id ≠ st.mounted_snapper_id) ∧
        (∃ aidx, findSlotSpec st st.active_confirmed_gen = some aidx ∧
          ValidSlotIdx aidx ∧
          ((slotAt st aidx).snapper_id ≠ 0#u32 →
            (slotAt st idx).snapper_id ≠ (slotAt st aidx).snapper_id)) ∧
        (∀ j, ValidSlotIdx j → GcEligible st j →
          (slotAt st idx).generation_id.val ≤ (slotAt st j).generation_id.val) ⦄ ∧
    gc_prune_one st ⦃ res =>
      ∀ st', res = core.result.Result.Ok st' →
        state_well_formed st' ⦃ b => b = true ⦄ ∧
        st'.active_confirmed_gen = st.active_confirmed_gen ∧
        st'.pending_trial_gen = st.pending_trial_gen ∧
        st'.stage2_boot_old_preserved = true ∧
        rawEspUsed st' < rawEspUsed st ⦄ := by
  refine ⟨?_, ?_⟩
  · exact WP.spec_mono (select_gc_victim_spec st) fun o ho idx hsome => by
      subst hsome
      rcases ho with ⟨hidx, ⟨_, hocc, hnp, hna, hnpend, hnmnt, hact_snap⟩, hmin⟩
      exact ⟨hidx, hocc, hnp, hna, hnpend, hnmnt, hact_snap, hmin⟩
  · exact WP.spec_mono (gc_prune_one_preserves_well_formed st) fun res hres st' hok => by
      have ⟨_, _, hwf', hact', hpend', _, _, hs2b', hraw_lt⟩ := hres st' hok
      exact ⟨hwf', hact', hpend', hs2b', hraw_lt⟩

-- ============================================================================
-- 6. Staging, Confirmation & Rollback Monotonicity Theorems
-- ============================================================================

@[local step]
private theorem validate_new_trial_slot_spec (st : BootSystemState) (new_slot : GenerationSlot) :
    validate_new_trial_slot st new_slot ⦃ res =>
      res = core.result.Result.Ok () →
        new_slot.occupied = true ∧
        ProtocolArtifactsOk new_slot ∧
        SlotCmdlineDiskOk new_slot ∧
        0 < new_slot.esp_bytes.val ∧
        new_slot.esp_bytes.val ≤ MAX_ESP_BYTES.val ∧
        0 < new_slot.generation_id.val ∧
        st.next_generation_id.val ≤ new_slot.generation_id.val ∧
        new_slot.generation_id.val < U32.max ⦄ := by
  unfold validate_new_trial_slot
  cases hocc : new_slot.occupied
  · simp
  · simp only [↓reduceIte]
    cases hdtb : new_slot.has_dtb_path
    · simp only [Bool.false_eq_true, ↓reduceIte]
      cases hmd : new_slot.has_multi_disk_probe
      · simp only [Bool.false_eq_true, ↓reduceIte]
        cases htty : new_slot.has_console_tty0
        · simp
        · simp only [↓reduceIte]
          cases hply : new_slot.has_plymouth_ignore_serial
          · simp
          · simp only [↓reduceIte]
            cases hsub : new_slot.preserves_root_subvol_contract
            · simp
            · simp only [↓reduceIte]
              have hinner : ∀ (slot' : GenerationSlot), slot' = new_slot →
                  (new_slot.root_target = RootTarget.SnapshotRoOverlay → 0 < new_slot.snapper_id.val) →
                  (do
                    let b ← protocol_artifacts_valid slot'
                    if b = true then
                      if new_slot.lockstep_valid = true then
                        if new_slot.esp_bytes = 0#u64 then ok (core.result.Result.Err PolicyError.InvalidSlot)
                        else if new_slot.esp_bytes > MAX_ESP_BYTES then ok (core.result.Result.Err PolicyError.InvalidSlot)
                        else if new_slot.generation_id = 0#u32 then ok (core.result.Result.Err PolicyError.GenerationIdNotMonotonic)
                        else if new_slot.generation_id < st.next_generation_id then ok (core.result.Result.Err PolicyError.GenerationIdNotMonotonic)
                        else if new_slot.generation_id = U32_MAX_VAL then ok (core.result.Result.Err PolicyError.GenerationIdNotMonotonic)
                        else ok (core.result.Result.Ok ())
                      else ok (core.result.Result.Err PolicyError.InvalidSlot)
                    else ok (core.result.Result.Err PolicyError.InvalidSlot))
                  ⦃ res =>
                    res = core.result.Result.Ok () →
                      True ∧
                      ProtocolArtifactsOk new_slot ∧
                      SlotCmdlineDiskOk new_slot ∧
                      0 < new_slot.esp_bytes.val ∧
                      new_slot.esp_bytes.val ≤ MAX_ESP_BYTES.val ∧
                      0 < new_slot.generation_id.val ∧
                      st.next_generation_id.val ≤ new_slot.generation_id.val ∧
                      new_slot.generation_id.val < U32.max ⦄ := by
                intro slot' hseq hsnap
                subst slot'
                step as ⟨bpa, hbpa⟩
                cases bpa
                · simp
                · have hpa : ProtocolArtifactsOk new_slot := hbpa.mp rfl
                  simp only [↓reduceIte]
                  cases hlock : new_slot.lockstep_valid
                  · simp
                  · simp only [↓reduceIte]
                    by_cases hez : new_slot.esp_bytes = 0#u64
                    · simp [hez]
                    · simp only [hez, ↓reduceIte]
                      have hepos : 0 < new_slot.esp_bytes.val := by
                        have : new_slot.esp_bytes.val ≠ 0 := fun hz =>
                          hez (UScalar.eq_of_val_eq hz)
                        omega
                      by_cases hegt : new_slot.esp_bytes > MAX_ESP_BYTES
                      · simp [hegt]
                      · simp only [hegt, ↓reduceIte]
                        have hele : new_slot.esp_bytes.val ≤ MAX_ESP_BYTES.val := by
                          have : ¬ (MAX_ESP_BYTES.val < new_slot.esp_bytes.val) := hegt; omega
                        by_cases hgz : new_slot.generation_id = 0#u32
                        · simp [hgz]
                        · simp only [hgz, ↓reduceIte]
                          have hgpos : 0 < new_slot.generation_id.val := by
                            have : new_slot.generation_id.val ≠ 0 := fun hz =>
                              hgz (UScalar.eq_of_val_eq hz)
                            omega
                          by_cases hglt : new_slot.generation_id < st.next_generation_id
                          · simp [hglt]
                          · simp only [hglt, ↓reduceIte]
                            have hgle : st.next_generation_id.val ≤ new_slot.generation_id.val := by
                              have : ¬ (new_slot.generation_id.val < st.next_generation_id.val) := hglt; omega
                            by_cases hgmax : new_slot.generation_id = U32_MAX_VAL
                            · simp [hgmax]
                            · simp only [hgmax, ↓reduceIte, spec_ok]
                              have hgltmax : new_slot.generation_id.val < U32.max := by
                                have hmax := u32_max_val_eq
                                have hb := u32_val_le_max new_slot.generation_id
                                have hne : new_slot.generation_id.val ≠ U32_MAX_VAL.val := fun heq =>
                                  hgmax (UScalar.eq_of_val_eq heq)
                                omega
                              intro _
                              exact ⟨hpa, ⟨hdtb, hmd, htty, hply, hsub, hlock, hsnap⟩,
                                     hepos, hele, hgpos, hgle, hgltmax⟩
              have hrt_spec :
                  (match new_slot.root_target with
                   | RootTarget.NormalRwRoot => ok (RootTarget.NormalRwRoot, true)
                   | RootTarget.SnapshotRoOverlay => ok (RootTarget.SnapshotRoOverlay, decide (new_slot.snapper_id > 0#u32)))
                  ⦃ p => p.1 = new_slot.root_target ∧
                    (p.2 = true ↔ (new_slot.root_target = RootTarget.SnapshotRoOverlay → 0 < new_slot.snapper_id.val)) ⦄ := by
                cases hrt : new_slot.root_target
                · simp
                · simp
              apply WP.spec_bind hrt_spec
              rintro ⟨rt, root_snap_ok⟩ ⟨hrt_eq, hsnap_iff⟩
              dsimp only at hrt_eq hsnap_iff ⊢
              cases root_snap_ok
              · simp
              · have hsnap : new_slot.root_target = RootTarget.SnapshotRoOverlay → 0 < new_slot.snapper_id.val :=
                  hsnap_iff.mp rfl
                change (if true = true then _ else _) ⦃ _ ⦄
                simp only [↓reduceIte]
                cases hraw : new_slot.has_raw_kernel_and_initrd
                · simp only [Bool.false_eq_true, ↓reduceIte]
                  exact hinner _ (by cases new_slot; simp_all) hsnap
                · simp only [↓reduceIte]
                  cases huki : new_slot.has_uki
                  · simp only [Bool.false_eq_true, ↓reduceIte]
                    exact hinner _ (by cases new_slot; simp_all) hsnap
                  · simp
      · simp
    · simp

/-- Core helper proving that placing a validated `PendingTrial` slot into an empty slot of
    a well-formed state with `pending_trial_gen = 0` and sufficient ESP headroom yields a
    well-formed state preserving `active_confirmed_gen` and `stage2_boot_old_preserved`. -/
private theorem place_trial_preserves_wf
    {work_st : BootSystemState} {new_slot : GenerationSlot} {idx : Std.Usize}
    {placed : BootSystemState} {next_gen_id : Std.U32}
    (hwf : WellFormed work_st)
    (hpend0 : work_st.pending_trial_gen = 0#u32)
    (hidx : ValidSlotIdx idx)
    (hempty : (slotAt work_st idx).occupied = false)
    (hfits_le : rawEspUsed work_st + new_slot.esp_bytes.val ≤ U64.max)
    (hfits_esp : EspHeadroomOk work_st.esp.total_bytes.val (rawEspUsed work_st + new_slot.esp_bytes.val))
    (hpa : ProtocolArtifactsOk new_slot)
    (hcd : SlotCmdlineDiskOk new_slot)
    (hepos : 0 < new_slot.esp_bytes.val)
    (hele : new_slot.esp_bytes.val ≤ MAX_ESP_BYTES.val)
    (hgpos : 0 < new_slot.generation_id.val)
    (hgle : work_st.next_generation_id.val ≤ new_slot.generation_id.val)
    (hnext : next_gen_id.val = new_slot.generation_id.val + 1)
    (hplaced :
      (idx = 0#usize → placed = { work_st with slots := Array.make 3#usize [{ new_slot with occupied := true, state := GenState.PendingTrial }, slot1 work_st, slot2 work_st] }) ∧
      (idx = 1#usize → placed = { work_st with slots := Array.make 3#usize [slot0 work_st, { new_slot with occupied := true, state := GenState.PendingTrial }, slot2 work_st] }) ∧
      (idx = 2#usize → placed = { work_st with slots := Array.make 3#usize [slot0 work_st, slot1 work_st, { new_slot with occupied := true, state := GenState.PendingTrial }] })) :
    let st' := { placed with pending_trial_gen := new_slot.generation_id, next_generation_id := next_gen_id }
    WellFormed st' ∧
    st'.active_confirmed_gen = work_st.active_confirmed_gen ∧
    st'.pending_trial_gen = new_slot.generation_id ∧
    st'.pending_trial_gen ≠ st'.active_confirmed_gen ∧
    st'.stage2_boot_bin_present = true ∧
    st'.stage2_boot_old_preserved = true ∧
    st'.next_generation_id.val = new_slot.generation_id.val + 1 := by
  rcases hwf with ⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, _, _,
                   hwf0, hwf1, hwf2, hdist, hconf, _⟩
  set staged : GenerationSlot := { new_slot with occupied := true, state := GenState.PendingTrial }
  have hstaged_wf : SlotWF staged new_slot.generation_id next_gen_id := by
    unfold SlotWF
    simp only [staged, ↓reduceIte]
    refine ⟨hgpos, by omega, (fun hc => by cases hc), hepos, hele, ?_, ?_, fun _ => trivial⟩
    · simpa [ProtocolArtifactsOk, staged] using hpa
    · simpa [SlotCmdlineDiskOk, staged] using hcd
  have lift_old_wf : ∀ s, SlotWF s 0#u32 work_st.next_generation_id →
      SlotWF s new_slot.generation_id next_gen_id := by
    intro s hs; unfold SlotWF at hs ⊢
    cases hocc : s.occupied
    · simpa [hocc] using hs
    · simp only [hocc, ↓reduceIte] at hs ⊢
      rcases hs with ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩
      refine ⟨h1, by omega, h3, h4, h5, h6, h7, ?_⟩
      intro hst_p; have h0 := h8 hst_p; rw [h0] at h1; simp at h1
  have old_lt_new : ∀ s, SlotWF s 0#u32 work_st.next_generation_id → s.occupied = true →
      s.generation_id ≠ new_slot.generation_id := by
    intro s hs hocc heq
    simp [SlotWF, hocc] at hs
    have : s.generation_id.val < work_st.next_generation_id.val := hs.2.1
    rw [heq] at this; omega
  have hnew_nz : new_slot.generation_id ≠ 0#u32 := by
    intro h; rw [h] at hgpos; simp at hgpos
  have hact_ne_new : new_slot.generation_id ≠ work_st.active_confirmed_gen := by
    rcases hconf with ⟨_, aidx, haf, haidx, _, _⟩
    have ⟨_, _, haocc, hagid⟩ := findSlotSpec_some_props haf
    have hne : (slotAt work_st aidx).generation_id ≠ new_slot.generation_id := by
      rcases haidx with rfl | rfl | rfl
      · rw [slotAt_0] at haocc ⊢; exact old_lt_new _ (by simpa [hpend0] using hwf0) haocc
      · rw [slotAt_1] at haocc ⊢; exact old_lt_new _ (by simpa [hpend0] using hwf1) haocc
      · rw [slotAt_2] at haocc ⊢; exact old_lt_new _ (by simpa [hpend0] using hwf2) haocc
    rw [hagid] at hne; exact Ne.symm hne
  rcases hidx with rfl | rfl | rfl
  · have hp0 := hplaced.1 rfl; subst hp0
    rw [slotAt_0] at hempty
    set st0 : BootSystemState := { work_st with slots := (Array.make 3#usize [staged, slot1 work_st, slot2 work_st]), pending_trial_gen := new_slot.generation_id, next_generation_id := next_gen_id }
    have hraw_eq : rawEspUsed st0 = rawEspUsed work_st + new_slot.esp_bytes.val := by
      simp [st0, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, staged, hempty]; omega
    have hdist' : SlotsDistinctIds st0 := by
      refine ⟨?_, ?_, ?_⟩
      · intro _ ho1; simp only [st0, slot0_mk, slot1_mk, staged] at ho1 ⊢
        exact Ne.symm (old_lt_new _ (by simpa [hpend0] using hwf1) ho1)
      · intro _ ho2; simp only [st0, slot0_mk, slot2_mk, staged] at ho2 ⊢
        exact Ne.symm (old_lt_new _ (by simpa [hpend0] using hwf2) ho2)
      · simp only [st0, slot1_mk, slot2_mk]; exact hdist.2.2
    have hconf' : HasValidConfirmed st0 := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne0 : aidx ≠ 0#usize := by
        intro heq; subst heq; rw [slotAt_0] at haocc; rw [hempty] at haocc; cases haocc
      have hslot_eq : slotAt st0 aidx = slotAt work_st aidx := by
        rcases haidx with rfl | rfl | rfl
        · exact absurd rfl ha_ne0
        · simp [st0, slotAt_1, slot1_mk]
        · simp [st0, slotAt_2, slot2_mk]
      have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
      refine ⟨hanz, aidx, ?_, haidx, ?_⟩
      · exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
      · simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, by rw [hraw_eq]; exact hfits_esp,
             by simp only [st0, slot0_mk]; exact hstaged_wf,
             by simp only [st0, slot1_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf1),
             by simp only [st0, slot2_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf2),
             hdist', hconf', ?_⟩,
            rfl, rfl, hact_ne_new, hs2a, hs2b, hnext⟩
    intro _
    refine ⟨hact_ne_new, 0#usize, ?_, Or.inl rfl, by simp [st0, slotAt_0, slot0_mk, staged]⟩
    exact findSlotSpec_of_distinct hdist' hnew_nz (Or.inl rfl)
      (by simp [st0, slotAt_0, slot0_mk, staged]) (by simp [st0, slotAt_0, slot0_mk, staged])
  · have hp1 := hplaced.2.1 rfl; subst hp1
    rw [slotAt_1] at hempty
    set st1 : BootSystemState := { work_st with slots := (Array.make 3#usize [slot0 work_st, staged, slot2 work_st]), pending_trial_gen := new_slot.generation_id, next_generation_id := next_gen_id }
    have hraw_eq : rawEspUsed st1 = rawEspUsed work_st + new_slot.esp_bytes.val := by
      simp [st1, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, staged, hempty]; omega
    have hdist' : SlotsDistinctIds st1 := by
      refine ⟨?_, ?_, ?_⟩
      · intro ho0 _; simp only [st1, slot0_mk, slot1_mk, staged] at ho0 ⊢
        exact old_lt_new _ (by simpa [hpend0] using hwf0) ho0
      · simp only [st1, slot0_mk, slot2_mk]; exact hdist.2.1
      · intro _ ho2; simp only [st1, slot1_mk, slot2_mk, staged] at ho2 ⊢
        exact Ne.symm (old_lt_new _ (by simpa [hpend0] using hwf2) ho2)
    have hconf' : HasValidConfirmed st1 := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne1 : aidx ≠ 1#usize := by
        intro heq; subst heq; rw [slotAt_1] at haocc; rw [hempty] at haocc; cases haocc
      have hslot_eq : slotAt st1 aidx = slotAt work_st aidx := by
        rcases haidx with rfl | rfl | rfl
        · simp [st1, slotAt_0, slot0_mk]
        · exact absurd rfl ha_ne1
        · simp [st1, slotAt_2, slot2_mk]
      have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
      refine ⟨hanz, aidx, ?_, haidx, ?_⟩
      · exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
      · simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, by rw [hraw_eq]; exact hfits_esp,
             by simp only [st1, slot0_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf0),
             by simp only [st1, slot1_mk]; exact hstaged_wf,
             by simp only [st1, slot2_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf2),
             hdist', hconf', ?_⟩,
            rfl, rfl, hact_ne_new, hs2a, hs2b, hnext⟩
    intro _
    refine ⟨hact_ne_new, 1#usize, ?_, Or.inr (Or.inl rfl), by simp [st1, slotAt_1, slot1_mk, staged]⟩
    exact findSlotSpec_of_distinct hdist' hnew_nz (Or.inr (Or.inl rfl))
      (by simp [st1, slotAt_1, slot1_mk, staged]) (by simp [st1, slotAt_1, slot1_mk, staged])
  · have hp2 := hplaced.2.2 rfl; subst hp2
    rw [slotAt_2] at hempty
    set st2 : BootSystemState := { work_st with slots := (Array.make 3#usize [slot0 work_st, slot1 work_st, staged]), pending_trial_gen := new_slot.generation_id, next_generation_id := next_gen_id }
    have hraw_eq : rawEspUsed st2 = rawEspUsed work_st + new_slot.esp_bytes.val := by
      simp [st2, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, staged, hempty]
    have hdist' : SlotsDistinctIds st2 := by
      refine ⟨?_, ?_, ?_⟩
      · simp only [st2, slot0_mk, slot1_mk]; exact hdist.1
      · intro ho0 _; simp only [st2, slot0_mk, slot2_mk, staged] at ho0 ⊢
        exact old_lt_new _ (by simpa [hpend0] using hwf0) ho0
      · intro ho1 _; simp only [st2, slot1_mk, slot2_mk, staged] at ho1 ⊢
        exact old_lt_new _ (by simpa [hpend0] using hwf1) ho1
    have hconf' : HasValidConfirmed st2 := by
      rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
      have ha_ne2 : aidx ≠ 2#usize := by
        intro heq; subst heq; rw [slotAt_2] at haocc; rw [hempty] at haocc; cases haocc
      have hslot_eq : slotAt st2 aidx = slotAt work_st aidx := by
        rcases haidx with rfl | rfl | rfl
        · simp [st2, slotAt_0, slot0_mk]
        · simp [st2, slotAt_1, slot1_mk]
        · exact absurd rfl ha_ne2
      have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
      refine ⟨hanz, aidx, ?_, haidx, ?_⟩
      · exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
      · simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩
    refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, by rw [hraw_eq]; exact hfits_esp,
             by simp only [st2, slot0_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf0),
             by simp only [st2, slot1_mk]; exact lift_old_wf _ (by simpa [hpend0] using hwf1),
             by simp only [st2, slot2_mk]; exact hstaged_wf,
             hdist', hconf', ?_⟩,
            rfl, rfl, hact_ne_new, hs2a, hs2b, hnext⟩
    intro _
    refine ⟨hact_ne_new, 2#usize, ?_, Or.inr (Or.inr rfl), by simp [st2, slotAt_2, slot2_mk, staged]⟩
    exact findSlotSpec_of_distinct hdist' hnew_nz (Or.inr (Or.inr rfl))
      (by simp [st2, slotAt_2, slot2_mk, staged]) (by simp [st2, slotAt_2, slot2_mk, staged])

/-- `stage_trial` is total (never panics or overflows), preserves `state_well_formed`,
    keeps `active_confirmed_gen` (Limine `default_entry`) strictly unchanged, sets
    `pending_trial_gen = new_slot.generation_id`, preserves `stage2_boot_old_preserved`,
    and strictly advances `next_generation_id`. -/
@[local step]
theorem stage_trial_preserves_confirmed_default (st : BootSystemState) (new_slot : GenerationSlot) :
    stage_trial st new_slot ⦃ res =>
      ∀ st', res = core.result.Result.Ok st' →
        state_well_formed st' ⦃ b => b = true ⦄ ∧
        st'.active_confirmed_gen = st.active_confirmed_gen ∧
        limine_default_gen st' ⦃ g => g = st.active_confirmed_gen ⦄ ∧
        st'.pending_trial_gen = new_slot.generation_id ∧
        st'.pending_trial_gen ≠ st'.active_confirmed_gen ∧
        st'.stage2_boot_bin_present = true ∧
        st'.stage2_boot_old_preserved = true ∧
        st.next_generation_id.val ≤ new_slot.generation_id.val ∧
        st'.next_generation_id.val = new_slot.generation_id.val + 1 ⦄ := by
  unfold stage_trial
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, hbwf⟩
      cases bwf
      · simp
      · have hwf : WellFormed st := hbwf.mp rfl
        simp only [↓reduceIte]
        by_cases hpend0 : st.pending_trial_gen = 0#u32
        · have hpz' : (st.pending_trial_gen != 0#u32) = false := by simp [hpend0]
          simp only [hpz', Bool.false_eq_true, ↓reduceIte]
          step as ⟨rval, hrval⟩
          cases rval with
          | Err e => simp
          | Ok u =>
            cases u
            have ⟨_, hpa, hcd, hepos, hele, hgpos, hgle, hgltmax⟩ := hrval rfl
            have hgc_step : ∀ (err_no_gc : PolicyError),
                (do
                  let r1 ← gc_prune_one st
                  match r1 with
                  | core.result.Result.Ok pruned =>
                    let o1 ← find_empty_slot pruned
                    match o1 with
                    | none => ok (core.result.Result.Err PolicyError.MaxGenerationsReached)
                    | some i =>
                      let b1 ← fits_esp_with_extra pruned new_slot.esp_bytes
                      if b1 = true then
                        let placed ← with_slot pruned i { new_slot with occupied := true, state := GenState.PendingTrial }
                        let next_gen_id ← new_slot.generation_id + 1#u32
                        ok (core.result.Result.Ok
                          { placed with pending_trial_gen := new_slot.generation_id, next_generation_id := next_gen_id })
                      else ok (core.result.Result.Err PolicyError.InsufficientEspHeadroom)
                  | core.result.Result.Err _ =>
                    ok (core.result.Result.Err err_no_gc))
                ⦃ res =>
                  ∀ st', res = core.result.Result.Ok st' →
                    state_well_formed st' ⦃ b => b = true ⦄ ∧
                    st'.active_confirmed_gen = st.active_confirmed_gen ∧
                    limine_default_gen st' ⦃ g => g = st.active_confirmed_gen ⦄ ∧
                    st'.pending_trial_gen = new_slot.generation_id ∧
                    st'.pending_trial_gen ≠ st'.active_confirmed_gen ∧
                    st'.stage2_boot_bin_present = true ∧
                    st'.stage2_boot_old_preserved = true ∧
                    st.next_generation_id.val ≤ new_slot.generation_id.val ∧
                    st'.next_generation_id.val = new_slot.generation_id.val + 1 ⦄ := by
              intro err_no_gc
              step as ⟨r1, hr1⟩
              cases r1 with
              | Err _ => simp
              | Ok pruned =>
                dsimp only
                have ⟨_, hwf_pr, _, hact_pr, hpend_pr, hnext_pr, _, _, _⟩ := hr1 pruned rfl
                step as ⟨o1, ho1_some, _⟩
                cases o1 with
                | none => simp
                | some idx1 =>
                  dsimp only
                  have ⟨hidx1, hempty1⟩ := ho1_some idx1 rfl
                  step as ⟨b1, hb1⟩
                  cases b1
                  · simp
                  · have ⟨hfits_le1, hfits_esp1⟩ := hb1.mp rfl
                    simp only [↓reduceIte]
                    step as ⟨placed, hpl0, hpl1, hpl2⟩
                    have hsum_le : new_slot.generation_id.val + 1 ≤ U32.max := by omega
                    step as ⟨next_gen_id, hng⟩
                    intro st' hok; cases hok
                    have ⟨hwf', hact', hpt', hne', hs2a', hs2b', hnext'⟩ :=
                      place_trial_preserves_wf hwf_pr (hpend_pr.trans hpend0) hidx1 hempty1
                        hfits_le1 hfits_esp1 hpa hcd hepos hele hgpos (by rw [hnext_pr]; exact hgle) hng ⟨hpl0, hpl1, hpl2⟩
                    rw [hact_pr] at hact'
                    exact ⟨state_well_formed_of_wf hwf', hact', by simp only [limine_default_gen, spec_ok]; exact hact',
                           hpt', hne', hs2a', hs2b', hgle, hnext'⟩
            step as ⟨oe, hoe_some, _⟩
            cases oe with
            | none =>
              dsimp only
              apply WP.spec_bind (by simp : ok false ⦃ hf => hf = false ⦄)
              intro has_free hhf; subst hhf
              step as ⟨_, _⟩
              simp only [Bool.false_eq_true, ↓reduceIte]
              exact hgc_step PolicyError.MaxGenerationsReached
            | some idx =>
              dsimp only
              have ⟨hidx, hempty⟩ := hoe_some idx rfl
              apply WP.spec_bind (by simp : ok true ⦃ hf => hf = true ⦄)
              intro has_free hhf; subst hhf
              step as ⟨bfit, hbfit⟩
              simp only [↓reduceIte]
              cases bfit
              · simp only [Bool.false_eq_true, ↓reduceIte]
                exact hgc_step PolicyError.InsufficientEspHeadroom
              · have ⟨hfits_le, hfits_esp⟩ := hbfit.mp rfl
                simp only [↓reduceIte]
                step as ⟨placed, hpl0, hpl1, hpl2⟩
                have hsum_le : new_slot.generation_id.val + 1 ≤ U32.max := by omega
                step as ⟨next_gen_id, hng⟩
                intro st' hok; cases hok
                have ⟨hwf', hact', hpt', hne', hs2a', hs2b', hnext'⟩ :=
                  place_trial_preserves_wf hwf hpend0 hidx hempty
                    hfits_le hfits_esp hpa hcd hepos hele hgpos hgle hng ⟨hpl0, hpl1, hpl2⟩
                exact ⟨state_well_formed_of_wf hwf', hact', by simp only [limine_default_gen, spec_ok]; exact hact',
                       hpt', hne', hs2a', hs2b', hgle, hnext'⟩
        · have hpne : (st.pending_trial_gen != 0#u32) = true := bne_iff_ne.mpr hpend0
          simp [hpne]

/-- `abort_or_rollback_trial` is total (never panics), removes the broken pending trial,
    clears `pending_trial_gen = 0`, and preserves `state_well_formed`, `active_confirmed_gen`,
    Limine `default_entry`, `has_valid_confirmed_gen`, and `stage2_boot_old_preserved`. -/
@[local step]
theorem abort_trial_preserves_confirmed (st : BootSystemState) :
    abort_or_rollback_trial st ⦃ res =>
      ∀ st', res = core.result.Result.Ok st' →
        state_well_formed st' ⦃ b => b = true ⦄ ∧
        st'.active_confirmed_gen = st.active_confirmed_gen ∧
        limine_default_gen st' ⦃ g => g = st.active_confirmed_gen ⦄ ∧
        st'.pending_trial_gen = 0#u32 ∧
        find_slot_by_gen st' st.pending_trial_gen ⦃ o => o = none ⦄ ∧
        has_valid_confirmed_gen st' ⦃ b => b = true ⦄ ∧
        st'.stage2_boot_bin_present = true ∧
        st'.stage2_boot_old_preserved = true ∧
        st'.next_generation_id = st.next_generation_id ⦄ := by
  unfold abort_or_rollback_trial
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, hbwf⟩
      cases bwf
      · simp
      · have hwf : WellFormed st := hbwf.mp rfl
        simp only [↓reduceIte]
        by_cases hpz : st.pending_trial_gen = 0#u32
        · simp [hpz]
        · simp only [hpz, ↓reduceIte]
          step as ⟨op, hop⟩; subst hop
          rcases hwf with ⟨hsch, _, _, htot_pos, htot_le, hbase_le, hraw_le, hesp,
                           hwf0, hwf1, hwf2, hdist, hconf, hpend⟩
          have ⟨hp_ne_act, pidx, hpf, hpidx, _⟩ := hpend hpz
          rw [hpf]
          step as ⟨es, hes⟩; subst hes
          step as ⟨cleared, hcl0, hcl1, hcl2⟩
          intro st' hok; cases hok
          have ⟨_, _, hpocc, hpgid⟩ := findSlotSpec_some_props hpf
          have ⟨h01, h02, h12⟩ := hdist
          have other_not_pending : ∀ s, SlotWF s st.pending_trial_gen st.next_generation_id →
              (s.occupied = true → s.generation_id ≠ st.pending_trial_gen) →
              SlotWF s 0#u32 st.next_generation_id := by
            intro s hs hne; unfold SlotWF at hs ⊢
            cases hocc : s.occupied
            · simpa [hocc] using hs
            · simp only [hocc, ↓reduceIte] at hs ⊢
              rcases hs with ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩
              exact ⟨h1, h2, h3, h4, h5, h6, h7, fun hsp => absurd (h8 hsp) (hne hocc)⟩
          have hcore : WellFormed { cleared with pending_trial_gen := 0#u32 } ∧
              findSlotSpec { cleared with pending_trial_gen := 0#u32 } st.pending_trial_gen = none ∧
              ({ cleared with pending_trial_gen := 0#u32 }).active_confirmed_gen = st.active_confirmed_gen ∧
              ({ cleared with pending_trial_gen := 0#u32 }).stage2_boot_bin_present = true ∧
              ({ cleared with pending_trial_gen := 0#u32 }).stage2_boot_old_preserved = true ∧
              ({ cleared with pending_trial_gen := 0#u32 }).next_generation_id = st.next_generation_id := by
            rcases hpidx with rfl | rfl | rfl
            · have hc0 := hcl0 rfl; subst hc0
              rw [slotAt_0] at hpocc hpgid
              set st0 : BootSystemState := { st with slots := (Array.make 3#usize [emptySlotVal, slot1 st, slot2 st]), pending_trial_gen := 0#u32 }
              have hraw_le' : rawEspUsed st0 ≤ rawEspUsed st := by
                simp [st0, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hpocc]
              have hne1 : (slot1 st).occupied = true → (slot1 st).generation_id ≠ st.pending_trial_gen :=
                fun ho1 heq => h01 hpocc ho1 (hpgid.trans heq.symm)
              have hne2 : (slot2 st).occupied = true → (slot2 st).generation_id ≠ st.pending_trial_gen :=
                fun ho2 heq => h02 hpocc ho2 (hpgid.trans heq.symm)
              have hdist' : SlotsDistinctIds st0 := by
                refine ⟨by simp [st0, slot0_mk, emptySlotVal], by simp [st0, slot0_mk, emptySlotVal], by simp only [st0, slot1_mk, slot2_mk]; exact h12⟩
              have hconf' : HasValidConfirmed st0 := by
                rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
                have ha_ne0 : aidx ≠ 0#usize := by
                  intro heq; subst heq; have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                  rw [slotAt_0] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                have hslot_eq : slotAt st0 aidx = slotAt st aidx := by
                  rcases haidx with rfl | rfl | rfl
                  · exact absurd rfl ha_ne0
                  · simp [st0, slotAt_1, slot1_mk]
                  · simp [st0, slotAt_2, slot2_mk]
                have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                refine ⟨hanz, aidx, ?_, haidx, by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
                exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
              refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, esp_headroom_mono hesp hraw_le',
                       by simp only [st0, slot0_mk]; exact emptySlotVal_wf _ _,
                       by simp only [st0, slot1_mk]; exact other_not_pending _ hwf1 hne1,
                       by simp only [st0, slot2_mk]; exact other_not_pending _ hwf2 hne2,
                       hdist', hconf', fun hc => absurd rfl hc⟩,
                      findSlotSpec_none_of_all_ne (by simp [st0, slot0_mk, emptySlotVal]) (by simp only [st0, slot1_mk]; exact hne1) (by simp only [st0, slot2_mk]; exact hne2),
                      rfl, hs2a, hs2b, rfl⟩
            · have hc1 := hcl1 rfl; subst hc1
              rw [slotAt_1] at hpocc hpgid
              set st1 : BootSystemState := { st with slots := (Array.make 3#usize [slot0 st, emptySlotVal, slot2 st]), pending_trial_gen := 0#u32 }
              have hraw_le' : rawEspUsed st1 ≤ rawEspUsed st := by
                simp [st1, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hpocc]
              have hne0 : (slot0 st).occupied = true → (slot0 st).generation_id ≠ st.pending_trial_gen :=
                fun ho0 heq => h01 ho0 hpocc (heq.trans hpgid.symm)
              have hne2 : (slot2 st).occupied = true → (slot2 st).generation_id ≠ st.pending_trial_gen :=
                fun ho2 heq => h12 hpocc ho2 (hpgid.trans heq.symm)
              have hdist' : SlotsDistinctIds st1 := by
                refine ⟨by simp [st1, slot1_mk, emptySlotVal], by simp only [st1, slot0_mk, slot2_mk]; exact h02, by simp [st1, slot1_mk, emptySlotVal]⟩
              have hconf' : HasValidConfirmed st1 := by
                rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
                have ha_ne1 : aidx ≠ 1#usize := by
                  intro heq; subst heq; have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                  rw [slotAt_1] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                have hslot_eq : slotAt st1 aidx = slotAt st aidx := by
                  rcases haidx with rfl | rfl | rfl
                  · simp [st1, slotAt_0, slot0_mk]
                  · exact absurd rfl ha_ne1
                  · simp [st1, slotAt_2, slot2_mk]
                have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                refine ⟨hanz, aidx, ?_, haidx, by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
                exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
              refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, esp_headroom_mono hesp hraw_le',
                       by simp only [st1, slot0_mk]; exact other_not_pending _ hwf0 hne0,
                       by simp only [st1, slot1_mk]; exact emptySlotVal_wf _ _,
                       by simp only [st1, slot2_mk]; exact other_not_pending _ hwf2 hne2,
                       hdist', hconf', fun hc => absurd rfl hc⟩,
                      findSlotSpec_none_of_all_ne (by simp only [st1, slot0_mk]; exact hne0) (by simp [st1, slot1_mk, emptySlotVal]) (by simp only [st1, slot2_mk]; exact hne2),
                      rfl, hs2a, hs2b, rfl⟩
            · have hc2 := hcl2 rfl; subst hc2
              rw [slotAt_2] at hpocc hpgid
              set st2 : BootSystemState := { st with slots := (Array.make 3#usize [slot0 st, slot1 st, emptySlotVal]), pending_trial_gen := 0#u32 }
              have hraw_le' : rawEspUsed st2 ≤ rawEspUsed st := by
                simp [st2, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, emptySlotVal, hpocc]
              have hne0 : (slot0 st).occupied = true → (slot0 st).generation_id ≠ st.pending_trial_gen :=
                fun ho0 heq => h02 ho0 hpocc (heq.trans hpgid.symm)
              have hne1 : (slot1 st).occupied = true → (slot1 st).generation_id ≠ st.pending_trial_gen :=
                fun ho1 heq => h12 ho1 hpocc (heq.trans hpgid.symm)
              have hdist' : SlotsDistinctIds st2 := by
                refine ⟨by simp only [st2, slot0_mk, slot1_mk]; exact h01, by simp [st2, slot2_mk, emptySlotVal], by simp [st2, slot2_mk, emptySlotVal]⟩
              have hconf' : HasValidConfirmed st2 := by
                rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, hapos, hale, hapa, hacd⟩
                have ha_ne2 : aidx ≠ 2#usize := by
                  intro heq; subst heq; have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                  rw [slotAt_2] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                have hslot_eq : slotAt st2 aidx = slotAt st aidx := by
                  rcases haidx with rfl | rfl | rfl
                  · simp [st2, slotAt_0, slot0_mk]
                  · simp [st2, slotAt_1, slot1_mk]
                  · exact absurd rfl ha_ne2
                have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                refine ⟨hanz, aidx, ?_, haidx, by simp only [hslot_eq]; exact ⟨haocc, hast, hapos, hale, hapa, hacd⟩⟩
                exact findSlotSpec_of_distinct hdist' hanz haidx (by rw [hslot_eq]; exact haocc) (by rw [hslot_eq]; exact hagid)
              refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by omega, esp_headroom_mono hesp hraw_le',
                       by simp only [st2, slot0_mk]; exact other_not_pending _ hwf0 hne0,
                       by simp only [st2, slot1_mk]; exact other_not_pending _ hwf1 hne1,
                       by simp only [st2, slot2_mk]; exact emptySlotVal_wf _ _,
                       hdist', hconf', fun hc => absurd rfl hc⟩,
                      findSlotSpec_none_of_all_ne (by simp only [st2, slot0_mk]; exact hne0) (by simp only [st2, slot1_mk]; exact hne1) (by simp [st2, slot2_mk, emptySlotVal]),
                      rfl, hs2a, hs2b, rfl⟩
          rcases hcore with ⟨hwf', hfind_none, hact', hs2a', hs2b', hnext'⟩
          refine ⟨state_well_formed_of_wf hwf', hact', by simp only [limine_default_gen, spec_ok]; exact hact', rfl,
                  WP.spec_mono (find_slot_by_gen_spec _ _) (fun _ ho => ho.trans hfind_none),
                  WP.spec_mono (has_valid_confirmed_gen_iff _) (fun _ hiff => hiff.mpr hwf'.2.2.2.2.2.2.2.2.2.2.2.2.1),
                  hs2a', hs2b', hnext'⟩

/-- `confirm_trial` is total (never panics), requires `fsck.vfat -a` exit code `0 | 1`
    and exact generation match, preserves `state_well_formed` and `stage2_boot_old_preserved`,
    promotes `booted_gen_id` to `active_confirmed_gen`, clears `pending_trial_gen = 0`,
    and keeps the previous confirmed generation intact as a `Confirmed` fallback slot. -/
@[local step]
theorem confirm_trial_preserves_well_formed (st : BootSystemState)
    (booted_gen_id fsck_code : Std.U32) :
    confirm_trial st booted_gen_id fsck_code ⦃ res =>
      ∀ st', res = core.result.Result.Ok st' →
        (fsck_code = 0#u32 ∨ fsck_code = 1#u32) ∧
        booted_gen_id = st.pending_trial_gen ∧
        st.pending_trial_gen ≠ 0#u32 ∧
        state_well_formed st' ⦃ b => b = true ⦄ ∧
        st'.active_confirmed_gen = booted_gen_id ∧
        limine_default_gen st' ⦃ g => g = booted_gen_id ⦄ ∧
        st'.pending_trial_gen = 0#u32 ∧
        (∃ prevIdx, find_slot_by_gen st' st.active_confirmed_gen ⦃ o => o = some prevIdx ⦄ ∧
          (slotAt st' prevIdx).state = GenState.Confirmed) ∧
        st'.stage2_boot_bin_present = true ∧
        st'.stage2_boot_old_preserved = true ⦄ := by
  unfold confirm_trial
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, hbwf⟩
      cases bwf
      · simp
      · have hwf : WellFormed st := hbwf.mp rfl
        simp only [↓reduceIte]
        step as ⟨bfsck, hbfsck⟩
        cases bfsck
        · simp
        · have hfsck_ok : fsck_code = 0#u32 ∨ fsck_code = 1#u32 := hbfsck.mp rfl
          simp only [↓reduceIte]
          by_cases hpz : st.pending_trial_gen = 0#u32
          · simp [hpz]
          · simp only [hpz, ↓reduceIte]
            by_cases hbe : booted_gen_id = st.pending_trial_gen
            · subst hbe
              have hbe' : (st.pending_trial_gen != st.pending_trial_gen) = false := by simp
              simp only [hbe', Bool.false_eq_true, ↓reduceIte]
              step as ⟨op, hop⟩; subst hop
              rcases hwf with ⟨hsch, _, _, htot_pos, htot_le, hbase_le, hraw_le, hesp,
                               hwf0, hwf1, hwf2, hdist, hconf, hpend⟩
              have ⟨hp_ne_act, pidx, hpf, hpidx, hpst⟩ := hpend hpz
              rw [hpf]
              step as ⟨ogs, hogs_some, hogs_none⟩
              cases ogs with
              | none => exfalso; exact (hogs_none.mp rfl) hpidx
              | some s =>
                dsimp only
                have ⟨_, hs_eq⟩ := hogs_some s rfl
                subst hs_eq
                step as ⟨bp, hbp⟩
                cases bp
                · simp
                · simp only [↓reduceIte]
                  step as ⟨updated, hupd0, hupd1, hupd2⟩
                  intro st' hok; cases hok
                  have ⟨_, _, hpocc, hpgid⟩ := findSlotSpec_some_props hpf
                  have ⟨h01, h02, h12⟩ := hdist
                  have other_not_pending : ∀ sl, SlotWF sl st.pending_trial_gen st.next_generation_id →
                      (sl.occupied = true → sl.generation_id ≠ st.pending_trial_gen) →
                      SlotWF sl 0#u32 st.next_generation_id := by
                    intro sl hsl hne; unfold SlotWF at hsl ⊢
                    cases ho : sl.occupied
                    · simpa [ho] using hsl
                    · simp only [ho, ↓reduceIte] at hsl ⊢
                      rcases hsl with ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩
                      exact ⟨h1, h2, h3, h4, h5, h6, h7, fun hsp => absurd (h8 hsp) (hne ho)⟩
                  have promote_wf : ∀ sl, SlotWF sl st.pending_trial_gen st.next_generation_id →
                      sl.occupied = true →
                      SlotWF { sl with state := GenState.Confirmed } 0#u32 st.next_generation_id := by
                    intro sl hsl ho; unfold SlotWF at hsl ⊢
                    simp only [ho, ↓reduceIte] at hsl ⊢
                    rcases hsl with ⟨h1, h2, _, h4, h5, h6, h7, _⟩
                    exact ⟨h1, h2, (fun hc => by cases hc), h4, h5, (by simpa [ProtocolArtifactsOk] using h6),
                           (by simpa [SlotCmdlineDiskOk] using h7), (fun hc => by cases hc)⟩
                  have promote_slot_props : ∀ sl, SlotWF sl st.pending_trial_gen st.next_generation_id →
                      sl.occupied = true →
                      let slc := { sl with state := GenState.Confirmed }
                      slc.occupied = true ∧ slc.state = GenState.Confirmed ∧
                      0 < slc.esp_bytes.val ∧ slc.esp_bytes.val ≤ MAX_ESP_BYTES.val ∧
                      ProtocolArtifactsOk slc ∧ SlotCmdlineDiskOk slc := by
                    intro sl hsl ho
                    simp only [SlotWF, ho, ↓reduceIte] at hsl
                    rcases hsl with ⟨_, _, _, h4, h5, h6, h7, _⟩
                    exact ⟨ho, rfl, h4, h5, by simpa [ProtocolArtifactsOk] using h6, by simpa [SlotCmdlineDiskOk] using h7⟩
                  rcases hconf with ⟨hanz, aidx, haf, haidx, haocc, hast, _, _, _, _⟩
                  have ⟨_, _, _, hagid⟩ := findSlotSpec_some_props haf
                  have hcore :
                      WellFormed { updated with active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 } ∧
                      (∃ prevIdx, findSlotSpec { updated with active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 } st.active_confirmed_gen = some prevIdx ∧
                        (slotAt { updated with active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 } prevIdx).state = GenState.Confirmed) ∧
                      updated.stage2_boot_bin_present = true ∧
                      updated.stage2_boot_old_preserved = true := by
                    rcases hpidx with rfl | rfl | rfl
                    · have hu0 := hupd0 rfl; subst hu0
                      rw [slotAt_0] at hpocc hpgid
                      set st0 : BootSystemState := { st with slots := (Array.make 3#usize [{ slotAt st 0#usize with state := GenState.Confirmed }, slot1 st, slot2 st]), active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 }
                      have hraw_eq : rawEspUsed st0 = rawEspUsed st := by
                        simp [st0, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, slotAt_0]
                      have hne1 : (slot1 st).occupied = true → (slot1 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho1 heq => h01 hpocc ho1 (hpgid.trans heq.symm)
                      have hne2 : (slot2 st).occupied = true → (slot2 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho2 heq => h02 hpocc ho2 (hpgid.trans heq.symm)
                      have hdist' : SlotsDistinctIds st0 := by
                        simpa [st0, SlotsDistinctIds, slot0_mk, slot1_mk, slot2_mk, slotAt_0] using hdist
                      have hnew_conf : HasValidConfirmed st0 := by
                        refine ⟨hpz, 0#usize, ?_, Or.inl rfl, ?_⟩
                        · exact findSlotSpec_of_distinct hdist' hpz (Or.inl rfl)
                            (by simp [st0, slotAt_0, slot0_mk, hpocc]) (by simp [st0, slotAt_0, slot0_mk, hpgid])
                        · simpa [st0, slotAt_0, slot0_mk] using promote_slot_props (slot0 st) hwf0 hpocc
                      have ha_ne0 : aidx ≠ 0#usize := by
                        intro heq; subst heq; rw [slotAt_0] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                      have hprev_eq : slotAt st0 aidx = slotAt st aidx := by
                        rcases haidx with rfl | rfl | rfl
                        · exact absurd rfl ha_ne0
                        · simp [st0, slotAt_1, slot1_mk]
                        · simp [st0, slotAt_2, slot2_mk]
                      refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by rw [hraw_eq]; exact hraw_le, by rw [hraw_eq]; exact hesp,
                               by simp only [st0, slot0_mk, slotAt_0]; exact promote_wf _ hwf0 hpocc,
                               by simp only [st0, slot1_mk]; exact other_not_pending _ hwf1 hne1,
                               by simp only [st0, slot2_mk]; exact other_not_pending _ hwf2 hne2,
                               hdist', hnew_conf, fun hc => absurd rfl hc⟩,
                              ⟨aidx, findSlotSpec_of_distinct hdist' hanz haidx (by rw [hprev_eq]; exact haocc) (by rw [hprev_eq]; exact hagid),
                               by rw [hprev_eq]; exact hast⟩, hs2a, hs2b⟩
                    · have hu1 := hupd1 rfl; subst hu1
                      rw [slotAt_1] at hpocc hpgid
                      set st1 : BootSystemState := { st with slots := (Array.make 3#usize [slot0 st, { slotAt st 1#usize with state := GenState.Confirmed }, slot2 st]), active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 }
                      have hraw_eq : rawEspUsed st1 = rawEspUsed st := by
                        simp [st1, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, slotAt_1]
                      have hne0 : (slot0 st).occupied = true → (slot0 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho0 heq => h01 ho0 hpocc (heq.trans hpgid.symm)
                      have hne2 : (slot2 st).occupied = true → (slot2 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho2 heq => h12 hpocc ho2 (hpgid.trans heq.symm)
                      have hdist' : SlotsDistinctIds st1 := by
                        simpa [st1, SlotsDistinctIds, slot0_mk, slot1_mk, slot2_mk, slotAt_1] using hdist
                      have hnew_conf : HasValidConfirmed st1 := by
                        refine ⟨hpz, 1#usize, ?_, Or.inr (Or.inl rfl), ?_⟩
                        · exact findSlotSpec_of_distinct hdist' hpz (Or.inr (Or.inl rfl))
                            (by simp [st1, slotAt_1, slot1_mk, hpocc]) (by simp [st1, slotAt_1, slot1_mk, hpgid])
                        · simpa [st1, slotAt_1, slot1_mk] using promote_slot_props (slot1 st) hwf1 hpocc
                      have ha_ne1 : aidx ≠ 1#usize := by
                        intro heq; subst heq; rw [slotAt_1] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                      have hprev_eq : slotAt st1 aidx = slotAt st aidx := by
                        rcases haidx with rfl | rfl | rfl
                        · simp [st1, slotAt_0, slot0_mk]
                        · exact absurd rfl ha_ne1
                        · simp [st1, slotAt_2, slot2_mk]
                      refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by rw [hraw_eq]; exact hraw_le, by rw [hraw_eq]; exact hesp,
                               by simp only [st1, slot0_mk]; exact other_not_pending _ hwf0 hne0,
                               by simp only [st1, slot1_mk, slotAt_1]; exact promote_wf _ hwf1 hpocc,
                               by simp only [st1, slot2_mk]; exact other_not_pending _ hwf2 hne2,
                               hdist', hnew_conf, fun hc => absurd rfl hc⟩,
                              ⟨aidx, findSlotSpec_of_distinct hdist' hanz haidx (by rw [hprev_eq]; exact haocc) (by rw [hprev_eq]; exact hagid),
                               by rw [hprev_eq]; exact hast⟩, hs2a, hs2b⟩
                    · have hu2 := hupd2 rfl; subst hu2
                      rw [slotAt_2] at hpocc hpgid
                      set st2 : BootSystemState := { st with slots := (Array.make 3#usize [slot0 st, slot1 st, { slotAt st 2#usize with state := GenState.Confirmed }]), active_confirmed_gen := st.pending_trial_gen, pending_trial_gen := 0#u32 }
                      have hraw_eq : rawEspUsed st2 = rawEspUsed st := by
                        simp [st2, rawEspUsed, slotBytes, slot0_mk, slot1_mk, slot2_mk, slotAt_2]
                      have hne0 : (slot0 st).occupied = true → (slot0 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho0 heq => h02 ho0 hpocc (heq.trans hpgid.symm)
                      have hne1 : (slot1 st).occupied = true → (slot1 st).generation_id ≠ st.pending_trial_gen :=
                        fun ho1 heq => h12 ho1 hpocc (heq.trans hpgid.symm)
                      have hdist' : SlotsDistinctIds st2 := by
                        simpa [st2, SlotsDistinctIds, slot0_mk, slot1_mk, slot2_mk, slotAt_2] using hdist
                      have hnew_conf : HasValidConfirmed st2 := by
                        refine ⟨hpz, 2#usize, ?_, Or.inr (Or.inr rfl), ?_⟩
                        · exact findSlotSpec_of_distinct hdist' hpz (Or.inr (Or.inr rfl))
                            (by simp [st2, slotAt_2, slot2_mk, hpocc]) (by simp [st2, slotAt_2, slot2_mk, hpgid])
                        · simpa [st2, slotAt_2, slot2_mk] using promote_slot_props (slot2 st) hwf2 hpocc
                      have ha_ne2 : aidx ≠ 2#usize := by
                        intro heq; subst heq; rw [slotAt_2] at hagid; exact hp_ne_act (hpgid.symm.trans hagid)
                      have hprev_eq : slotAt st2 aidx = slotAt st aidx := by
                        rcases haidx with rfl | rfl | rfl
                        · simp [st2, slotAt_0, slot0_mk]
                        · simp [st2, slotAt_1, slot1_mk]
                        · exact absurd rfl ha_ne2
                      refine ⟨⟨hsch, hs2a, hs2b, htot_pos, htot_le, hbase_le, by rw [hraw_eq]; exact hraw_le, by rw [hraw_eq]; exact hesp,
                               by simp only [st2, slot0_mk]; exact other_not_pending _ hwf0 hne0,
                               by simp only [st2, slot1_mk]; exact other_not_pending _ hwf1 hne1,
                               by simp only [st2, slot2_mk, slotAt_2]; exact promote_wf _ hwf2 hpocc,
                               hdist', hnew_conf, fun hc => absurd rfl hc⟩,
                              ⟨aidx, findSlotSpec_of_distinct hdist' hanz haidx (by rw [hprev_eq]; exact haocc) (by rw [hprev_eq]; exact hagid),
                               by rw [hprev_eq]; exact hast⟩, hs2a, hs2b⟩
                  rcases hcore with ⟨hwf', ⟨prevIdx, hprev_f, hprev_st⟩, hs2a', hs2b'⟩
                  exact ⟨hfsck_ok, hpz, state_well_formed_of_wf hwf', rfl,
                         by simp [limine_default_gen], rfl,
                         ⟨prevIdx, WP.spec_mono (find_slot_by_gen_spec _ _) (fun _ ho => ho.trans hprev_f), hprev_st⟩,
                         hs2a', hs2b'⟩
            · have hbe' : (booted_gen_id != st.pending_trial_gen) = true := bne_iff_ne.mpr hbe
              simp [hbe']

/-- Headline Theorem `rollback_monotonicity`:
    End-to-end rollback monotonicity & default-entry pinning across staging,
    failed-trial rollback (composed 2-step sequence), and post-boot confirmation. -/
theorem rollback_monotonicity :
    (∀ st, limine_default_gen st ⦃ g => g = st.active_confirmed_gen ⦄) ∧
    (∀ st new_slot,
      (do
        let r1 ← stage_trial st new_slot
        match r1 with
        | core.result.Result.Err e => ok (core.result.Result.Err e)
        | core.result.Result.Ok st_staged =>
          let r2 ← abort_or_rollback_trial st_staged
          match r2 with
          | core.result.Result.Err e => ok (core.result.Result.Err e)
          | core.result.Result.Ok st_rb => ok (core.result.Result.Ok (st_staged, st_rb)))
      ⦃ res =>
        ∀ st_staged st_rb, res = core.result.Result.Ok (st_staged, st_rb) →
          limine_default_gen st_staged ⦃ g => g = st.active_confirmed_gen ⦄ ∧
          limine_default_gen st_rb ⦃ g => g = st.active_confirmed_gen ⦄ ∧
          state_well_formed st_staged ⦃ b => b = true ⦄ ∧
          state_well_formed st_rb ⦃ b => b = true ⦄ ∧
          st_rb.pending_trial_gen = 0#u32 ∧
          find_slot_by_gen st_rb new_slot.generation_id ⦃ o => o = none ⦄ ∧
          st_rb.stage2_boot_old_preserved = true ∧
          st.next_generation_id.val < st_rb.next_generation_id.val ⦄) ∧
    (∀ st g fsck,
      confirm_trial st g fsck ⦃ res =>
        ∀ st', res = core.result.Result.Ok st' →
          (fsck = 0#u32 ∨ fsck = 1#u32) ∧
          state_well_formed st' ⦃ b => b = true ⦄ ∧
          limine_default_gen st' ⦃ d => d = g ⦄ ∧
          st'.pending_trial_gen = 0#u32 ∧
          st'.stage2_boot_old_preserved = true ∧
          ∃ prevIdx, find_slot_by_gen st' st.active_confirmed_gen ⦃ o => o = some prevIdx ⦄ ∧
            (slotAt st' prevIdx).state = GenState.Confirmed ⦄) := by
  refine ⟨fun _ => by simp [limine_default_gen], ?_, ?_⟩
  · intro st new_slot
    step as ⟨r1, hr1⟩
    cases r1 with
    | Err _ => simp
    | Ok st_staged =>
      have ⟨hwf_s, hact_s, hdef_s, hpt_s, _, _, _, hge_s, hnext_s⟩ := hr1 st_staged rfl
      step as ⟨r2, hr2⟩
      cases r2 with
      | Err _ => simp
      | Ok st_rb =>
        have ⟨hwf_r, hact_r, hdef_r, hpt_r, hfind_r, _, _, hs2_r, hnext_r⟩ := hr2 st_rb rfl
        simp only [spec_ok]
        intro s1 s2 heq; cases heq
        refine ⟨hdef_s, ?_, hwf_s, hwf_r, hpt_r, ?_, hs2_r, ?_⟩
        · simpa [hact_s] using hdef_r
        · simpa [hpt_s] using hfind_r
        · rw [hnext_r, hnext_s]; omega
  · intro st g fsck
    exact WP.spec_mono (confirm_trial_preserves_well_formed st g fsck) fun res hres st' hok => by
      have ⟨hfsck, _, _, hwf', _, hdef', hpt', hprev, _, hs2'⟩ := hres st' hok
      exact ⟨hfsck, hwf', hdef', hpt', hs2', hprev⟩

-- ============================================================================
-- 7. Dynamic ESP Quota Boundedness & Physical `j516s` Hardware Witnesses
-- ============================================================================

/-- Headline Theorem `esp_quota_bounded`:
    Every well-formed state satisfies both the `≤ 3` slot bound and the dynamic
    `≥ 30%` free byte-level ESP quota without integer overflow. -/
theorem esp_quota_bounded (st : BootSystemState)
    (hwf_ok : state_well_formed st ⦃ b => b = true ⦄) :
    active_slot_count st ⦃ c => c.val ≤ MAX_GENERATIONS.val ⦄ ∧
    esp_used_bytes st ⦃ o =>
      ∃ u, o = some u ∧
        0 < st.esp.total_bytes.val ∧
        st.esp.total_bytes.val ≤ MAX_ESP_BYTES.val ∧
        u.val ≤ st.esp.total_bytes.val ∧
        (st.esp.total_bytes.val - u.val) * 100 ≥ st.esp.total_bytes.val * MIN_ESP_FREE_PCT.val ⦄ := by
  have hwf := wf_of_state_well_formed hwf_ok
  rcases hwf with ⟨_, _, _, _, _, _, hraw_le, ⟨hpos, hmax, hle, hpct⟩, _⟩
  refine ⟨?_, ?_⟩
  · exact WP.spec_mono (active_slot_count_spec st) fun _ hc => hc.2
  · exact WP.spec_mono (esp_used_bytes_spec st) fun o ⟨ho_some, ho_none⟩ => by
      cases o with
      | none => exfalso; have hgt := ho_none.mp rfl; omega
      | some u =>
        have hu := ho_some u rfl
        exact ⟨u, rfl, hpos, hmax, by omega, by omega⟩

/-- Concrete hardware witness: physical `j516s` (`511 MiB` FAT32 ESP, `230 MiB` fixed
    firmware baseline, `58 MiB`/gen) cleanly accommodates **2 full NullG generations**
    (`362,807,296` B used, `~32.3% >= 30%` free). -/
theorem j516s_511mib_two_slots_ok :
    esp_headroom_ok J516S_ESP_TOTAL_BYTES 362807296#u64 ⦃ b => b = true ⦄ := by
  exact WP.spec_mono (esp_headroom_ok_iff J516S_ESP_TOTAL_BYTES 362807296#u64) fun b hiff => by
    apply hiff.mpr
    unfold EspHeadroomOk
    simp only [J516S_ESP_TOTAL_BYTES, MAX_ESP_BYTES, MIN_ESP_FREE_PCT]
    decide

/-- Concrete hardware witness: physical `j516s` (`511 MiB` FAT32 ESP, `230 MiB` fixed
    firmware baseline, `58 MiB`/gen) **rejects 3 concurrent generations**
    (`423,624,704` B used, `~20.9% < 30%` free), proving dynamic byte-headroom enforcement
    prevents ESP exhaustion even below the 3-slot cap. -/
theorem j516s_511mib_three_slots_rejected :
    esp_headroom_ok J516S_ESP_TOTAL_BYTES 423624704#u64 ⦃ b => b = false ⦄ := by
  exact WP.spec_mono (esp_headroom_ok_iff J516S_ESP_TOTAL_BYTES 423624704#u64) fun b hiff => by
    cases b
    · rfl
    · exfalso
      have h := hiff.mp rfl
      unfold EspHeadroomOk at h
      simp only [J516S_ESP_TOTAL_BYTES, MAX_ESP_BYTES, MIN_ESP_FREE_PCT] at h
      rcases h with ⟨_, _, _, hpct⟩
      simp at hpct

/-- Concrete hardware witness: a `640 MiB` (`671,088,640` B) ESP with `j516s`'s `230 MiB`
    fixed baseline cleanly fits **all 3 NullG generations** (`423,624,704` B used,
    `~36.9% >= 30%` free). -/
theorem esp_640mib_three_slots_ok :
    esp_headroom_ok 671088640#u64 423624704#u64 ⦃ b => b = true ⦄ := by
  exact WP.spec_mono (esp_headroom_ok_iff 671088640#u64 423624704#u64) fun b hiff => by
    apply hiff.mpr
    unfold EspHeadroomOk
    simp only [MAX_ESP_BYTES, MIN_ESP_FREE_PCT]
    decide

-- ============================================================================
-- 8. Cmdline, Disk, Protocol, Stage 2 & `fsck.vfat` Invariants
-- ============================================================================

/-- `confirm_trial` fails closed for every `fsck.vfat -a` exit code `≥ 2`. -/
theorem confirm_trial_rejects_fsck_ge_2 (st : BootSystemState) (g fsck_code : Std.U32)
    (hbad : 2 ≤ fsck_code.val) :
    confirm_trial st g fsck_code ⦃ res => ∀ st', res ≠ core.result.Result.Ok st' ⦄ := by
  exact WP.spec_mono (confirm_trial_preserves_well_formed st g fsck_code) fun res hres st' hok => by
    have ⟨hfsck, _⟩ := hres st' hok
    rcases hfsck with rfl | rfl <;> simp at hbad

/-- `stage_trial` unconditionally rejects any candidate generation with `has_dtb_path = true`. -/
theorem stage_trial_rejects_dtb_path (st : BootSystemState) (new_slot : GenerationSlot)
    (hdtb : new_slot.has_dtb_path = true) :
    stage_trial st new_slot ⦃ res => ∀ st', res ≠ core.result.Result.Ok st' ⦄ := by
  unfold stage_trial
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, _⟩
      cases bwf
      · simp
      · simp only [↓reduceIte]
        by_cases hpz : st.pending_trial_gen = 0#u32
        · have hpz' : (st.pending_trial_gen != 0#u32) = false := by simp [hpz]
          simp only [hpz', Bool.false_eq_true, ↓reduceIte]
          step as ⟨rval, hrval⟩
          cases rval with
          | Err _ => simp
          | Ok u =>
            cases u
            exfalso
            have ⟨_, _, hcd, _⟩ := hrval rfl
            have h1 := hcd.1
            rw [hdtb] at h1; cases h1
        · have hpne : (st.pending_trial_gen != 0#u32) = true := bne_iff_ne.mpr hpz
          simp [hpne]

/-- `stage_trial` unconditionally rejects CTXR double storage
    (`has_raw_kernel_and_initrd = true ∧ has_uki = true`). -/
theorem stage_trial_rejects_ctxr_double_storage (st : BootSystemState) (new_slot : GenerationSlot)
    (hraw : new_slot.has_raw_kernel_and_initrd = true) (huki : new_slot.has_uki = true) :
    stage_trial st new_slot ⦃ res => ∀ st', res ≠ core.result.Result.Ok st' ⦄ := by
  unfold stage_trial
  cases hs2a : st.stage2_boot_bin_present
  · simp
  · simp only [↓reduceIte]
    cases hs2b : st.stage2_boot_old_preserved
    · simp
    · simp only [↓reduceIte]
      step as ⟨bwf, _⟩
      cases bwf
      · simp
      · simp only [↓reduceIte]
        by_cases hpz : st.pending_trial_gen = 0#u32
        · have hpz' : (st.pending_trial_gen != 0#u32) = false := by simp [hpz]
          simp only [hpz', Bool.false_eq_true, ↓reduceIte]
          step as ⟨rval, hrval⟩
          cases rval with
          | Err _ => simp
          | Ok u =>
            cases u
            exfalso
            have ⟨_, hpa, _⟩ := hrval rfl
            unfold ProtocolArtifactsOk at hpa
            cases hp : new_slot.protocol <;> simp [hp, hraw, huki] at hpa
        · have hpne : (st.pending_trial_gen != 0#u32) = true := bne_iff_ne.mpr hpz
          simp [hpne]

/-- Headline Theorem `cmdline_and_disk_invariants`:
    In every well-formed `BootSystemState`:
    - Schema version equals `SCHEMA_VERSION` (`1`),
    - Stage 2 `m1n1/boot.bin` and `m1n1/boot.bin.old` are preserved,
    - Every occupied slot has zero `dtb_path`, zero multi-disk probing, required
      `console=tty0` + `plymouth.ignore-serial-consoles`, `aurora-btrfs-v1`
      subvolume contract preserved, lockstep validity, positive Snapper ID on
      `SnapshotRoOverlay`, and mutually exclusive single-representation protocol
      artifacts (zero CTXR double storage),
    - `fsck.vfat -a` accepts strictly `0 | 1` and fails closed on `≥ 2`. -/
theorem cmdline_and_disk_invariants (st : BootSystemState)
    (hwf_ok : state_well_formed st ⦃ b => b = true ⦄) :
    st.schema_version = SCHEMA_VERSION ∧
    st.stage2_boot_bin_present = true ∧
    st.stage2_boot_old_preserved = true ∧
    (∀ idx, ValidSlotIdx idx → (slotAt st idx).occupied = true →
      let s := slotAt st idx
      s.has_dtb_path = false ∧
      s.has_multi_disk_probe = false ∧
      s.has_console_tty0 = true ∧
      s.has_plymouth_ignore_serial = true ∧
      s.preserves_root_subvol_contract = true ∧
      s.lockstep_valid = true ∧
      (s.root_target = RootTarget.SnapshotRoOverlay → 0 < s.snapper_id.val) ∧
      ProtocolArtifactsOk s ∧
      ¬ (s.has_raw_kernel_and_initrd = true ∧ s.has_uki = true)) ∧
    (∀ code : Std.U32, fsck_vfat_exit_ok code ⦃ b => b = true ↔ (code = 0#u32 ∨ code = 1#u32) ⦄) := by
  have hwf := wf_of_state_well_formed hwf_ok
  rcases hwf with ⟨hsch, hs2a, hs2b, _, _, _, _, _, hwf0, hwf1, hwf2, _⟩
  refine ⟨hsch, hs2a, hs2b, ?_, fsck_vfat_exit_ok_iff⟩
  intro idx hidx hocc
  have hslot_wf : SlotWF (slotAt st idx) st.pending_trial_gen st.next_generation_id := by
    rcases hidx with rfl | rfl | rfl
    · rw [slotAt_0]; exact hwf0
    · rw [slotAt_1]; exact hwf1
    · rw [slotAt_2]; exact hwf2
  simp only [SlotWF, hocc, ↓reduceIte] at hslot_wf
  rcases hslot_wf with ⟨_, _, _, _, _, hpa, ⟨hdtb, hmd, htty, hply, hsub, hlock, hsnap⟩, _⟩
  have hno_dup : ¬ ((slotAt st idx).has_raw_kernel_and_initrd = true ∧ (slotAt st idx).has_uki = true) := by
    intro ⟨hr, hu⟩
    unfold ProtocolArtifactsOk at hpa
    cases hp : (slotAt st idx).protocol <;> simp [hp, hr, hu] at hpa
  exact ⟨hdtb, hmd, htty, hply, hsub, hlock, hsnap, hpa, hno_dup⟩

end Proofs.BootPolicyProofs
