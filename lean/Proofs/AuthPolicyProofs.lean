import Aeneas
import Generated.AuthPolicyCore

/-!
# Proofs.AuthPolicyProofs — Formal Security Proofs for `auth-policy-core`

Mechanically proves NullG v3.2 authentication, single-password LUKS2 SSO keyring
revocation, single-human-user discovery, fail-closed `ext_session_lock_v1`
state-machine, OOM-protection, and restricted initrd unlock invariants directly
over the Charon + Aeneas extracted `#![no_std]` Rust core in
`Generated.AuthPolicyCore` (`auth_policy_core.*`):

1. **LUKS2 SSO Keyring Revocation (`decide_cryptkey_action`):**
   - `greeter_never_revokes_cryptkey` (eliminates the `PAM_USER=greeter` premature wipe race)
   - `root_never_revokes_cryptkey` & `system_uid_never_revokes_cryptkey`
   - `non_open_session_never_revokes_cryptkey` & `missing_key_never_revokes_cryptkey`
   - `human_open_session_always_revokes_cryptkey` & biconditional `cryptkey_revoke_iff`
2. **Single-Human-User Discovery Fold (`step_single_user_fold`):**
   - `ineligible_candidate_preserves_fold`
   - `first_eligible_selects_unique`
   - `second_eligible_forces_ambiguous` (multi-user systems ALWAYS prompt interactively)
   - `ambiguous_is_absorbing`
   - `single_user_fold_invariant_preserved`
3. **Fail-Closed `ext_session_lock_v1` State Machine (`evaluate_lock_transition`):**
   - `failed_closed_is_absorbing`
   - `finished_before_unlocking_always_fails_closed`
   - `unlock_destroy_iff_auth_success`
   - `vt_release_iff_unlock_destroy_ok`
   - `locked_phase_reaches_unlocked_iff_destroy_ok`
   - `compositor_locked_requires_vt_and_surface`
   - `auth_denied_and_error_keep_locked`
   - `full_verified_lock_unlock_trace`
4. **OOM Protection & Keyring TTL Bounds:**
   - `oom_protected_iff_bounds`, `oom_protected_implies_valid`, `oom_above_minus_900_rejected`
   - `cryptkey_ttl_valid_iff`, `cryptkey_ttl_witnesses`
5. **Restricted Initramfs Unlock Shell (`decide_initrd_command`):**
   - `initrd_rejects_arbitrary_command`, `initrd_rejects_invalid_argc`
   - `initrd_status_always_runs_status`, `initrd_unlock_pipe_vs_tty`
6. **Fail-Closed `systemd-logind` Sleep/Lid-Close Lock Guard (`evaluate_sleep_guard`):**
   - `sleep_lock_timeout_valid_iff`, `sleep_lock_timeout_witnesses`
   - `sleep_guard_never_releases_while_unlocked`, `sleep_guard_release_iff`
   - `sleep_guard_unlocked_sleep_always_starts_lock`, `sleep_guard_lock_failure_holds_fail_closed`
   - `sleep_guard_resume_always_rearms`, `sleep_guard_manual_lock_never_releases`
   - `sleep_guard_full_suspend_resume_trace`

Verified with `lake env leanchecker`, **0 `sorryAx`**, **0 `Lean.ofReduceBool`**,
and standard axioms only (`⊆ {propext, Classical.choice, Quot.sound}`).
-/

namespace Proofs.AuthPolicyProofs

open Aeneas Aeneas.Std Result WP
open auth_policy_core

set_option maxHeartbeats 800000

private theorem ok_bind_eq {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← ok x; f y) = f x :=
  Aeneas.Std.bind_tc_ok x f

/-! ## 1. Human UID & LUKS2 SSO Keyring Revocation Theorems -/

private theorem human_uid_min_val : HUMAN_UID_MIN = 1000#u32 := by
  unfold HUMAN_UID_MIN; rfl

private theorem human_uid_max_val : HUMAN_UID_MAX_EXCLUSIVE = 60000#u32 := by
  unfold HUMAN_UID_MAX_EXCLUSIVE; rfl

private theorem oom_min_val : OOM_SCORE_MIN = (-1000)#i32 := by
  unfold OOM_SCORE_MIN; rfl

private theorem oom_req_val : OOM_SCORE_REQUIRED_MAX = (-900)#i32 := by
  unfold OOM_SCORE_REQUIRED_MAX; rfl

private theorem oom_max_val : OOM_SCORE_MAX = 1000#i32 := by
  unfold OOM_SCORE_MAX; rfl

private theorem cryptkey_ttl_max_val : CRYPTKEY_TTL_MAX_SECS = 120#u32 := by
  unfold CRYPTKEY_TTL_MAX_SECS; rfl

private theorem sleep_lock_timeout_max_val : SLEEP_LOCK_TIMEOUT_MAX_SECS = 15#u32 := by
  unfold SLEEP_LOCK_TIMEOUT_MAX_SECS; rfl

theorem is_human_uid_iff (uid : Std.U32) :
    is_human_uid uid = ok true ↔ (1000#u32 ≤ uid ∧ uid < 60000#u32) := by
  unfold is_human_uid
  rw [human_uid_min_val, human_uid_max_val]
  by_cases h1 : uid ≥ 1000#u32
  · simp [h1]
  · simp [h1]

theorem is_human_uid_false_of_out_of_range (uid : Std.U32)
    (h : uid < 1000#u32 ∨ 60000#u32 ≤ uid) :
    is_human_uid uid = ok false := by
  unfold is_human_uid
  rw [human_uid_min_val, human_uid_max_val]
  rcases h with hlt | hge
  · have hnot : ¬ (uid ≥ 1000#u32) := by scalar_tac
    simp [hnot]
  · by_cases h1 : uid ≥ 1000#u32
    · have hnot : ¬ (uid < 60000#u32) := by scalar_tac
      simp [h1, hnot]
    · simp [h1]

theorem is_human_uid_total (uid : Std.U32) :
    ∃ b : Bool, is_human_uid uid = ok b := by
  unfold is_human_uid
  split_ifs <;> exact ⟨_, rfl⟩

/-- **Theorem 1 (`greeter_never_revokes_cryptkey`):**
    When `is_greeter = true`, `decide_cryptkey_action` ALWAYS returns `Keep`,
    mathematically eliminating premature LUKS2 keyring revocation during `greetd`'s
    temporary greeter TTY session. -/
theorem greeter_never_revokes_cryptkey
    (hook : PamSessionHook) (uid : Std.U32) (key_present : Bool) :
    decide_cryptkey_action hook uid true key_present = ok CryptkeyAction.Keep := by
  cases hook <;> simp [decide_cryptkey_action]

/-- **Theorem 2 (`root_never_revokes_cryptkey`):**
    UID 0 (`root`) NEVER revokes the `user:cryptsetup` keyring token. -/
theorem root_never_revokes_cryptkey
    (hook : PamSessionHook) (is_greeter key_present : Bool) :
    decide_cryptkey_action hook 0#u32 is_greeter key_present = ok CryptkeyAction.Keep := by
  have h0 : is_human_uid 0#u32 = ok false :=
    is_human_uid_false_of_out_of_range 0#u32 (Or.inl (by scalar_tac))
  cases hook <;> cases is_greeter <;> simp [decide_cryptkey_action, h0]

/-- **Theorem 3 (`system_uid_never_revokes_cryptkey`):**
    Any system/daemon/reserved UID outside `[1000, 60000)` NEVER revokes `cryptsetup`. -/
theorem system_uid_never_revokes_cryptkey
    (hook : PamSessionHook) (uid : Std.U32) (is_greeter key_present : Bool)
    (hsys : uid < 1000#u32 ∨ 60000#u32 ≤ uid) :
    decide_cryptkey_action hook uid is_greeter key_present = ok CryptkeyAction.Keep := by
  have hfalse : is_human_uid uid = ok false := is_human_uid_false_of_out_of_range uid hsys
  cases hook <;> cases is_greeter <;> simp [decide_cryptkey_action, hfalse]

/-- **Theorem 4 (`non_open_session_never_revokes_cryptkey`):**
    Non-`OpenSession` PAM hooks (`CloseSession`, `Auth`, `Other`) NEVER revoke `cryptsetup`. -/
theorem non_open_session_never_revokes_cryptkey
    (hook : PamSessionHook) (uid : Std.U32) (is_greeter key_present : Bool)
    (hne : hook ≠ PamSessionHook.OpenSession) :
    decide_cryptkey_action hook uid is_greeter key_present = ok CryptkeyAction.Keep := by
  cases hook
  · exact False.elim (hne rfl)
  · rfl
  · rfl
  · rfl

/-- **Theorem 5 (`missing_key_never_revokes_cryptkey`):**
    When no `cryptsetup` key is present, `decide_cryptkey_action` returns `Keep`. -/
theorem missing_key_never_revokes_cryptkey
    (hook : PamSessionHook) (uid : Std.U32) (is_greeter : Bool) :
    decide_cryptkey_action hook uid is_greeter false = ok CryptkeyAction.Keep := by
  rcases is_human_uid_total uid with ⟨b, hb⟩
  cases hook <;> cases is_greeter <;> cases b <;>
    simp [decide_cryptkey_action, hb]

/-- **Theorem 6 (`human_open_session_always_revokes_cryptkey` — Positive Control):**
    Opening an authentic regular human session (`1000 <= uid < 60000`, `is_greeter = false`,
    `key_present = true`) ALWAYS immediately revokes `user:cryptsetup`. -/
theorem human_open_session_always_revokes_cryptkey
    (uid : Std.U32) (hlo : 1000#u32 ≤ uid) (hhi : uid < 60000#u32) :
    decide_cryptkey_action PamSessionHook.OpenSession uid false true = ok CryptkeyAction.Revoke := by
  have htrue : is_human_uid uid = ok true := (is_human_uid_iff uid).mpr ⟨hlo, hhi⟩
  simp [decide_cryptkey_action, htrue]

/-- **Theorem 7 (`cryptkey_revoke_iff`):**
    Complete biconditional characterization of `CryptkeyAction.Revoke`. -/
theorem cryptkey_revoke_iff
    (hook : PamSessionHook) (uid : Std.U32) (is_greeter key_present : Bool) :
    decide_cryptkey_action hook uid is_greeter key_present = ok CryptkeyAction.Revoke ↔
      (hook = PamSessionHook.OpenSession ∧
       1000#u32 ≤ uid ∧
       uid < 60000#u32 ∧
       is_greeter = false ∧
       key_present = true) := by
  constructor
  · intro hrev
    cases hook
    · cases is_greeter
      · rcases is_human_uid_total uid with ⟨b, hb⟩
        cases b
        · simp [decide_cryptkey_action, hb] at hrev
        · cases key_present
          · simp [decide_cryptkey_action, hb] at hrev
          · obtain ⟨hlo, hhi⟩ := (is_human_uid_iff uid).mp hb
            exact ⟨rfl, hlo, hhi, rfl, rfl⟩
      · simp [decide_cryptkey_action] at hrev
    · simp [decide_cryptkey_action] at hrev
    · simp [decide_cryptkey_action] at hrev
    · simp [decide_cryptkey_action] at hrev
  · rintro ⟨rfl, hlo, hhi, rfl, rfl⟩
    exact human_open_session_always_revokes_cryptkey uid hlo hhi

/-! ## 2. Single-Human-User Discovery Fold Theorems -/

theorem is_eligible_human_candidate_iff (cand : PasswdCandidate) :
    is_eligible_human_candidate cand = ok true ↔
      (1000#u32 ≤ cand.uid ∧
       cand.uid < 60000#u32 ∧
       cand.has_interactive_shell = true ∧
       cand.valid_username = true ∧
       cand.is_greeter = false) := by
  rcases cand with ⟨uid, shell, valid, greeter⟩
  unfold is_eligible_human_candidate
  rcases is_human_uid_total uid with ⟨b, hb⟩
  rw [hb, ok_bind_eq]
  cases b
  · simp only [Bool.false_eq_true, ↓reduceIte, ok.injEq, false_iff]
    rintro ⟨hlo, hhi, _, _, _⟩
    have ht := (is_human_uid_iff uid).mpr ⟨hlo, hhi⟩
    rw [hb] at ht
    simp only [ok.injEq, Bool.false_eq_true] at ht
  · obtain ⟨hlo, hhi⟩ := (is_human_uid_iff uid).mp hb
    cases shell <;> cases valid <;> cases greeter <;> simp [hlo, hhi]

theorem is_eligible_human_candidate_total (cand : PasswdCandidate) :
    ∃ b : Bool, is_eligible_human_candidate cand = ok b := by
  rcases cand with ⟨uid, shell, valid, greeter⟩
  unfold is_eligible_human_candidate
  rcases is_human_uid_total uid with ⟨b, hb⟩
  rw [hb, ok_bind_eq]
  exact ⟨b && shell && valid && !greeter, by
    cases b <;> cases shell <;> cases valid <;> cases greeter <;> simp⟩

/-- **Theorem 8 (`ineligible_candidate_preserves_fold`):**
    Root, system daemons, nologin/false accounts, invalid usernames, and `greeter`
    leave the single-user discovery fold strictly unchanged. -/
theorem ineligible_candidate_preserves_fold
    (state : SingleUserFold) (idx : Std.U32) (cand : PasswdCandidate)
    (hinel : is_eligible_human_candidate cand = ok false) :
    step_single_user_fold state idx cand = ok state := by
  unfold step_single_user_fold
  simp [hinel]

private theorem u32_add_one_ok (n : Std.U32) (hlt : n < 4294967295#u32) :
    ∃ m : Std.U32, n + 1#u32 = ok m ∧ m.val = n.val + 1 := by
  have hchk : UScalar.check_bounds .U32 (n.val + (1#u32).val) = true := by
    simp [UScalar.check_bounds]; scalar_tac
  have hlt2 : n.val + 1 < 4294967296 := by scalar_tac
  refine ⟨UScalar.ofNatCore (n.val + (1#u32).val) (UScalar.check_bounds_imp_inBounds hchk), ?_, ?_⟩
  · change UScalar.add n 1#u32 = _
    simp [UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, Result.ofOption, hlt2]
  · simp

private theorem sat_inc_u32_ok (n : Std.U32) :
    ∃ m : Std.U32,
      (if n < 4294967295#u32 then n + 1#u32 else ok 4294967295#u32) = ok m ∧
      (n.val < 4294967295 → m.val = n.val + 1) ∧
      (n.val ≥ 4294967295 → m.val = 4294967295) := by
  by_cases h : n < 4294967295#u32
  · simp only [h, ↓reduceIte]
    rcases u32_add_one_ok n h with ⟨m, hm, hmval⟩
    refine ⟨m, hm, (fun _ => hmval), ?_⟩
    intro hge
    have hlt : n.val < 4294967295 := by scalar_tac
    omega
  · simp only [h, ↓reduceIte]
    refine ⟨4294967295#u32, rfl, ?_, (fun _ => rfl)⟩
    intro hlt
    have hge : n.val ≥ 4294967295 := by scalar_tac
    omega

/-- **Theorem 9 (`first_eligible_selects_unique` — Positive Control):**
    From `single_user_fold_init`, stepping with one eligible human account yields
    `SingleUserKind.Unique` with its exact `candidate_index` and `eligible_count = 1`. -/
theorem first_eligible_selects_unique
    (idx : Std.U32) (cand : PasswdCandidate)
    (hel : is_eligible_human_candidate cand = ok true) :
    ∃ st : SingleUserFold,
      (do let init ← single_user_fold_init; step_single_user_fold init idx cand) = ok st ∧
      st.kind = SingleUserKind.Unique ∧
      st.selected_index = idx ∧
      st.eligible_count = 1#u32 ∧
      selected_unique_index st = ok (some idx) := by
  have hlt : (0#u32 < 4294967295#u32) := by scalar_tac
  rcases u32_add_one_ok 0#u32 hlt with ⟨m, hm, hmval⟩
  have hm1 : m = 1#u32 := by scalar_tac
  subst hm1
  refine ⟨{ kind := SingleUserKind.Unique, selected_index := idx, eligible_count := 1#u32 },
          ?_, rfl, rfl, rfl, rfl⟩
  unfold single_user_fold_init step_single_user_fold
  rw [ok_bind_eq, hel, ok_bind_eq]
  simp only [↓reduceIte, hlt, hm, ok_bind_eq]

/-- **Theorem 10 (`second_eligible_forces_ambiguous`):**
    Encountering a second eligible human account ALWAYS transitions a `Unique` fold
    to `Ambiguous`, guaranteeing multi-user systems fail closed to an interactive prompt
    (`selected_unique_index = ok none`). -/
theorem second_eligible_forces_ambiguous
    (state : SingleUserFold) (idx : Std.U32) (cand : PasswdCandidate)
    (huniq : state.kind = SingleUserKind.Unique)
    (hel : is_eligible_human_candidate cand = ok true) :
    ∃ st' : SingleUserFold,
      step_single_user_fold state idx cand = ok st' ∧
      st'.kind = SingleUserKind.Ambiguous ∧
      selected_unique_index st' = ok none := by
  rcases sat_inc_u32_ok state.eligible_count with ⟨m, hm, _, _⟩
  refine ⟨{ kind := SingleUserKind.Ambiguous, selected_index := 0#u32, eligible_count := m },
          ?_, rfl, rfl⟩
  unfold step_single_user_fold
  rw [hel, ok_bind_eq]
  simp only [↓reduceIte]
  rw [hm, ok_bind_eq, huniq]

/-- **Theorem 11 (`ambiguous_is_absorbing`):**
    Once the fold reaches `Ambiguous`, NO subsequent `/etc/passwd` record can ever
    return it to `Unique` or yield `some idx` from `selected_unique_index`. -/
theorem ambiguous_is_absorbing
    (state : SingleUserFold) (idx : Std.U32) (cand : PasswdCandidate)
    (hamb : state.kind = SingleUserKind.Ambiguous) :
    ∃ st' : SingleUserFold,
      step_single_user_fold state idx cand = ok st' ∧
      st'.kind = SingleUserKind.Ambiguous ∧
      selected_unique_index st' = ok none := by
  rcases is_eligible_human_candidate_total cand with ⟨b, hb⟩
  cases b
  · refine ⟨state, ?_, hamb, ?_⟩
    · exact ineligible_candidate_preserves_fold state idx cand hb
    · simp [selected_unique_index, hamb]
  · rcases sat_inc_u32_ok state.eligible_count with ⟨m, hm, _, _⟩
    refine ⟨{ kind := SingleUserKind.Ambiguous, selected_index := 0#u32, eligible_count := m },
            ?_, rfl, rfl⟩
    unfold step_single_user_fold
    rw [hb, ok_bind_eq]
    simp only [↓reduceIte]
    rw [hm, ok_bind_eq, hamb]

/-- Cardinality invariant linking `SingleUserFold.kind` to `SingleUserFold.eligible_count`. -/
def SingleUserFoldWellFormed (st : SingleUserFold) : Prop :=
  (st.kind = SingleUserKind.NoneFound ↔ st.eligible_count.val = 0) ∧
  (st.kind = SingleUserKind.Unique ↔ st.eligible_count.val = 1) ∧
  (st.kind = SingleUserKind.Ambiguous ↔ st.eligible_count.val ≥ 2)

/-- **Theorem 12 (`single_user_fold_invariant_preserved`):**
    `SingleUserFoldWellFormed` holds initially and is preserved inductively across
    every `step_single_user_fold` transition. -/
theorem single_user_fold_invariant_init :
    ∃ st : SingleUserFold, single_user_fold_init = ok st ∧ SingleUserFoldWellFormed st := by
  refine ⟨{ kind := SingleUserKind.NoneFound, selected_index := 0#u32, eligible_count := 0#u32 },
          rfl, ?_⟩
  unfold SingleUserFoldWellFormed
  simp

theorem single_user_fold_invariant_preserved
    (state : SingleUserFold) (idx : Std.U32) (cand : PasswdCandidate)
    (hwf : SingleUserFoldWellFormed state) :
    ∃ st' : SingleUserFold,
      step_single_user_fold state idx cand = ok st' ∧ SingleUserFoldWellFormed st' := by
  rcases is_eligible_human_candidate_total cand with ⟨b, hb⟩
  cases b
  · exact ⟨state, ineligible_candidate_preserves_fold state idx cand hb, hwf⟩
  · rcases sat_inc_u32_ok state.eligible_count with ⟨m, hm, hinc, hsat⟩
    obtain ⟨h0, h1, h2⟩ := hwf
    cases hk : state.kind
    · have hc0 : state.eligible_count.val = 0 := h0.mp hk
      have hm1 : m.val = 1 := by
        have := hinc (by omega)
        omega
      refine ⟨{ kind := SingleUserKind.Unique, selected_index := idx, eligible_count := m }, ?_, ?_⟩
      · unfold step_single_user_fold; rw [hb, ok_bind_eq]; simp only [↓reduceIte]; rw [hm, ok_bind_eq, hk]
      · unfold SingleUserFoldWellFormed; simp [hm1]
    · have hc1 : state.eligible_count.val = 1 := h1.mp hk
      have hm2 : m.val = 2 := by
        have := hinc (by omega)
        omega
      refine ⟨{ kind := SingleUserKind.Ambiguous, selected_index := 0#u32, eligible_count := m }, ?_, ?_⟩
      · unfold step_single_user_fold; rw [hb, ok_bind_eq]; simp only [↓reduceIte]; rw [hm, ok_bind_eq, hk]
      · unfold SingleUserFoldWellFormed; simp [hm2]
    · have hc2 : state.eligible_count.val ≥ 2 := h2.mp hk
      have hm2 : m.val ≥ 2 := by
        by_cases hlt : state.eligible_count.val < 4294967295
        · have := hinc hlt; omega
        · have := hsat (by omega); omega
      refine ⟨{ kind := SingleUserKind.Ambiguous, selected_index := 0#u32, eligible_count := m }, ?_, ?_⟩
      · unfold step_single_user_fold; rw [hb, ok_bind_eq]; simp only [↓reduceIte]; rw [hm, ok_bind_eq, hk]
      · unfold SingleUserFoldWellFormed; simp; omega

/-! ## 3. Fail-Closed `ext_session_lock_v1` State-Machine Theorems -/

/-- **Theorem 13 (`failed_closed_is_absorbing`):**
    `LockPhase.FailedClosed` is strictly terminal: NO signal or hardware flag can
    ever leave `FailedClosed`, authorize `unlock_and_destroy`, or release `VT_LOCKSWITCH`. -/
theorem failed_closed_is_absorbing
    (signal : LockSignal) (vt_locked has_bound_surface : Bool) :
    ∃ tr : LockTransition,
      evaluate_lock_transition LockPhase.FailedClosed signal vt_locked has_bound_surface = ok tr ∧
      tr.next_phase = LockPhase.FailedClosed ∧
      tr.allow_unlock_destroy = false ∧
      tr.release_vt_lock = false ∧
      tr.fail_closed = true := by
  exact ⟨{ next_phase := LockPhase.FailedClosed,
           allow_unlock_destroy := false,
           release_vt_lock := false,
           keep_locked := true,
           fail_closed := true }, rfl, rfl, rfl, rfl, rfl⟩

/-- **Theorem 14 (`finished_before_unlocking_always_fails_closed`):**
    Receiving `ext_session_lock_v1::finished` in ANY phase other than `Unlocking`
    unconditionally enters `FailedClosed` with `allow_unlock_destroy = false` and
    `release_vt_lock = false`. -/
theorem finished_before_unlocking_always_fails_closed
    (phase : LockPhase) (vt_locked has_bound_surface : Bool)
    (hne : phase ≠ LockPhase.Unlocking) :
    evaluate_lock_transition phase LockSignal.CompositorFinished vt_locked has_bound_surface =
      ok { next_phase := LockPhase.FailedClosed,
           allow_unlock_destroy := false,
           release_vt_lock := false,
           keep_locked := true,
           fail_closed := true } := by
  cases phase
  · rfl
  · rfl
  · rfl
  · rfl
  · exact False.elim (hne rfl)
  · rfl

/-- **Theorem 15 (`unlock_destroy_iff_auth_success`):**
    The compositor `unlock_and_destroy` request is authorized (`allow_unlock_destroy = true`)
    IF AND ONLY IF the controller is in `Authenticating` and receives `AuthSuccess`. -/
theorem unlock_destroy_iff_auth_success
    (phase : LockPhase) (signal : LockSignal) (vt_locked has_bound_surface : Bool)
    (tr : LockTransition)
    (heval : evaluate_lock_transition phase signal vt_locked has_bound_surface = ok tr) :
    tr.allow_unlock_destroy = true ↔
      (phase = LockPhase.Authenticating ∧ signal = LockSignal.AuthSuccess) := by
  cases phase <;> cases signal <;> cases vt_locked <;> cases has_bound_surface <;>
    simp [evaluate_lock_transition, fail_closed_transition] at heval <;>
    subst heval <;> simp

/-- **Theorem 16 (`vt_release_iff_unlock_destroy_ok`):**
    `VT_UNLOCKSWITCH` (`release_vt_lock = true`) is authorized IF AND ONLY IF the
    controller is in `Unlocking` and compositor `unlock_and_destroy` succeeded (`UnlockDestroyOk`). -/
theorem vt_release_iff_unlock_destroy_ok
    (phase : LockPhase) (signal : LockSignal) (vt_locked has_bound_surface : Bool)
    (tr : LockTransition)
    (heval : evaluate_lock_transition phase signal vt_locked has_bound_surface = ok tr) :
    tr.release_vt_lock = true ↔
      (phase = LockPhase.Unlocking ∧ signal = LockSignal.UnlockDestroyOk) := by
  cases phase <;> cases signal <;> cases vt_locked <;> cases has_bound_surface <;>
    simp [evaluate_lock_transition, fail_closed_transition] at heval <;>
    subst heval <;> simp

/-- **Theorem 17 (`locked_phase_reaches_unlocked_iff_destroy_ok`):**
    Once lock initiation begins (`phase ≠ Unlocked`), NO signal can transition
    `next_phase` back to `Unlocked` except `UnlockDestroyOk` from `Unlocking`. -/
theorem locked_phase_reaches_unlocked_iff_destroy_ok
    (phase : LockPhase) (signal : LockSignal) (vt_locked has_bound_surface : Bool)
    (tr : LockTransition)
    (hnotu : phase ≠ LockPhase.Unlocked)
    (heval : evaluate_lock_transition phase signal vt_locked has_bound_surface = ok tr) :
    tr.next_phase = LockPhase.Unlocked ↔
      (phase = LockPhase.Unlocking ∧ signal = LockSignal.UnlockDestroyOk) := by
  cases phase
  · exact False.elim (hnotu rfl)
  all_goals
    cases signal <;> cases vt_locked <;> cases has_bound_surface <;>
      simp [evaluate_lock_transition, fail_closed_transition] at heval <;>
      subst heval <;> simp

/-- **Theorem 18 (`compositor_locked_requires_vt_and_surface`):**
    Transitioning `Locking -> Locked` upon `CompositorLocked` succeeds IF AND ONLY IF
    both `vt_locked = true` and `has_bound_surface = true`; otherwise fails closed. -/
theorem compositor_locked_requires_vt_and_surface
    (vt_locked has_bound_surface : Bool) :
    (vt_locked = true ∧ has_bound_surface = true →
      evaluate_lock_transition LockPhase.Locking LockSignal.CompositorLocked vt_locked has_bound_surface =
        ok { next_phase := LockPhase.Locked,
             allow_unlock_destroy := false,
             release_vt_lock := false,
             keep_locked := true,
             fail_closed := false }) ∧
    (¬ (vt_locked = true ∧ has_bound_surface = true) →
      evaluate_lock_transition LockPhase.Locking LockSignal.CompositorLocked vt_locked has_bound_surface =
        ok { next_phase := LockPhase.FailedClosed,
             allow_unlock_destroy := false,
             release_vt_lock := false,
             keep_locked := true,
             fail_closed := true }) := by
  cases vt_locked <;> cases has_bound_surface <;>
    simp [evaluate_lock_transition, fail_closed_transition]

/-- **Theorem 19 (`auth_denied_and_error_keep_locked`):**
    Password rejection (`AuthDenied`) or PAM backend errors (`AuthBackendError`) strictly
    return to `LockPhase.Locked` without authorizing unlock or releasing `VT_LOCKSWITCH`. -/
theorem auth_denied_and_error_keep_locked
    (vt_locked has_bound_surface : Bool) :
    evaluate_lock_transition LockPhase.Authenticating LockSignal.AuthDenied vt_locked has_bound_surface =
      ok { next_phase := LockPhase.Locked,
           allow_unlock_destroy := false,
           release_vt_lock := false,
           keep_locked := true,
           fail_closed := false } ∧
    evaluate_lock_transition LockPhase.Authenticating LockSignal.AuthBackendError vt_locked has_bound_surface =
      ok { next_phase := LockPhase.Locked,
           allow_unlock_destroy := false,
           release_vt_lock := false,
           keep_locked := true,
           fail_closed := false } := by
  exact ⟨rfl, rfl⟩

/-- **Theorem 20 (`full_verified_lock_unlock_trace` — Positive Control):**
    Non-vacuity witness: a valid lock → confirm → submit → auth-ok → destroy-ok sequence
    cleanly completes to `Unlocked` with `release_vt_lock = true`. -/
theorem full_verified_lock_unlock_trace :
    (do
      let t1 ← evaluate_lock_transition LockPhase.Unlocked LockSignal.BeginLock true false
      let t2 ← evaluate_lock_transition t1.next_phase LockSignal.CompositorLocked true true
      let t3 ← evaluate_lock_transition t2.next_phase LockSignal.SubmitAuth true true
      let t4 ← evaluate_lock_transition t3.next_phase LockSignal.AuthSuccess true true
      let t5 ← evaluate_lock_transition t4.next_phase LockSignal.UnlockDestroyOk true true
      ok (t4.allow_unlock_destroy, t5.release_vt_lock, t5.next_phase)) =
      ok (true, true, LockPhase.Unlocked) := by
  simp [evaluate_lock_transition]

/-! ## 4. OOM Protection & Keyring TTL Bound Theorems -/

/-- **Theorem 21 (`oom_protected_iff_bounds`):**
    `is_oom_protected score = ok true` iff `-1000 <= score <= -900`. -/
theorem oom_protected_iff_bounds (score : Std.I32) :
    is_oom_protected score = ok true ↔ ((-1000)#i32 ≤ score ∧ score ≤ (-900)#i32) := by
  unfold is_oom_protected
  rw [oom_min_val, oom_req_val]
  by_cases h1 : score ≥ (-1000)#i32
  · simp [h1]
  · simp [h1]

/-- **Theorem 22 (`oom_protected_implies_valid`):**
    Every OOM-protected score is also a legal Linux `/proc/self/oom_score_adj` value in `[-1000, 1000]`. -/
theorem oom_protected_implies_valid (score : Std.I32)
    (hprot : is_oom_protected score = ok true) :
    is_oom_score_valid score = ok true := by
  obtain ⟨hlo, hhi⟩ := (oom_protected_iff_bounds score).mp hprot
  unfold is_oom_score_valid
  rw [oom_min_val, oom_max_val]
  have h1 : score ≥ (-1000)#i32 := hlo
  have h2 : score ≤ 1000#i32 := by scalar_tac
  simp [h1, h2]

/-- **Theorem 23 (`oom_above_minus_900_rejected` & Witness):**
    Any score strictly greater than `-900` (including default `0`) is rejected; `-900` is accepted. -/
theorem oom_above_minus_900_rejected (score : Std.I32) (h : (-900)#i32 < score) :
    is_oom_protected score = ok false := by
  unfold is_oom_protected
  rw [oom_min_val, oom_req_val]
  by_cases h1 : score ≥ (-1000)#i32
  · have hnot : ¬ (score ≤ (-900)#i32) := by scalar_tac
    simp [h1, hnot]
  · simp [h1]

theorem oom_minus_900_witness :
    is_oom_protected (-900)#i32 = ok true ∧
    is_oom_protected (-1000)#i32 = ok true ∧
    is_oom_protected (-899)#i32 = ok false ∧
    is_oom_protected 0#i32 = ok false := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · exact (oom_protected_iff_bounds (-900)#i32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · exact (oom_protected_iff_bounds (-1000)#i32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · exact oom_above_minus_900_rejected (-899)#i32 (by scalar_tac)
  · exact oom_above_minus_900_rejected 0#i32 (by scalar_tac)

/-- **Theorem 24 (`cryptkey_ttl_valid_iff`):**
    The ephemeral LUKS2 SSO kernel key TTL is accepted iff `0 < ttl_secs <= 120`. -/
theorem cryptkey_ttl_valid_iff (ttl : Std.U32) :
    is_cryptkey_ttl_valid ttl = ok true ↔ (0#u32 < ttl ∧ ttl ≤ 120#u32) := by
  unfold is_cryptkey_ttl_valid
  rw [cryptkey_ttl_max_val]
  by_cases h1 : ttl > 0#u32
  · simp [h1]
  · simp [h1]

theorem cryptkey_ttl_witnesses :
    is_cryptkey_ttl_valid 0#u32 = ok false ∧
    is_cryptkey_ttl_valid 120#u32 = ok true ∧
    is_cryptkey_ttl_valid 121#u32 = ok false := by
  refine ⟨?_, ?_, ?_⟩
  · unfold is_cryptkey_ttl_valid; rw [cryptkey_ttl_max_val]; simp
  · exact (cryptkey_ttl_valid_iff 120#u32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · unfold is_cryptkey_ttl_valid; rw [cryptkey_ttl_max_val]
    have h1 : 121#u32 > 0#u32 := by scalar_tac
    have h2 : ¬ (121#u32 ≤ 120#u32) := by scalar_tac
    simp [h1, h2]

/-! ## 5. Restricted Dev-Only Initramfs Unlock Shell Theorems -/

/-- **Theorem 25 (`initrd_rejects_arbitrary_command`):**
    Any command outside `{Empty, Status, Unlock}` is unconditionally rejected fail-closed. -/
theorem initrd_rejects_arbitrary_command (argc_valid stdin_is_tty : Bool) :
    decide_initrd_command argc_valid InitrdCmdToken.Other stdin_is_tty = ok InitrdAction.Reject := by
  cases argc_valid <;> rfl

/-- **Theorem 26 (`initrd_rejects_invalid_argc`):**
    Any malformed invocation (`argc_valid = false`) is unconditionally rejected fail-closed. -/
theorem initrd_rejects_invalid_argc (cmd : InitrdCmdToken) (stdin_is_tty : Bool) :
    decide_initrd_command false cmd stdin_is_tty = ok InitrdAction.Reject := by
  rfl

/-- **Theorem 27 (`initrd_status_always_runs_status`):**
    Valid `status` queries ALWAYS dispatch to `RunStatus` (never reading stdin passphrases). -/
theorem initrd_status_always_runs_status (stdin_is_tty : Bool) :
    decide_initrd_command true InitrdCmdToken.Status stdin_is_tty = ok InitrdAction.RunStatus := by
  rfl

/-- **Theorem 28 (`initrd_unlock_pipe_vs_tty` — Positive Control):**
    Valid `unlock` / bare invocations route deterministically to non-TTY pipe vs interactive TTY. -/
theorem initrd_unlock_pipe_vs_tty :
    decide_initrd_command true InitrdCmdToken.Unlock false = ok InitrdAction.RunUnlockPipe ∧
    decide_initrd_command true InitrdCmdToken.Unlock true = ok InitrdAction.RunUnlockTty ∧
    decide_initrd_command true InitrdCmdToken.Empty false = ok InitrdAction.RunUnlockPipe ∧
    decide_initrd_command true InitrdCmdToken.Empty true = ok InitrdAction.RunUnlockTty := by
  exact ⟨rfl, rfl, rfl, rfl⟩

/-! ## 6. Fail-Closed `systemd-logind` Sleep/Lid-Close Lock Guard Theorems -/

/-- **Theorem 29 (`sleep_lock_timeout_valid_iff`):**
    The `nullg-login sleep-guard` lock confirmation wait ceiling is accepted
    IF AND ONLY IF `0 < timeout_secs <= 15`. -/
theorem sleep_lock_timeout_valid_iff (timeout_secs : Std.U32) :
    is_sleep_lock_timeout_valid timeout_secs = ok true ↔
      (0#u32 < timeout_secs ∧ timeout_secs ≤ 15#u32) := by
  unfold is_sleep_lock_timeout_valid
  rw [sleep_lock_timeout_max_val]
  by_cases h1 : timeout_secs > 0#u32
  · simp [h1]
  · simp [h1]

theorem sleep_lock_timeout_witnesses :
    is_sleep_lock_timeout_valid 0#u32 = ok false ∧
    is_sleep_lock_timeout_valid 1#u32 = ok true ∧
    is_sleep_lock_timeout_valid 10#u32 = ok true ∧
    is_sleep_lock_timeout_valid 15#u32 = ok true ∧
    is_sleep_lock_timeout_valid 16#u32 = ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · unfold is_sleep_lock_timeout_valid; rw [sleep_lock_timeout_max_val]; simp
  · exact (sleep_lock_timeout_valid_iff 1#u32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · exact (sleep_lock_timeout_valid_iff 10#u32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · exact (sleep_lock_timeout_valid_iff 15#u32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · unfold is_sleep_lock_timeout_valid; rw [sleep_lock_timeout_max_val]
    have h1 : 16#u32 > 0#u32 := by scalar_tac
    have h2 : ¬ (16#u32 ≤ 15#u32) := by scalar_tac
    simp [h1, h2]

/-- **Theorem 30 (`sleep_guard_never_releases_while_unlocked`):**
    Across ALL phases and ALL events, when `lock_already_active = false`,
    `evaluate_sleep_guard` NEVER authorizes releasing the `systemd-logind`
    sleep delay inhibitor FD (`release_inhibitor_fd = false`). -/
theorem sleep_guard_never_releases_while_unlocked
    (phase : SleepGuardPhase) (event : SleepGuardEvent)
    (act : SleepGuardAction)
    (heval : evaluate_sleep_guard phase event false = ok act) :
    act.release_inhibitor_fd = false := by
  cases event <;> cases phase <;>
    simp [evaluate_sleep_guard, sleep_guard_noop] at heval <;>
    subst heval <;> rfl

/-- **Theorem 31 (`sleep_guard_release_iff`):**
    Complete biconditional characterization of inhibitor release:
    `release_inhibitor_fd = true` IF AND ONLY IF `lock_already_active = true` AND
    either `(Armed, PrepareForSleepStart)` or `({AwaitingLock, FailClosedHold}, LockConfirmedReady)`. -/
theorem sleep_guard_release_iff
    (phase : SleepGuardPhase) (event : SleepGuardEvent)
    (lock_already_active : Bool) (act : SleepGuardAction)
    (heval : evaluate_sleep_guard phase event lock_already_active = ok act) :
    act.release_inhibitor_fd = true ↔
      (lock_already_active = true ∧
        ((phase = SleepGuardPhase.Armed ∧ event = SleepGuardEvent.PrepareForSleepStart) ∨
         ((phase = SleepGuardPhase.AwaitingLock ∨ phase = SleepGuardPhase.FailClosedHold) ∧
          event = SleepGuardEvent.LockConfirmedReady))) := by
  cases event <;> cases phase <;> cases lock_already_active <;>
    simp [evaluate_sleep_guard, sleep_guard_noop] at heval <;>
    subst heval <;> simp

/-- **Theorem 32 (`sleep_guard_unlocked_sleep_always_starts_lock`):**
    On `PrepareForSleepStart` while unlocked (`lock_already_active = false`) from
    either `Armed` or `Unarmed`, the guard ALWAYS starts `nullg-lock.service`,
    transitions to `AwaitingLock`, and holds the sleep inhibitor (`release_inhibitor_fd = false`). -/
theorem sleep_guard_unlocked_sleep_always_starts_lock :
    evaluate_sleep_guard SleepGuardPhase.Armed SleepGuardEvent.PrepareForSleepStart false =
      ok { next_phase := SleepGuardPhase.AwaitingLock,
           start_lock_service := true,
           release_inhibitor_fd := false,
           acquire_inhibitor_fd := false,
           fail_closed_hold := false } ∧
    evaluate_sleep_guard SleepGuardPhase.Unarmed SleepGuardEvent.PrepareForSleepStart false =
      ok { next_phase := SleepGuardPhase.AwaitingLock,
           start_lock_service := true,
           release_inhibitor_fd := false,
           acquire_inhibitor_fd := false,
           fail_closed_hold := false } := by
  exact ⟨rfl, rfl⟩

/-- **Theorem 33 (`sleep_guard_lock_failure_holds_fail_closed`):**
    If `nullg-lock.service` fails or times out while `AwaitingLock`, the guard ALWAYS
    enters `FailClosedHold` with `fail_closed_hold = true` and `release_inhibitor_fd = false`. -/
theorem sleep_guard_lock_failure_holds_fail_closed (lock_already_active : Bool) :
    evaluate_sleep_guard SleepGuardPhase.AwaitingLock SleepGuardEvent.LockFailedOrTimeout lock_already_active =
      ok { next_phase := SleepGuardPhase.FailClosedHold,
           start_lock_service := false,
           release_inhibitor_fd := false,
           acquire_inhibitor_fd := false,
           fail_closed_hold := true } := by
  rfl

/-- **Theorem 34 (`sleep_guard_resume_always_rearms`):**
    On `PrepareForSleepResume` from ANY phase (including `Sleeping` and `FailClosedHold`),
    the guard ALWAYS transitions to `Unarmed` and requests re-acquiring a fresh
    `systemd-logind` sleep delay inhibitor FD (`acquire_inhibitor_fd = true`). -/
theorem sleep_guard_resume_always_rearms
    (phase : SleepGuardPhase) (lock_already_active : Bool) :
    evaluate_sleep_guard phase SleepGuardEvent.PrepareForSleepResume lock_already_active =
      ok { next_phase := SleepGuardPhase.Unarmed,
           start_lock_service := false,
           release_inhibitor_fd := false,
           acquire_inhibitor_fd := true,
           fail_closed_hold := false } := by
  rfl

/-- **Theorem 35 (`sleep_guard_manual_lock_never_releases`):**
    A `Session::Lock` request in ANY phase preserves `phase`, NEVER releases the sleep
    inhibitor FD, and starts `nullg-lock.service` iff `lock_already_active = false`. -/
theorem sleep_guard_manual_lock_never_releases
    (phase : SleepGuardPhase) (lock_already_active : Bool) :
    evaluate_sleep_guard phase SleepGuardEvent.SessionLockRequest lock_already_active =
      ok { next_phase := phase,
           start_lock_service := !lock_already_active,
           release_inhibitor_fd := false,
           acquire_inhibitor_fd := false,
           fail_closed_hold := false } := by
  cases lock_already_active <;> rfl

/-- **Theorem 36 (`sleep_guard_full_suspend_resume_trace` — Positive Control):**
    Non-vacuity witness: arming -> `PrepareForSleepStart(unlocked)` ->
    `LockConfirmedReady(locked)` -> `PrepareForSleepResume` -> re-arming cleanly
    locks before releasing the inhibitor and returns to `Armed`. -/
theorem sleep_guard_full_suspend_resume_trace :
    (do
      let a1 ← evaluate_sleep_guard SleepGuardPhase.Unarmed SleepGuardEvent.InhibitorAcquired false
      let a2 ← evaluate_sleep_guard a1.next_phase SleepGuardEvent.PrepareForSleepStart false
      let a3 ← evaluate_sleep_guard a2.next_phase SleepGuardEvent.LockConfirmedReady true
      let a4 ← evaluate_sleep_guard a3.next_phase SleepGuardEvent.PrepareForSleepResume true
      let a5 ← evaluate_sleep_guard a4.next_phase SleepGuardEvent.InhibitorAcquired true
      ok (a2.start_lock_service, a2.release_inhibitor_fd, a3.release_inhibitor_fd, a4.acquire_inhibitor_fd, a5.next_phase)) =
      ok (true, false, true, true, SleepGuardPhase.Armed) := by
  simp [evaluate_sleep_guard, sleep_guard_noop]

end Proofs.AuthPolicyProofs
