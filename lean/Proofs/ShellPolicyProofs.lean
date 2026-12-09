import Aeneas
import Generated.ShellPolicyCore

/-!
# Proofs.ShellPolicyProofs — Formal Security & Notch-Safe Layout Proofs for `shell-policy-core`

Mechanically proves NullG v3.2 adaptable Action Bar invariants directly over the
Charon + Aeneas extracted `#![no_std]` Rust core in `Generated.ShellPolicyCore`
(`shell_policy_core.*`):

1. **Closed Non-Escalating Action Dispatch (`action_privilege_class`, `authorize_bar_action`):**
   - `no_bar_action_is_forbidden_privileged` (zero root/ESP/firewall/snapshot escalation)
   - `locked_session_denies_all_bar_actions` (fail-closed under lock)
   - `noop_always_denied`
   - `focus_workspace_allow_iff` (`1 <= idx <= 9`)
   - `volume_step_allow_iff` & `brightness_step_allow_iff` (`-10 <= delta <= 10`, `delta != 0`)
2. **OOM Protection Bounds (`bar_oom_score_valid`):**
   - `bar_oom_score_valid_iff` (`-900 <= score <= -500`)
   - `bar_oom_witnesses`
3. **Hardware Safety Clamps (`step_volume_pct`, `step_brightness_pct`, `clamp_battery_pct`):**
   - `clamp_volume_pct_bounded` & `step_volume_pct_bounded` (`<= 100%` `speakerguardd` ceiling)
   - `clamp_brightness_pct_bounded` & `step_brightness_pct_never_blacks_out` (`1%..=100%`)
   - `clamp_battery_pct_bounded` (`<= 100%`)
   - `clamp_bar_height_bounded` (`24..=64`) & `clamp_scale_bounded` (`1..=4`)
4. **Notch-Safe Adaptable Bar Geometry (`compute_bar_geometry`):**
   - `compute_bar_geometry_invariants` (`exclusive_zone = bar_height`, wings strictly outside notch,
     `notch_x0 <= notch_x1 <= output_width`, height `24..=64`, scale `1..=4`)
   - `j516s_default_geometry_witness` (`1728x37 @ scale=2` -> `notch=[742, 986]`)
5. **Adaptable Wing Allocator, Notch Non-Overlap & Unambiguous Hit-Testing:**
   - `place_left_widget_sound` (stays within `[0, left_limit]`, monotonic cursor, never enters notch)
   - `place_right_widget_sound` (stays within `[right_start, output_width]`, monotonic cursor, never enters notch)
   - `disjoint_of_separated_x` & `left_and_right_wing_widgets_disjoint`
   - `hit_test_disjoint_unambiguous` (disjoint widgets NEVER double-fire on any pointer `(px, py)`)

Verified with `lake env leanchecker`, **0 `sorryAx`**, **0 `Lean.ofReduceBool`**,
and standard axioms only (`⊆ {propext, Classical.choice, Quot.sound}`).
-/

namespace Proofs.ShellPolicyProofs

open Aeneas Aeneas.Std Result WP
open shell_policy_core

set_option maxHeartbeats 1200000

private theorem ok_bind_eq {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← ok x; f y) = f x :=
  Aeneas.Std.bind_tc_ok x f

/-! ## Constant Evaluation Lemmas -/

private theorem default_notch_height_val : DEFAULT_NOTCH_HEIGHT_LOGICAL = 37#u32 := by
  unfold DEFAULT_NOTCH_HEIGHT_LOGICAL; rfl

private theorem bar_height_min_val : BAR_HEIGHT_MIN_LOGICAL = 24#u32 := by
  unfold BAR_HEIGHT_MIN_LOGICAL; rfl

private theorem bar_height_max_val : BAR_HEIGHT_MAX_LOGICAL = 64#u32 := by
  unfold BAR_HEIGHT_MAX_LOGICAL; rfl

private theorem min_notch_w_val : MIN_NOTCH_OUTPUT_WIDTH = 640#u32 := by
  unfold MIN_NOTCH_OUTPUT_WIDTH; rfl

private theorem min_wing_w_val : MIN_WING_WIDTH_LOGICAL = 160#u32 := by
  unfold MIN_WING_WIDTH_LOGICAL; rfl

private theorem max_output_w_val : MAX_OUTPUT_WIDTH_LOGICAL = 16384#u32 := by
  unfold MAX_OUTPUT_WIDTH_LOGICAL; rfl

private theorem max_scale_val : MAX_OUTPUT_SCALE = 4#u32 := by
  unfold MAX_OUTPUT_SCALE; rfl

private theorem max_ws_val : MAX_WORKSPACE_INDEX = 9#u32 := by
  unfold MAX_WORKSPACE_INDEX; rfl

private theorem vol_max_val : VOLUME_MAX_PCT = 100#u32 := by
  unfold VOLUME_MAX_PCT; rfl

private theorem bright_min_val : BRIGHTNESS_MIN_PCT = 1#u32 := by
  unfold BRIGHTNESS_MIN_PCT; rfl

private theorem bright_max_val : BRIGHTNESS_MAX_PCT = 100#u32 := by
  unfold BRIGHTNESS_MAX_PCT; rfl

private theorem max_step_delta_val : MAX_STEP_DELTA = 10#i32 := by
  unfold MAX_STEP_DELTA; rfl

private theorem bar_oom_min_val : BAR_OOM_SCORE_MIN = (-900)#i32 := by
  unfold BAR_OOM_SCORE_MIN; rfl

private theorem bar_oom_max_val : BAR_OOM_SCORE_MAX = (-500)#i32 := by
  unfold BAR_OOM_SCORE_MAX; rfl

/-! ## Scalar Arithmetic Helpers (Aeneas `ITree` `Result`) -/

private theorem u32_add_ok (a b : Std.U32) (h : a.val + b.val < 4294967296) :
    ∃ c : Std.U32, a + b = ok c ∧ c.val = a.val + b.val := by
  have hchk : UScalar.check_bounds .U32 (a.val + b.val) = true := by
    simp [UScalar.check_bounds]; omega
  refine ⟨UScalar.ofNatCore (a.val + b.val) (UScalar.check_bounds_imp_inBounds hchk), ?_, ?_⟩
  · change UScalar.add a b = _
    simp [UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, Result.ofOption, h]
  · simp

private theorem u32_sub_ok (a b : Std.U32) (h : b.val ≤ a.val) :
    ∃ c : Std.U32, a - b = ok c ∧ c.val = a.val - b.val := by
  have hnotlt : ¬ (a.val < b.val) := by omega
  have hlt : a.val - b.val < 4294967296 := by scalar_tac
  refine ⟨(BitVec.ofNat 32 (a.val - b.val))#uscalar, ?_, ?_⟩
  · change UScalar.sub a b = _
    simp [UScalar.sub, hnotlt]
  · change (BitVec.ofNat 32 (a.val - b.val)).toNat = a.val - b.val
    simp [BitVec.toNat_ofNat]
    omega

private theorem u32_mul_ok (a b : Std.U32) (h : a.val * b.val < 4294967296) :
    ∃ c : Std.U32, a * b = ok c ∧ c.val = a.val * b.val := by
  have hchk : UScalar.check_bounds .U32 (a.val * b.val) = true := by
    simp [UScalar.check_bounds]; omega
  refine ⟨UScalar.ofNatCore (a.val * b.val) (UScalar.check_bounds_imp_inBounds hchk), ?_, ?_⟩
  · change UScalar.mul a b = _
    simp [UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, Result.ofOption, h]
  · simp

private theorem u32_div_two_ok (a : Std.U32) :
    ∃ c : Std.U32, a / 2#u32 = ok c ∧ c.val = a.val / 2 := by
  refine ⟨(a.bv / 2#32)#uscalar, ?_, ?_⟩
  · change UScalar.div a 2#u32 = _
    simp [UScalar.div]
  · change (a.bv / 2#32).toNat = a.bv.toNat / 2
    simp [BitVec.toNat_udiv]

private theorem neg_ten_i32_ok : (-. (10#i32)) = ok ((-10)#i32) := by
  change IScalar.neg 10#i32 = ok ((-10)#i32)
  simp [IScalar.neg, IScalar.tryMk, IScalar.tryMkOpt, Result.ofOption]

private theorem i32_neg_ok_small (d : Std.I32) (hlo : (-100 : Int) < d.val) (hhi : d.val < 0) :
    ∃ i : Std.I32, (-. d) = ok i ∧ i.val = -d.val ∧ 0 < i.val ∧ i.val < 100 := by
  have hb1 : (-2147483648 : Int) ≤ -d.val := by omega
  have hb2 : -d.val < (2147483648 : Int) := by omega
  have hchk : IScalar.check_bounds .I32 (-d.val) = true := by
    simp [IScalar.check_bounds]; omega
  refine ⟨IScalar.ofIntCore (-d.val) (IScalar.check_bounds_imp_inBounds hchk), ?_, ?_, ?_, ?_⟩
  · change IScalar.neg d = _
    simp [IScalar.neg, IScalar.tryMk, IScalar.tryMkOpt, Result.ofOption, hb1, hb2]
  · simp
  · simp; omega
  · simp; omega

private theorem i32_hcast_u32_ok (x : Std.I32) (hlo : 0 ≤ x.val) (hhi : x.val < 100) :
    ∃ u : Std.U32, lift (IScalar.hcast .U32 x) = ok u ∧ (u.val : Int) = x.val := by
  refine ⟨IScalar.hcast .U32 x, rfl, ?_⟩
  have hbv : (IScalar.hcast .U32 x).val = x.bv.toNat := by
    change (BitVec.signExtend 32 x.bv).toNat = x.bv.toNat
    simp
  rw [hbv]
  have hxval : x.val = x.bv.toInt := rfl
  rw [hxval]
  have htoInt : x.bv.toInt = (x.bv.toNat : Int) := by
    have hlt : x.bv.toNat < 2147483648 := by
      have hnonneg : 0 ≤ x.bv.toInt := by omega
      rw [BitVec.toInt_eq_toNat_cond] at hnonneg
      split_ifs at hnonneg with h
      · omega
      · have hbound := x.bv.isLt
        omega
    rw [BitVec.toInt_eq_toNat_cond]
    have hmul : 2 * x.bv.toNat < 4294967296 := by omega
    simp [hmul]
  omega

/-! ## 1. Closed Non-Escalating Action Dispatch Theorems -/

/-- **Theorem 1 (`no_bar_action_is_forbidden_privileged`):**
    Every `ShellAction` in the closed Action Bar ADT maps strictly into
    `{UiLocal, UserSession, LogindPower}` and NEVER requires `ForbiddenPrivileged`. -/
theorem no_bar_action_is_forbidden_privileged (a : ShellAction) :
    ∃ p : PrivilegeClass,
      action_privilege_class a = ok p ∧
      p ≠ PrivilegeClass.ForbiddenPrivileged := by
  cases a <;> exact ⟨_, rfl, by intro h; cases h⟩

/-- **Theorem 2 (`locked_session_denies_all_bar_actions`):**
    When `session_locked = true`, EVERY Action Bar request fails closed (`Deny`). -/
theorem locked_session_denies_all_bar_actions (req : ActionRequest) :
    authorize_bar_action req true = ok ActionDecision.Deny := by
  unfold authorize_bar_action
  rfl

/-- **Theorem 3 (`noop_always_denied`):**
    `ShellAction.NoOp` is unconditionally denied regardless of lock state. -/
theorem noop_always_denied (req : ActionRequest) (locked : Bool)
    (h : req.action = ShellAction.NoOp) :
    authorize_bar_action req locked = ok ActionDecision.Deny := by
  unfold authorize_bar_action
  cases locked <;> simp [h]

/-- **Theorem 4 (`focus_workspace_allow_iff`):**
    Unlocked `FocusWorkspace` succeeds iff `1 <= workspace_index <= 9`. -/
theorem focus_workspace_allow_iff (req : ActionRequest)
    (hact : req.action = ShellAction.FocusWorkspace) :
    authorize_bar_action req false = ok ActionDecision.Allow ↔
      (1#u32 ≤ req.workspace_index ∧ req.workspace_index ≤ 9#u32) := by
  unfold authorize_bar_action
  rw [hact, max_ws_val]
  simp only [Bool.false_eq_true, ↓reduceIte]
  by_cases h1 : req.workspace_index ≥ 1#u32
  · by_cases h2 : req.workspace_index ≤ 9#u32
    · simp [h1, h2]
    · simp [h1, h2]
  · simp [h1]

/-- **Theorem 5 (`volume_step_allow_iff`):**
    Unlocked `AdjustSpeakerVolume` succeeds iff `-10 <= step_delta <= 10` and `step_delta != 0`. -/
theorem volume_step_allow_iff (req : ActionRequest)
    (hact : req.action = ShellAction.AdjustSpeakerVolume) :
    authorize_bar_action req false = ok ActionDecision.Allow ↔
      ((-10)#i32 ≤ req.step_delta ∧ req.step_delta ≤ 10#i32 ∧ req.step_delta ≠ 0#i32) := by
  unfold authorize_bar_action
  rw [hact, max_step_delta_val]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [neg_ten_i32_ok, ok_bind_eq]
  by_cases h1 : req.step_delta ≥ (-10)#i32
  · by_cases h2 : req.step_delta ≤ 10#i32
    · by_cases h3 : req.step_delta != 0#i32
      · have hne : req.step_delta ≠ 0#i32 := by intro heq; simp [heq] at h3
        simp [h1, h2, h3, hne]
      · have heq : req.step_delta = 0#i32 := by
          have hval : req.step_delta.val = 0 := by simpa using h3
          scalar_tac
        simp [heq]
    · simp [h1, h2]
  · simp [h1]

/-- **Theorem 6 (`brightness_step_allow_iff`):**
    Unlocked `AdjustBrightness` succeeds iff `-10 <= step_delta <= 10` and `step_delta != 0`. -/
theorem brightness_step_allow_iff (req : ActionRequest)
    (hact : req.action = ShellAction.AdjustBrightness) :
    authorize_bar_action req false = ok ActionDecision.Allow ↔
      ((-10)#i32 ≤ req.step_delta ∧ req.step_delta ≤ 10#i32 ∧ req.step_delta ≠ 0#i32) := by
  unfold authorize_bar_action
  rw [hact, max_step_delta_val]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [neg_ten_i32_ok, ok_bind_eq]
  by_cases h1 : req.step_delta ≥ (-10)#i32
  · by_cases h2 : req.step_delta ≤ 10#i32
    · by_cases h3 : req.step_delta != 0#i32
      · have hne : req.step_delta ≠ 0#i32 := by intro heq; simp [heq] at h3
        simp [h1, h2, h3, hne]
      · have heq : req.step_delta = 0#i32 := by
          have hval : req.step_delta.val = 0 := by simpa using h3
          scalar_tac
        simp [heq]
    · simp [h1, h2]
  · simp [h1]

/-! ## 2. OOM Protection Bounds Theorems -/

/-- **Theorem 7 (`bar_oom_score_valid_iff`):**
    `nullg-bar`'s OOM score is valid iff `-900 <= score <= -500`. -/
theorem bar_oom_score_valid_iff (score : Std.I32) :
    bar_oom_score_valid score = ok true ↔ ((-900)#i32 ≤ score ∧ score ≤ (-500)#i32) := by
  unfold bar_oom_score_valid
  rw [bar_oom_min_val, bar_oom_max_val]
  by_cases h1 : score ≥ (-900)#i32
  · simp [h1]
  · simp [h1]

/-- **Theorem 8 (`bar_oom_witnesses`):**
    Concrete positive/negative witnesses (`-500`, `-900` valid; `0`, `-1000` rejected). -/
theorem bar_oom_witnesses :
    bar_oom_score_valid (-500)#i32 = ok true ∧
    bar_oom_score_valid (-900)#i32 = ok true ∧
    bar_oom_score_valid 0#i32 = ok false ∧
    bar_oom_score_valid (-1000)#i32 = ok false := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · exact (bar_oom_score_valid_iff (-500)#i32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · exact (bar_oom_score_valid_iff (-900)#i32).mpr ⟨by scalar_tac, by scalar_tac⟩
  · unfold bar_oom_score_valid; rw [bar_oom_min_val, bar_oom_max_val]
    have h1 : (0#i32 ≥ (-900)#i32) := by scalar_tac
    have h2 : ¬ (0#i32 ≤ (-500)#i32) := by scalar_tac
    simp [h1, h2]
  · unfold bar_oom_score_valid; rw [bar_oom_min_val, bar_oom_max_val]
    have h1 : ¬ ((-1000)#i32 ≥ (-900)#i32) := by scalar_tac
    simp [h1]

/-! ## 3. Hardware Safety Clamp Theorems (`speakerguardd` & Backlight Floor) -/

/-- **Theorem 9 (`clamp_volume_pct_bounded`):**
    `clamp_volume_pct` always returns a value `<= 100`. -/
theorem clamp_volume_pct_bounded (pct : Std.U32) :
    ∃ v : Std.U32, clamp_volume_pct pct = ok v ∧ v.val ≤ 100 := by
  unfold clamp_volume_pct
  rw [vol_max_val]
  by_cases h : pct > 100#u32
  · exact ⟨100#u32, by simp [h], by scalar_tac⟩
  · exact ⟨pct, by simp [h], by scalar_tac⟩

/-- **Theorem 10 (`step_volume_pct_bounded`):**
    For ALL `current : U32` and `delta : I32`, `step_volume_pct` succeeds without
    overflow and NEVER exceeds the `100%` `speakerguardd` audio ceiling. -/
theorem step_volume_pct_bounded (current : Std.U32) (delta : Std.I32) :
    ∃ v : Std.U32, step_volume_pct current delta = ok v ∧ v.val ≤ 100 := by
  rcases clamp_volume_pct_bounded current with ⟨base, hbase, hbase_le⟩
  unfold step_volume_pct
  rw [hbase, ok_bind_eq, vol_max_val]
  by_cases hneg : delta < 0#i32
  · simp only [hneg, ↓reduceIte]
    by_cases hsmall : delta ≤ (-100)#i32
    · exact ⟨0#u32, by simp [hsmall], by scalar_tac⟩
    · simp only [hsmall, ↓reduceIte]
      have hlo : (-100 : Int) < delta.val := by scalar_tac
      have hhi : delta.val < 0 := by scalar_tac
      rcases i32_neg_ok_small delta hlo hhi with ⟨negd, hnegd, hnegd_val, hpos, hlt100⟩
      rw [hnegd, ok_bind_eq]
      rcases i32_hcast_u32_ok negd (by omega) hlt100 with ⟨mag, hmag, hmag_val⟩
      rw [hmag, ok_bind_eq]
      by_cases hge : mag ≥ base
      · exact ⟨0#u32, by simp [hge], by scalar_tac⟩
      · simp only [hge, ↓reduceIte]
        have hle : mag.val ≤ base.val := by scalar_tac
        rcases u32_sub_ok base mag hle with ⟨diff, hdiff, hdiff_val⟩
        exact ⟨diff, hdiff, by omega⟩
  · simp only [hneg, ↓reduceIte]
    by_cases hbig : delta ≥ 100#i32
    · exact ⟨100#u32, by simp [hbig], by scalar_tac⟩
    · simp only [hbig, ↓reduceIte]
      have hlo : 0 ≤ delta.val := by scalar_tac
      have hhi : delta.val < 100 := by scalar_tac
      rcases i32_hcast_u32_ok delta hlo hhi with ⟨mag, hmag, hmag_val⟩
      rw [hmag, ok_bind_eq]
      have hsum_ok : base.val + mag.val < 4294967296 := by omega
      rcases u32_add_ok base mag hsum_ok with ⟨sum, hsum, hsum_val⟩
      rw [hsum, ok_bind_eq]
      by_cases hov : sum > 100#u32
      · exact ⟨100#u32, by simp [hov], by scalar_tac⟩
      · exact ⟨sum, by simp [hov], by scalar_tac⟩

/-- **Theorem 11 (`clamp_brightness_pct_bounded`):**
    `clamp_brightness_pct` always returns a value in `[1, 100]`. -/
theorem clamp_brightness_pct_bounded (pct : Std.U32) :
    ∃ b : Std.U32, clamp_brightness_pct pct = ok b ∧ 1 ≤ b.val ∧ b.val ≤ 100 := by
  unfold clamp_brightness_pct
  rw [bright_min_val, bright_max_val]
  by_cases h1 : pct < 1#u32
  · exact ⟨1#u32, by simp [h1], by scalar_tac, by scalar_tac⟩
  · by_cases h2 : pct > 100#u32
    · exact ⟨100#u32, by simp [h1, h2], by scalar_tac, by scalar_tac⟩
    · exact ⟨pct, by simp [h1, h2], by scalar_tac, by scalar_tac⟩

/-- **Theorem 12 (`step_brightness_pct_never_blacks_out`):**
    For ALL `current : U32` and `delta : I32`, `step_brightness_pct` succeeds and
    strictly enforces `1 <= brightness <= 100` (never blacks out `eDP-1` to `0%`). -/
theorem step_brightness_pct_never_blacks_out (current : Std.U32) (delta : Std.I32) :
    ∃ b : Std.U32, step_brightness_pct current delta = ok b ∧ 1 ≤ b.val ∧ b.val ≤ 100 := by
  rcases clamp_brightness_pct_bounded current with ⟨base, hbase, hbase_lo, hbase_hi⟩
  unfold step_brightness_pct
  rw [hbase, ok_bind_eq, bright_min_val, bright_max_val]
  by_cases hneg : delta < 0#i32
  · simp only [hneg, ↓reduceIte]
    by_cases hsmall : delta ≤ (-100)#i32
    · exact ⟨1#u32, by simp [hsmall], by scalar_tac, by scalar_tac⟩
    · simp only [hsmall, ↓reduceIte]
      have hlo : (-100 : Int) < delta.val := by scalar_tac
      have hhi : delta.val < 0 := by scalar_tac
      rcases i32_neg_ok_small delta hlo hhi with ⟨negd, hnegd, hnegd_val, hpos, hlt100⟩
      rw [hnegd, ok_bind_eq]
      rcases i32_hcast_u32_ok negd (by omega) hlt100 with ⟨mag, hmag, hmag_val⟩
      rw [hmag, ok_bind_eq]
      have h1m_ok : (1#u32).val + mag.val < 4294967296 := by scalar_tac
      rcases u32_add_ok 1#u32 mag h1m_ok with ⟨lim, hlim, hlim_val⟩
      rw [hlim, ok_bind_eq]
      by_cases hfloor : base ≤ lim
      · exact ⟨1#u32, by simp [hfloor], by scalar_tac, by scalar_tac⟩
      · simp only [hfloor, ↓reduceIte]
        have hgt : lim.val < base.val := by scalar_tac
        have hle : mag.val ≤ base.val := by scalar_tac
        rcases u32_sub_ok base mag hle with ⟨diff, hdiff, hdiff_val⟩
        exact ⟨diff, hdiff, by scalar_tac, by omega⟩
  · simp only [hneg, ↓reduceIte]
    by_cases hbig : delta ≥ 100#i32
    · exact ⟨100#u32, by simp [hbig], by scalar_tac, by scalar_tac⟩
    · simp only [hbig, ↓reduceIte]
      have hlo : 0 ≤ delta.val := by scalar_tac
      have hhi : delta.val < 100 := by scalar_tac
      rcases i32_hcast_u32_ok delta hlo hhi with ⟨mag, hmag, hmag_val⟩
      rw [hmag, ok_bind_eq]
      have hsum_ok : base.val + mag.val < 4294967296 := by omega
      rcases u32_add_ok base mag hsum_ok with ⟨sum, hsum, hsum_val⟩
      rw [hsum, ok_bind_eq]
      by_cases hov : sum > 100#u32
      · exact ⟨100#u32, by simp [hov], by scalar_tac, by scalar_tac⟩
      · exact ⟨sum, by simp [hov], by omega, by scalar_tac⟩

/-- **Theorem 13 (`clamp_battery_pct_bounded`):**
    `clamp_battery_pct` always returns a value in `[0, 100]`. -/
theorem clamp_battery_pct_bounded (raw : Std.U32) :
    ∃ p : Std.U32, clamp_battery_pct raw = ok p ∧ p.val ≤ 100 := by
  unfold clamp_battery_pct
  by_cases h : raw > 100#u32
  · exact ⟨100#u32, by simp [h], by scalar_tac⟩
  · exact ⟨raw, by simp [h], by scalar_tac⟩

/-- **Theorem 14 (`clamp_bar_height_bounded` & `clamp_scale_bounded`):** -/
theorem clamp_bar_height_bounded (requested : Std.U32) :
    ∃ h : Std.U32, clamp_bar_height requested = ok h ∧ 24 ≤ h.val ∧ h.val ≤ 64 := by
  unfold clamp_bar_height
  rw [bar_height_min_val, bar_height_max_val]
  by_cases h1 : requested < 24#u32
  · exact ⟨24#u32, by simp [h1], by scalar_tac, by scalar_tac⟩
  · by_cases h2 : requested > 64#u32
    · exact ⟨64#u32, by simp [h1, h2], by scalar_tac, by scalar_tac⟩
    · exact ⟨requested, by simp [h1, h2], by scalar_tac, by scalar_tac⟩

theorem clamp_scale_bounded (sc : Std.U32) :
    ∃ s : Std.U32, clamp_scale sc = ok s ∧ 1 ≤ s.val ∧ s.val ≤ 4 := by
  unfold clamp_scale
  rw [max_scale_val]
  by_cases h1 : sc < 1#u32
  · exact ⟨1#u32, by simp [h1], by scalar_tac, by scalar_tac⟩
  · by_cases h2 : sc > 4#u32
    · exact ⟨4#u32, by simp [h1, h2], by scalar_tac, by scalar_tac⟩
    · exact ⟨sc, by simp [h1, h2], by scalar_tac, by scalar_tac⟩

/-! ## 4. Notch-Safe Adaptable Bar Geometry Theorems -/

/-- **Theorem 15 (`compute_bar_geometry_invariants`):**
    For EVERY combination of display width, requested height, scale, notch toggle,
    notch width, and padding, `compute_bar_geometry` succeeds without overflow and
    guarantees:
    - `exclusive_zone = bar_height` and `24 <= bar_height <= 64`,
    - `1 <= scale <= 4`,
    - `output_width <= 16384`,
    - `notch_x0 <= notch_x1 <= output_width`,
    - `left_limit = notch_x0` and `right_start = notch_x1` (wings strictly disjoint from notch). -/
theorem compute_bar_geometry_invariants
    (raw_output_width requested_height raw_scale : Std.U32)
    (has_notch : Bool) (raw_notch_width raw_notch_pad : Std.U32) :
    ∃ g : BarGeometry,
      compute_bar_geometry raw_output_width requested_height raw_scale
        has_notch raw_notch_width raw_notch_pad = ok g ∧
      g.exclusive_zone = g.bar_height ∧
      24 ≤ g.bar_height.val ∧ g.bar_height.val ≤ 64 ∧
      1 ≤ g.scale.val ∧ g.scale.val ≤ 4 ∧
      g.output_width.val ≤ 16384 ∧
      g.notch_x0.val ≤ g.notch_x1.val ∧
      g.notch_x1.val ≤ g.output_width.val ∧
      g.left_limit = g.notch_x0 ∧
      g.right_start = g.notch_x1 := by
  have hout : ∃ ow : Std.U32,
      (if raw_output_width > 16384#u32 then ok 16384#u32 else ok raw_output_width) = ok ow ∧
      ow.val ≤ 16384 := by
    by_cases h : raw_output_width > 16384#u32
    · exact ⟨16384#u32, by simp [h], by scalar_tac⟩
    · exact ⟨raw_output_width, by simp [h], by scalar_tac⟩
  rcases hout with ⟨ow, how, how_le⟩
  rcases clamp_bar_height_bounded requested_height with ⟨bh, hbh, hbh_lo, hbh_hi⟩
  rcases clamp_scale_bounded raw_scale with ⟨sc, hsc, hsc_lo, hsc_hi⟩
  unfold compute_bar_geometry
  rw [max_output_w_val, min_notch_w_val, min_wing_w_val]
  rw [how, ok_bind_eq, hbh, ok_bind_eq, hsc, ok_bind_eq]
  cases has_notch
  · -- External monitor (no notch)
    simp only [Bool.false_eq_true, ↓reduceIte]
    rcases u32_div_two_ok ow with ⟨mid, hmid, hmid_val⟩
    rw [hmid, ok_bind_eq]
    refine ⟨{ output_width := ow, bar_height := bh, exclusive_zone := bh, scale := sc,
              notch_x0 := mid, notch_x1 := mid, left_limit := mid, right_start := mid },
            rfl, rfl, hbh_lo, hbh_hi, hsc_lo, hsc_hi, how_le,
            by dsimp; omega, by dsimp; omega, rfl, rfl⟩
  · -- Notched laptop panel (e.g. j516s eDP-1)
    simp only [↓reduceIte]
    by_cases hminw : ow ≥ 640#u32
    · simp only [hminw, ↓reduceIte]
      have hmul_ok : (2#u32).val * (160#u32).val < 4294967296 := by scalar_tac
      rcases u32_mul_ok 2#u32 160#u32 hmul_ok with ⟨twoW, htwoW, htwoW_val⟩
      rw [htwoW, ok_bind_eq]
      have hsub1_ok : twoW.val ≤ ow.val := by scalar_tac
      rcases u32_sub_ok ow twoW hsub1_ok with ⟨maxN, hmaxN, hmaxN_val⟩
      rw [hmaxN, ok_bind_eq]
      have hcw : ∃ cw : Std.U32,
          (if raw_notch_width > maxN then ok maxN else ok raw_notch_width) = ok cw ∧
          cw.val ≤ maxN.val := by
        by_cases h : raw_notch_width > maxN
        · exact ⟨maxN, by simp [h], by omega⟩
        · exact ⟨raw_notch_width, by simp [h], by scalar_tac⟩
      rcases hcw with ⟨cw, hcw_eq, hcw_le⟩
      rw [hcw_eq, ok_bind_eq]
      have hcp : ∃ cp : Std.U32,
          (if raw_notch_pad > 64#u32 then ok 64#u32 else ok raw_notch_pad) = ok cp ∧
          cp.val ≤ 64 := by
        by_cases h : raw_notch_pad > 64#u32
        · exact ⟨64#u32, by simp [h], by scalar_tac⟩
        · exact ⟨raw_notch_pad, by simp [h], by scalar_tac⟩
      rcases hcp with ⟨cp, hcp_eq, hcp_le⟩
      rw [hcp_eq, ok_bind_eq]
      have h2p_ok : (2#u32).val * cp.val < 4294967296 := by scalar_tac
      rcases u32_mul_ok 2#u32 cp h2p_ok with ⟨twoP, htwoP, htwoP_val⟩
      rw [htwoP, ok_bind_eq]
      have hpad_ok : cw.val + twoP.val < 4294967296 := by scalar_tac
      rcases u32_add_ok cw twoP hpad_ok with ⟨padded, hpadded, hpadded_val⟩
      rw [hpadded, ok_bind_eq]
      have heff : ∃ eff : Std.U32,
          (if padded > maxN then ok maxN else ok padded) = ok eff ∧
          eff.val ≤ maxN.val := by
        by_cases h : padded > maxN
        · exact ⟨maxN, by simp [h], by omega⟩
        · exact ⟨padded, by simp [h], by scalar_tac⟩
      rcases heff with ⟨eff, heff_eq, heff_le⟩
      rw [heff_eq, ok_bind_eq]
      have hrem_ok : eff.val ≤ ow.val := by omega
      rcases u32_sub_ok ow eff hrem_ok with ⟨rem, hrem, hrem_val⟩
      rw [hrem, ok_bind_eq]
      rcases u32_div_two_ok rem with ⟨nx0, hnx0, hnx0_val⟩
      rw [hnx0, ok_bind_eq]
      have hnx1_ok : nx0.val + eff.val < 4294967296 := by omega
      rcases u32_add_ok nx0 eff hnx1_ok with ⟨nx1, hnx1, hnx1_val⟩
      rw [hnx1, ok_bind_eq]
      refine ⟨{ output_width := ow, bar_height := bh, exclusive_zone := bh, scale := sc,
                notch_x0 := nx0, notch_x1 := nx1, left_limit := nx0, right_start := nx1 },
              rfl, rfl, hbh_lo, hbh_hi, hsc_lo, hsc_hi, how_le,
              by dsimp; omega, by dsimp; omega, rfl, rfl⟩
    · simp only [hminw, ↓reduceIte]
      rcases u32_div_two_ok ow with ⟨mid, hmid, hmid_val⟩
      rw [hmid, ok_bind_eq]
      refine ⟨{ output_width := ow, bar_height := bh, exclusive_zone := bh, scale := sc,
                notch_x0 := mid, notch_x1 := mid, left_limit := mid, right_start := mid },
              rfl, rfl, hbh_lo, hbh_hi, hsc_lo, hsc_hi, how_le,
              by dsimp; omega, by dsimp; omega, rfl, rfl⟩

/-- **Theorem 16 (`j516s_default_geometry_witness`):**
    Concrete physical `j516s` (`1728x37 @ scale=2`, notch `220 + 2*12 = 244`) witness:
    exact `exclusive_zone = 37` and symmetric notch band `[742, 986]`. -/
theorem j516s_default_geometry_witness :
    ∃ g : BarGeometry,
      compute_bar_geometry 1728#u32 DEFAULT_NOTCH_HEIGHT_LOGICAL 2#u32 true 220#u32 12#u32 = ok g ∧
      g.output_width = 1728#u32 ∧
      g.bar_height = 37#u32 ∧
      g.exclusive_zone = 37#u32 ∧
      g.scale = 2#u32 ∧
      g.notch_x0 = 742#u32 ∧
      g.notch_x1 = 986#u32 ∧
      g.left_limit = 742#u32 ∧
      g.right_start = 986#u32 := by
  rw [default_notch_height_val]
  unfold compute_bar_geometry clamp_bar_height clamp_scale
  rw [max_output_w_val, min_notch_w_val, min_wing_w_val, bar_height_min_val, bar_height_max_val, max_scale_val]
  have h1 : ¬ (1728#u32 > 16384#u32) := by scalar_tac
  have h2 : ¬ (37#u32 < 24#u32) := by scalar_tac
  have h3 : ¬ (37#u32 > 64#u32) := by scalar_tac
  have h4 : ¬ (2#u32 < 1#u32) := by scalar_tac
  have h5 : ¬ (2#u32 > 4#u32) := by scalar_tac
  have h6 : (1728#u32 ≥ 640#u32) := by scalar_tac
  simp only [h1, h2, h3, h4, h5, h6, ↓reduceIte, ok_bind_eq]
  rcases u32_mul_ok 2#u32 160#u32 (by scalar_tac) with ⟨v320, hv320, hv320_val⟩
  have h320_eq : v320 = 320#u32 := by scalar_tac
  subst h320_eq
  rw [hv320, ok_bind_eq]
  rcases u32_sub_ok 1728#u32 320#u32 (by scalar_tac) with ⟨v1408, hv1408, hv1408_val⟩
  have h1408_eq : v1408 = 1408#u32 := by scalar_tac
  subst h1408_eq
  rw [hv1408, ok_bind_eq]
  have h7 : ¬ (220#u32 > 1408#u32) := by scalar_tac
  have h8 : ¬ (12#u32 > 64#u32) := by scalar_tac
  simp only [h7, h8, ↓reduceIte, ok_bind_eq]
  rcases u32_mul_ok 2#u32 12#u32 (by scalar_tac) with ⟨v24, hv24, hv24_val⟩
  have h24_eq : v24 = 24#u32 := by scalar_tac
  subst h24_eq
  rw [hv24, ok_bind_eq]
  rcases u32_add_ok 220#u32 24#u32 (by scalar_tac) with ⟨v244, hv244, hv244_val⟩
  have h244_eq : v244 = 244#u32 := by scalar_tac
  subst h244_eq
  rw [hv244, ok_bind_eq]
  have h9 : ¬ (244#u32 > 1408#u32) := by scalar_tac
  simp only [h9, ↓reduceIte, ok_bind_eq]
  rcases u32_sub_ok 1728#u32 244#u32 (by scalar_tac) with ⟨v1484, hv1484, hv1484_val⟩
  have h1484_eq : v1484 = 1484#u32 := by scalar_tac
  subst h1484_eq
  rw [hv1484, ok_bind_eq]
  rcases u32_div_two_ok 1484#u32 with ⟨v742, hv742, hv742_val⟩
  have h742_eq : v742 = 742#u32 := by scalar_tac
  subst h742_eq
  rw [hv742, ok_bind_eq]
  rcases u32_add_ok 742#u32 244#u32 (by scalar_tac) with ⟨v986, hv986, hv986_val⟩
  have h986_eq : v986 = 986#u32 := by scalar_tac
  subst h986_eq
  rw [hv986, ok_bind_eq]
  exact ⟨_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-! ## 5. Adaptable Wing Allocator, Notch Non-Overlap & Unambiguous Hit-Testing -/

private def emptyPlacement (cursor_x : Std.U32) : PlacementResult :=
  { placed := false,
    rect := { x0 := 0#u32, y0 := 0#u32, x1 := 0#u32, y1 := 0#u32 },
    next_cursor := cursor_x }

/-- **Theorem 17 (`place_left_widget_sound`):**
    For ALL adaptable left-wing widget placements, `place_left_widget` succeeds
    and whenever `res.placed = true`:
    - the widget sits strictly inside `[cursor_x, left_limit]` (never enters the notch),
    - `res.rect.x0 < res.rect.x1` (non-empty positive width),
    - `res.rect.x1 <= res.next_cursor <= left_limit` (monotonic cursor -> pairwise disjoint). -/
theorem place_left_widget_sound
    (cursor_x left_limit bar_height width gap : Std.U32) :
    ∃ res : PlacementResult,
      place_left_widget cursor_x left_limit bar_height width gap = ok res ∧
      (res.placed = true →
        res.rect.x0 = cursor_x ∧
        res.rect.x0.val < res.rect.x1.val ∧
        res.rect.x1.val ≤ left_limit.val ∧
        res.rect.x1.val ≤ res.next_cursor.val ∧
        res.next_cursor.val ≤ left_limit.val) := by
  unfold place_left_widget
  rw [max_output_w_val]
  by_cases hw0 : width = 0#u32
  · exact ⟨emptyPlacement cursor_x, by simp [hw0, emptyPlacement], by intro h; cases h⟩
  · simp only [hw0, ↓reduceIte]
    by_cases hh0 : bar_height = 0#u32
    · exact ⟨emptyPlacement cursor_x, by simp [hh0, emptyPlacement], by intro h; cases h⟩
    · simp only [hh0, ↓reduceIte]
      by_cases hwmax : width > 16384#u32
      · exact ⟨emptyPlacement cursor_x, by simp [hwmax, emptyPlacement], by intro h; cases h⟩
      · simp only [hwmax, ↓reduceIte]
        by_cases hgap : gap > 64#u32
        · exact ⟨emptyPlacement cursor_x, by simp [hgap, emptyPlacement], by intro h; cases h⟩
        · simp only [hgap, ↓reduceIte]
          by_cases hcur : cursor_x > left_limit
          · exact ⟨emptyPlacement cursor_x, by simp [hcur, emptyPlacement], by intro h; cases h⟩
          · simp only [hcur, ↓reduceIte]
            have hle_lim : cursor_x.val ≤ left_limit.val := by scalar_tac
            rcases u32_sub_ok left_limit cursor_x hle_lim with ⟨avail, havail, havail_val⟩
            rw [havail, ok_bind_eq]
            by_cases hfit : width > avail
            · exact ⟨emptyPlacement cursor_x, by simp [hfit, emptyPlacement], by intro h; cases h⟩
            · simp only [hfit, ↓reduceIte]
              have hwidth_le : width.val ≤ left_limit.val - cursor_x.val := by scalar_tac
              have hwidth_pos : 0 < width.val := by
                have hne : width.val ≠ 0 := by
                  intro hz
                  apply hw0
                  scalar_tac
                omega
              have hx1_ok : cursor_x.val + width.val < 4294967296 := by scalar_tac
              rcases u32_add_ok cursor_x width hx1_ok with ⟨x1, hx1, hx1_val⟩
              rw [hx1, ok_bind_eq]
              have hx1_le : x1.val ≤ left_limit.val := by omega
              rcases u32_sub_ok left_limit x1 hx1_le with ⟨rem, hrem, hrem_val⟩
              rw [hrem, ok_bind_eq]
              by_cases hgap_fit : gap ≤ rem
              · simp only [hgap_fit, ↓reduceIte]
                have hnc_ok : x1.val + gap.val < 4294967296 := by scalar_tac
                rcases u32_add_ok x1 gap hnc_ok with ⟨nc, hnc, hnc_val⟩
                rw [hnc, ok_bind_eq]
                have hgap_le : gap.val ≤ rem.val := by scalar_tac
                refine ⟨{ placed := true,
                          rect := { x0 := cursor_x, y0 := 0#u32, x1 := x1, y1 := bar_height },
                          next_cursor := nc }, rfl, ?_⟩
                intro _
                dsimp only
                exact ⟨rfl, by omega, hx1_le, by omega, by omega⟩
              · simp only [hgap_fit, ↓reduceIte]
                refine ⟨{ placed := true,
                          rect := { x0 := cursor_x, y0 := 0#u32, x1 := x1, y1 := bar_height },
                          next_cursor := left_limit }, rfl, ?_⟩
                intro _
                dsimp only
                exact ⟨rfl, by omega, hx1_le, hx1_le, le_refl _⟩

/-- **Theorem 18 (`place_right_widget_sound`):**
    For ALL adaptable right-wing widget placements, `place_right_widget` succeeds
    and whenever `res.placed = true`:
    - the widget sits strictly inside `[right_start, output_width]` (never enters the notch),
    - `res.rect.x0 < res.rect.x1` and `res.rect.x1 = cursor_x <= output_width`,
    - `right_start <= res.next_cursor <= res.rect.x0` (monotonic cursor -> pairwise disjoint). -/
theorem place_right_widget_sound
    (cursor_x right_start output_width bar_height width gap : Std.U32)
    (hrs_safe : right_start.val + 64 < 4294967296) :
    ∃ res : PlacementResult,
      place_right_widget cursor_x right_start output_width bar_height width gap = ok res ∧
      (res.placed = true →
        res.rect.x1 = cursor_x ∧
        res.rect.x0.val < res.rect.x1.val ∧
        right_start.val ≤ res.rect.x0.val ∧
        res.rect.x1.val ≤ output_width.val ∧
        right_start.val ≤ res.next_cursor.val ∧
        res.next_cursor.val ≤ res.rect.x0.val) := by
  unfold place_right_widget
  rw [max_output_w_val]
  by_cases hw0 : width = 0#u32
  · exact ⟨emptyPlacement cursor_x, by simp [hw0, emptyPlacement], by intro h; cases h⟩
  · simp only [hw0, ↓reduceIte]
    by_cases hh0 : bar_height = 0#u32
    · exact ⟨emptyPlacement cursor_x, by simp [hh0, emptyPlacement], by intro h; cases h⟩
    · simp only [hh0, ↓reduceIte]
      by_cases hwmax : width > 16384#u32
      · exact ⟨emptyPlacement cursor_x, by simp [hwmax, emptyPlacement], by intro h; cases h⟩
      · simp only [hwmax, ↓reduceIte]
        by_cases hgap : gap > 64#u32
        · exact ⟨emptyPlacement cursor_x, by simp [hgap, emptyPlacement], by intro h; cases h⟩
        · simp only [hgap, ↓reduceIte]
          by_cases hcow : cursor_x > output_width
          · exact ⟨emptyPlacement cursor_x, by simp [hcow, emptyPlacement], by intro h; cases h⟩
          · simp only [hcow, ↓reduceIte]
            by_cases hcrs : cursor_x < right_start
            · exact ⟨emptyPlacement cursor_x, by simp [hcrs, emptyPlacement], by intro h; cases h⟩
            · simp only [hcrs, ↓reduceIte]
              have hrs_le : right_start.val ≤ cursor_x.val := by scalar_tac
              have hcur_le : cursor_x.val ≤ output_width.val := by scalar_tac
              rcases u32_sub_ok cursor_x right_start hrs_le with ⟨avail, havail, havail_val⟩
              rw [havail, ok_bind_eq]
              by_cases hfit : width > avail
              · exact ⟨emptyPlacement cursor_x, by simp [hfit, emptyPlacement], by intro h; cases h⟩
              · simp only [hfit, ↓reduceIte]
                have hw_le : width.val ≤ cursor_x.val - right_start.val := by scalar_tac
                have hw_pos : 0 < width.val := by
                  have hne : width.val ≠ 0 := by
                    intro hz; apply hw0; scalar_tac
                  omega
                rcases u32_sub_ok cursor_x width (by omega) with ⟨x0, hx0, hx0_val⟩
                rw [hx0, ok_bind_eq]
                have hgap_le64 : gap.val ≤ 64 := by scalar_tac
                rcases u32_add_ok right_start gap (by omega) with ⟨rsg, hrsg, hrsg_val⟩
                rw [hrsg, ok_bind_eq]
                by_cases hgap_fit : x0 ≥ rsg
                · simp only [hgap_fit, ↓reduceIte]
                  have hge_rsg : right_start.val + gap.val ≤ x0.val := by scalar_tac
                  rcases u32_sub_ok x0 gap (by omega) with ⟨nc, hnc, hnc_val⟩
                  rw [hnc, ok_bind_eq]
                  refine ⟨{ placed := true,
                            rect := { x0 := x0, y0 := 0#u32, x1 := cursor_x, y1 := bar_height },
                            next_cursor := nc }, rfl, ?_⟩
                  intro _
                  dsimp only
                  exact ⟨rfl, by omega, by omega, hcur_le, by omega, by omega⟩
                · simp only [hgap_fit, ↓reduceIte]
                  refine ⟨{ placed := true,
                            rect := { x0 := x0, y0 := 0#u32, x1 := cursor_x, y1 := bar_height },
                            next_cursor := right_start }, rfl, ?_⟩
                  intro _
                  dsimp only
                  exact ⟨rfl, by omega, by omega, hcur_le, le_refl _, by omega⟩

/-- **Theorem 19 (`disjoint_of_separated_x`):**
    Any two widgets ordered along X (`a.x1 <= b.x0`, including consecutive widgets on
    the same wing AND any left-wing widget vs any right-wing widget across the notch)
    are strictly disjoint (`rects_disjoint a b = ok true`). -/
theorem disjoint_of_separated_x (a b : WidgetRect) (h : a.x1 ≤ b.x0) :
    rects_disjoint a b = ok true := by
  unfold rects_disjoint
  simp [h]

/-- **Theorem 20 (`left_and_right_wing_widgets_disjoint`):**
    Any left-wing widget (`a.x1 <= g.notch_x0`) and right-wing widget (`g.notch_x1 <= b.x0`)
    under a valid `BarGeometry` (`g.notch_x0 <= g.notch_x1`) are strictly disjoint. -/
theorem left_and_right_wing_widgets_disjoint
    (a b : WidgetRect) (g : BarGeometry)
    (hnotch : g.notch_x0.val ≤ g.notch_x1.val)
    (hl : a.x1.val ≤ g.notch_x0.val)
    (hr : g.notch_x1.val ≤ b.x0.val) :
    rects_disjoint a b = ok true := by
  have hsep : a.x1 ≤ b.x0 := by scalar_tac
  exact disjoint_of_separated_x a b hsep

/-- **Theorem 21 (`hit_test_disjoint_unambiguous`):**
    If two interactive widgets are disjoint (`rects_disjoint a b = ok true`), then for
    EVERY logical pointer coordinate `(px, py)`, it is mathematically IMPOSSIBLE for
    both widgets to match `hit_test_rect` simultaneously (unambiguous click dispatch
    across ANY adaptable widget arrangement). -/
theorem hit_test_disjoint_unambiguous (a b : WidgetRect) (px py : Std.U32)
    (hdisj : rects_disjoint a b = ok true) :
    ¬ (hit_test_rect a px py = ok true ∧ hit_test_rect b px py = ok true) := by
  rintro ⟨ha, hb⟩
  have ha_bounds : a.x0.val ≤ px.val ∧ px.val < a.x1.val ∧ a.y0.val ≤ py.val ∧ py.val < a.y1.val := by
    unfold hit_test_rect at ha
    by_cases h1 : px ≥ a.x0
    · by_cases h2 : px < a.x1
      · by_cases h3 : py ≥ a.y0
        · simp [h1, h2, h3] at ha
          exact ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac⟩
        · simp [h1, h2, h3] at ha
      · simp [h1, h2] at ha
    · simp [h1] at ha
  have hb_bounds : b.x0.val ≤ px.val ∧ px.val < b.x1.val ∧ b.y0.val ≤ py.val ∧ py.val < b.y1.val := by
    unfold hit_test_rect at hb
    by_cases h1 : px ≥ b.x0
    · by_cases h2 : px < b.x1
      · by_cases h3 : py ≥ b.y0
        · simp [h1, h2, h3] at hb
          exact ⟨by scalar_tac, by scalar_tac, by scalar_tac, by scalar_tac⟩
        · simp [h1, h2, h3] at hb
      · simp [h1, h2] at hb
    · simp [h1] at hb
  unfold rects_disjoint at hdisj
  by_cases hx1 : a.x1 ≤ b.x0
  · have : a.x1.val ≤ b.x0.val := by scalar_tac
    omega
  · simp only [hx1, ↓reduceIte] at hdisj
    by_cases hx2 : b.x1 ≤ a.x0
    · have : b.x1.val ≤ a.x0.val := by scalar_tac
      omega
    · simp only [hx2, ↓reduceIte] at hdisj
      by_cases hy1 : a.y1 ≤ b.y0
      · have : a.y1.val ≤ b.y0.val := by scalar_tac
        omega
      · simp only [hy1, ↓reduceIte] at hdisj
        have hby : b.y1 ≤ a.y0 := by simpa using hdisj
        have : b.y1.val ≤ a.y0.val := by scalar_tac
        omega

end Proofs.ShellPolicyProofs
