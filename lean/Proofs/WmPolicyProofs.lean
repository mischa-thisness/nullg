import Aeneas
import Generated.WmPolicyCore

/-!
# Proofs.WmPolicyProofs — Formal Wayland Compositor Policy Proofs for `wm-policy-core`

Mechanically proves NullG v3.2 Wayland compositor (`niri` thin patch / future Phase 1
`nullg-wm`) security, protocol-filtering, integer-scaling, notch-safe work-area, IPC,
OOM, and socket UMask invariants directly over the Charon + Aeneas extracted `#![no_std]`
Rust core in `Generated.WmPolicyCore` (`wm_policy_core.*`):

1. **Client Trust Classification (`classify_client`, `wp_security_context_v1`):**
   - `root_and_foreign_uid_always_untrusted`
   - `security_context_always_sandboxed`
   - `privileged_shell_requires_unboxed_verified_helper`
2. **Wayland Global Advertisement & Filtering (`is_global_advertised`, `can_view_global`, `can_client_view_global`):**
   - `banned_global_never_advertised`
   - `banned_global_denied_all_tiers`
   - `ambient_clipboard_x11_fractional_virtual_input_always_denied`
   - `untrusted_client_denied_all_globals`
   - `sandboxed_client_denied_privileged_and_security_context`
   - `session_lock_and_layer_shell_privileged_only`
   - `gate0a_tb5_floor_visible_to_desktop_apps`
   - `can_view_implies_advertised`
3. **Output Mode, Exact Integer Scaling & Notch-Safe Work Area (`validate_output_mode`, `compute_output_work_area`):**
   - `validate_output_mode_rejects_xwayland`
   - `validate_output_mode_implies_exact_integer_scale`
   - `j516s_output_mode_valid_witness`
   - `clamp_output_scale_bounded`
   - `compute_output_work_area_invariants`
   - `j516s_work_area_witness`
4. **Compositor IPC (`$NIRI_SOCKET`), OOM & Socket UMask (`authorize_compositor_ipc`, `is_compositor_oom_valid`, `is_ipc_umask_valid`):**
   - `locked_session_denies_all_compositor_ipc`
   - `sandboxed_and_untrusted_denied_all_compositor_ipc`
   - `ipc_spawn_and_quit_privileged_shell_only`
   - `compositor_oom_valid_iff`
   - `ipc_umask_valid_iff` & `ipc_umask_and_oom_witnesses`

Verified with `lake env leanchecker`, **0 `sorryAx`**, **0 `Lean.ofReduceBool`**,
and standard axioms only (`⊆ {propext, Classical.choice, Quot.sound}`).
-/

namespace Proofs.WmPolicyProofs

open Aeneas Aeneas.Std Result WP
open wm_policy_core

set_option maxHeartbeats 1200000

private theorem ok_bind_eq {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← ok x; f y) = f x :=
  Aeneas.Std.bind_tc_ok x f

/-! ## Constant Evaluation Lemmas -/

private theorem human_uid_min_val : HUMAN_UID_MIN = 1000#u32 := by
  unfold HUMAN_UID_MIN; rfl

private theorem human_uid_max_val : HUMAN_UID_MAX_EXCLUSIVE = 60000#u32 := by
  unfold HUMAN_UID_MAX_EXCLUSIVE; rfl

private theorem comp_oom_min_val : COMPOSITOR_OOM_MIN = (-1000)#i32 := by
  unfold COMPOSITOR_OOM_MIN; rfl

private theorem comp_oom_max_val : COMPOSITOR_OOM_MAX = (-900)#i32 := by
  unfold COMPOSITOR_OOM_MAX; rfl

private theorem max_umask_val : MAX_UMASK_OCTAL = 511#u32 := by
  unfold MAX_UMASK_OCTAL; rfl

private theorem ipc_umask_mod_val : IPC_UMASK_MODULUS = 64#u32 := by
  unfold IPC_UMASK_MODULUS; rfl

private theorem ipc_umask_rem_val : IPC_UMASK_REQUIRED_REM = 63#u32 := by
  unfold IPC_UMASK_REQUIRED_REM; rfl

private theorem max_dim_val : MAX_OUTPUT_DIM_PX = 16384#u32 := by
  unfold MAX_OUTPUT_DIM_PX; rfl

private theorem max_scale_val : MAX_OUTPUT_SCALE = 4#u32 := by
  unfold MAX_OUTPUT_SCALE; rfl

private theorem min_refresh_val : MIN_REFRESH_MHZ = 24000#u32 := by
  unfold MIN_REFRESH_MHZ; rfl

private theorem max_refresh_val : MAX_REFRESH_MHZ = 480000#u32 := by
  unfold MAX_REFRESH_MHZ; rfl

private theorem j516s_w_val : J516S_PHYS_WIDTH = 3456#u32 := by
  unfold J516S_PHYS_WIDTH; rfl

private theorem j516s_h_val : J516S_PHYS_HEIGHT = 2234#u32 := by
  unfold J516S_PHYS_HEIGHT; rfl

private theorem j516s_r_val : J516S_REFRESH_MHZ = 120000#u32 := by
  unfold J516S_REFRESH_MHZ; rfl

private theorem j516s_s_val : J516S_SCALE = 2#u32 := by
  unfold J516S_SCALE; rfl

private theorem j516s_notch_val : J516S_NOTCH_LOGICAL_H = 37#u32 := by
  unfold J516S_NOTCH_LOGICAL_H; rfl

/-! ## Scalar Arithmetic Helpers (Aeneas `Result`) -/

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

private theorem u32_div_ok (a b : Std.U32) (hb : b.val ≠ 0) :
    ∃ c : Std.U32, a / b = ok c ∧ c.val = a.val / b.val := by
  have hbvne : ¬ (b.bv = 0#32) := by
    intro h
    apply hb
    exact congrArg BitVec.toNat h
  refine ⟨(a.bv / b.bv)#uscalar, ?_, ?_⟩
  · change UScalar.div a b = _
    simp [UScalar.div, hbvne]
  · change (a.bv / b.bv).toNat = a.bv.toNat / b.bv.toNat
    simp [BitVec.toNat_udiv]

private theorem u32_rem_ok (a b : Std.U32) (hb : b.val ≠ 0) :
    ∃ c : Std.U32, a % b = ok c ∧ c.val = a.val % b.val := by
  refine ⟨(a.bv % b.bv)#uscalar, ?_, ?_⟩
  · change UScalar.rem a b = _
    simp [UScalar.rem, hb]
  · change (a.bv % b.bv).toNat = a.bv.toNat % b.bv.toNat
    simp [BitVec.toNat_umod]

/-! ## 1. Client Trust Classification (`wp_security_context_v1` & `SO_PEERCRED`) -/

/-- **Theorem 1 (`root_and_foreign_uid_always_untrusted`):**
    Any non-human desktop UID (`< 1000` including root `0`, or `>= 60000`) or peer
    UID mismatch unconditionally fails closed to `ClientTrustTier.Untrusted`. -/
theorem root_and_foreign_uid_always_untrusted (id : ClientIdentity)
    (h : id.desktop_uid.val < 1000 ∨ id.desktop_uid.val ≥ 60000 ∨ id.peer_uid ≠ id.desktop_uid) :
    classify_client id = ok ClientTrustTier.Untrusted := by
  unfold classify_client
  rw [human_uid_min_val, human_uid_max_val]
  rcases h with hlo | hhi | hne
  · have hlt : id.desktop_uid < 1000#u32 := by scalar_tac
    simp [hlt]
  · by_cases hlt : id.desktop_uid < 1000#u32
    · simp [hlt]
    · have hge : id.desktop_uid ≥ 60000#u32 := by scalar_tac
      simp [hlt, hge]
  · by_cases hlt : id.desktop_uid < 1000#u32
    · simp [hlt]
    · by_cases hge : id.desktop_uid ≥ 60000#u32
      · simp [hlt, hge]
      · simp [hlt, hge, hne]

/-- **Theorem 2 (`security_context_always_sandboxed`):**
    For any valid human desktop UID match, setting `has_security_context = true`
    (`wp_security_context_v1`) ALWAYS yields `ClientTrustTier.Sandboxed`, even if
    `verified_shell_helper` were erroneously set to `true`. -/
theorem security_context_always_sandboxed (id : ClientIdentity)
    (hlo : 1000 ≤ id.desktop_uid.val)
    (hhi : id.desktop_uid.val < 60000)
    (heq : id.peer_uid = id.desktop_uid)
    (hsc : id.has_security_context = true) :
    classify_client id = ok ClientTrustTier.Sandboxed := by
  unfold classify_client
  rw [human_uid_min_val, human_uid_max_val]
  have h1 : ¬ (id.desktop_uid < 1000#u32) := by scalar_tac
  have h2 : ¬ (id.desktop_uid ≥ 60000#u32) := by scalar_tac
  simp [h1, h2, heq, hsc]

/-- **Theorem 3 (`privileged_shell_requires_unboxed_verified_helper`):**
    Exact characterization: `classify_client id = ok ClientTrustTier.PrivilegedShell`
    iff `id` is a matching human UID, NOT in a `wp_security_context_v1` sandbox,
    and verified as a first-party NullG shell helper. -/
theorem privileged_shell_requires_unboxed_verified_helper (id : ClientIdentity) :
    classify_client id = ok ClientTrustTier.PrivilegedShell ↔
      (1000 ≤ id.desktop_uid.val ∧
       id.desktop_uid.val < 60000 ∧
       id.peer_uid = id.desktop_uid ∧
       id.has_security_context = false ∧
       id.verified_shell_helper = true) := by
  unfold classify_client
  rw [human_uid_min_val, human_uid_max_val]
  constructor
  · intro h
    by_cases h1 : id.desktop_uid < 1000#u32
    · simp [h1] at h
    · by_cases h2 : id.desktop_uid ≥ 60000#u32
      · simp [h1, h2] at h
      · by_cases h3 : id.peer_uid ≠ id.desktop_uid
        · simp [h1, h2, h3] at h
        · cases hsc : id.has_security_context
          · cases hvh : id.verified_shell_helper
            · simp [h1, h2, h3, hsc, hvh] at h
            · refine ⟨by scalar_tac, by scalar_tac, ?_, rfl, rfl⟩
              exact Classical.not_not.mp h3
          · simp [h1, h2, h3, hsc] at h
  · rintro ⟨hlo, hhi, heq, hsc, hvh⟩
    have h1 : ¬ (id.desktop_uid < 1000#u32) := by scalar_tac
    have h2 : ¬ (id.desktop_uid ≥ 60000#u32) := by scalar_tac
    simp [h1, h2, heq, hsc, hvh]

/-! ## 2. Wayland Global Advertisement & Filtering (`GlobalDispatch::can_view`) -/

/-- **Theorem 4 (`banned_global_never_advertised`):**
    Every `HardBanned` global has `is_global_advertised = ok false`. -/
theorem banned_global_never_advertised (g : WaylandGlobal)
    (h : classify_global g = ok GlobalClass.HardBanned) :
    is_global_advertised g = ok false := by
  unfold is_global_advertised
  rw [h, ok_bind_eq]

/-- **Theorem 5 (`banned_global_denied_all_tiers`):**
    Every `HardBanned` global is denied to EVERY `ClientTrustTier` (including
    `PrivilegedShell`). -/
theorem banned_global_denied_all_tiers (tier : ClientTrustTier) (g : WaylandGlobal)
    (h : classify_global g = ok GlobalClass.HardBanned) :
    can_view_global tier g = ok PolicyDecision.Deny := by
  unfold can_view_global
  rw [h, ok_bind_eq]

/-- **Theorem 6 (`ambient_clipboard_x11_fractional_virtual_input_always_denied`):**
    For EVERY `ClientIdentity` (even `PrivilegedShell`), all 8 hard-banned globals
    (including the 6 empirically observed on live `j516s` `niri 26.04`) are
    unconditionally denied by `can_client_view_global`. -/
theorem ambient_clipboard_x11_fractional_virtual_input_always_denied (id : ClientIdentity) :
    can_client_view_global id WaylandGlobal.ExtDataControlManager = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.WlrDataControlManager = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.WpFractionalScaleManager = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.XwaylandShell = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.XwaylandKeyboardGrab = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.MutterX11Interop = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.VirtualKeyboardManager = ok PolicyDecision.Deny ∧
    can_client_view_global id WaylandGlobal.VirtualPointerManager = ok PolicyDecision.Deny := by
  have htier : ∃ t, classify_client id = ok t := by
    unfold classify_client
    split_ifs <;> exact ⟨_, rfl⟩
  rcases htier with ⟨t, ht⟩
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    (unfold can_client_view_global; rw [ht, ok_bind_eq];
     exact banned_global_denied_all_tiers t _ rfl)

/-- **Theorem 7 (`untrusted_client_denied_all_globals`):**
    An `Untrusted` client is denied EVERY Wayland global in the taxonomy. -/
theorem untrusted_client_denied_all_globals (g : WaylandGlobal) :
    can_view_global ClientTrustTier.Untrusted g = ok PolicyDecision.Deny := by
  cases g <;> simp [can_view_global, classify_global]

/-- **Theorem 8 (`sandboxed_client_denied_privileged_and_security_context`):**
    Any client connected via `wp_security_context_v1` (`has_security_context = true`)
    is denied `wp_security_context_manager_v1` (no nested context minting) AND every
    `PrivilegedShellOnly` global (`ext_session_lock_manager_v1`, `zwlr_layer_shell_v1`,
    `zwlr_screencopy_manager_v1`, `ext_image_copy_capture_manager_v1`,
    `ext_foreign_toplevel_list_v1`, `zwlr_output_manager_v1`, etc.). -/
theorem sandboxed_client_denied_privileged_and_security_context
    (id : ClientIdentity) (g : WaylandGlobal)
    (hsc : id.has_security_context = true)
    (hcls : classify_global g = ok GlobalClass.PrivilegedShellOnly ∨
            classify_global g = ok GlobalClass.HostAppOnly) :
    can_client_view_global id g = ok PolicyDecision.Deny := by
  have htier : classify_client id = ok ClientTrustTier.Untrusted ∨
               classify_client id = ok ClientTrustTier.Sandboxed := by
    unfold classify_client
    rw [human_uid_min_val, human_uid_max_val]
    by_cases h1 : id.desktop_uid < 1000#u32
    · left; simp [h1]
    · by_cases h2 : id.desktop_uid ≥ 60000#u32
      · left; simp [h1, h2]
      · by_cases h3 : id.peer_uid ≠ id.desktop_uid
        · left; simp [h1, h2, h3]
        · right; simp [h1, h2, h3, hsc]
  unfold can_client_view_global
  rcases htier with hu | hs
  · rw [hu, ok_bind_eq]
    exact untrusted_client_denied_all_globals g
  · rw [hs, ok_bind_eq]
    unfold can_view_global
    rcases hcls with hp | hh
    · rw [hp, ok_bind_eq]
    · rw [hh, ok_bind_eq]

/-- **Theorem 9 (`session_lock_and_layer_shell_privileged_only`):**
    `ext_session_lock_manager_v1` (`nullg-login`) and `zwlr_layer_shell_v1` (`nullg-bar`)
    are accessible iff the client is `ClientTrustTier.PrivilegedShell`. -/
theorem session_lock_and_layer_shell_privileged_only (tier : ClientTrustTier) :
    (can_view_global tier WaylandGlobal.ExtSessionLockManager = ok PolicyDecision.Allow ↔
      tier = ClientTrustTier.PrivilegedShell) ∧
    (can_view_global tier WaylandGlobal.WlrLayerShell = ok PolicyDecision.Allow ↔
      tier = ClientTrustTier.PrivilegedShell) := by
  cases tier <;> simp [can_view_global, classify_global]

/-- **Theorem 10 (`gate0a_tb5_floor_visible_to_desktop_apps`):**
    Every `CoreClient` Gate 0A positive-control global (including `WlOutput`,
    `WlSubcompositor`, `WpViewporter`, `WlCompositor`, `WlShm`, `LinuxDmabuf`,
    `XdgWmBase`, `WlSeat`, `WlDataDeviceManager`) is visible to `Sandboxed`,
    `DesktopApp`, and `PrivilegedShell` clients, preventing `CNL-20261207-A518` TB#5
    Chromium/Antigravity hangs and `CHECK`-crashes. -/
theorem gate0a_tb5_floor_visible_to_desktop_apps (tier : ClientTrustTier) (g : WaylandGlobal)
    (htier : tier ≠ ClientTrustTier.Untrusted)
    (hcore : classify_global g = ok GlobalClass.CoreClient) :
    can_view_global tier g = ok PolicyDecision.Allow := by
  unfold can_view_global
  rw [hcore, ok_bind_eq]
  cases tier
  · contradiction
  · rfl
  · rfl
  · rfl

/-- **Theorem 11 (`can_view_implies_advertised`):**
    No client can ever be granted view access to an unadvertised (`HardBanned`) global. -/
theorem can_view_implies_advertised (tier : ClientTrustTier) (g : WaylandGlobal)
    (h : can_view_global tier g = ok PolicyDecision.Allow) :
    is_global_advertised g = ok true := by
  cases g <;> cases tier <;> simp [can_view_global, classify_global, is_global_advertised] at h ⊢

/-! ## 3. Output Mode, Exact Integer Scaling & Notch-Safe Work Area -/

/-- **Theorem 12 (`validate_output_mode_rejects_xwayland`):**
    Any XWayland-enabled mode configuration is unconditionally rejected. -/
theorem validate_output_mode_rejects_xwayland (w h r s : Std.U32) :
    validate_output_mode w h r s true = ok false := by
  unfold validate_output_mode
  rfl

/-- **Theorem 13 (`validate_output_mode_implies_exact_integer_scale`):**
    Whenever `validate_output_mode` returns `ok true`, XWayland is disabled, scale is
    an integer in `1..=4`, dimensions & refresh rate are strictly bounded, and both
    physical width and height divide evenly by `scale` (zero fractional scaling). -/
theorem validate_output_mode_implies_exact_integer_scale
    (w h r s : Std.U32) (xw : Bool)
    (hok : validate_output_mode w h r s xw = ok true) :
    xw = false ∧
    1 ≤ s.val ∧ s.val ≤ 4 ∧
    0 < w.val ∧ w.val ≤ 16384 ∧
    0 < h.val ∧ h.val ≤ 16384 ∧
    24000 ≤ r.val ∧ r.val ≤ 480000 ∧
    w.val % s.val = 0 ∧ h.val % s.val = 0 := by
  unfold validate_output_mode at hok
  rw [max_scale_val, max_dim_val, min_refresh_val, max_refresh_val] at hok
  cases xw
  · simp only [Bool.false_eq_true, ↓reduceIte] at hok
    by_cases hs1 : s < 1#u32
    · simp [hs1] at hok
    · simp only [hs1, ↓reduceIte] at hok
      by_cases hs4 : s > 4#u32
      · simp [hs4] at hok
      · simp only [hs4, ↓reduceIte] at hok
        by_cases hw0 : w = 0#u32
        · simp [hw0] at hok
        · simp only [hw0, ↓reduceIte] at hok
          by_cases hwm : w > 16384#u32
          · simp [hwm] at hok
          · simp only [hwm, ↓reduceIte] at hok
            by_cases hh0 : h = 0#u32
            · simp [hh0] at hok
            · simp only [hh0, ↓reduceIte] at hok
              by_cases hhm : h > 16384#u32
              · simp [hhm] at hok
              · simp only [hhm, ↓reduceIte] at hok
                by_cases hrmin : r < 24000#u32
                · simp [hrmin] at hok
                · simp only [hrmin, ↓reduceIte] at hok
                  by_cases hrmax : r > 480000#u32
                  · simp [hrmax] at hok
                  · simp only [hrmax, ↓reduceIte] at hok
                    have hs_lo : 1 ≤ s.val := by scalar_tac
                    have hs_hi : s.val ≤ 4 := by scalar_tac
                    have hs_nz : s.val ≠ 0 := by omega
                    rcases u32_rem_ok w s hs_nz with ⟨rw1, hrw1, hrw1_val⟩
                    rw [hrw1, ok_bind_eq] at hok
                    by_cases hrw0 : rw1 = 0#u32
                    · simp only [hrw0, ↓reduceIte] at hok
                      rcases u32_rem_ok h s hs_nz with ⟨rh1, hrh1, hrh1_val⟩
                      rw [hrh1, ok_bind_eq] at hok
                      have hrh0 : rh1 = 0#u32 := by
                        simpa using hok
                      have hw_pos : 0 < w.val := by
                        have hne : w.val ≠ 0 := by intro hz; apply hw0; scalar_tac
                        omega
                      have hh_pos : 0 < h.val := by
                        have hne : h.val ≠ 0 := by intro hz; apply hh0; scalar_tac
                        omega
                      have hw_mod : w.val % s.val = 0 := by
                        rw [← hrw1_val, hrw0]; rfl
                      have hh_mod : h.val % s.val = 0 := by
                        rw [← hrh1_val, hrh0]; rfl
                      exact ⟨rfl, hs_lo, hs_hi, hw_pos, by scalar_tac, hh_pos, by scalar_tac,
                        by scalar_tac, by scalar_tac, hw_mod, hh_mod⟩
                    · simp [hrw0] at hok
  · simp at hok

/-- **Theorem 14 (`j516s_output_mode_valid_witness`):**
    Physical `j516s` native `3456x2234@120Hz` `scale=2` (zero XWayland) passes
    `validate_output_mode`, while odd fractional width `3455` fails closed. -/
theorem j516s_output_mode_valid_witness :
    validate_output_mode J516S_PHYS_WIDTH J516S_PHYS_HEIGHT J516S_REFRESH_MHZ J516S_SCALE false = ok true ∧
    validate_output_mode 3455#u32 2234#u32 120000#u32 2#u32 false = ok false := by
  constructor
  · unfold validate_output_mode
    rw [j516s_w_val, j516s_h_val, j516s_r_val, j516s_s_val, max_scale_val, max_dim_val,
        min_refresh_val, max_refresh_val]
    have hr1 : 3456#u32 % 2#u32 = ok 0#u32 := by
      change UScalar.rem 3456#u32 2#u32 = ok 0#u32
      simp [UScalar.rem]
      rfl
    have hr2 : 2234#u32 % 2#u32 = ok 0#u32 := by
      change UScalar.rem 2234#u32 2#u32 = ok 0#u32
      simp [UScalar.rem]
      rfl
    simp [hr1, hr2]
  · unfold validate_output_mode
    rw [max_scale_val, max_dim_val, min_refresh_val, max_refresh_val]
    have hr1 : 3455#u32 % 2#u32 = ok 1#u32 := by
      change UScalar.rem 3455#u32 2#u32 = ok 1#u32
      simp [UScalar.rem]
      rfl
    simp [hr1]

/-- **Theorem 15 (`clamp_output_scale_bounded`):**
    For ALL `s : Std.U32`, `clamp_output_scale s` succeeds with `1 <= sc <= 4`. -/
theorem clamp_output_scale_bounded (s : Std.U32) :
    ∃ sc : Std.U32, clamp_output_scale s = ok sc ∧ 1 ≤ sc.val ∧ sc.val ≤ 4 := by
  unfold clamp_output_scale
  rw [max_scale_val]
  by_cases h1 : s < 1#u32
  · exact ⟨1#u32, by simp [h1], by decide, by decide⟩
  · by_cases h4 : s > 4#u32
    · exact ⟨4#u32, by simp [h1, h4], by decide, by decide⟩
    · exact ⟨s, by simp [h1, h4], by scalar_tac, by scalar_tac⟩

/-- **Theorem 16 (`compute_output_work_area_invariants`):**
    For ALL raw display dimensions, scales, top Action Bar exclusive zones, and
    Apple Silicon notch heights, `compute_output_work_area` succeeds and guarantees:
    - `a.work_y0 = a.top_reserved`, `a.work_y0 <= a.logical_h`,
    - `a.work_y0 + a.work_h = a.logical_h` (exact zero-gap partition),
    - `notch_h <= a.logical_h → notch_h <= a.work_y0` (maximized windows NEVER enter notch),
    - `top_ez <= a.logical_h → top_ez <= a.work_y0` (maximized windows NEVER overlap `nullg-bar`). -/
theorem compute_output_work_area_invariants
    (raw_w raw_h raw_scale top_ez notch_h : Std.U32) :
    ∃ a : OutputWorkArea,
      compute_output_work_area raw_w raw_h raw_scale top_ez notch_h = ok a ∧
      a.work_y0 = a.top_reserved ∧
      a.work_y0.val ≤ a.logical_h.val ∧
      a.work_y0.val + a.work_h.val = a.logical_h.val ∧
      (notch_h.val ≤ a.logical_h.val → notch_h.val ≤ a.work_y0.val) ∧
      (top_ez.val ≤ a.logical_h.val → top_ez.val ≤ a.work_y0.val) := by
  unfold compute_output_work_area
  rw [max_dim_val]
  have hpw : ∃ pw : Std.U32,
      (if raw_w > 16384#u32 then ok 16384#u32 else ok raw_w) = ok pw := by
    by_cases h : raw_w > 16384#u32 <;> simp [h]
  rcases hpw with ⟨pw, hpw_eq⟩
  rw [hpw_eq, ok_bind_eq]
  have hph : ∃ ph : Std.U32,
      (if raw_h > 16384#u32 then ok 16384#u32 else ok raw_h) = ok ph := by
    by_cases h : raw_h > 16384#u32 <;> simp [h]
  rcases hph with ⟨ph, hph_eq⟩
  rw [hph_eq, ok_bind_eq]
  rcases clamp_output_scale_bounded raw_scale with ⟨sc, hsc_eq, hsc_lo, _⟩
  rw [hsc_eq, ok_bind_eq]
  have hsc_nz : sc.val ≠ 0 := by omega
  rcases u32_div_ok pw sc hsc_nz with ⟨lw, hlw_eq, _⟩
  rw [hlw_eq, ok_bind_eq]
  rcases u32_div_ok ph sc hsc_nz with ⟨lh, hlh_eq, _⟩
  rw [hlh_eq, ok_bind_eq]
  have hrt : ∃ rt : Std.U32,
      (if top_ez ≥ notch_h then ok top_ez else ok notch_h) = ok rt ∧
      notch_h.val ≤ rt.val ∧ top_ez.val ≤ rt.val := by
    by_cases hcmp : top_ez ≥ notch_h
    · exact ⟨top_ez, by simp [hcmp], by scalar_tac, le_refl _⟩
    · exact ⟨notch_h, by simp [hcmp], le_refl _, by scalar_tac⟩
  rcases hrt with ⟨rt, hrt_eq, hrt_notch, hrt_ez⟩
  rw [hrt_eq, ok_bind_eq]
  by_cases hclamp : rt > lh
  · simp only [hclamp, ↓reduceIte, ok_bind_eq]
    rcases u32_sub_ok lh lh (le_refl _) with ⟨wh, hwh_eq, hwh_val⟩
    rw [hwh_eq, ok_bind_eq]
    refine ⟨{ logical_w := lw, logical_h := lh, work_y0 := lh, work_h := wh, top_reserved := lh },
      rfl, rfl, le_refl _, ?_, ?_, ?_⟩
    · dsimp only; omega
    · intro h; exact h
    · intro h; exact h
  · simp only [hclamp, ↓reduceIte, ok_bind_eq]
    have hrt_le : rt.val ≤ lh.val := by scalar_tac
    rcases u32_sub_ok lh rt hrt_le with ⟨wh, hwh_eq, hwh_val⟩
    rw [hwh_eq, ok_bind_eq]
    refine ⟨{ logical_w := lw, logical_h := lh, work_y0 := rt, work_h := wh, top_reserved := rt },
      rfl, rfl, hrt_le, ?_, ?_, ?_⟩
    · dsimp only; omega
    · intro _; exact hrt_notch
    · intro _; exact hrt_ez

/-- **Theorem 17 (`j516s_work_area_witness`):**
    Physical `j516s` (`3456x2234`, `scale=2`, `37` logical px top Action Bar / notch)
    produces the exact 16:10 `1728x1080` maximized-to-edges canvas (`work_y0 = 37`). -/
theorem j516s_work_area_witness :
    compute_output_work_area J516S_PHYS_WIDTH J516S_PHYS_HEIGHT J516S_SCALE
      J516S_NOTCH_LOGICAL_H J516S_NOTCH_LOGICAL_H =
    ok { logical_w := 1728#u32, logical_h := 1117#u32,
         work_y0 := 37#u32, work_h := 1080#u32, top_reserved := 37#u32 } := by
  unfold compute_output_work_area clamp_output_scale
  rw [j516s_w_val, j516s_h_val, j516s_s_val, j516s_notch_val, max_dim_val, max_scale_val]
  have hd1 : 3456#u32 / 2#u32 = ok 1728#u32 := by
    change UScalar.div 3456#u32 2#u32 = ok 1728#u32
    simp [UScalar.div]; rfl
  have hd2 : 2234#u32 / 2#u32 = ok 1117#u32 := by
    change UScalar.div 2234#u32 2#u32 = ok 1117#u32
    simp [UScalar.div]; rfl
  have hsub : 1117#u32 - 37#u32 = ok 1080#u32 := by
    change UScalar.sub 1117#u32 37#u32 = ok 1080#u32
    simp [UScalar.sub]; rfl
  simp [hd1, hd2, hsub]

/-! ## 4. Compositor IPC (`$NIRI_SOCKET`), OOM & Socket UMask -/

/-- **Theorem 18 (`locked_session_denies_all_compositor_ipc`):**
    While the session is locked (`ext_session_lock_v1` active), EVERY compositor IPC
    command is unconditionally denied. -/
theorem locked_session_denies_all_compositor_ipc (id : ClientIdentity) (cmd : CompositorIpcCommand) :
    authorize_compositor_ipc id cmd true = ok PolicyDecision.Deny := by
  unfold authorize_compositor_ipc
  rfl

/-- **Theorem 19 (`sandboxed_and_untrusted_denied_all_compositor_ipc`):**
    Any `Untrusted` or `Sandboxed` (`wp_security_context_v1`) client is unconditionally
    denied ALL compositor IPC commands (mechanically reinforcing Gate 0B `$NIRI_SOCKET`
    isolation). -/
theorem sandboxed_and_untrusted_denied_all_compositor_ipc
    (id : ClientIdentity) (cmd : CompositorIpcCommand) (locked : Bool)
    (htier : classify_client id = ok ClientTrustTier.Untrusted ∨
             classify_client id = ok ClientTrustTier.Sandboxed) :
    authorize_compositor_ipc id cmd locked = ok PolicyDecision.Deny := by
  unfold authorize_compositor_ipc
  cases locked
  · simp only [Bool.false_eq_true, ↓reduceIte]
    rcases htier with hu | hs
    · rw [hu, ok_bind_eq]
    · rw [hs, ok_bind_eq]
  · rfl

/-- **Theorem 20 (`ipc_spawn_and_quit_privileged_shell_only`):**
    `SpawnCommand` and `QuitCompositor` over compositor IPC are allowed iff the session
    is unlocked AND the caller is `ClientTrustTier.PrivilegedShell`. -/
theorem ipc_spawn_and_quit_privileged_shell_only (id : ClientIdentity) (locked : Bool) :
    (authorize_compositor_ipc id CompositorIpcCommand.SpawnCommand locked = ok PolicyDecision.Allow ↔
      locked = false ∧ classify_client id = ok ClientTrustTier.PrivilegedShell) ∧
    (authorize_compositor_ipc id CompositorIpcCommand.QuitCompositor locked = ok PolicyDecision.Allow ↔
      locked = false ∧ classify_client id = ok ClientTrustTier.PrivilegedShell) := by
  have htier : ∃ t, classify_client id = ok t := by
    unfold classify_client
    split_ifs <;> exact ⟨_, rfl⟩
  rcases htier with ⟨t, ht⟩
  cases locked
  · constructor
    · unfold authorize_compositor_ipc
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [ht, ok_bind_eq]
      cases t <;> simp
    · unfold authorize_compositor_ipc
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [ht, ok_bind_eq]
      cases t <;> simp
  · constructor
    · simp [authorize_compositor_ipc]
    · simp [authorize_compositor_ipc]

/-- **Theorem 21 (`compositor_oom_valid_iff`):**
    Exact characterization of compositor OOM protection (`-1000 <= score <= -900`). -/
theorem compositor_oom_valid_iff (score : Std.I32) :
    is_compositor_oom_valid score = ok true ↔
      ((-1000 : Int) ≤ score.val ∧ score.val ≤ (-900 : Int)) := by
  unfold is_compositor_oom_valid
  rw [comp_oom_min_val, comp_oom_max_val]
  by_cases hlo : score ≥ (-1000)#i32
  · simp only [hlo, ↓reduceIte, ok.injEq, decide_eq_true_eq]
    constructor
    · intro hhi; exact ⟨by scalar_tac, by scalar_tac⟩
    · rintro ⟨_, hhi⟩; scalar_tac
  · simp only [hlo, ↓reduceIte, ok.injEq, Bool.false_eq_true, false_iff]
    rintro ⟨hge, _⟩
    apply hlo
    scalar_tac

/-- **Theorem 22 (`ipc_umask_valid_iff` & `ipc_umask_and_oom_witnesses`):**
    Exact characterization of `$NIRI_SOCKET` `UMask` hardening (`umask <= 0o777` and
    `umask % 64 = 63`, equivalently masking all group/other bits `0o077`). -/
theorem ipc_umask_valid_iff (umask : Std.U32) :
    is_ipc_umask_valid umask = ok true ↔
      (umask.val ≤ 511 ∧ umask.val % 64 = 63) := by
  unfold is_ipc_umask_valid
  rw [max_umask_val, ipc_umask_mod_val, ipc_umask_rem_val]
  by_cases hle : umask ≤ 511#u32
  · simp only [hle, ↓reduceIte]
    rcases u32_rem_ok umask 64#u32 (by decide) with ⟨r, hr_eq, hr_val⟩
    rw [hr_eq, ok_bind_eq]
    simp only [ok.injEq, decide_eq_true_eq]
    have h64 : (64#u32).val = 64 := rfl
    rw [h64] at hr_val
    constructor
    · intro hr63
      refine ⟨by scalar_tac, ?_⟩
      have hrv : r.val = 63 := by rw [hr63]; rfl
      omega
    · rintro ⟨_, hmod⟩
      have hrv : r.val = 63 := by omega
      scalar_tac
  · simp only [hle, ↓reduceIte, ok.injEq, Bool.false_eq_true, false_iff]
    rintro ⟨hbound, _⟩
    apply hle
    scalar_tac

theorem ipc_umask_and_oom_witnesses :
    is_compositor_oom_valid (-900)#i32 = ok true ∧
    is_compositor_oom_valid (-500)#i32 = ok false ∧
    is_ipc_umask_valid 63#u32 = ok true ∧
    is_ipc_umask_valid 127#u32 = ok true ∧
    is_ipc_umask_valid 18#u32 = ok false ∧
    is_ipc_umask_valid 0#u32 = ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact (compositor_oom_valid_iff (-900)#i32).mpr ⟨by decide, by decide⟩
  · unfold is_compositor_oom_valid; rw [comp_oom_min_val, comp_oom_max_val]; simp
  · exact (ipc_umask_valid_iff 63#u32).mpr ⟨by decide, by decide⟩
  · exact (ipc_umask_valid_iff 127#u32).mpr ⟨by decide, by decide⟩
  · unfold is_ipc_umask_valid
    rw [max_umask_val, ipc_umask_mod_val, ipc_umask_rem_val]
    have hr : 18#u32 % 64#u32 = ok 18#u32 := by
      change UScalar.rem 18#u32 64#u32 = ok 18#u32
      simp [UScalar.rem]; rfl
    simp [hr]
  · unfold is_ipc_umask_valid
    rw [max_umask_val, ipc_umask_mod_val, ipc_umask_rem_val]
    have hr : 0#u32 % 64#u32 = ok 0#u32 := by
      change UScalar.rem 0#u32 64#u32 = ok 0#u32
      simp [UScalar.rem]; rfl
    simp [hr]

end Proofs.WmPolicyProofs
