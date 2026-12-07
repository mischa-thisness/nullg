import Aeneas
import Generated.NetPolicyCore

/-!
# Proofs.NetPolicyProofs — Formal Security Proofs for `net-policy-core`

Mechanically proves NullG v3.2 firewall invariants directly over the Charon + Aeneas
extracted `#![no_std]` Rust compiler and operational packet semantics in
`Generated.NetPolicyCore` (`net_policy_core.*`):

- `default_deny_inbound`: Every compiled `V0Strict` AST enforces `input_policy = Drop`,
  `forward_policy = Drop`, and drops EVERY non-loopback `CtState.New` packet.
- `mesh_tunnel_scoping`: Under ANY compiled profile (`V0Strict`, `MeshTailscale`,
  `DevDiagTb4`):
  (a) Every `LanWanAny` `CtState.New` packet is unconditionally dropped (zero `0.0.0.0/0`
      LAN/WAN ingress);
  (b) Under `MeshTailscale`, any accepted non-loopback `New` packet MUST arrive on
      `IfaceClass.Tailscale0` with `Tcp | Udp` and `pkt.dport = exc.dport` (`exc.dport > 0`);
  (c) Under `DevDiagTb4`, any accepted non-loopback `New` packet MUST arrive on
      `IfaceClass.DiagTb4` with `Tcp`, `pkt.src_ipv4 = exc.src_ipv4 ≠ 0`,
      `pkt.dst_ipv4 = exc.dst_ipv4 ≠ 0`, and `pkt.dport = exc.dport > 0`;
  (d) Every `CtState.Invalid` packet is unconditionally dropped (even on loopback);
  (e) Every forwarded packet is unconditionally dropped (`eval_forward_packet = ok Drop`).
- `compiled_ast_has_no_wildcard_rule`: Every compiled AST satisfies the structural
  audit predicate `ast_has_no_wildcard_nonloopback_rule ast = ok true`.
- `compiled_loopback_new_accepted` & `compiled_established_accepted`: Positive controls
  confirming the policy is non-vacuous.

Verified with `lake env leanchecker`, **0 `sorryAx`**, **0 `Lean.ofReduceBool`**,
and standard axioms only (`⊆ {propext, Classical.choice, Quot.sound}`).
-/

namespace Proofs.NetPolicyProofs

open Aeneas Aeneas.Std Result
open net_policy_core

set_option maxHeartbeats 800000

/-! ## Core Equality Helper Lemmas -/

private theorem ok_bind_eq {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← ok x; f y) = f x :=
  Aeneas.Std.bind_tc_ok x f

private theorem iface_eq_eq_ok_true (a b : IfaceClass) :
    iface_eq a b = ok true ↔ a = b := by
  cases a <;> cases b <;> simp [iface_eq]

private theorem iface_eq_of_ne {a b : IfaceClass} (h : a ≠ b) :
    iface_eq a b = ok false := by
  cases a <;> cases b <;> simp_all [iface_eq]

private theorem proto_eq_eq_ok_true (a b : TransportProto) :
    proto_eq a b = ok true ↔ a = b := by
  cases a <;> cases b <;> simp [proto_eq]

/-! ## Canonical Rules Emitted by `compile_policy` -/

private def invalidRule : InputRule :=
  { active := true,
    match_ct_invalid := true,
    match_ct_established := false,
    match_iface := false,
    iface := IfaceClass.Loopback,
    match_proto := false,
    proto := TransportProto.Other,
    match_dport := false,
    dport := 0#u16,
    match_src_ipv4 := false,
    src_ipv4 := 0#u32,
    match_dst_ipv4 := false,
    dst_ipv4 := 0#u32,
    verdict := Verdict.Drop }

private def establishedRule : InputRule :=
  { active := true,
    match_ct_invalid := false,
    match_ct_established := true,
    match_iface := false,
    iface := IfaceClass.Loopback,
    match_proto := false,
    proto := TransportProto.Other,
    match_dport := false,
    dport := 0#u16,
    match_src_ipv4 := false,
    src_ipv4 := 0#u32,
    match_dst_ipv4 := false,
    dst_ipv4 := 0#u32,
    verdict := Verdict.Accept }

private def loopbackRule : InputRule :=
  { active := true,
    match_ct_invalid := false,
    match_ct_established := false,
    match_iface := true,
    iface := IfaceClass.Loopback,
    match_proto := false,
    proto := TransportProto.Other,
    match_dport := false,
    dport := 0#u16,
    match_src_ipv4 := false,
    src_ipv4 := 0#u32,
    match_dst_ipv4 := false,
    dst_ipv4 := 0#u32,
    verdict := Verdict.Accept }

private def emptyRuleVal : InputRule :=
  { active := false,
    match_ct_invalid := false,
    match_ct_established := false,
    match_iface := false,
    iface := IfaceClass.Loopback,
    match_proto := false,
    proto := TransportProto.Other,
    match_dport := false,
    dport := 0#u16,
    match_src_ipv4 := false,
    src_ipv4 := 0#u32,
    match_dst_ipv4 := false,
    dst_ipv4 := 0#u32,
    verdict := Verdict.Drop }

private theorem empty_rule_eq : empty_rule = ok emptyRuleVal := rfl

private theorem rule_matches_empty (pkt : Packet) :
    rule_matches emptyRuleVal pkt = ok false := by
  simp [emptyRuleVal, rule_matches]

private theorem rule_matches_invalid_of_invalid (pkt : Packet)
    (h : pkt.ct_state = CtState.Invalid) :
    rule_matches invalidRule pkt = ok true := by
  cases pkt
  simp only at h
  subst h
  simp [invalidRule, rule_matches]

private theorem rule_matches_invalid_of_new (pkt : Packet)
    (h : pkt.ct_state = CtState.New) :
    rule_matches invalidRule pkt = ok false := by
  cases pkt
  simp only at h
  subst h
  simp [invalidRule, rule_matches]

private theorem rule_matches_invalid_of_established (pkt : Packet)
    (h : pkt.ct_state = CtState.EstablishedRelated) :
    rule_matches invalidRule pkt = ok false := by
  cases pkt
  simp only at h
  subst h
  simp [invalidRule, rule_matches]

private theorem rule_matches_established_of_new (pkt : Packet)
    (h : pkt.ct_state = CtState.New) :
    rule_matches establishedRule pkt = ok false := by
  cases pkt
  simp only at h
  subst h
  simp [establishedRule, rule_matches]

private theorem rule_matches_established_of_established (pkt : Packet)
    (h : pkt.ct_state = CtState.EstablishedRelated) :
    rule_matches establishedRule pkt = ok true := by
  cases pkt
  simp only at h
  subst h
  simp [establishedRule, rule_matches]

private theorem rule_matches_loopback_of_loopback (pkt : Packet)
    (h : pkt.iface = IfaceClass.Loopback) :
    rule_matches loopbackRule pkt = ok true := by
  cases pkt
  simp only at h
  subst h
  simp [loopbackRule, rule_matches, iface_eq]

private theorem rule_matches_loopback_of_ne (pkt : Packet)
    (h : pkt.iface ≠ IfaceClass.Loopback) :
    rule_matches loopbackRule pkt = ok false := by
  cases pkt with
  | mk iface proto dport src dst ct =>
    simp only at h
    cases iface <;> simp [loopbackRule, rule_matches, iface_eq] at h ⊢

private def exceptionRuleOf (exc : IngressException) : InputRule :=
  let match_src := match exc.src_scope with
    | ScopeKind.AnyHost => false
    | ScopeKind.ExactIpv4 => true
  let match_dst := match exc.dst_scope with
    | ScopeKind.AnyHost => false
    | ScopeKind.ExactIpv4 => true
  { active := true,
    match_ct_invalid := false,
    match_ct_established := false,
    match_iface := true,
    iface := exc.iface,
    match_proto := true,
    proto := exc.proto,
    match_dport := true,
    dport := exc.dport,
    match_src_ipv4 := match_src,
    src_ipv4 := if match_src then exc.src_ipv4 else 0#u32,
    match_dst_ipv4 := match_dst,
    dst_ipv4 := if match_dst then exc.dst_ipv4 else 0#u32,
    verdict := Verdict.Accept }

private theorem iface_eq_total (a b : IfaceClass) :
    ∃ r : Bool, iface_eq a b = ok r := by
  cases a <;> cases b <;> exact ⟨_, rfl⟩

private theorem proto_eq_total (a b : TransportProto) :
    ∃ r : Bool, proto_eq a b = ok r := by
  cases a <;> cases b <;> exact ⟨_, rfl⟩

private theorem rule_matches_exceptionRuleOf_total (exc : IngressException) (pkt : Packet) :
    ∃ b : Bool, rule_matches (exceptionRuleOf exc) pkt = ok b := by
  rcases iface_eq_total exc.iface pkt.iface with ⟨bi, hbi⟩
  rcases proto_eq_total exc.proto pkt.proto with ⟨bp, hbp⟩
  unfold exceptionRuleOf rule_matches
  cases bi <;> cases bp <;> cases exc.src_scope <;> cases exc.dst_scope <;>
    simp only [hbi, hbp, ok_bind_eq, Bool.false_eq_true, ↓reduceIte]
  all_goals
    (try split_ifs) <;> exact ⟨_, rfl⟩

private theorem rule_matches_exceptionRuleOf_true (exc : IngressException) (pkt : Packet)
    (hm : rule_matches (exceptionRuleOf exc) pkt = ok true) :
    pkt.iface = exc.iface ∧
    pkt.proto = exc.proto ∧
    pkt.dport = exc.dport ∧
    (exc.src_scope = ScopeKind.ExactIpv4 → pkt.src_ipv4 = exc.src_ipv4) ∧
    (exc.dst_scope = ScopeKind.ExactIpv4 → pkt.dst_ipv4 = exc.dst_ipv4) := by
  unfold exceptionRuleOf rule_matches at hm
  simp only [↓reduceIte, Bool.false_eq_true] at hm
  have hiface : iface_eq exc.iface pkt.iface = ok true := by
    cases hi : exc.iface <;> cases hpi : pkt.iface <;> simp_all [iface_eq]
  have hiface_eq : pkt.iface = exc.iface :=
    ((iface_eq_eq_ok_true exc.iface pkt.iface).mp hiface).symm
  rw [hiface] at hm
  simp only [ok_bind_eq, ↓reduceIte] at hm
  have hproto : proto_eq exc.proto pkt.proto = ok true := by
    cases hp : exc.proto <;> cases hpp : pkt.proto <;> simp_all [proto_eq]
  have hproto_eq : pkt.proto = exc.proto :=
    ((proto_eq_eq_ok_true exc.proto pkt.proto).mp hproto).symm
  rw [hproto] at hm
  simp only [ok_bind_eq, ↓reduceIte] at hm
  have hdport_eq : pkt.dport = exc.dport := by
    by_cases hdp : exc.dport = pkt.dport
    · exact hdp.symm
    · have hbne : (exc.dport != pkt.dport) = true := bne_iff_ne.mpr hdp
      simp [hbne] at hm
  have hbne_dp : (exc.dport != pkt.dport) = false := by
    rw [hdport_eq]; simp
  simp only [hbne_dp, Bool.false_eq_true, ↓reduceIte] at hm
  refine ⟨hiface_eq, hproto_eq, hdport_eq, ?_, ?_⟩
  · intro hss
    rw [hss] at hm
    simp only [↓reduceIte] at hm
    by_cases hsrc : exc.src_ipv4 = pkt.src_ipv4
    · exact hsrc.symm
    · have hbne : (exc.src_ipv4 != pkt.src_ipv4) = true := bne_iff_ne.mpr hsrc
      simp [hbne] at hm
  · intro hds
    rw [hds] at hm
    cases hss : exc.src_scope
    · simp only [hss, Bool.false_eq_true, ↓reduceIte] at hm
      by_cases hdst : exc.dst_ipv4 = pkt.dst_ipv4
      · exact hdst.symm
      · have hbne : (exc.dst_ipv4 != pkt.dst_ipv4) = true := bne_iff_ne.mpr hdst
        simp [hbne] at hm
    · simp only [hss, ↓reduceIte] at hm
      by_cases hsrc : (exc.src_ipv4 != pkt.src_ipv4) = true
      · simp [hsrc] at hm
      · simp only [hsrc] at hm
        by_cases hdst : exc.dst_ipv4 = pkt.dst_ipv4
        · exact hdst.symm
        · have hbne : (exc.dst_ipv4 != pkt.dst_ipv4) = true := bne_iff_ne.mpr hdst
          simp [hbne] at hm

private theorem rule_matches_exceptionRuleOf_iface_ne (exc : IngressException) (pkt : Packet)
    (hne : exc.iface ≠ pkt.iface) :
    rule_matches (exceptionRuleOf exc) pkt = ok false := by
  unfold exceptionRuleOf rule_matches
  simp [iface_eq_of_ne hne]

/-! ## `validate_exception` & `compile_policy` Structural Lemmas -/

/-- Under `V0Strict`, every enabled ingress exception is rejected fail-closed. -/
theorem v0_rejects_any_enabled_exception (exc : IngressException)
    (hen : exc.enabled = true) :
    compile_policy PolicyProfile.V0Strict exc = ok none := by
  unfold compile_policy validate_exception
  simp [hen]

private theorem validate_exception_total (profile : PolicyProfile) (exc : IngressException) :
    ∃ b : Bool, validate_exception profile exc = ok b := by
  rcases exc with ⟨en, iface, proto, dport, sscope, sip, dscope, dip⟩
  unfold validate_exception proto_is_tcp_or_udp
  cases en
  · exact ⟨true, by simp⟩
  · cases profile
    · exact ⟨false, by simp⟩
    · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
        simp only [ok_bind_eq, Bool.false_eq_true, ↓reduceIte]
      all_goals
        (try split_ifs) <;> exact ⟨_, rfl⟩
    · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
        simp only [ok_bind_eq, Bool.false_eq_true, ↓reduceIte]
      all_goals
        (try split_ifs) <;> exact ⟨_, rfl⟩

private theorem validate_mesh_enabled_true (exc : IngressException)
    (hen : exc.enabled = true)
    (hval : validate_exception PolicyProfile.MeshTailscale exc = ok true) :
    exc.iface = IfaceClass.Tailscale0 ∧
    (exc.proto = TransportProto.Tcp ∨ exc.proto = TransportProto.Udp) ∧
    exc.dport > 0#u16 ∧
    (exc.src_scope = ScopeKind.ExactIpv4 → exc.src_ipv4 ≠ 0#u32) ∧
    (exc.dst_scope = ScopeKind.ExactIpv4 → exc.dst_ipv4 ≠ 0#u32) := by
  rcases exc with ⟨en, iface, proto, dport, sscope, sip, dscope, dip⟩
  simp only at hen ⊢
  subst hen
  unfold validate_exception proto_is_tcp_or_udp at hval
  by_cases hdp : dport > 0#u16
  · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
      simp only [hdp, ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq] at hval
    all_goals
      refine ⟨rfl, ?_, hdp, ?_, ?_⟩
      · first | exact Or.inl rfl | exact Or.inr rfl
      · intro h
        first
        | exact ScopeKind.noConfusion h
        | (by_cases hs : (sip != 0#u32) = true
           · exact bne_iff_ne.mp hs
           · simp [hs] at hval)
      · intro h
        first
        | exact ScopeKind.noConfusion h
        | (by_cases hd : (dip != 0#u32) = true
           · exact bne_iff_ne.mp hd
           · by_cases hs : (sip != 0#u32) = true <;> simp_all)
  · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
      simp only [hdp, ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq] at hval

private theorem validate_diag_enabled_true (exc : IngressException)
    (hen : exc.enabled = true)
    (hval : validate_exception PolicyProfile.DevDiagTb4 exc = ok true) :
    exc.iface = IfaceClass.DiagTb4 ∧
    exc.proto = TransportProto.Tcp ∧
    exc.dport > 0#u16 ∧
    exc.src_scope = ScopeKind.ExactIpv4 ∧
    exc.src_ipv4 ≠ 0#u32 ∧
    exc.dst_scope = ScopeKind.ExactIpv4 ∧
    exc.dst_ipv4 ≠ 0#u32 := by
  rcases exc with ⟨en, iface, proto, dport, sscope, sip, dscope, dip⟩
  simp only at hen ⊢
  subst hen
  unfold validate_exception at hval
  by_cases hdp : dport > 0#u16
  · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
      simp only [hdp, ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq] at hval
    · by_cases hs : (sip != 0#u32) = true <;> simp [hs] at hval
    · by_cases hs : (sip != 0#u32) = true
      · simp only [hs, ↓reduceIte, ok.injEq] at hval
        exact ⟨rfl, rfl, hdp, rfl, bne_iff_ne.mp hs, rfl, bne_iff_ne.mp hval⟩
      · simp [hs] at hval
  · cases iface <;> cases proto <;> cases sscope <;> cases dscope <;>
      simp only [hdp, ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq] at hval

/-- Exact structural decomposition of any `FirewallAst` returned by `compile_policy`. -/
private theorem compile_policy_some_characterization
    (profile : PolicyProfile) (exc : IngressException) (ast : FirewallAst)
    (hcomp : compile_policy profile exc = ok (some ast)) :
    (exc.enabled = true → validate_exception profile exc = ok true) ∧
    ast =
      { profile := profile,
        input_policy := HookPolicy.Drop,
        forward_policy := HookPolicy.Drop,
        output_policy := HookPolicy.Accept,
        rules := Array.make 6#usize
          [ invalidRule,
            establishedRule,
            loopbackRule,
            if exc.enabled then exceptionRuleOf exc else emptyRuleVal,
            emptyRuleVal,
            emptyRuleVal ] } := by
  unfold compile_policy at hcomp
  cases hen : exc.enabled
  · simp only [hen, Bool.false_eq_true, ↓reduceIte, empty_rule_eq, ok_bind_eq,
               ok.injEq, Option.some.injEq] at hcomp
    refine ⟨(fun h => by cases h), ?_⟩
    subst hcomp
    rfl
  · simp only [hen, ↓reduceIte] at hcomp
    rcases validate_exception_total profile exc with ⟨b, hb⟩
    rw [hb] at hcomp
    cases b
    · simp only [ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq, reduceCtorEq] at hcomp
    · cases hss : exc.src_scope <;> cases hds : exc.dst_scope <;>
        simp only [hss, hds, ok_bind_eq, ↓reduceIte, Bool.false_eq_true, empty_rule_eq,
                   ok.injEq, Option.some.injEq] at hcomp
      all_goals
        refine ⟨(fun _ => hb), ?_⟩
        rw [← hcomp]
        simp [exceptionRuleOf, hss, hds, invalidRule, establishedRule, loopbackRule, emptyRuleVal]

/-! ## Array Indexing Reduction for the Canonical 6-Rule Table -/

private theorem index_rules_0 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 0#usize = ok r0 := rfl

private theorem index_rules_1 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 1#usize = ok r1 := rfl

private theorem index_rules_2 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 2#usize = ok r2 := rfl

private theorem index_rules_3 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 3#usize = ok r3 := rfl

private theorem index_rules_4 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 4#usize = ok r4 := rfl

private theorem index_rules_5 (r0 r1 r2 r3 r4 r5 : InputRule) :
    Array.index_usize (Array.make 6#usize [r0, r1, r2, r3, r4, r5]) 5#usize = ok r5 := rfl

/-! ## Main Security Theorems -/

/-- **Theorem 1 (`default_deny_inbound`):**
    Every compiled `V0Strict` AST enforces `input_policy = Drop`, `forward_policy = Drop`,
    and drops EVERY `CtState.New` packet arriving on any non-loopback interface. -/
theorem default_deny_inbound
    (exc : IngressException) (ast : FirewallAst)
    (hcomp : compile_policy PolicyProfile.V0Strict exc = ok (some ast)) :
    ast.input_policy = HookPolicy.Drop ∧
    ast.forward_policy = HookPolicy.Drop ∧
    ∀ (pkt : Packet),
      pkt.ct_state = CtState.New →
      pkt.iface ≠ IfaceClass.Loopback →
      eval_input_packet ast pkt = ok Verdict.Drop := by
  obtain ⟨hval, hast⟩ := compile_policy_some_characterization PolicyProfile.V0Strict exc ast hcomp
  have hen : exc.enabled = false := by
    cases h : exc.enabled
    · rfl
    · have hv := hval h
      unfold validate_exception at hv
      simp [h] at hv
  subst hast
  refine ⟨rfl, rfl, ?_⟩
  intro pkt hnew hnonlo
  unfold eval_input_packet
  simp only [hen, Bool.false_eq_true, ↓reduceIte,
             index_rules_0, index_rules_1, index_rules_2,
             index_rules_3, index_rules_4, index_rules_5,
             ok_bind_eq,
             rule_matches_invalid_of_new pkt hnew,
             rule_matches_established_of_new pkt hnew,
             rule_matches_loopback_of_ne pkt hnonlo,
             rule_matches_empty pkt,
             hook_policy_to_verdict]

/-- **Theorem 2 (`mesh_tunnel_scoping`):**
    For EVERY compiled AST across ALL profiles (`V0Strict`, `MeshTailscale`, `DevDiagTb4`):
    (a) Every `New` packet arriving on `LanWanAny` is dropped (zero `0.0.0.0/0` LAN/WAN ingress);
    (b) In `MeshTailscale`, any accepted `New` non-loopback packet MUST have
        `pkt.iface = Tailscale0`, `pkt.proto ∈ {Tcp, Udp}`, and `pkt.dport = exc.dport` (`> 0`);
    (c) In `DevDiagTb4`, any accepted `New` non-loopback packet MUST have
        `pkt.iface = DiagTb4`, `pkt.proto = Tcp`, `pkt.src_ipv4 = exc.src_ipv4 ≠ 0`,
        `pkt.dst_ipv4 = exc.dst_ipv4 ≠ 0`, and `pkt.dport = exc.dport > 0`;
    (d) Every `CtState.Invalid` packet is unconditionally dropped;
    (e) Every forwarded packet is unconditionally dropped (`eval_forward_packet = ok Drop`). -/
theorem mesh_tunnel_scoping
    (profile : PolicyProfile) (exc : IngressException) (ast : FirewallAst)
    (hcomp : compile_policy profile exc = ok (some ast)) :
    (∀ (pkt : Packet),
      pkt.ct_state = CtState.New →
      pkt.iface = IfaceClass.LanWanAny →
      eval_input_packet ast pkt = ok Verdict.Drop) ∧
    (profile = PolicyProfile.MeshTailscale →
      ∀ (pkt : Packet),
        pkt.ct_state = CtState.New →
        pkt.iface ≠ IfaceClass.Loopback →
        eval_input_packet ast pkt = ok Verdict.Accept →
        pkt.iface = IfaceClass.Tailscale0 ∧
        (pkt.proto = TransportProto.Tcp ∨ pkt.proto = TransportProto.Udp) ∧
        pkt.dport = exc.dport ∧
        exc.dport > 0#u16) ∧
    (profile = PolicyProfile.DevDiagTb4 →
      ∀ (pkt : Packet),
        pkt.ct_state = CtState.New →
        pkt.iface ≠ IfaceClass.Loopback →
        eval_input_packet ast pkt = ok Verdict.Accept →
        pkt.iface = IfaceClass.DiagTb4 ∧
        pkt.proto = TransportProto.Tcp ∧
        pkt.src_ipv4 = exc.src_ipv4 ∧
        pkt.dst_ipv4 = exc.dst_ipv4 ∧
        pkt.dport = exc.dport ∧
        exc.src_ipv4 ≠ 0#u32 ∧
        exc.dst_ipv4 ≠ 0#u32 ∧
        exc.dport > 0#u16) ∧
    (∀ (pkt : Packet),
      pkt.ct_state = CtState.Invalid →
      eval_input_packet ast pkt = ok Verdict.Drop) ∧
    (∀ (pkt : Packet),
      eval_forward_packet ast pkt = ok Verdict.Drop) := by
  obtain ⟨hval, hast⟩ := compile_policy_some_characterization profile exc ast hcomp
  subst hast
  refine ⟨?part_a, ?part_b, ?part_c, ?part_d, ?part_e⟩
  · -- (a) Every New packet on LanWanAny is dropped under ANY profile
    intro pkt hnew hlan
    have hnonlo : pkt.iface ≠ IfaceClass.Loopback := by rw [hlan]; intro h; cases h
    unfold eval_input_packet
    cases hen : exc.enabled
    · simp only [Bool.false_eq_true, ↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_empty pkt,
                 hook_policy_to_verdict]
    · have hv := hval hen
      have hne_lan : exc.iface ≠ pkt.iface := by
        rw [hlan]
        cases profile
        · unfold validate_exception at hv; simp [hen] at hv
        · obtain ⟨hi, _⟩ := validate_mesh_enabled_true exc hen hv
          rw [hi]; intro h; cases h
        · obtain ⟨hi, _⟩ := validate_diag_enabled_true exc hen hv
          rw [hi]; intro h; cases h
      simp only [↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_exceptionRuleOf_iface_ne exc pkt hne_lan,
                 rule_matches_empty pkt,
                 Bool.false_eq_true, hook_policy_to_verdict]
  · -- (b) MeshTailscale: accepted New non-loopback packet MUST match Tailscale0 + Tcp|Udp + exc.dport (> 0)
    intro hprof pkt hnew hnonlo hacc
    subst hprof
    unfold eval_input_packet at hacc
    cases hen : exc.enabled
    · simp only [hen, Bool.false_eq_true, ↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_empty pkt,
                 hook_policy_to_verdict, ok.injEq, reduceCtorEq] at hacc
    · have hv := hval hen
      obtain ⟨hi_ts, hproto_tu, hdp_pos, _, _⟩ := validate_mesh_enabled_true exc hen hv
      simp only [hen, ↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_empty pkt,
                 Bool.false_eq_true, hook_policy_to_verdict] at hacc
      rcases rule_matches_exceptionRuleOf_total exc pkt with ⟨b3, hb3⟩
      rw [hb3] at hacc
      cases b3
      · simp only [ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq, reduceCtorEq] at hacc
      · obtain ⟨hp_if, hp_pr, hp_dp, _, _⟩ := rule_matches_exceptionRuleOf_true exc pkt hb3
        refine ⟨hp_if.trans hi_ts, ?_, hp_dp, hdp_pos⟩
        rw [hp_pr]
        exact hproto_tu
  · -- (c) DevDiagTb4: accepted New non-loopback packet MUST match DiagTb4 + Tcp + pinned src/dst IPv4 + dport
    intro hprof pkt hnew hnonlo hacc
    subst hprof
    unfold eval_input_packet at hacc
    cases hen : exc.enabled
    · simp only [hen, Bool.false_eq_true, ↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_empty pkt,
                 hook_policy_to_verdict, ok.injEq, reduceCtorEq] at hacc
    · have hv := hval hen
      obtain ⟨hi_tb, hpr_tcp, hdp_pos, hss_ex, hsrc_nz, hds_ex, hdst_nz⟩ :=
        validate_diag_enabled_true exc hen hv
      simp only [hen, ↓reduceIte,
                 index_rules_0, index_rules_1, index_rules_2,
                 index_rules_3, index_rules_4, index_rules_5,
                 ok_bind_eq,
                 rule_matches_invalid_of_new pkt hnew,
                 rule_matches_established_of_new pkt hnew,
                 rule_matches_loopback_of_ne pkt hnonlo,
                 rule_matches_empty pkt,
                 Bool.false_eq_true, hook_policy_to_verdict] at hacc
      rcases rule_matches_exceptionRuleOf_total exc pkt with ⟨b3, hb3⟩
      rw [hb3] at hacc
      cases b3
      · simp only [ok_bind_eq, Bool.false_eq_true, ↓reduceIte, ok.injEq, reduceCtorEq] at hacc
      · obtain ⟨hp_if, hp_pr, hp_dp, hp_src, hp_dst⟩ := rule_matches_exceptionRuleOf_true exc pkt hb3
        exact ⟨hp_if.trans hi_tb, hp_pr.trans hpr_tcp, hp_src hss_ex, hp_dst hds_ex, hp_dp,
               hsrc_nz, hdst_nz, hdp_pos⟩
  · -- (d) Every CtState.Invalid packet is dropped immediately by Rule 0
    intro pkt hinv
    unfold eval_input_packet
    simp only [index_rules_0, ok_bind_eq, rule_matches_invalid_of_invalid pkt hinv, ↓reduceIte]
    rfl
  · -- (e) Every forwarded packet is dropped unconditionally
    intro pkt
    rfl

/-- **Theorem 3 (`compiled_ast_has_no_wildcard_rule`):**
    Every compiled AST satisfies the structural audit predicate
    `ast_has_no_wildcard_nonloopback_rule ast = ok true`. -/
theorem compiled_ast_has_no_wildcard_rule
    (profile : PolicyProfile) (exc : IngressException) (ast : FirewallAst)
    (hcomp : compile_policy profile exc = ok (some ast)) :
    ast_has_no_wildcard_nonloopback_rule ast = ok true := by
  obtain ⟨hval, hast⟩ := compile_policy_some_characterization profile exc ast hcomp
  subst hast
  have hsafe3 :
      rule_is_nonwildcard_nonloopback_safe
        (if exc.enabled then exceptionRuleOf exc else emptyRuleVal) = ok true := by
    cases hen : exc.enabled
    · simp [rule_is_nonwildcard_nonloopback_safe, emptyRuleVal]
    · simp only [↓reduceIte]
      have hv := hval hen
      cases profile
      · unfold validate_exception at hv; simp [hen] at hv
      · obtain ⟨hi, hpr, hdp, _, _⟩ := validate_mesh_enabled_true exc hen hv
        unfold rule_is_nonwildcard_nonloopback_safe exceptionRuleOf proto_is_tcp_or_udp
        rcases hpr with htcp | hudp
        · simp [hi, htcp, hdp]
        · simp [hi, hudp, hdp]
      · obtain ⟨hi, hpr, hdp, hss, hsrc_nz, hds, hdst_nz⟩ := validate_diag_enabled_true exc hen hv
        unfold rule_is_nonwildcard_nonloopback_safe exceptionRuleOf
        have hs : (exc.src_ipv4 != 0#u32) = true := bne_iff_ne.mpr hsrc_nz
        have hd : (exc.dst_ipv4 != 0#u32) = true := bne_iff_ne.mpr hdst_nz
        simp [hi, hpr, hdp, hss, hds, hs, hd]
  unfold ast_has_no_wildcard_nonloopback_rule
  simp only [index_rules_0, index_rules_1, index_rules_2,
             index_rules_3, index_rules_4, index_rules_5,
             ok_bind_eq, hsafe3]
  simp [rule_is_nonwildcard_nonloopback_safe, invalidRule, establishedRule,
        loopbackRule, emptyRuleVal]

/-- **Positive Control (`compiled_loopback_new_accepted`):**
    Non-vacuity check: any `New` packet on `Loopback` is accepted by every compiled AST. -/
theorem compiled_loopback_new_accepted
    (profile : PolicyProfile) (exc : IngressException) (ast : FirewallAst) (pkt : Packet)
    (hcomp : compile_policy profile exc = ok (some ast))
    (hnew : pkt.ct_state = CtState.New)
    (hlo : pkt.iface = IfaceClass.Loopback) :
    eval_input_packet ast pkt = ok Verdict.Accept := by
  obtain ⟨_, hast⟩ := compile_policy_some_characterization profile exc ast hcomp
  subst hast
  unfold eval_input_packet
  simp only [index_rules_0, index_rules_1, index_rules_2, ok_bind_eq,
             rule_matches_invalid_of_new pkt hnew,
             rule_matches_established_of_new pkt hnew,
             rule_matches_loopback_of_loopback pkt hlo,
             Bool.false_eq_true, ↓reduceIte]
  rfl

/-- **Positive Control (`compiled_established_accepted`):**
    Non-vacuity check: any `EstablishedRelated` packet is accepted by every compiled AST. -/
theorem compiled_established_accepted
    (profile : PolicyProfile) (exc : IngressException) (ast : FirewallAst) (pkt : Packet)
    (hcomp : compile_policy profile exc = ok (some ast))
    (hest : pkt.ct_state = CtState.EstablishedRelated) :
    eval_input_packet ast pkt = ok Verdict.Accept := by
  obtain ⟨_, hast⟩ := compile_policy_some_characterization profile exc ast hcomp
  subst hast
  unfold eval_input_packet
  simp only [index_rules_0, index_rules_1, ok_bind_eq,
             rule_matches_invalid_of_established pkt hest,
             rule_matches_established_of_established pkt hest,
             Bool.false_eq_true, ↓reduceIte]
  rfl

end Proofs.NetPolicyProofs
