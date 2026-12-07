#![no_std]
#![forbid(unsafe_code)]

//! NullG v3.2 `net-policy-core` — Zero-dependency `#![no_std]` canonical
//! default-deny `nftables` AST compiler and formal packet-filter semantics.
//!
//! Extracted directly to Lean 4 via Charon + Aeneas (`lean/Generated/NetPolicyCore.lean`)
//! and verified in `lean/Proofs/NetPolicyProofs.lean` with 0 `sorryAx`,
//! 0 `Lean.ofReduceBool`, and standard axioms only.

/// Fixed upper bound on rules in `FirewallAst.rules`.
pub const MAX_INPUT_RULES: usize = 6;

/// Base hook default policy (`table inet nullg_filter`).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum HookPolicy {
    Drop = 0,
    Accept = 1,
}

/// Packet evaluation verdict.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum Verdict {
    Drop = 0,
    Accept = 1,
}

/// Logical ingress interface class modeled by the firewall policy.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum IfaceClass {
    Loopback = 0,
    Tailscale0 = 1,
    DiagTb4 = 2,
    LanWanAny = 3,
}

/// L4 transport protocol class.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum TransportProto {
    Tcp = 6,
    Udp = 17,
    Icmp = 1,
    Other = 0,
}

/// Netfilter conntrack state.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum CtState {
    New = 0,
    EstablishedRelated = 1,
    Invalid = 2,
}

/// NullG firewall deployment profile.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum PolicyProfile {
    V0Strict = 0,
    MeshTailscale = 1,
    DevDiagTb4 = 2,
}

/// Address scoping mode (`AnyHost` corresponds to `0.0.0.0/0`).
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub enum ScopeKind {
    AnyHost = 0,
    ExactIpv4 = 1,
}

/// Candidate opt-in ingress exception passed to the policy compiler.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct IngressException {
    pub enabled: bool,
    pub iface: IfaceClass,
    pub proto: TransportProto,
    pub dport: u16,
    pub src_scope: ScopeKind,
    pub src_ipv4: u32,
    pub dst_scope: ScopeKind,
    pub dst_ipv4: u32,
}

/// Single canonical `chain input` rule in `table inet nullg_filter`.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct InputRule {
    pub active: bool,
    pub match_ct_invalid: bool,
    pub match_ct_established: bool,
    pub match_iface: bool,
    pub iface: IfaceClass,
    pub match_proto: bool,
    pub proto: TransportProto,
    pub match_dport: bool,
    pub dport: u16,
    pub match_src_ipv4: bool,
    pub src_ipv4: u32,
    pub match_dst_ipv4: bool,
    pub dst_ipv4: u32,
    pub verdict: Verdict,
}

/// Compiled canonical `table inet nullg_filter` AST.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct FirewallAst {
    pub profile: PolicyProfile,
    pub input_policy: HookPolicy,
    pub forward_policy: HookPolicy,
    pub output_policy: HookPolicy,
    pub rules: [InputRule; 6],
}

/// Abstract packet evaluated by the operational filter semantics.
#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "aeneas"), derive(Debug, PartialEq, Eq))]
pub struct Packet {
    pub iface: IfaceClass,
    pub proto: TransportProto,
    pub dport: u16,
    pub src_ipv4: u32,
    pub dst_ipv4: u32,
    pub ct_state: CtState,
}

/// Construct an inactive default-drop `InputRule` slot.
pub fn empty_rule() -> InputRule {
    InputRule {
        active: false,
        match_ct_invalid: false,
        match_ct_established: false,
        match_iface: false,
        iface: IfaceClass::Loopback,
        match_proto: false,
        proto: TransportProto::Other,
        match_dport: false,
        dport: 0,
        match_src_ipv4: false,
        src_ipv4: 0,
        match_dst_ipv4: false,
        dst_ipv4: 0,
        verdict: Verdict::Drop,
    }
}

/// Construct a disabled `IngressException` (canonical v0 default).
pub fn no_exception() -> IngressException {
    IngressException {
        enabled: false,
        iface: IfaceClass::Loopback,
        proto: TransportProto::Other,
        dport: 0,
        src_scope: ScopeKind::AnyHost,
        src_ipv4: 0,
        dst_scope: ScopeKind::AnyHost,
        dst_ipv4: 0,
    }
}

/// Pure `match`-based equality on `IfaceClass` (Aeneas-clean, no discriminant intrinsic).
pub fn iface_eq(a: IfaceClass, b: IfaceClass) -> bool {
    match a {
        IfaceClass::Loopback => matches!(b, IfaceClass::Loopback),
        IfaceClass::Tailscale0 => matches!(b, IfaceClass::Tailscale0),
        IfaceClass::DiagTb4 => matches!(b, IfaceClass::DiagTb4),
        IfaceClass::LanWanAny => matches!(b, IfaceClass::LanWanAny),
    }
}

/// Pure `match`-based equality on `TransportProto`.
pub fn proto_eq(a: TransportProto, b: TransportProto) -> bool {
    match a {
        TransportProto::Tcp => matches!(b, TransportProto::Tcp),
        TransportProto::Udp => matches!(b, TransportProto::Udp),
        TransportProto::Icmp => matches!(b, TransportProto::Icmp),
        TransportProto::Other => matches!(b, TransportProto::Other),
    }
}

/// Returns `true` iff `proto` is TCP or UDP.
pub fn proto_is_tcp_or_udp(proto: TransportProto) -> bool {
    matches!(proto, TransportProto::Tcp | TransportProto::Udp)
}

/// Convert a chain's default `HookPolicy` into a packet `Verdict`.
pub fn hook_policy_to_verdict(policy: HookPolicy) -> Verdict {
    match policy {
        HookPolicy::Drop => Verdict::Drop,
        HookPolicy::Accept => Verdict::Accept,
    }
}

/// Validate a candidate `IngressException` against `profile`.
///
/// - `V0Strict`: ALWAYS returns `false` if `exc.enabled` (zero non-loopback ingress in v0).
/// - `MeshTailscale`: ONLY allows `Tailscale0`, `Tcp | Udp`, `dport > 0`, and rejects
///   `LanWanAny` (plus any `ExactIpv4` scope carrying `0.0.0.0`).
/// - `DevDiagTb4`: ONLY allows `DiagTb4`, `Tcp`, `dport > 0`, `src_scope == ExactIpv4`
///   with `src_ipv4 != 0`, and `dst_scope == ExactIpv4` with `dst_ipv4 != 0`
///   (never `0.0.0.0/0`).
pub fn validate_exception(profile: PolicyProfile, exc: &IngressException) -> bool {
    if !exc.enabled {
        return true;
    }
    match profile {
        PolicyProfile::V0Strict => false,
        PolicyProfile::MeshTailscale => {
            let iface_ok = matches!(exc.iface, IfaceClass::Tailscale0);
            let proto_ok = proto_is_tcp_or_udp(exc.proto);
            let port_ok = exc.dport > 0;
            let src_ok = match exc.src_scope {
                ScopeKind::AnyHost => true,
                ScopeKind::ExactIpv4 => exc.src_ipv4 != 0,
            };
            let dst_ok = match exc.dst_scope {
                ScopeKind::AnyHost => true,
                ScopeKind::ExactIpv4 => exc.dst_ipv4 != 0,
            };
            iface_ok && proto_ok && port_ok && src_ok && dst_ok
        }
        PolicyProfile::DevDiagTb4 => {
            let iface_ok = matches!(exc.iface, IfaceClass::DiagTb4);
            let proto_ok = matches!(exc.proto, TransportProto::Tcp);
            let port_ok = exc.dport > 0;
            let src_ok = match exc.src_scope {
                ScopeKind::AnyHost => false,
                ScopeKind::ExactIpv4 => exc.src_ipv4 != 0,
            };
            let dst_ok = match exc.dst_scope {
                ScopeKind::AnyHost => false,
                ScopeKind::ExactIpv4 => exc.dst_ipv4 != 0,
            };
            iface_ok && proto_ok && port_ok && src_ok && dst_ok
        }
    }
}

/// Compile a `(PolicyProfile, IngressException)` pair into a canonical `FirewallAst`.
///
/// Returns `None` (fail closed) whenever `exc.enabled` fails `validate_exception`.
pub fn compile_policy(profile: PolicyProfile, exc: IngressException) -> Option<FirewallAst> {
    if exc.enabled && !validate_exception(profile, &exc) {
        return None;
    }

    let r_invalid = InputRule {
        active: true,
        match_ct_invalid: true,
        match_ct_established: false,
        match_iface: false,
        iface: IfaceClass::Loopback,
        match_proto: false,
        proto: TransportProto::Other,
        match_dport: false,
        dport: 0,
        match_src_ipv4: false,
        src_ipv4: 0,
        match_dst_ipv4: false,
        dst_ipv4: 0,
        verdict: Verdict::Drop,
    };

    let r_established = InputRule {
        active: true,
        match_ct_invalid: false,
        match_ct_established: true,
        match_iface: false,
        iface: IfaceClass::Loopback,
        match_proto: false,
        proto: TransportProto::Other,
        match_dport: false,
        dport: 0,
        match_src_ipv4: false,
        src_ipv4: 0,
        match_dst_ipv4: false,
        dst_ipv4: 0,
        verdict: Verdict::Accept,
    };

    let r_loopback = InputRule {
        active: true,
        match_ct_invalid: false,
        match_ct_established: false,
        match_iface: true,
        iface: IfaceClass::Loopback,
        match_proto: false,
        proto: TransportProto::Other,
        match_dport: false,
        dport: 0,
        match_src_ipv4: false,
        src_ipv4: 0,
        match_dst_ipv4: false,
        dst_ipv4: 0,
        verdict: Verdict::Accept,
    };

    let r_exception = if exc.enabled {
        let match_src = match exc.src_scope {
            ScopeKind::AnyHost => false,
            ScopeKind::ExactIpv4 => true,
        };
        let match_dst = match exc.dst_scope {
            ScopeKind::AnyHost => false,
            ScopeKind::ExactIpv4 => true,
        };
        InputRule {
            active: true,
            match_ct_invalid: false,
            match_ct_established: false,
            match_iface: true,
            iface: exc.iface,
            match_proto: true,
            proto: exc.proto,
            match_dport: true,
            dport: exc.dport,
            match_src_ipv4: match_src,
            src_ipv4: if match_src { exc.src_ipv4 } else { 0 },
            match_dst_ipv4: match_dst,
            dst_ipv4: if match_dst { exc.dst_ipv4 } else { 0 },
            verdict: Verdict::Accept,
        }
    } else {
        empty_rule()
    };

    Some(FirewallAst {
        profile,
        input_policy: HookPolicy::Drop,
        forward_policy: HookPolicy::Drop,
        output_policy: HookPolicy::Accept,
        rules: [
            r_invalid,
            r_established,
            r_loopback,
            r_exception,
            empty_rule(),
            empty_rule(),
        ],
    })
}

/// Check whether a single `InputRule` matches `pkt`.
pub fn rule_matches(rule: &InputRule, pkt: &Packet) -> bool {
    if !rule.active {
        return false;
    }
    if rule.match_ct_invalid && !matches!(pkt.ct_state, CtState::Invalid) {
        return false;
    }
    if rule.match_ct_established && !matches!(pkt.ct_state, CtState::EstablishedRelated) {
        return false;
    }
    if rule.match_iface && !iface_eq(rule.iface, pkt.iface) {
        return false;
    }
    if rule.match_proto && !proto_eq(rule.proto, pkt.proto) {
        return false;
    }
    if rule.match_dport && rule.dport != pkt.dport {
        return false;
    }
    if rule.match_src_ipv4 && rule.src_ipv4 != pkt.src_ipv4 {
        return false;
    }
    if rule.match_dst_ipv4 && rule.dst_ipv4 != pkt.dst_ipv4 {
        return false;
    }
    true
}

/// Evaluate `pkt` against `ast.rules[0..6]` in strict order, falling back to `ast.input_policy`.
pub fn eval_input_packet(ast: &FirewallAst, pkt: &Packet) -> Verdict {
    let r0 = ast.rules[0];
    if rule_matches(&r0, pkt) {
        return r0.verdict;
    }
    let r1 = ast.rules[1];
    if rule_matches(&r1, pkt) {
        return r1.verdict;
    }
    let r2 = ast.rules[2];
    if rule_matches(&r2, pkt) {
        return r2.verdict;
    }
    let r3 = ast.rules[3];
    if rule_matches(&r3, pkt) {
        return r3.verdict;
    }
    let r4 = ast.rules[4];
    if rule_matches(&r4, pkt) {
        return r4.verdict;
    }
    let r5 = ast.rules[5];
    if rule_matches(&r5, pkt) {
        return r5.verdict;
    }
    hook_policy_to_verdict(ast.input_policy)
}

/// Evaluate a forwarded packet against `ast.forward_policy` (always `Drop` for compiled ASTs).
pub fn eval_forward_packet(ast: &FirewallAst, _pkt: &Packet) -> Verdict {
    hook_policy_to_verdict(ast.forward_policy)
}

/// Returns `true` iff `rule` cannot act as an unscoped / `LanWanAny` non-loopback ingress accept rule.
pub fn rule_is_nonwildcard_nonloopback_safe(rule: &InputRule) -> bool {
    if !rule.active {
        return true;
    }
    match rule.verdict {
        Verdict::Drop => true,
        Verdict::Accept => {
            if rule.match_ct_established {
                return true;
            }
            if !rule.match_iface {
                return false;
            }
            match rule.iface {
                IfaceClass::Loopback => true,
                IfaceClass::Tailscale0 => {
                    rule.match_proto
                        && proto_is_tcp_or_udp(rule.proto)
                        && rule.match_dport
                        && rule.dport > 0
                }
                IfaceClass::DiagTb4 => {
                    let is_tcp = matches!(rule.proto, TransportProto::Tcp);
                    rule.match_proto
                        && is_tcp
                        && rule.match_dport
                        && rule.dport > 0
                        && rule.match_src_ipv4
                        && rule.src_ipv4 != 0
                        && rule.match_dst_ipv4
                        && rule.dst_ipv4 != 0
                }
                IfaceClass::LanWanAny => false,
            }
        }
    }
}

/// Structural AST audit predicate: `true` iff `ast` enforces `input_policy == Drop`,
/// `forward_policy == Drop`, and contains zero wildcard or `LanWanAny` ingress accept rules.
pub fn ast_has_no_wildcard_nonloopback_rule(ast: &FirewallAst) -> bool {
    let input_drop = match ast.input_policy {
        HookPolicy::Drop => true,
        HookPolicy::Accept => false,
    };
    let forward_drop = match ast.forward_policy {
        HookPolicy::Drop => true,
        HookPolicy::Accept => false,
    };
    let s0 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[0]);
    let s1 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[1]);
    let s2 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[2]);
    let s3 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[3]);
    let s4 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[4]);
    let s5 = rule_is_nonwildcard_nonloopback_safe(&ast.rules[5]);
    input_drop && forward_drop && s0 && s1 && s2 && s3 && s4 && s5
}

#[cfg(not(feature = "aeneas"))]
pub mod render;

#[cfg(all(test, not(feature = "aeneas")))]
mod tests {
    extern crate std;
    use std::string::String;

    use super::*;
    use crate::render::{format_ipv4, parse_ipv4, render_nftables, RenderOptions};

    // RFC 5737 TEST-NET-2 documentation-only IPv4 addresses (never real private/tailnet IPs).
    const TEST_LOCAL_IP: u32 = 0xC633_6401; // 198.51.100.1
    const TEST_PEER_IP: u32 = 0xC633_6402; // 198.51.100.2
    const TEST_OTHER_IP: u32 = 0xC633_6409; // 198.51.100.9

    #[test]
    fn v0_strict_rejects_every_enabled_exception() {
        let mesh_exc = IngressException {
            enabled: true,
            iface: IfaceClass::Tailscale0,
            proto: TransportProto::Tcp,
            dport: 8443,
            src_scope: ScopeKind::AnyHost,
            src_ipv4: 0,
            dst_scope: ScopeKind::AnyHost,
            dst_ipv4: 0,
        };
        assert!(!validate_exception(PolicyProfile::V0Strict, &mesh_exc));
        assert!(compile_policy(PolicyProfile::V0Strict, mesh_exc).is_none());

        let diag_exc = IngressException {
            enabled: true,
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Tcp,
            dport: 22,
            src_scope: ScopeKind::ExactIpv4,
            src_ipv4: TEST_PEER_IP,
            dst_scope: ScopeKind::ExactIpv4,
            dst_ipv4: TEST_LOCAL_IP,
        };
        assert!(!validate_exception(PolicyProfile::V0Strict, &diag_exc));
        assert!(compile_policy(PolicyProfile::V0Strict, diag_exc).is_none());
    }

    #[test]
    fn v0_strict_default_deny_inbound_and_loopback_accept() {
        let ast = compile_policy(PolicyProfile::V0Strict, no_exception())
            .expect("v0 with no exception compiles");
        assert_eq!(ast.input_policy, HookPolicy::Drop);
        assert_eq!(ast.forward_policy, HookPolicy::Drop);
        assert_eq!(ast.output_policy, HookPolicy::Accept);
        assert!(ast_has_no_wildcard_nonloopback_rule(&ast));

        // Loopback New -> Accept
        let lo_pkt = Packet {
            iface: IfaceClass::Loopback,
            proto: TransportProto::Tcp,
            dport: 8080,
            src_ipv4: 0x7F00_0001,
            dst_ipv4: 0x7F00_0001,
            ct_state: CtState::New,
        };
        assert_eq!(eval_input_packet(&ast, &lo_pkt), Verdict::Accept);

        // Non-loopback New -> Drop across all classes & protocols
        for iface in [
            IfaceClass::Tailscale0,
            IfaceClass::DiagTb4,
            IfaceClass::LanWanAny,
        ] {
            for proto in [
                TransportProto::Tcp,
                TransportProto::Udp,
                TransportProto::Icmp,
                TransportProto::Other,
            ] {
                let pkt = Packet {
                    iface,
                    proto,
                    dport: 22,
                    src_ipv4: TEST_PEER_IP,
                    dst_ipv4: TEST_LOCAL_IP,
                    ct_state: CtState::New,
                };
                assert_eq!(eval_input_packet(&ast, &pkt), Verdict::Drop);
                assert_eq!(eval_forward_packet(&ast, &pkt), Verdict::Drop);
            }
        }

        // Invalid -> Drop even on Loopback
        let invalid_lo = Packet {
            iface: IfaceClass::Loopback,
            proto: TransportProto::Tcp,
            dport: 8080,
            src_ipv4: 0x7F00_0001,
            dst_ipv4: 0x7F00_0001,
            ct_state: CtState::Invalid,
        };
        assert_eq!(eval_input_packet(&ast, &invalid_lo), Verdict::Drop);

        // EstablishedRelated -> Accept
        let est_lan = Packet {
            iface: IfaceClass::LanWanAny,
            proto: TransportProto::Tcp,
            dport: 443,
            src_ipv4: TEST_PEER_IP,
            dst_ipv4: TEST_LOCAL_IP,
            ct_state: CtState::EstablishedRelated,
        };
        assert_eq!(eval_input_packet(&ast, &est_lan), Verdict::Accept);
    }

    #[test]
    fn mesh_tailscale_scoping_enforced() {
        // Reject LanWanAny, port 0, Icmp, or ExactIpv4 with 0.0.0.0
        for bad in [
            IngressException {
                enabled: true,
                iface: IfaceClass::LanWanAny,
                proto: TransportProto::Tcp,
                dport: 8443,
                src_scope: ScopeKind::AnyHost,
                src_ipv4: 0,
                dst_scope: ScopeKind::AnyHost,
                dst_ipv4: 0,
            },
            IngressException {
                enabled: true,
                iface: IfaceClass::Tailscale0,
                proto: TransportProto::Tcp,
                dport: 0,
                src_scope: ScopeKind::AnyHost,
                src_ipv4: 0,
                dst_scope: ScopeKind::AnyHost,
                dst_ipv4: 0,
            },
            IngressException {
                enabled: true,
                iface: IfaceClass::Tailscale0,
                proto: TransportProto::Icmp,
                dport: 8443,
                src_scope: ScopeKind::AnyHost,
                src_ipv4: 0,
                dst_scope: ScopeKind::AnyHost,
                dst_ipv4: 0,
            },
            IngressException {
                enabled: true,
                iface: IfaceClass::Tailscale0,
                proto: TransportProto::Udp,
                dport: 41641,
                src_scope: ScopeKind::ExactIpv4,
                src_ipv4: 0,
                dst_scope: ScopeKind::AnyHost,
                dst_ipv4: 0,
            },
        ] {
            assert!(compile_policy(PolicyProfile::MeshTailscale, bad).is_none());
        }

        let good_exc = IngressException {
            enabled: true,
            iface: IfaceClass::Tailscale0,
            proto: TransportProto::Tcp,
            dport: 8443,
            src_scope: ScopeKind::AnyHost,
            src_ipv4: 0,
            dst_scope: ScopeKind::AnyHost,
            dst_ipv4: 0,
        };
        let ast = compile_policy(PolicyProfile::MeshTailscale, good_exc)
            .expect("valid mesh exception compiles");
        assert!(ast_has_no_wildcard_nonloopback_rule(&ast));

        // Allowed on tailscale0:8443 TCP
        let ok_pkt = Packet {
            iface: IfaceClass::Tailscale0,
            proto: TransportProto::Tcp,
            dport: 8443,
            src_ipv4: TEST_PEER_IP,
            dst_ipv4: TEST_LOCAL_IP,
            ct_state: CtState::New,
        };
        assert_eq!(eval_input_packet(&ast, &ok_pkt), Verdict::Accept);

        // Wrong port on tailscale0 -> Drop
        let wrong_port = Packet {
            dport: 22,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &wrong_port), Verdict::Drop);

        // Same port on LanWanAny -> Drop
        let lan_pkt = Packet {
            iface: IfaceClass::LanWanAny,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &lan_pkt), Verdict::Drop);

        // Wrong protocol (UDP instead of TCP) -> Drop
        let udp_pkt = Packet {
            proto: TransportProto::Udp,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &udp_pkt), Verdict::Drop);
    }

    #[test]
    fn dev_diag_tb4_requires_exact_peer_and_local_ipv4() {
        // AnyHost source or destination MUST fail closed (never 0.0.0.0/0!)
        let any_src = IngressException {
            enabled: true,
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Tcp,
            dport: 22,
            src_scope: ScopeKind::AnyHost,
            src_ipv4: 0,
            dst_scope: ScopeKind::ExactIpv4,
            dst_ipv4: TEST_LOCAL_IP,
        };
        assert!(compile_policy(PolicyProfile::DevDiagTb4, any_src).is_none());

        let any_dst = IngressException {
            enabled: true,
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Tcp,
            dport: 22,
            src_scope: ScopeKind::ExactIpv4,
            src_ipv4: TEST_PEER_IP,
            dst_scope: ScopeKind::AnyHost,
            dst_ipv4: 0,
        };
        assert!(compile_policy(PolicyProfile::DevDiagTb4, any_dst).is_none());

        let udp_diag = IngressException {
            enabled: true,
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Udp,
            dport: 22,
            src_scope: ScopeKind::ExactIpv4,
            src_ipv4: TEST_PEER_IP,
            dst_scope: ScopeKind::ExactIpv4,
            dst_ipv4: TEST_LOCAL_IP,
        };
        assert!(compile_policy(PolicyProfile::DevDiagTb4, udp_diag).is_none());

        let exact_diag = IngressException {
            enabled: true,
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Tcp,
            dport: 22,
            src_scope: ScopeKind::ExactIpv4,
            src_ipv4: TEST_PEER_IP,
            dst_scope: ScopeKind::ExactIpv4,
            dst_ipv4: TEST_LOCAL_IP,
        };
        let ast = compile_policy(PolicyProfile::DevDiagTb4, exact_diag)
            .expect("exact diag-tb4 compiles");
        assert!(ast_has_no_wildcard_nonloopback_rule(&ast));

        let ok_pkt = Packet {
            iface: IfaceClass::DiagTb4,
            proto: TransportProto::Tcp,
            dport: 22,
            src_ipv4: TEST_PEER_IP,
            dst_ipv4: TEST_LOCAL_IP,
            ct_state: CtState::New,
        };
        assert_eq!(eval_input_packet(&ast, &ok_pkt), Verdict::Accept);

        let wrong_src = Packet {
            src_ipv4: TEST_OTHER_IP,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &wrong_src), Verdict::Drop);

        let wrong_dst = Packet {
            dst_ipv4: TEST_OTHER_IP,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &wrong_dst), Verdict::Drop);

        let lan_spoof = Packet {
            iface: IfaceClass::LanWanAny,
            ..ok_pkt
        };
        assert_eq!(eval_input_packet(&ast, &lan_spoof), Verdict::Drop);
    }

    #[test]
    fn wildcard_ast_audit_catches_tampered_rules() {
        let mut ast = compile_policy(PolicyProfile::V0Strict, no_exception()).unwrap();
        assert!(ast_has_no_wildcard_nonloopback_rule(&ast));

        // Injecting an unscoped Accept rule must fail the structural audit
        ast.rules[4] = InputRule {
            active: true,
            match_ct_invalid: false,
            match_ct_established: false,
            match_iface: false,
            iface: IfaceClass::LanWanAny,
            match_proto: true,
            proto: TransportProto::Tcp,
            match_dport: true,
            dport: 22,
            match_src_ipv4: false,
            src_ipv4: 0,
            match_dst_ipv4: false,
            dst_ipv4: 0,
            verdict: Verdict::Accept,
        };
        assert!(!ast_has_no_wildcard_nonloopback_rule(&ast));

        // Binding to LanWanAny must also fail the structural audit
        ast.rules[4].match_iface = true;
        assert!(!ast_has_no_wildcard_nonloopback_rule(&ast));
    }

    #[test]
    fn render_nftables_outputs_canonical_profiles() {
        assert_eq!(parse_ipv4("198.51.100.1"), Some(TEST_LOCAL_IP));
        assert_eq!(parse_ipv4("0.0.0.0"), Some(0));
        assert_eq!(parse_ipv4("256.1.1.1"), None);
        assert_eq!(parse_ipv4("198.51.100"), None);

        let mut ip_buf = String::new();
        format_ipv4(TEST_LOCAL_IP, &mut ip_buf).unwrap();
        assert_eq!(ip_buf, "198.51.100.1");

        // v0 strict
        let v0_ast = compile_policy(PolicyProfile::V0Strict, no_exception()).unwrap();
        let mut out = String::new();
        render_nftables(&v0_ast, &RenderOptions::default(), &mut out).unwrap();
        assert!(out.contains("table inet nullg_filter {"));
        assert!(out.contains("type filter hook input priority filter; policy drop;"));
        assert!(out.contains("ct state invalid drop"));
        assert!(out.contains("ct state established,related accept"));
        assert!(out.contains("iifname \"lo\" accept"));
        assert!(out.contains("type filter hook forward priority filter; policy drop;"));
        assert!(out.contains("type filter hook output priority filter; policy accept;"));
        assert!(!out.contains("tailscale0"));
        assert!(!out.contains("thunderbolt0"));

        // dev-diag-tb4
        let diag_ast = compile_policy(
            PolicyProfile::DevDiagTb4,
            IngressException {
                enabled: true,
                iface: IfaceClass::DiagTb4,
                proto: TransportProto::Tcp,
                dport: 22,
                src_scope: ScopeKind::ExactIpv4,
                src_ipv4: TEST_PEER_IP,
                dst_scope: ScopeKind::ExactIpv4,
                dst_ipv4: TEST_LOCAL_IP,
            },
        )
        .unwrap();
        let mut diag_out = String::new();
        render_nftables(&diag_ast, &RenderOptions::default(), &mut diag_out).unwrap();
        assert!(diag_out.contains(
            "iifname \"thunderbolt0\" ip saddr 198.51.100.2 ip daddr 198.51.100.1 tcp dport 22 ct state new counter accept"
        ));

        // Mesh with ExactIpv4 src+dst and UDP
        let mesh_udp_ast = compile_policy(
            PolicyProfile::MeshTailscale,
            IngressException {
                enabled: true,
                iface: IfaceClass::Tailscale0,
                proto: TransportProto::Udp,
                dport: 41641,
                src_scope: ScopeKind::ExactIpv4,
                src_ipv4: TEST_PEER_IP,
                dst_scope: ScopeKind::ExactIpv4,
                dst_ipv4: TEST_LOCAL_IP,
            },
        )
        .unwrap();
        let mut mesh_out = String::new();
        render_nftables(&mesh_udp_ast, &RenderOptions::default(), &mut mesh_out).unwrap();
        assert!(mesh_out.contains(
            "iifname \"tailscale0\" ip saddr 198.51.100.2 ip daddr 198.51.100.1 udp dport 41641 ct state new counter accept"
        ));
    }

    #[test]
    fn render_nftables_rejects_tampered_ast_and_bad_iface_names() {
        use crate::render::RenderError;

        let mut bad_ast = compile_policy(PolicyProfile::V0Strict, no_exception()).unwrap();
        bad_ast.input_policy = HookPolicy::Accept;
        let mut out = String::new();
        assert_eq!(
            render_nftables(&bad_ast, &RenderOptions::default(), &mut out),
            Err(RenderError::UnsafeAst)
        );

        let mesh_ast = compile_policy(
            PolicyProfile::MeshTailscale,
            IngressException {
                enabled: true,
                iface: IfaceClass::Tailscale0,
                proto: TransportProto::Tcp,
                dport: 8443,
                src_scope: ScopeKind::AnyHost,
                src_ipv4: 0,
                dst_scope: ScopeKind::AnyHost,
                dst_ipv4: 0,
            },
        )
        .unwrap();

        for bad_name in ["", "lo", "eth0\" accept", "too-long-interface-name-16"] {
            let mut buf = String::new();
            let opts = RenderOptions {
                tailscale_iface: bad_name,
                ..RenderOptions::default()
            };
            assert_eq!(
                render_nftables(&mesh_ast, &opts, &mut buf),
                Err(RenderError::InvalidInterfaceName)
            );
        }
    }
}
