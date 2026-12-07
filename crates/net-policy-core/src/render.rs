//! Canonical `nftables.conf` text renderer (`#![no_std]`, `core::fmt::Write`).
//!
//! Excluded from Charon + Aeneas extraction (`#[cfg(not(feature = "aeneas"))]`) so
//! the verified core stays pure integer/enum/fixed-array Rust with zero `core::fmt`.

use core::fmt::{self, Write};

use crate::{
    ast_has_no_wildcard_nonloopback_rule, FirewallAst, HookPolicy, IfaceClass, InputRule,
    PolicyProfile, TransportProto, Verdict,
};

/// Options controlling rendered `/etc/nftables.conf` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenderOptions<'a> {
    /// Emit `flush ruleset` before `table inet nullg_filter`.
    pub flush_ruleset: bool,
    /// Linux interface name for `IfaceClass::Tailscale0` (default `"tailscale0"`).
    pub tailscale_iface: &'a str,
    /// Linux interface name for `IfaceClass::DiagTb4` (default `"thunderbolt0"`).
    pub diag_iface: &'a str,
    /// Emit a non-terminal `counter` at the end of `chain input` to measure policy drops.
    pub drop_counter: bool,
}

impl<'a> Default for RenderOptions<'a> {
    fn default() -> Self {
        Self {
            flush_ruleset: false,
            tailscale_iface: "tailscale0",
            diag_iface: "thunderbolt0",
            drop_counter: false,
        }
    }
}

/// Errors that can occur when rendering a `FirewallAst` to `nftables` syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// The AST failed `ast_has_no_wildcard_nonloopback_rule` (refuses to emit unsafe config).
    UnsafeAst,
    /// An interface name contained invalid characters or reserved `"lo"`.
    InvalidInterfaceName,
    /// Underlying `core::fmt::Write` error.
    Fmt,
}

impl From<fmt::Error> for RenderError {
    fn from(_: fmt::Error) -> Self {
        RenderError::Fmt
    }
}

/// Validate a Linux interface name (`1..=15` ASCII `[A-Za-z0-9_.-]`, not `"lo"`, no quotes/spaces).
pub fn is_valid_nonloopback_iface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 || name == "lo" {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Format a host-order `u32` IPv4 address as dotted quad (`a.b.c.d`).
pub fn format_ipv4(ip: u32, out: &mut impl Write) -> fmt::Result {
    let a = (ip >> 24) & 0xFF;
    let b = (ip >> 16) & 0xFF;
    let c = (ip >> 8) & 0xFF;
    let d = ip & 0xFF;
    write!(out, "{}.{}.{}.{}", a, b, c, d)
}

/// Parse a strict dotted-quad IPv4 address (`a.b.c.d`) into a host-order `u32`.
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        let mut val: u16 = 0;
        for &b in part.as_bytes() {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val * 10 + (b - b'0') as u16;
        }
        if val > 255 {
            return None;
        }
        octets[count] = val as u8;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(
        ((octets[0] as u32) << 24)
            | ((octets[1] as u32) << 16)
            | ((octets[2] as u32) << 8)
            | (octets[3] as u32),
    )
}

fn hook_policy_str(p: HookPolicy) -> &'static str {
    match p {
        HookPolicy::Drop => "drop",
        HookPolicy::Accept => "accept",
    }
}

fn profile_str(p: PolicyProfile) -> &'static str {
    match p {
        PolicyProfile::V0Strict => "v0-strict",
        PolicyProfile::MeshTailscale => "mesh-tailscale",
        PolicyProfile::DevDiagTb4 => "dev-diag-tb4",
    }
}

fn render_rule(
    rule: &InputRule,
    profile: PolicyProfile,
    opts: &RenderOptions<'_>,
    out: &mut impl Write,
) -> Result<(), RenderError> {
    if !rule.active {
        return Ok(());
    }
    if rule.match_ct_invalid && rule.verdict == Verdict::Drop {
        writeln!(out, "        ct state invalid drop")?;
        return Ok(());
    }
    if rule.match_ct_established && rule.verdict == Verdict::Accept {
        writeln!(out, "        ct state established,related accept")?;
        return Ok(());
    }
    if rule.match_iface
        && rule.iface == IfaceClass::Loopback
        && !rule.match_proto
        && !rule.match_dport
        && !rule.match_src_ipv4
        && !rule.match_dst_ipv4
        && rule.verdict == Verdict::Accept
    {
        writeln!(out, "        iifname \"lo\" accept")?;
        return Ok(());
    }

    // Scoped non-loopback tunnel / P2P exception rule.
    if !rule.match_iface {
        return Err(RenderError::UnsafeAst);
    }
    let iface_name = match rule.iface {
        IfaceClass::Loopback => "lo",
        IfaceClass::Tailscale0 => {
            if !is_valid_nonloopback_iface_name(opts.tailscale_iface) {
                return Err(RenderError::InvalidInterfaceName);
            }
            opts.tailscale_iface
        }
        IfaceClass::DiagTb4 => {
            if !is_valid_nonloopback_iface_name(opts.diag_iface) {
                return Err(RenderError::InvalidInterfaceName);
            }
            opts.diag_iface
        }
        IfaceClass::LanWanAny => return Err(RenderError::UnsafeAst),
    };

    write!(out, "        iifname \"{}\"", iface_name)?;
    if rule.match_src_ipv4 {
        write!(out, " ip saddr ")?;
        format_ipv4(rule.src_ipv4, out)?;
    }
    if rule.match_dst_ipv4 {
        write!(out, " ip daddr ")?;
        format_ipv4(rule.dst_ipv4, out)?;
    }
    if rule.match_proto {
        let proto_kw = match rule.proto {
            TransportProto::Tcp => "tcp",
            TransportProto::Udp => "udp",
            TransportProto::Icmp | TransportProto::Other => return Err(RenderError::UnsafeAst),
        };
        if !rule.match_dport || rule.dport == 0 {
            return Err(RenderError::UnsafeAst);
        }
        write!(out, " {} dport {}", proto_kw, rule.dport)?;
    } else {
        return Err(RenderError::UnsafeAst);
    }

    let comment = match profile {
        PolicyProfile::V0Strict => return Err(RenderError::UnsafeAst),
        PolicyProfile::MeshTailscale => "nullg-mesh-tailscale: scoped tunnel ingress",
        PolicyProfile::DevDiagTb4 => "nullg-diag-tb4: dev-only Gate 0A-0C",
    };
    let verdict = match rule.verdict {
        Verdict::Accept => "accept",
        Verdict::Drop => "drop",
    };
    writeln!(
        out,
        " ct state new counter {} comment \"{}\"",
        verdict, comment
    )?;
    Ok(())
}

/// Render a verified `FirewallAst` into canonical `/etc/nftables.conf` syntax.
///
/// Refuses to render any AST that fails `ast_has_no_wildcard_nonloopback_rule`.
pub fn render_nftables(
    ast: &FirewallAst,
    opts: &RenderOptions<'_>,
    out: &mut impl Write,
) -> Result<(), RenderError> {
    if !ast_has_no_wildcard_nonloopback_rule(ast) {
        return Err(RenderError::UnsafeAst);
    }
    writeln!(out, "#!/usr/sbin/nft -f")?;
    writeln!(
        out,
        "# NullG v3.2 canonical nftables ruleset (compiled by Lean-verified net-policy-core)"
    )?;
    writeln!(out, "# Profile: {}", profile_str(ast.profile))?;
    writeln!(out)?;
    if opts.flush_ruleset {
        writeln!(out, "flush ruleset")?;
        writeln!(out)?;
    }
    writeln!(out, "table inet nullg_filter {{")?;
    writeln!(out, "    chain input {{")?;
    writeln!(
        out,
        "        type filter hook input priority filter; policy {};",
        hook_policy_str(ast.input_policy)
    )?;
    writeln!(out)?;
    for rule in &ast.rules {
        render_rule(rule, ast.profile, opts, out)?;
    }
    if opts.drop_counter {
        writeln!(out, "        counter comment \"nullg-input-default-drop\"")?;
    }
    writeln!(out, "    }}")?;
    writeln!(out)?;
    writeln!(out, "    chain forward {{")?;
    writeln!(
        out,
        "        type filter hook forward priority filter; policy {};",
        hook_policy_str(ast.forward_policy)
    )?;
    writeln!(out, "    }}")?;
    writeln!(out)?;
    writeln!(out, "    chain output {{")?;
    writeln!(
        out,
        "        type filter hook output priority filter; policy {};",
        hook_policy_str(ast.output_policy)
    )?;
    writeln!(out, "    }}")?;
    writeln!(out, "}}")?;
    Ok(())
}
