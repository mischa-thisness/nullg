//! CLI example rendering canonical `/etc/nftables.conf` from `net-policy-core`.
//!
//! Usage:
//!   cargo run -p net-policy-core --example render_nft -- v0 [--flush] [--drop-counter]
//!   cargo run -p net-policy-core --example render_nft -- mesh [--proto tcp|udp] [--dport 8443] [--iface tailscale0] [--src <ipv4>] [--dst <ipv4>] [--flush] [--drop-counter]
//!   cargo run -p net-policy-core --example render_nft -- diag-tb4 [--src 198.51.100.2] [--dst 198.51.100.1] [--dport 22] [--iface thunderbolt0] [--flush] [--drop-counter]

#[cfg(feature = "aeneas")]
fn main() {
    panic!("render_nft example is disabled under --features aeneas");
}

#[cfg(not(feature = "aeneas"))]
fn main() {
    use std::env;
    use std::process;

    use net_policy_core::render::{parse_ipv4, render_nftables, RenderOptions};
    use net_policy_core::{
        compile_policy, no_exception, IfaceClass, IngressException, PolicyProfile, ScopeKind,
        TransportProto,
    };

    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!(
            "Usage: render_nft <v0|mesh|diag-tb4> [--flush] [--drop-counter] [--proto tcp|udp|icmp] [--dport N] [--iface NAME] [--src IPV4] [--dst IPV4]"
        );
        process::exit(if args.is_empty() { 2 } else { 0 });
    }

    let mode = args[0].as_str();
    let mut flush_ruleset = false;
    let mut drop_counter = false;
    let mut proto_arg: Option<String> = None;
    let mut dport_arg: Option<u16> = None;
    let mut iface_arg: Option<String> = None;
    let mut src_arg: Option<String> = None;
    let mut dst_arg: Option<String> = None;
    let mut force_iface_class: Option<IfaceClass> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--flush" => flush_ruleset = true,
            "--drop-counter" => drop_counter = true,
            "--proto" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --proto requires a value");
                    process::exit(2);
                }
                proto_arg = Some(args[i].clone());
            }
            "--dport" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --dport requires a value");
                    process::exit(2);
                }
                match args[i].parse::<u16>() {
                    Ok(p) => dport_arg = Some(p),
                    Err(_) => {
                        eprintln!("error: invalid --dport '{}'", args[i]);
                        process::exit(2);
                    }
                }
            }
            "--iface" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --iface requires a value");
                    process::exit(2);
                }
                iface_arg = Some(args[i].clone());
            }
            "--iface-class" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --iface-class requires a value");
                    process::exit(2);
                }
                force_iface_class = Some(match args[i].as_str() {
                    "loopback" => IfaceClass::Loopback,
                    "tailscale0" => IfaceClass::Tailscale0,
                    "diag-tb4" => IfaceClass::DiagTb4,
                    "lan-wan" => IfaceClass::LanWanAny,
                    other => {
                        eprintln!("error: invalid --iface-class '{}'", other);
                        process::exit(2);
                    }
                });
            }
            "--src" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --src requires a value");
                    process::exit(2);
                }
                src_arg = Some(args[i].clone());
            }
            "--dst" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --dst requires a value");
                    process::exit(2);
                }
                dst_arg = Some(args[i].clone());
            }
            unknown => {
                eprintln!("error: unknown argument '{}'", unknown);
                process::exit(2);
            }
        }
        i += 1;
    }

    let parse_proto = |s: &str| -> TransportProto {
        match s {
            "tcp" => TransportProto::Tcp,
            "udp" => TransportProto::Udp,
            "icmp" => TransportProto::Icmp,
            _ => TransportProto::Other,
        }
    };

    let parse_ip_or_die = |label: &str, s: &str| -> u32 {
        match parse_ipv4(s) {
            Some(v) => v,
            None => {
                eprintln!("error: invalid IPv4 address for {}: '{}'", label, s);
                process::exit(2);
            }
        }
    };

    let (profile, exc, tailscale_iface, diag_iface) = match mode {
        "v0" | "v0-strict" => {
            let mut exc = no_exception();
            if dport_arg.is_some()
                || proto_arg.is_some()
                || src_arg.is_some()
                || dst_arg.is_some()
                || force_iface_class.is_some()
            {
                // Explicitly construct an enabled exception so compile_policy rejects it fail-closed.
                exc.enabled = true;
                exc.iface = force_iface_class.unwrap_or(IfaceClass::LanWanAny);
                exc.proto = proto_arg
                    .as_deref()
                    .map(parse_proto)
                    .unwrap_or(TransportProto::Tcp);
                exc.dport = dport_arg.unwrap_or(22);
            }
            (
                PolicyProfile::V0Strict,
                exc,
                "tailscale0".to_string(),
                "thunderbolt0".to_string(),
            )
        }
        "mesh" | "mesh-tailscale" => {
            let (src_scope, src_ipv4) = match src_arg.as_deref() {
                Some(s) => (ScopeKind::ExactIpv4, parse_ip_or_die("--src", s)),
                None => (ScopeKind::AnyHost, 0),
            };
            let (dst_scope, dst_ipv4) = match dst_arg.as_deref() {
                Some(s) => (ScopeKind::ExactIpv4, parse_ip_or_die("--dst", s)),
                None => (ScopeKind::AnyHost, 0),
            };
            let exc = IngressException {
                enabled: true,
                iface: force_iface_class.unwrap_or(IfaceClass::Tailscale0),
                proto: proto_arg
                    .as_deref()
                    .map(parse_proto)
                    .unwrap_or(TransportProto::Tcp),
                dport: dport_arg.unwrap_or(8443),
                src_scope,
                src_ipv4,
                dst_scope,
                dst_ipv4,
            };
            (
                PolicyProfile::MeshTailscale,
                exc,
                iface_arg.unwrap_or_else(|| "tailscale0".to_string()),
                "thunderbolt0".to_string(),
            )
        }
        "diag-tb4" | "dev-diag-tb4" => {
            // Default to RFC 5737 TEST-NET-2 example addresses when omitted.
            let src_str = src_arg.as_deref().unwrap_or("198.51.100.2");
            let dst_str = dst_arg.as_deref().unwrap_or("198.51.100.1");
            let src_ipv4 = parse_ip_or_die("--src", src_str);
            let dst_ipv4 = parse_ip_or_die("--dst", dst_str);
            let src_scope = if src_str == "0.0.0.0" {
                ScopeKind::AnyHost
            } else {
                ScopeKind::ExactIpv4
            };
            let dst_scope = if dst_str == "0.0.0.0" {
                ScopeKind::AnyHost
            } else {
                ScopeKind::ExactIpv4
            };
            let exc = IngressException {
                enabled: true,
                iface: force_iface_class.unwrap_or(IfaceClass::DiagTb4),
                proto: proto_arg
                    .as_deref()
                    .map(parse_proto)
                    .unwrap_or(TransportProto::Tcp),
                dport: dport_arg.unwrap_or(22),
                src_scope,
                src_ipv4,
                dst_scope,
                dst_ipv4,
            };
            (
                PolicyProfile::DevDiagTb4,
                exc,
                "tailscale0".to_string(),
                iface_arg.unwrap_or_else(|| "thunderbolt0".to_string()),
            )
        }
        other => {
            eprintln!("error: unknown profile '{}' (expected v0, mesh, or diag-tb4)", other);
            process::exit(2);
        }
    };

    let ast = match compile_policy(profile, exc) {
        Some(ast) => ast,
        None => {
            eprintln!("policy rejected: exception violates NullG net-policy-core invariants");
            process::exit(1);
        }
    };

    let opts = RenderOptions {
        flush_ruleset,
        tailscale_iface: &tailscale_iface,
        diag_iface: &diag_iface,
        drop_counter,
    };

    let mut rendered = String::new();
    if let Err(err) = render_nftables(&ast, &opts, &mut rendered) {
        eprintln!("render failed: {:?}", err);
        process::exit(1);
    }
    print!("{}", rendered);
}
