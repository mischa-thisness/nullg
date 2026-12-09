//! CLI entrypoint for `nullg-apply-firewall` (atomic Lean-verified `net-policy-core`
//! `/etc/nftables.conf` installer).

#![forbid(unsafe_code)]

use nullg_firewall::{
    apply_firewall, render_canonical_v0, ApplyConfig, RealFirewallOps, DEFAULT_BASE_RULESET,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    println!(
        "Usage: nullg-apply-firewall [--with-dev-dropins] [--reload] [--check-only] [--print]\n  \
         [--base <path>] [--target <path>] [--dropins-dir <path>] [--nft-bin <path>]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = ApplyConfig::default();
    let mut ops = RealFirewallOps::default();
    let mut print_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--with-dev-dropins" => {
                cfg.with_dev_dropins = true;
                i += 1;
            }
            "--reload" => {
                cfg.reload = true;
                i += 1;
            }
            "--check-only" => {
                cfg.check_only = true;
                i += 1;
            }
            "--print" => {
                print_only = true;
                i += 1;
            }
            "--base" if i + 1 < args.len() => {
                cfg.base_ruleset = Some(PathBuf::from(&args[i + 1]));
                cfg.require_base_file = true;
                i += 2;
            }
            "--no-base-check" => {
                cfg.base_ruleset = None;
                cfg.require_base_file = false;
                i += 1;
            }
            "--target" if i + 1 < args.len() => {
                cfg.target_conf = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--dropins-dir" if i + 1 < args.len() => {
                cfg.dropins_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--nft-bin" if i + 1 < args.len() => {
                ops.nft_bin = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "-V" | "--version" => {
                println!("nullg-apply-firewall {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("nullg-apply-firewall: unknown option '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    if print_only {
        match render_canonical_v0(cfg.with_dev_dropins) {
            Ok(text) => {
                print!("{text}");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("nullg-apply-firewall: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // If default base ruleset is explicitly missing in non-packaged dev runs, keep
    // compiling directly from Lean-verified net-policy-core; if present, verify parity.
    if cfg.base_ruleset.as_deref() == Some(std::path::Path::new(DEFAULT_BASE_RULESET))
        && !std::path::Path::new(DEFAULT_BASE_RULESET).exists()
    {
        cfg.base_ruleset = None;
    }

    match apply_firewall(&cfg, &ops) {
        Ok(res) => {
            if res.check_only {
                println!(
                    "PASS: validated canonical net-policy-core ruleset ({} B, base_verified={}, with_dev_dropins={})",
                    res.bytes_rendered, res.base_verified, res.with_dev_dropins
                );
            } else {
                println!(
                    "PASS: validated and installed {} ({} B, base_verified={}, with_dev_dropins={}, reload={})",
                    res.target_conf.display(),
                    res.bytes_rendered,
                    res.base_verified,
                    res.with_dev_dropins,
                    res.reloaded
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nullg-apply-firewall: {e}");
            ExitCode::from(1)
        }
    }
}
