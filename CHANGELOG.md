# Changelog

All notable changes to **`nullg-aurora`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Physical `j516s` Gate 0A–0C Qualification Record** ([`docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md`](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md)) documenting live PASS evidence across all three Executive Council `CNL-20261207-A518` hard entry gates (native 16K `Antigravity v2.38.0` + `Chromium 158` + `niri 26.04` `3456x2234@120Hz` `scale=2`, 5/5 `s2idle` cycles with 0 GPU faults, 27-interface `WAYLAND_DEBUG=client` trace, `oo7-daemon` reboot persistence, 7/7 `bwrap` confinement escape probes, and hands-off `G2-broken` automatic `btrfs-overlayfs` rollback + empirical 511 MiB ESP byte budget), unlocking Phase 0 `nullg-core`.
- **Gate 0A–0C Execution Suite** strictly adhering to Executive Council Verdict [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) (zero custom `nullg-wm`, `nullg-uki-boot`, Rust crate, or Lean 4 proof code prior to physical `j516s` qualification):
  - Unified Gate 0A–0C Execution Plan ([`docs/gates/EXECUTION_PLAN_GATE_0A_0C.md`](docs/gates/EXECUTION_PLAN_GATE_0A_0C.md)).
  - **Gate 0A (Physical `j516s` Positive Control):** Reversible Aurora ALARM + Limine bring-up runbook ([`docs/gates/GATE_0A_RUNBOOK.md`](docs/gates/GATE_0A_RUNBOOK.md)), automated smoke & telemetry harness ([`gates/gate-0a/nullg-gate0a-smoke.sh`](gates/gate-0a/nullg-gate0a-smoke.sh) covering native 16K pages, AGX3/Borealis, stock `niri` `3456x2234@120Hz` `scale=2`, `Antigravity v2.38.0`, ALARM `chromium`, `oo7-daemon` persistence, `zram`/`systemd-oomd`, 5 `s2idle` cycles, and `WAYLAND_DEBUG=1` global extraction), plus reference `niri`, `zram-generator`, and `oomd` configs.
  - **Appendix A (Opt-In TB4/USB4 PQ Diagnostic Harness):** Dev-only parameterized runbook ([`docs/gates/APPENDIX_A_TB4_DIAG.md`](docs/gates/APPENDIX_A_TB4_DIAG.md)), OpenSSH 10.x `mlkem768x25519-sha256` / `systemd-networkd` / `DiagTb4` `nftables` templates, renderer/validator ([`gates/tb4-diag/render-tb4-diag.sh`](gates/tb4-diag/render-tb4-diag.sh)), teardown gate ([`gates/tb4-diag/teardown-tb4-diag.sh`](gates/tb4-diag/teardown-tb4-diag.sh)), and USB-C Ethernet / `macvdmtool` fallback playbooks.
  - **Gate 0B (Adversarial Confinement Proof):** Confinement specification ([`docs/gates/GATE_0B_CONFINEMENT.md`](docs/gates/GATE_0B_CONFINEMENT.md)), `bwrap` agent-subshell wrapper ([`gates/gate-0b/nullg-agent-shell.sh`](gates/gate-0b/nullg-agent-shell.sh)), adversarial escape & zero-`NOPASSWD` probe suite ([`gates/gate-0b/nullg-gate0b-probe.sh`](gates/gate-0b/nullg-gate0b-probe.sh)), and zero-`NOPASSWD` `sudo-rs` / `_opbroker` systemd templates.
  - **Gate 0C (LUKS2 + `btrfs-overlayfs` Rollback Proof):** Rollback engineering & fault-injection test plan ([`docs/gates/GATE_0C_ROLLBACK.md`](docs/gates/GATE_0C_ROLLBACK.md)), systemd-native `btrfs-overlayfs` `mkinitcpio` hook + `overlay.ko` packer (`gates/gate-0c/mkinitcpio/`), and automated rollback verifier ([`gates/gate-0c/nullg-gate0c-verify.sh`](gates/gate-0c/nullg-gate0c-verify.sh)).
- Initial public repository scaffold for **`nullg-aurora`** — the Arch Linux ARM (`aarch64`) + Aurora Silicon distribution producer for **NullG** (`nullg`).
- Council-hardened **v3.2 Architecture & Design Specification** ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), including **Appendix A** (opt-in TB4/USB4 `mlkem768x25519-sha256` post-quantum bring-up diagnostic profile).
- Full 7-seat Executive Council Decision Record **`CNL-20261207-A518`** ([`docs/COUNCIL_AUDIT_CNL-20261207-A518.md`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md)) documenting primary-source tie-breaker verifications, fault-line rulings, and armed Gate 0A–0C kill criteria.
- Mandatory **TCB & Explicit Non-Claims Specification** ([`VERIFICATION.md`](VERIFICATION.md)) defining the two-core Lean 4 scope (`boot-policy-core`, `net-policy-core`), nightly/stable compilation firewall, and executable negative controls.
- Gate-driven execution roadmap ([`ROADMAP.md`](ROADMAP.md)) anchored by the 48-hour physical `j516s` positive-control smoke test and `2026-12-20` mandatory revisit gate.
- OLED × Google Neon visual suite (`docs/assets/hero-banner.png`, `docs/assets/social-preview.png`, `docs/assets/architecture.png`, `docs/assets/logo.svg`, `docs/assets/icon.png`).
