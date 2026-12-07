# Changelog

All notable changes to **`nullg`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Monorepo Consolidation (`mischa-thisness/nullg`):** Consolidated all first-party Rust crates, Lean 4 proofs, static verifier (`nullg-verify`), executable negative controls, hardware gate harnesses, and distro specs into the single flagship repository `mischa-thisness/nullg` (renamed from `nullg-aurora`), retiring the 6 unpatched `nullg-*` upstream mirror forks in favor of immutable upstream SHA pins in [`sources.lock.json`](sources.lock.json).

### Added
- **Phase 0 / Step 3 — Formally Verified Policy Cores & Stable-Rust Runtime Plane (`CNL-20261207-A518`):**
  - `crates/boot-policy-core`: Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` boot generation, rollback monotonicity, dynamic `j516s` ESP byte budget (`free_bytes * 100 >= total_bytes * 30`, `<= 3` slots), GC safety, `fsck.vfat -a` `0|1` acceptance, and cmdline/disk invariant core extracted via pinned Charon (`e24d7237`, `nightly-2026-11-25`) → Aeneas (`7d2dc399`) into `lean/Generated/BootPolicyCore.lean` and proved in `lean/Proofs/BootPolicyProofs.lean` (`0 sorryAx`, `0 Lean.ofReduceBool`, `leanchecker` PASS).
  - `crates/net-policy-core`: Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` canonical `inet nullg_filter` `nftables` AST compiler and formal packet-filter semantics extracted into `lean/Generated/NetPolicyCore.lean` and proved in `lean/Proofs/NetPolicyProofs.lean` (`default_deny_inbound`, `mesh_tunnel_scoping`, `0 sorryAx`, `leanchecker` PASS).
  - `lean/NullgVerify` (`lake exe nullg-verify`): Frozen Lean 4 static policy gatekeeper with built-in FIPS 180-4 SHA-256 (`--check-spec-pins`), hard M3 Max `T6031`/`T6034` SoC rejection, zero-`NOPASSWD` sudoers audit, `pacman.conf` precedence, `aurora-btrfs-v1` layout, and systemd unit whitelist checks (`18/18` self-tests PASS).
  - `crates/nullg-bootctl`: Stable-Rust (`#![forbid(unsafe_code)]`) boot & update manager (`nullg-bootctl`, `nullg-update`) consuming `boot-policy-core`, Gate 0C v1 `manifest.json`/`state.json`, atomic FAT32 staging, `aurora-limine-oneshot`, `fsck.vfat -a` `0|1`, and corrupt-generation rollback negative-control suite (`7/7` PASS).
  - `crates/nullg-login`: Stable-Rust minimal `greetd` IPC greeter and fail-closed pure-Rust Wayland `ext_session_lock_v1` lockscreen (`VT_LOCKSWITCH`, `OOMScoreAdjust=-900`, `pam_oo7.so` + `graphical.target` templates, `10/10` PASS).
  - `crates/nullg-opbroker`: Stable-Rust `_opbroker` Unix socket 1Password secret broker daemon (`LoadCredential` `0600` token loading, `SO_PEERCRED`, `/proc/<pid>/{exe,cgroup,status,ns}` verification, `allowlist.toml`, per-UID rate limiting, non-secret JSON audit logging, `11/11` Linux PASS).
  - `crates/nullg-confinement`: Stable-Rust two-stage kernel Landlock (`landlock_restrict_self`, ABI v1..v5) + `bwrap` agent-subshell wrapper validated live on physical `j516s` (`7/7` Gate 0B adversarial escape probes, `0` escapes, online DNS intact, `--offline` Landlock `EACCES`).
  - `scripts/negative_controls/`: Executable `nft -c -f` + live dual-netns packet-drop negative controls (verified live on physical `j516s`), `leanchecker` + exhaustive `Lean.collectAxioms` gate (`721` declarations across 5 modules), and deterministic `spec-pins.sha256` generator/verifier (`11` pins).
  - Updated [`VERIFICATION.md`](VERIFICATION.md) with the complete `2026-12-07` Verification Run Record alongside [`sources.lock.json`](sources.lock.json) and [`spec-pins.sha256`](spec-pins.sha256).
- **Physical `j516s` Gate 0A–0C Qualification Record** ([`docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md`](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md)) documenting live PASS evidence across all three Executive Council `CNL-20261207-A518` hard entry gates (native 16K `Antigravity v2.38.0` + `Chromium 158` + `niri 26.04` `3456x2234@120Hz` `scale=2`, 5/5 `s2idle` cycles with 0 GPU faults, 27-interface `WAYLAND_DEBUG=client` trace, `oo7-daemon` reboot persistence, 7/7 `bwrap` confinement escape probes, and hands-off `G2-broken` automatic `btrfs-overlayfs` rollback + empirical 511 MiB ESP byte budget).
- **Gate 0A–0C Execution Suite** strictly adhering to Executive Council Verdict [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) (unified execution plan, Gate 0A smoke/telemetry harness, Appendix A dev-only TB4/USB4 PQ diagnostic harness, Gate 0B confinement probe suite, and Gate 0C systemd-native `btrfs-overlayfs` mkinitcpio hook & rollback verifier).
- Initial v3.2 Architecture Specification ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), 7-seat Executive Council Decision Record (`CNL-20261207-A518`), TCB & Non-Claims Specification ([`VERIFICATION.md`](VERIFICATION.md)), Roadmap ([`ROADMAP.md`](ROADMAP.md)), and OLED × Google Neon visual suite (`docs/assets/`).
