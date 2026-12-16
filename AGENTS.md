# NullG — Agent & Contributor Charter (`mischa-thisness/nullg`)

Minimal Boot-to-Antigravity Arch Linux ARM (`aarch64`) distribution for Apple Silicon (`linux-aurora 7.3.0` native 16K pages, `mesa-aurora 26.3`, Limine, `niri`, `greetd`, `oo7`, `btrfs-overlayfs`), pairing **6 stable-Rust runtime crates** with **5 Charon + Aeneas → Lean 4 (`v4.36.0`) kernel-checked policy cores** (`11` workspace crates total).

---

## 1. Compilation Firewall & Frozen Scope Boundaries

- **Nightly / Stable Firewall:** Only the 5 zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` policy cores (`crates/auth-policy-core`, `crates/boot-policy-core`, `crates/net-policy-core`, `crates/shell-policy-core`, `crates/wm-policy-core`) are extracted via pinned Charon (`e24d7237`, `nightly-2026-11-25`) → Aeneas (`7d2dc399`) → Lean 4 (`v4.36.0`). All 6 shipped runtime crates (`nullg-bootctl`, `nullg-login`, `nullg-bar`, `nullg-firewall`, `nullg-opbroker`, `nullg-confinement`) MUST compile cleanly on **stable Rust** with zero userspace shell scripts in runtime auth, firewall, ESP sync/handoff, or Action Bar paths.
- **Pre-Revisit Scope Freeze (`CNL-20261207-A518`):** Do **NOT** create `crates/nullg-wm` (Phase 1) or `crates/nullg-uki-boot` (Phase 2) before the `2026-12-20` mandatory Council revisit. `scripts/audit_repo_hygiene.py` fails closed if either directory exists.
- **Zero-Churn Gate W0 Discipline (`CNL-20261209-79B8`):** Keep `0%` unnecessary Lean-proof churn while closing operational and security backlog items (`AUD-01`–`AUD-14` in [docs/audits/2026-12-09_full_repository_audit_cb85de3.md](docs/audits/2026-12-09_full_repository_audit_cb85de3.md)) and completing physical `j516s` burn-in ([docs/burnin/BURNIN_LOG.md](docs/burnin/BURNIN_LOG.md)).
- **Tooling Quarantine (`CNL-20261209-893E`):** Keep `NoCompiler` quarantined out of `sources.lock.json` and CI; explicitly exclude `nanoda_bin` from multi-kernel replay (use `leanchecker`, `leanchecker-paranoid`, `con-ron --verified`, and `con-leche --verified`).

---

## 2. Non-Negotiable Hardware, Security & Epistemic Invariants

- **Apple Silicon SoC Allowlist:** Qualified `T6030` (M3 Pro `j516s`), `T8122` (M3), and M1/M2 families are admitted. **M3 Max `T6031`/`T6034` (`apple,j514c`, `apple,j516c`, `apple,j514m`, `apple,j516m`) MUST remain hard-blocked pre-partition** in both `lean/NullgVerify` and `catalogs/nullg-v0.1.schema5.json`.
- **Native 16K & Pure Wayland:** Zero XWayland (`xwayland-satellite { off }` strictly inside its block in `overlay/usr/share/nullg/niri-config.kdl`), zero `--no-sandbox` workarounds, zero `userpages 4k` hacks, zero `dtb_path` overrides in `limine.conf`, exact integer scaling (`scale=2` on `j516s` `3456×2234@120Hz`), and zero ambient clipboard (`ext_data_control`/`wlr_data_control`), `wp_fractional_scale`, `mutter_x11_interop`, or virtual-input globals in target Wayland manifests (`overlay/etc/nullg/wayland-globals.list`).
- **ESP & Rollback Safety:** Preserve `aurora-btrfs-v1` (`rootflags=subvol=root`), `m1n1/boot.bin.old`, `<= 3` boot slots, dynamic `free * 100 >= total * 30` headroom on `511 MiB` ESPs, and `fsck.vfat -a` `0|1` acceptance (`>= 2` fail-closed).
- **Privilege & Credential Isolation:**
  - Zero `NOPASSWD` sudoers rules in `overlay/etc/sudoers.d/10-nullg-sudoers`; zero `paru`/`yay` in base packages.
  - Zero ambient `OP_SERVICE_ACCOUNT_TOKEN` exposure: credentials remain isolated behind `_opbroker` (`0600` `LoadCredential` + `SO_PEERCRED` + `allowlist.toml` + SGID `/usr/bin/nullg-op-read`).
  - Preserve `nullg-confinement` two-stage Landlock ABI v1..v6+ + Stage 2 classic-BPF seccomp + `bwrap` (`0` escapes across `7/7` Gate 0B probes).
  - Never bundle dev-only lab tooling (`gates/dev-automation/`, `gates/tb4-diag/`, `scripts/nullg-chaos-soak.sh`) or bring-up drop-ins into `overlay/` or public v0.1 packages.
- **Epistemic Precision ([VERIFICATION.md](VERIFICATION.md)):** Never claim a "formally verified OS". Mathematical guarantees cover strictly the 5 isolated Lean 4 policy cores (`1,850` decls, `664` theorems, `0 sorryAx`, `0 Lean.ofReduceBool`, standard axioms only) and `nullg-verify` static overlay soundness theorems. Linux kernel, PAM, `oo7-daemon`, `greetd`, `niri`/Smithay, U-Boot, and Limine remain explicitly outside the Lean TCB.
- **Specification Closure Pins (`spec-pins.sha256`):** All 36 files listed in [spec-pins.sha256](spec-pins.sha256) are cryptographically pinned. Never modify pinned policy cores, generated/proof Lean files, `NullgVerify`, or audited `overlay/` configs without updating pins via `scripts/negative_controls/spec_pins.py --generate` and re-running the full Lean + `nullg-verify` gate.

---

## 3. Exact Verification Commands

Run the relevant subset locally before finalizing changes (matching [.github/workflows/ci.yml](.github/workflows/ci.yml)):

```bash
# 1. Stable Rust workspace tests (99/99 across 11 crates) & CI-aligned clippy
cargo test --workspace
cargo clippy --no-deps --all-targets \
  -p auth-policy-core -p net-policy-core -p shell-policy-core -p wm-policy-core \
  -p nullg-bootctl -p nullg-login -p nullg-bar -p nullg-opbroker -p nullg-confinement -p nullg-firewall \
  -- -D warnings
cargo clippy --no-deps --all-targets -p boot-policy-core \
  -- -D warnings -A clippy::question_mark -A clippy::needless_bool -A clippy::redundant_pattern_matching

# 2. Lean 4 build, NC-2 multi-kernel ExecSeal replay (11/11 leanchecker + paranoid, 6/6 con-ron/con-leche) & 13/13 guard-mutation kills
(cd lean && lake build)
python3 scripts/negative_controls/check_axioms_and_leanchecker.py --skip-build --paranoid --multi-kernel
python3 scripts/negative_controls/test_verification_guards.py

# 3. Frozen Lean 4 static gatekeeper (49/49 self-tests + overlay/, catalog & 36/36 spec-pins.sha256)
(cd lean && lake exe nullg-verify --self-test)
(cd lean && lake exe nullg-verify --check-soc T6030)
(cd lean && lake exe nullg-verify --check-pacman ../overlay/etc/pacman.conf)
(cd lean && lake exe nullg-verify --check-sudoers ../overlay/etc/sudoers.d/10-nullg-sudoers)
(cd lean && lake exe nullg-verify --check-btrfs-layout ../overlay/etc/aurora/image-layout)
(cd lean && lake exe nullg-verify --check-systemd-units ../overlay/etc/nullg/systemd-units.list)
(cd lean && lake exe nullg-verify --check-greetd-pam ../overlay/etc/pam.d/greetd)
(cd lean && lake exe nullg-verify --check-greetd-config ../overlay/etc/greetd/config.toml)
(cd lean && lake exe nullg-verify --check-greetd-dropin ../overlay/usr/lib/systemd/system/greetd.service.d/10-nullg.conf)
(cd lean && lake exe nullg-verify --check-lock-service ../overlay/usr/lib/systemd/user/nullg-lock.service)
(cd lean && lake exe nullg-verify --check-sleep-guard ../overlay/usr/lib/systemd/user/nullg-sleep-guard.service)
(cd lean && lake exe nullg-verify --check-niri-config ../overlay/usr/share/nullg/niri-config.kdl)
(cd lean && lake exe nullg-verify --check-niri-dropin ../overlay/usr/lib/systemd/user/niri.service.d/10-nullg-oomd.conf)
(cd lean && lake exe nullg-verify --check-wayland-globals ../overlay/etc/nullg/wayland-globals.list)
(cd lean && lake exe nullg-verify --check-bar-service ../overlay/usr/lib/systemd/user/nullg-bar.service)
(cd lean && lake exe nullg-verify --check-catalog ../catalogs/nullg-v0.1.schema5.json)
(cd lean && lake exe nullg-verify --check-spec-pins ../spec-pins.sha256 --root ..)
python3 scripts/negative_controls/spec_pins.py --verify

# 4. Catalog, pinned fetchers, dev-automation/chaos-soak self-tests (9/9) & mandatory repo hygiene gate
python3 catalogs/build_schema5_catalog.py --check
python3 scripts/promote_fetcher.py --audit
python3 gates/dev-automation/test-dev-automation.py
python3 scripts/audit_repo_hygiene.py

# 5. Linux nftables syntax & live dual-netns packet-drop negative controls (Linux only)
sudo bash scripts/negative_controls/run_nft_negative_controls.sh
```

---

## 4. Public Hygiene & Changelog Gate (Mandatory)

Always run `python3 scripts/audit_repo_hygiene.py` and require **`PASS` (`0` violations)** before finishing any edit:

- **Zero PII / Zero Secrets:** First-name-only authorship (`Mischa` / `mischa-thisness`), zero surnames, zero non-allowlisted personal email addresses, zero tokens or private key blocks.
- **Zero Private Network or Workstation Leakage:** Zero hardcoded RFC 1918 or Tailscale/CGNAT IPv4 addresses (only `127.0.0.1`, `0.0.0.0`, or RFC 5737 TEST-NETs) and zero hardcoded local workstation home paths anywhere in code, docs, or assets.
- **Zero Banned Marketing Buzzwords:** Strictly factual engineering prose; `scripts/audit_repo_hygiene.py` automatically rejects banned marketing terms.
- **Zero Broken Links & Accurate Changelogs:** Keep relative Markdown links valid and record notable architectural, verification, packaging, documentation, and visual updates under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) (Keep a Changelog 1.1.0 + SemVer).
