<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="NullG — Minimal Boot-to-Antigravity Apple Silicon Linux" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-v3.2_Council_Hardened-A855F7?style=flat-square&labelColor=111116" alt="Architecture v3.2" /></a>
  <a href="docs/COUNCIL_AUDIT_CNL-20261207-A518.md"><img src="https://img.shields.io/badge/Council_Audit-CNL--20261207--A518_(PIVOT_93%25)-00E5FF?style=flat-square&labelColor=111116" alt="Council Audit CNL-20261207-A518" /></a>
  <a href="VERIFICATION.md"><img src="https://img.shields.io/badge/Lean_4_+_Aeneas-2_Verified_Cores_%C2%B7_0_sorry-10B981?style=flat-square&labelColor=111116" alt="Lean 4 + Aeneas" /></a>
  <a href="ROADMAP.md"><img src="https://img.shields.io/badge/Stage-Phase_0_Step_3_Verified_%C2%B7_Gates_0A--0C_PASS-FF5E1A?style=flat-square&labelColor=111116" alt="Stage" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-A1A1AA?style=flat-square&labelColor=111116" alt="MIT License" /></a>
</p>

> **Minimal Boot-to-Antigravity Arch Linux ARM (`aarch64`) distribution for Apple Silicon**, built directly on [**Aurora Silicon**](https://github.com/aurora-silicon) (`linux-aurora 7.3.0`, `mesa-aurora 26.3`, `aurora-platform`, Limine), pairing a hardened stable-Rust runtime plane (`nullg-bootctl`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`, `niri`, `greetd`, `oo7`, `sudo-rs`, `ntpd-rs`, `uutils`, `fish 4`, `alacritty`) with **two Charon + Aeneas → Lean 4 (`v4.36.0`) kernel-checked policy cores** (`boot-policy-core` and `net-policy-core`), `nullg-verify`, Landlock/`bwrap` agent-subshell confinement, and hardware-tested LUKS2 + `btrfs-overlayfs` rollback — all unified in a single monorepo (`mischa-thisness/nullg`).
>
> **Status:** Pre-release (`v0.1` bring-up). **Physical `j516s` Gates 0A, 0B, and 0C PASSED (`2026-12-07`)** and **Phase 0 / Step 3 verified** (`leanchecker` 5/5 modules, `721` declarations, `0 sorryAx`, `0 Lean.ofReduceBool`, live `j516s` `nft` packet-drop & 7/7 Landlock+`bwrap` escape probes PASS). Next: Step 4 signed `[nullg]` feed, Schema-5 catalog, and 14-day burn-in ahead of the `2026-12-20` mandatory Council revisit ([`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md)).

[Why NullG?](#why-nullg) · [Architecture](#architecture--verification-boundary) · [Monorepo Structure](#monorepo-structure--compilation-firewall) · [Hardware Matrix](#apple-silicon-hardware-matrix) · [Verification & TCB](#formal-verification--honest-tcb) · [Docs & Roadmap](#documentation)

---

## Why NullG?

Most Apple Silicon Linux setups either ship full desktop environments (GNOME/KDE) with heavy background daemons, or assemble unverified shell scripts around rolling updates and AI coding agents. **`nullg`** takes an empirical, minimal-TCB systems engineering approach:

- **Built on Signed Aurora Hardware — Zero Kernel/Mesa Forks:** Consumes [`aurora-silicon/alarm-aurora`](https://github.com/aurora-silicon/alarm-aurora) directly (`linux-aurora 7.3.0` on native 16K pages, `mesa-aurora 26.3` native AGX3 Gallium GL/GLES + Borealis Vulkan, `aura` / `m1n1`, `uboot-aurora`, `speakerguardd`, `aurora-platform` LUKS2 first-boot).
- **120Hz ProMotion + Exact `scale=2` Pure Wayland (Zero XWayland):** Qualified on `j516s` at `3456x2234@120Hz` with flicker-free `appledrm` takeover, running **Antigravity `v2.38.0`** (`Electron/44.9.1`) and ALARM **`chromium`** on **native 16K pages** (no experimental `userpages 4k` wrapping, no `--no-sandbox`) over Wayland Ozone (`--ozone-platform=wayland --password-store=gnome-libsecret`).
- **Hardened Single-UID Confinement Without Breaking OAuth:** Abolishes `NOPASSWD` on root, `/boot/efi`, updates, firewall, and snapshots; removes `paru` from the base image; isolates `OP_SERVICE_ACCOUNT_TOKEN` behind dedicated `0600` `nullg-opbroker` (`SO_PEERCRED` + `LoadCredential` + `allowlist.toml` + non-secret audit log); and wraps Antigravity agent tool subshells in **kernel Landlock + `bwrap`** (`nullg-confinement`) stripping `DBUS_SESSION_BUS_ADDRESS`, `NIRI_SOCKET`, and Chromium profile reads while preserving GUI OAuth (`antigravity://` + `xdg-desktop-portal` + `oo7-daemon`).
- **Real LUKS2 + Read-Only Snapper Rollback:** Ships a hardware-tested systemd-native **`btrfs-overlayfs` mkinitcpio hook** over `aurora-btrfs-v1` (`rootflags=subvol=root`), lockstep kernel/initramfs generation pairing (`<= 3` ESP slots, dynamic `>= 30%` free ESP headroom), and hybrid atomic `/boot/efi/limine.conf` rename + `aurora-limine-oneshot` (`ubootefi.var` CRC32) confirmation via `nullg-bootctl`.
- **Pruned, Non-Vacuous Lean 4 Proofs + Negative Controls:** Verifies the two highest-leverage policy cores (`boot-policy-core` and `net-policy-core`) via pinned **Charon (`nightly-2026-11-25`) + Aeneas (`lean4:v4.36.0`)** behind a nightly/stable compilation firewall, paired with frozen `nullg-verify`, `spec-pins.sha256`, executable negative controls (`nft -c -f`, live dual-netns packet drops, corrupt-generation rollback tests, Gate 0B escape probes), and an explicit [`VERIFICATION.md`](VERIFICATION.md) non-claims boundary.
- **18 GB Unified RAM Hygiene & SoC Safety Gating:** Ships `zram` + `systemd-oomd` (pinning `nullg-login` and compositor at `OOMScoreAdjust=-900`) and delivers v0 via an upstream `aurora-installer` **Schema-5 catalog** that hard-blocks un-admitted M3 Max `T6031` and `T6034` chips pre-partition.

---

<!-- oled-neon:arch:start -->
## Architecture & Verification Boundary

<p align="center">
  <img src="docs/assets/architecture.png" alt="NullG v3.2 Architecture & Formal Verification Boundary" width="100%" />
</p>
<!-- oled-neon:arch:end -->

Full architectural specification: [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) (v3.2 — Council-Hardened).

---

## Monorepo Structure & Compilation Firewall

Only the two zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` policy cores are extracted via pinned Charon (`nightly-2026-11-25`) → Aeneas (`7d2dc399`) → Lean 4 (`v4.36.0`). All runtime OS binaries compile cleanly on **stable Rust**.

| Path | Role | Toolchain / Gate |
| :--- | :--- | :--- |
| `crates/boot-policy-core` | Zero-dep `#![no_std]` boot generation, rollback monotonicity, dynamic `j516s` ESP byte budget (`>= 30%` free, `<= 3` slots), GC safety & `fsck.vfat` `0\|1` policy core | Charon + Aeneas → `lean/Proofs/BootPolicyProofs.lean` (`leanchecker`, `0 sorryAx`) |
| `crates/net-policy-core` | Zero-dep `#![no_std]` canonical default-deny `inet nullg_filter` `nftables` AST compiler + packet-filter semantics | Charon + Aeneas → `lean/Proofs/NetPolicyProofs.lean` (`leanchecker`, `0 sorryAx`) |
| `crates/nullg-bootctl` | Stable-Rust boot & update manager (`nullg-bootctl`, `nullg-update`) consuming `boot-policy-core` | Stable Rust (`#![forbid(unsafe_code)]`) + corrupt-gen rollback suite |
| `crates/nullg-login` | Minimal `greetd` IPC greeter + fail-closed `ext_session_lock_v1` lockscreen (`VT_LOCKSWITCH`, `OOMScoreAdjust=-900`, `pam_oo7.so`) | Stable Rust (zero-C-dep Wayland wire client) |
| `crates/nullg-opbroker` | Dedicated `_opbroker` Unix socket 1Password broker (`LoadCredential`, `SO_PEERCRED`, `/proc` + cgroup checks, `allowlist.toml`, rate limit, non-secret audit log) | Stable Rust + live Linux `SO_PEERCRED` suite |
| `crates/nullg-confinement` | Two-stage kernel Landlock (`landlock_restrict_self`) + `bwrap` agent-subshell wrapper | Stable Rust + 7/7 live `j516s` Gate 0B escape probes |
| `lean/` | Charon/Aeneas `Generated/`, `Proofs/`, and frozen static gatekeeper `NullgVerify` (`lake exe nullg-verify`) | Lean 4 `v4.36.0` + `leanchecker` |
| `scripts/negative_controls/` | Live `nft -c -f` + dual-netns packet drops, `leanchecker` + exhaustive axiom audit, and `spec-pins.sha256` generator/verifier | Linux / `aarch64` CI + `j516s` |
| `gates/` & `docs/` | Physical `j516s` Gate 0A–0C qualification record, `btrfs-overlayfs` mkinitcpio hook, confinement & rollback harnesses, Council audit, and architecture spec | Hardware-qualified on physical `j516s` (`2026-12-07`) |

> **Deferred Scope (Explicitly Excluded in v0.1):** Custom compositor `nullg-wm` (Phase 1), custom UEFI loader `nullg-uki-boot` (Phase 2), and branded Swift DMG installer `nullg-mac-installer` (post-v1.0) are excluded until the 14-day daily-driver burn-in on `j516s` and the `2026-12-20` mandatory Council revisit.

---

## Apple Silicon Hardware Matrix

NullG strictly follows [`aurora-silicon/hardware-validation`](https://github.com/aurora-silicon/hardware-validation) rather than broad marketing claims:

| Chip Family | SoC / GPU | Aurora GPU Status (`2026-12-07`) | NullG v0.1 Catalog Policy |
| :--- | :--- | :--- | :--- |
| **M3 Pro** *(Primary Bring-Up: 16" `j516s`)* | `T6030` / `G15S` | Native AGX3 GLES + Borealis Vulkan 1.4 (`vkcube` + `gpubench` 14/14, 0 faults across `s2idle` & deep sleep) | **Qualified (Gates 0A–0C PASS)** |
| **M3** | `T8122` / `G15G` | Borealis Vulkan 1.4 + GL running (CTS 2883/2883, 0 faults on fw `27.2`) | Admitted in v0.1 |
| **M1 / M1 Pro / M1 Max / M2 / M2 Pro / M2 Max** | `T8103–T6021` | Qualified on Aurora ALARM + Limine | Admitted in v0.1 |
| **M3 Max (16-core CPU / 40-core GPU)** | `T6031` / `G15C` | No render node on main kernel w/ fw `27.2` yet (`linux#4168`) | **HARD BLOCKED pre-partition** |
| **M3 Max (14-core CPU / 30-core GPU)** | `T6034` | Not admitted by kernel or Mesa yet | **HARD BLOCKED pre-partition** |

---

## Formal Verification & Honest TCB

NullG rejects "proof theater" and documents its exact Trusted Computing Base and verified run record in [**`VERIFICATION.md`**](VERIFICATION.md) and [**`spec-pins.sha256`**](spec-pins.sha256):

| Scope | What Is Guaranteed | What Is Explicitly NOT Claimed |
| :--- | :--- | :--- |
| **`boot-policy-core`** *(Lean 4)* | Rollback monotonicity, `<= 3` ESP slots + dynamic `>= 30%` free headroom, GC safety, lockstep pairing, zero `dtb_path`, `fsck.vfat` `0\|1` (`0 sorryAx`, `leanchecker` PASS) | Does not verify U-Boot FAT32, Limine C binary, Btrfs kernel code, or `mkinitcpio` scripts |
| **`net-policy-core`** *(Lean 4)* | Default-deny `input drop` `nftables` AST + tunnel-scoped mesh monotonicity (`0 sorryAx`, `leanchecker` PASS), paired with live `j516s` `nft -c -f` & dual-netns packet drops | Does not verify kernel `nf_tables` runtime or userspace `nft` parser |
| **Runtime Rust Stack** *(Stable Rust)* | `#![forbid(unsafe_code)]` (except isolated audited Linux syscall wrappers), unit/property tests, live `j516s` 7/7 Gate 0B Landlock+`bwrap` probes | Not Lean-verified; PAM, `oo7-daemon`, `greetd`, `bwrap`, Landlock, and Smithay/libdrm stay in external TCB |
| **Hardware / Single-UID GUI** | Subshell confinement isolates agent commands from secrets & `NIRI_SOCKET`; per-Mac calibration never redistributed | Aurora U-Boot lacks hardware UEFI Secure Boot over FAT32 ESP (no physical Evil-Maid claim); Electron/Chromium GUI share UID 1000 with `oo7-daemon` |

---

## Documentation

- [**Physical `j516s` Gate 0A–0C Qualification Record**](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md) — Empirical PASS evidence across all three entry gates (`2026-12-07`)
- [**Unified Gate 0A–0C Execution Plan**](docs/gates/EXECUTION_PLAN_GATE_0A_0C.md) — Physical `j516s` bring-up runbooks, opt-in Appendix A TB4/USB4 PQ diagnostics, Gate 0B confinement probes, and Gate 0C `btrfs-overlayfs` rollback harnesses
- [**Architecture & Design Specification (v3.2)**](docs/ARCHITECTURE.md) — Full stack, BOM, 2-core verification plan, and Appendix A TB4/USB4 PQ bring-up harness
- [**Executive Council Audit (`CNL-20261207-A518`)**](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) — 7-seat adversarial deliberation, 6 primary-source tie-breaker verifications, fault-line rulings, and armed kill criteria
- [**Verification Boundary & Non-Claims (`VERIFICATION.md`)**](VERIFICATION.md) — Explicit TCB matrix, compilation firewall, negative controls, and live verification run record
- [**Specification Closure Pins (`spec-pins.sha256`)**](spec-pins.sha256) & [**Upstream Toolchain Pins (`sources.lock.json`)**](sources.lock.json) — Immutable SHA-256 & upstream commit digests replacing unpatched forks
- [**Execution Roadmap (`ROADMAP.md`)**](ROADMAP.md) — Gate 0A–0C checklist, Phase 0 Step 3–4 tracker, v0.1 burn-in, and Phase 1/2 upgrade caps
- [**Release History (`CHANGELOG.md`)**](CHANGELOG.md) — Keep a Changelog 1.1.0 + SemVer

---

## AI Authorship & Provenance

This repository's architecture specification, 7-seat Executive Council audit (`CNL-20261207-A518`), formally verified Rust + Lean 4 policy cores, stable-Rust runtime plane, negative controls, and visual assets were authored and assembled by **Mischa** (`mischa-thisness`) in direct collaboration with **Gemini 4 Neon (Extra High / XHigh)** in Google Antigravity. Every verification claim is backed by mechanical `leanchecker` replay, exhaustive axiom checks (`0 sorryAx`, `0 Lean.ofReduceBool`), executable negative controls, and physical Apple Silicon qualification.

---

## License

Released under the [MIT License](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for revision history.
