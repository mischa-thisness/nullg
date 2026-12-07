<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="NullG Aurora — Minimal Boot-to-Antigravity Apple Silicon Linux" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-v3.2_Council_Hardened-A855F7?style=flat-square&labelColor=111116" alt="Architecture v3.2" /></a>
  <a href="docs/COUNCIL_AUDIT_CNL-20261207-A518.md"><img src="https://img.shields.io/badge/Council_Audit-CNL--20261207--A518_(PIVOT_93%25)-00E5FF?style=flat-square&labelColor=111116" alt="Council Audit CNL-20261207-A518" /></a>
  <a href="VERIFICATION.md"><img src="https://img.shields.io/badge/Lean_4_+_Aeneas-2_Verified_Cores_%C2%B7_0_sorry-10B981?style=flat-square&labelColor=111116" alt="Lean 4 + Aeneas" /></a>
  <a href="ROADMAP.md"><img src="https://img.shields.io/badge/Stage-Gate_0A_Physical_j516s_Bring--Up-FF5E1A?style=flat-square&labelColor=111116" alt="Gate 0A Stage" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-A1A1AA?style=flat-square&labelColor=111116" alt="MIT License" /></a>
</p>

> **Minimal Boot-to-Antigravity Arch Linux ARM (`aarch64`) distribution for Apple Silicon**, built directly on [**Aurora Silicon**](https://github.com/aurora-silicon) (`linux-aurora 7.3.0`, `mesa-aurora 26.3`, `aurora-platform`, Limine), pairing a Rust userland (`niri`, `greetd`, `oo7`, `sudo-rs`, `ntpd-rs`, `uutils`, `fish 4`, `alacritty`) with **two Charon + Aeneas → Lean 4 (`v4.36.0`) verified policy cores** (`boot-policy-core` and `net-policy-core`), Landlock/`bwrap` agent-subshell confinement, and hardware-tested LUKS2 + `btrfs-overlayfs` rollback.
>
> **Status:** Pre-release (`v0.1` bring-up). Entering **Gate 0A** physical `Mac15,7` (`j516s` 16" MacBook Pro M3 Pro) positive-control qualification per [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md).

[Why NullG Aurora?](#why-nullg-aurora) · [Architecture](#architecture--verification-boundary) · [Hardware Matrix](#apple-silicon-hardware-matrix) · [Gate 0A–0C Plan](#gate-driven-execution-gates-0a-0b-0c) · [Verification & TCB](#formal-verification--honest-tcb) · [Docs & Roadmap](#documentation)

---

## Why NullG Aurora?

Most Apple Silicon Linux setups either ship full desktop environments (GNOME/KDE) with heavy background daemons, or assemble unverified shell scripts around rolling updates and AI coding agents. **`nullg-aurora`** takes an empirical, minimal-TCB systems engineering approach:

- **Built on Signed Aurora Hardware — Zero Kernel/Mesa Forks:** Consumes [`aurora-silicon/alarm-aurora`](https://github.com/aurora-silicon/alarm-aurora) directly (`linux-aurora 7.3.0` on native 16K pages, `mesa-aurora 26.3` native AGX3 Gallium GL/GLES + Borealis Vulkan, `aura` / `m1n1`, `uboot-aurora`, `speakerguardd`, `aurora-platform` LUKS2 first-boot).
- **120Hz ProMotion + Exact `scale=2` Pure Wayland (Zero XWayland):** Targets `3456x2234@120Hz` on `j516s` with flicker-free `appledrm` takeover, running **Antigravity `v2.38.0`** (`Electron/44.9.1`, `Chrome/152`) and ALARM **`chromium`** on **native 16K pages** (no experimental `userpages 4k` wrapping, no `--no-sandbox`) over Wayland Ozone (`--ozone-platform=wayland --password-store=gnome-libsecret`).
- **Hardened Single-UID Confinement Without Breaking OAuth:** Abolishes `NOPASSWD` on root, `/boot/efi`, updates, firewall, and snapshots; removes `paru` from the base image; isolates `OP_SERVICE_ACCOUNT_TOKEN` behind a dedicated `0600` `_opbroker` daemon; and wraps Antigravity agent tool subshells in **Landlock/`bwrap`** stripping `DBUS_SESSION_BUS_ADDRESS`, `NIRI_SOCKET`, and Chromium profile reads while preserving GUI OAuth (`antigravity://` + `xdg-desktop-portal` + `oo7-daemon`).
- **Real LUKS2 + Read-Only Snapper Rollback:** Explicitly adds and hardware-tests a **`btrfs-overlayfs` mkinitcpio hook** over `aurora-btrfs-v1` (`rootflags=subvol=root`), lockstep kernel/initramfs generation pairing (`<= 3` ESP slots, `>= 30%` free headroom), and `/boot/efi` atomic rename or `aurora-ubootvar` post-boot confirmation (working around Aurora U-Boot's `EFI_UNSUPPORTED` on Linux runtime `efivarfs`).
- **Pruned, Non-Vacuous Lean 4 Proofs + Negative Controls:** Verifies the two highest-leverage policy cores (`boot-policy-core` and `net-policy-core`) via **Charon (`nightly-2026-11-25`) + Aeneas (`lean4:v4.36.0`)** behind a nightly/stable compilation firewall, paired with executable negative controls (`nft -c -f`, live dropped-packet probes, corrupt-generation rollback injection) and an explicit [`VERIFICATION.md`](VERIFICATION.md) non-claims boundary.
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

## Apple Silicon Hardware Matrix

NullG strictly follows [`aurora-silicon/hardware-validation`](https://github.com/aurora-silicon/hardware-validation) rather than broad marketing claims:

| Chip Family | SoC / GPU | Aurora GPU Status (`2026-12-06`) | NullG v0.1 Catalog Policy |
| :--- | :--- | :--- | :--- |
| **M3 Pro** *(Primary Bring-Up: 16" `j516s`)* | `T6030` / `G15S` | Native AGX3 GLES + Borealis Vulkan 1.4 (`vkcube` + `gpubench` 14/14, 0 faults across `s2idle` & deep sleep) | **Primary Gate 0A–0C target** |
| **M3** | `T8122` / `G15G` | Borealis Vulkan 1.4 + GL running (CTS 2883/2883, 0 faults on fw `27.2`) | Admitted post-Gate 0A–0C |
| **M1 / M1 Pro / M1 Max / M2 / M2 Pro / M2 Max** | `T8103–T6021` | Qualified on Aurora ALARM + Limine | Admitted post-Gate 0A–0C |
| **M3 Max (16-core CPU / 40-core GPU)** | `T6031` / `G15C` | No render node on main kernel w/ fw `27.2` yet (`linux#4168`) | **HARD BLOCKED pre-partition** |
| **M3 Max (14-core CPU / 30-core GPU)** | `T6034` | Not admitted by kernel or Mesa yet | **HARD BLOCKED pre-partition** |

---

## Gate-Driven Execution (Gates 0A, 0B, 0C)

Per Executive Council Decision Record [**`CNL-20261207-A518`**](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, 6/7 consensus), **zero custom compositor, UEFI bootloader, or Lean 4 proof code is written until three empirical gates pass on physical `j516s`**:

1. **Gate 0A — 48-Hour Physical `j516s` Positive Control:** Reversible Aurora Limine + `linux-aurora 7.3.0` (native 16K) + `greetd` + stock `niri` + `oo7-daemon` + `zram`. Verify `Antigravity v2.38.0` + ALARM `chromium` + `alacritty` + `agy` + headless `op` at `3456x2234@120Hz` `scale=2`, browser OAuth reboot persistence, 5 `s2idle` cycles with `0` GPU faults, and capture the empirical `WAYLAND_DEBUG=1` trace. *(Kill Switch: abort bring-up if Gate 0A fails within 48h triage.)*
2. **Gate 0B — Adversarial Confinement Proof:** Verify live `/proc/config.gz` (`CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`), zero `NOPASSWD`, no base `paru`, `_opbroker` isolation, and Landlock/`bwrap` agent subshells blocking `OP_SERVICE_ACCOUNT_TOKEN`, `oo7-daemon`, `NIRI_SOCKET`, `/boot/efi`, snapshots, `nftables`, and UID 0.
3. **Gate 0C — LUKS2 + `btrfs-overlayfs` Rollback Proof:** Intentionally break a staged update on `j516s` and verify automatic Limine + `/boot/efi` atomic rename (or `aurora-ubootvar`) fallback into a read-only Snapper snapshot via `btrfs-overlayfs` with matching kernel/modules and `<= 3` ESP generations (`>= 30%` free ESP).
4. **Opt-In Bring-Up Diagnostics ([`Appendix A`](docs/ARCHITECTURE.md#appendix-a--opt-in-tb4usb4-post-quantum-dev-diagnostic-profile-gate-0a0c)):** Strictly dev-profile-only OpenSSH 10.x pinned to **`mlkem768x25519-sha256`** (NIST FIPS 203 ML-KEM-768 + X25519 hybrid) over direct TB4/USB4 P2P (`thunderbolt0`, `CONFIG_USB4_NET=m`) for out-of-band smoke testing and `aurora-diag` capture—never enabled in public v0.1 images.
5. **14-Day Burn-In & Mandatory Revisit (`2026-12-20`):** Re-audit live telemetry before authorizing Phase 1 custom `nullg-wm` (3-week parity cap), Phase 2 `nullg-uki-boot` (`EFI_FILE_PROTOCOL`), or public announcement.

See [**`ROADMAP.md`**](ROADMAP.md) for the complete milestone tracker and kill switches.

---

## Formal Verification & Honest TCB

NullG rejects "proof theater" and documents its exact Trusted Computing Base in [**`VERIFICATION.md`**](VERIFICATION.md):

| Scope | What Is Guaranteed | What Is Explicitly NOT Claimed |
| :--- | :--- | :--- |
| **`boot-policy-core`** *(Lean 4)* | Rollback monotonicity, `<= 3` ESP slots (`>= 30%` free), lockstep generation pairing, startup-disk scoping (`0 sorryAx`) | Does not verify U-Boot FAT32, Limine C binary, Btrfs kernel code, or `mkinitcpio` scripts |
| **`net-policy-core`** *(Lean 4)* | Default-deny `input drop` `nftables` AST + tunnel-scoped mesh monotonicity (`0 sorryAx`), paired with `nft -c` & packet-drop tests | Does not verify kernel `nf_tables` runtime or userspace `nft` parser |
| **Runtime Rust Stack** *(Stable Rust)* | `#![forbid(unsafe_code)]`, property/fuzz tests, Gate 0B adversarial probes (`nullg-bootctl`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`) | Not Lean-verified; PAM, `oo7-daemon`, `greetd`, `bwrap`, and Smithay/libdrm stay in external TCB |
| **Hardware / Single-UID GUI** | Subshell confinement isolates agent commands from secrets & `NIRI_SOCKET`; per-Mac calibration never redistributed | Aurora U-Boot lacks hardware UEFI Secure Boot over FAT32 ESP (no physical Evil-Maid claim); Electron/Chromium GUI share UID 1000 with `oo7-daemon` |

---

## Ecosystem Repositories

| Repository | Role |
| :--- | :--- |
| [**`mischa-thisness/nullg-aurora`**](https://github.com/mischa-thisness/nullg-aurora) *(this repo)* | Arch Linux ARM (`aarch64`) distro producer, `btrfs-overlayfs` hook, signed `[nullg]` pacman feed, Schema-5 catalogs (blocking M3 Max `T6031`/`T6034`), and Gate 0A–0C specifications & harnesses |
| **`mischa-thisness/nullg-core`** *(launches post-Gate 0A–0C)* | Two Charon + Aeneas → Lean 4 (`v4.36.0`) verified policy cores (`boot-policy-core`, `net-policy-core`), `nullg-verify`, and stable-Rust runtime tools (`nullg-bootctl`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`) |
| **Pinned Upstream Mirrors** | [`nullg-charon`](https://github.com/mischa-thisness/nullg-charon) (`nightly-2026-11-25`), [`nullg-aeneas`](https://github.com/mischa-thisness/nullg-aeneas) (`lean4:v4.36.0`), [`nullg-smithay`](https://github.com/mischa-thisness/nullg-smithay), [`nullg-vane`](https://github.com/mischa-thisness/nullg-vane), [`nullg-lean4`](https://github.com/mischa-thisness/nullg-lean4), [`nullg-rust`](https://github.com/mischa-thisness/nullg-rust) *(unpatched mirrors replaced by lockfile SHA pins during v0.1 packaging)* |

---

## Documentation

- [**Unified Gate 0A–0C Execution Plan**](docs/gates/EXECUTION_PLAN_GATE_0A_0C.md) — Physical `j516s` bring-up runbooks, opt-in Appendix A TB4/USB4 PQ diagnostics, Gate 0B confinement probes, and Gate 0C `btrfs-overlayfs` rollback harnesses
- [**Architecture & Design Specification (v3.2)**](docs/ARCHITECTURE.md) — Full stack, BOM, 2-core verification plan, and Appendix A TB4/USB4 PQ bring-up harness
- [**Executive Council Audit (`CNL-20261207-A518`)**](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) — 7-seat adversarial deliberation, 6 primary-source tie-breaker verifications, fault-line rulings, and armed kill criteria
- [**Verification Boundary & Non-Claims (`VERIFICATION.md`)**](VERIFICATION.md) — Explicit TCB matrix, compilation firewall, and negative controls
- [**Execution Roadmap (`ROADMAP.md`)**](ROADMAP.md) — Gate 0A–0C checklist, v0.1 burn-in, and Phase 1/2 upgrade caps
- [**Release History (`CHANGELOG.md`)**](CHANGELOG.md) — Keep a Changelog 1.1.0 + SemVer

---

## AI Authorship & Provenance

This repository's architecture specification, 7-seat Executive Council audit (`CNL-20261207-A518`), primary-source upstream code verifications, roadmap, and visual assets were authored and assembled by **Mischa** (`mischa-thisness`) in direct collaboration with **Gemini 4 Neon (Extra High / XHigh)** in Google Antigravity. Every upstream technical claim is grounded in live primary-source commits across `aurora-silicon/*`, `systemd/systemd`, `chromium/chromium`, and `AeneasVerif/*`, and every future release artifact is gated behind mechanical `leanchecker` axiom checks, executable negative controls, and physical Apple Silicon qualification.

---

## License

Released under the [MIT License](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for revision history.
