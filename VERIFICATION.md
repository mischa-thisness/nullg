# NullG Verification Boundary, TCB & Explicit Non-Claims (`VERIFICATION.md`)

> **Epistemic Integrity Policy:** NullG makes zero broad "formally verified OS" marketing claims. Every mathematical guarantee is scoped strictly to isolated, zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` Rust policy cores extracted via Charon (`nightly-2026-11-25`) + Aeneas (`leanprover/lean4:v4.36.0`) and kernel-checked by `leanchecker` with **0 `sorryAx`**, **0 `Lean.ofReduceBool`**, and **0 custom axioms** (`⊆ {propext, Classical.choice, Quot.sound}`).

---

## 1. Formally Verified Cores vs. External Trusted Computing Base (TCB)

| Subsystem / Layer | Status | Verification Mechanism | Explicit Non-Claim (Residual TCB & Out-of-Scope Risks) |
| :--- | :--- | :--- | :--- |
| **`boot-policy-core`** *(Step 3)* | **Lean 4 Proved** | Charon + Aeneas → Lean 4 (`leanchecker`, 0 `sorry`) + corrupt-generation rollback tests | Proves generation/rollback monotonicity, `<= 3` ESP slot quotas (`>= 30%` free headroom), lockstep pairing, and startup-disk scoping over the Rust state machine. **Does NOT verify** U-Boot FAT32 code, Limine's C binary, Btrfs kernel internals, or `mkinitcpio` shell plumbing. |
| **`net-policy-core`** *(Step 3)* | **Lean 4 Proved** | Charon + Aeneas → Lean 4 (`leanchecker`, 0 `sorry`) + `nft -c -f` & live namespace packet-drop negative controls | Proves default-deny `input drop` AST generation and strict tunnel-interface scoping for future mesh profiles. **Does NOT verify** the Linux kernel `nf_tables` interpreter or userspace `nft` parser. |
| **`nullg-verify`** *(Step 3)* | **Frozen Lean 4 Gatekeeper** | SHA-256 pinned specs (`spec-pins.sha256`), `leanchecker` axiom gate, CI drift diff | Audits `aurora-btrfs-v1` partition layout, systemd unit whitelist, zero-`NOPASSWD` `sudo-rs` rules, `pacman.conf` precedence, SoC allowlist (blocking M3 Max `T6031`/`T6034`), and Schema-5 digests. **Explicitly NOT equivalent** to [`aurora-silicon/vane`](https://github.com/aurora-silicon/vane), which verifies a closed compiler-to-hardware-ISA contract. |
| **`nullg-bootctl`, `nullg-update`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`** | **Stable Memory-Safe Rust** | `#![forbid(unsafe_code)]`, unit/property tests, adversarial Gate 0B probes | **Not formally verified in Lean 4.** PAM, `pam_oo7`, `oo7-daemon`, `greetd`, `bwrap`, and kernel Landlock remain in the runtime TCB. |
| **Apple Silicon Boot & Hardware Stack** | **Signed Upstream TCB** | Consumed from GPG-signed [`aurora-silicon/alarm-aurora`](https://github.com/aurora-silicon/alarm-aurora) snapshots pinned in `sources.lock.json` | Apple `iBoot`/SEP, `aura` (`m1n1`), `uboot-aurora`, `linux-aurora` 7.3.0, `mesa-aurora` 26.3, `aurora-platform`, and Limine are unverified upstream TCB components. |
| **Physical Firmware & FAT32 ESP** | **Unverified Physical Surface** | Per-Mac calibration extracted at install; never redistributed | Aurora's `uboot-aurora` does **not** currently enforce hardware-rooted UEFI Secure Boot over the FAT32 ESP. **Physical Evil-Maid bootkit attacks are NOT closed in v0 Linux userspace.** |
| **Single-UID Desktop GUI (`Antigravity` + `Chromium`)** | **Subshell-Confined Single-UID GUI** | Landlock/`bwrap` wraps agent subshells (stripping `DBUS_SESSION_BUS_ADDRESS`, `NIRI_SOCKET`, Chromium profiles, and `_opbroker`) | Agent subshell compromise is isolated from secrets and compositor IPC; however, a full Electron/Chromium renderer exploit running inside desktop UID 1000 still shares a UID with `oo7-daemon` and outbound HTTPS `443`. Triggering any such escape immediately re-opens multi-UID / microVM architectural review (`CNL-20261207-A518` dissent trigger). |

---

## 2. Compilation Firewall

To prevent nightly compiler churn from leaking into OS runtime stability:
- **Proof Extraction Lane:** Only the two zero-dependency `#![no_std]` crates (`boot-policy-core`, `net-policy-core`) are extracted under Charon's pinned `nightly-2026-11-25` and proved under Aeneas's pinned `leanprover/lean4:v4.36.0`.
- **Runtime Compilation Lane:** All shipped OS binaries (`nullg-bootctl`, `nullg-update`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`, and optional Phase 1 `nullg-wm`) compile on **stable Rust**.

---

## 3. Mandatory Executable Negative Controls

Formal proofs alone never satisfy NullG CI. Every verified policy core must pair with automated, falsifiable negative controls:
1. **`net-policy-core` Negative Controls:** Run `nft -c -f` syntax/kernel validation on emitted rulesets plus live isolated network-namespace TCP/UDP probes confirming non-loopback ingress packets are actively dropped.
2. **`boot-policy-core` Negative Controls:** Inject deliberately corrupted kernel/initramfs generations on QEMU `aarch64` OVMF and physical `j516s` hardware to prove automatic Limine + `/boot/efi` atomic rename (or `aurora-ubootvar`) fallback into a read-only Snapper snapshot via `btrfs-overlayfs`.
3. **Gate 0B Adversarial Confinement Probes:** Execute an untrusted shell inside Antigravity's agent terminal and assert deterministic failure on reading `OP_SERVICE_ACCOUNT_TOKEN`, querying `oo7-daemon` over D-Bus, calling `NIRI_SOCKET`, mutating `/boot/efi`/snapshots/`nftables`, and escalating to UID 0.
