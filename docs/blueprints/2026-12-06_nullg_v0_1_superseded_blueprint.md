# `nullg` — Locked Architecture Blueprint (v0.1)

> [!NOTE]
> **Archived Historical Blueprint (Superseded 2026-12-06):** This pre-Council `v0.1` exploratory blueprint was superseded by the hardened `v3.2` Apple Silicon specification in [ARCHITECTURE.md](../ARCHITECTURE.md) and the 7-seat Executive Council audit in [COUNCIL_AUDIT_CNL-20261207-A518.md](../COUNCIL_AUDIT_CNL-20261207-A518.md).

> **Status:** Locked via `/grill-me` (2026-12-06)  
> **Repository:** `mischa-thisness/nullg` (Public, MIT License + upstream Omarchy `NOTICE.md`)  
> **Core Thesis:** **Fallible AI Builder (`agy`) + Tiny, Mathematically Verified Constitutional Referee (`Lean 4 v4.36.0` + `nanoda_lib`) + Unified 6-Node Rust Mesh.**

---

## 1. Locked Design Decisions

| Branch | Locked Choice |
| :--- | :--- |
| **1. Base OS Strategy** | **Path A (Clean-Room Minimal Arch):** Subscribe to `[omarchy]` (`https://pkgs.omarchy.org/stable/$arch`) purely for signed hardware kernels & compositor binaries (`linux-aurora` + `omarchy-mac` + `aurora-bless` on Apple Silicon M3 Pro; `linux-omarchy` + `linux-omarchy-nvidia-open` on reference `x86_64`). Strip all Omarchy bloatware; own 100% of `nullg` userspace. |
| **2. Primary Agent** | **Antigravity (`agy` / Gemini)** as the single native OS operator, with optional local GPU models (optional local GPU node over private mesh) and optional CLI fallbacks (`claude`, `codex`, `grok`). |
| **3. Verifier & Runtime** | **Hybrid:** Pure zero-Mathlib **Lean 4 (`v4.36.0`)** constitutional kernel (`lean/NullG/*` → native `nullg-kernel` for `x86_64` & `aarch64`, `0 sorry`, `0 custom axioms`) + **Rust workspace** (`nullg-enforce` with `nanoda_lib 0.4.33`, `nullg-mesh`, `nullg-bridge`). |
| **4. v0.1 Constitutional Core** | **Full 5-Module Suite from Commit 1:** `NullG.Policy`, `NullG.Tx`, `NullG.Net`, `NullG.Sandbox`, `NullG.Config` — all `0 sorry`, `0 custom axioms`, `0 Lean.ofReduceBool`, exported via `lean4export` and independently type-checked by `nanoda_lib`. |
| **5. Minimal Desktop UX** | **Ultra-Minimal OLED Quickshell Strip + Live Agent Slot:** 26px pure `#000000` top bar with 6 pills (`[Verified Seal]`, `[Agent/Model]`, `[6-Node Mesh]`, `[Workspaces]`, `[Audio]`, `[Power/Clock]`) + live hot-reloadable `<config-dir>/nullg/widgets.d/` QML directory. Boots straight into Hyprland Workspace 1 running **Ghostty + tmux + live `agy`**. Zero dock, zero bloatware; Chromium & Neovim on demand. |
| **6. Privilege Boundary** | **Turbo Default (`sudo -n` + `PreToolUse` Hook) + Optional `strict` Mode:** Unrestricted `sudo -n` for `agy` during live hacking, guarded by `nullg-guard` in Antigravity `PreToolUse`, `nullg apply` atomic Btrfs transactions, `pacman` ALPM Snapper hooks, and Lean-compiled `nftables`. Documented honestly: Turbo guards the agent/transaction/network layers; `nullg mode strict` restricts `sudoers` to `nullg-enforce apply` alone for OS-level non-bypassability. |
| **7. 6-Node Mesh Control Plane** | **Unified Cross-Platform Rust `nullg-mesh`:** One authenticated Rust mesh daemon across desktop Linux (`x86_64`/`aarch64`), Windows, macOS, optional router/hypervisor, and mobile edge nodes — superseding legacy `<mesh-port>` mesh daemons with Lean-verified capabilities (`NullG.Net`), HMAC-SHA256 + monotonic replay-nonce envelopes, private mesh-only bind, and CRDT state sync (`NullG.Config`). |
| **8. Rollout Sequence** | Verified repo + CI + QEMU `x86_64` smoke harness → **x86_64 secondary-disk dual-boot lab** (isolated secondary NVMe partition; zero touch to primary OS disk; optional out-of-band KVM recovery) → **Apple Silicon M3 Pro dual-boot** (`omarchy-mac-installer` base → `nullg` conversion) → 6-node `nullg-mesh` rollout. |

---

## 2. System Architecture & Trust Boundary

```mermaid
flowchart TD
    subgraph User["Operator & Live AI Workspace (Hyprland + OLED Quickshell)"]
        AGY["Antigravity (agy / Gemini)\n+ Local RTX 5090 / Optional Fallbacks"]
        QS["Quickshell 26px OLED Bar\n6 Pills + widgets.d/ Live Slot"]
        MCP["nullg-bridge (Linux MCP)\nHyprland · Quickshell · PipeWire · systemd · GPU"]
        AGY <--> MCP
        MCP <--> QS
    end

    subgraph ProofCore["Trusted Constitutional Core (0 sorry · 0 custom axioms)"]
        LEAN["nullg-kernel (Pure Zero-Mathlib Lean 4 v4.36.0)\nPolicy · Tx · Net · Sandbox · Config"]
        NANODA["nanoda_lib 0.4.33 (Independent Rust Proof Checker)\nVerifies lean4export NDJSON Closure (<1s)"]
        LEAN -->|"Exported Proofs + Verified Artifacts"| NANODA
    end

    subgraph Enforce["Rust Enforcement & Mesh Plane (crates/)"]
        ENF["nullg-enforce\nPreToolUse Guard · Atomic Btrfs Tx · nftables · Landlock"]
        MESH["nullg-mesh (Cross-Platform Rust Daemon)\nPrivate-Mesh-Only · HMAC-SHA256 + Nonce · Capability Lattice · CRDT Sync"]
        NANODA -->|"Seal Valid"| ENF
        ENF --> MESH
    end

    subgraph Fleet["Multi-Node Mesh & Reference Dual-Boot Hardware"]
        WS["Reference x86_64 Workstation\nSecondary NVMe LUKS+Btrfs · Discrete GPU · Primary OS Untouched"]
        MBP["MacBook Pro M3 Pro (aarch64)\nlinux-aurora + omarchy-mac · macOS APFS Untouched"]
        ROUTER["Hypervisor / Router Node (Optional)"]
        MOBILE["Android Edge Device (BLE Companion)"]
        EDGE["Wi-Fi AP · Optional OOB KVM · Audio"]
        MESH <--> WS
        MESH <--> MBP
        MESH <--> ROUTER
        MESH <--> MOBILE
        MESH <--> EDGE
    end

    AGY -->|"OSAction / Manifest / Apply"| ENF
    QS -.->|"Live Proof Seal"| NANODA
```

### Epistemic Trust Boundary Statement
We explicitly distinguish **mechanically proved guarantees** from **unverified runtime assumptions**:
- **Mechanically Proved (Lean 4 + `nanoda_lib`, `0 sorry`, `0 custom axioms`):**
  1. `NullG.Policy`: Every `allow` verdict from `checkAction` implies `PolicySafe` (protects primary OS partitions (Windows / macOS APFS / Recovery), LUKS headers, credential stores, and recovery paths).
  2. `NullG.Tx`: Every legal step of the Btrfs + boot generation transaction machine preserves `Recoverable` (at least one verified-good snapshot and boot entry exist across crash, apply, verify, and rollback).
  3. `NullG.Net`: Every packet from a non-mesh interface targeting an internal agent/mesh/local-AI port is dropped by the compiled `nftables` ruleset (`zero_lan_wan_exposure`), and no node role can escalate beyond its declared lattice capability (`capability_non_escalation`).
  4. `NullG.Sandbox`: Every access right enabled by the compiled Landlock mask is explicitly authorized by the skill/widget manifest (`landlock_subsumption`).
  5. `NullG.Config`: Emergency escape keybinds (`Super+Shift+Escape`, `Ctrl+Alt+F3`, lockscreen) are never shadowed (`escape_preserved`); hardware power/thermal/battery profiles satisfy physical safety invariants (`hardware_bounds_safe`); CRDT fleet state merges are commutative, associative, and idempotent (`crdt_comm`, `crdt_assoc`, `crdt_idem`).
- **Trusted Computing Base (Explicitly Unverified):** Linux kernel (`linux-omarchy` / `linux-aurora`), firmware/UEFI/`m1n1`, Btrfs/Snapper, `nftables` kernel evaluator, Hyprland, Quickshell, `rustc`, and in **Turbo mode** (`sudo -n`), arbitrary root commands executed outside `PreToolUse` / `nullg-enforce`. Switching to `strict` mode narrows `sudoers` to `nullg-enforce apply` alone.

---

## 3. Repository Layout (`mischa-thisness/nullg`)

```text
nullg/
├── LICENSE                         # MIT License
├── NOTICE.md                       # Upstream MIT attribution (Omarchy / DHH / Omacom, nanoda_lib)
├── CHANGELOG.md                    # Keep a Changelog 1.1.0 + SemVer
├── README.md                       # Architecture overview, badges, quickstart, honest TCB
├── AGENTS.md                       # Agent operating charter inside nullg
├── Cargo.toml                      # Rust workspace (nullg-enforce, nullg-mesh, nullg-bridge)
├── formalization.yaml              # Machine-readable Lean 4 proof & axiom manifest
├── lean/
│   ├── lean-toolchain              # leanprover/lean4:v4.36.0
│   ├── lakefile.toml               # Zero-Mathlib Lean 4 library + nullg-kernel executable
│   ├── NullG.lean                  # Root library & axiom-gate entrypoint
│   └── NullG/
│       ├── Policy.lean             # OSAction AST + Constitutional Circuit Breaker + soundness proofs
│       ├── Tx.lean                 # Atomic Btrfs Snapper + Boot Generation recoverability state machine
│       ├── Net.lean                # 6-node capability lattice + nftables compiler + zero-exposure proof
│       ├── Sandbox.lean            # Landlock LSM capability compiler + subsumption proof
│       ├── Config.lean             # Hyprland escape non-shadowing, thermal/battery bounds, CRDT algebra
│       ├── Validation.lean         # Root theorem suite & axiom-hygiene assertions
│       └── Main.lean               # Native CLI executable (`nullg-kernel`) emitting verified configs/verdicts
├── crates/
│   ├── nullg-enforce/              # nanoda_lib 0.4.33 verifier + PreToolUse guard + atomic apply + Landlock
│   ├── nullg-mesh/                 # Cross-platform Rust mesh daemon + CLI (HMAC-SHA256, nonces, caps, CRDT)
│   └── nullg-bridge/               # Native Linux MCP stdio server (Hyprland, Quickshell, PipeWire, systemd)
├── os/
│   ├── config/
│   │   ├── fleet.toml.example      # Public-safe template for <config-dir>/nullg/fleet.toml (zero PII)
│   │   ├── pacman-x86_64.conf      # Arch + [omarchy] signed stable binary repo (x86_64)
│   │   └── pacman-aarch64-apple.conf # Arch ARM + [omarchy] linux-aurora/omarchy-mac repo (M3 Pro)
│   ├── packages/
│   │   ├── base.packages           # Ultra-minimal nullg core package list
│   │   ├── x86_64-workstation.packages  # Discrete GPU nvidia-open, nvidia-powerd, CUDA/Podman, x86_64 kernel
│   │   ├── aarch64-m3pro.packages  # omarchy-mac, omarchy-mac-boot, aurora-bless, avd-fw
│   │   └── prune-omarchy.packages  # Bloat packages stripped after omarchy-mac-installer base setup
│   ├── hypr/
│   │   ├── hyprland.conf           # Pure OLED #000000 Hyprland config, Workspace 1 -> Ghostty + tmux + agy
│   │   └── escape-bindings.conf    # Constitutional non-shadowable escape & voice/agent hotkeys
│   ├── quickshell/
│   │   ├── shell.qml               # 26px pure #000000 OLED bar (6 pills + live widgets.d/ loader)
│   │   └── widgets.d/README.md     # Agent widget contract & Landlock capability schema
│   ├── hooks/
│   │   ├── pretooluse_nullg_guard.py # Antigravity PreToolUse bridge calling nullg-enforce / nullg-kernel
│   │   └── 90-nullg-snapper.hook   # pacman ALPM pre/post Btrfs snapshot hook
│   ├── profiles/
│   │   ├── x86-workstation/        # Discrete GPU power limits, audio codec, 4K@240Hz display, secondary-disk install guide
│   │   └── m3-pro/                 # M3 Pro linux-aurora, battery limit, HiDPI external display, Bluetooth A2DP guard
│   └── scripts/
│       ├── nullg-bootstrap.sh      # Idempotent Arch / post-omarchy-mac-installer -> nullg converter
│       ├── nullg-verify.sh         # Deterministic hardware + constitutional benchmark suite
│       └── nullg-qemu-smoke.sh     # Headless QEMU x86_64 boot & verification harness
├── scripts/
│   ├── check_axioms.py             # Strict 0-sorry / 0-custom-axiom / 0-ofReduceBool Lean gate
│   └── check_privacy.py            # Public-repo zero-PII / zero-private-IP gate
└── .github/workflows/
    └── ci.yml                      # Lean 4 + axiom gate + nanoda_lib + Rust + shellcheck + privacy CI
```

---

## 4. Hardware Verification Contracts (`nullg verify`)

### A. Reference `x86_64` Workstation (Secondary-Disk Dual-Boot)
- **Storage safety:** Primary OS disk untouched; secondary NVMe hosts a dedicated `2 GB` FAT32 `/boot` ESP + `~200–250 GB` LUKS2/Btrfs (`@`, `@home`, `@snapshots`).
- **GPU & AI:** Open-kernel discrete GPU driver loaded, `nvidia-powerd.service` active (dynamic boost verified), and `nvidia-container-toolkit` Podman CDI verified for local model serving over `nullg-mesh`.
- **Thermals & Power:** CPU PL1/PL2 verified above conservative RAPL clamp (ACPI platform profile), battery conservation cap within `[50, 100]`.
- **Peripherals:** Internal audio (PipeWire sink verified), external 4K@240Hz OLED display mode verified, Bluetooth A2DP stereo guard active.
- **OOB Recovery:** Optional out-of-band KVM verified reachable for boot-level recovery.

### B. MacBook Pro `M3 Pro` (`aarch64`, 18 GB, Dual-Boot via `omarchy-mac-installer`)
- **Storage safety:** macOS APFS & RecoveryOS intact; `aurora-bless` verified for clean macOS ↔ `nullg` switching.
- **Kernel & Media:** `linux-aurora` + `omarchy-mac` + `avd-fw` (hardware AV1 decode) verified from `[omarchy]` stable repo.
- **Peripherals & Power:** Internal speakers/mic (`macaudio`), Wi-Fi/BT, HiDPI scaling, Bluetooth headset A2DP stereo + internal mic pin, battery charge cap within `[50, 100]`.
- **Mesh Parity:** Pulls identical `nullg` repo, `widgets.d/`, and connects to local GPU workstation models over `nullg-mesh`.

---

## 5. Bare-Metal Roadmap & Rollout Phases (Upgrades 1–5 Locked)

### Phase 0 — Live Verified v0.1 Foundation *(Complete · CI `#47744567104` Green)*
- Public `mischa-thisness/nullg` (`9a1433c`), 5 zero-Mathlib Lean 4 modules (`30/30` theorems, `0 sorry`, `0 custom axioms`), Rust workspace (`nullg-enforce` with `nanoda_lib 0.4.33`, `nullg-mesh`, `nullg-bridge`, `11/11` tests), minimal Arch/Hyprland/Quickshell OLED layer, hardware profiles, and privacy/axiom CI gates.

### Upgrade 1 — `nullg-wasm` (WASI 0.2 Applet Host) + Live `lean4export` → `nanoda_lib` CI Seal
- **New crate `crates/nullg-wasm/`:** Embedded `wasmtime` WASI 0.2 Component Model runtime with typed WIT interfaces mapped 1:1 to `NullG.Sandbox` capabilities + deterministic CPU fuel metering and memory caps (16 KB page-safe for Apple Silicon M3 Pro).
- **Cross-arch portability:** `agy` builds widgets/applets in Rust → `wasm32-wasip2` (~300 ms); a single `.wasm` component runs at ~85–95% native speed on both `x86_64` workstations and Apple Silicon (`aarch64`) with zero ambient authority.
- **End-to-end proof seal:** Export real `lean4export` NDJSON closures for headline `NullG.*` theorems in CI and verify them live via `nullg-enforce verify-proof` (`nanoda_lib 0.4.33`) on every push and before policy loads.

### Upgrade 2 — `nullg-bar` (Pure Rust OLED Wayland Bar Replacing Qt6/Quickshell)
- **New crate `crates/nullg-bar/`:** Native Rust Wayland `wlr-layer-shell` 26px pure `#000000` OLED bar (`smithay-client-toolkit` + `tiny-skia`/`wgpu`) hosting `nullg-wasm` widgets directly.
- **Impact:** Eliminates Qt6/QML (~120–180 MB RAM + unsandboxed script surface) in favor of **~6–10 MB RSS**, zero Qt dependencies, and locked 240Hz frame pacing on 4K@240Hz external OLED and built-in laptop displays.

### Upgrade 3 — `nullg-lsm` (Rust `aya` CO-RE eBPF LSM Kernel Enforcement)
- **New crate `crates/nullg-lsm/`:** Pure-Rust CO-RE eBPF LSM (`CONFIG_BPF_LSM=y`) portable across both `linux-omarchy` (`x86_64`) and `linux-aurora` (`aarch64`).
- **Kernel hooks (`file_open`, `bprm_check_security`, `inode_unlink`, `socket_bind`):** Enforces `NullG.Policy` + `NullG.Net` directly inside the Linux kernel — blocking raw primary-OS & macOS APFS partition writes, unauthorized reads of credential-broker/SSH keys, and non-mesh binds on internal control-plane/MCP ports **even in `turbo` (`sudo -n`) mode**.
- **Double verification stack:** Lean 4 proves policy semantics; the Linux in-kernel eBPF verifier proves memory safety and termination before attachment.

### Upgrade 4 — Custom Thin Kernels + Native Compiler Optimization + Aeneas Mesh Wire Parser
- **Reference `x86_64` `nullg-kernel-x86`:** Thin PKGBUILD tracking `linux-omarchy`/`linux-cachyos` built with **Clang ThinLTO + `-march=arrowlake` + `CONFIG_SCHED_CLASS_EXT=y` (`sched_ext`: `scx_lavd`/`scx_bpfland`) + `CONFIG_BPF_LSM=y` + `localmodconfig`**, packaged as a **signed Unified Kernel Image (UKI) via `sbctl`** (keeping Secure Boot ON so primary OS disk PCR 7/11 stays untouched) + TPM2 LUKS auto-unlock, targeting `<2.5s` cold boot.
- **MacBook `nullg-kernel-m3` (`aarch64`):** Thin overlay tracking **`omacom/linux-aurora`** with **Clang ThinLTO + `-mcpu=apple-m3` + `CONFIG_BPF_LSM=y` + `CONFIG_SCHED_CLASS_EXT=y` + Apple-only driver allowlist**, preserving 16 KB page safety (`CONFIG_ARM64_16K_PAGES=y`) and `m1n1`/`U-Boot`/`aurora-bless`.
- **Native Rust/Compiler Profile:** Workspace release builds use `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, per-host `-C target-cpu=native` (AVX2/AES-NI/SHA on Arrow Lake; NEON/Crypto on M3 Pro), 16 KB page-safe allocators, and optional PGO/BOLT on hot daemons.
- **Formal Wire-Parser Refinement:** Apply `lean-os`'s **Charon + Aeneas** `#![no_std]` Rust → Lean 4 refinement pipeline to `nullg-mesh`'s network-facing envelope parser and constant-time HMAC/nonce checker.

### Upgrade 5 — `nullg-comp` (Pure-Rust `Smithay` Wayland Compositor + Lean 4 / Aeneas Verified Core)
- **Rollout boundary:** Keep signed upstream **Hyprland** as the daily-driver compositor through Upgrades 1–4 (optionally benchmarking `niri` alongside Hyprland).
- **New crate `crates/nullg-comp/`:** Minimal pure-Rust, zero-C++ Wayland compositor built on `Smithay` (handling DRM/KMS, GBM, NVIDIA explicit sync, Apple Silicon DCP, and Wayland protocols in memory-safe Rust), isolating its ~1,500–3,000 LOC security-critical state machine in `#![no_std]` Rust verified via Charon + Aeneas → Lean 4 (`0 sorry`, `0 custom axioms`):
  - **Focus & keystroke noninterference** (privileged `agy`/credential windows never leak input to sandboxed clients)
  - **`ext-session-lock-v1` lockscreen isolation** (zero non-lockscreen surfaces rendered and zero input leaked while locked)
  - **`wp-security-context-v1` capability propagation** (strictly bounded by `NullG.Sandbox`)
  - **BSP tiling geometry invariants** (positive bounds, zero overlap, complete monitor coverage across 240Hz/HiDPI hotplug)

### Hardware Bring-Up Milestones
1. **VM Acceptance:** Validate `nullg-qemu-smoke.sh` (Arch + `[omarchy]` + `nullg-bootstrap` + `nullg-lsm` + `nullg verify` + Btrfs rollback).
2. **x86_64 Secondary-Disk Dual-Boot Lab:** Provision a `150–200 GB` partition on a secondary NVMe drive (zero touch to primary OS), enroll signed UKI via `sbctl`, run `nullg-bootstrap --profile x86-workstation`, verify `nullg verify` green.
3. **MacBook M3 Pro Dual-Boot:** Install base Apple Silicon Linux via `omacom/omarchy-mac-installer` alongside macOS, run `nullg-bootstrap --profile m3-pro --prune-omarchy`, verify `nullg verify` green.
4. **Multi-Node `nullg-mesh` Cutover:** Deploy `nullg-mesh` across Linux/Windows/macOS workstations and optional edge/router nodes with live CRDT sync and local GPU model federation.

