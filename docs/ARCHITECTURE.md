# Architecture & Design Specification (v3.2 — Council-Hardened): **NullG** (`nullg`) — Minimal Boot-to-Antigravity Rust + Lean 4 Distro on Apple Silicon

> **Status:** Hardened to **v3.2** per Executive Council Verdict [`CNL-20261207-A518`](COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, 6/7 consensus, `hybrid` door, mandatory revisit `2026-12-20`).  
> **GitHub Repository (Unified Monorepo):** [`mischa-thisness/nullg`](https://github.com/mischa-thisness/nullg) *(consolidated `nullg-core` + `nullg-aurora` into a single monorepo on `2026-12-07`; unpatched upstream mirrors replaced by [`sources.lock.json`](../sources.lock.json); branded macOS DMG installer deferred post-v1.0)*  
> **Primary Bring-Up Hardware (`j516s`):** `Mac15,7` (`j516s`), 16" MacBook Pro **M3 Pro** (`T6030`, `G15S` GPU, 12-core CPU, 18 GB unified RAM)  
> **Upstream Hardware Foundation:** **Arch Linux ARM (`aarch64`)** + **Aurora Silicon** ([`alarm-aurora`](https://github.com/aurora-silicon/alarm-aurora), [`aurora-platform`](https://github.com/aurora-silicon/aurora-platform), [`omarchy-aurora`](https://github.com/aurora-silicon/omarchy-aurora), [`aurora-installer`](https://github.com/aurora-silicon/aurora-installer))

---

## 1. Executive Summary & Council Amendments (v3.1 → v3.2)

NullG targets a minimal, flicker-free `3456x2234@120Hz` Retina (`scale=2`) Boot-to-Antigravity Arch Linux ARM distribution on Apple Silicon with genuine, non-vacuous Rust + Lean 4 formal assurances. Following primary-source verification during Executive Council `CNL-20261207-A518`, **v3.2 supersedes v3.1** with six mandatory structural corrections:

| # | Area | v3.1 (Superseded) | v3.2 (Council-Hardened Standard) |
|---|---|---|---|
| **1** | **Bring-Up Sequencing** | Custom `nullg-wm` + custom `nullg-uki-boot` + 5 Lean 4 cores on Day 1 | **Oracle-first staged bring-up:** Pass **Gate 0A (48h physical `j516s` positive control)**, **Gate 0B (adversarial confinement)**, and **Gate 0C (`btrfs-overlayfs` rollback)** on **Aurora Limine + stock `niri`** before writing custom bootloader, compositor, or Lean 4 proof code |
| **2** | **Privilege & User-Plane Confinement** | Unrestricted `sudo-rs NOPASSWD: ALL` + base `paru` + ambient `op` token | **Zero `NOPASSWD`** for root, ESP, updates, boot control, firewall, or snapshots; drop `paru` from base image (optional isolated `_aurbuild` user); isolate `OP_SERVICE_ACCOUNT_TOKEN` behind `_opbroker` (`0600`); wrap Antigravity agent subshells in **Landlock/`bwrap`** stripping `DBUS_SESSION_BUS_ADDRESS` and `NIRI_SOCKET` while keeping Electron/Chromium GUI in one desktop UID for OAuth/`oo7-daemon` |
| **3** | **Bootloader & Btrfs Rollback** | Custom `nullg-uki-boot` (`fatfs`) from Day 1; assumed Aurora RO snapshot hooks & `efivarfs` | **Aurora Limine** (`LoadImage`, omitting `.dtb`) in v0.1 + newly engineered, hardware-tested **`btrfs-overlayfs` mkinitcpio hook** (`aurora-btrfs-v1`, `rootflags=subvol=root`, `<= 3` ESP generations, `>= 30%` free ESP headroom) + **`/boot/efi` atomic rename or `aurora-ubootvar`** confirmation (since runtime `efivarfs` returns `EFI_UNSUPPORTED`). Disqualify `systemd-boot`. Defer `nullg-uki-boot` to optional Phase 2 using U-Boot's coherent `EFI_FILE_PROTOCOL` |
| **4** | **Compositor & Wayland Protocol Floor** | Custom 9-protocol `nullg-wm` from Day 1 (omitted `wl_output` & `wl_subcompositor`; included `wp_fractional_scale_v1`) | Ship v0.1 on stock **`niri`** (pure Rust/Smithay hardware oracle on G15S native AGX3 Gallium GL/GLES + Borealis Vulkan). For Phase 1 `nullg-wm`, derive exact floor from Gate 0A `WAYLAND_DEBUG=1` trace: **remove** `wp_fractional_scale_v1`, **ban** ambient `ext_data_control_v1`/`wlr_data_control`, include `wl_output` (`scale=2`), `wl_subcompositor`, `wp_viewporter`, `zxdg_output_manager_v1`, `xdg_activation_v1`, `wp_linux_drm_syncobj_manager_v1`, `zwp_text_input_manager_v3`, `wp_cursor_shape_manager_v1`, `zwp_pointer_gestures_v1`, `ext_idle_notify_v1`, `PrepareForSleep` lock inhibitor, Smithay `atomic.rs:132-140` `VRR_ENABLED` patch, and `systemd-backlight` sync |
| **5** | **Formal Verification & Forks** | 5 Lean 4 cores + 6 maintained upstream forks | **2 Lean 4 cores only** (`boot-policy-core`, `net-policy-core`) behind a **compilation firewall** (Charon `nightly-2026-11-25` + `lean4:v4.36.0` for zero-dep `#![no_std]` proof crates; **stable Rust** for OS binaries), executable negative controls, immutable lockfile SHA pins replacing unpatched forks, and a mandatory **`VERIFICATION.md` TCB & Non-Claims Table** |
| **6** | **Installer, RAM & SoC Gating** | Forked Swift 6.2 `nullg-mac-installer` marketed for "M1/M2/M3"; no swap/OOM policy | Target upstream **`aurora-installer`** via a signed **Schema-5 OS catalog** for v0 (deferring forked Swift DMG/notarization to post-v1.0); **hard pre-partition SoC allowlist explicitly blocking M3 Max `T6031` & `T6034`**; bake **`zram` + `systemd-oomd`** for 18 GB RAM; run `Antigravity v2.38.0` & Chromium on **native 16K pages (NEVER `userpages 4k`)** |

---

## 2. System Stack & Trusted Computing Base (TCB)

```mermaid
flowchart TD
    subgraph TCB["Signed Upstream Hardware & ABI TCB (Consumed, Never Rebuilt)"]
        IB["Apple iBoot + SEP + Per-Mac Calibration (Extracted at Install)"]
        AURA["Stage 1/2: aura / m1n1 (Rust fatfs + Logo) -> uboot-aurora (EFI_FILE_PROTOCOL, No Runtime efivarfs)"]
        LIM["v0.1 Bootloader: Aurora Limine (LoadImage, No .dtb) -> Phase 2 Optional: nullg-uki-boot"]
        KERN["linux-aurora 7.3.0 (Native 16K, Landlock + UserNS) + mesa-aurora (Native AGX3 GLES + Borealis Vulkan)"]
        BASE["Minimal glibc + systemd (udevd/networkd/resolved/oomd) + aurora-platform (LUKS2/root) + btrfs-overlayfs + iwd + speakerguardd + zram"]
    end

    subgraph VERIFIED["Formally Verified Core Plane (2 Zero-Dep no_std Rust Cores -> Charon/Aeneas -> Lean 4)"]
        V_BOOT["boot-policy-core (Generation/Rollback Monotonicity, <=3 ESP Slots, >=30% Free Headroom, Startup-Disk Scope)"]
        V_NET["net-policy-core (Canonical Default-Deny nftables AST Compiler + Tunnel-Scoped Mesh Monotonicity)"]
        V_CHECK["nullg-verify (Frozen Lean 4 Static Gatekeeper + Executable Negative Controls + VERIFICATION.md)"]
    end

    subgraph RUNTIME["Hardened Rust Userland, Confinement & Day-1 Apps (Stable Rust)"]
        BCTL["nullg-bootctl & nullg-update (Interactive Auth Required; Atomic /boot/efi Rename or aurora-ubootvar)"]
        USER["greetd + nullg-login + oo7-daemon/pam_oo7 + sudo-rs (ZERO NOPASSWD) + _opbroker + ntpd-rs + uutils + fish 4"]
        WM["v0.1: Stock niri (120Hz, scale=2, ZERO XWayland) -> Phase 1 Optional: nullg-wm"]
        GUI["UID 1000 Desktop GUI: Antigravity v2.38.0 (Native 16K, Wayland Ozone, gnome-libsecret) + Chromium 152 + alacritty"]
        SUB["Confined Agent Subshells (Landlock/bwrap: Strips DBUS_SESSION_BUS_ADDRESS, NIRI_SOCKET, Chromium & _opbroker)"]
    end

    IB --> AURA --> LIM --> KERN --> BASE --> USER --> WM --> GUI
    GUI -->|"Agent Tool Execution"| SUB
    V_BOOT -.->|"Lean 4 Verified"| BCTL
    V_NET -.->|"Lean 4 Verified"| BASE
    V_CHECK -.->|"CI & Release Gate"| BASE
    BCTL -.->|"Interactive sudo-rs / polkit"| LIM
```

---

## 3. Exact v0.1 Bare-Minimum Bill of Materials

### Included in v0.1 (Gated by 48h Physical `j516s` Positive Control)

| Layer | Exact Packages / Binaries | Language | v3.2 Hardened Contract |
|---|---|---|---|
| **Boot & Rollback** | `aura` (`m1n1`), `uboot-aurora`, **Aurora `limine`** (`BOOTAA64.EFI`, `LoadImage` omitting `.dtb`), **`btrfs-overlayfs` mkinitcpio hook**, `btrfs-progs`, `snapper`, **`nullg-bootctl`** / **`nullg-update`** | C / **Rust** | Preserves `aurora-btrfs-v1` (`rootflags=subvol=root`). Lockstep kernel/initramfs pairing, hard cap `<= 3` ESP generations (`>= 30%` free ESP), post-boot confirmation via `/boot/efi` atomic rename or `aurora-ubootvar` (`ubootefi.var` + CRC32 + `fsck.vfat -a`). **No `systemd-boot`.** |
| **Kernel, GPU & Hardware Safety** | `linux-aurora` 7.3.0, `mesa-aurora` 26.3 (native AGX3 Gallium GL/GLES on `G15S` + Borealis Vulkan), `aurora-wifi-firmware`, `speakerguardd`, `aurora-boot` | C / **Rust** | Signed `[aurora]` repo. `speakerguardd` mandatory to prevent physical speaker damage. Verify `CONFIG_SECURITY_LANDLOCK=y` & `CONFIG_USER_NS=y` in Gate 0B. Disable/sync `systemd-backlight@backlight:apple-panel-bl` to preserve NVRAM `backlight-nits`. |
| **Encryption, Memory & OOM** | `aurora-platform` (`aurora-btrfs-v1` LUKS2 + `aurora-firstboot`), `cryptsetup`, **`zram-generator`**, **`systemd-oomd`** | Minimal `systemd` | `zram` + `systemd-oomd` protect 18 GB unified RAM under Electron + Chromium + `rustc` + `lake`; `nullg-login` and compositor pinned at `OOMScoreAdjust=-900`. |
| **Networking & Firewall** | `iwd`, `systemd-networkd`, `systemd-resolved`, `ntpd-rs`, `nftables`, `ca-certificates`, `curl` | C / **Rust** | No `NetworkManager`. `nftables` compiled by Lean-verified `net-policy-core` (default-deny inbound; zero SSH/Tailscale pre-installed until mesh phase). |
| **Core ABI & Updates** | `glibc`, `pacman`, minimal `bash` (hook-only), **`nullg-update`** (Rust) | C / **Rust** | **`paru` dropped from base image** (optional add-on strictly under isolated zero-`sudo`, zero-secret `_aurbuild` user). `[nullg]` fetcher PKGBUILDs require upstream signature verification or human-reviewed pinned SHA-256 promotion — **zero blind cron auto-signing**. |
| **Rust Userspace, Login & Secrets** | `greetd`, **`nullg-login`** (Rust greeter & `ext_session_lock_v1` lockscreen + `VT_LOCKSWITCH`), `oo7` (`oo7-daemon` + `pam_oo7.so`), **`sudo-rs` (ZERO `NOPASSWD`)**, **`_opbroker`** (Rust socket helper owning `0600` `OP_SERVICE_ACCOUNT_TOKEN`), `bubblewrap` (`bwrap`), `uutils-coreutils` (user `PATH`), `fish` 4.x, `ripgrep`, `fd` | **100% Rust** (+ `bwrap`) | Password-only login (no Touch ID in v0); `pam_oo7.so` unlocks Rust Secret Service at login. Interactive auth required for every root/ESP/update/firewall/snapshot operation; only non-destructive `logind` suspend/poweroff/brightness/audio remain passwordless. |
| **Compositor & Desktop Plumbing** | **v0.1: Stock `niri`** (pure Rust/Smithay, 120Hz `scale=2`, zero XWayland), `alacritty`, `xdg-desktop-portal` + `xdg-desktop-portal-gtk` (or minimal portal), `antigravity://` URI handler | **100% Rust** | `niri` acts as the Smithay/Rust hardware oracle on `j516s`. `NIRI_SOCKET` stripped from agent subshells; `ext_data_control_v1` / `wlr_data_control` never exposed ambiently. |
| **Day-1 Apps & Self-Host Kit** | **Antigravity 2.0** (`v2.38.0` `linux-arm/Antigravity.tar.gz`, `Electron/44.9.1`, `Chrome/152`, **native 16K pages — NEVER `userpages 4k`**), **`agy` CLI**, **`chromium`** (`[extra]` `aarch64`), **`1password-cli`** (`op` headless `aarch64`, brokered via `_opbroker`), `git`, `rustup` (stable + `nightly-2026-11-25` isolated), `elan` (`lean4:v4.36.0`) | Native `aarch64` | Launch Antigravity & Chromium with `--ozone-platform=wayland --enable-features=UseOzonePlatform,WaylandWindowDecorations --password-store=gnome-libsecret` (zero `--no-sandbox`, zero XWayland). |

> [!NOTE]
> **Explicitly Excluded from v0.1:** `nullg-uki-boot` (Phase 2), `nullg-wm` (Phase 1), `systemd-boot` (permanently disqualified), GRUB, XWayland, `paru` in base image, `NOPASSWD` sudo rules, `userpages 4k` Electron wrapping, Touch ID (`aurora-xart`), SSH (`openssh`), Tailscale, `NetworkManager`, 1Password Desktop GUI, Apple ProRes (`ffmpeg`/`gstreamer` V4L2), PipeWire multimedia routing, Bluetooth GUI, status bars/launchers/themes, and forked Swift DMG installer (`nullg-mac-installer` deferred post-v1.0).

---

## 4. Formal Verification Scope, Compilation Firewall & TCB Honesty

### A. Pruned 2-Core Lean 4 Architecture (`Charon -> LLBC -> Aeneas -> Lean 4`)

Day-1 formal verification is strictly focused on the **two highest-leverage, smallest-TCB state/policy cores**, written **only after Gate 0A–0C freezes the real hardware interfaces**:

1. **`boot-policy-core`** (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps, integer-only):
   - Unifies generation planning, boot-slot selection, Limine/manifest emission, and snapshot GC.
   - **Proved Theorems (zero `sorryAx`, standard axioms `[propext, Classical.choice, Quot.sound]` only):**
     - `rollback_monotonicity`: Every staged update transaction preserves a confirmed-good previous generation (`kernel + initramfs + RO Btrfs snapshot` paired in lockstep) and `m1n1/boot.bin.old`.
     - `esp_quota_bounded`: Active ESP generations never exceed `3` and free ESP headroom stays `>= 30%`.
     - `gc_safety`: Snapshot/UKI pruner can never select the mounted subvolume, the last confirmed-good generation, or the active generation's paired snapshot.
     - `cmdline_and_disk_invariants`: Generated entries strictly preserve `rootflags=subvol=root` (or explicit RO overlay target), `console=tty0`, `plymouth.ignore-serial-consoles`, and zero multi-disk probe directives.
2. **`net-policy-core`** (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external deps):
   - Canonical AST compiler emitting `/etc/nftables.conf` plus a formal packet-filter semantics.
   - **Proved Theorems:**
     - `default_deny_inbound`: Every compiled v0 ruleset sets the `input` hook policy to `drop` with zero allowed non-loopback ingress ports.
     - `mesh_tunnel_scoping`: Any future mesh policy rule can only admit explicitly named ports bound strictly to a named tunnel interface (`iifname "tailscale0"`), never `0.0.0.0/0` LAN/WAN.
3. **`nullg-verify` (Frozen Lean 4 Build/Release Verifier) + Executable Negative Controls:**
   - Audits `aurora-btrfs-v1` layout, exact systemd enabled-unit whitelist, zero-`NOPASSWD` `sudo-rs` policy, `pacman.conf` precedence (`[nullg]` → `[aurora]` → `[core]`/`[extra]`), SoC allowlist (blocking M3 Max `T6031`/`T6034`), `spec-pins.sha256`, and `leanchecker` zero-`sorry` replay.
   - **Mandatory Executable Negative Controls:** CI runs `nft -c -f` + live namespace dropped-packet probes against `net-policy-core` output, and QEMU/physical corrupt-generation fault-injection rollback tests against `boot-policy-core`.

### B. Compilation Firewall & Upstream Pinning

- **Compilation Firewall:** Only the two pure `#![no_std]` proof crates (`boot-policy-core`, `net-policy-core`) are extracted under `nullg-charon`'s pinned **`nightly-2026-11-25`** + `nullg-aeneas`'s **`leanprover/lean4:v4.36.0`**. Every runtime OS binary (`nullg-bootctl`, `nullg-update`, `nullg-login`, `_opbroker`, and future `nullg-wm`) compiles cleanly on **stable Rust**.
- **Lockfile Pins Over Fork Sprawl:** Replace unpatched forks among the 6 existing `nullg-*` upstream mirrors (`nullg-charon`, `nullg-aeneas`, `nullg-lean4`, `nullg-rust`, `nullg-smithay`, `nullg-vane`) with immutable SHA pins in `sources.lock.json` / `Cargo.lock`; carry a live patch branch *only* when shipping an actual NullG patch (e.g., Smithay `atomic.rs:132-140` `VRR_ENABLED` readback fix in Phase 1).

### C. Mandatory `VERIFICATION.md` — Explicit TCB & Non-Claims Table

To prevent "proof theater" or false equivalence with [`aurora-silicon/vane`](https://github.com/aurora-silicon/vane) (which verifies an entire closed compiler-to-hardware-ISA contract), `nullg-core/VERIFICATION.md` ships with this explicit boundary:

| Component | Verification Status | Explicit Non-Claim (Residual TCB / Risk) |
|---|---|---|
| `boot-policy-core` & `net-policy-core` | **Lean 4 proved** (Charon + Aeneas + `leanchecker`, 0 `sorry`) | Proofs cover the pure Rust policy/AST models, NOT the Linux kernel netfilter interpreter, U-Boot FAT32 driver, or Btrfs kernel code. |
| `nullg-login`, `_opbroker`, `nullg-bootctl`, Phase 1 `nullg-wm` | **Memory-safe Rust** (`#![forbid(unsafe_code)]`, fuzz/property tests) | **Not formally verified in Lean 4.** PAM, `pam_oo7`, `greetd`, `bwrap`, `libdrm`, and Smithay C FFI remain in the runtime TCB. |
| Physical Firmware & FAT32 ESP | **Unverified External TCB** | Aurora's `uboot-aurora` does **not** enforce hardware-rooted UEFI Secure Boot over the FAT32 ESP; physical Evil-Maid bootkits are **not** closed in v0 Linux userspace. |
| Same-UID Electron / Chromium GUI | **Subshell-Confined, Single-UID GUI** | Agent tool subshells are Landlock/`bwrap`-isolated from `oo7-daemon`, `NIRI_SOCKET`, Chromium profiles, and `_opbroker`; however, a full Electron/Chromium renderer exploit inside UID 1000 shares a UID with `oo7-daemon` and outbound HTTPS `443` (documented Contrarian dissent trigger). |

---

## 5. Phase 1 (`nullg-wm`) & Phase 2 (`nullg-uki-boot`) Upgrade Contracts

Both custom greenfield subsystems are cleanly decoupled behind v0.1 interfaces and gated behind **14 consecutive daily-driver days on `j516s`** + a **3-week sunk-cost cap**:

### Phase 1 (Optional) — Custom Pure-Wayland `nullg-wm` (Smithay)
- **Trigger:** v0.1 passes 14 consecutive daily-driver days on `j516s`, and Gate 0A's captured `WAYLAND_DEBUG=1` trace defines the exact empirical protocol floor.
- **Hard Protocol Contract:**
  - **Remove:** `wp_fractional_scale_v1` (contradicts exact integer `scale=2`).
  - **Ban ambient exposure:** `ext_data_control_v1` / `wlr_data_control` (breaks focused-surface clipboard isolation; implement persistence compositor-internally or gate via `wp_security_context_v1`).
  - **Minimum Floor:** `wl_compositor`, `wl_shm`, `zwp_linux_dmabuf_v1`, `wl_output` (`scale=2`), `wl_subcompositor`, `wp_viewporter`, `zxdg_output_manager_v1`, `xdg_shell`, `xdg_decoration`, `wl_seat`, `wl_data_device`, `zwp_primary_selection_device_manager_v1`, `xdg_activation_v1`, `wp_linux_drm_syncobj_manager_v1`, `zwp_text_input_manager_v3`, `wp_cursor_shape_manager_v1`, `zwp_pointer_gestures_v1`, `ext_session_lock_v1` (fail-closed + OOM-protected `nullg-login` + `VT_LOCKSWITCH`), `ext_idle_notify_v1`, `logind` `PrepareForSleep` inhibitor, plus Smithay `atomic.rs:132-140` `VRR_ENABLED` patch and zero `clear_state()`/`reset_state()` blanking on takeover.

### Phase 2 (Optional) — Custom `no_std` Rust `nullg-uki-boot`
- **Trigger:** v0.1 rollback contract is proven across real updates on `j516s`.
- **Architecture Change (from TB#1–#2):** Drop raw `fatfs` block writes completely; use U-Boot's coherent **`EFI_FILE_PROTOCOL`** (`CONFIG_FAT_WRITE` / `CONFIG_FAT_RENAME`) scoped strictly to `LoadedImage::device_handle`, sharing `boot-policy-core`'s frozen generation manifest.

---

## 6. Unified Monorepo Topology (`mischa-thisness/nullg`)

> **Monorepo Consolidation (`2026-12-07`):** Following Gate 0A–0C PASS and Step 3 verification, `nullg-core` and `nullg-aurora` were unified into a single flagship monorepo **`mischa-thisness/nullg`** so `spec-pins.sha256` and `nullg-verify` audit both verified policy cores and distro overlays/catalogs atomically in one commit. All 6 unpatched upstream mirror forks were retired in favor of immutable upstream commit pins in `sources.lock.json`.

```text
mischa-thisness/nullg/                # Unified Monorepo: Verified Cores, Runtime Plane, Lean Verifier & Distro Producer
├── Cargo.toml                        # Stable-Rust workspace (proof-lane firewall isolated to boot/net policy crates)
├── crates/
│   ├── boot-policy-core/             #   Pure no_std Rust (Charon nightly-2026-11-25 -> Aeneas -> Lean 4)
│   ├── net-policy-core/              #   Pure no_std Rust (Charon nightly-2026-11-25 -> Aeneas -> Lean 4)
│   ├── nullg-bootctl/                #   Stable Rust: Limine + btrfs-overlayfs + aurora-limine-oneshot + nullg-update
│   ├── nullg-login/                  #   Stable Rust: greetd greeter + fail-closed ext_session_lock_v1 lockscreen
│   ├── nullg-opbroker/               #   Stable Rust: dedicated _opbroker socket daemon isolating OP_SERVICE_ACCOUNT_TOKEN
│   ├── nullg-confinement/            #   Stable Rust: kernel Landlock + bwrap agent-subshell wrapper
│   ├── nullg-wm/                     #   [Phase 1 — Deferred] Pure-Wayland Smithay compositor (post-14d burn-in)
│   └── nullg-uki-boot/               #   [Phase 2 — Deferred] no_std Rust UEFI loader over EFI_FILE_PROTOCOL
├── lean/
│   ├── lakefile.toml                 #   lean4:v4.36.0 + Aeneas stdlib + nullg-verify
│   ├── Generated/                    #   Charon + Aeneas outputs (CI drift-checked)
│   ├── Proofs/                       #   Zero-sorry theorems for boot-policy-core & net-policy-core
│   └── NullgVerify/                  #   Frozen static verifier TCB (`lake exe nullg-verify`)
├── scripts/negative_controls/        #   Live nft -c -f + dual-netns drop, leanchecker/axiom audit, spec-pins
├── gates/                            #   Physical j516s Gate 0A–0C harnesses, btrfs-overlayfs hook, templates
├── packages/                         #   [Step 4] PKGBUILDs for nullg-* + pinned Antigravity & op fetchers
├── overlay/                          #   [Step 4] pacman.conf, zero-NOPASSWD sudo-rs, greetd, zram, oomd, nftables
├── catalogs/                         #   [Step 4] Upstream aurora-installer Schema-5 catalog (blocking T6031/T6034)
├── docs/                             #   ARCHITECTURE.md, COUNCIL_AUDIT_CNL-20261207-A518.md, gates/, assets/
├── sources.lock.json                 #   Immutable upstream commit SHA pins (replacing unpatched forks)
├── spec-pins.sha256                  #   SHA-256 pinned specs, generated Lean, proofs, and verifier closure
├── VERIFICATION.md                   #   Mandatory TCB & Non-Claims Table + live Verification Run Record
└── CHANGELOG.md                      #   Keep a Changelog 1.1.0 + SemVer
```

---

## 7. Gated Execution Sequence, Kill Criteria & Revisit Trigger (`2026-12-20`)

> [!CAUTION]
> **Hard Entry Gates — Zero Custom Code Before Gate 0A–0C Pass on Physical target `j516s`:**
> - **Gate 0A (48h Physical `j516s` Positive Control · Owner: `auditor`):** Reversible Aurora Limine + `linux-aurora 7.3.0` (native 16K, **no `userpages 4k`**) + `greetd` + stock `niri` + `oo7-daemon` + `zram`. Verify `Antigravity v2.38.0` (`--ozone-platform=wayland --password-store=gnome-libsecret`, zero `--no-sandbox`, zero XWayland) + ALARM `chromium` `152` + `alacritty` + `agy` + `op` at `3456x2234@120Hz` `scale=2`, browser OAuth reboot persistence, 5 `s2idle` cycles with `0` AGX3/Borealis faults, and clean `WAYLAND_DEBUG=1` trace. *(Kill Switch: ABORT custom distro if Gate 0A fails within 48h triage.)*
> - **Gate 0B (Adversarial Confinement Proof · Owner: `security`):** Confirm live `/proc/config.gz` matches `aurora_defconfig` (source-verified: `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_ZRAM=m`, `CONFIG_USB4=m`, `CONFIG_USB4_NET=m`), zero `NOPASSWD` rules, no base `paru`, and prove an adversarial shell inside Antigravity's agent terminal cannot read `OP_SERVICE_ACCOUNT_TOKEN`, query `oo7-daemon`, call `NIRI_SOCKET`, mutate `/boot/efi`/snapshots/`nftables`, or escalate to UID 0. *(Kill Switch: BLOCK public release permanently if confinement fails or breaks core IDE workflows.)*
> - **Gate 0C (LUKS2 + `btrfs-overlayfs` Rollback Proof · Owner: `operator`):** On physical `j516s` preserving `aurora-btrfs-v1` (`rootflags=subvol=root`), intentionally break a staged update and confirm automatic Limine + `/boot/efi` rename or `aurora-ubootvar` fallback into a read-only Snapper snapshot via `btrfs-overlayfs` with matching kernel/modules and `<= 3` ESP generations (`>= 30%` free ESP).

| Step | Window | Deliverable | Exit / Kill Criterion |
|---|---|---|---|
| **Step 1** | **Days 1–2** | Execute **Gate 0A** on physical `j516s` | Pass all Gate 0A checks or trigger Runtime/GPU Viability Kill Switch |
| **Step 2** | **Days 3–5** | Execute **Gate 0B** (confinement) & **Gate 0C** (`btrfs-overlayfs` rollback) on `j516s` | All adversarial escape probes fail closed; broken update rolls back cleanly |
| **Step 3** | **Days 6–10** | Build `nullg-core` (`boot-policy-core` + `net-policy-core` in Lean 4 + `nullg-verify` + negative controls + `VERIFICATION.md` + stable-Rust `nullg-bootctl`/`nullg-login`/`nullg-opbroker`/`nullg-confinement`) | Zero `sorryAx`, `leanchecker` green, `nft -c` + live packet drop & corrupt-generation rollback tests pass |
| **Step 4** | **Days 11–14+** | Build `nullg-aurora` v0.1 signed repo + upstream Schema-5 catalog (hard-blocking M3 Max `T6031`/`T6034`) + **14-day daily-driver burn-in on `j516s`** | 14 consecutive daily-driver days on `j516s` with zero catastrophic regressions |
| **Revisit** | **`2026-12-20`** | **Mandatory Council Revisit Audit** (`CNL-20261207-A518`) | Audit Gate 0A–0C telemetry, burn-in stability, and proof overhead (`<= 20%` weekly cap) before authorizing Phase 1 `nullg-wm` (3-week parity cap), Phase 2 `nullg-uki-boot`, or public launch; immediately re-convene `/council` if any same-UID renderer/MCP secret escape PoC triggers Contrarian's dissent rule |

---

## Appendix A — Opt-In TB4/USB4 Post-Quantum Dev Diagnostic Profile (Gate 0A–0C)

> [!IMPORTANT]
> **Strictly Opt-In Dev Profile — NEVER Enabled in Public v0.1 Images:** Public NullG v0.1 releases ship with **zero** SSH or network listeners enabled (`net-policy-core` strict `input drop`). This appendix defines an explicit, point-to-point wired bring-up harness (`DiagTb4`) strictly for local Gate 0A–0C smoke testing, `aurora-diag` telemetry, and `WAYLAND_DEBUG=1` capture between companion workstation and target `j516s`, keeping zero custom crypto on the pre-Gate-0A critical path.

### A.1 Live-Verified Prerequisites
- **Kernel Support (`aurora-silicon/linux` `arch/arm64/configs/aurora_defconfig`):** Verified `CONFIG_USB4=m` and `CONFIG_USB4_NET=m` (`thunderbolt-net` 20/40 Gbps P2P IP over TB4/USB4).
- **Post-Quantum Key Exchange Already Installed:** companion workstation runs `OpenSSH_for_Windows_10.4p1` supporting NIST FIPS 203 **`mlkem768x25519-sha256`** (ML-KEM-768 + X25519 hybrid) natively, matching Arch Linux ARM OpenSSH 10.x.
- **Physical Air-Gap From LAN/WAN:** Traffic stays strictly on the direct cable link (`thunderbolt0`, local bring-up P2P subnet `<tb4-local-ip>/30` on `nullg-host` ↔ `<tb4-peer-ip>/30` on companion workstation; public repo templates use parameterized `<tb4-local-ip>` / `<tb4-peer-ip>` placeholders with zero hardcoded IPs).

### A.2 Gate 0A–0C Implementation (Zero Custom Crypto — Ready on Day 1)
1. **Link Configuration (`systemd-networkd` dev drop-in):** Static `/30` point-to-point addressing on `thunderbolt0` (no default gateway, no DHCP, no Wi-Fi bridging).
2. **Hardened PQ-Hybrid `sshd` Drop-In (`/etc/ssh/sshd_config.d/90-nullg-diag-tb4.conf`, opt-in unit `nullg-diag-tb4.service`):**
   - `ListenAddress <tb4-local-ip>` *(never `0.0.0.0` or `::`)*
   - `KexAlgorithms mlkem768x25519-sha256` *(strict PQ-hybrid only)*
   - `PubkeyAuthentication yes`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin no`, `AllowTcpForwarding no`, `X11Forwarding no`
   - Authorized strictly to a dedicated, hardware-scoped bring-up Ed25519 key (no shared agent keys).
3. **`net-policy-core` `DiagTb4` Scoped Firewall Profile:**
   - Single explicitly scoped ingress exception: `iifname "thunderbolt0" ip saddr <tb4-peer-ip> tcp dport 22 accept`
   - All Wi-Fi / LAN / non-peer interfaces remain `input policy drop`.
4. **Bring-Up Fallbacks (Layered Resilience):**
   - **Pre-Kernel Layer-0 Rescue:** Because `thunderbolt-net` initializes only after `linux-aurora` boots, keep Aurora's USB-C VDM serial console (`aurora-silicon/macvdmtool` / `tuxvdmtool`) as the pre-kernel `aura`/U-Boot rescue path for black-screen debugging.
   - **USB4 P2P Interop Fallback:** If Windows USB4 P2P (`Ethernet 4`) ↔ Linux `thunderbolt-net` hits initial IPv4/MTU negotiation quirks on Day 1, fall back cleanly to a direct USB-C 2.5GbE adapter using the exact same `DiagTb4` firewall/SSH profile (just bound to the dedicated USB Ethernet interface name).

### A.3 Post-v0.1 Evolution — Rust + Lean 4 Verified Diagnostic & Mesh Daemon (`nullg-diagd`)
Once Gate 0A–0C and the 14-day `j516s` burn-in pass (Phase 2 / Direct Mesh phase), optionally replace OpenSSH on the diagnostic/mesh link with a minimal pure-Rust daemon (`nullg-diagd`):
- **Crypto TCB (Never Roll Your Own PQ Math):** Build exclusively on audited / formally verified pure-Rust PQ primitives — e.g., **`libcrux-ml-kem`** (Hax/F\* verified ML-KEM-768) or **`SymCrypt-rs`** (Microsoft Aeneas/Lean-verified crypto) via `rustls` ML-KEM-768 hybrid TLS 1.3 or pure-Rust **`russh`** (`mlkem768x25519-sha256`).
- **Lean 4 Verification Target (`diag-rpc-core` + `net-policy-core` via Charon + Aeneas):**
  - `auth_before_dispatch`: Unauthenticated or replay frames can never reach command dispatch.
  - `readonly_telemetry_closure`: Read-only diagnostic capability tokens can *only* execute a fixed allowlist (`aurora-diag snapshot`, `dmesg`, `journalctl`, `WAYLAND_DEBUG=1` stream, `btrfs subvolume list`) and can never mutate `/boot/efi`, `nftables`, `snapper`, or `sudo-rs`.
  - `interface_binding_invariant`: `net-policy-core` proves listener rules bind strictly to named P2P/tunnel interfaces (`thunderbolt0`, future `tailscale0`) + pinned peer IP — never `0.0.0.0/0`.
