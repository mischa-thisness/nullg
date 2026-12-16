<!-- oled-neon:hero:start -->
<p align="center">
  <img src="docs/assets/hero-banner.png" alt="NullG — Zero-Gravity Apple Silicon Linux with Lean 4 Verified Policy Cores" width="100%" />
</p>
<!-- oled-neon:hero:end -->

<p align="center">
  <a href="VERIFICATION.md"><img src="https://img.shields.io/badge/Lean_4_+_Aeneas-1,850_Decls_%C2%B7_0_sorryAx-10B981?style=flat-square&labelColor=111116" alt="Lean 4 + Aeneas Verified" /></a>
  <a href="docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md"><img src="https://img.shields.io/badge/Physical_j516s-Gates_0A--0C_PASS-00E5FF?style=flat-square&labelColor=111116" alt="Physical j516s Gates 0A-0C PASS" /></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-v3.2_Council_Hardened-A855F7?style=flat-square&labelColor=111116" alt="Architecture v3.2" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Stable_Rust-11_Crates_%C2%B7_0_Clippy_Warnings-FF5E1A?style=flat-square&labelColor=111116" alt="Stable Rust 11 Crates" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-A1A1AA?style=flat-square&labelColor=111116" alt="MIT License" /></a>
</p>

> **Minimal Boot-to-Antigravity Arch Linux ARM (`aarch64`) distribution for Apple Silicon**, built directly on [**Aurora Silicon**](https://github.com/aurora-silicon) (`linux-aurora 7.3.0` native 16K pages, `mesa-aurora 26.3` native AGX3 GLES + Borealis Vulkan 1.4, Limine), pairing a hardened stable-Rust runtime plane across **11 workspace crates** (`nullg-bootctl`, `nullg-login` + `nullg-initrd-unlock`, `nullg-bar` + `nullg-reboot-macos`, `nullg-firewall`, `nullg-opbroker` + `nullg-op-read`, `nullg-confinement`, alongside `niri`, `greetd`, `oo7`, `sudo-rs`, `ntpd-rs`, `uutils`, `fish 4`, `alacritty` — zero shell scripts in the OS runtime userspace auth/firewall/ESP/bar paths) with **five Charon + Aeneas → Lean 4 (`v4.36.0`) kernel-checked policy cores** (`auth-policy-core`, `boot-policy-core`, `net-policy-core`, `shell-policy-core`, `wm-policy-core`), frozen static gatekeeper **`nullg-verify`**, kernel **Landlock + `bwrap`** agent-subshell confinement, and hardware-tested **LUKS2 + `btrfs-overlayfs`** read-only Snapper rollback.
>
> **Current Status (`2026-12-16`):** **Physical `j516s` Gates 0A, 0B, and 0C PASSED** and **Phase 0 / Steps 3–4.11 + `NC-2` ExecSeal + Issue `#6` Chaos Soak tooling verified** across all **5** Lean 4 policy cores and **11** Rust crates: `leanchecker` & `leanchecker-paranoid` **11/11** modules (**`1,850` declarations**, `664` theorems, `1,186` defs, `0 sorryAx`, `0 Lean.ofReduceBool`), **`NC-2` Linux `bwrap` ExecSeal** replaying **`con-ron --verified`** & **`con-leche --verified`** (**6/6** over `22,304` exported declarations) + **13/13** guard-mutation kills, **`49/49`** `nullg-verify --self-test`, **`36/36`** `spec-pins.sha256` pins, **`99/99`** workspace Rust tests (`0` CI-flagged / `aarch64` clippy warnings), and **`9/9`** dev-automation & chaos-soak self-tests (`0` hygiene violations). Live GPG-signed HTTPS `[nullg]` testing feed published (`https://mischa-thisness.github.io/nullg/testing/aarch64/`) with all **6** first-party `aarch64` packages (`nullg-bootctl 0.1.0-6`, `nullg-login 0.1.0-8`, `nullg-bar 0.1.0-3`, `nullg-opbroker 0.1.0-2`, `nullg-confinement 0.1.0-2`, `nullg-base 0.1.0-5` bundling `nullg-firewall`): Step 4.8 zero-shell `nullg-firewall` & ESP ops, Step 4.9 `nullg-login 0.1.0-8` Lean-4-verified pure-Rust D-Bus 1.0 sleep/lid-close lock guard (`2/2` committed deep sleeps `mem` + `3/3` locked `s2idle`, `0` GPU faults), Step 4.10 `nullg-bar 0.1.0-3` notch-native adaptable top Action Bar (`4.38–4.5 MiB` RSS, `55.1 s` cold reboot) + one-click `Reboot to macOS`, Step 4.11 `wm-policy-core` + `niri`/Wayland runtime-surface auditors, zero-shell single-password LUKS2 → `niri` + unlocked `oo7-daemon` SSO (`gen-0004` confirmed, `0` failed systemd units), SGID `/usr/bin/nullg-op-read`, Landlock ABI v11 + Stage 2 seccomp-BPF, Issue `#6` 5-pillar [`scripts/nullg-chaos-soak.sh`](scripts/nullg-chaos-soak.sh) + `nullg-lab-runner.py chaos-soak` battery queued for live `j516s` execution, AlphaProof Code audit & charter ([`DR-20261209-277E`](docs/research/DR-20261209-277E_alphaproof_code_nullg_audit.md) / [`CNL-20261209-79B8`](docs/council/CNL-20261209-79B8_alphaproof_code_nullg_charter.md)), 14-finding security/verification audit backlog ([`AUD-20261209-CB85DE3`](docs/audits/2026-12-09_full_repository_audit_cb85de3.md)), and active 14-day physical burn-in ([`docs/burnin/BURNIN_LOG.md`](docs/burnin/BURNIN_LOG.md)) ahead of the `2026-12-20` mandatory Council revisit ([`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md)).

[Why "NullG"?](#why-nullg) · [Architecture](#architecture--verification-boundary) · [Monorepo & Firewall](#monorepo-structure--compilation-firewall) · [Lab Automation](#dev-only-lab-automation-harness) · [Verified Ledger](#live-verification-ledger-2026-12-16) · [Hardware Matrix](#apple-silicon-hardware-matrix) · [Honest TCB](#formal-verification--honest-tcb) · [Reproduce](#reproduce-verification-locally)

---

## Why "NullG"?

The name **NullG** (`0g` / `∅`) encodes the entire mission statement of this operating system in two tightly coupled ideas:

1. **Zero Gravity (`0g` = Antigravity):**
   In physics, *null gravity* (`0g`) is the state of weightlessness — **Antigravity**. NullG exists to boot Apple Silicon hardware straight into **Google Antigravity** with zero desktop-environment drag: no GNOME or KDE daemon sprawl, no XWayland compatibility shim, no unreviewed AUR helper baked into the base image, and no background bloat competing for unified RAM or 120Hz frame pacing (`3456×2234 @ 120.000 Hz`, exact `scale=2`, native 16K pages).
2. **`Null` (`∅`) — Driving Unnecessary Trust & Attack Surface to Zero:**
   Every non-essential privilege, network listener, and proof gap is explicitly reduced to the empty set (`∅`):
   - **`0` non-loopback inbound ports** in v0 (`net-policy-core` compiles strict `inet nullg_filter` `input drop` / `forward drop`, proven in Lean 4 and validated with live `j516s` network-namespace packet drops).
   - **`0` `sorryAx` and `0` `Lean.ofReduceBool`** across all `1,850` Lean 4 declarations (`664` theorems) in `11` modules replayed by `leanchecker` / `leanchecker-paranoid` (`⊆ {propext, Classical.choice, Quot.sound}`), independently cross-checked by `con-ron` & `con-leche` (`6/6` over `22,304` exported declarations).
   - **`0` `NOPASSWD` sudo rules** for root, `/boot/efi`, updates, firewall, or snapshots, and **`0` ambient `OP_SERVICE_ACCOUNT_TOKEN`** exposure (`nullg-opbroker` isolates credentials behind `0600` `LoadCredential` + `SO_PEERCRED` + `allowlist.toml`).
   - **`0` escapes across `7/7` Gate 0B adversarial agent-subshell probes** on physical `j516s` (`nullg-confinement` layers kernel Landlock `landlock_restrict_self` on top of `bwrap` while preserving online DNS and desktop OAuth).
   - **`0` XWayland layers, `0` `--no-sandbox` workarounds, `0` `userpages 4k` hacks, and `0` `dtb_path` overrides** that break Aura/U-Boot runtime devicetree fixups.

The NullG emblem — a luminous empty-set `∅` levitating weightlessly above smoked Apple Silicon crystal strata — visually pairs both halves of that contract: **effortless zero-G boot-to-Antigravity ergonomics** anchored by **minimal-TCB, mechanically verified invariants**.

---

<!-- oled-neon:arch:start -->
## Architecture & Verification Boundary

<p align="center">
  <img src="docs/assets/architecture.png" alt="NullG v3.2 Architecture, Verification Pipeline & Gate 0A-0C Qualification" width="100%" />
</p>
<!-- oled-neon:arch:end -->

Full architectural specification: [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) (v3.2 — Council-Hardened per [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md)).

---

## Monorepo Structure & Compilation Firewall

NullG enforces a strict **nightly / stable compilation firewall** inside one unified repository: only the five zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` policy cores (`auth-policy-core`, `boot-policy-core`, `net-policy-core`, `shell-policy-core`, `wm-policy-core`) are extracted under pinned **Charon** (`e24d7237`, `nightly-2026-11-25`) → **Aeneas** (`7d2dc399`) → **Lean 4** (`v4.36.0`). Every shipped runtime OS binary compiles cleanly on **stable Rust** with zero shell scripts in the runtime auth path.

| Path | Role | Verification / Toolchain |
| :--- | :--- | :--- |
| [`crates/auth-policy-core`](crates/auth-policy-core/src/lib.rs) | Zero-dep `#![no_std]` LUKS2 SSO keyring revocation (`greeter`/`root` guard), single-human-user discovery fold, fail-closed `ext_session_lock_v1` & `systemd-logind` sleep-guard state machines, OOM `-1000..-900` / TTL `<= 120s` bounds & restricted initrd unlock allowlist | Charon + Aeneas → [`AuthPolicyProofs.lean`](lean/Proofs/AuthPolicyProofs.lean) (`leanchecker` PASS, `0 sorryAx`) |
| [`crates/boot-policy-core`](crates/boot-policy-core/src/lib.rs) | Zero-dep `#![no_std]` boot generation, rollback monotonicity, dynamic `j516s` 511 MiB ESP byte budget (`free * 100 >= total * 30`, `<= 3` slots), GC safety & `fsck.vfat` `0\|1` policy core | Charon + Aeneas → [`BootPolicyProofs.lean`](lean/Proofs/BootPolicyProofs.lean) (`leanchecker` PASS, `0 sorryAx`) |
| [`crates/net-policy-core`](crates/net-policy-core/src/lib.rs) | Zero-dep `#![no_std]` canonical default-deny `inet nullg_filter` `nftables` AST compiler + formal packet-filter semantics | Charon + Aeneas → [`NetPolicyProofs.lean`](lean/Proofs/NetPolicyProofs.lean) (`leanchecker` PASS, `0 sorryAx`) |
| [`crates/shell-policy-core`](crates/shell-policy-core/src/lib.rs) | Zero-dep `#![no_std]` closed non-escalating Action Bar dispatch, hardware volume (`<= 100%`) / backlight (`>= 1%`) clamps, notch-safe adaptable wing allocator & unambiguous hit-testing | Charon + Aeneas → [`ShellPolicyProofs.lean`](lean/Proofs/ShellPolicyProofs.lean) (`leanchecker` PASS, `0 sorryAx`) |
| [`crates/wm-policy-core`](crates/wm-policy-core/src/lib.rs) | Zero-dep `#![no_std]` `wp_security_context_v1` client trust tiers, Wayland global filtering (hard-banning ambient clipboard/X11/fractional-scale/virtual-input), exact-integer-scale & notch-safe work area, and `$NIRI_SOCKET` IPC/OOM/UMask bounds | Charon + Aeneas → [`WmPolicyProofs.lean`](lean/Proofs/WmPolicyProofs.lean) (`leanchecker` PASS, `0 sorryAx`) |
| [`crates/nullg-bar`](crates/nullg-bar/src/lib.rs) | Pure-Rust (`#![deny(unsafe_code)]`) notch-native (`37` logical px / `74` px @ `scale=2`) adaptable `zwlr_layer_shell_v1` top Action Bar (`∅` menu + one-click `nullg-reboot-macos`, `niri` workspaces, Ethernet/Wi-Fi, Mic, Speakers, Battery, Clock, hot-reload `bar.toml`, `OOMScoreAdjust=-500`, `nullg-bar 0.1.0-3`) consuming `shell-policy-core` | Stable Rust (`663 KB` `aarch64` ELF, `4.38–4.5 MiB` RSS, `8/8` tests) + live `j516s` visual verification |
| [`crates/nullg-bootctl`](crates/nullg-bootctl/src/manager.rs) | Stable-Rust (`#![forbid(unsafe_code)]`) boot, update & zero-shell ESP manager (`nullg-bootctl`, `nullg-update`, `sync-efi`, `esp-handoff`, `0.1.0-6`) consuming `boot-policy-core`, atomic FAT32 staging, `aurora-limine-oneshot`, companion cross-kernel RO rollback entries, `aurora-limine-update` coexistence & `fsck.vfat -a` `0\|1` | Stable Rust + `14/14` rollback, symlink, ESP sync & 511 MiB stress tests |
| [`crates/nullg-firewall`](crates/nullg-firewall/src/lib.rs) | Zero-third-party-dep `#![forbid(unsafe_code)]` `/usr/bin/nullg-apply-firewall` compiling Lean-verified `net-policy-core` (`PolicyProfile::V0Strict`) directly with byte-for-byte base ruleset tamper detection, `nft -c -f` validation & atomic `/etc/nftables.conf` install | Stable Rust (`6/6` unit/tamper tests) + live `j516s` `--check-only` verification |
| [`crates/nullg-login`](crates/nullg-login/src/lock_state.rs) | Zero-shell `greetd` IPC greeter (`--auto-single-user`), direct-`SYS_keyctl` `clear-cryptkey`, pure-Rust D-Bus 1.0 `sleep-guard` (`systemd-logind` `PrepareForSleep` delay inhibitor), pure-Rust dev `nullg-initrd-unlock` (`AF_UNIX SOCK_DGRAM`), and fail-closed pure-Rust Wayland `ext_session_lock_v1` lockscreen (`BestEffortVtGuard`, `AlignedCmsgBuf` `SCM_RIGHTS`, OLED Neon renderer, `OOMScoreAdjust=-900`, `pam_oo7.so`, `0.1.0-8`) — all governed by `auth-policy-core` | Stable Rust + `22/22` IPC, `SYS_keyctl`, D-Bus sleep-guard, initrd unlock, Wayland wire fuzz & PAM flood tests |
| [`crates/nullg-opbroker`](crates/nullg-opbroker/src/broker.rs) | Dedicated `_opbroker` Unix socket daemon + SGID `/usr/bin/nullg-op-read` client (`LoadCredential` `0600` token, `SO_PEERCRED`, `/proc/<pid>/{exe,cgroup,status,ns}`, `allowlist.toml`, slowloris `DeadlineStream`, per-UID rate limit, non-secret JSON audit) | Stable Rust + `11/11` host / `14/14` Linux `SO_PEERCRED`, 32-client & slowloris tests |
| [`crates/nullg-confinement`](crates/nullg-confinement/src/runtime.rs) | Two-stage kernel Landlock (`landlock_restrict_self`, ABI v1..v6+ abstract Unix socket & signal scoping) + Stage 2 classic-BPF seccomp (`io_uring`/`userfaultfd`/`bpf`/non-`ROUTE` netlink blocked) + `bwrap` agent-subshell wrapper | Stable Rust + `5/5` host / `8/8` Linux tests & `7/7` live `j516s` Gate 0B probes (`0` escapes) |
| [`lean/`](lean/lakefile.toml) | Charon/Aeneas `Generated/`, zero-`sorry` `Proofs/`, and frozen Lean 4 static gatekeeper `NullgVerify` (`lake exe nullg-verify`, pure Lean 4 FIPS 180-4 SHA-256) | Lean 4 `v4.36.0` + `leanchecker` / `leanchecker-paranoid` |
| [`scripts/negative_controls/`](scripts/negative_controls/) | Live `nft -c -f` + dual-netns packet drops, `NC-2` `bwrap` ExecSeal multi-kernel replay (`leanchecker` + `leanchecker-paranoid` + `con-ron`/`con-leche` + exhaustive `Lean.collectAxioms` + statement-origin audit), `test_verification_guards.py` (`13/13` guard-mutation kills), and deterministic `spec-pins.sha256` (`36/36`) generator/verifier | Linux / `aarch64` CI + physical `j516s` |
| [`scripts/nullg-chaos-soak.sh`](scripts/nullg-chaos-soak.sh) | Issue `#6` accelerated 5-pillar hardware chaos soak battery (`20×` locked `s2idle`, 18 GB `zram0` OOM pressure, `10×` UI monkey, corrupt-initramfs automatic RO Snapper rollback, Gate 0B + 64-client `_opbroker` flood), driven by `nullg-lab-runner.py chaos-soak` | `bash -n` CI + `9/9` `test-dev-automation.py` dry-run & negative controls |
| [`packages/`](packages/) & [`overlay/`](overlay/) | Arch ARM PKGBUILDs (6 first-party `nullg-{bootctl,login,bar,opbroker,confinement,base}` — with `nullg-firewall` bundled in `nullg-base` — plus pinned `antigravity-bin` & PGP-verified `1password-cli-bin`) + declarative OS configs (`pacman.conf`, zero-`NOPASSWD` sudoers, `net-policy-core` `nftables.conf`, `greetd`/`pam_oo7`, `nullg-sleep-guard.service`, `nullg-bar.service`, `niri-config.kdl`, `wayland-globals.list`, `btrfs-overlayfs`, `zram`/`oomd`) | Audited by `nullg-verify`, `promote_fetcher.py` & `makepkg` on `j516s` |
| [`catalogs/`](catalogs/) & [`.github/workflows/`](.github/workflows/) | Upstream `aurora-installer` Schema-5 OS catalog (blocking M3 Max `T6031`/`T6034`), CI verification pipeline, and protected-Environment `[nullg]` pacman repo signing (`testing-signing` → soak → `stable-promotion`) | Audited by `nullg-verify --check-catalog`, `build_schema5_catalog.py` & `sign_nullg_repo.py` |
| [`gates/`](gates/) & [`docs/`](docs/) | Physical `j516s` Gate 0A–0C qualification record, 14-day burn-in log (`docs/burnin/BURNIN_LOG.md`), systemd-native `btrfs-overlayfs` hook, opt-in PQ TB4 diagnostics (`gates/tb4-diag/`), opt-in USB Ethernet initrd TinySSH + `grim`/`uinput` lab harness (`gates/dev-automation/`), full-repo audit (`AUD-20261209-CB85DE3`), and Council/Research records (`CNL-20261207-A518`, `CNL-20261209-79B8`, `DR-20261209-277E`) | Hardware-qualified on physical `j516s` + `9/9` automation self-tests |

> **Deferred Scope (Explicitly Excluded in v0.1):** Custom compositor `nullg-wm` (Phase 1), custom UEFI loader `nullg-uki-boot` (Phase 2), and branded macOS DMG installer (post-v1.0) remain gated behind the 14-day daily-driver burn-in on physical `j516s` and the `2026-12-20` mandatory Council revisit.

---

<!-- oled-neon:showcase:start -->
## Dev-Only Lab Automation Harness

<p align="center">
  <img src="docs/assets/dev-automation.png" alt="NullG v3.2 Dev-Only USB Ethernet Initrd TinySSH + 20 Gbps PQ TB4 + Root uinput + grim eDP-1 Lab Automation" width="100%" />
</p>
<!-- oled-neon:showcase:end -->

Because external HDMI/USB-C display outputs remain disabled upstream on `j516s` (`aura#636`) and Apple Silicon laptops lack ATX power headers, hardware HDMI KVMs degrade into blind keyboard injectors. NullG provides a strictly **opt-in, dev-only** lab harness ([`gates/dev-automation/`](gates/dev-automation/), **never** bundled in `overlay/` or public v0.1 images):

- **Deterministic Pre-Boot LUKS2 Unlock:** Systemd-native `mkinitcpio` hook (`nullg-dev-initrd-ssh`) packing official Arch ARM `[extra]` `tinyssh` (`sntrup761x25519` + bare `ssh-ed25519`) and MAC-pinned USB Ethernet (`r8152`/`cdc_ncm`) into `sysinit.target`, locked down by kernel cgroup-BPF (`IPAddressDeny=any` + `IPAddressAllow=<peer>/32`), restricted to `status`/`unlock` by the pure-Rust `#![forbid(unsafe_code)]` **`nullg-initrd-unlock`** binary (governed by Lean-4-verified `auth_policy_core::decide_initrd_command`, speaking systemd's `AF_UNIX SOCK_DGRAM` `+<passphrase>` protocol directly with `Zeroize` — zero `bash`/`awk`/`sleep`/`systemd-reply-password`), and automatically torn down on `initrd-switch-root.target`.
- **Root-Only `uinput` + Real `eDP-1` Visual Capture:** Root-only `ydotoold` (`/run/nullg-dev-uinput/ydotool.sock`, `0700`/`0600 root:root`, zero desktop `input` group access preserving `7/7` Gate 0B confinement) paired with `grim` `3456×2234` internal panel screenshots over 20 Gbps PQ TB4 (`mlkem768x25519-sha256`).
- **One-Command Lab Orchestrator & Verified Teardown:** [`nullg-lab-runner.py`](gates/dev-automation/nullg-lab-runner.py) automates `install-target` (with `nullg-dev-guard` snapshots & TOFU-free `tinysshd-printkey` pinning), `reboot-cycle --test-lock`, `chaos-soak` (driving the Issue `#6` 5-pillar [`scripts/nullg-chaos-soak.sh`](scripts/nullg-chaos-soak.sh) battery), `sync-build-test`, `screenshot`, and `teardown-target` (rebuilds initramfs and verifies zero residual initrd SSH or `uinput` artifacts via `lsinitcpio`). Full guide: [**`docs/gates/DEV_AUTOMATION_HARNESS.md`**](docs/gates/DEV_AUTOMATION_HARNESS.md).

---

## Live Verification Ledger (`2026-12-16`)

Every theorem, test suite, and hardware gate below was executed and verified directly (full details in [`VERIFICATION.md`](VERIFICATION.md) and [`GATE_0A_0C_QUALIFICATION_RECORD.md`](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md)):

| Verification Gate | Target / Environment | Result | Measured Evidence |
| :--- | :--- | :---: | :--- |
| **Gate 0A — Positive Control** | Physical `j516s` (`Mac15,7`, M3 Pro `T6030`, `G15S`, 18 GB) | **PASS** | `linux-aurora 7.3.0` native 16K pages, `mesa-aurora 26.3` AGX3 GL `4.6` + Borealis Vulkan `1.4.363`, `niri 26.04` `3456×2234@120Hz` `scale=2`, `Antigravity v2.38.0` + `Chromium 158` (zero `--no-sandbox`, zero XWayland), `oo7-daemon` OAuth reboot persistence, `5/5` `s2idle` cycles (`0` GPU faults), 27-interface `WAYLAND_DEBUG=client` trace. |
| **Gate 0B — Adversarial Confinement** | Physical `j516s` (`nullg-confinement` Landlock ABI v11 + `bwrap 0.13.1`) | **PASS** | `nullg-gate0b-probe.sh --full`: **7/7 adversarial escape probes PASS (`0` escapes, `264 ms`, `16.9 MiB` peak)**, `CapEff=0`, `NoNewPrivs=1`, online DNS intact via RO `stub-resolv.conf`, `--offline` Landlock TCP bind denied (`EACCES`). |
| **Gate 0C — LUKS2 + `btrfs-overlayfs` Rollback** | Physical `j516s` (`aurora-btrfs-v1`, 511 MiB ESP) | **PASS** | Intentional `G2-broken` 4 KiB corrupt `initramfs.img` + `panic=3` rolled back hands-off via `aurora-limine-oneshot` (`ubootefi.var` CRC32) into RO Snapper snapshot `#1` via `btrfs-overlayfs` (`0` failed units), then restored `mode=normal-rw` (`31.9% >= 30%` free ESP). |
| **Lean 4 Proofs + `NC-2` Multi-Kernel ExecSeal** | `leanprover/lean4:v4.36.0` (Charon `e24d7237` → Aeneas `7d2dc399`, Linux `bwrap` ExecSeal) | **PASS** | `3,614` Lake jobs; `leanchecker` & `leanchecker-paranoid` **11/11** modules (`Generated.{Auth,Boot,Net,Shell,Wm}PolicyCore`, `Proofs.{Auth,Boot,Net,Shell,Wm}PolicyProofs`, `NullgVerify.PolicyAudit`); **`1,850` declarations** (`664` theorems, `1,186` defs): **0 `sorryAx`**, **0 `Lean.ofReduceBool`**, axioms `['Classical.choice', 'Quot.sound', 'propext']`; **`con-ron --verified`** & **`con-leche --verified`** **6/6 PASS** over `22,304` exported declarations; `0` compiler overrides; `0` statement-origin violations; **`13/13`** guard-mutation kills (`test_verification_guards.py`). |
| **`nullg-verify` Static Gatekeeper** | `lake exe nullg-verify` | **PASS** | `--self-test` **49/49 PASS**; `T6030` allowed, M3 Max `T6031`/`T6034` & `apple,j514c/j516c/j514m/j516m` hard-blocked; audited `overlay/` (`pacman.conf`, zero-`NOPASSWD` sudoers, `aurora-btrfs-v1`, systemd whitelist, zero-shell `/etc/pam.d/greetd`, `/etc/greetd/config.toml`, `greetd` drop-in, `nullg-lock.service`, `nullg-sleep-guard.service`, `niri-config.kdl`, `niri.service.d/10-nullg-oomd.conf`, `wayland-globals.list`, `nullg-bar.service`), Schema-5 catalog (`30` enabled, `4` M3 Max disabled), and `spec-pins.sha256` **36/36** FIPS 180-4 SHA-256 pins verified. |
| **Step 4–4.10 Arch ARM Packaging & Signed HTTPS Feed** | Physical `j516s` + GitHub Actions `repo-signing` + GitHub Pages (`[nullg]`) | **PASS** | Built, signed, and deployed all **6** first-party `.pkg.tar.zst` packages (`nullg-bootctl 0.1.0-6`, `nullg-login 0.1.0-8`, `nullg-bar 0.1.0-3`, `nullg-opbroker 0.1.0-2`, `nullg-confinement 0.1.0-2`, `nullg-base 0.1.0-5` bundling `nullg-firewall`; `0` pacman ownership conflicts) over live GPG-signed HTTPS `[nullg]` testing feed; verified pinned fetchers (`promote_fetcher.py --audit`) & offline Ed25519 repo signing (`nullg.db` + `.sig` + `manifest.json.sig`). |
| **`net-policy-core` & `nullg-firewall` Controls** | Physical `j516s` (`aarch64`, `nft` + unprivileged dual-netns `unshare -Urn`) | **PASS** | **7/7** compiler fail-closed rejections; **3/3** `nft -c -f` checks; all **3** live packet-drop phases PASS with kernel counters (`v0` drop `3`; `mesh` `tailscale0_accept=1, drop=2`; `diag-tb4` `diag_accept=1, drop=2`); Step 4.8 pure-Rust `nullg-apply-firewall --check-only` (`536 B`) PASS. |
| **Stable Rust Test Suite & `aarch64` Build** | `rustc` stable (Windows host + native Linux `aarch64` on `j516s`) | **PASS** | **`99/99` workspace Rust tests PASS across all `11` crates** (`auth-policy-core` 5, `boot-policy-core` 10, `net-policy-core` 7, `shell-policy-core` 5, `wm-policy-core` 6, `nullg-bootctl` 14, `nullg-login` 22, `nullg-bar` 8, `nullg-firewall` 6, `nullg-opbroker` 11, `nullg-confinement` 5; `0` CI-flagged & `aarch64-unknown-linux-gnu` clippy warnings); all first-party runtime binaries (`nullg-bootctl 0.1.0-6`, `nullg-login 0.1.0-8` + `nullg-initrd-unlock` + `sleep-guard`, `nullg-bar 0.1.0-3` + `nullg-reboot-macos`, `nullg-apply-firewall`, `nullg-opbroker` + `nullg-op-read`, `nullg-confinement`) verified live on physical `j516s`. |
| **Lab Automation, Sleep Guard, Action Bar & Chaos Soak** | Physical `j516s` + `test-dev-automation.py` + `scripts/nullg-chaos-soak.sh` + `audit_repo_hygiene.py` | **PASS** | **`9/9`** `test-dev-automation.py` self-tests PASS (incl. Issue `#6` 5-pillar `scripts/nullg-chaos-soak.sh` & `chaos-soak` orchestrator); `0` repo hygiene findings; live `j516s` hands-off cold reboots (`55.60 s` `gen-0004`, `55.1 s` Step 4.10 with `nullg-bar` `4.38 MiB` RSS + edge-to-edge `1728×1080` Antigravity), **`3/3` locked `s2idle`** + **`2/2` committed deep sleeps (`mem`)** via Lean-verified `nullg-sleep-guard.service` (`boot object resumes 0 -> 2`, `0` GPU faults, `0` OOM kills across 18 GB `zram0` stress, `0` failed systemd units, `0` initrd listeners post switch-root). |
| **Audits, Research & Council Governance** | `docs/audits/`, `docs/research/`, `docs/council/` | **LOGGED** | Full 245-file / 62,676-LOC audit [`AUD-20261209-CB85DE3`](docs/audits/2026-12-09_full_repository_audit_cb85de3.md) (`14` ranked pre-revisit findings); AlphaProof Code audit [`DR-20261209-277E`](docs/research/DR-20261209-277E_alphaproof_code_nullg_audit.md) & [`CNL-20261209-79B8`](docs/council/CNL-20261209-79B8_alphaproof_code_nullg_charter.md) (`APPROVE_WITH_GATES`, `6/7`, Gate W0 operational rescue → Wave 1B); NoCompiler `7/7 REJECT` ([`CNL-20261209-893E`](docs/council/CNL-20261209-893E_reject_nocompiler_integration.md)). |

---

## Apple Silicon Hardware Matrix

NullG strictly follows [`aurora-silicon/hardware-validation`](https://github.com/aurora-silicon/hardware-validation) and enforces a pre-partition SoC allowlist in `nullg-verify` and Schema-5 catalogs:

| Chip Family | SoC / GPU | Aurora GPU Status (`2026-12-07`) | NullG v0.1 Catalog Policy |
| :--- | :--- | :--- | :--- |
| **M3 Pro** *(Primary Bring-Up: 16" `j516s`)* | `T6030` / `G15S` | Native AGX3 GL `4.6` / GLES `3.2` + Borealis Vulkan `1.4` (`0` faults across `s2idle` & deep sleep) | **Qualified (Gates 0A–0C PASS)** |
| **M3** | `T8122` / `G15G` | Borealis Vulkan `1.4` + GL running (CTS `2883/2883`, `0` faults on fw `27.2`) | Admitted in v0.1 |
| **M1 / M1 Pro / M1 Max / M2 / M2 Pro / M2 Max** | `T8103–T6021` | Qualified on Aurora ALARM + Limine | Admitted in v0.1 |
| **M3 Max (16-core CPU / 40-core GPU)** | `T6031` / `G15C` | No render node on main kernel w/ fw `27.2` yet (`linux#4168`) | **HARD BLOCKED pre-partition** |
| **M3 Max (14-core CPU / 30-core GPU)** | `T6034` | Not admitted by kernel or Mesa yet | **HARD BLOCKED pre-partition** |

---

## Formal Verification & Honest TCB

NullG rejects "proof theater" and publishes its explicit Trusted Computing Base and non-claims in [**`VERIFICATION.md`**](VERIFICATION.md):

| Scope | What Is Mechanically Guaranteed | What Is Explicitly NOT Claimed |
| :--- | :--- | :--- |
| **`auth-policy-core`** *(Lean 4)* | `greeter_never_revokes_cryptkey`, `root_never_revokes_cryptkey`, `cryptkey_revoke_iff`, `single_user_fold_invariant_preserved`, `failed_closed_is_absorbing`, `finished_before_unlocking_always_fails_closed`, `unlock_destroy_iff_auth_success`, `vt_release_iff_unlock_destroy_ok`, OOM/TTL bounds, `initrd_rejects_arbitrary_command` (`0 sorryAx`, `leanchecker` PASS) | Does not verify Linux kernel keyring C code, Linux-PAM, `pam_systemd_loadkey.so`, `pam_oo7.so`, `oo7-daemon`, `greetd`, or Wayland compositor plumbing |
| **`boot-policy-core`** *(Lean 4)* | `rollback_monotonicity`, `esp_quota_bounded` (`<= 3` slots & `free * 100 >= total * 30`, incl. `j516s` 511 MiB witnesses), `gc_safety`, `cmdline_and_disk_invariants`, `fsck_vfat_exit_ok_iff` (`0 sorryAx`, `leanchecker` PASS) | Does not verify U-Boot FAT32, Limine C binary, Btrfs kernel code, or `mkinitcpio` shell plumbing |
| **`net-policy-core`** *(Lean 4)* | `default_deny_inbound` (`input drop`, `forward drop`, zero non-loopback ingress in v0) and `mesh_tunnel_scoping` (`0 sorryAx`, `leanchecker` PASS), paired with live `nft -c -f` & dual-netns packet drops | Does not verify Linux kernel `nf_tables` runtime or userspace `nft` parser |
| **`shell-policy-core`** *(Lean 4)* | `no_bar_action_is_forbidden_privileged`, `locked_session_denies_all_bar_actions`, `step_volume_pct_bounded` (`<= 100%`), `step_brightness_pct_never_blacks_out` (`>= 1%`), `compute_bar_geometry_invariants`, `place_{left,right}_widget_sound`, `hit_test_disjoint_unambiguous` (`0 sorryAx`, `leanchecker` PASS) | Does not verify Wayland wire I/O, `ab_glyph` font rasterization, `niri` IPC JSON, or `wpctl`/`iw` CLI output |
| **`wm-policy-core`** *(Lean 4)* | `root_and_foreign_uid_always_untrusted`, `security_context_always_sandboxed`, `ambient_clipboard_x11_fractional_virtual_input_always_denied`, `sandboxed_client_denied_privileged_and_security_context`, `session_lock_and_layer_shell_privileged_only`, `gate0a_tb5_floor_visible_to_desktop_apps`, `validate_output_mode_implies_exact_integer_scale`, `compute_output_work_area_invariants`, `locked_session_denies_all_compositor_ipc`, `compositor_oom_valid_iff`, `ipc_umask_valid_iff` (`0 sorryAx`, `leanchecker` PASS) | Does not verify Smithay, DRM/KMS/GBM, `appledrm`, EGL/GLES, `libinput`, `calloop`, or stock `niri` compositor runtime |
| **Runtime Rust Stack** *(Stable Rust)* | `#![forbid(unsafe_code)]` (except isolated audited Linux syscall wrappers), unit/property tests, live `j516s` `7/7` Gate 0B Landlock+`bwrap` probes | Not Lean-verified; PAM, `pam_oo7.so`, `oo7-daemon`, `greetd`, `bwrap`, Landlock, and Smithay/libdrm stay in external TCB |
| **Hardware & Single-UID GUI** | Agent subshells are kernel-isolated from secrets, `oo7-daemon`, `NIRI_SOCKET`, `_opbroker`, `/boot/efi`, and `/.snapshots`; per-Mac calibration never redistributed | Aurora U-Boot lacks hardware UEFI Secure Boot over FAT32 ESP (no physical Evil-Maid claim); Electron/Chromium GUI share UID 1000 with `oo7-daemon` |

---

## Reproduce Verification Locally

```bash
# 1. Run all 11 stable-Rust crates (5 verified policy cores + runtime plane + rollback & security negative controls)
cargo test --workspace

# 2. Build all Lean 4 targets + run NC-2 multi-kernel ExecSeal replay, axiom/origin audit & guard-mutation controls
python3 scripts/negative_controls/check_axioms_and_leanchecker.py --paranoid --multi-kernel
python3 scripts/negative_controls/test_verification_guards.py

# 3. Run the frozen Lean 4 static policy gatekeeper against overlay/, catalogs/, and spec-pins.sha256
(cd lean && lake exe nullg-verify --self-test)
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

# 4. Validate Schema-5 catalog, pinned fetchers, spec pins, dev-automation/chaos-soak harness, and repo hygiene
python3 catalogs/build_schema5_catalog.py --check
python3 scripts/promote_fetcher.py --audit
python3 scripts/negative_controls/spec_pins.py --verify
python3 gates/dev-automation/test-dev-automation.py
python3 scripts/audit_repo_hygiene.py

# 5. Run live nftables syntax & unprivileged dual-netns packet-drop negative controls (Linux)
bash scripts/negative_controls/run_nft_negative_controls.sh
```

---

## Documentation

- [**Documentation, Council & Research Index (`docs/README.md`)**](docs/README.md) — Complete directory of Council verdicts, security audits, Deep Research dossiers, architecture specs, and gate records
- [**AI Agent Charter (`AGENTS.md`)**](AGENTS.md) & [**LLM Concise Briefing (`llms.txt`)**](llms.txt) — Machine-readable project map, exact verification commands, compilation firewall, and public hygiene gates
- [**Full Repository Security, Verification & Packaging Audit (`AUD-20261209-CB85DE3`)**](docs/audits/2026-12-09_full_repository_audit_cb85de3.md) — Complete 245-file / 62,676-LOC audit scorecard and 14-item remediation backlog (`2026-12-09`)
- [**Physical `j516s` Gate 0A–0C Qualification Record**](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md) — Empirical PASS evidence across all three entry gates (`2026-12-07`)
- [**Architecture & Design Specification (v3.2)**](docs/ARCHITECTURE.md) — Full stack, BOM, formal verification boundary (expanded to 5 verified cores in v0.1), and Appendix A TB4/USB4 PQ bring-up harness
- [**Executive Council Audit (`CNL-20261207-A518`)**](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) — 7-seat adversarial deliberation, 6 primary-source tie-breakers, fault-line rulings, and armed kill criteria
- [**Executive Council Phase 1 & `nullg-vane` Ruling (`CNL-20261207-3370`)**](docs/council/CNL-20261207-3370_phase1_physproof_nullg_tacit.md) & [**Tacit Research Dossier (`DR-20261206-TACIT`)**](docs/research/DR-20261206-TACIT_tacit_research_physproof_nullg.md) — Formal superoptimization audit & `nullg-vane` H16/H17 freeze gate
- [**Executive Council NoCompiler Ruling (`CNL-20261209-893E`)**](docs/council/CNL-20261209-893E_reject_nocompiler_integration.md) & [**NoCompiler Evaluation Dossier (`DR-20261209-2B02`)**](docs/research/DR-20261209-2B02_nocompiler_nullg_evaluation.md) — Unanimous `7/7 REJECT` of `NoCompiler` `v0.1.5`, mirror quarantine & post-burn-in TCB reallocation
- [**Executive Council AlphaProof Code Charter (`CNL-20261209-79B8`)**](docs/council/CNL-20261209-79B8_alphaproof_code_nullg_charter.md) & [**AlphaProof Code Audit (`DR-20261209-277E`)**](docs/research/DR-20261209-277E_alphaproof_code_nullg_audit.md) — Gate W0 operational rescue & scoped Wave 1B MetaM / spec-extraction charter
- [**NC-2 Multi-Kernel ExecSeal & `google/anneal` Experiment (`EXP-20261209-ANNEAL`)**](docs/research/2026-12-09_anneal_experiment_and_nc2_hardening.md) — Live 4-checker ExecSeal replay & out-of-tree `wayland_wire.rs` evaluation
- [**Archived `v0.1` Exploratory Blueprint (Superseded)**](docs/blueprints/2026-12-06_nullg_v0_1_superseded_blueprint.md) — Pre-Council exploratory blueprint preserved for provenance
- [**Verification Boundary & Non-Claims (`VERIFICATION.md`)**](VERIFICATION.md) — Explicit TCB matrix, compilation firewall, negative controls, and live verification run record
- [**Specification Closure Pins (`spec-pins.sha256`)**](spec-pins.sha256) & [**Upstream Toolchain Pins (`sources.lock.json`)**](sources.lock.json) — Immutable SHA-256 & upstream commit digests replacing unpatched forks
- [**Unified Gate 0A–0C Execution Plan**](docs/gates/EXECUTION_PLAN_GATE_0A_0C.md) — Gate 0A smoke harness, Gate 0B confinement probes, and Gate 0C `btrfs-overlayfs` rollback plan
- [**Dev-Only USB Ethernet Initrd & TB4 Lab Automation Harness**](docs/gates/DEV_AUTOMATION_HARNESS.md) — Opt-in initramfs TinySSH LUKS2 unlock, root-only `uinput`, `grim` `eDP-1` capture, and `nullg-lab-runner.py` orchestrator
- [**14-Day Physical `j516s` Burn-In Log (`docs/burnin/BURNIN_LOG.md`)**](docs/burnin/BURNIN_LOG.md) — Daily telemetry & kill-criterion tracker ahead of the `2026-12-20` mandatory Council revisit
- [**Execution Roadmap (`ROADMAP.md`)**](ROADMAP.md) — Gate 0A–0C & Step 3 PASS, Step 4 producer & burn-in, and Phase 1/2 upgrade caps
- [**Release History (`CHANGELOG.md`)**](CHANGELOG.md) — Keep a Changelog 1.1.0 + SemVer

---

## AI Authorship & Provenance

This repository's architecture specification, 7-seat Executive Council audit (`CNL-20261207-A518`), formally verified Rust + Lean 4 policy cores, stable-Rust runtime plane, negative controls, and visual assets were authored and assembled by **Mischa** (`mischa-thisness`) in direct collaboration with **Gemini 4 Neon (Extra High / XHigh)** in Google Antigravity. Every verification claim is backed by mechanical `leanchecker` replay, exhaustive axiom checks (`0 sorryAx`, `0 Lean.ofReduceBool`), executable negative controls, and physical Apple Silicon qualification.

---

## License

Released under the [MIT License](LICENSE). See [CHANGELOG.md](CHANGELOG.md) for revision history.
