# NullG Roadmap (`ROADMAP.md`)

> Governed by Executive Council Decision Record [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, `hybrid` door).  
> **Hard Discipline:** Zero custom compositor (`nullg-wm`), custom UEFI loader (`nullg-uki-boot`), or Lean 4 proof code is written until physical hardware **Gates 0A, 0B, and 0C** pass on `Mac15,7` (`j516s` 16" MacBook Pro M3 Pro, 18 GB RAM).  
> **Repository Topology:** Consolidated into a single flagship monorepo (`mischa-thisness/nullg`) with immutable upstream SHA pins in [`sources.lock.json`](sources.lock.json) replacing unpatched mirrors.

---

## Gate 0 — Physical `j516s` Hardware Positive Control & Confinement Proofs (Days 1–5) — **PASSED (`2026-12-07`)**

> Qualification record: [`docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md`](docs/gates/GATE_0A_0C_QUALIFICATION_RECORD.md)

- [x] **Gate 0A (48h Physical `j516s` Positive Control)** — **PASSED (`2026-12-07`)**
  - Reversible Aurora Limine `12.11.3` (`native`, zero `dtb_path`) + `linux-aurora 7.3.0.aurora1-56` (native 16K pages — **zero** `userpages 4k`) + `greetd` + stock **`niri 26.04`** + `oo7-daemon 0.7.1` + `zram` (`8.6G zstd`) + `systemd-oomd`
  - Launched **`Antigravity v2.38.0`** (`Electron/44.9.1`, `--ozone-platform=wayland --password-store=gnome-libsecret`, zero XWayland, zero `--no-sandbox`) + ALARM **`chromium 158.0.8127.107`** + `alacritty 0.17.0` + `agy 1.5.25` CLI + headless `op 2.43.0`
  - Verified `3456x2234@120Hz` ProMotion at exact `scale=2`, browser OAuth (`antigravity://` + `xdg-desktop-portal`) reboot persistence via `pam_oo7.so`, **5/5 `s2idle` cycles with `0` AGX3/Borealis faults**, and captured the empirical **27-interface `WAYLAND_DEBUG=client`** protocol trace (`0/3` apps bound `ext_data_control_v1`/`wlr_data_control`)
  - *(Opt-in bring-up harness)* Validated Appendix A TB4/USB4 post-quantum SSH (`mlkem768x25519-sha256` on `thunderbolt0`, `MTU=62000`, classical downgrade rejected, LAN ingress dropped)
  - **Kill Switch:** Cleared (passed on physical `j516s`)
- [x] **Gate 0B (Adversarial Confinement Proof)** — **PASSED (`2026-12-07`)**
  - Confirmed live `/proc/config.gz` matches `aurora_defconfig` (`CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_OVERLAY_FS=m`, `CONFIG_ZRAM=m`, `CONFIG_USB4_NET=m`) with `landlock` active in `/sys/kernel/security/lsm`
  - Enforced **zero `NOPASSWD`** on root, ESP, updates, boot control, firewall, and snapshots (`sudo -n true` fails closed); excluded `paru`/`yay` from base image
  - Stood up `_opbroker` (`0700`/`0600` non-ambient `OP_SERVICE_ACCOUNT_TOKEN`), `niri` `UMask=0077` (`0700` IPC socket), and `bwrap` agent subshell wrapping (`nullg-agent-shell.sh`)
  - Passed full **`7/7` (`0` escapes)** adversarial escape probe suite against unlocked `oo7-daemon`, live `NIRI_SOCKET`, signed-in Chromium/Antigravity, `_opbroker`, `/.snapshots`, `/boot/efi`, and `/etc/nftables.conf`
  - **Kill Switch:** Cleared (zero escapes with online HTTPS `200` DNS intact)
- [x] **Gate 0C (LUKS2 + `btrfs-overlayfs` Rollback Proof)** — **PASSED (`2026-12-07`)**
  - Engineered and hardware-tested systemd-native **`btrfs-overlayfs` mkinitcpio hook** (`add_module overlay`) preserving `aurora-btrfs-v1` (`rootflags=subvol=root`) alongside top-level `snapshots` subvolume (`/.snapshots`)
  - Verified lockstep kernel/initramfs generation pairing, empirical `j516s` 511 MiB ESP byte budget (`230 MiB` fixed firmware baseline, `58 MiB`/gen, `31.9% >= 30%` free post-restore), and hybrid atomic `/boot/efi/limine.conf` rename + `aurora-limine-oneshot` (`ESP/ubootefi.var` CRC32 valid)
  - Intentionally broke a staged update (`G2-broken` 4 KiB corrupt `initramfs.img` + `panic=3`) on physical `j516s` and proved **hands-off automatic fallback** into RO Snapper snapshot `#1` via `btrfs-overlayfs` (`0` failed systemd units), then cleanly restored Normal RW boot (`mode=normal-rw`)

---

## v0.1 — Verified Core Plane, Signed Producer & 14-Day Burn-In (Days 6–20)

- [x] **Step 3 — Verified Core Plane & Stable-Rust Runtime (`2026-12-07`) — PASSED**
  - `crates/boot-policy-core`: Zero-dep `#![no_std]` `#![forbid(unsafe_code)]` → Charon (`e24d7237`, `nightly-2026-11-25`) → Aeneas (`7d2dc399`) → `lean/Proofs/BootPolicyProofs.lean` (`leanchecker` PASS, `0 sorryAx`, `0 Lean.ofReduceBool`, standard axioms only)
  - `crates/net-policy-core`: Zero-dep `#![no_std]` `#![forbid(unsafe_code)]` → default-deny `inet nullg_filter` AST compiler → `lean/Proofs/NetPolicyProofs.lean` (`leanchecker` PASS, `0 sorryAx`) + live `j516s` `nft -c -f` & dual-netns packet-drop negative controls PASS
  - `lean/NullgVerify` (`lake exe nullg-verify`): Frozen Lean 4 static gatekeeper (`--self-test` 18/18 PASS, M3 Max `T6031`/`T6034` hard-blocked, pure Lean 4 SHA-256 `spec-pins.sha256` verification)
  - Stable-Rust runtime plane: `crates/nullg-bootctl` (with `nullg-update`), `crates/nullg-login`, `crates/nullg-opbroker`, and `crates/nullg-confinement` (52/52 Linux tests, `aarch64` cross-build, 7/7 live `j516s` Gate 0B Landlock+`bwrap` escape probes PASS)
  - Consolidated into single monorepo `mischa-thisness/nullg` with [`sources.lock.json`](sources.lock.json), [`spec-pins.sha256`](spec-pins.sha256), and [`VERIFICATION.md`](VERIFICATION.md)
- [ ] **Step 4 / 4.5 / 4.6 / 4.7 / 4.8 — Signed HTTPS `[nullg]` Feed, Lean 4 `auth-policy-core`, Zero-Shell Runtime & 14-Day Physical Burn-In** *(Live HTTPS Feed, 3 Lean 4 Cores, Single-Password LUKS2→`niri` SSO & Zero-Shell Userspace Verified on `j516s`; 14-Day Burn-In Open)*
  - [x] Package `nullg-*` PKGBUILDs directly from `crates/` + pinned/verified upstream `antigravity-bin` & `1password-cli-bin` fetchers with human-reviewed `scripts/promote_fetcher.py` (zero blind cron signing)
  - [x] Author declarative `overlay/` configs audited end-to-end by `lake exe nullg-verify` (`pacman.conf`, zero-`NOPASSWD` sudoers, `aurora-btrfs-v1`, systemd whitelist, canonical `net-policy-core` `nftables.conf`, `ProtectProc=default` + `CAP_SYS_PTRACE`/`~@debug` `_opbroker`, `LLMNR=no`/`MulticastDNS=no`)
  - [x] Generate upstream `aurora-installer` **Schema-5 OS catalog** (`catalogs/nullg-v0.1.schema5.json`) pinning `alarm-aurora` `testing-20261207.4` digests in `sources.lock.json` and **hard-blocking M3 Max `T6031` & `T6034` pre-partition** (validated by `nullg-verify --check-catalog`)
  - [x] Wire `.github/workflows/{ci,repo-signing}.yml` (`testing-signing` → soak → `stable-promotion` protected Environments) + offline `scripts/sign_nullg_repo.py` (ephemeral + split Ed25519 certify-master/signing-subkey verified on `j516s`) + [`docs/SIGNING_KEY_CEREMONY.md`](docs/SIGNING_KEY_CEREMONY.md) + `docs/burnin/BURNIN_LOG.md`
  - [x] Upstream `#![forbid(unsafe_code)]` `/usr/bin/nullg-op-read` (`2755 root:nullg-opbroker`, `Zeroizing` buffer wipe, `--check`) into `crates/nullg-opbroker` & `packages/nullg-opbroker` (`0.1.0-2`), verified live against 1Password inside `j516s` desktop session (`0` secrets in `journalctl`, blocked inside `nullg-confinement`)
  - [x] Solve `aurora-limine-update` / `95-aurora-limine` coexistence (`nullg-bootctl sync-limine`, `nullg-esp-handoff`, `98-nullg-limine-efi.hook`, BLI-exact entry IDs, companion RO Rollback entries, `remember_last_entry: no`), reclaiming duplicate `/boot/efi/Aurora/limine/linux-aurora/` (`31%` → `42%` free) and staging real Generation 2 (`nullg-update --skip-pacman`: Snapper `#39`, `gen-0002` `Pending Trial RW`, `LoaderEntryOneShot` armed, `31% >= 30%` free with 2 full slots, `m1n1/boot.bin.old` intact)
  - [x] Complete Step 4.5 RSI hardening & fuzzing loop (`62/62` native Linux `aarch64` / `56/56` Windows tests, `0%` Lean proof churn): Landlock ABI v6+ abstract Unix socket & signal scoping (`EPERM` on ABI v11), Stage 2 classic-BPF seccomp (`io_uring`, `userfaultfd`, `bpf`, `perf_event_open`, `process_vm_*`, non-`NETLINK_ROUTE` sockets blocked at `4.39 ms` p50), `nullg-opbroker` hard wall-clock slowloris `DeadlineStream` + clean `ECONNRESET`-free rejection under 32 concurrent clients (`0.586 ms` p50, `2.8 MiB` RSS), Wayland/`greetd`/PAM fuzzing, and 511 MiB ESP boundary oscillation tests
  - [x] Confirmed live cold reboot of physical `j516s` into staged `gen-0002` (`LoaderEntryOneShot=NullG-Gen-0002-Pending-Trial-RW`) → `nullg-boot-confirm.service` auto-promoted `gen-0002` to `confirmed` `default_entry: 1` (`fsck=0`, `NullG-Gen-0002-Confirmed-RW`), hardened `nullg-bootctl 0.1.0-3` (`confirm --if-pending`, Aurora `quiet loglevel=3 rd.udev.log_level=3 systemd.show_status=auto` cmdline)
  - [x] Executed [`docs/SIGNING_KEY_CEREMONY.md`](docs/SIGNING_KEY_CEREMONY.md) after principal confirmation: generated Ed25519 certify-only offline master (`E25C466DDCCE515ECE2E4FD03170B294B5638781`) + 1-year signing subkey (`68C0CAEE4B05602CAE558CE1F9ADB820E4BCBCAF`), verified offline backup restore, configured protected GitHub Environments (`testing-signing`, `stable-promotion`, `main` branch + required reviewer), committed `keys/nullg-testing.asc` & `keys/nullg-testing-fingerprint.txt`, and enrolled + locally signed (`[full]`) on physical `j516s` via `pacman-key`
  - [x] **Step 4.6 — Live HTTPS `[nullg]` Testing Feed & `nullg-login 0.1.0-4` Cutover (`2026-12-07`):** Deployed verified GitHub Pages publishing (`https://mischa-thisness.github.io/nullg/testing/aarch64/`, run `47996935381`), enabled `[nullg]` ahead of `[aurora]` on `j516s` and verified live HTTPS `pacman -Syy` + signed `nullg/nullg-base` reinstall (`[full]`); fixed real-hardware `nullg-login` UID 1000 `VT_LOCKSWITCH` fallback, `PrivateTmp=yes` userns/`unix_chkpwd` trap, `wl_buffer::release` cleanup, `Type=notify`, CapsLock/Ctrl+U, and OLED Neon lock renderer (`65/65` native `aarch64` / `59/59` Windows tests, `0%` Lean churn); verified live `ext_session_lock_v1` lock/unlock and cold-reboot `nullg-login greeter` → `niri-session` (`oom_score_adj=-900`) → `pam_oo7.so` (`oo7-daemon`) → `Antigravity` on `j516s` (retaining local bring-up sudoers & PQ TB4 SSH during burn-in per principal Track 3 confirmation)
  - [x] **Step 4.7 — Lean 4 Verified `auth-policy-core`, Single-Password LUKS2→`niri` SSO & Dev Lab Automation (`2026-12-08`):** Shipped 3rd Charon→Aeneas→Lean 4 verified policy core (`crates/auth-policy-core`, `lean/Generated/AuthPolicyCore.lean`, `lean/Proofs/AuthPolicyProofs.lean`, `7/7` `leanchecker`, `1,134` decls, `369` theorems, `0 sorryAx`, `31/31` `nullg-verify --self-test`, `25/25` `spec-pins.sha256`); eliminated runtime auth shell scripts via direct-`SYS_keyctl` `nullg-login 0.1.0-6` (`--auto-single-user` + `nullg-luks-sso` + `clear-cryptkey`) and pure-Rust `AF_UNIX SOCK_DGRAM` dev `nullg-initrd-unlock`; verified live hands-off `gen-0004` cold reboot (`55.60 s`, `0` failed units, `0` GPU faults, `0` OOM kills, `locked_grim_blocked=true`, `73/73` native Linux `aarch64` tests)
  - [x] **Step 4.8 — Zero-Shell Userspace Sweep, Live HTTPS OTA, Cross-Kernel Rollback Resilience & Day 03 `s2idle` Burn-In (`nullg-bootctl 0.1.0-6`, `nullg-base 0.1.0-4`, `nullg-login 0.1.0-7`, 0% Lean Churn):** Folded `nullg-limine-efi-sync` and `nullg-esp-handoff` into `#![forbid(unsafe_code)]` `nullg-bootctl` (`sync-efi` / `esp-handoff` + multicall symlinks) and replaced `nullg-apply-firewall` Bash script with pure-Rust `crates/nullg-firewall` consuming Lean-verified `net-policy-core` directly; added multi-line `nullg-luks-sso` hook fix, proactive pre-`pacman` & baseline-growth ESP GC, Aurora-native `zstd -19 -T0` initramfs (`-5.0 MiB`/slot), automatic cross-kernel lockstep RO Rollback `default_entry: 2` (`timeout: 5`), `HDMI-A-1` `niri` readiness, and dev `ydotoold` `StartLimitBurst=3`; verified live signed HTTPS `pacman -Syyu` (`5/5` parity), clean rollback recovery (`41%` free ESP), and **`3/3` consecutive `s2idle` cycles under active `ext_session_lock_v1`** (`0` GPU faults, `0` OOM kills, `0` failed units, `7/7` Gate 0B, `0%` Lean churn, `25/25` `spec-pins.sha256` unchanged)
  - [ ] Run `j516s` as daily driver for 14 consecutive days (`2026-12-07` → `2026-12-20`) logged in [`docs/burnin/BURNIN_LOG.md`](docs/burnin/BURNIN_LOG.md) before authorizing any Phase 1/2 custom R&D or public release announcement
- [ ] **Mandatory Council Revisit (`2026-12-20`)**
  - Re-audit live telemetry, burn-in stability, and verification overhead (`<= 20%` weekly cap) per `CNL-20261207-A518`

---

## Phase 1 (Post-Burn-In, Optional) — Custom Pure-Wayland `nullg-wm` (Smithay)

- [ ] **3-Week Sunk-Cost Cap:** Must achieve full `niri` `WAYLAND_DEBUG=1` + flicker-free `3456x2234@120Hz` `scale=2` `appledrm` takeover parity within 3 focused weeks, or permanently retain stock `niri` for v1.0
- [ ] Apply Smithay `atomic.rs:132-140` `VRR_ENABLED` readback patch and preserve NVRAM `backlight-nits`
- [ ] Remove `wp_fractional_scale_v1`, ban ambient `ext_data_control_v1`/`wlr_data_control`, and implement the complete Gate 0A empirical protocol floor

---

## Phase 2 (Post-Burn-In, Optional) — Pure-Rust UEFI Loader & PQ Mesh Daemon

- [ ] **`nullg-uki-boot`:** Minimal `no_std` `aarch64-unknown-uefi` UKI/snapshot loader over U-Boot's coherent **`EFI_FILE_PROTOCOL`** scoped strictly to `LoadedImage::device_handle` (replacing raw `fatfs` block writes)
- [ ] **`nullg-diagd` / Mesh Transport:** Optional pure-Rust post-quantum diagnostic & mesh daemon (`libcrux-ml-kem` / `SymCrypt-rs` / `russh` `mlkem768x25519-sha256`) with Lean-verified `diag-rpc-core` read-only telemetry capability isolation
- [ ] **Post-v1.0 Branded Installer (`installer/`):** Branded Swift 6.2 `aurora-installer` DMG + Apple Developer ID notarization + Homebrew tap only after v0.1 burn-in and public demand warrant the maintenance overhead
