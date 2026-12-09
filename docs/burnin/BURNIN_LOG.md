# NullG v3.2 — 14-Day Physical `j516s` Daily-Driver Burn-In Log

> **Governance:** Executive Council Decision Record [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, mandatory revisit **`2026-12-20`**)
> **Hardware Under Test:** Physical `Mac15,7` (`apple,j516s`, 16" MacBook Pro M3 Pro `T6030`, `G15S B1`, 18 GB unified RAM, `511 MiB` FAT32 ESP, `aurora-btrfs-v1` LUKS2 Btrfs)
> **Hard Gate:** Complete **14 consecutive daily-driver days (`2026-12-07` → `2026-12-20`)** on `j516s` with zero catastrophic regressions and weekly proof-maintenance overhead **`<= 20%`** before authorizing optional Phase 1 (`nullg-wm`), Phase 2 (`nullg-uki-boot`), or public distribution.

---

## 1. Armed Burn-In Metrics & Kill Criteria (`CNL-20261207-A518`)

| Metric | Daily Target | Armed Escalation / Kill Trigger |
| :--- | :--- | :--- |
| **Desktop & Boot Stability** | Clean boot on `graphical.target`, `mode=normal-rw`, `niri` `3456x2234@120Hz` `scale=2`, zero XWayland | Any unrecoverable boot failure or `niri`/Electron/Chromium crash loop |
| **`s2idle` / GPU Fault Count** | **`0` AGX3 / Borealis / DRM / DCP / DART kernel faults** per sleep/wake cycle | Any recurring GPU fault or display blanking regression |
| **18 GB Unified RAM (`zram` / `oomd`)** | `zram0` active, `niri` & `nullg-login` protected (`OOMScoreAdjust=-900`), `0` compositor OOM kills | Compositor/greeter OOM kill or unrecoverable swap thrash |
| **Boot & Update Transactions** | Real `nullg-bootctl` / `nullg-update` runs keep `<= 3` slots, `>= 30%` free ESP, `m1n1/boot.bin.old` preserved, `0` `dtb_path` | Any ESP budget breach, failed rollback, or FAT32 corruption (`fsck.vfat >= 2`) |
| **Confinement & Firewall** | `nullg-gate0b-probe.sh --full --wrapper /usr/bin/nullg-confinement` **`7/7` PASS**, `inet nullg_filter` `input drop` / `forward drop`, `_opbroker` non-secret audit clean | **ANY** agent-subshell or renderer/MCP secret escape immediately re-convenes `/council` (Contrarian dissent trigger) |
| **Proof Maintenance Overhead** | **`<= 20%`** of weekly engineering hours spent maintaining Charon/Aeneas/Lean 4 (`boot-policy-core` + `net-policy-core`) | Exceeding 20%/week triggers Sunk-Cost Cap: freeze Lean surface permanently at v0.1 |

---

## 2. Daily Telemetry Helper

Run the strictly read-only snapshot collector on `j516s` each day to populate a row below:

```bash
bash scripts/burnin_snapshot.sh
```

---

## 3. 14-Day Daily-Driver Log (`2026-12-07` → `2026-12-20`)

| Day | Date | Kernel / Mesa | Boot & ESP (`free%`, slots) | `s2idle` Cycles / GPU Faults | `zram` Peak / OOM Kills | `nullg-bootctl` / `nullg-update` Txns | Gate 0B Confinement & `_opbroker` | Proof Overhead % | Notes / Issues |
| :---: | :---: | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **01** | `2026-12-07` | `linux-aurora 7.3.0-1-56` / `mesa-aurora 26.3` | `normal-rw`, `42%` free post-handoff (`226.6 MiB`) → **`31%` free (`166.4 MiB`, 2 slots)** after `gen-0002` live boot & auto-confirm + `nullg-login` cold reboot, `State Well-Formed: true`, `m1n1/boot.bin.old` OK, `0` `dtb_path` | `5 / 0` | `8.6G` (`zstd`, `0B` used) / `0` | Gate 0C rollback + `nullg-esp-handoff` + live `nullg-update --skip-pacman` (`snapper #39`) + **cold reboot `gen-0002` auto-confirm** + **live HTTPS `[nullg]` feed published (`https://mischa-thisness.github.io/nullg/testing/aarch64/`, runs `47996935381` & `48007471550`) → `pacman -Syy` & signed HTTPS `nullg/nullg-base` + `nullg/nullg-login 0.1.0-4` reinstalls (`[full]`, `5/5` parity)** + **cold reboot into `nullg-login 0.1.0-4` greeter (`tty1`) → `niri-session` (`oom_score_adj=-900`) → `pam_oo7.so` (`oo7-daemon`)** | `7/7` Gate 0B (`--sandbox-only`, `254 ms`) + Landlock ABI v11 abstract Unix socket `EPERM` + Stage 2 seccomp (`4.39 ms` p50) + live post-reboot socket-activated `/usr/bin/nullg-op-read --check` (`28 B`) + live `ext_session_lock_v1` lock/unlock (`oom_score_adj=-900`, `unix_chkpwd`) | `0%` *(Step 4.5–4.6)* / `~12%` *(Week 1)* | All 5 packages live (`nullg-bootctl 0.1.0-3`, `nullg-login 0.1.0-4`, `nullg-{opbroker,confinement} 0.1.0-2`, `nullg-base 0.1.0-1`); live HTTPS `[nullg]` testing feed verified on `j516s`; `nullg-login` greeter + `ext_session_lock_v1` cutover verified across cold reboot (`Antigravity` live on native Wayland, `0` failed units, `0` GPU faults, `0` OOM kills); Track 3 principal posture: retain local bring-up sudoers (untracked) & PQ TB4 SSH during burn-in |
| **02** | `2026-12-08` | `linux-aurora 7.3.0-1-56` / `mesa-aurora 26.3` | `normal-rw`, **`30%` free (`164.2 MiB`, 2 slots: `gen-0003` + `gen-0004`)** after `gen-0004` live boot & auto-confirm (auto-GC'd `gen-0001`/`gen-0002`), `State Well-Formed: true`, `m1n1/boot.bin.old` OK, `0` `dtb_path`, **`0` failed units** | `0 / 0` | `8.6G` (`zstd`, `0B` used) / `0` | Live `nullg-update --skip-pacman` (`snapper #74` → `#79`) staging **`gen-0003`** & **`gen-0004`** + **3 hands-off cold reboots** (`gen-0004` auto-confirmed; pure-Rust `nullg-initrd-unlock` `1.90 s` direct `AF_UNIX SOCK_DGRAM` LUKS2 unlock → zero-shell `nullg-login 0.1.0-6` `--auto-single-user` + direct `SYS_keyctl` `clear-cryptkey` → `niri` `3456x2234@120Hz` + unlocked `oo7-daemon` + `Key has been revoked` in `55.60 s` total) | `7/7` Gate 0B (`--sandbox-only`) + live `ext_session_lock_v1` round-trip (`oom_score_adj=-900`, `locked_grim_blocked=true`, `Result=success`) + `nullg-opbroker.socket` active (`28 B` probe PASS) + `ZERO` initrd listeners post switch-root | `~14%` *(Step 4.7 3rd Lean core)* | Shipped 3rd Lean 4 verified policy core (`crates/auth-policy-core` → `7/7` `leanchecker`, `1,134` decls, `369` theorems, `0 sorryAx`, `25/25` pins), eliminated all runtime shell scripts from auth/initrd unlock (`nullg-login 0.1.0-6` + pure-Rust `nullg-initrd-unlock`, `73/73` native `aarch64` Rust tests, `0` clippy warnings, `0` failed systemd units, `0` GPU faults, `0` OOM kills) |
| **03** | `2026-12-09` | `linux-aurora 7.3.0-1-56` / `mesa-aurora 26.3` | `normal-rw`, **`41%` free (`214 MiB`, `gen-0004` confirmed)** after pruning failed `gen-0005` (`-57`); Stage 2 ESP diet pinned in `/etc/default/update-m1n1` (`t6030-j516s.dtb`, `bootchain_arch.py --check` `4,427,199 B`, `1` DTB vs `71`, `boot.bin` SHA-256 unchanged), local `IgnorePkg = linux-aurora` holding `-57`, **`0` failed units** | `3 s2idle + 2 deep (mem) / 0` (`boot object resumes 0 -> 2`, `suspend_stats/success=5`, `fail=0`) | `8.6G zstd`, **`734.0 MiB` peak swap (`DATA 710.9M` → `COMPR 13.5M` / `TOTAL 21.3M`)** / `0` OOM, `0` `oomd` | Real signed HTTPS `pacman -Syyu` + **`nullg/nullg-login 0.1.0-8` signed OTA (`5/5` parity)** + clean `Snap 79` RO recovery & `rollback` + `55.48 s` RW cold reboot + `3/3` `s2idle` lock cycles + **`2/2` real committed deep sleep (`mem`) cycles via `systemd-logind` `PrepareForSleep` → Lean-verified `nullg-sleep-guard.service` auto-locking `nullg-lock.service` (`oom_score_adj=-900`) BEFORE suspend → wake LOCKED → inhibitor auto-rearmed → clean unlock** + `loginctl lock-sessions` (`Session::Lock`) PASS | `7/7` Gate 0B (`--sandbox-only`) + `nullg-op-read --check` (`28 B` PASS & unallowlisted ref `ERR denied_allowlist`) + `nullg-apply-firewall --check-only` (`536 B`) + `oo7-daemon` & `Antigravity` alive across deep sleeps & 18 GB stress | `~16%` *(Week 1 cum. `<= 20%` cap)* | Completed Step 4.8 zero-shell sweep (`crates/nullg-firewall`, `nullg-bootctl {sync-efi,esp-handoff}`, `zstd -19 -T0` initramfs, cross-kernel RO Rollback `default_entry: 2`, `HDMI-A-1` `niri` stanza) **and Step 4.9 Lean-4-verified pure-Rust `nullg-login sleep-guard` (`0.1.0-8`, `7/7` `leanchecker`, `1,248` decls, `424` theorems, `0 sorryAx`, `26/26` pins, `33/33` `nullg-verify`)** + live 18 GB `zram0`/Wayland/`cargo` stress (`Antigravity` + `Alacritty`, `13.7 GiB` pressure) + full hardware/Touch ID audit (speakers `0.70` safe kernel-limit-default, 3-mic DSP `pw-record` `48 kHz` `rms=72.2`, `apple-isp` FaceTime HD `/dev/video0` + 9 Apple V4L2 media nodes, Wi-Fi 6 `544.4 MBit/s`, BT `hci0` ON, `apple_sep` + `fprintd` `/net/reactivated/Fprint/Device/0` ready for `sudo`, `/etc/pam.d/greetd` password-only) |
| **04** | `2026-12-10` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **05** | `2026-12-11` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **06** | `2026-12-12` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **07** | `2026-12-13` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | *Week 1 proof overhead rollup* |
| **08** | `2026-12-14` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **09** | `2026-12-15` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **10** | `2026-12-16` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **11** | `2026-12-17` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **12** | `2026-12-18` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **13** | `2026-12-19` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **14** | `2026-12-20` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | **Mandatory Council Revisit (`CNL-20261207-A518`)** |

---

## 4. Mandatory `2026-12-20` Council Revisit Exit Checklist

- [ ] 14/14 consecutive daily-driver days logged on physical `j516s` with zero catastrophic regressions
- [ ] Total `s2idle` / deep-sleep AGX3/Borealis/DRM/DCP/DART GPU fault count = `0`
- [ ] At least 2 real `nullg-update` / `nullg-bootctl` transactions completed with `>= 30%` free ESP and clean confirmation/rollback
- [ ] `0` compositor/greeter OOM kills under 18 GB unified RAM workload (`Antigravity` + `Chromium` + `rustc` + `lake`)
- [ ] `0` agent-subshell or renderer/MCP confinement escapes across the full 14-day window
- [ ] Weekly Charon/Aeneas/Lean 4 proof-maintenance overhead `<= 20%` across both weeks
- [ ] Decision recorded for optional Phase 1 (`nullg-wm`, 3-week parity cap), Phase 2 (`nullg-uki-boot`), and public `[nullg]` stable promotion
