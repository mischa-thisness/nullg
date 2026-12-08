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
| **01** | `2026-12-07` | `linux-aurora 7.3.0-1-56` / `mesa-aurora 26.3` | `normal-rw`, `31%` free (`166.4 MiB`), `State Well-Formed: true`, `m1n1/boot.bin.old` OK, `0` `dtb_path` | `5 / 0` | `8.6G` (`zstd`, `0B` used) / `0` | Gate 0C rollback + live `nullg-bootctl status` (`52.2 ms`, `1,155 MB/s`) | `7/7` Gate 0B + `22/22` live red-team PASS; `_opbroker` `0.089 ms` p50 deny | `~12%` | All 5 Step 4 `aarch64` packages installed live on `j516s`; `0` public sockets (`LLMNR=no`/`mDNS=no`); `120Hz` `niri` + `oo7-daemon` active; note `aurora-limine-update` hook rewrites `limine.conf` on `mkinitcpio` rebuilds unless `nullg-bootctl` manages ESP |
| **02** | `2026-12-08` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
| **03** | `2026-12-09` | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | _pending_ | |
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
