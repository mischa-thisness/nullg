# NullG v3.2 — Unified Gate 0A–0C Execution Plan

> **Governing Verdict:** Executive Council Decision Record [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, 6/7 consensus, `hybrid` door, mandatory revisit `2026-12-20`).  
> **Hard Entry Rule:** **Zero** custom `nullg-wm`, `nullg-uki-boot`, Rust crates (`nullg-core`), or Lean 4 proof code is written until **Gates 0A, 0B, and 0C** pass on physical `Mac15,7` (`j516s`, 16" MacBook Pro M3 Pro `T6030`, `G15S` GPU, 18 GB unified RAM).  
> **Physical Partitioning Hard Gate:** Do **not** shrink APFS or run `Aurora Installer.app` until every pre-flight blocker (verified external backup, installer DMG check, FileVault recovery readiness, and explicit operator approval) is cleared.

---

## 1. End-to-End Gate Sequence & Track Topology

```mermaid
flowchart LR
    PRE["Hard Gate 0: Pre-Flight\n(Backup + APFS Check +\nOperator Approval)"]
    G0A["Gate 0A (Days 1-2)\nPhysical j516s Positive Control\nLimine + niri + 16K Antigravity"]
    APPA["Appendix A (Opt-In Dev)\nTB4/USB4 PQ SSH\nmlkem768x25519-sha256"]
    G0B["Gate 0B (Days 3-4)\nAdversarial Confinement\n0 NOPASSWD + _opbroker + bwrap"]
    G0C["Gate 0C (Days 4-5)\nLUKS2 + btrfs-overlayfs\nBroken-Gen Auto-Rollback"]
    P0["Authorized Phase 0\nnullg-core (2 Lean 4 Cores)\n& v0.1 Signed Feed"]

    PRE -->|"Explicit Go-Ahead"| G0A
    APPA -.->|"Optional OOB Capture\n(Torn Down Post-Gate 0)"| G0A
    APPA -.->|"Optional OOB Capture"| G0B
    APPA -.->|"Optional OOB Capture"| G0C
    G0A -->|"48h Pass (Else ABORT)"| G0B
    G0B -->|"0 Escapes (Else BLOCK Release)"| G0C
    G0C -->|"Auto-Rollback Pass +\nFrozen Manifest"| P0
```

---

## 2. Track Index & Verified Artifact Inventory

All Gate 0A–0C preparation artifacts are purely declarative configs, shell harnesses, `mkinitcpio` hooks, and runbooks (zero custom Rust/Lean code; zero hardcoded private IPs, personal hostnames, or credentials):

| Track | Primary Runbook | Executable Harnesses & Templates | Owner (`CNL-20261207-A518`) |
| :--- | :--- | :--- | :---: |
| **Gate 0A — Physical `j516s` Positive Control** | [`GATE_0A_RUNBOOK.md`](GATE_0A_RUNBOOK.md) | [`nullg-gate0a-smoke.sh`](../../gates/gate-0a/nullg-gate0a-smoke.sh), [`niri-gate0a.kdl`](../../gates/gate-0a/niri-gate0a.kdl), [`zram-generator.conf`](../../gates/gate-0a/zram-generator.conf), [`niri-oomd.conf`](../../gates/gate-0a/niri-oomd.conf) | `auditor` / `scientific` |
| **Appendix A — Opt-In TB4/USB4 PQ Diagnostics** | [`APPENDIX_A_TB4_DIAG.md`](APPENDIX_A_TB4_DIAG.md) | [`render-tb4-diag.sh`](../../gates/tb4-diag/render-tb4-diag.sh), [`teardown-tb4-diag.sh`](../../gates/tb4-diag/teardown-tb4-diag.sh), [`templates/`](../../gates/tb4-diag/templates/) (`10-nullg-tb4.network.tmpl`, `90-nullg-diag-tb4.conf.tmpl`, `nullg-diag-tb4.service.tmpl`, `20-diag-tb4.nft.tmpl`) | Dev bring-up only *(never in v0.1)* |
| **Gate 0B — Adversarial Confinement Proof** | [`GATE_0B_CONFINEMENT.md`](GATE_0B_CONFINEMENT.md) | [`nullg-agent-shell.sh`](../../gates/gate-0b/nullg-agent-shell.sh), [`nullg-gate0b-probe.sh`](../../gates/gate-0b/nullg-gate0b-probe.sh), [`templates/`](../../gates/gate-0b/templates/) (`10-nullg-sudoers.conf`, `nullg-opbroker.socket`, `nullg-opbroker.service`) | `security` |
| **Gate 0C — LUKS2 + `btrfs-overlayfs` Rollback** | [`GATE_0C_ROLLBACK.md`](GATE_0C_ROLLBACK.md) | [`nullg-gate0c-verify.sh`](../../gates/gate-0c/nullg-gate0c-verify.sh), [`mkinitcpio/`](../../gates/gate-0c/mkinitcpio/) (`95-nullg-overlayfs.conf`, `install/btrfs-overlayfs`, `systemd/nullg-btrfs-overlayfs{,.service}`, `hooks/btrfs-overlayfs`) | `operator` |

---

## 3. Critical Primary-Source Findings Synthesized Across All 3 Tracks (`2026-12-07`)

Independent upstream verification across `aurora-silicon/*` exposed six operational realities that directly govern Gate 0 execution:

1. **Factory `arch-minimal` Boots GRUB First, Then Migrates Safely to Limine:**
   - `apple,j516s` is `status: "enabled"` in Schema-5 `arch-minimal` **Testing (`Nightly`)** (`layout_kind: alarm-btrfs-v1`, `512 MiB` ESP + `1 GiB` `/boot` + LUKS2 Btrfs root; `edge-alpha` has `models: []`).
   - Post-install, switch cleanly from GRUB to Aurora Limine via `sudo pacman -S --needed limine && sudo aurora-limine-migrate` (one-shot `BootNext` in `ESP/ubootefi.var` + `aurora-limine-confirm.service`, keeping GRUB at `EFI/grub/grubaa64.efi` with `--undo` support).
   - `T6030` (`j516s`) is **non-CTXR** (`bootchain.py:ctxr_board()`), so Limine uses `protocol: linux` (`Image` + `initramfs.img`, **zero `dtb_path`**).
2. **`aurora-installer` Safety Release Check:**
   - Signed release `v0.1.0-alpha.27` (`2026-11-30`) trails `main` by 224 commits that landed critical APFS `-69606` resize classification/stall fixes (`#367`/`#353`/`#289`), multi-device Btrfs safety (`#368`), and Recovery `bputil` failure fallback (`#370`). Prefer `v0.1.0-alpha.28`+ if cut before install.
3. **`alarm-aurora` Uses `systemd` Initramfs Hooks + `CONFIG_OVERLAY_FS=m`:**
   - Upstream `packages/aurora-boot/90-aurora.conf` uses `HOOKS=(base systemd ... sd-encrypt aurora-root filesystems fsck)`, so a classic Arch busybox `run_latehook` is **never executed** under Aurora.
   - Gate 0C ships a **systemd-native** `nullg-btrfs-overlayfs.service` (`After=sysroot.mount`, `Before=initrd-root-fs.target initrd-parse-etc.service shutdown.target`) whose `install/btrfs-overlayfs` unconditionally packs `overlay.ko` (`add_module overlay`) and self-contained binaries (`btrfs`, `findmnt`, `awk`, `mv`, `tail`, `rmdir`, etc.).
   - Upstream `aurora-initrd-root` strictly asserts `root_subvolume=root` (only `root` and `home` exist — **never** rename to `@`). Gate 0C creates a sibling top-level `snapshots` subvolume mounted at `/.snapshots` (`subvol=snapshots/<N>/snapshot`).
4. **Hybrid Rollback Confirmation & Upstream `99-aurora-limine.hook` Coordination:**
   - Because `uboot-aurora` returns `EFI_UNSUPPORTED` on runtime `efivarfs` writes, Gate 0C pairs **atomic `/boot/efi/limine.conf` rename** (`default_entry` pinned to `G_confirmed`) with upstream **`aurora-limine-oneshot`** (`/usr/lib/aurora/aurora-ubootvar`, editing `LoaderEntryOneShot` in `ESP/ubootefi.var` with CRC32 + `fsck.vfat -a`) for zero-touch automatic rollback on early kernel panic.
   - Once Gate 0C manages multi-slot generations under `ESP/NullG/gen-<id>/`, gate/mask upstream `99-aurora-limine.hook` so `aurora-limine-update` does not overwrite `ESP/limine.conf` with a single slot.
5. **TB4/USB4 P2P MTU Interop & Pre-Kernel Rescue Realism (Appendix A):**
   - Windows `usb4p2pnetadapter.sys` defaults to `MTU=62000`, whereas Linux `thunderbolt-net` defaults to `MTU=1500` (`max_mtu=65522`). Align both sides (e.g., pass `--mtu 62000` to `render-tb4-diag.sh` or set Windows adapter to `1500`) to prevent ML-KEM-768 KEX stalls.
   - `AsahiLinux/macvdmtool` / `tuxvdmtool` require a **second Apple Silicon Mac** (or external Apple-VDM USB-PD dongle). From an x86 companion host, Layer-0 pre-kernel rescue uses the local Limine framebuffer menu and macOS Startup Options / RecoveryOS (hold power button at boot), with a USB-C 2.5GbE adapter (`CONFIG_USB_RTL8152=m`) as Layer-2 P2P fallback.
6. **`j516s` Hardware & App Packaging Nuances:**
   - Internal `eDP-1` `3456x2234@120Hz` `scale=2`, AGX3 GLES + Borealis Vulkan 1.4, `s2idle`, Wi-Fi 6E, BT, `speakerguardd-v2`, NVMe, and USB4 PCIe tunneling are validated upstream. External USB-C/HDMI displays remain disabled (`aura#636`) and internal HDR PQ is suppressed (`linux#4334`).
   - Official `Antigravity v2.38.0` (`linux-arm/Antigravity.tar.gz`) omits `MimeType=x-scheme-handler/antigravity;` and Wayland flags in its stock `.desktop` file; `GATE_0A_RUNBOOK.md` installs the fixed `.desktop` entry and verifies the exact `b2sum`.

---

## 4. Phased Execution Checklist

### Hard Gate 0 — Pre-Partitioning Prerequisites (macOS Host)
- [ ] **Complete & verify an external backup** (`tmutil destinationinfo` + `tmutil latestbackup` green — **hard blocker**).
- [ ] Confirm `0` APFS local snapshots (`tmutil listlocalsnapshots /`), ample APFS free space (`>= 160 GB` free for recommended `120 GB` allocation; `>= 100 GB` for `64 GB` smoke floor), and FileVault recovery key / macOS admin password availability.
- [ ] Check whether `aurora-silicon/aurora-installer` has published a signed DMG newer than `v0.1.0-alpha.27` bundling post-`alpha.27` APFS/Recovery fixes.
- [ ] **Obtain explicit operator approval before shrinking APFS or launching `Aurora Installer.app`.**

### Phase 1 — Gate 0A: 48-Hour Physical `j516s` Positive Control (Days 1–2)
1. Install Aurora ALARM Minimal (`arch-minimal`, Nightly/`testing`, `120 GB` recommended allocation) via `Aurora Installer.app`, complete Recovery `bputil` enrollment, set permanent LUKS2 passphrase in `aurora-firstboot`, and run `sudo pacman -Syu`.
2. Migrate cleanly to Aurora Limine (`sudo pacman -S --needed limine && sudo aurora-limine-migrate`, reboot, confirm `status: switched` and zero `dtb_path`).
3. *(Optional)* Stand up Appendix A PQ diagnostic SSH (`gates/tb4-diag/render-tb4-diag.sh --mtu <aligned> --validate`) with an ephemeral Ed25519 keypair, verify `kex: algorithm: mlkem768x25519-sha256` and Wi-Fi/LAN drop negative control.
4. Install minimal Gate 0A stack (`greetd`, stock `niri`, `oo7`, `zram-generator`, `systemd-oomd`, `alacritty`, ALARM `chromium`, `Antigravity v2.38.0` native 16K + fixed `.desktop`, `agy`, headless `op`), mask `systemd-backlight@backlight:apple-panel-bl.service`, and verify `speakerguardd` active.
5. Run [`gates/gate-0a/nullg-gate0a-smoke.sh`](../../gates/gate-0a/nullg-gate0a-smoke.sh) (standard checks, `--secret-test-write` → OAuth → reboot → `--secret-test-verify`, `--capture-wayland`, and `sudo -E ... --run-s2idle --s2idle-cycles 5`).
6. **Exit / Kill Switch:** All 9 Gate 0A criteria PASS (`0` GPU faults, `0` XWayland, `0` `--no-sandbox`, `0` `userpages 4k`). If Gate 0A fails after 48h triage, **ABORT** and reclaim space via `Aurora Installer.app → Erase Linux…`.

### Phase 2 — Gate 0B: Adversarial Confinement Proof (Days 3–4)
1. Deploy `gates/gate-0b/templates/10-nullg-sudoers.conf` (`0440`, `visudo -cf`), audit/remove any `NOPASSWD` rules, verify `paru`/`yay` absent, provision `_opbroker` (`0700`/`0600` `/etc/nullg-opbroker/service-token` + systemd units), and install `nullg-agent-shell.sh` + `nullg-gate0b-probe.sh`.
2. Wire Antigravity's integrated/agent terminal profile to `/usr/local/bin/nullg-agent-shell.sh --workspace "${workspaceFolder}" -- /usr/bin/bash` (preserving DNS via read-only `systemd-resolved` `resolv.conf` target while keeping `/run`, `oo7-daemon`, `NIRI_SOCKET`, `_opbroker`, Chromium, `/boot/efi`, and `/.snapshots` erased/masked).
3. Run `nullg-gate0b-probe.sh --full` AND run `nullg-gate0b-probe.sh --in-sandbox` **inside Antigravity's agent terminal**. Confirm `0` escapes while GUI OAuth, `oo7-daemon`, `git`, and workspace builds continue working cleanly.
4. **Exit / Kill Switch:** Every probe `G0B-01`..`G0B-12` passes fail-closed. If kernel flags are absent or confinement irreconcilably breaks core IDE workflows, **BLOCK public release**.

### Phase 3 — Gate 0C: LUKS2 + `btrfs-overlayfs` Rollback Proof (Days 4–5)
1. Create sibling top-level Btrfs subvolume `snapshots` mounted at `/.snapshots` (preserving `subvol=root` and `/etc/aurora/image-layout`), configure Snapper, install the systemd-native `btrfs-overlayfs` hook + `95-nullg-overlayfs.conf`, run `sudo mkinitcpio -P`, and verify `overlay.ko*` + `nullg-btrfs-overlayfs.service` via `lsinitcpio`.
2. Gate/mask upstream `99-aurora-limine.hook`, stage confirmed baseline `G1` (`ESP/NullG/gen-0001/{Image,initramfs.img,manifest.json}` + RO Snapper snapshot), and pass a positive-control RO boot verified by `nullg-gate0c-verify.sh --expect-mode rollback`.
3. Execute Phase 3 destructive fault injection (`G2-broken` truncated `initramfs.img` + `panic=3` armed via `aurora-limine-oneshot`) with **hands off keyboard**, proving automatic fallback into `G1` RO snapshot via `btrfs-overlayfs` (`<= 3` ESP generations, `>= 30%` free ESP, `0` failed systemd units, lockstep kernel/modules).
4. Restore `G1` normal RW boot (`nullg-gate0c-verify.sh --expect-mode normal`) and **tear down Appendix A** completely (`sudo gates/tb4-diag/teardown-tb4-diag.sh` + destroy ephemeral Ed25519 keypair).

### Phase 4 — Post-Gate-0 Authorization
- Freeze Gate 0C's `manifest.json` + `state.json` schema and Gate 0A's `wayland-globals.json` trace.
- Only now authorize bootstrapping `mischa-thisness/nullg-core` (`boot-policy-core` + `net-policy-core` in Lean 4 behind the compilation firewall, plus stable-Rust runtime binaries) and the 14-day daily-driver burn-in ahead of the **`2026-12-20`** Council Revisit Audit.
