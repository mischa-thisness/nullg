# Gate 0C — LUKS2 + `btrfs-overlayfs` Rollback Engineering & Hardware Test Plan

> **Governing Verdict:** Executive Council [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, `operator` owner)  
> **Stage:** Gate 0C (Days 3–5, executes after Gate 0A & Gate 0B on physical `Mac15,7` / `j516s`)  
> **Hard Discipline:** Gate 0C uses **zero custom Rust crates (`nullg-bootctl`, `nullg-uki-boot`) or Lean 4 proof code (`boot-policy-core`)**. Gate 0C engineers and hardware-proves the exact initramfs overlay hook, ESP budget, confirmation mechanics, and frozen generation manifest interface before Phase 0 formalizes `boot-policy-core` in Lean 4.

---

## 1. Upstream Primary-Source Ground Truth (`2026-12-07`)

Every Gate 0C design decision below is grounded in live primary-source inspection across five Aurora Silicon repositories:

| Upstream Repository & Verified Commit | Primary File(s) Inspected | Verified Architectural Fact |
| :--- | :--- | :--- |
| `aurora-silicon/alarm-aurora` @ `edb366d24b56c263102e775d9720328e49edf14a` | `packages/aurora-boot/90-aurora.conf` | **Uses `systemd` initramfs hooks — NOT busybox `udev`!** Exact hook list: `HOOKS=(base systemd autodetect modconf keyboard sd-vconsole asahi aurora-usb4 aurora-display aurora-early-kms aurora-vendor block sd-encrypt aurora-root filesystems fsck)` with `COMPRESSION="zstd"`. |
| `aurora-silicon/alarm-aurora` @ `edb366d2` | `packages/aurora-boot/{aurora-limine-update,aurora-limine-migrate,aurora-limine-cmdline,aurora-limine-oneshot,aurora-ubootvar}` & `docs/limine-boot.md` | Uses Arch's stock `limine` package directly (no `limine-mkinitcpio-hook`, no `limine-entry-tool`). Ships `/usr/lib/aurora/aurora-ubootvar` + `/usr/bin/aurora-limine-oneshot` for CRC32-verified editing of `ESP/ubootefi.var` (`LoaderEntryOneShot` & `BootNext`). **Never emits `dtb_path`** (kernel consumes Aura/U-Boot's runtime-fixed devicetree). |
| `aurora-silicon/alarm-aurora` @ `edb366d2` & `aurora-distributions` (`arch-minimal` catalog `seq 1796559014`) | `scripts/build-image`, `installer-data-arch-minimal.json` | Default `aurora-btrfs-v1` (`alarm-btrfs-v1`) layout: **512 MiB** (`536,870,912` B) FAT32 ESP (`AURORA_EFI`), **1024 MiB** (`1,073,741,824` B) ext4 `/boot`, LUKS2 Btrfs `AURORA_ROOT` with ONLY two subvolumes: `root` (`/`) and `home` (`/home`) — **NOT `@` / `@home`**. |
| `aurora-silicon/aurora-platform` @ `3d59ce931228b83fa37771e0837bbc3f02254908` | `mkinitcpio/aurora-root`, `libexec/aurora-initrd-root`, `systemd/aurora-initrd-root.service` | `aurora-initrd-root.service` runs `Before=cryptsetup-pre.target sysroot.mount initrd-root-device.target`, unlocks LUKS2 to `/dev/mapper/root`, writes `/run/systemd/system/sysroot.mount.d/omarchy-mac-encrypt.conf` (`What=/dev/mapper/root`), and executes `systemctl daemon-reload`. Strictly asserts `root_subvolume=root` in `/etc/aurora/image-layout`. |
| `aurora-silicon/alarm-aurora` @ `edb366d2` & `aurora-silicon/linux` @ `403bd959de3818734301c445d1b524a853caa348` | `packages/linux-aurora/config`, `arch/arm64/configs/aurora_defconfig` | **`CONFIG_OVERLAY_FS=m`** (loadable module, NOT built-in `=y`!) and `CONFIG_BTRFS_FS=m` (`linux-aurora/config`). Therefore `mkinitcpio` `install/btrfs-overlayfs` **MUST** explicitly call `add_module overlay` (otherwise `autodetect` omits `overlay.ko` from the initramfs because normal RW boots do not load `overlay`!). |
| `aurora-silicon/u-boot` (`uboot-aurora 2026.07.aurora15` @ `0eb95ea8`) | `lib/efi_loader/efi_variable.c:507-508`, `configs/apple_m1_defconfig` | `CONFIG_EFI_VARIABLE_FILE_STORE=y` (`ESP/ubootefi.var`), `CONFIG_FAT_WRITE=y`, `CONFIG_FAT_RENAME=y`, but **`CONFIG_EFI_RT_VOLATILE_STORE` is disabled** -> Linux runtime `SetVariable()` via `/sys/firmware/efi/efivars` unconditionally returns `EFI_UNSUPPORTED`, while runtime `GetVariable()` reads (e.g., `LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f`) succeed. |
| `aurora-silicon/alarm-aurora` @ `edb366d2` | `packages/asahi-scripts/bootchain.py` | Stage 2 (`m1n1/boot.bin` on `j516s`; `m1n1/boot-ctxr.bin` on CTXR M4+ boards matching `t81[3-9]`/`t60[4-9]`) preserves `m1n1/boot.bin.old` via `replace_file(target.with_name(target.name + '.old'), previous)` on Stage 2 updates and supports `aura-try` (`boot.bin.next`) on Stage 1 `>= 1.0.0b4`. |

> [!IMPORTANT]
> **Critical Upstream Nuance on `j516s` (`Mac15,7`, M3 Pro `apple,t6030`) & CTXR UKIs:**  
> While `docs/limine-boot.md` prose mentions "M3 and later" for CTXR exec windows, the actual code in `aurora-limine-update:62` and `bootchain.py:ctxr_board()` matches `^apple,(t81[3-9a-f].|t8[2-9a-f]..|t60[4-9a-f].|t6[1-9a-f]..)$` (M4 `t8132` / M4 Pro+ `t6040`+). On physical `j516s` (`apple,t6030`), `ctxr_window()` returns false, so Limine boots `protocol: linux` (`Image` + `initramfs.img`, **zero `dtb_path`**) directly without a duplicate `linux.efi` UKI. On CTXR-window Macs (M4+), a UKI (`protocol: efi`, built via `objcopy` with **no `.dtb`**) is required instead of `protocol: linux`.

---

## 2. `aurora-btrfs-v1` Partitioning, Snapper Subvolume Layout & ESP Capacity Budget

### A. Preserving `aurora-btrfs-v1` (`rootflags=subvol=root`)

Upstream `aurora-platform` seals `/etc/aurora/image-layout` with `root_subvolume=root` and `/etc/fstab` with:

```text
UUID=<root_uuid>  /          btrfs  subvol=root,compress=zstd:1  0 0
UUID=<root_uuid>  /home      btrfs  subvol=home,compress=zstd:1  0 0
UUID=<boot_uuid>  /boot      ext4   defaults                     0 2
UUID=<efi_uuid>   /boot/efi  vfat   umask=0077                   0 2
```

**NEVER rename `subvol=root` to `@`.** Doing so breaks `aurora-initrd-root` (`[[ $value == root ]] || exit 1`).

To integrate Snapper cleanly alongside `subvol=root`:
1. Mount the Btrfs top-level volume (`subvolid=5`) temporarily and create a sibling top-level subvolume **`snapshots`**:
   ```bash
   sudo mount -o subvolid=5 /dev/mapper/root /mnt/btrfs-top
   sudo btrfs subvolume create /mnt/btrfs-top/snapshots
   sudo umount /mnt/btrfs-top
   ```
2. Configure Snapper for `/` (`snapper -c root create-config /`), remove the nested `root/.snapshots` subvolume created by `snapper create-config`, create an empty `/.snapshots` mountpoint, add `UUID=<root_uuid> /.snapshots btrfs subvol=snapshots,compress=zstd:1 0 0` to `/etc/fstab`, and mount `/.snapshots` (`chmod 0750 /.snapshots`).
3. Every read-only Snapper snapshot now lives cleanly at top-level Btrfs path **`subvol=snapshots/<N>/snapshot`** — outside `subvol=root`, immune to nested-subvolume deletion traps during full root restores, and mountable directly by Limine with:
   ```text
   root=UUID=<root_uuid> ro rootflags=subvol=snapshots/<N>/snapshot
   ```

### B. ESP Capacity Budget (512 MiB FAT32 ESP, `<= 3` Generations, `>= 30%` Free Headroom)

Default `aurora-installer` installs provision a **512 MiB** (`536,870,912` B) FAT32 ESP. NullG enforces a hard quota of **`<= 3` ESP generations** and **`>= 30%` free ESP space** (`>= 153.6 MiB` free on a 512 MiB ESP):

| ESP Consumer | Path on `/boot/efi` | Estimated Size (`j516s`) | Notes |
| :--- | :--- | :---: | :--- |
| Stage 2 (`aura`/`m1n1` + `u-boot` + DTBs) | `m1n1/boot.bin`, `m1n1/boot.bin.old`, `aurora/stage1*` | ~30–45 MiB | `boot.bin.old` MUST always be preserved |
| Limine + Firmware + U-Boot Vars | `EFI/BOOT/BOOTAA64.EFI`, `ubootefi.var`, `vendorfw/`, `limine.conf` | ~15–25 MiB | Fixed baseline overhead (~50–70 MiB total) |
| **Per NullG Generation (`j516s`, `protocol: linux`)** | `NullG/gen-<id>/{Image,initramfs.img,manifest.json}` | **~80–95 MiB** | Lockstep copy of `/boot/vmlinuz-*` (~40 MiB) + `/boot/initramfs-*.img` (~45 MiB) |
| **3 Generations Total (Hard Cap)** | `NullG/gen-{A,B,C}/` | **~240–285 MiB** | Leaves **~160–220 MiB free (31%–43% headroom >= 30%)** |

> [!WARNING]
> **Two Critical ESP Pitfalls Prevented by Gate 0C:**
> 1. **Interaction with Upstream `99-aurora-limine.hook`:** Upstream `aurora-limine-update` overwrites `ESP/limine.conf` with a single per-`<pkgbase>` slot under `ESP/Aurora/limine/<pkgbase>/` and prunes unknown subdirectories inside `ESP/Aurora/limine/`. Therefore NullG stores lockstep generations under **`ESP/NullG/gen-<id>/`** (never inside `ESP/Aurora/limine/`) and gates/masks `aurora-limine-update` once NullG owns `ESP/limine.conf`.
> 2. **CTXR M4+ Double-Storage Trap:** On CTXR-window Macs (M4+) that require a `linux.efi` UKI (`protocol: efi`), storing `Image` + `initramfs.img` **and** `linux.efi` doubles generation size to ~180 MiB/gen and blows the 512 MiB ESP budget at 2 generations. On CTXR Macs, each generation slot MUST store **only `linux.efi` + `manifest.json`** (no duplicate raw `Image`/`initramfs.img`).

---

## 3. `btrfs-overlayfs` Initramfs Hook Architecture (Systemd-Native)

### Why a Classic Busybox Hook Fails on Aurora ALARM

Because `alarm-aurora/packages/aurora-boot/90-aurora.conf` uses the **`systemd`** initramfs hook, `/init` inside the initramfs is `/usr/lib/systemd/systemd` — busybox `/usr/lib/initcpio/hooks/*` (`run_hook`/`run_latehook`) functions are **never executed**.

NullG's hook set under [`gates/gate-0c/mkinitcpio/`](../../gates/gate-0c/mkinitcpio/) matches upstream reality directly:

1. [`95-nullg-overlayfs.conf`](../../gates/gate-0c/mkinitcpio/95-nullg-overlayfs.conf): Drop-in `/etc/mkinitcpio.conf.d/95-nullg-overlayfs.conf` appending `HOOKS+=(btrfs-overlayfs)` cleanly after upstream `90-aurora.conf` without modifying upstream-owned config files.
2. [`install/btrfs-overlayfs`](../../gates/gate-0c/mkinitcpio/install/btrfs-overlayfs):
   - Explicitly calls **`add_module overlay`** (mandatory because `CONFIG_OVERLAY_FS=m`!) and **`add_module btrfs`**.
   - Adds required tools (`btrfs`, `findmnt`, `mount`, `umount`, `modprobe`, `awk`, `sed`, `grep`, `mkdir`, `cat`, `rm`, `bash`).
   - Checks whether `systemd` is in `HOOKS`:
     - **Primary path (Aurora default):** installs `/usr/lib/nullg/initrd/nullg-btrfs-overlayfs` + `/usr/lib/systemd/system/nullg-btrfs-overlayfs.service` + `initrd-root-fs.target.wants/nullg-btrfs-overlayfs.service`.
     - **Fallback path (custom busybox `udev` initrds only):** invokes `add_runscript` to embed [`hooks/btrfs-overlayfs`](../../gates/gate-0c/mkinitcpio/hooks/btrfs-overlayfs).
3. [`systemd/nullg-btrfs-overlayfs.service`](../../gates/gate-0c/mkinitcpio/systemd/nullg-btrfs-overlayfs.service) & [`systemd/nullg-btrfs-overlayfs`](../../gates/gate-0c/mkinitcpio/systemd/nullg-btrfs-overlayfs):
   - Ordered strictly **`Requires=sysroot.mount`**, **`After=sysroot.mount`**, **`Before=initrd-root-fs.target initrd-parse-etc.service initrd-fs.target shutdown.target`**.
   - **Normal RW Boot (`subvol=root`):** Queries `btrfs property get -ts /sysroot ro`. Sees `ro=false`, writes `mode=normal-rw` to `/run/nullg-overlayfs/state`, and exits `0` immediately without modifying `/sysroot`.
   - **Rollback RO Snapper Boot (`subvol=snapshots/<N>/snapshot`):**
     1. Detects `btrfs property get -ts /sysroot ro` == `ro=true` (or explicit `nullg.overlayfs=force`).
     2. Loads `overlay` (`modprobe overlay`).
     3. Mounts a `tmpfs` (`size=25%` default — 4.5 GiB on 18 GB `j516s`, overridable via `nullg.overlayfs.size=`) on `/run/nullg-overlayfs/rw`, creates `upper` and `work`.
     4. Stacks `overlay` directly onto `/sysroot` using upstream `systemd-volatile-root.c`'s proven VFS stacking pattern (`mount -t overlay overlay -o lowerdir=/sysroot,upperdir=/run/nullg-overlayfs/rw/upper,workdir=/run/nullg-overlayfs/rw/work /sysroot`), avoiding `MS_SHARED` `mount --move` `EINVAL` failures and keeping `sysroot.mount` active.
     5. Sanitizes **only the `/` line** in the **ephemeral tmpfs upper copy** of `/sysroot/etc/fstab` (replacing Btrfs-specific `subvol=root,compress=zstd:1` remount options on `/` so `systemd-remount-fs.service` and `systemd-fsck-root.service` succeed cleanly while `/home`, `/boot`, `/boot/efi`, and `/.snapshots` mount normally — **zero mutation to the underlying RO Snapper snapshot on disk**).
     6. Records lower Btrfs source, subvolume, and `mode=rollback-overlay` in `/run/nullg-overlayfs/state` (carried across `switch-root` in `/run`) for `nullg-gate0c-verify.sh` and desktop rollback notices.

---

## 4. Post-Boot Confirmation Architecture: `/boot/efi` Atomic Rename vs. `aurora-ubootvar`

### Why Linux Runtime `efivarfs` Cannot Be Used

On `uboot-aurora 2026.07.aurora15` (`@ 0eb95ea8`, `lib/efi_loader/efi_variable.c:507-508`), `CONFIG_EFI_RT_VOLATILE_STORE` is disabled. Any Linux userspace write to `/sys/firmware/efi/efivars` returns `EFI_UNSUPPORTED`. However:
- **Boot-Services `SetVariable` inside U-Boot & Limine DOES work** and persists to `ESP/ubootefi.var` (`CONFIG_EFI_VARIABLE_FILE_STORE=y`).
- **Linux runtime `GetVariable` reads DO work** (e.g., reading Limine's volatile `LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f` in `/sys/firmware/efi/efivars` confirms which Limine entry actually booted).

### Trade-Off Comparison

| Mechanism | How It Works | Automatic Fallback on Early Panic/Hang? | FAT32 Crash & Dirty-Bit Hygiene | Gate 0C Risk / Caveat |
| :--- | :--- | :---: | :--- | :--- |
| **A. Pure `/boot/efi` Atomic Rename** | Stage `limine.conf.new` with `default_entry` switched to `G_next`, `fsync`, `rename()` over `limine.conf`, `umount` + `fsck.vfat -a` + `mount`. | **NO** — Limine is a static config reader with no FAT32 boot-counter decrement; if `G_next` panics before userspace, reboot loops on `G_next` until a human selects entry 2 at the Limine menu. | High simplicity; relies only on FAT32 atomic rename + `fsck.vfat -a`. | Zero `ubootefi.var` dependency, but fallback is **manual**, not automatic. |
| **B. `aurora-ubootvar` (`LoaderEntryOneShot`)** | Edit `ESP/ubootefi.var` via `/usr/lib/aurora/aurora-ubootvar` (`aurora-limine-oneshot set <ID>`), preserving all other variables/padding and recomputing CRC32; stage `.new`, read back, `os.replace()`, `fsck.vfat -a`. | **YES (Zero-Touch)** — Limine reads `LoaderEntryOneShot` from `ubootefi.var`, **clears it via U-Boot Boot Services before launching the kernel**, and boots `G_next` once. Any panic/watchdog/power reset automatically boots `default_entry` (`G_confirmed`)! | CRC32-verified + atomic `.new` rename + `fsck.vfat -a`. | Proven by Aurora on `J413` (`docs/limine-boot.md`); **must be empirically proven on physical `j516s` in Gate 0C** (confirming `ubootefi.var` persists the Boot-Services clear across a hard reset!). |
| **C. Hybrid (Gate 0C Target Standard)** | **Keep `default_entry` in `ESP/limine.conf` pinned to `G_confirmed`** (staged via atomic `rename()`). Arm `G_next` strictly as a one-shot trial via `aurora-limine-oneshot set <G_next_id>`. **Only after post-boot verification succeeds** (confirming `LoaderEntrySelected`, lockstep kernel/modules, and healthy services), atomically `rename()` `limine.conf.new -> limine.conf` promoting `G_next` to `default_entry: 1`! | **YES (Zero-Touch)**, with **manual Limine menu entry 2** as secondary fallback if `ubootefi.var` ever misbehaves. | Atomic `rename()` for every file + `fsync` + `umount` / `fsck.vfat -a` / `mount`. | Best of both worlds; cleanly models the exact state machine Phase 0 `boot-policy-core` proves in Lean 4! |

### Frozen Generation Manifest Contract (`ESP/NullG/gen-<id>/manifest.json` — v1)

This JSON schema is the exact hardware-verified boundary that Phase 0 `boot-policy-core` (Lean 4) and `nullg-bootctl` (stable Rust) will consume once Gate 0C passes:

```json
{
  "schema_version": 1,
  "generation_id": 1,
  "state": "confirmed",
  "pkgbase": "linux-aurora",
  "kernel_release": "7.3.0-aurora1-37-ARCH",
  "protocol": "linux",
  "esp_image_path": "/NullG/gen-0001/Image",
  "esp_image_sha256": "<64-hex-sha256>",
  "esp_initramfs_path": "/NullG/gen-0001/initramfs.img",
  "esp_initramfs_sha256": "<64-hex-sha256>",
  "esp_uki_path": null,
  "esp_uki_sha256": null,
  "root_uuid": "<btrfs-root-uuid>",
  "root_subvol": "snapshots/1/snapshot",
  "root_ro": true,
  "snapper_id": 1,
  "limine_entry_title": "NullG Gen 0001 (confirmed, RO snapshot #1)",
  "limine_entry_id": "NullG-Gen-0001--confirmed--RO-snapshot-#1-",
  "created_at_utc": "2026-12-07T00:00:00Z",
  "confirmed_at_utc": "2026-12-07T00:05:00Z"
}
```

And top-level ESP coordinator state at `ESP/NullG/state.json`:

```json
{
  "schema_version": 1,
  "active_confirmed_generation": 1,
  "pending_trial_generation": null,
  "confirmation_backend": "hybrid-ubootvar-atomic-rename",
  "max_generations": 3,
  "min_esp_free_percent": 30
}
```

---

## 5. Step-by-Step Destructive Fault-Injection Test Protocol on Physical `j516s`

> [!CAUTION]
> **Prerequisites Before Running Gate 0C Fault Injection:**
> 1. Gate 0A (48h `j516s` positive control) and Gate 0B (adversarial confinement) have PASSED.
> 2. Limine is active (`aurora-limine-migrate --status` prints `native` or `switched`), `/boot/efi/ubootefi.var` exists, and `m1n1/boot.bin` (+ `boot.bin.old` if Stage 2 has updated) is intact.
> 3. Keep an external macOS/rescue path (macOS Recovery / `macvdmtool` / live USB) documented from Gate 0A before staging intentionally broken boot artifacts.

### Phase 1 — Install `btrfs-overlayfs` Hook & Verify Initramfs Packing

```bash
# 1. Install systemd-native btrfs-overlayfs mkinitcpio hook and helper
sudo install -Dm0755 gates/gate-0c/mkinitcpio/systemd/nullg-btrfs-overlayfs \
  /usr/lib/nullg/initrd/nullg-btrfs-overlayfs
sudo install -Dm0644 gates/gate-0c/mkinitcpio/systemd/nullg-btrfs-overlayfs.service \
  /usr/lib/nullg/initrd/nullg-btrfs-overlayfs.service
sudo install -Dm0644 gates/gate-0c/mkinitcpio/install/btrfs-overlayfs \
  /usr/lib/initcpio/install/btrfs-overlayfs
sudo install -Dm0644 gates/gate-0c/mkinitcpio/hooks/btrfs-overlayfs \
  /usr/lib/initcpio/hooks/btrfs-overlayfs
sudo install -Dm0644 gates/gate-0c/mkinitcpio/95-nullg-overlayfs.conf \
  /etc/mkinitcpio.conf.d/95-nullg-overlayfs.conf

# 2. Rebuild initramfs and verify BOTH overlay.ko* and nullg-btrfs-overlayfs.service are packed
sudo mkinitcpio -P
lsinitcpio /boot/initramfs-linux-aurora.img | grep -E 'overlay\.ko|nullg-btrfs-overlayfs'
```

### Phase 2 — Establish Confirmed Baseline Generation `G1` (Lockstep Kernel + Initramfs + RO Snapper Snapshot)

```bash
# 1. Create a read-only Snapper baseline snapshot (records e.g. SNAP_ID=1)
SNAP_ID=$(sudo snapper -c root create --type single --read-only --print-number --description "nullg-gate0c-baseline-g1")
sudo btrfs property get -ts "/.snapshots/${SNAP_ID}/snapshot" ro   # MUST print: ro=true

# 2. Stage lockstep G1 kernel + initramfs on ESP under /boot/efi/NullG/gen-0001/
sudo install -d -m0755 /boot/efi/NullG/gen-0001
sudo install -m0644 /boot/vmlinuz-linux-aurora /boot/efi/NullG/gen-0001/Image
sudo install -m0644 /boot/initramfs-linux-aurora.img /boot/efi/NullG/gen-0001/initramfs.img

# 3. Record manifest.json (with real sha256sum, uname -r, root UUID, and SNAP_ID) and write ESP/limine.conf
#    with ZERO dtb_path directives, setting:
#      Entry 1 (default_entry: 1): NullG Gen 0001 (RW root, subvol=root)
#      Entry 2:                    NullG Gen 0001 RO Rollback (ro rootflags=subvol=snapshots/${SNAP_ID}/snapshot)
#    Sync + unmount + fsck.vfat -a + remount /boot/efi.

# 4. Positive-control test of RO snapshot boot BEFORE fault injection:
sudo aurora-limine-oneshot set "NullG-Gen-0001-RO-Rollback"
sudo sync
# Clear FAT dirty bit before rebooting:
ESP_DEV=$(findmnt -no SOURCE /boot/efi)
sudo umount /boot/efi && sudo fsck.vfat -a "$ESP_DEV" && sudo mount /boot/efi
sudo reboot
```

After reboot into `G1` RO Rollback:
- Verify desktop (`greetd` + `niri` + `Antigravity`) boots cleanly.
- Run:
  ```bash
  sudo gates/gate-0c/nullg-gate0c-verify.sh --expect-mode rollback --json-out ./gate0c-phase2-ro.json
  ```
- Confirm `/` is `overlay` over `ro=true` `snapshots/${SNAP_ID}/snapshot`, `uname -r` matches `/usr/lib/modules/$(uname -r)`, `systemctl --failed` shows **0** failed units (confirming `systemd-remount-fs.service` passed cleanly!), and writes to `/etc/nullg-ephemeral-test` do NOT appear in `/.snapshots/${SNAP_ID}/snapshot/etc/`.

### Phase 3 — Destructive Fault Injection (`G2-broken`) & Automatic Fallback Proof

1. Reboot back to normal RW `subvol=root` (or stage directly from the running system).
2. Configure `ESP/limine.conf` with:
   - **`default_entry: 1`** -> **`NullG Gen 0001 RO Rollback`** (`Image` + `initramfs.img` from `gen-0001`, `ro rootflags=subvol=snapshots/${SNAP_ID}/snapshot`, **NO `dtb_path`**).
   - **Entry 2** -> **`NullG Gen 0002 Broken Trial`** pointing to `ESP/NullG/gen-0002/Image` (valid kernel copy) + an **intentionally broken `ESP/NullG/gen-0002/initramfs.img`** (truncated 4 KiB corrupt CPIO payload) and `panic=3` appended to `cmdline` (forces deterministic automatic reboot 3 seconds after kernel initramfs panic!).
   - **Entry 3** -> **`NullG Gen 0001 Normal RW`** (`rw rootflags=subvol=root`, for post-test restoration).
   - Verify ESP headroom BEFORE arming (`<= 3` generations, `>= 30%` free).
3. Arm the broken generation strictly as a one-shot trial via `aurora-ubootvar`:
   ```bash
   sudo aurora-limine-oneshot set "NullG-Gen-0002-Broken-Trial"
   sudo aurora-limine-oneshot get   # MUST print: NullG-Gen-0002-Broken-Trial
   ESP_DEV=$(findmnt -no SOURCE /boot/efi)
   sudo umount /boot/efi && sudo fsck.vfat -a "$ESP_DEV" && sudo mount /boot/efi
   sudo reboot
   ```
4. **Observe automatic fault + automatic fallback (HANDS OFF KEYBOARD):**
   - Boot 1: Limine reads `LoaderEntryOneShot`, clears it in `ubootefi.var` via U-Boot Boot Services, boots `NullG Gen 0002 Broken Trial`, hits `VFS: Unable to mount root fs` / corrupt initramfs kernel panic, and automatically reboots after 3 seconds (`panic=3`, or via `apple_wdt` / manual power cycle if panic halts).
   - Boot 2 (zero keypresses!): Because `LoaderEntryOneShot` was already cleared, Limine automatically boots **`default_entry: 1` (`NullG Gen 0001 RO Rollback`)**!
   - `aurora-initrd-root.service` unlocks LUKS2 (`/dev/mapper/root`), `sysroot.mount` mounts RO Snapper snapshot `#${SNAP_ID}`, `nullg-btrfs-overlayfs.service` overlays tmpfs onto `/sysroot`, and `j516s` boots cleanly into the `niri` desktop with matching `linux-aurora` kernel & modules!
5. **Run Automated Gate 0C Verifier in the Rolled-Back Session:**
   ```bash
   sudo gates/gate-0c/nullg-gate0c-verify.sh \
     --expect-mode rollback \
     --json-out ./gate0c-fault-injection-report.json \
     --md-out ./gate0c-fault-injection-report.md
   ```

### Phase 4 — Clean Restoration & Normal Boot Verification

1. Inspect `gate0c-fault-injection-report.md` (must exit `0`, all mandatory checks `PASS`, `LoaderEntryOneShot` empty, ESP generations `<= 3`, ESP free `>= 30%`).
2. Prune `ESP/NullG/gen-0002`, restore `default_entry` in `ESP/limine.conf` to `NullG Gen 0001 Normal RW` (keeping `NullG Gen 0001 RO Rollback` as Entry 2), clear FAT dirty bit (`fsck.vfat -a`), reboot, and confirm normal RW operation:
   ```bash
   sudo gates/gate-0c/nullg-gate0c-verify.sh \
     --expect-mode normal \
     --json-out ./gate0c-normal-restored-report.json
   ```

---

## 6. Gate 0C Pass/Fail Exit Matrix

| Check ID | Requirement | Pass Criterion |
| :--- | :--- | :--- |
| **`G0C-01`** | Normal RW `aurora-btrfs-v1` integrity | `/` is `btrfs`, `rw`, `subvol=/root` (`subvol=root`); `/etc/aurora/image-layout` asserts `root_subvolume=root` |
| **`G0C-02`** | Initramfs hook & module packing | `95-nullg-overlayfs.conf` enabled; `lsinitcpio` confirms `overlay.ko*` and `nullg-btrfs-overlayfs.service` are inside `/boot/initramfs-linux-aurora.img` |
| **`G0C-03`** | Automatic broken-generation fallback | Armed `G2-broken` fails & reboots; next boot lands automatically in confirmed RO Snapper snapshot via `btrfs-overlayfs` with **zero keyboard intervention** |
| **`G0C-04`** | Rollback root overlay & snapshot immutability | `/` is `overlay` over `ro=true` snapshot; `/run/nullg-overlayfs/state` confirms `mode=rollback-overlay`; underlying snapshot remains `ro=true` and untouched; `systemd-remount-fs.service` succeeds (`0` failed units) |
| **`G0C-05`** | Kernel/modules lockstep & Limine hygiene | `/usr/lib/modules/$(uname -r)` exists and matches booted generation; `ESP/limine.conf` contains **zero `dtb_path`** lines |
| **`G0C-06`** | ESP quota & Stage 2 backup | Active ESP generations `<= 3`; ESP free space `>= 30%`; `m1n1/boot.bin` (+ `boot.bin.old` post-Stage-2-update) preserved; `fsck.vfat -n` read-only check clean |
| **`G0C-07`** | Post-boot confirmation & `aurora-ubootvar` | `ESP/ubootefi.var` parses cleanly with valid CRC32; `LoaderEntryOneShot` is empty post-boot; `LoaderEntrySelected` confirms Limine boot |
| **`G0C-08`** | Interface freeze for Phase 0 Lean 4 | `manifest.json` + `state.json` schemas locked and ready for Phase 0 `boot-policy-core` extraction |
