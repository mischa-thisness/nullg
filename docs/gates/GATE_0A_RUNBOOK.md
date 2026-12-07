# NullG v3.2 — Gate 0A Physical `j516s` Bring-Up Runbook

> **Governance:** Executive Council Decision Record [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, owner: `auditor`).  
> **Hard Discipline:** Zero custom `nullg-wm`, `nullg-uki-boot`, Rust crate, or Lean 4 proof code is written until Gate 0A passes in full on physical `Mac15,7` (`j516s`).  
> **Kill Switch (48h Runtime/GPU Viability · Owner: `scientific`):** If Gate 0A fails under stock `niri` + native 16K pages (unfixable AGX3/Borealis GPU faults, broken `antigravity://` OAuth / `oo7-daemon` persistence, or forced `--no-sandbox` / XWayland) after 48 hours of triage, **ABORT** custom distro bring-up until upstream Aurora kernel/Mesa/Electron resolves the blocker.

---

## 1. Target Hardware & Upstream Baseline (`j516s`)

| Parameter | Expected Target (`Mac15,7` / `j516s`) |
| :--- | :--- |
| **Machine / SoC / GPU** | 16-inch MacBook Pro (Nov 2023), `Mac15,7` (`J516sAP`), Apple M3 Pro (`T6030`, 12-core 6P+6E), `G15S` AGX3B GPU, **18 GB unified RAM** |
| **Internal Display** | `eDP-1` 16.2" Liquid Retina XDR mini-LED, **`3456x2234@120.000 Hz`** ProMotion, exact integer **`scale 2`**, 74px camera notch |
| **Host macOS & Stub Floor** | Host macOS **`>= 27.2`** (`mBoot-20457.41.3`, Recovery `>= 26.2.123.0.0,0`). Host `27.2.1` (`26B131`) satisfies this floor and installs the pinned **`27.2` (`26B123`)** stub IPSW (`~6.0 GB` APFS stub container). |
| **Upstream Hardware Stack** | Signed `[aurora]` feed (`aurora-silicon/alarm-aurora`): `linux-aurora 7.3.0` (native **16K pages**), `mesa-aurora 26.3` (native AGX3 Gallium GL/GLES + Borealis Vulkan 1.4), `aura 1.0.0b20+`, `uboot-aurora 2026.07+`, `speakerguardd-v2` |
| **Bootloader Path** | Factory `arch-minimal` installs GRUB first (`EFI/BOOT/BOOTAA64.EFI`), then switches safely to **Aurora Limine** via `aurora-limine-migrate` (one-shot `BootNext` in `ESP/ubootefi.var` + automatic post-boot confirmation; `protocol: linux`, **zero `dtb_path`** on non-CTXR `T6030`) |
| **Known Upstream `j516s` Caveats** | Internal `eDP-1` 120Hz ProMotion, AGX3/Borealis Vulkan 1.4, `s2idle` & deep sleep, Wi-Fi 6E, Bluetooth, `speakerguardd-v2`, NVMe, and USB4 PCIe tunneling are validated upstream. **External USB-C/HDMI displays are currently disabled** (`aurora-silicon/aura#636`), and **internal HDR PQ metadata is suppressed** (`aurora-silicon/linux#4334`, keeping panel power at ~5.6 W instead of a 27 W PQ spike). Neither blocks Gate 0A on internal `eDP-1`. |

> [!WARNING]
> **M3 Max Hardware Safety Note:** Upstream Aurora Testing catalogs may still list M3 Max boards (`j514c`, `j514m`, `j516c`, `j516m`, SoCs `T6031`/`T6034`). NullG **explicitly excludes and hard-blocks `T6031` and `T6034`** pre-partition in v0.1 Schema-5 catalogs because neither has an admitted main-kernel GPU render node on firmware `27.2`. Confirm `sysctl hw.model` reports `Mac15,7` (`J516sAP`) before proceeding.

---

## 2. Pre-Flight Checklist (Mandatory Before Partitioning)

Do **not** shrink the macOS APFS container until every row below passes on macOS.

### 2.1 Backup Verification (HARD BLOCKER)

```bash
tmutil destinationinfo
tmutil latestbackup
tmutil status
```

- [ ] A verified external **Time Machine** backup (or complete off-host backup of all irreplaceable macOS data) completed **today** before any disk operation.
- [ ] If `tmutil destinationinfo` prints `No destinations configured.`, **STOP** — configure an external backup drive and complete a full backup before proceeding.

### 2.2 macOS Version, Firmware & Security Posture Check

```bash
sw_vers
sysctl hw.model hw.memsize
ioreg -rd1 -c IOPlatformExpertDevice | grep -E "target-type|compatible"
csrutil status
fdesetup status
```

- [ ] `hw.model` is `Mac15,7` and `target-type` is `J516s` (`T6030` M3 Pro, 18 GB RAM).
- [ ] `ProductVersion` is **`>= 27.2`** (both `27.2` `26B123` and `27.2.1` `26B131` with `mBoot-20457.41.3` are eligible; `aurora-installer` pins the exact `26B123` IPSW `BuildManifest.plist` SHA-256 to avoid `26B123`/`26B131` DCP/SEP firmware skew).
- [ ] Activation Lock is disabled or Apple Account credentials are on hand for Recovery `bputil` owner authentication.
- [ ] **FileVault note:** Live APFS shrinking on an unlocked FileVault container is supported by `diskutil apfs resizeContainer` and `aurora-installer`, provided APFS metadata is clean and local snapshots do not pin tail extents.

### 2.3 APFS Headroom & Local Snapshots Audit

```bash
diskutil list
diskutil apfs list
df -h / /System/Volumes/Data
tmutil listlocalsnapshots /
```

- [ ] Verify at least **160 GB free** in the macOS APFS container if using the recommended **120 GB** Aurora allocation (leaving comfortable macOS headroom), or at least **100 GB free** for the 64 GB smoke minimum.
- [ ] Verify `tmutil listlocalsnapshots /` is empty (or thin/delete stale local snapshots before resizing so APFS tail extents can shrink cleanly).
- [ ] Check `/Volumes` and `/Applications` for unexpected remnants of prior Linux installs.

### 2.4 Recommended Partition Allocation (18 GB RAM / Reversible Bring-Up)

`aurora-installer`'s `arch-minimal` (`alarm-btrfs-v1`) profile creates four artifacts inside the allocated space:

| Component | Size | Purpose |
| :--- | :--- | :--- |
| **APFS Stub Container (`26B123`)** | `~6.0 GB` | macOS `27.2` firmware stub (Preboot + System/Data + Recovery) |
| **EFI System Partition (FAT32)** | `512 MiB` | `m1n1/boot.bin`, `ubootefi.var`, vendor firmware, Limine + up to 3 kernel/initramfs slots |
| **Linux `/boot` Partition** | `1 GiB` | Standard ALARM `/boot` (`vmlinuz-linux-aurora`, `initramfs-linux-aurora.img`) |
| **LUKS2 + Btrfs Root (`expand: true`)** | Remainder | `alarm-btrfs-v1` (`rootflags=subvol=root`), Snapper snapshots, apps & toolchains |

- **Recommended total allocation:** **`120 GB`** (~112.5 GB usable LUKS2/Btrfs root). Comfortably covers Gate 0A, Gate 0B, Gate 0C Snapper rollback snapshots, `rustup` (stable + nightly), `elan` (Lean 4), and 14-day daily-driver burn-in while leaving ample free space on a 500 GB SSD.
- **Minimum Gate 0A-only smoke floor:** **`64 GB`** (~56.5 GB usable root) if minimizing macOS footprint for a short disposable test.

---

## 3. Clean Reversibility & Uninstall Procedure

Gate 0A is strictly reversible. Verified against `aurora-silicon/aurora-installer` (`macOS/Development/Removal.md`):

### 3.1 Primary Supported Uninstall (Returns Space to macOS)

1. Boot back into **macOS** (hold the power button from power-off for **Startup Options**, or set macOS as startup disk from Linux via `sudo aurora-bless`).
2. Open **Aurora Installer.app** with no install or download running.
3. Choose **Erase Linux…** (or menu **Installation → Erase Linux…**).
4. Review the confirmation sheet verifying:
   - Deleted items: Aurora APFS stub container (`~6.0 GB`), Aurora EFI (`512 MiB`), Boot (`1 GiB`), and Root partitions.
   - Retained items: Apple ISC (`disk0s1`), running macOS APFS container, and Apple Recovery.
5. Proceed to the approval page, type the exact confirmation phrase:
   ```text
   erase linux and its data
   ```
   and authenticate as a macOS administrator.
6. The signed privileged helper deletes the stub APFS container first, removes the EFI/Boot/Root partitions by GPT UUID, retires install execution journals, and reclaims the freed space into macOS via `diskutil apfs resizeContainer <macOS-store-UUID> 0`.

### 3.2 Post-Uninstall Verification & Recovery Safety Rules

```bash
diskutil list
diskutil apfs list
```

- Confirm only Apple ISC, the restored macOS APFS container (back to full capacity), and Apple Recovery remain.
- **Interrupted removal rule:** Never manually delete helper journal files (`removal-<ticket>.json`) to bypass a locked installer state; reconcile the approved GPT UUIDs against `diskutil list` first.
- **APFS `-69606` resize failure recovery:** If `diskutil apfs resizeContainer` ever fails with `-69606` (`A problem occurred while resizing APFS Container structures`), do **not** retry deletion or force-resize. Boot into **macOS Recovery**, run **Disk Utility → First Aid** on the macOS APFS container and physical disk, then confirm your backup before retrying resize.

---

## 4. Upstream `aurora-installer` Installation & Limine Migration

### 4.1 Download & Verify `aurora-installer` on macOS

1. Download the latest signed and notarized DMG from [`aurora-silicon/aurora-installer/releases`](https://github.com/aurora-silicon/aurora-installer/releases):
   - Baseline verified release as of `2026-12-07`: **`v0.1.0-alpha.27`** (`Aurora-Installer-0.1.0.dmg`, SHA-256 `29aafff951d648fc237654000114d7948b03424b5b395a8ec56ea1b78e17a917`).
   - **Recommended:** If a newer signed DMG (`v0.1.0-alpha.28` or later) has been published, prefer it — upstream `main` after `alpha.27` added APFS resize `-69606` classification (`PR #367`), helper resize stall fixes (`PR #289`/`#353`), multi-device Btrfs safety (`PR #368`), and automatic previous-startup-disk restoration if Recovery `bputil` fails (`PR #370`).
2. Verify the download digest on macOS before mounting:
   ```bash
   shasum -a 256 ~/Downloads/Aurora-Installer-*.dmg
   ```
3. Drag **Aurora Installer.app** to `/Applications` and launch it.

### 4.2 Distribution, Channel & Partition Selection

1. **Distribution / Profile:** Select **Aurora ALARM → Minimal** (`arch-minimal`).
2. **Release Channel:** Keep **Nightly (`testing`)**.
   - Schema-5 catalog URL (read and Ed25519-verified automatically by the installer):
     `https://aurorasilicon.org/aurora-distributions/installer/Profiles/arch-minimal/channels/testing/catalog.signed.json`
   - As of `2026-12-07`, `arch-minimal`'s `edge-alpha` catalog has `models: []`, so `j516s` automatically opens on Nightly (`testing`).
3. **Experimental Mac Banner:** `j516s` currently appears in `ExperimentalMac.boards` (`not_hardware_qualified` in `firmware-qualification.json`). Review the generic caution and proceed.
4. **Disk Allocation:** Allocate **`120 GB`** (or `64 GB` minimum smoke floor) to Aurora ALARM and start the installation.
5. **Recovery Enrollment:** When prompted, shut down completely, press and **hold** the power button until **Loading startup options** appears, select the new Aurora volume, and complete the Recovery GUI owner enrollment (`bputil` + `kmutil configure-boot`).
   - *Safety note:* If `bputil` fails during Recovery on `alpha.27`, hold the power button at boot to select macOS from Startup Options rather than assuming the disk is broken.

### 4.3 First Boot (`aurora-firstboot` LUKS2 & Initial System Upgrade)

1. On first boot into `arch-minimal`, the text wizard on `tty1` (`aurora-firstboot`) prompts to set your permanent **LUKS2 disk encryption passphrase** (replacing the temporary image keyslot on the `alarm-btrfs-v1` root subvolume `rootflags=subvol=root`) and creates your administrator user in `wheel`.
2. Connect to Wi-Fi (`iwctl`) or wired USB-C Ethernet, then upgrade immediately to the latest signed `[aurora]` packages (`linux-aurora 7.3.0`, `mesa-aurora 26.3`, `aura 1.0.0b20+`, `uboot-aurora 2026.07+`, `aurora-boot`, `speakerguardd-v2`):
   ```bash
   sudo pacman -Syu
   ```
3. Confirm `linux-aurora` kernel, `mesa-aurora`, and `speakerguardd` are installed:
   ```bash
   pacman -Q linux-aurora mesa-aurora aura uboot-aurora aurora-boot
   systemctl status speakerguardd --no-pager || systemctl status speakerguardd-v2 --no-pager
   ```

### 4.4 Migrate from Factory GRUB to Aurora Limine (`aurora-limine-migrate`)

Factory `arch-minimal` images boot GRUB first and ship Aurora's safe one-shot Limine migration script (`aurora-limine-migrate` in `aurora-boot`):

```bash
# 1. Install Arch's stock limine package (never pinned)
sudo pacman -S --needed limine

# 2. Check current migration state (expected: none)
sudo aurora-limine-migrate --status

# 3. Stage Limine alongside GRUB and arm U-Boot BootNext one-shot in ESP/ubootefi.var
sudo aurora-limine-migrate
sudo aurora-limine-migrate --status   # expected: pending

# 4. Reboot once into Limine; aurora-limine-confirm.service promotes Limine after multi-user.target
sudo systemctl reboot
```

After rebooting, verify Limine is active and confirmed:

```bash
sudo aurora-limine-migrate --status   # expected: switched
grep -E '^(protocol|path|module_path|dtb_path):' /boot/efi/limine.conf
```

- On `j516s` (`T6030`, non-CTXR), `limine.conf` MUST use `protocol: linux` with **no `dtb_path`** (so the kernel inherits Aura/U-Boot's runtime-patched devicetree).
- GRUB remains preserved at `/boot/efi/EFI/grub/grubaa64.efi` as a Limine menu entry. To revert to GRUB at any time:
  ```bash
  sudo aurora-limine-migrate --undo
  ```

---

## 5. Post-Install Minimal Gate 0A Package & Service Setup

### 5.1 Install Gate 0A Packages

```bash
sudo pacman -S --needed \
  greetd \
  niri \
  oo7 \
  libsecret \
  zram-generator \
  alacritty \
  chromium \
  xdg-desktop-portal \
  xdg-desktop-portal-gtk \
  xdg-utils \
  desktop-file-utils \
  vulkan-tools \
  mesa-utils \
  wayland-utils \
  brightnessctl \
  wireplumber \
  jq \
  curl \
  unzip \
  git \
  python
```

> [!IMPORTANT]
> **Do NOT install `paru`, `xorg-xwayland`, `xwayland-satellite`, or any ambient clipboard manager (`wl-clip-persist`, `cliphist`, etc.) during Gate 0A.** Keep `MESA_LOADER_DRIVER_OVERRIDE` and `GALLIUM_DRIVER` completely unset so `G15S` runs **native AGX3 Gallium GL/GLES + Borealis Vulkan 1.4**.

### 5.2 Protect NVRAM `backlight-nits` & Verify `speakerguardd`

Per `CNL-20261207-A518` (`TB#4`), mask `systemd-backlight@backlight:apple-panel-bl.service` so Linux does not overwrite Apple NVRAM `backlight-nits`:

```bash
sudo systemctl mask systemd-backlight@backlight:apple-panel-bl.service
```

Verify speaker protection is running before testing any audio:

```bash
systemctl is-active speakerguardd || systemctl is-active speakerguardd-v2
```

### 5.3 Configure 18 GB Unified RAM Hygiene (`zram` + `systemd-oomd` + `OOMScoreAdjust=-900`)

From a clone of `nullg-aurora`:

```bash
# 1. Install zram-generator config (9 GiB zstd swap)
sudo install -Dm644 gates/gate-0a/zram-generator.conf /etc/systemd/zram-generator.conf

# Optional recommended zram VM sysctl tuning
sudo tee /etc/sysctl.d/90-nullg-zram.conf >/dev/null <<'EOF'
vm.swappiness = 180
vm.watermark_boost_factor = 0
vm.watermark_scale_factor = 125
vm.page-cluster = 0
EOF
sudo sysctl --system

sudo systemctl daemon-reload
sudo systemctl start systemd-zram-setup@zram0.service
swapon --show

# 2. Enable systemd-oomd
sudo systemctl enable --now systemd-oomd.service

# 3. Protect compositor and greeter from OOM kills
sudo install -Dm644 gates/gate-0a/niri-oomd.conf /etc/systemd/user/niri.service.d/10-nullg-oomd.conf
sudo install -Dm644 gates/gate-0a/niri-oomd.conf /etc/systemd/system/greetd.service.d/10-nullg-oomd.conf
```

> [!NOTE]
> **Kernel `OOMScoreAdjust=-900` under `systemd --user`:** Linux only allows an unprivileged process to *raise* `oom_score_adj` above its inherited floor. `ManagedOOMPreference=omit` in `niri-oomd.conf` protects `niri.service` from `systemd-oomd` immediately without privileges, and `greetd.service` (system unit) applies `OOMScoreAdjust=-900` directly. For `niri` itself to hold kernel `/proc/<pid>/oom_score_adj == -900`, launch `niri-session` from `greetd` (which inherits or configures the `-900` floor on the session) or verify in `nullg-gate0a-smoke.sh` that `niri` reports `ManagedOOMPreference=omit` and/or `oom_score_adj=-900` while app scopes stay at `0`.

### 5.4 Configure `greetd`, `pam_oo7.so` (`oo7-daemon`), and Stock `niri`

1. Install the minimal Gate 0A `niri` config:
   ```bash
   install -Dm644 gates/gate-0a/niri-gate0a.kdl ~/.config/niri/config.kdl
   ```
2. Configure `/etc/greetd/config.toml` (using `agreety` for Gate 0A before `nullg-login` exists):
   ```toml
   [terminal]
   vt = 1

   [default_session]
   command = "agreety --cmd 'niri-session'"
   user = "greeter"
   ```
3. Wire `pam_oo7.so` into `/etc/pam.d/greetd` so password login unlocks the Rust Secret Service (`oo7-daemon`) automatically:
   ```text
   #%PAM-1.0
   auth       include      system-local-login
   -auth      optional     pam_oo7.so
   account    include      system-local-login
   password   include      system-local-login
   session    include      system-local-login
   -session   optional     pam_oo7.so auto_start
   ```
4. Enable `greetd.service` (system) and `oo7-daemon.service` + `oo7-portal.service` + `xdg-desktop-portal.service` (user):
   ```bash
   sudo systemctl enable greetd.service
   systemctl --user enable oo7-daemon.service oo7-portal.service xdg-desktop-portal.service
   ```
5. Configure `xdg-desktop-portal` backend preference (`~/.config/xdg-desktop-portal/niri-portals.conf`):
   ```ini
   [preferred]
   default=gtk
   org.freedesktop.impl.portal.Secret=oo7
   ```

### 5.5 Configure ALARM `chromium` Wayland Ozone Flags

Create `~/.config/chromium-flags.conf` (zero `--no-sandbox`, zero XWayland):

```text
--ozone-platform=wayland
--enable-features=UseOzonePlatform,WaylandWindowDecorations
--password-store=gnome-libsecret
```

### 5.6 Install Antigravity `v2.38.0` (`linux-arm`), `agy` CLI, and Headless `op`

1. **Antigravity `v2.38.0` (`linux-arm/Antigravity.tar.gz` — native 16K pages, zero `userpages 4k`, zero `--no-sandbox`):**
   ```bash
   WORKDIR="$(mktemp -d)"
   curl -fSL \
     "https://storage.googleapis.com/antigravity-public/antigravity-hub/2.38.0-4725664708952064/linux-arm/Antigravity.tar.gz" \
     -o "$WORKDIR/Antigravity-2.38.0-aarch64.tar.gz"

   # Verify exact upstream BLAKE2b-512 digest before extraction
   echo "0ee2fea4c899f018121db121120dfdb8f8fc8224553b016fc7eac177c48b703f27eb23a9055e62e7ce2aa21565608eed81f5b19017e9a080b3c60a2ef2fcc2a8  $WORKDIR/Antigravity-2.38.0-aarch64.tar.gz" \
     | b2sum -c -

   tar -xzf "$WORKDIR/Antigravity-2.38.0-aarch64.tar.gz" -C "$WORKDIR"
   sudo rm -rf /opt/Antigravity
   sudo mv "$WORKDIR"/Antigravity-* /opt/Antigravity
   sudo ln -sfn /opt/Antigravity/antigravity /usr/local/bin/antigravity

   # Ensure Electron sandbox helper has required root SUID permissions (NEVER use --no-sandbox)
   if [[ -f /opt/Antigravity/chrome-sandbox ]]; then
     sudo chown root:root /opt/Antigravity/chrome-sandbox
     sudo chmod 4755 /opt/Antigravity/chrome-sandbox
   fi
   rm -rf "$WORKDIR"
   ```

2. **Register the `antigravity://` URI Handler & Wayland Desktop Entry:**
   > Upstream's stock `.desktop` entry omits both `MimeType=x-scheme-handler/antigravity;` and Wayland Ozone flags. Install the explicit Gate 0A entry below:

   ```bash
   mkdir -p ~/.local/share/applications
   cat > ~/.local/share/applications/antigravity.desktop <<'EOF'
   [Desktop Entry]
   Name=Antigravity
   Comment=Experience liftoff
   GenericName=Agentic Platform
   Exec=/opt/Antigravity/antigravity --ozone-platform=wayland --enable-features=UseOzonePlatform,WaylandWindowDecorations --password-store=gnome-libsecret %U
   Icon=/opt/Antigravity/resources/app/resources/linux/code.png
   Type=Application
   StartupNotify=false
   StartupWMClass=Antigravity
   Categories=Development;Utility;
   MimeType=x-scheme-handler/antigravity;
   EOF

   update-desktop-database ~/.local/share/applications
   xdg-mime default antigravity.desktop x-scheme-handler/antigravity
   xdg-mime query default x-scheme-handler/antigravity   # expected: antigravity.desktop
   ```

3. **Install `agy` CLI (`linux_arm64`):**
   ```bash
   mkdir -p ~/.local/bin
   WORKDIR="$(mktemp -d)"
   curl -fSL \
     "https://github.com/google-antigravity/antigravity-cli/releases/latest/download/agy_cli_linux_arm64.tar.gz" \
     -o "$WORKDIR/agy_cli_linux_arm64.tar.gz"
   tar -xzf "$WORKDIR/agy_cli_linux_arm64.tar.gz" -C "$WORKDIR"
   install -Dm755 "$WORKDIR/agy" ~/.local/bin/agy
   rm -rf "$WORKDIR"
   ~/.local/bin/agy --version
   ```

4. **Install Headless `1password-cli` (`op`, `linux_arm64`):**
   ```bash
   WORKDIR="$(mktemp -d)"
   OP_VER="$(curl -fsSL https://app-updates.agilebits.com/check/1/0/CLI2/en/2.0.0/N | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
   curl -fSL "https://cache.agilebits.com/dist/1P/op2/pkg/v${OP_VER}/op_linux_arm64_v${OP_VER}.zip" \
     -o "$WORKDIR/op.zip"
   unzip -q "$WORKDIR/op.zip" -d "$WORKDIR/op"

   # Verify AgileBits PGP signature before installing
   gpg --keyserver keyserver.ubuntu.com --recv-keys 3FEF9748469ADBE15DA7CA80AC2D62742012EA22
   gpg --verify "$WORKDIR/op/op.sig" "$WORKDIR/op/op"

   sudo install -Dm755 "$WORKDIR/op/op" /usr/local/bin/op
   rm -rf "$WORKDIR"
   op --version
   ```
   > [!CAUTION]
   > Do **not** export `OP_SERVICE_ACCOUNT_TOKEN` persistently in `~/.bashrc` or `~/.config/environment.d/`. Gate 0A only verifies the headless `op` binary runs cleanly on native 16K pages; Gate 0B isolates service tokens strictly inside `_opbroker` (`0600`).

5. **Optional Out-of-Band Diagnostics (Appendix A):**
   If you want wired post-quantum SSH (`mlkem768x25519-sha256` over TB4/USB4 `thunderbolt0` or USB-C Ethernet) for collecting `aurora-diag` snapshots and smoke bundles from a companion workstation, see [`docs/gates/APPENDIX_A_TB4_DIAG.md`](APPENDIX_A_TB4_DIAG.md) *(strictly opt-in dev profile; never enabled in public v0.1 images)*.

---

## 6. Gate 0A Verification Procedure (Manual & Automated)

Reboot into `greetd`, log into `niri` with your user password, and open Alacritty (`Mod+T`), Antigravity (`Mod+A`), and Chromium (`Mod+B`).

### 6.1 Step 1 — Standard Automated Smoke Test (Non-Destructive)

With Antigravity, Chromium, and Alacritty running inside `niri`:

```bash
bash gates/gate-0a/nullg-gate0a-smoke.sh --out-dir ~/gate0a-run1
```

Inspect `~/gate0a-run1/summary.md` and `~/gate0a-run1/summary.json`. Every active check must report `PASS` (zero `FAIL`).

### 6.2 Step 2 — OAuth Callback & `oo7-daemon` Reboot Persistence Proof

1. Write a non-secret persistence probe item into `oo7-daemon`:
   ```bash
   bash gates/gate-0a/nullg-gate0a-smoke.sh --secret-test-write --out-dir ~/gate0a-secret-pre
   ```
2. Inside **Antigravity (`Mod+A`)**, initiate Google OAuth sign-in:
   - Confirm Chromium (`Mod+B`) opens via `xdg-desktop-portal`.
   - Complete sign-in and confirm the browser's `antigravity://...` redirect hands back to the running Antigravity window cleanly.
   - Verify Antigravity completes login without falling back to plaintext storage or crashing.
3. **Reboot** the machine (`systemctl reboot`), log back in through `greetd` (confirming `pam_oo7.so` unlocks `oo7-daemon` at login), and relaunch **Antigravity**:
   - Confirm Antigravity stays signed in across reboot **without** re-running OAuth.
   - Run the post-reboot Secret Service verification:
     ```bash
     bash gates/gate-0a/nullg-gate0a-smoke.sh --secret-test-verify --out-dir ~/gate0a-secret-post
     ```

### 6.3 Step 3 — Empirical `WAYLAND_DEBUG=1` Protocol Trace (Phase 1 Reference)

Capture the exact deduplicated Wayland protocol globals bound by Alacritty, Chromium, and Antigravity:

```bash
bash gates/gate-0a/nullg-gate0a-smoke.sh --capture-wayland --wayland-secs 12 --out-dir ~/gate0a-wayland
```

Archive `~/gate0a-wayland/wayland-globals.json` and `~/gate0a-wayland/wayland-globals.md` — this empirical trace defines the exact protocol floor if Phase 1 `nullg-wm` is authorized after the 14-day burn-in.

### 6.4 Step 4 — 5-Cycle `s2idle` Sleep/Wake GPU Fault Harness

Run the opt-in 5-cycle `s2idle` harness (uses `rtcwake -m freeze` so `s2idle` is tested cleanly even when `/sys/power/mem_sleep` defaults to `[deep]`):

```bash
sudo -E bash gates/gate-0a/nullg-gate0a-smoke.sh --run-s2idle --s2idle-cycles 5 --s2idle-secs 15 --out-dir ~/gate0a-s2idle
```

Confirm all 5 cycles wake cleanly back to `3456x2234@120Hz` with **`0` new AGX3/Borealis/DRM/DCP/DART kernel faults** in `dmesg` and healthy post-wake `vulkaninfo --summary`.

---

## 7. Gate 0A Pass/Fail Matrix & 48-Hour Kill Switch

| # | Gate 0A Requirement (`CNL-20261207-A518`) | Pass Criterion | Verification |
| :--- | :--- | :--- | :--- |
| **1** | **Reversible Aurora Limine + `linux-aurora 7.3.0`** | Boots via Limine (`protocol: linux`, zero `dtb_path`, `status: switched`), `linux-aurora 7.3.*`, `mesa-aurora 26.3*`, `speakerguardd` active | `nullg-gate0a-smoke.sh` |
| **2** | **Native 16K Pages (Zero `userpages 4k`)** | `getconf PAGESIZE == 16384`; zero `userpages 4k` wrapping on Antigravity, Chromium, or Alacritty | `nullg-gate0a-smoke.sh` |
| **3** | **120Hz ProMotion + Exact `scale=2` Pure Wayland** | `niri` `eDP-1` locked to `3456x2234@120Hz` `scale 2`; zero `Xwayland` / `xwayland-satellite` processes; `DISPLAY` unset; zero ambient `ext_data_control_v1`/`wlr_data_control` | `nullg-gate0a-smoke.sh` |
| **4** | **Native AGX3 GLES + Borealis Vulkan 1.4** | `vulkaninfo --summary` shows Borealis G15S Vulkan 1.4; GLES/EGL uses native AGX3 (no global `zink` override) | `nullg-gate0a-smoke.sh` |
| **5** | **Antigravity `v2.38.0` + Chromium + `agy` + `op`** | All launch cleanly with `--ozone-platform=wayland --password-store=gnome-libsecret`, **zero `--no-sandbox`**, `antigravity://` handler registered | Manual + `nullg-gate0a-smoke.sh` |
| **6** | **Browser OAuth + `oo7-daemon` Reboot Persistence** | `org.freedesktop.secrets` owned by `oo7-daemon`; `antigravity://` OAuth succeeds and survives full reboot via `pam_oo7.so` | Manual + `--secret-test-write`/`--secret-test-verify` |
| **7** | **18 GB RAM Hygiene & Backlight Protection** | `zram0` (`zstd`) active, `systemd-oomd` active, compositor OOM-protected (`ManagedOOMPreference=omit` / `OOMScoreAdjust=-900`), `systemd-backlight@backlight:apple-panel-bl` masked | `nullg-gate0a-smoke.sh` |
| **8** | **5 `s2idle` Sleep/Wake Cycles (0 GPU Faults)** | 5/5 `rtcwake -m freeze` cycles resume cleanly with `0` AGX3/Borealis/DRM/DCP/DART errors in `dmesg` | `--run-s2idle` |
| **9** | **Empirical `WAYLAND_DEBUG=1` Trace Captured** | Deduplicated bound interface JSON + Markdown tables generated for Antigravity, Chromium, and Alacritty | `--capture-wayland` |

### Armed Kill Switch & Next Gate

- **Kill Switch (`Runtime/GPU Viability`):** If any row above fails on physical `j516s` and cannot be resolved cleanly within **48 hours of triage** (e.g., recurring AGX3/Borealis faults, forced `--no-sandbox`, forced XWayland, or broken `oo7-daemon`/OAuth), **STOP immediately and flip to `REJECT`** until upstream Aurora kernel/Mesa/Electron resolves the defect. Revert macOS space cleanly via Section 3.
- **On Full PASS:** Archive the timestamped Gate 0A report bundles (sanitized of any personal host/user identifiers if shared publicly) and proceed to **Gate 0B (Adversarial Confinement Proof)** and **Gate 0C (LUKS2 + `btrfs-overlayfs` Rollback Proof)**.
