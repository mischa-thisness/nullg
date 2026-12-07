# NullG v3.2 — Physical `j516s` Gate 0A–0C Qualification Record (`2026-12-07`)

> **Governance:** Executive Council Decision Record [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, mandatory revisit `2026-12-20`)  
> **Target Hardware:** `Mac15,7` (`apple,j516s`, 16" MacBook Pro M3 Pro `T6030`, `G15S B1` GPU, 18 GB unified RAM)  
> **Overall Verdict:** **PASS — ALL THREE ENTRY GATES (0A, 0B, 0C) PASSED ON PHYSICAL `j516s`**  
> **Phase 0 Authorization:** Unlocked — bootstrapping `mischa-thisness/nullg-core` (`boot-policy-core` + `net-policy-core` in Lean 4 + stable-Rust runtime tools) is now authorized per `CNL-20261207-A518`.

---

## 1. Gate Summary Matrix

| Gate | Owner | Status | Key Empirical Hardware Proof (`2026-12-07`) |
| :--- | :---: | :---: | :--- |
| **Gate 0A — Physical `j516s` Positive Control** | `auditor` / `scientific` | **PASS** | `linux-aurora 7.3.0.aurora1-56` (`7.3.0-1-56-ARCH`, native **16K pages** `PAGESIZE=16384`, zero `userpages 4k`), `mesa-aurora 26.3.0-devel` (**Borealis Vulkan `1.4.363`** + **native AGX3 OpenGL `4.6` / GLES `3.2`**, zero Zink), **Limine `12.11.3`** (`native`, zero `dtb_path`), stock **`niri 26.04`** at **`3456x2234 @ 120.000 Hz` `scale 2`** (zero XWayland, `DISPLAY` unset), **`Antigravity v2.38.0`** (`Electron 44.9.1`, `chrome-sandbox` `4755`) + **ALARM `Chromium 158.0.8127.107`** + **`Alacritty 0.17.0`** + **`agy 1.5.25`** + **`op 2.43.0`** (zero `--no-sandbox`), browser OAuth (`antigravity://` + `xdg-desktop-portal`) + `oo7-daemon` (`0.7.1`) **survived full reboot via `greetd` + `pam_oo7.so`**, **`5/5 s2idle` cycles clean (`0` AGX3/Borealis/DRM/DCP/DART faults, `0` Vulkan errors)**, and **27-interface `WAYLAND_DEBUG=client` trace** captured. |
| **Gate 0B — Adversarial Confinement Proof** | `security` | **PASS** | Live `/proc/config.gz` confirmed `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_OVERLAY_FS=m`, `CONFIG_ZRAM=m`, `CONFIG_USB4_NET=m` with **`landlock` active in `/sys/kernel/security/lsm`** (`lockdown,capability,landlock,yama,apparmor`); zero `NOPASSWD` rules (`sudo -n true` fails closed as desktop user); `paru`/`yay` absent; `_opbroker` `0700`/`0600` perimeter enforced; `niri.*.sock` tightened to `0700` inside `0700 /run/user/1000`; **`nullg-gate0b-probe.sh --in-sandbox`** inside **`nullg-agent-shell.sh`** (`bwrap 0.13.1`) passed **`7/7` (`0` escapes)** in `74 ms` against unlocked `oo7-daemon`, live `NIRI_SOCKET`, signed-in Chromium/Antigravity, `_opbroker`, `/.snapshots`, `/boot/efi`, and `/etc/nftables.conf`, with online HTTPS `200` DNS working cleanly via read-only `systemd-resolved` stub-resolv binding. |
| **Gate 0C — LUKS2 + `btrfs-overlayfs` Rollback Proof** | `operator` | **PASS** | Preserved `aurora-btrfs-v1` (`root_subvolume=root`, `subvol=/root`) alongside top-level sibling `snapshots` subvolume (`/.snapshots`). Systemd-native `nullg-btrfs-overlayfs.service` + explicit `add_module overlay` packed cleanly into `/boot/initramfs-linux-aurora.img`. Phase 2 RO positive-control boot and Phase 3 **destructive broken-generation fault injection** (`G2-broken` 4 KiB corrupt `initramfs.img` + `panic=3`, armed via `aurora-limine-oneshot`) proved **hands-off automatic fallback** into confirmed RO Snapper snapshot `#1` via `btrfs-overlayfs` (`mode=rollback-overlay`, `0` failed systemd units, `systemd-remount-fs` `status=0/SUCCESS`, `LoaderEntryOneShot` CRC32-verified & cleared, full 120Hz desktop + unlocked `oo7-daemon`), followed by clean Phase 4 restoration to normal RW `subvol=root` (`mode=normal-rw`, `163 MiB` / `31.9% >= 30%` free ESP). |
| **Appendix A — Opt-In PQ TB4 Diagnostics** | Dev-only | **VERIFIED** | Direct 20 Gbps USB4 P2P `thunderbolt0` (`MTU=62000`) with OpenSSH 10.x strictly pinned to **`mlkem768x25519-sha256`**; classical `curve25519-sha256` downgrade rejected (`exit 255`); LAN ingress dropped under `DiagTb4` `input policy drop`. *(Dev bring-up only — never enabled in public v0.1 images.)* |

---

## 2. Empirical Hardware Inputs Freezing Phase 0 Contracts

These ground-truth measurements on physical `j516s` directly freeze the interfaces for Phase 0 `nullg-core` (`boot-policy-core`, `net-policy-core`, and optional Phase 1 `nullg-wm`):

### A. Real `j516s` 511 MiB ESP Byte Budget (Freezes `boot-policy-core`)
Measured live on `/boot/efi` (`511 MiB` FAT32):

| ESP Consumer | Measured Size (`j516s`) | Role |
| :--- | :---: | :--- |
| `/boot/efi/vendorfw` | `137 MiB` | Per-Mac Apple M3 Pro ISP/ANE/Wi-Fi vendor firmware |
| `/boot/efi/asahi` | `88 MiB` | `all_firmware.tar.gz` firmware archive |
| `/boot/efi/m1n1` | `4.3 MiB` | Stage 2 `boot.bin` (`+ boot.bin.old` on update) |
| `/boot/efi/EFI` + `ubootefi.var` + `limine.conf` | `~0.4 MiB` | Limine `BOOTAA64.EFI`, U-Boot EFI var store, boot config |
| **Fixed Non-Generation Firmware Baseline** | **`~230 MiB` (`45%`)** | Immutable per-Mac hardware/firmware floor |
| **Single NullG Generation (`gen-0001`, `protocol: linux`)** | **`58 MiB`** | `Image` (`33 MiB`) + `initramfs.img` (`24 MiB`) + `manifest.json` |
| Upstream duplicate `/boot/efi/Aurora` *(retired once NullG owns ESP)* | `63 MiB` | Factory Aurora single-slot copy |

**Architectural impact for `boot-policy-core`:**
- On a factory `511 MiB` ESP with `~230 MiB` fixed firmware baseline, maintaining `>= 30%` free headroom (`>= 153 MiB`) leaves **`~128 MiB`** for active boot generations — cleanly fitting **2 full NullG generations (`116 MiB`, `~32%` free)** once upstream's duplicate `63 MiB` `/boot/efi/Aurora` copy is retired, or **3 generations (`174 MiB`)** on a `>= 640 MiB` ESP.
- `boot-policy-core` must therefore model **dynamic byte-level ESP headroom (`free_bytes * 100 >= total_bytes * 30`) alongside the `<= 3` slot cap** rather than assuming 3 slots always fit within 30% headroom on every 511 MiB ESP.
- `fsck.vfat -a` exits `1` when it repairs the FAT dirty bit (`exit 0` = clean, `exit 1` = repaired); `nullg-bootctl` must accept `0` and `1` and fail closed only on `>= 2`.

### B. Empirical `WAYLAND_DEBUG=client` Bound Protocol Floor (Freezes Optional Phase 1 `nullg-wm`)
Captured live across `alacritty 0.17.0`, `chromium 158.0.8127.107`, and `Antigravity v2.38.0` (`Electron 44.9.1`) on stock `niri 26.04`:
- **27 unique bound interfaces** total:
  - **Core v3.2 floor (all confirmed bound):** `wl_compositor` v6, `wl_shm` v1, `zwp_linux_dmabuf_v1` v4, `wl_output` v4, `wl_subcompositor` v1, `wp_viewporter` v1, `zxdg_output_manager_v1` v3, `xdg_wm_base` v6, `zxdg_decoration_manager_v1` v1, `wl_seat` v9, `wl_data_device_manager` v3, `zwp_primary_selection_device_manager_v1` v1, `xdg_activation_v1` v1, `zwp_text_input_manager_v3` v1, `wp_cursor_shape_manager_v1` v1, `zwp_pointer_gestures_v1` v3.
  - **Observed extras bound by Chromium & Antigravity (review for Phase 1):** `wp_presentation` v2, `zwp_idle_inhibit_manager_v1` v1, `zxdg_exporter_v2` v1, `zxdg_importer_v2` v1, `ext_idle_notifier_v1` v1, `org_kde_kwin_server_decoration_manager` v1, `zwp_keyboard_shortcuts_inhibit_manager_v1` v1, `zwp_pointer_constraints_v1` v1, `zwp_relative_pointer_manager_v1` v1, `zwp_tablet_manager_v2` v1.
  - **Security invariant empirically confirmed:** Even though stock `niri 26.04` advertised both `zwlr_data_control_manager_v1` (v2) and `ext_data_control_manager_v1` (v1), **0/3 apps bound either interface** — confirming Phase 1 `nullg-wm` can ban ambient clipboard eavesdropping with zero compatibility impact.

### C. Operational Bring-Up Lessons Captured Live
1. **Installer Version Floor for `j516s`:** `aurora-installer v0.1.0-alpha.27` (`2026-11-30`) fails `vendor_stub_wifi` on `j516s` + macOS `27.2` (`26B123`) due to upstream PRs `#294`/`#302`; builds from `2026-12-06`+ (`eada143f`+, containing `26B123-j516s.json` and all 34 Broadcom Wi-Fi board recipes) complete cleanly.
2. **Locked `oo7-daemon` Deadlocks Chromium `--password-store=gnome-libsecret`:** Booting via `getty@tty1` (`multi-user.target`, no `pam_oo7.so`) leaves `oo7-daemon` locked and stalls Chromium tabs indefinitely; switching default target to `graphical.target` (`greetd` + `pam_oo7.so`) unlocks `oo7-daemon` automatically at login and resolves Chromium OAuth cleanly (`614 ms` page loads, full sandbox & AGX3 GPU).
3. **`niri` Socket Hardening:** Adding `UMask=0077` to `niri.service.d/10-nullg-oomd.conf` tightens `niri.*.sock` from `0755` to `0700` inside `0700 /run/user/$UID`.
4. **Speaker Safety on `j516s`:** `speakerguardd-v2-seat.path` holds `j516s` speakers safely at the kernel floor until `aurora-speaker-upgrade run` transitions to macOS-parity `speakerguardd-v2`.
