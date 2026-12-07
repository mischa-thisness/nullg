# NullG Roadmap (`ROADMAP.md`)

> Governed by Executive Council Decision Record [`CNL-20261207-A518`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, `hybrid` door).  
> **Hard Discipline:** Zero custom compositor (`nullg-wm`), custom UEFI loader (`nullg-uki-boot`), or Lean 4 proof code is written until physical hardware **Gates 0A, 0B, and 0C** pass on `Mac15,7` (`j516s` 16" MacBook Pro M3 Pro, 18 GB RAM).

---

## Gate 0 — Physical `j516s` Hardware Positive Control & Confinement Proofs (Days 1–5)

- [ ] **Gate 0A (48h Physical `j516s` Positive Control)**
  - Reversible Aurora Limine + `linux-aurora 7.3.0` (native 16K pages — **never** `userpages 4k`) + `greetd` + stock **`niri`** + `oo7-daemon` + `zram` + `systemd-oomd`
  - Launch **`Antigravity v2.38.0`** (`Electron/44.9.1`, `Chrome/152`, `--ozone-platform=wayland --password-store=gnome-libsecret`, zero XWayland, zero `--no-sandbox`) + ALARM **`chromium`** + `alacritty` + `agy` CLI + headless `op`
  - Verify `3456x2234@120Hz` ProMotion at exact `scale=2`, browser OAuth (`antigravity://` + `xdg-desktop-portal`) reboot persistence, **5 `s2idle` cycles with `0` AGX3/Borealis faults**, and capture the full **`WAYLAND_DEBUG=1`** protocol trace
  - *(Opt-in bring-up harness)* Validate Appendix A TB4/USB4 post-quantum SSH (`mlkem768x25519-sha256` on `thunderbolt0`) or USB-C Ethernet / `macvdmtool` fallback
  - **Kill Switch:** Abort custom distro bring-up if Gate 0A fails within 48h triage
- [ ] **Gate 0B (Adversarial Confinement Proof)**
  - Confirm live `/proc/config.gz` matches `aurora_defconfig` (`CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_ZRAM=m`, `CONFIG_USB4_NET=m`)
  - Enforce **zero `NOPASSWD`** on root, ESP, updates, boot control, firewall, and snapshots; exclude `paru` from base image
  - Stand up `_opbroker` (`0600` non-ambient `OP_SERVICE_ACCOUNT_TOKEN`) and Landlock/`bwrap` agent subshell wrapping (stripping `DBUS_SESSION_BUS_ADDRESS`, `NIRI_SOCKET`, Chromium profiles, and `_opbroker`)
  - Pass full adversarial escape probe suite from inside Antigravity's agent terminal
  - **Kill Switch:** Block public release permanently if OS-level confinement breaks core IDE workflows
- [ ] **Gate 0C (LUKS2 + `btrfs-overlayfs` Rollback Proof)**
  - Engineer and hardware-test a **`btrfs-overlayfs` mkinitcpio hook** preserving `aurora-btrfs-v1` (`rootflags=subvol=root`)
  - Verify lockstep kernel/initramfs generation pairing (`<= 3` ESP generations, `>= 30%` free ESP headroom) and `/boot/efi` atomic rename or `aurora-ubootvar` post-boot confirmation
  - Intentionally break a staged update on `j516s` and prove clean fallback into a read-only Snapper snapshot

---

## v0.1 — Hardened Producer, 2 Verified Lean 4 Cores & 14-Day Burn-In (Days 6–20)

- [ ] **Bootstrap `mischa-thisness/nullg-core` (Compilation Firewall)**
  - `boot-policy-core` (`#![no_std]` `#![forbid(unsafe_code)]` → Charon `nightly-2026-11-25` → Aeneas `lean4:v4.36.0` → zero-`sorry` Lean 4 proofs over Gate 0C's frozen generation manifest)
  - `net-policy-core` (`#![no_std]` `#![forbid(unsafe_code)]` → default-deny `nftables` AST compiler → Lean 4 proofs + `nft -c -f` & live namespace packet-drop negative controls)
  - `nullg-verify` frozen Lean 4 static build/release gatekeeper (`spec-pins.sha256`, `leanchecker` axiom audit)
  - Stable-Rust runtime binaries: `nullg-bootctl`, `nullg-update`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`
- [ ] **Build `nullg-aurora` v0.1 Signed Feed & Schema-5 Catalog**
  - Pin immutable `alarm-aurora` snapshots in `sources.lock.json` and lockfile SHA pins replacing unpatched upstream forks
  - Publish signed `[nullg]` pacman repo (`testing-signing` → soak → `stable-promotion`) with human-reviewed/verified SHA-256 fetcher promotion for Antigravity & `1password-cli` (zero blind cron signing)
  - Generate upstream `aurora-installer` **Schema-5 OS catalog** with **hard pre-partition SoC allowlisting explicitly blocking M3 Max `T6031` & `T6034`**
- [ ] **14-Day Physical Daily-Driver Burn-In + Mandatory Council Revisit (`2026-12-20`)**
  - Run `j516s` as daily driver for 14 consecutive days before authorizing any Phase 1/2 custom R&D or public release announcement

---

## Phase 1 (Post-Burn-In, Optional) — Custom Pure-Wayland `nullg-wm` (Smithay)

- [ ] **3-Week Sunk-Cost Cap:** Must achieve full `niri` `WAYLAND_DEBUG=1` + flicker-free `3456x2234@120Hz` `scale=2` `appledrm` takeover parity within 3 focused weeks, or permanently retain stock `niri` for v1.0
- [ ] Apply Smithay `atomic.rs:132-140` `VRR_ENABLED` readback patch and preserve NVRAM `backlight-nits`
- [ ] Remove `wp_fractional_scale_v1`, ban ambient `ext_data_control_v1`/`wlr_data_control`, and implement the complete Gate 0A empirical protocol floor

---

## Phase 2 (Post-Burn-In, Optional) — Pure-Rust UEFI Loader & PQ Mesh Daemon

- [ ] **`nullg-uki-boot`:** Minimal `no_std` `aarch64-unknown-uefi` UKI/snapshot loader over U-Boot's coherent **`EFI_FILE_PROTOCOL`** scoped strictly to `LoadedImage::device_handle` (replacing raw `fatfs` block writes)
- [ ] **`nullg-diagd` / Mesh Transport:** Optional pure-Rust post-quantum diagnostic & mesh daemon (`libcrux-ml-kem` / `SymCrypt-rs` / `russh` `mlkem768x25519-sha256`) with Lean-verified `diag-rpc-core` read-only telemetry capability isolation
- [ ] **Post-v1.0 Branded Installer (`nullg-mac-installer`):** Fork `aurora-silicon/aurora-installer` (Swift 6.2 + Apple Developer ID notarization + Homebrew tap) only after v0.1 burn-in and public demand warrant the maintenance overhead
