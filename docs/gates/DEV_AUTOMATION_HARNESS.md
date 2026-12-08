# NullG v3.2 — Dev-Only USB Ethernet Initrd Unlock & TB4 Verification Harness

> **Status:** Strictly Opt-In Dev / Lab Profile (`gates/dev-automation/`)  
> **Governance:** [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) — **NEVER** bundled into `overlay/`, `packages/nullg-base`, or public v0.1 images (`0%` Lean proof churn, zero Phase 1/2 scope creep).  
> **Companion Doc:** [`APPENDIX_A_TB4_DIAG.md`](APPENDIX_A_TB4_DIAG.md) (20 Gbps PQ TB4 SSH for live OS).

---

## 1. Why This Architecture Beats KVM-Over-IP on `j516s`

<p align="center">
  <img src="../assets/dev-automation.png" alt="NullG v3.2 Dev-Only USB Ethernet Initrd TinySSH + 20 Gbps PQ TB4 + Root uinput + grim eDP-1 Lab Automation" width="100%" />
</p>

On physical `Mac15,7` (`j516s`), external HDMI/USB-C video outputs are disabled upstream in `linux-aurora` (`aura#636`) and unavailable in `iBoot`/`m1n1`/Limine, and Apple Silicon laptops have no ATX power header. A traditional HDMI KVM therefore degrades into a blind keyboard injector.

Instead, this harness separates pre-boot unlock from live OS builds/verification using deterministic, cryptographically pinned channels:

```mermaid
flowchart LR
  C["Companion Host\n(nullg-lab-runner.py)"] -->|"1. USB Ethernet (:2222)\nTinySSH PQ sntrup761x25519 + Ed25519"| INITRD["j516s Initramfs (aurora-root)\nsystemd-networkd + Rust nullg-initrd-unlock\n-> direct AF_UNIX SOCK_DGRAM (+pass)"]
  INITRD -->|"initrd-switch-root.target\n(auto-stops TinySSH & initrd networkd)"| OS["Live NullG OS (eDP-1 3456x2234@120Hz)\nnullg-login + niri + oo7-daemon"]
  C -->|"2. 20 Gbps PQ TB4 SSH (:22)\nmlkem768x25519-sha256"| OS
  OS -->|"Root-only /run/nullg-dev-uinput\n(0600 root:root ydotoold)"| LOGIN["Automated greeter & ext_session_lock_v1\nunlock (stdin-only, zero argv)"]
  OS -->|"grim Wayland screencopy\n(real internal eDP-1)"| SHOT["Pixel-accurate PNG capture\npulled back via SCP"]
```

---

## 2. Security & TCB Invariants

| Boundary | Hardening Enforcement |
| :--- | :--- |
| **Initramfs TinySSH (`nullg-initrd-tinyssh.socket`)** | Bound strictly to one pinned private IPv4 + port (`2222`), `IPAddressDeny=any` + `IPAddressAllow=<peer-ip>/32` (kernel cgroup BPF), post-quantum hybrid `sntrup761x25519-sha512@openssh.com` + bare `ssh-ed25519` public key only, zero passwords. |
| **Restricted Pure-Rust Initrd Shell (`nullg-initrd-unlock`)** | Native `#![forbid(unsafe_code)]` Rust binary replacing `root`'s login shell **inside the initramfs only** (zero `bash`/`awk`/`sleep`/`systemd-reply-password`). Command allowlisting (`status` / `unlock`) is decided by Lean-4-verified `auth_policy_core::decide_initrd_command`. Reads passphrase strictly from stdin, sends directly to systemd's `AF_UNIX SOCK_DGRAM` ask-password socket, and zeroizes immediately via `zeroize::Zeroize`. |
| **Clean Switch-Root Teardown** | Both `nullg-initrd-tinyssh.socket` and initrd `systemd-networkd` carry `Conflicts=initrd-switch-root.target` and `Before=initrd-switch-root.target`. The initrd `.network` profile is never installed into host `/etc/systemd/network/`. |
| **Root-Only `uinput` (`nullg-dev-uinput.service`)** | Runs `ydotoold` strictly as `root:root` with `/run/nullg-dev-uinput` (`0700`) and `ydotool.sock` (`0600`). The desktop user is **never** added to the `input` group and `/dev/uinput` remains root-only — preserving all `7/7` Gate 0B confinement proofs. |
| **Zero-Secret CLI Hygiene** | Passphrases are never passed on CLI argv, never written to disk, and never logged. `nullg-lab-runner.py` reads either headless 1Password `op://` refs (piped directly to SSH stdin) or interactive `getpass`. |
| **ESP Byte Budget (`511 MiB` `j516s`)** | `tinysshd` + `r8152` + `nullg-initrd-unlock` adds `< 1 MiB` compressed (`zstd`) to `initramfs-linux-aurora.img`. Always verify `nullg-bootctl status` remains `>= 30%` free ESP (`<= 3` slots). |

---

## 3. Quick Start (Companion Host + Physical Target)

### Step 1 — Create Local Lab Config (Untracked)
Copy [`gates/dev-automation/config.example.json`](../../gates/dev-automation/config.example.json) to `~/.config/nullg-lab/config.json` and fill in your local USB Ethernet IP/MAC, companion peer IP, PQ TB4 IP, and optional `op://` secret refs (never commit private IPs or keys).

### Step 2 — Install Harness onto Live NullG Target
With the target booted into NullG and Appendix A PQ TB4 SSH reachable:

```bash
python3 gates/dev-automation/nullg-lab-runner.py install-target --stage-generation
```

This automatically:
1. Snapshots the target via `nullg-dev-guard` (if present),
2. Installs official Arch Linux ARM `[extra]` packages `tinyssh grim ydotool` (zero AUR),
3. Renders and installs `/etc/initcpio/install/nullg-dev-initrd-ssh`, `/etc/mkinitcpio.conf.d/96-nullg-dev-initrd-ssh.conf`, `/etc/systemd/system/nullg-dev-uinput.service`, and `/usr/local/bin/nullg-dev-verify`,
4. Mints ephemeral TinySSH host keys via `tinysshd-makekey` and pins the Ed25519 host key into your companion `known_hosts` file (zero TOFU),
5. Rebuilds `/boot/initramfs-linux-aurora.img`, reports exact initramfs KiB delta, enables `nullg-dev-uinput.service`, and (with `--stage-generation`) stages a reversible NullG generation via `nullg-update --skip-pacman`.

### Step 3 — Hands-Off Reboot, Unlock, Build & Visual Verification

```bash
# Check live stage (OFFLINE / IN_INITRD_LOCKED / OS_GREETER_READY / OS_DESKTOP_ACTIVE)
python3 gates/dev-automation/nullg-lab-runner.py status

# Full cold reboot -> USB Ethernet LUKS unlock -> greeter unlock -> eDP-1 screenshot + lock test
python3 gates/dev-automation/nullg-lab-runner.py reboot-cycle --test-lock --report-json /tmp/reboot-bench.json

# Fast 20 Gbps TB4 source sync -> native aarch64 cargo test/clippy/release -> burn-in + eDP-1 PNG
python3 gates/dev-automation/nullg-lab-runner.py sync-build-test --working-tree --release

# Standalone eDP-1 Wayland screenshot capture
python3 gates/dev-automation/nullg-lab-runner.py screenshot --out /tmp/edp1.png
```

---

## 4. Clean Teardown & Verification

Before freezing a daily-driver image or exiting dev mode, strip every dev-automation artifact and verify `lsinitcpio` is 100% clean:

```bash
# Dry-run preview
python3 gates/dev-automation/nullg-lab-runner.py teardown-target --dry-run

# Execute teardown (removes hook, keys, uinput service, rebuilds initramfs, verifies lsinitcpio)
python3 gates/dev-automation/nullg-lab-runner.py teardown-target
```

Then run `sudo nullg-update --skip-pacman` on target to stage and confirm a clean generation free of initrd SSH.
