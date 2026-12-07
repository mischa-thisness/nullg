# Appendix A — Opt-In TB4/USB4 Post-Quantum Diagnostic Harness (Gate 0A–0C)

> [!CAUTION]
> **STRICTLY OPT-IN DEV PROFILE — NEVER ENABLED IN PUBLIC v0.1 IMAGES:**
> Public NullG v0.1 releases ship with **zero** SSH daemons, **zero** open inbound ports, and a Lean-verified default-deny `nftables` ruleset (`net-policy-core`, strict `input policy drop`).
>
> This runbook and the templates under [`gates/tb4-diag/`](../../gates/tb4-diag/) exist **exclusively** for local, direct-cable hardware bring-up during **Gates 0A, 0B, and 0C** on physical `Mac15,7` (`j516s`) under Executive Council verdict [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md).
>
> - **Zero custom crypto or custom daemons on the Gate 0 critical path:** Uses stock **OpenSSH 10.x**, **`systemd-networkd`**, and **`nftables`** only. Optional pure-Rust `nullg-diagd` (`libcrux-ml-kem` / `russh`) is deferred to Phase 2 (see [`docs/ARCHITECTURE.md` Appendix A.3](../ARCHITECTURE.md#a3-post-v01-evolution--rust--lean-4-verified-diagnostic--mesh-daemon-nullg-diagd)).
> - **Teardown is mandatory:** Remove the harness with [`gates/tb4-diag/teardown-tb4-diag.sh`](../../gates/tb4-diag/teardown-tb4-diag.sh) and destroy the ephemeral bring-up keypair immediately after Gate 0 completes.

---

## 1. Verified Prerequisites & Security Boundary

### Primary-Source Upstream Capabilities
All transport and firewall primitives are verified in upstream `aurora-silicon/linux` (`arch/arm64/configs/aurora_defconfig` and `drivers/net/thunderbolt/main.c`):

| Layer | Verified Upstream Support | Operational Contract |
| :--- | :--- | :--- |
| **USB4 / TB4 P2P NIC** | `CONFIG_USB4=m`, `CONFIG_USB4_APPLE_SOC=m`, `CONFIG_USB4_NET=m` (`thunderbolt-net`) | Creates `thunderbolt0` on XDomain link-up; `tbnet_probe` sets default `MTU = 1500` (`min_mtu = 68`, `max_mtu = 65522`). |
| **USB-C Ethernet Fallback** | `CONFIG_USB_RTL8152=m` (Realtek 1GbE/2.5GbE), `CONFIG_USB_NET_AQC111=m` (Aquantia 5GbE), `CONFIG_USB_USBNET=m` | Plug-and-play P2P fallback reusing identical templates via `--iface <usb-eth-iface> --mtu 1500`. |
| **Post-Quantum SSH KEX** | OpenSSH 10.x (`mlkem768x25519-sha256`, NIST FIPS 203 ML-KEM-768 + X25519 hybrid) | Enforced on **both** target `sshd` and companion `ssh` client; classical-only downgrade is rejected. |
| **Kernel Firewall** | `CONFIG_NF_TABLES=m`, `CONFIG_NF_TABLES_INET=y`, `CONFIG_NFT_CT=m` | `table inet nullg_filter` enforces `input policy drop` and `forward policy drop` on all interfaces except one pinned IPv4 TCP rule. |

### Repository Artifacts

| File | Purpose |
| :--- | :--- |
| [`gates/tb4-diag/templates/10-nullg-tb4.network.tmpl`](../../gates/tb4-diag/templates/10-nullg-tb4.network.tmpl) | Parameterized `systemd-networkd` static `/30` P2P profile (`DHCP=no`, `IPv6AcceptRA=no`, `LinkLocalAddressing=no`, `IPv4Forwarding=no`, zero gateway/DNS). |
| [`gates/tb4-diag/templates/90-nullg-diag-tb4.conf.tmpl`](../../gates/tb4-diag/templates/90-nullg-diag-tb4.conf.tmpl) | Hardened OpenSSH 10.x config pinned strictly to `ListenAddress @TB4_LOCAL_IP@`, `AddressFamily inet`, `KexAlgorithms mlkem768x25519-sha256`, `ssh-ed25519` only, zero passwords/root/forwarding. |
| [`gates/tb4-diag/templates/nullg-diag-tb4.service.tmpl`](../../gates/tb4-diag/templates/nullg-diag-tb4.service.tmpl) | Isolated opt-in systemd unit invoking `sshd -D -e -f /etc/nullg-diag/sshd_config` (`Conflicts=sshd.service sshd.socket`, disabled by default). |
| [`gates/tb4-diag/templates/20-diag-tb4.nft.tmpl`](../../gates/tb4-diag/templates/20-diag-tb4.nft.tmpl) | `DiagTb4` `nftables` drop-in (`inet nullg_filter`) admitting only `iifname "@DIAG_IFACE@" ip saddr @TB4_PEER_IP@ ip daddr @TB4_LOCAL_IP@ tcp dport @DIAG_PORT@ ct state new accept`. |
| [`gates/tb4-diag/render-tb4-diag.sh`](../../gates/tb4-diag/render-tb4-diag.sh) | Parameter validator, template renderer, `authorized_keys` generator, companion CLI emitter, and Linux `--validate` runner (`sshd -t` + `nft -c -f`). |
| [`gates/tb4-diag/teardown-tb4-diag.sh`](../../gates/tb4-diag/teardown-tb4-diag.sh) | Complete cleanup script + `ss -tlnp` / `nft` zero-listener verification gate. |

### Parameter Conventions (Zero Hardcoded Private IPs)
Choose an unused, non-overlapping private `/30` point-to-point IPv4 subnet (RFC 1918, RFC 6598, or RFC 3927) strictly for the direct cable between your companion workstation and target `j516s`:

- `<tb4-local-ip>` — Target `j516s` static IPv4 host address inside your chosen `/30`.
- `<tb4-peer-ip>` — Companion workstation static IPv4 host address inside the same `/30`.
- `<tb4-prefix-len>` — Prefix length (`30` default; `24..31` supported).
- `<diag-iface>` — Target Linux interface (`thunderbolt0` default, or `<usb-eth-iface>` for Fallback 1).
- `<diag-port>` — Diagnostic TCP port (`22` default).
- `<diag-user>` — Non-root target Linux username.

---

## 2. Dedicated Hardware-Scoped Bring-Up Ed25519 Key Plan

Never reuse personal daily SSH keys, GitHub auth/signing keys, or automation/agent keys for Gate 0 bring-up.

### 2.1 Mint an Ephemeral Client Keypair (Companion Workstation)
Generate a passphrase-protected Ed25519 keypair strictly dedicated to this single Gate 0 bring-up window, alongside an isolated `known_hosts` file so your main `~/.ssh/known_hosts` is never polluted:

```bash
# On the companion workstation (Linux/macOS/PowerShell with OpenSSH 10.x)
ssh-keygen -t ed25519 -a 64 \
  -C "nullg-gate0-diag-ephemeral" \
  -f ~/.ssh/nullg-gate0-diag-ed25519

# Confirm local OpenSSH supports mlkem768x25519-sha256 before proceeding
ssh -V
ssh -Q kex | grep mlkem768x25519-sha256
```

Do **not** add `~/.ssh/nullg-gate0-diag-ed25519` permanently to a shared `ssh-agent` or `~/.ssh/config` wildcard block; always invoke `ssh` explicitly with `-i ~/.ssh/nullg-gate0-diag-ed25519 -o IdentitiesOnly=yes`.

### 2.2 Three-Layer Enforcement on Target `j516s`
1. **L3/L4 Firewall (`20-diag-tb4.nft`):** Accepts TCP `@DIAG_PORT@` exclusively from `@TB4_PEER_IP@` arriving on `@DIAG_IFACE@` toward `@TB4_LOCAL_IP@`.
2. **Daemon Layer (`90-nullg-diag-tb4.conf`):** Binds strictly to `ListenAddress @TB4_LOCAL_IP@`, enforces `AllowUsers @DIAG_USER@@@TB4_PEER_IP@`, `KexAlgorithms mlkem768x25519-sha256`, `PubkeyAcceptedAlgorithms ssh-ed25519`, `AuthenticationMethods publickey`, `DisableForwarding yes`, and uses a dedicated ephemeral host key at `/etc/nullg-diag/ssh_host_ed25519_key`.
3. **Key-Option Layer (`/etc/nullg-diag/authorized_keys`):** Owned by `root:<diag-user-group>` mode `0640` (readable by `sshd` under `StrictModes yes`, unmodifiable by `<diag-user>`) with mandatory option constraints rendered automatically by `render-tb4-diag.sh`:

```text
from="<tb4-peer-ip>",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-user-rc ssh-ed25519 <base64-pubkey> nullg-gate0-diag-ephemeral
```

*(Note: `no-pty` / bare `restrict` is intentionally omitted so interactive triage shells and interactive `sudo-rs` password prompts function over the diagnostic session while all forwarding and `~/.ssh/rc` execution stay disabled.)*

### 2.3 Post-Gate-0 Key Destruction Checklist
Execute immediately after Gate 0A–0C finishes:
- [ ] Run `sudo gates/tb4-diag/teardown-tb4-diag.sh` on `j516s` (deletes `/etc/nullg-diag/ssh_host_ed25519_key*` and `/etc/nullg-diag/authorized_keys`).
- [ ] Evict the ephemeral key from any running companion `ssh-agent` (`ssh-add -d ~/.ssh/nullg-gate0-diag-ed25519`).
- [ ] Delete `~/.ssh/nullg-gate0-diag-ed25519`, `~/.ssh/nullg-gate0-diag-ed25519.pub`, and `~/.ssh/nullg-gate0-known_hosts` on the companion workstation.
- [ ] Confirm `ssh-add -L` shows zero `nullg-gate0-diag` keys.

---

## 3. Parameterized Setup Flow (`thunderbolt0` P2P + PQ OpenSSH + `DiagTb4`)

### Step 1 — Connect Cable & Align MTU on the Companion Workstation

Connect a certified **Thunderbolt 4 / USB4** cable directly between the companion workstation's USB4/TB4 port and `j516s`. Configure a static IPv4 address `<tb4-peer-ip>/<tb4-prefix-len>` on the companion's USB4 P2P network adapter with **no default gateway, no DNS servers, and IP forwarding disabled**.

> [!IMPORTANT]
> **Windows ↔ Linux USB4 P2P MTU Interoperability (Critical Check):**
> Microsoft's `usb4p2pnetadapter.sys` (`USB4(TM) P2P Network Adapter`) defaults to **`MTU = 62000`**, whereas Linux `thunderbolt-net` (`drivers/net/thunderbolt/main.c`) initializes **`MTU = 1500`** (`min_mtu = 68`, `max_mtu = 65522`).
>
> Leaving a `62000` ↔ `1500` mismatch across the direct link can cause small probes to succeed while **ML-KEM-768 hybrid KEX packets (~1.2 KB+ encapsulation key + framing)** or large `WAYLAND_DEBUG=1` transfers stall or suffer asymmetric drops under Windows LSOv2/TCP segmentation. Align both sides before connecting:
> - **Option A (Zero Windows host mutations — recommended for Windows USB4 P2P):** Pass **`--mtu 62000`** to `render-tb4-diag.sh` on `j516s` so Linux `thunderbolt0` matches Windows' native `62000` MTU (supported natively up to `65522` in `tbnet_probe`).
> - **Option B (Universal `1500` alignment):** Keep default `--mtu 1500` on Linux and set the companion Windows adapter MTU to `1500` in an elevated shell (`netsh interface ipv4 set subinterface "<usb4-p2p-adapter>" mtu=1500 store=active`).

### Step 2 — Confirm Target Prerequisites on `j516s`

From the local `j516s` console (or `alacritty`), confirm kernel modules, OpenSSH 10.x PQ support, and that stock `sshd.service` stays masked:

```bash
# Confirm OpenSSH 10.x + mlkem768x25519-sha256 on target
ssh -V
ssh -Q kex | grep mlkem768x25519-sha256

# Confirm thunderbolt-net module & interface enumeration after plugging cable
sudo modprobe thunderbolt-net
ip -br link show thunderbolt0

# Confirm stock sshd stays masked/inactive (never run alongside nullg-diag-tb4)
sudo systemctl mask --now sshd.service sshd.socket 2>/dev/null || true
```

### Step 3 — Render & Validate Harness Files on `j516s`

Transfer **only** the public key (`nullg-gate0-diag-ed25519.pub`) to `j516s`, then render and validate all drop-ins into a staging directory first:

```bash
# Example using default MTU 1500 (or pass --mtu 62000 to match Windows USB4 P2P default)
sudo ./gates/tb4-diag/render-tb4-diag.sh \
  --local-ip <tb4-local-ip> \
  --peer-ip <tb4-peer-ip> \
  --prefix-len 30 \
  --iface thunderbolt0 \
  --mtu 1500 \
  --port 22 \
  --user <diag-user> \
  --pubkey /tmp/nullg-gate0-diag-ed25519.pub \
  --out-dir /tmp/rendered-tb4-diag \
  --validate
```

`render-tb4-diag.sh` enforces:
- Strict RFC 1918 / RFC 6598 / RFC 3927 IPv4 validation (rejects `0.0.0.0`, loopback, multicast, public IPs, mismatched subnets, network/broadcast addresses, and identical local/peer IPs).
- Strict non-root username and non-loopback Linux interface name validation.
- Strict single-line `ssh-ed25519` public key validation (rejects RSA/ECDSA or accidental private keys).
- Linux `--validate` dry-run executing `sshd -t` (confirming `mlkem768x25519-sha256` support) and `nft -c -f`.

### Step 4 — Install, Mint Ephemeral Host Key & Activate Transiently

Run the exact installation commands printed by `render-tb4-diag.sh` (using interactive `sudo-rs`, zero `NOPASSWD`):

```bash
sudo install -d -o root -g root -m 0755 /etc/nullg-diag /etc/nullg-diag/sshd_config.d /etc/nftables.d
sudo install -o root -g root -m 0644 /tmp/rendered-tb4-diag/etc/systemd/network/10-nullg-tb4.network /etc/systemd/network/10-nullg-tb4.network
sudo install -o root -g root -m 0644 /tmp/rendered-tb4-diag/etc/nullg-diag/sshd_config /etc/nullg-diag/sshd_config
sudo install -o root -g root -m 0644 /tmp/rendered-tb4-diag/etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf /etc/nullg-diag/sshd_config.d/90-nullg-diag-tb4.conf
sudo install -o root -g "$(id -gn <diag-user>)" -m 0640 /tmp/rendered-tb4-diag/etc/nullg-diag/authorized_keys /etc/nullg-diag/authorized_keys
sudo install -o root -g root -m 0644 /tmp/rendered-tb4-diag/etc/systemd/system/nullg-diag-tb4.service /etc/systemd/system/nullg-diag-tb4.service
sudo install -o root -g root -m 0644 /tmp/rendered-tb4-diag/etc/nftables.d/20-diag-tb4.nft /etc/nftables.d/20-diag-tb4.nft

# Mint dedicated ephemeral host key (destroyed on teardown)
sudo ssh-keygen -t ed25519 -N "" -C "nullg-gate0-ephemeral-host" -f /etc/nullg-diag/ssh_host_ed25519_key
sudo chmod 0600 /etc/nullg-diag/ssh_host_ed25519_key
sudo ssh-keygen -lf /etc/nullg-diag/ssh_host_ed25519_key.pub

# Validate live paths and activate link + firewall + transient sshd
sudo sshd -t -f /etc/nullg-diag/sshd_config
sudo nft -c -f /etc/nftables.d/20-diag-tb4.nft
sudo systemctl daemon-reload
sudo networkctl reload

# If /etc/nftables.conf already defines inet nullg_filter and includes /etc/nftables.d/*.nft:
#   sudo nft -f /etc/nftables.conf
# Otherwise (standalone Gate 0A before net-policy-core exists):
sudo nft delete table inet nullg_filter 2>/dev/null || true
sudo nft -f /etc/nftables.d/20-diag-tb4.nft

# Start transiently for this boot (avoid `enable` unless persisting across Gate 0C reboot tests)
sudo systemctl start nullg-diag-tb4.service
rm -rf /tmp/rendered-tb4-diag /tmp/nullg-gate0-diag-ed25519.pub
```

Record the printed Ed25519 host key SHA-256 fingerprint visually on `j516s` so you can verify it out-of-band on first connection (TOFU verification).

---

## 4. Verification & Negative Testing Checklist

Run **every** check below before trusting the diagnostic channel for Gate 0A–0C capture.

### 4.1 Verify Target Listener Scope (`ss -tlnp`)
```bash
sudo ss -tlnp
```
**Pass Criterion:** `sshd` appears **only** bound to `<tb4-local-ip>:<diag-port>` (`0.0.0.0:<diag-port>` and `[::]:<diag-port>` MUST NOT appear).

### 4.2 Verify Firewall State (`nft`)
```bash
sudo nft list table inet nullg_filter
```
**Pass Criterion:**
- `chain input` has `policy drop;`
- `chain forward` has `policy drop;`
- Exactly one inbound accept rule exists for `iifname "<diag-iface>" ip saddr <tb4-peer-ip> ip daddr <tb4-local-ip> tcp dport <diag-port> ct state new counter accept comment "nullg-diag-tb4: dev-only Gate 0A-0C"`.

> [!NOTE]
> **Inbound ICMP (`ping`) Is Intentionally Dropped:**
> Because `DiagTb4` opens only TCP `<diag-port>`, `ping <tb4-local-ip>` from the companion workstation is **expected to time out**. Verify L3 reachability via `ssh -vvv` below (and inspect the `counter packets` value in `sudo nft list table inet nullg_filter`), or run outbound `ping -c 3 -I <diag-iface> <tb4-peer-ip>` from `j516s` (which succeeds via `ct state established,related accept`).

### 4.3 Verify Post-Quantum Key Exchange (`ssh -vvv`)
From the companion workstation:

```bash
ssh -vvv -p <diag-port> \
  -i ~/.ssh/nullg-gate0-diag-ed25519 \
  -o IdentitiesOnly=yes \
  -o KexAlgorithms=mlkem768x25519-sha256 \
  -o HostKeyAlgorithms=ssh-ed25519 \
  -o PubkeyAcceptedAlgorithms=ssh-ed25519 \
  -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no \
  -o ForwardAgent=no \
  -o ForwardX11=no \
  -o ClearAllForwardings=yes \
  -o AddressFamily=inet \
  -o UserKnownHostsFile=~/.ssh/nullg-gate0-known_hosts \
  <diag-user>@<tb4-local-ip> 'uname -a; ip -4 -br addr show dev <diag-iface>'
```

**Pass Criteria in `-vvv` Output:**
1. Host key fingerprint matches the SHA-256 fingerprint printed on `j516s` in Step 4.
2. Output explicitly contains:
   - `debug1: kex: algorithm: mlkem768x25519-sha256`
   - `debug1: Server host key: ssh-ed25519 SHA256:...`

### 4.4 Negative Control 1 — Classical KEX Downgrade Rejection
Confirm the target rejects non-PQ key exchange:

```bash
ssh -p <diag-port> \
  -i ~/.ssh/nullg-gate0-diag-ed25519 \
  -o IdentitiesOnly=yes \
  -o KexAlgorithms=curve25519-sha256 \
  -o UserKnownHostsFile=~/.ssh/nullg-gate0-known_hosts \
  <diag-user>@<tb4-local-ip>
```
**Pass Criterion:** Immediate failure with `Unable to negotiate with <tb4-local-ip> port <diag-port>: no matching key exchange method found. Their offer: mlkem768x25519-sha256`.

### 4.5 Negative Control 2 — Wi-Fi / LAN Ingress Drop Test
Determine the target's Wi-Fi / LAN IP (`<target-lan-ip>`) on `j516s` (`ip -4 -br addr`), then probe from the companion workstation (or another host on the LAN):

```bash
# Must time out / fail to connect (both sshd ListenAddress and nftables input drop block it)
ssh -p <diag-port> -o ConnectTimeout=5 <diag-user>@<target-lan-ip>
```
**Pass Criterion:** Connection times out (`Connection timed out`) with zero response; `sudo journalctl -u nullg-diag-tb4.service` logs zero connection attempts from Wi-Fi/LAN.

### 4.6 Gate 0A Telemetry Pull Example
Once verified, pull `aurora-diag` snapshots and `WAYLAND_DEBUG=1` traces cleanly over the PQ link:

```bash
# Stream dmesg GPU fault check over PQ SSH
ssh -p <diag-port> -i ~/.ssh/nullg-gate0-diag-ed25519 -o IdentitiesOnly=yes \
  -o KexAlgorithms=mlkem768x25519-sha256 -o UserKnownHostsFile=~/.ssh/nullg-gate0-known_hosts \
  <diag-user>@<tb4-local-ip> 'journalctl -b -k --grep="agx|drm|gpu|fault|panic" --no-pager'

# Pull captured WAYLAND_DEBUG=1 trace via SFTP/SCP
scp -P <diag-port> -i ~/.ssh/nullg-gate0-diag-ed25519 -o IdentitiesOnly=yes \
  -o KexAlgorithms=mlkem768x25519-sha256 -o UserKnownHostsFile=~/.ssh/nullg-gate0-known_hosts \
  <diag-user>@<tb4-local-ip>:/tmp/wayland-debug.log ./gate0a-wayland-debug.log
```

---

## 5. Layered Fallback Playbooks

### Fallback 1 — Direct USB-C Ethernet (2.5GbE / 1GbE) P2P Link

**When to use:**
- `thunderbolt0` fails to appear over USB4 XDomain on initial boot.
- Windows `usb4p2pnetadapter.sys` ↔ Linux `thunderbolt-net` exhibits carrier flaps across `s2idle` cycles or MTU/LSO quirks that delay Gate 0A triage.

**Kernel Driver Support (Verified in `aurora_defconfig`):**
- Realtek RTL8153 / RTL8156 (1GbE / 2.5GbE USB-C adapters): `CONFIG_USB_RTL8152=m`
- Aquantia / Marvell AQC111U (5GbE USB-C adapters): `CONFIG_USB_NET_AQC111=m`
- Generic CDC/USB Ethernet core: `CONFIG_USB_USBNET=m`

**Procedure (Exact Same Security Posture — Zero Template Edits):**
1. Connect a direct Ethernet cable between a USB-C 2.5GbE/1GbE adapter on `j516s` and a dedicated Ethernet port / USB-C Ethernet adapter on the companion workstation.
2. Identify the new interface name on `j516s`:
   ```bash
   ip -br link
   # Example predictable name: enp... or eth...
   ```
3. Re-render the exact same templates with `--iface <usb-eth-iface>` and `--mtu 1500`:
   ```bash
   sudo ./gates/tb4-diag/render-tb4-diag.sh \
     --local-ip <tb4-local-ip> \
     --peer-ip <tb4-peer-ip> \
     --prefix-len 30 \
     --iface <usb-eth-iface> \
     --mtu 1500 \
     --port 22 \
     --user <diag-user> \
     --pubkey /tmp/nullg-gate0-diag-ed25519.pub \
     --out-dir /tmp/rendered-tb4-diag \
     --validate
   ```
4. Re-install `10-nullg-tb4.network` and `20-diag-tb4.nft`, reload `systemd-networkd` and `nftables`, and restart `nullg-diag-tb4.service`.
5. Configure the companion Ethernet adapter statically to `<tb4-peer-ip>/30` (MTU `1500`, no gateway, no DNS, no forwarding) and re-run Section 4 verification.

---

### Fallback 2 — Pre-Kernel Layer-0 Rescue (`macvdmtool` / `tuxvdmtool` USB-C VDM Serial Console & RecoveryOS)

**When to use:**
`thunderbolt-net` and USB Ethernet drivers initialize only **after** `linux-aurora` boots and starts `systemd`. If `j516s` hangs on a black screen during `aura` (`m1n1`), `uboot-aurora`, Limine, initramfs LUKS2 unlock, or early kernel panic, use Layer-0 rescue.

#### Path 2A — Apple-Silicon-to-Apple-Silicon USB-PD VDM UART (`macvdmtool` / `tuxvdmtool`)
> [!NOTE]
> **Host Hardware Requirement:** Both [`AsahiLinux/macvdmtool`](https://github.com/AsahiLinux/macvdmtool) (macOS host via IOKit) and [`AsahiLinux/tuxvdmtool`](https://github.com/AsahiLinux/tuxvdmtool) (Linux host via `cd321x` I2C mux) require a **second Apple Silicon Mac** as the debug host (or a dedicated external Apple-VDM USB-PD debug controller). Standard x86 Windows/Linux USB-C ports lack Apple's Ace2/CD3217 PD host controller and cannot issue `0x5AC` vendor-defined messages directly.

**Physical Wiring (`Mac15,7` / `j516s` 16" MacBook Pro):**
- **Target DFU/Debug Port:** Use the **USB-C port immediately next to the MagSafe connector** on `j516s` (and the designated DFU port on the second Apple Silicon host).
- **Cable Requirement:** For `serial` UART mode, you **MUST** use a **USB 3.x SuperSpeed** or **Thunderbolt 3/4** Type-C cable (standard USB 2.0 charging cables omit the SBU1/SBU2 wires required to mux the 1.2V UART lines and only support `dfu` / `debugusb`).

**Option 1 — Second Apple Silicon Host Running macOS (`macvdmtool`):**
```bash
# Build once (requires Xcode Command Line Tools)
git clone https://github.com/AsahiLinux/macvdmtool.git && cd macvdmtool && make

# Hard-reboot j516s directly into hardware serial console mode (proper timing)
sudo ./macvdmtool reboot serial

# Attach to local serial console (115200 8N1) in another terminal
screen /dev/cu.debug_console 115200
# Or use with aura / m1n1 proxyclient:
# export M1N1DEVICE=/dev/cu.debug_console
```

**Option 2 — Second Apple Silicon Host Running Linux (`tuxvdmtool`):**
```bash
# Build once (Rust cargo)
git clone https://github.com/AsahiLinux/tuxvdmtool.git && cd tuxvdmtool && cargo build --release

# Discover USB-C connector labels or cd321x I2C bus (bus numbers are not stable across boots)
grep -a 'USB-C ' /sys/class/i2c-dev/i2c-?/device/*/of_node/connector/label
grep cd321x /sys/class/i2c-dev/i2c-?/device/?-0038/name

# Reboot j516s into hardware serial console mode via matching connector label
sudo ./target/release/tuxvdmtool --connector "<usb-c-dfu-label>" reboot serial

# Attach to local UART device
screen /dev/ttySAC0 115200
# Or: export M1N1DEVICE=/dev/ttySAC0
```

Supported VDM subcommands on both tools: `serial`, `reboot serial`, `reboot`, `dfu` (enters Apple DFU restore mode), `debugusb` (`macvdmtool`).

#### Path 2B — Companion Host Is x86 Windows / Linux (No Second Apple Silicon Mac Available)
If your companion workstation is an x86 Windows/Linux machine without a second Apple Silicon Mac or external Apple-VDM dongle:
1. **Local Framebuffer & Limine Boot Menu:** Reboot `j516s` and use the on-screen Limine menu to select the previous confirmed generation or append `systemd.unit=rescue.target` / remove `quiet` to inspect early boot logs directly on the `j516s` display.
2. **macOS Startup Options / RecoveryOS Fallback:** Power off `j516s`, then **press and hold the power button** until *"Loading startup options"* appears. Boot back into macOS (or macOS Recovery Terminal) to inspect the FAT32 ESP (`limine.conf`, `m1n1/boot.bin` vs `m1n1/boot.bin.old`) and run `fsck_msdos` without risking the macOS APFS volume.
3. **Optional External VDM Hardware:** If repeated pre-kernel black-screen debugging is required from an x86 host, connect an external Apple-VDM USB-PD controller (e.g., Central Scrutinizer) to the `j516s` DFU port next to MagSafe.

---

## 6. Clean Teardown & Post-Gate-0 Verification Checklist

Immediately after Gates 0A–0C complete (and **always** before any daily-driver burn-in or image capture), tear down the diagnostic profile completely.

### 6.1 Preview & Execute Teardown on `j516s`
```bash
# Optional dry-run preview
./gates/tb4-diag/teardown-tb4-diag.sh --dry-run

# Execute teardown + automated verification gate (interactive sudo-rs)
sudo ./gates/tb4-diag/teardown-tb4-diag.sh
```

`teardown-tb4-diag.sh` automatically:
1. Stops, disables, and removes `/etc/systemd/system/nullg-diag-tb4.service` (`systemctl daemon-reload`).
2. Removes `/etc/nftables.d/20-diag-tb4.nft`, reloads `/etc/nftables.conf` if valid, and explicitly deletes any live `nullg-diag-tb4` rule handles from `inet nullg_filter input` while preserving `policy drop`.
3. Removes `/etc/systemd/network/10-nullg-tb4.network`, reloads `systemd-networkd`, and flushes diagnostic addresses from `<diag-iface>`.
4. Deletes `/etc/nullg-diag/` (ephemeral host key, `authorized_keys`, `sshd_config*`) and `/run/nullg-diag-tb4/`.
5. Fails closed (non-zero exit) if `ss -tlnp` shows **any** `sshd` process or listener on `<diag-port>`, if any diagnostic file survives, or if any `nullg-diag-tb4` rule remains in `nft list ruleset`.

### 6.2 Final Sign-Off Checklist
- [ ] `teardown-tb4-diag.sh` exited `0` with `[OK] Target-side teardown and listener verification PASSED`.
- [ ] `sudo ss -tlnp` confirms **zero** SSH listeners on all interfaces (`thunderbolt0`, Wi-Fi, loopback, wildcard).
- [ ] `systemctl status nullg-diag-tb4.service sshd.service` confirms both are inactive/not-found or masked.
- [ ] `sudo nft list ruleset` confirms default-deny `input policy drop` with zero SSH ingress rules.
- [ ] Ephemeral Gate 0 client keypair (`nullg-gate0-diag-ed25519*`) and temporary `known_hosts` deleted from the companion workstation (Section 2.3).
- [ ] Direct TB4/USB4 diagnostic cable disconnected (or companion adapter reverted if temporary).
