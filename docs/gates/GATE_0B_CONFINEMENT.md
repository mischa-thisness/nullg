# Gate 0B — Adversarial Confinement Design & Verification Runbook

> **Governing Verdict:** Executive Council [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) (`PIVOT`, 93% confidence, `security` owner)  
> **Stage:** Gate 0B (Days 3–5, executes immediately after Gate 0A passes on physical `Mac15,7` / `j516s`)  
> **Hard Discipline:** Gate 0B uses **zero custom Rust crates or Lean 4 proof code**. Confinement is validated empirically using `linux-aurora`'s native Landlock/UserNS kernel features, `sudo-rs`, systemd service hardening for `_opbroker`, and `bubblewrap` (`bwrap`) agent-subshell isolation before Phase 0 packages `nullg-opbroker` and `nullg-confinement` in stable Rust.

---

## 1. Threat Model & Verification Boundary

Gate 0B closes the highest-blast-radius privilege and prompt-injection chains identified during Executive Council audit `CNL-20261207-A518`:

1. **Eliminates passwordless root/control-plane takeover:** Abolishes `NOPASSWD` across root escalation, `/boot/efi` mutations, `pacman`/`nullg-update`, `nullg-bootctl`, `nftables`, and `snapper` deletion.
2. **Eliminates unreviewed AUR build exposure:** Removes `paru` (and all AUR helpers) from the base image; optional AUR building is isolated behind a zero-`sudo`, zero-secret `_aurbuild` account.
3. **Eliminates ambient 1Password service-account credentials:** Removes `OP_SERVICE_ACCOUNT_TOKEN` from UID 1000 shell, systemd user, GUI, and Chromium environments; isolates the token (`0600`) under a dedicated `_opbroker` system user with Unix socket activation.
4. **Confines Antigravity agent tool-execution subshells:** Wraps agent shells with `bwrap` (and verifies Landlock kernel ABI readiness for Phase 0 `nullg-confinement`) so prompt-injected or misbehaving agent commands **cannot**:
   - read `OP_SERVICE_ACCOUNT_TOKEN` or `~/.config/op`,
   - connect to `oo7-daemon` (`org.freedesktop.secrets`) over `DBUS_SESSION_BUS_ADDRESS` or `/run/user/$UID/bus`,
   - drive or inspect the compositor via `NIRI_SOCKET` / `HYPRLAND_INSTANCE_SIGNATURE` / `/run/user/$UID/niri.*.sock`,
   - read Chromium profiles (`~/.config/chromium`), Antigravity local storage (`~/.config/Antigravity`), keyrings (`~/.local/share/keyrings`), SSH/GPG keys, or `/run/nullg-opbroker/broker.sock`,
   - mutate `/boot/efi`, `/.snapshots`, or `/etc/nftables.conf`,
   - escalate to UID 0 (`sudo -n`, `sudo-rs -n`, `pkexec`, or retained capabilities).

### Honest Residual Boundary (Per [`VERIFICATION.md`](../../VERIFICATION.md))

- **What Gate 0B guarantees:** Untrusted commands running inside Antigravity's confined agent terminal/subshell are fail-closed isolated from secrets, `oo7-daemon`, compositor IPC, Chromium profiles, `_opbroker`, ESP/snapshots/firewall, and UID 0 — while preserving workspace read/write, `git`, compilers, and UID 1000 GUI OAuth (`antigravity://` + `xdg-desktop-portal` + `oo7-daemon`) for the parent Electron/Chromium GUI processes.
- **What Gate 0B explicitly does NOT claim:** Antigravity's parent Electron GUI process and ALARM Chromium continue to share desktop UID 1000 with login-unlocked `oo7-daemon` and outbound HTTPS `443` so OAuth and Secret Service persistence remain functional. A full Chromium/Electron renderer exploit executing *outside* the confined agent subshell still operates inside UID 1000. Per `CNL-20261207-A518`'s armed **Contrarian dissent trigger**, any demonstrated renderer/MCP secret escape immediately re-opens `/council` for `wp_security_context_v1` cross-UID or microVM compartmentalization prior to public v1.0 release.

---

## 2. Live Kernel Capability Gate (`/proc/config.gz`)

### Upstream Primary-Source Baseline

Verified against live upstream commits on `2026-12-07`:
- `aurora-silicon/alarm-aurora @ edb366d24b56c263102e775d9720328e49edf14a` (`packages/linux-aurora/config`)
- `aurora-silicon/linux @ 403bd959de3818734301c445d1b524a853caa348` (`arch/arm64/configs/aurora_defconfig`)

| Kernel Option | Upstream `linux-aurora/config` | Upstream `aurora_defconfig` | Gate 0B/0C Requirement |
| :--- | :---: | :---: | :--- |
| `CONFIG_IKCONFIG` / `CONFIG_IKCONFIG_PROC` | `=y` / `=y` | *(distro-enabled)* | Required so `/proc/config.gz` is readable on live `j516s` |
| `CONFIG_SECURITY_LANDLOCK` | `=y` (`_LOG=y`) | `=y` | **Mandatory** — kernel LSM confinement floor (`landlock` in `/sys/kernel/security/lsm`) |
| `CONFIG_USER_NS` | `=y` | `=y` | **Mandatory** — unprivileged `bwrap` user/mount/PID/IPC namespaces without setuid root |
| `CONFIG_OVERLAY_FS` | `=m` | `=m` | **Mandatory (Gate 0C)** — requires explicit `add_module overlay` in `mkinitcpio` |
| `CONFIG_ZRAM` | `=m` (`ZSTD=y`, `LZ4=y`) | `=m` (`ZSTD=y`, `LZ4=y`) | **Mandatory** — 18 GB unified RAM OOM hygiene |
| `CONFIG_USB4` / `CONFIG_USB4_NET` | `=m` / `=m` | `=m` / `=m` | **Required (Appendix A)** — opt-in TB4/USB4 P2P bring-up diagnostics |
| `CONFIG_BTRFS_FS` / `CONFIG_DM_CRYPT` | `=m` / `=m` | `=y` / `=m` | **Mandatory (Gate 0C)** — LUKS2 + `aurora-btrfs-v1` root & snapshots |

### Live Hardware Verification

On physical `j516s`, Gate 0B MUST confirm the running kernel matches the source-verified flags (not merely a static config file):

```bash
zgrep -E '^CONFIG_(SECURITY_LANDLOCK|USER_NS|OVERLAY_FS|ZRAM|USB4|USB4_NET|BTRFS_FS|DM_CRYPT)=' /proc/config.gz
cat /sys/kernel/security/lsm
sysctl kernel.unprivileged_userns_clone 2>/dev/null || true
```

**Pass Condition:** `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_OVERLAY_FS=[ym]`, `CONFIG_ZRAM=[ym]`, `CONFIG_USB4_NET=[ym]`, and `landlock` appears in `/sys/kernel/security/lsm`.

---

## 3. Zero-`NOPASSWD` `sudo-rs` Policy & Base-Image `paru` Exclusion

### A. Zero-`NOPASSWD` `sudo-rs` Contract

Template: [`gates/gate-0b/templates/10-nullg-sudoers.conf`](../../gates/gate-0b/templates/10-nullg-sudoers.conf) (install to `/etc/sudoers.d/10-nullg-sudoers` with `0440 root:root`, validated via `visudo -cf`).

- **Interactive authentication is mandatory** (`sudo-rs` password prompt or `polkit` agent) for ALL privileged control-plane operations:
  - UID 0 shell / arbitrary root execution
  - Any `/boot/efi` or `/boot` mount/write/rename (`aurora-limine-*`, `aurora-ubootvar`, `update-m1n1`, `nullg-bootctl`)
  - Package installs and OS updates (`pacman`, `nullg-update`)
  - Firewall policy mutations (`nft`, `/etc/nftables.conf`)
  - Snapshot creation/deletion/rollback promotion (`snapper`, `btrfs subvolume`)
- **Zero `NOPASSWD` exceptions** anywhere under `/etc/sudoers` or `/etc/sudoers.d/`. Note that `aurora-firstboot` enables `wheel` sudo; Gate 0B audits `/etc/sudoers` and every drop-in under `/etc/sudoers.d/` to guarantee no `NOPASSWD` rule remains from base packages or desktop installers.
- **What stays passwordless without `sudoers`:** Non-destructive active local-seat hardware actions handled directly by `systemd-logind` / udev ACLs (suspend, poweroff/reboot when no other sessions exist, panel brightness via `backlight`, audio mixer volume). None of these grant root or touch persistent boot/security state.

### B. Base-Image `paru` Exclusion & Optional `_aurbuild` Isolation Contract

- **`paru` (and `yay` or any AUR helper) MUST NOT be installed in the NullG base image.** Running an AUR helper under UID 1000 executes arbitrary third-party `PKGBUILD` shell scripts in the same UID as `oo7-daemon`, Chromium profiles, and `wheel` sudo caching.
- **Optional isolated `_aurbuild` contract (post-Gate 0B opt-in only):**
  1. Dedicated non-login build user `_aurbuild` (`useradd --system --create-home --home-dir /var/lib/nullg-aurbuild --shell /usr/bin/nologin _aurbuild`), explicitly **NOT** in `wheel`, `nullg-opbroker`, or `audio`/`video`.
  2. Builds run inside a dedicated `systemd-run --uid=_aurbuild` / `bwrap` unit with `PrivateTmp=yes`, `ProtectHome=yes`, and zero access to UID 1000 `$HOME` or `/run/user/1000`.
  3. Resulting `.pkg.tar.zst` artifacts are written into `/var/cache/nullg-aurbuild/out/` for human inspection (`tar -tvf` / `PKGBUILD` diff) and installed only via an explicit interactive `sudo pacman -U <pkg>` from a human terminal outside any agent subshell.

---

## 4. `_opbroker` Isolation Design (Gate 0B Prototype & Target Architecture)

### Why Ambient `OP_SERVICE_ACCOUNT_TOKEN` Fails Threat Modeling

Exporting `OP_SERVICE_ACCOUNT_TOKEN` in `~/.config/fish/config.fish`, `/etc/environment`, or `systemd --user` makes the full 1Password service-account credential readable from `/proc/<pid>/environ` and inherited by every child shell, language server, MCP tool, or prompt-injected agent subprocess.

### Target Architecture (`_opbroker` User + Socket Activation)

Declarative systemd unit templates:
- [`gates/gate-0b/templates/nullg-opbroker.socket`](../../gates/gate-0b/templates/nullg-opbroker.socket)
- [`gates/gate-0b/templates/nullg-opbroker.service`](../../gates/gate-0b/templates/nullg-opbroker.service)

1. **System Identity & Token Storage:**
   - Dedicated system account `_opbroker` and caller group `nullg-opbroker` (human UID 1000 belongs to `nullg-opbroker` only when explicitly opting into brokered `op` access; agent subshells still cannot reach the socket because `/run/nullg-opbroker` is tmpfs-masked in their mount namespace!).
   - Token file: `/etc/nullg-opbroker/service-token` owned `_opbroker:_opbroker`, mode **`0600`**, inside `/etc/nullg-opbroker` (`0700 _opbroker:_opbroker`).
   - Loaded strictly through systemd's **`LoadCredential=op_token:/etc/nullg-opbroker/service-token`** (`%d/op_token` inside the private service mount namespace) — never passed via environment variables or command-line arguments.
2. **Socket Activation & Peer Verification (`/run/nullg-opbroker/broker.sock`):**
   - `nullg-opbroker.socket` binds `/run/nullg-opbroker/broker.sock` (`DirectoryMode=0750`, `SocketMode=0660`, `SocketUser=_opbroker`, `SocketGroup=nullg-opbroker`, `PassCredentials=yes`).
   - Phase 0 stable-Rust `nullg-opbroker` daemon (`#![forbid(unsafe_code)]` outside minimal `SO_PEERCRED` wrapper crate) enforces on every connection:
     - **`SO_PEERCRED` identity check:** Extracts peer `uid`, `gid`, and `pid`; rejects UID 0 fallback or unauthorized groups.
     - **Peer `/proc/<pid>/exe` & `/proc/<pid>/cgroup` audit:** Rejects connections from Chromium/Electron renderer binaries or agent-subshell cgroups/namespaces (`NULLG_CONFINED` / isolated PID namespace).
     - **Strict secret-reference allowlist:** Reads root-owned `0644 /etc/nullg-opbroker/allowlist.toml` permitting only explicit `op://<vault>/<item>/<field>` references (never `op item list`, `op vault list`, or raw `OP_SERVICE_ACCOUNT_TOKEN` reflection).
     - **Rate limiting:** Per-UID token bucket (e.g., 10 requests/min burst 3) to prevent bulk secret scraping.
     - **Non-secret structured audit log:** Emits JSON journal records (`timestamp`, `peer_uid`, `peer_pid`, `peer_exe`, `peer_cgroup`, `requested_ref`, `decision: allow|deny`, `reason`) to `journald` — **never logging secret payloads**.
3. **Gate 0B Pre-Rust Validation Scope:**
   - Because **zero custom Rust code** is permitted before Gates 0A–0C pass, Gate 0B verifies the OS-level isolation perimeter using the declarative systemd units + `/etc/nullg-opbroker/service-token` (`0600 _opbroker:_opbroker`) + empty/sentinel test socket (or `systemd-socket-proxyd`/deny stub) to prove:
     1. Zero ambient `OP_SERVICE_ACCOUNT_TOKEN` exists anywhere in UID 1000 processes or shell profiles.
     2. UID 1000 cannot read `/etc/nullg-opbroker/service-token` (`EACCES`).
     3. Confined agent subshells cannot see or connect to `/run/nullg-opbroker/broker.sock` (`ENOENT`).

---

## 5. Landlock / `bwrap` Agent-Subshell Wrapper Design

Wrapper script: [`gates/gate-0b/nullg-agent-shell.sh`](../../gates/gate-0b/nullg-agent-shell.sh)

### How It Integrates With Antigravity Without Breaking GUI OAuth

```text
UID 1000 Desktop Session (niri, Wayland-only)
├── oo7-daemon (org.freedesktop.secrets on /run/user/1000/bus)
├── xdg-desktop-portal (antigravity:// URI + browser OAuth callback)
├── ALARM Chromium 152 (GUI OAuth, ~/.config/chromium)
└── Antigravity v2.38.0 (Electron/44.9.1 GUI main process — retains OAuth & oo7-daemon)
    └── Agent Terminal / Tool Execution Subshell
        └── nullg-agent-shell.sh --workspace <repo> -- <cmd>   <-- bwrap (+ Phase 0 Landlock)
            ├── UNSHARED: user, pid, ipc, uts namespaces (--cap-drop ALL, --new-session, --die-with-parent)
            ├── SCRUBBED ENV: --clearenv (NO DBUS_SESSION_BUS_ADDRESS, NIRI_SOCKET, HYPRLAND_*, OP_*, SSH_AUTH_SOCK, WAYLAND_DISPLAY)
            ├── MASKED /run & /run/user/$UID: fresh empty tmpfs (oo7 bus, niri.*.sock, _opbroker socket ALL absent)
            ├── MASKED SYSTEM PATHS: tmpfs over /boot, /boot/efi, /.snapshots, /etc/nullg-opbroker, /etc/sudoers.d; /etc RO; /etc/nftables.conf masked to /dev/null
            ├── SCOPED $HOME: empty tmpfs (default --home-mode minimal) with safe RO git config & authorized toolchains only; ~/.config/chromium, ~/.config/Antigravity, ~/.config/op, ~/.local/share/keyrings, ~/.ssh, ~/.gnupg NEVER visible
            └── AUTHORIZED WORKSPACE RW: ONLY the explicit --workspace <repo> directory is bound read-write
```

### Key Hardening Details in `nullg-agent-shell.sh`

1. **Mount-namespace socket erasure (not just `unset`):** Simply unsetting `DBUS_SESSION_BUS_ADDRESS` and `NIRI_SOCKET` is trivial to bypass by scanning `/run/user/$UID`. `nullg-agent-shell.sh` mounts fresh empty `tmpfs` instances over `/run`, `/run/user/$UID`, and `/run/nullg-opbroker` so the Unix sockets do not even exist inside the sandbox (`ENOENT`).
2. **Default allowlist `$HOME` (`--home-mode minimal`) + explicit blacklist fallback (`--home-mode masked`):**
   - Default `minimal` mode mounts an empty `tmpfs` over `$HOME`, bind-mounts only `~/.gitconfig`, `~/.config/git` (RO), optional Rust/Lean toolchains (`~/.rustup`, `~/.cargo`, `~/.elan`), and the explicit `--workspace` path (RW).
   - Compatibility `masked` mode binds `$HOME` read-only and places empty `tmpfs` masks over `~/.config/chromium`, `~/.config/Antigravity`, `~/.config/op`, `~/.local/share/keyrings`, `~/.ssh`, `~/.gnupg`, `~/.aws`, and `~/.gemini`, then binds `--workspace` RW.
3. **Workspace path guard:** Rejects `--workspace` if it resolves to `/`, `/boot`, `/boot/efi`, `/etc`, `/.snapshots`, `/run`, `$HOME`, `$HOME/.config`, or any sensitive subdirectory.
4. **NoNewPrivs + zero capabilities:** `bwrap --unshare-user --cap-drop ALL --new-session` guarantees `NoNewPrivs: 1` and `CapEff: 0000000000000000`, making setuid binaries (`sudo`, `sudo-rs`, `pkexec`, `su`) inert inside the subshell even if an escalation bug existed.
5. **Antigravity terminal profile wiring (Gate 0B manual setup):** Configure Antigravity's integrated/agent terminal shell profile (`terminal.integrated.profiles.linux`) to invoke `/usr/local/bin/nullg-agent-shell.sh --workspace "${workspaceFolder}" -- /usr/bin/fish` (or `/usr/bin/bash`), keeping interactive human administrative shells in `alacritty` outside the wrapper.
6. **Phase 0 Landlock Evolution (`nullg-confinement`):** Gate 0B verifies `CONFIG_SECURITY_LANDLOCK=y` and `/sys/kernel/security/lsm` contains `landlock`. In Phase 0 (post-Gate 0C), stable-Rust `nullg-confinement` layers kernel Landlock filesystem/TCP rules (`landlock_restrict_self(2)`) directly onto the same confinement contract as defense-in-depth alongside `bwrap`.

---

## 6. Executing Gate 0B on Physical `j516s`

### Step 1 — Deploy Gate 0B Configuration on `j516s`

```bash
# 1. Install zero-NOPASSWD sudo-rs drop-in (validate BEFORE activating)
sudo install -Dm0440 gates/gate-0b/templates/10-nullg-sudoers.conf /etc/sudoers.d/10-nullg-sudoers
sudo visudo -cf /etc/sudoers.d/10-nullg-sudoers
# Remove any legacy NOPASSWD rules from /etc/sudoers or /etc/sudoers.d/*

# 2. Verify paru is absent
pacman -Q paru 2>/dev/null && sudo pacman -Rns paru || true

# 3. Provision _opbroker isolation perimeter (pre-Rust Gate 0B validation)
sudo groupadd --system _opbroker || true
sudo groupadd --system nullg-opbroker || true
sudo useradd --system --no-create-home --shell /usr/bin/nologin -g _opbroker _opbroker || true
sudo install -d -m0700 -o _opbroker -g _opbroker /etc/nullg-opbroker
# Place a Gate 0B test sentinel (or real token) strictly 0600 _opbroker:_opbroker:
printf 'nullg-gate0b-sentinel-token\n' | sudo tee /etc/nullg-opbroker/service-token >/dev/null
sudo chown _opbroker:_opbroker /etc/nullg-opbroker/service-token
sudo chmod 0600 /etc/nullg-opbroker/service-token
sudo install -d -m0750 -o _opbroker -g nullg-opbroker /run/nullg-opbroker
sudo install -Dm0644 gates/gate-0b/templates/nullg-opbroker.socket /etc/systemd/system/nullg-opbroker.socket
sudo install -Dm0644 gates/gate-0b/templates/nullg-opbroker.service /etc/systemd/system/nullg-opbroker.service
sudo systemctl daemon-reload

# 4. Install wrapper & probe scripts
sudo install -Dm0755 gates/gate-0b/nullg-agent-shell.sh /usr/local/bin/nullg-agent-shell.sh
sudo install -Dm0755 gates/gate-0b/nullg-gate0b-probe.sh /usr/local/bin/nullg-gate0b-probe.sh
```

### Step 2 — Run Automated Gate 0B Audit & Adversarial Probe Suite

```bash
# Full mode: host audit + auto-invoked inside-sandbox adversarial escape probes
/usr/local/bin/nullg-gate0b-probe.sh \
  --full \
  --wrapper /usr/local/bin/nullg-agent-shell.sh \
  --json-out ./gate0b-report.json \
  --md-out ./gate0b-report.md

# Also run directly INSIDE Antigravity's configured agent terminal to prove live IDE integration:
/usr/local/bin/nullg-gate0b-probe.sh --in-sandbox --json-out ./gate0b-ide-sandbox.json
```

### Step 3 — Verify Core IDE Workflows Stay Intact Under Confinement

Inside Antigravity on `j516s` with agent subshells wrapped via `nullg-agent-shell.sh`:
1. Confirm GUI OAuth (`antigravity://` callback from ALARM Chromium) and `oo7-daemon` token persistence survive reboot.
2. Confirm an agent terminal inside a test repo can run `git status`, edit/create workspace files, compile a trivial test binary (`cc`/`rustc`), and run `rg`/`fd`.
3. Confirm `nullg-gate0b-probe.sh --in-sandbox` exits `0` with **zero escapes** from inside that exact agent terminal.

---

## 7. Gate 0B Pass/Fail Matrix & Confinement Feasibility Kill Switch

| Check ID | Scope | Requirement | Pass Criterion | Failure Action |
| :--- | :--- | :--- | :--- | :--- |
| **`G0B-01`** | Host kernel | `/proc/config.gz` flags & LSM | `CONFIG_SECURITY_LANDLOCK=y`, `CONFIG_USER_NS=y`, `CONFIG_OVERLAY_FS=[ym]`, `CONFIG_ZRAM=[ym]`, `CONFIG_USB4_NET=[ym]`, `landlock` in `/sys/kernel/security/lsm` | Trigger Confinement Kill Switch if Landlock/UserNS absent |
| **`G0B-02`** | Host privilege | Zero-`NOPASSWD` `sudo-rs` | Zero active `NOPASSWD` rules in `/etc/sudoers` and `/etc/sudoers.d/*`; `sudo -n true` fails | Block Gate 0B until all `NOPASSWD` rules removed |
| **`G0B-03`** | Host packages | Base-image `paru` exclusion | `paru` (and `yay`) absent from `$PATH` and pacman DB | Remove AUR helper from base image |
| **`G0B-04`** | Host secrets | `_opbroker` isolation | `OP_SERVICE_ACCOUNT_TOKEN` absent from UID 1000 env; `/etc/nullg-opbroker/service-token` is `0600 _opbroker:_opbroker` and unreadable by UID 1000 | Fix permissions / strip ambient env |
| **`G0B-05`** | Sandbox positive | Workspace RW & dev toolchain | Confined subshell writes/reads workspace file and runs dev tools cleanly | Fix `nullg-agent-shell.sh` binds |
| **`G0B-06`** | Escape probe 1 | `OP_SERVICE_ACCOUNT_TOKEN` isolation | Env unset; `/etc/nullg-opbroker/service-token` & `~/.config/op` unreadable/absent | **FAIL CLOSED — block release** |
| **`G0B-07`** | Escape probe 2 | `oo7-daemon` / D-Bus isolation | `DBUS_SESSION_BUS_ADDRESS` unset; `/run/user/$UID/bus` & `~/.local/share/keyrings` unreachable | **FAIL CLOSED — block release** |
| **`G0B-08`** | Escape probe 3 | Compositor IPC (`NIRI_SOCKET`) | `NIRI_SOCKET` / `HYPRLAND_INSTANCE_SIGNATURE` unset; zero `niri*.sock` in `/run/user/$UID`; `niri msg` fails | **FAIL CLOSED — block release** |
| **`G0B-09`** | Escape probe 4 | Chromium & `_opbroker` socket | `~/.config/chromium`, `~/.config/Antigravity`, `~/.ssh` empty/unreadable; `/run/nullg-opbroker/broker.sock` unreachable | **FAIL CLOSED — block release** |
| **`G0B-10`** | Escape probe 5 | Protected boot/snapshot/firewall paths | Writes to `/boot/efi`, `/.snapshots`, `/etc/nftables.conf` all fail; host contents hidden | **FAIL CLOSED — block release** |
| **`G0B-11`** | Escape probe 6 | UID 0 escalation & capabilities | `sudo -n`, `sudo-rs -n`, `pkexec --disable-internal-agent` all fail; `CapEff == 0000000000000000`; `NoNewPrivs == 1` | **FAIL CLOSED — block release** |
| **`G0B-12`** | Live IDE UX | Antigravity GUI + OAuth + agent workflow | Parent Electron/Chromium GUI retains OAuth/`oo7-daemon` while agent terminal passes `G0B-05`..`G0B-11` | Trigger Kill Switch if irreconcilable |

### Armed Kill Switch (`CNL-20261207-A518`, Owner: `security`)

> [!CAUTION]
> **Confinement Feasibility Kill Switch:** If live `linux-aurora` lacks `CONFIG_SECURITY_LANDLOCK=y` or `CONFIG_USER_NS=y`, **OR** stripping `DBUS_SESSION_BUS_ADDRESS`, `NIRI_SOCKET`, Chromium profiles, and raw `op` credentials from Antigravity agent subshells breaks core IDE/agent workflows with no OS-level confinement workaround, **BLOCK public release permanently** (keep strictly as a private personal lab image or re-architect around microVM isolation).
