# Full Repository Security, Verification & Packaging Audit (`AUD-20261209-CB85DE3`)

> **Audit ID:** `AUD-20261209-CB85DE3`  
> **Audit Date:** `2026-12-09`  
> **Audited Commit:** `cb85de3cf424731fabc231edf34f0c141666c834` (`main`)  
> **Scope:** All **245 tracked files** (`240` text files, `62,676` lines across `crates/`, `lean/`, `overlay/`, `packages/`, `gates/`, `scripts/`, `catalogs/`, `keys/`, `.github/workflows/`, and `docs/`) plus live execution of every host-runnable Rust, Lean 4, multi-kernel, static-policy, catalog, fetcher, dev-harness, and hygiene gate.  
> **Posture:** Read-only baseline audit (`0%` proof/code mutation at audit time); all 14 ranked findings (`AUD-01`–`AUD-14`) are recorded below for tracked remediation ahead of the `2026-12-20` mandatory Executive Council revisit ([`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md)).

---

## 1. Live Verification Scorecard (Executed at `cb85de3`)

| Verification Suite | Command Executed | Result | Measured Output |
| :--- | :--- | :---: | :--- |
| **Rust Workspace Tests** | `cargo test --workspace --all-targets` | **PASS** | **99/99 tests passed** across 11 crates (`0` failed, `0` ignored) |
| **Proof-Lane Feature Check** | `cargo check -p {auth,boot,net,shell,wm}-policy-core --features aeneas` | **PASS** | **83/83** Rust functions present as transparent `def`s in [`lean/Generated/`](../../lean/Generated/) (`0` generated axioms) |
| **Workspace Clippy (Plain)** | `cargo clippy --workspace --all-targets -- -D warnings` | **FAIL** | **4 lint errors** in [`crates/boot-policy-core/src/lib.rs`](../../crates/boot-policy-core/src/lib.rs) (`L427, 431, 583, 647`; CI suppresses via `-A` flags) |
| **Workspace Clippy (CI Flags + `aarch64` Linux Cross-Check)** | `cargo clippy` (CI flags) + `--target aarch64-unknown-linux-gnu` across Linux runtime crates | **PASS** | **`0` warnings** across both host and `aarch64-unknown-linux-gnu` Linux-only `#[cfg(target_os = "linux")]` modules |
| **Lean 4 Multi-Kernel Replay & Axiom/Origin Audit** | `python scripts/negative_controls/check_axioms_and_leanchecker.py --skip-build --paranoid --multi-kernel` | **PASS** | `leanchecker` **11/11**, `leanchecker-paranoid` **11/11**, **`1,850` decls** (`664` theorems, `1,186` defs), **`0 sorryAx`**, **`0 Lean.ofReduceBool`**, **`0` overrides**, **`0` origin violations**, `con-ron --verified` **6/6 (`22,304` decls)**, `con-leche --verified` **6/6 (`22,304` decls)** |
| **Guard-Mutation Suite** | `python scripts/negative_controls/test_verification_guards.py` | **PASS** | **13/13** seeded attacks killed fail-closed |
| **`nullg-verify` Static Gatekeeper** | `lake exe nullg-verify --self-test` + all 16 `--check-*` gates | **PASS** | **49/49** self-tests PASS; all **16/16** `overlay/`, `gates/`, `catalogs/`, SoC, and [`spec-pins.sha256`](../../spec-pins.sha256) checks PASS |
| **Spec Pins, Catalog, Fetchers, Dev Harness & Hygiene** | `spec_pins.py --verify`, `build_schema5_catalog.py --check`, `promote_fetcher.py --audit`, `test-dev-automation.py`, `audit_repo_hygiene.py` | **PASS** | `36/36` SHA-256 pins, `30` enabled / `4` blocked M3 Max models, `2/2` fetchers pinned, `7/7` dev-automation tests, `0` hygiene violations, `0` broken Markdown links, `0` CRLF files, `2/2` PGP key SHA-256 matches |

---

## 2. Summary Remediation Matrix (`AUD-01`–`AUD-14`)

| ID | Severity | Subsystem | Summary | Proof Churn | Status |
| :--- | :---: | :--- | :--- | :---: | :---: |
| `AUD-01` | **CRITICAL** | `nullg-bar` / `nullg-login` / `niri-config.kdl` | Action Menu `Lock Screen` exits `1` under `oom_score_adj=-500` & `NoNewPrivs=1`, leaks `<defunct>` zombies, and `Mod+Escape` collides with `nullg-sleep-guard` on lid close | `0%` (`spec-pins` update on `niri-config.kdl` only) | `OPEN` |
| `AUD-02` | **CRITICAL** | `nullg-bootctl` / `boot-policy-core` | Cross-kernel `nullg-update` records pre-`pacman` Snapper snapshot ID against post-`pacman` kernel, breaking companion `RO Rollback Snap` module lockstep | `boot-policy-core` if modeled formally; `0%` if fixed in `manager.rs`/`limine.rs` | `OPEN` |
| `AUD-03` | **HIGH** | `nullg-opbroker` / `1password-cli-bin` | `/usr/local/bin/op` vs packaged `/usr/bin/op` mismatch, SGID `egid` denial in `allowlist.toml.example`, and missing `PPid` ancestor `HARD_BLOCKED_BASENAMES` check | `0%` | `OPEN` |
| `AUD-04` | **HIGH** | `nullg-bar` / `shell-policy-core` / Polkit | Passwordless Polkit root rule (`40-nullg-reboot-macos.rules`), `$NIRI_SOCKET` `NoNewPrivileges` bypass, unmodeled `RebootTarget::MacOs`, and hardcoded `session_locked = false` | `shell-policy-core` if `RebootToMacOs` modeled | `OPEN` |
| `AUD-05` | **HIGH** | `.github/workflows/{repo-signing,ci}.yml` | `${{ inputs.soak_tag }}` bash script injection, unverified `HEAD` signing in `promote-stable`, floating `elan-init.sh \| sh`, and mutable Action tags | `0%` | `OPEN` |
| `AUD-06` | **MEDIUM** | `nullg-login` (`sleep_guard.rs`) | `SleepGuardController::run_forever` swallows resume `acquire_sleep_inhibitor` failure, leaving `self.inhibitor = None` without triggering `Restart=always` | `0%` | `OPEN` |
| `AUD-07` | **MEDIUM** | `nullg-login` (`cryptkey.rs`) / `/etc/pam.d/greetd` | `resolve_uid_from_passwd` early-returns `None` on malformed `/etc/passwd` lines (failing open to `Keep`) and PAM `clear-cryptkey` omits `--strict` | `0%` (`spec-pins` update if PAM edited) | `OPEN` |
| `AUD-08` | **MEDIUM** | `nullg-confinement` | `--allow-landlock-fallback` skips `PR_SET_NO_NEW_PRIVS` (crashing Stage 2 seccomp with `EACCES`); `--home-mode masked` & `--allow-wayland` residual credential/protocol exposure | `0%` | `OPEN` |
| `AUD-09` | **MEDIUM** | `promote_fetcher.py` / `1password-cli-bin` | `gpg --batch --verify` uses ambient keyring without asserting `VALIDSIG` fingerprint `3FEF9748469ADBE15DA7CA80AC2D62742012EA22` | `0%` | `OPEN` |
| `AUD-10` | **MEDIUM** | `nullg-login` / `nullg-bar` | `SecretString` reallocation/pop zeroization gaps, unchecked D-Bus `MSG_CTRUNC`, sync `wpctl`/`iw` UI-thread polling, chunked UTF-8 loss, and straight-alpha `clear_argb` | `0%` | `OPEN` |
| `AUD-11` | **MEDIUM** | `check_axioms_and_leanchecker.py` | `constName.isInternal` skips user `_`-prefixed declarations during compiler-override checks; `DEFAULT_MODULES` omits `NullgVerify.Main` | `0%` | `OPEN` |
| `AUD-12` | **LOW** | `packages/*` / `overlay/*` / `boot-policy-core` | Polkit `rules.d` `0750 root:polkitd` mismatch, missing `PKGBUILDs` deps/`makedepends`, misplaced `niri-portals.conf`, `0%` backlight keybind, initrd quoting/revoke nits, plain `cargo clippy` failure | `0%` (`spec-pins` if `boot-policy-core` / `niri-config.kdl` touched) | `OPEN` |
| `AUD-13` | **LOW** | `.github/workflows/*` / `gates/dev-automation` / `NullgVerify` | Missing `aarch64` CI check & 10 omitted `bash -n` scripts, stale `>= 5` signing counts & Pages root overwrite, user-bus `burnin_snapshot.sh` gap, lab-runner TOFU/permissions, `PolicyAudit.lean` line-override checks | `NullgVerify` if static parsers tightened | `OPEN` |
| `AUD-14` | **LOW** | `docs/*` / `README.md` / `ROADMAP.md` / `VERIFICATION.md` | Unrecorded Council amendment for `NC-2` & 5-core expansion during `NC-1` freeze (`wm-policy-core` has 0 runtime consumers yet) and stale Step 4.7/4.9 counts across docs | `0%` | `OPEN` |

---

## 3. Critical & High-Severity Findings (`AUD-01`–`AUD-05`)

### `AUD-01` `[CRITICAL-1]` — `nullg-bar` "Lock Screen" Silently Fails (`oom_score_adj=-500` + `NoNewPrivs=1` + Zombie Leak), and `Mod+Escape` Crashes `nullg-lock.service` on Lid Close

- **Files:**
  - [`crates/nullg-bar/src/linux_sys.rs`](../../crates/nullg-bar/src/linux_sys.rs) (`L427–434, 493–496`)
  - [`overlay/usr/lib/systemd/user/nullg-bar.service`](../../overlay/usr/lib/systemd/user/nullg-bar.service) (`L15, 19`)
  - [`crates/nullg-login/src/main.rs`](../../crates/nullg-login/src/main.rs) (`L227–232`)
  - [`crates/nullg-login/src/auth.rs`](../../crates/nullg-login/src/auth.rs) (`L95`)
  - [`overlay/usr/share/nullg/niri-config.kdl`](../../overlay/usr/share/nullg/niri-config.kdl) (`L120–122`)
  - [`crates/nullg-login/src/linux_sys.rs`](../../crates/nullg-login/src/linux_sys.rs) (`L1174–1186`)
- **Root Cause (4 compounding defects):**
  1. **Immediate exit `1` from `nullg-bar`:** `nullg-bar.service` runs with `OOMScoreAdjust=-500` and `NoNewPrivileges=yes`. Clicking **Lock Screen** calls `spawn_detached("nullg-login", &["lock", "--require-oom-protect"])`. The child inherits `oom_score_adj = -500`, fails `is_oom_protected(-500)` (which requires `<= -900`), and exits `1` immediately with stderr redirected to `/dev/null` — clicking **Lock Screen** in the Action Menu never locks the screen.
  2. **Permanent lockout under `NoNewPrivs=1`:** Even if `--require-oom-protect` were omitted, the child inherits `NoNewPrivs=1` from `nullg-bar.service`, stripping setuid-root from `/usr/bin/unix_chkpwd` (`EACCES` reading `/etc/shadow`) and producing a lockscreen that can never authenticate.
  3. **`Mod+Escape` vs. `nullg-sleep-guard` collision:** `niri-config.kdl:121` spawns raw `nullg-login lock --require-oom-protect` *outside* `nullg-lock.service`. If the user locks with `Mod+Escape` and then closes the lid (`PrepareForSleep(true)`), `nullg-login sleep-guard` checks `systemctl --user is-active nullg-lock.service` (which reports `inactive`) and starts `nullg-lock.service`. Because the Wayland session is already locked, `niri` immediately sends `ext_session_lock_v1::finished` to the second client, driving `nullg-lock.service` into `FailedClosed` + `Restart=on-failure` failure state and forcing `sleep-guard` into `FailClosedHold`.
  4. **Unreaped zombies:** `spawn_detached` (`crates/nullg-bar/src/linux_sys.rs:427`) drops `std::process::Child` without calling `wait()`, leaving `<defunct>` zombie children attached to `nullg-bar` whenever a launched application exits.
- **Remediation:** Route both `nullg-bar` (`ShellAction::LockSession`) and `niri-config.kdl` (`Mod+Escape`) through `systemctl --user start nullg-lock.service` (or `loginctl lock-session`), and reap children in `spawn_detached` via double-fork or a dedicated waiter thread.

---

### `AUD-02` `[CRITICAL-2]` — Cross-Kernel `nullg-update` Attaches Pre-`pacman` Snapper Snapshot to Post-`pacman` Kernel, Breaking Companion `RO Rollback Snap` Lockstep

- **Files:**
  - [`crates/nullg-bootctl/src/manager.rs`](../../crates/nullg-bootctl/src/manager.rs) (`L824–880`)
  - [`crates/nullg-bootctl/src/limine.rs`](../../crates/nullg-bootctl/src/limine.rs) (`L198–230, 303–319`)
- **Root Cause:**
  - In `BootManager::update` (`manager.rs:826`), `snapper_id = self.sys.create_ro_snapshot(...)` runs **before** `self.sys.run_pacman_update()` (`manager.rs:834`). That pre-update `snapper_id` (`S_pre`) is then written into the newly staged generation's `manifest.json` alongside the **post-update** kernel and initramfs (`K_new`).
  - Whenever `pacman -Syu` upgrades `linux-aurora` from `K_0 -> K_1` (staging `gen-N`), snapshot `S_pre` contains `/usr/lib/modules/K_0` and **lacks `/usr/lib/modules/K_1`**.
  - **Failure Mode A:** `gen-N`'s companion Limine entry `/NullG Gen N RO Rollback Snap S_pre` (`limine.rs:309–318`) boots `gen-N/Image` (**`K_1`**) with `rootflags=subvol=snapshots/S_pre/snapshot` (**`K_0` modules**) — a guaranteed kernel/module mismatch (`thunderbolt_net`, `usbhid`, `brcmfmac`, `uinput` unavailable).
  - **Failure Mode B:** On the *subsequent* kernel upgrade (`K_1 -> K_2`, staging `gen-(N+1)` with pre-update snapshot `S_next` containing `K_1` modules), `limine.rs:221–229` pins `default_entry: 2` to `gen-N`'s companion RO Rollback entry — which boots `K_1` against **`S_pre` (`K_0` modules)** rather than **`S_next` (`K_1` modules)**.
- **Remediation:** Record a post-`pacman` lockstep RO snapshot on each staged generation (or record both `pre_update_snapper_id` and `lockstep_snapper_id` / pair `default_manifest`'s kernel with `trial_manifest.snapper_id` during `cross_kernel_trial`), and model kernel/snapshot module lockstep explicitly in `boot-policy-core`.

---

### `AUD-03` `[HIGH-3]` — `nullg-opbroker` Binary Path Mismatch (`/usr/local/bin/op` vs. `/usr/bin/op`), Broken SGID `allowed_gids` Example, and Missing Parent-Process Verification

- **Files:**
  - [`crates/nullg-opbroker/src/op_runner.rs`](../../crates/nullg-opbroker/src/op_runner.rs) (`L15`)
  - [`overlay/usr/lib/systemd/system/nullg-opbroker.service`](../../overlay/usr/lib/systemd/system/nullg-opbroker.service) (`L28–31`)
  - [`packages/1password-cli-bin/PKGBUILD`](../../packages/1password-cli-bin/PKGBUILD) (`L53`)
  - [`crates/nullg-opbroker/templates/allowlist.toml.example`](../../crates/nullg-opbroker/templates/allowlist.toml.example) (`L12–14, 52–56`)
  - [`crates/nullg-opbroker/src/peer.rs`](../../crates/nullg-opbroker/src/peer.rs) (`L6–42, 412–448`)
- **Root Cause:**
  1. **Broken packaged path:** `packages/1password-cli-bin/PKGBUILD:53` installs `/usr/bin/op`, whereas `DEFAULT_OP_BIN` in `op_runner.rs:15` is `"/usr/local/bin/op"` and `nullg-opbroker.service` omits `--op-bin=/usr/bin/op`. On a clean system using packaged `1password-cli-bin`, every secret fetch fails with `ERR denied_op_failed`.
  2. **Broken `allowlist.toml.example` under SGID `nullg-op-read`:** `/usr/bin/nullg-op-read` is installed `2755 root:nullg-opbroker` (`packages/nullg-opbroker/nullg-opbroker.install:13–14`). Linux `SO_PEERCRED` (`cred_to_ucred`) reports the peer's **effective GID (`egid`)**, which is the `nullg-opbroker` system group GID (`< 1000`), not `1000`. Deploying `allowlist.toml.example` (`allowed_gids = [1000]`, `allowed_exes = ["/usr/bin/nullg-op-read"]`) denies every SGID `nullg-op-read` call.
  3. **`HARD_BLOCKED_BASENAMES` bypassed via `nullg-op-read`:** When `allowed_exes = ["/usr/bin/nullg-op-read"]` is enabled (without `allowed_gids = [1000]`), `_opbroker` checks only `/proc/<pid>/exe` of `nullg-op-read` itself and never inspects `PPid` (`/proc/<ppid>/exe`). Any unsandboxed UID 1000 `antigravity` / `electron` / `chromium` process (`NoNewPrivs=0`) can spawn `/usr/bin/nullg-op-read` to retrieve allowlisted secrets, contradicting `allowlist.toml.example:12–13` while recording only `peer_exe = "/usr/bin/nullg-op-read"` in audit logs.
- **Remediation:** Pass `--op-bin=/usr/bin/op` in `nullg-opbroker.service` (or fall back across `["/usr/bin/op", "/usr/local/bin/op"]`), remove `allowed_gids = [1000]` from the SGID `nullg-op-read` template rule, and walk the ancestor `PPid` chain in `inspect_linux_peer` to enforce `is_hard_blocked_exe` and log the invoking parent executable.

---

### `AUD-04` `[HIGH-4]` — Passwordless Polkit Root Rule (`40-nullg-reboot-macos.rules`), `$NIRI_SOCKET` `NoNewPrivileges` Bypass, and Hardcoded `session_locked = false` in `nullg-bar`

- **Files:**
  - [`overlay/usr/share/polkit-1/rules.d/40-nullg-reboot-macos.rules`](../../overlay/usr/share/polkit-1/rules.d/40-nullg-reboot-macos.rules) (`L6–13`)
  - [`overlay/usr/share/polkit-1/actions/org.nullg.reboot-macos.policy`](../../overlay/usr/share/polkit-1/actions/org.nullg.reboot-macos.policy) (`L15`)
  - [`crates/nullg-bar/src/layout.rs`](../../crates/nullg-bar/src/layout.rs) (`L49–65, 521–527`)
  - [`crates/nullg-bar/src/linux_sys.rs`](../../crates/nullg-bar/src/linux_sys.rs) (`L438–447, 501–511, 1418, 1440, 1465`)
  - [`crates/shell-policy-core/src/lib.rs`](../../crates/shell-policy-core/src/lib.rs) (`L95–115`)
- **Root Cause:**
  1. `shell-policy-core` proves `no_bar_action_is_forbidden_privileged` ("zero `NOPASSWD` escalation"). Instead of modeling `RebootToMacOs` in `shell-policy-core`, `nullg-bar` attaches an unverified `RebootTarget::MacOs` flag onto `ShellAction::RebootSystem` and bypasses `nullg-bar.service`'s `NoNewPrivileges=yes` by sending `Action::Spawn` over `$NIRI_SOCKET` so `niri` (`NoNewPrivs=0`) spawns `/usr/lib/nullg/nullg-reboot-macos --elevate` → `/usr/bin/pkexec /usr/lib/nullg/nullg-reboot-macos`.
  2. `40-nullg-reboot-macos.rules` returns `polkit.Result.YES` (passwordless root execution, overriding `auth_admin_keep` in `org.nullg.reboot-macos.policy`) for any local active `wheel` process with `NoNewPrivs=0`. Any compromised UID 1000 GUI process can persistently mutate Apple Silicon startup-disk NVRAM (`aurora-bless --set-boot=... -y`) and reboot immediately with zero authentication. Neither Polkit file is pinned in [`spec-pins.sha256`](../../spec-pins.sha256) or audited by `nullg-verify` / `audit_repo_hygiene.py`.
  3. All three `execute_action(..., session_locked)` call sites in [`crates/nullg-bar/src/linux_sys.rs`](../../crates/nullg-bar/src/linux_sys.rs) (`L1418, 1440, 1465`) pass hardcoded `false`, leaving `shell-policy-core`'s `locked_session_denies_all_bar_actions` invariant unwired at runtime.
- **Remediation:** Require interactive Polkit authentication (`auth_self` / `auth_admin` — removing `polkit.Result.YES`, or formally documenting and pinning the scoped exception in `VERIFICATION.md`, `NullgVerify`, and `spec-pins.sha256`), model `RebootToMacOs` explicitly in `shell-policy-core`, and pass live session-lock state into `execute_action`.

---

### `AUD-05` `[HIGH-5]` — GitHub Actions Script Injection (`${{ inputs.soak_tag }}`), Unverified `HEAD` Rebuild in `promote-stable`, and Unpinned CI Toolchains

- **Files:**
  - [`.github/workflows/repo-signing.yml`](../../.github/workflows/repo-signing.yml) (`L54–59, 108, 216, 231, 304–361`)
  - [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (`L21, 25, 45–46`)
- **Root Cause:**
  1. **Script injection:** `repo-signing.yml:56` interpolates `${{ inputs.soak_tag }}` directly into a bash `run:` script (`if [[ ! "${{ inputs.soak_tag }}" =~ ... ]]`) instead of reading an `env:` variable, enabling shell command injection by any actor permitted to trigger `workflow_dispatch`.
  2. **Unverified `soak_tag` → `HEAD` signing:** `promote-stable` (`repo-signing.yml:321–361`) signs `nullg-candidate-packages` compiled from the checked-out ref without verifying that `refs/tags/$SOAK_TAG` exists or equals `github.sha`, permitting unsoaked `main` commits to be signed as `stable` under any regex-matching `testing-YYYYMMDD.N` string. Additionally, dispatching `channel=stable` with `dry_run=true` silently skips all signing jobs.
  3. **Floating third-party code in CI/signing:** `ci.yml:45` pipes floating `https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh` directly into `sh` without SHA-256 verification, and GitHub Actions (`actions/checkout@v7`, `dtolnay/rust-toolchain@stable`, `actions/download-artifact@v8`) use mutable tags rather than immutable commit SHAs even in jobs holding `NULLG_TESTING_SIGNING_KEY`.
- **Remediation:** Bind `SOAK_TAG` strictly via `env:`, verify `git rev-parse "refs/tags/${SOAK_TAG}^{commit}" == "$GITHUB_SHA"` prior to `promote-stable`, pin all GitHub Actions to full 40-hex commit SHAs, and verify a pinned SHA-256 digest of `elan-init.sh` before execution.

---

## 4. Medium-Severity Findings (`AUD-06`–`AUD-11`)

### `AUD-06` `[MEDIUM-6]` — `SleepGuardController::run_forever` Swallows Resume Inhibitor Failure
- **File:** [`crates/nullg-login/src/sleep_guard.rs`](../../crates/nullg-login/src/sleep_guard.rs) (`L202–230`)
- **Details:** When `acquire_sleep_inhibitor()` fails transiently upon resume (`PrepareForSleep(false)`), `self.inhibitor` becomes `None` (`SleepGuardPhase::Unarmed`) and `handle_signal` returns `Err`. `run_forever` logs and discards that `Err`, preventing `nullg-sleep-guard.service`'s `Restart=always` from firing and leaving the desktop session with **zero delay inhibitor** on subsequent lid closes.
- **Remediation:** Propagate `Err` (or retry with bounded backoff and exit non-zero on failure) whenever `self.inhibitor.is_none()` post-resume so systemd restarts `nullg-sleep-guard.service` fail-closed.

### `AUD-07` `[MEDIUM-7]` — `resolve_uid_from_passwd` Early-Return + Fail-Open `clear-cryptkey`
- **Files:** [`crates/nullg-login/src/cryptkey.rs`](../../crates/nullg-login/src/cryptkey.rs) (`L45–58, 78`), [`crates/nullg-login/src/main.rs`](../../crates/nullg-login/src/main.rs) (`L306–334`), [`overlay/etc/pam.d/greetd`](../../overlay/etc/pam.d/greetd) (`L24`)
- **Details:** Inside `for raw_line in passwd_contents.lines()`, `fields.next()?` aborts the entire function with `None` if *any* preceding line in `/etc/passwd` has fewer than 3 colon-separated fields (rather than `continue`). `None` defaults to `uid = 0` (`CryptkeyAction::Keep`), and without `--strict` in `/etc/pam.d/greetd`, any `/etc/passwd` parse or `SYS_keyctl` error exits `0` while leaving `user:cryptsetup` live in root's kernel keyring until the 120 s TTL expires.
- **Remediation:** Replace `fields.next()?` inside the loop with `let Some(...) = fields.next() else { continue; }`, default unknown non-`greeter`/non-`root` usernames to `Revoke` rather than `uid = 0` (`Keep`), and evaluate `--strict` handling for `ENOKEY` vs. unexpected `keyctl` failures.

### `AUD-08` `[MEDIUM-8]` — `nullg-confinement` `--allow-landlock-fallback` `EACCES` Crash + `--home-mode masked` & `--allow-wayland` Exposure
- **Files:** [`crates/nullg-confinement/src/linux_landlock.rs`](../../crates/nullg-confinement/src/linux_landlock.rs) (`L158–175, 259`), [`crates/nullg-confinement/src/linux_seccomp.rs`](../../crates/nullg-confinement/src/linux_seccomp.rs) (`L119–148`), [`crates/nullg-confinement/src/policy.rs`](../../crates/nullg-confinement/src/policy.rs) (`L51–76`), [`crates/nullg-confinement/src/bwrap.rs`](../../crates/nullg-confinement/src/bwrap.rs) (`L278–289`)
- **Details:**
  1. When Landlock is unsupported by the host kernel and `--allow-landlock-fallback` is passed, `apply_landlock_plan_with_hints` returns early *before* calling `prctl(PR_SET_NO_NEW_PRIVS, 1)` (`L259`), causing `apply_stage2_seccomp_filter()` to fail immediately with `EACCES`.
  2. `--home-mode masked` leaves `~/.cargo/credentials.toml`, `~/.git-credentials`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.local/share/fish/fish_history`, and lowercase `~/.config/antigravity` readable (note default `HomeMode::Minimal` is unaffected).
  3. `--allow-wayland` binds the raw host `$WAYLAND_DISPLAY` socket rather than a `wp_security_context_v1` socket; on stock `niri 26.04`, this exposes `ext_data_control_manager_v1`, `zwp_virtual_keyboard_manager_v1`, and `zwlr_screencopy_manager_v1` to the confined client.
- **Remediation:** Execute `prctl(PR_SET_NO_NEW_PRIVS, 1)` unconditionally prior to Stage 2 seccomp even on Landlock fallback, expand `MASKED_HOME_REL_PATHS`, and gate `--allow-wayland` behind a `wp_security_context_v1` proxy socket (or explicit security warning until `nullg-niri` lands).

### `AUD-09` `[MEDIUM-9]` — Unpinned Signer Keyring Check on `1password-cli-bin` PGP Verification
- **Files:** [`scripts/promote_fetcher.py`](../../scripts/promote_fetcher.py) (`L125–138`), [`packages/1password-cli-bin/PKGBUILD`](../../packages/1password-cli-bin/PKGBUILD) (`L41–49`)
- **Details:** Both run `gpg --batch --verify op.sig op` against the ambient `~/.gnupg` keyring without an isolated `GNUPGHOME` or `--status-fd` `VALIDSIG` assertion against `3FEF9748469ADBE15DA7CA80AC2D62742012EA22`, accepting a valid signature made by *any* key present in the operator's keyring.
- **Remediation:** Verify inside an isolated temporary `GNUPGHOME` containing only the pinned AgileBits public key (mirroring `scripts/sign_nullg_repo.py`) and assert `VALIDSIG` fingerprint parity on `--status-fd`.

### `AUD-10` `[MEDIUM-10]` — Secret Zeroization, D-Bus `MSG_CTRUNC`, and `nullg-bar` Event-Loop / Premultiplied-Alpha Issues
- **Files:**
  - [`crates/nullg-login/src/secret.rs`](../../crates/nullg-login/src/secret.rs) (`L18–22, 50–60`) & [`crates/nullg-login/src/linux_sys.rs`](../../crates/nullg-login/src/linux_sys.rs) (`L242–254, 974–1000, 1096–1102`)
  - [`crates/nullg-bar/src/linux_sys.rs`](../../crates/nullg-bar/src/linux_sys.rs) (`L327–386, 1472–1503, 1603`)
  - [`crates/nullg-bar/src/render.rs`](../../crates/nullg-bar/src/render.rs) (`L67–114`)
- **Details:**
  1. `SecretString::empty()` starts with capacity `0` (leaking intermediate password prefixes across heap reallocations during typing), `pop_char()` only zeroizes when empty, and `prompt_secret` drops `line` unzeroized on read error/EOF.
  2. `recv_dbus_chunk` (`crates/nullg-login/src/linux_sys.rs:974`) does not check `msg.msg_flags & libc::MSG_CTRUNC`, risking FD queue desynchronization if ancillary data is truncated.
  3. `nullg-bar`'s `refresh_system_telemetry` synchronously spawns up to 4 untimed `wpctl`/`iw` child processes on the Wayland UI thread every `1.5 s`, and `$NIRI_SOCKET` reads call `String::from_utf8_lossy(&tmp[..n])` per chunk without buffering split UTF-8 codepoints or bounding line length.
  4. `Canvas::new` (`crates/nullg-bar/src/render.rs:67`) fills pixels with straight-alpha `clear_argb` rather than premultiplying RGB channels when `#AARRGGBB` (`AA < FF`) is configured in `bar.toml`, violating `WL_SHM_FORMAT_ARGB8888`.
- **Remediation:** Pre-allocate `Zeroizing<String>` capacity (`1024 B`) and scrub popped tail bytes; fail closed on `MSG_CTRUNC`; move `wpctl`/`iw` telemetry off the UI loop with bounded timeouts and proper UTF-8 line framing; premultiply `clear_argb` RGB channels in `Canvas::new`.

### `AUD-11` `[MEDIUM-11]` — Lean Audit Script `Name.isInternal` Filter & `NullgVerify.Main` Coverage
- **File:** [`scripts/negative_controls/check_axioms_and_leanchecker.py`](../../scripts/negative_controls/check_axioms_and_leanchecker.py) (`L46–58, 105–116`)
- **Details:**
  1. `if constName.isInternal then continue` skips any user-authored declaration whose name has a component starting with `'_'` (e.g., `def _helper`), bypassing the `@[implemented_by]` / `@[extern]` / `@[csimp]` compiler-override check for leading-underscore helpers (when inlined) and standalone unused `_` theorems.
  2. `NullgVerify.Main` (containing the pure Lean 4 FIPS 180-4 `sha256Hex` implementation backing `--check-spec-pins`) is omitted from `DEFAULT_MODULES`.
- **Remediation:** Replace `constName.isInternal` in the compiler-override loop with `constName.hasMacroScopes` (plus explicit allowlisting of Lean-generated `._cstage` / `._ sunfold` / `.ctorIdx._impl` compiler artifacts), and include `NullgVerify.Main` in `DEFAULT_MODULES`.

---

## 5. Low-Severity, Packaging, Tooling & Governance/Documentation Drift (`AUD-12`–`AUD-14`)

### `AUD-12` `[LOW-12]` — Packaging, Overlay & Workspace Clippy Nits
- **Polkit directory permissions:** [`packages/nullg-bar/PKGBUILD`](../../packages/nullg-bar/PKGBUILD) (`L64`) creates `/usr/share/polkit-1/rules.d` as `0755 root:root` via `install -Dm0644`, causing pacman permission mismatch warnings against Arch `polkit`'s `0750 root:polkitd` (`gid 102`).
- **Missing PKGBUILD dependencies:** `packages/nullg-bar/PKGBUILD` and [`packages/nullg-base/PKGBUILD`](../../packages/nullg-base/PKGBUILD) omit `brightnessctl` and `alacritty` from `depends`/`optdepends`; all 6 first-party PKGBUILDs declare `makedepends=()` (missing `rust`/`cargo` when built without `NULLG_PREBUILT_DIR`).
- **XDG Desktop Portal config path:** `packages/nullg-base/PKGBUILD:119–120` installs `niri-portals.conf` only to `/usr/share/nullg/niri-portals.conf` instead of `/usr/share/xdg-desktop-portal/niri-portals.conf`, preventing automatic `xdg-desktop-portal` discovery of `org.freedesktop.impl.portal.Secret=oo7`.
- **Backlight floor & shell spawn in `niri-config.kdl`:** [`overlay/usr/share/nullg/niri-config.kdl`](../../overlay/usr/share/nullg/niri-config.kdl) (`L160–164`) allows `XF86MonBrightnessDown` (`allow-when-locked=true`) to step display brightness down to `0%` blackout (unlike `shell-policy-core`'s `1%` floor) and uses `spawn-sh` (`/bin/sh`) for `wpctl`.
- **Dead user-unit `sleep.target`:** [`overlay/usr/lib/systemd/user/nullg-lock.service`](../../overlay/usr/lib/systemd/user/nullg-lock.service) (`L9, 27`) retains ineffective `Before=sleep.target` / `WantedBy=sleep.target` in a `systemd --user` unit.
- **Initramfs & `bootctl` nits:** [`overlay/usr/lib/initcpio/install/nullg-luks-sso`](../../overlay/usr/lib/initcpio/install/nullg-luks-sso) (`L47–48, 62`) uses `|| true` on `keyctl setperm`/`timeout` (leaving an infinite-TTL key if `timeout` fails) and assumes `; then` formatting; [`overlay/usr/lib/nullg/initrd/nullg-btrfs-overlayfs`](../../overlay/usr/lib/nullg/initrd/nullg-btrfs-overlayfs) (`L43`) uses unquoted `$(< /proc/cmdline)`; [`crates/nullg-bootctl/src/manager.rs`](../../crates/nullg-bootctl/src/manager.rs) omits `is_root_user()` checks on `stage`/`confirm`/`rollback`/`gc_one`/`sync_limine` and ASCII-sorts kernel versions in `sysops.rs:450`.
- **Plain `cargo clippy` failure:** [`crates/boot-policy-core/src/lib.rs`](../../crates/boot-policy-core/src/lib.rs) (`L427, 431, 583, 647`) lacks `#![allow(clippy::question_mark, clippy::needless_bool, clippy::redundant_pattern_matching)]`, breaking standard `cargo clippy --workspace --all-targets -- -D warnings`.

### `AUD-13` `[LOW-13]` — CI, Lab-Runner, Burn-In Script & Static Auditor Gaps
- **CI cross-target & shell-lint coverage:** [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) does not run `cargo check`/`clippy --target aarch64-unknown-linux-gnu` on pushes/PRs, and its `bash -n` step (`L145`) omits 10 shell scripts under `overlay/usr/lib/{initcpio,nullg}/` and `gates/{gate-0a,gate-0b,gate-0c,tb4-diag}/`.
- **Signing workflow counts & Pages deployment:** [`.github/workflows/repo-signing.yml`](../../.github/workflows/repo-signing.yml) (`L216, 231, 318`) checks `>= 5` packages / `>= 10` `.sig`s (now `6` packages / `11` `.sig`s), and `actions/deploy-pages` overwrites the entire Pages site artifact (which will wipe `/stable/aarch64/` once stable is published unless staged together).
- **Burn-in user-bus check:** [`scripts/burnin_snapshot.sh`](../../scripts/burnin_snapshot.sh) (`L34`) checks only system-bus `systemctl --failed`, missing failed `systemd --user` units (`niri`, `nullg-bar`, `nullg-lock`, `nullg-sleep-guard`, `oo7-daemon`).
- **Lab-runner hygiene:** [`gates/dev-automation/nullg-lab-runner.py`](../../gates/dev-automation/nullg-lab-runner.py) omits 4 newer crates from `sync-build-test` clippy (`L693–696`), falls back to TOFU `StrictHostKeyChecking=accept-new` when `known_hosts_file` is absent (`L72, 119`), calls `asahi-bless --set-boot-macos` (`L844`, incompatible with custom volume names), and leaves `0644` world-readable `/tmp/nullg-*.png` screenshots ([`gates/dev-automation/scripts/nullg-dev-verify.sh`](../../gates/dev-automation/scripts/nullg-dev-verify.sh) `L291`).
- **Line-oriented INI override blind spot in `NullgVerify`:** [`lean/NullgVerify/PolicyAudit.lean`](../../lean/NullgVerify/PolicyAudit.lean) systemd drop-in auditors (`checkNiriDropinChars`, `checkGreetdDropinChars`, etc.) verify `lines.any` without rejecting later overriding key assignments in the same INI section (e.g., `OOMScoreAdjust=0` after `OOMScoreAdjust=-900`), and `checkNiriConfigChars` checks `containsChars l "focus-ring"` without verifying `{ off }` inside the `focus-ring` block.

### `AUD-14` `[LOW-14]` — Governance Freeze Variance & Documentation Metric Drift
- **Council Freeze Variance:** [`docs/council/CNL-20261209-893E_reject_nocompiler_integration.md`](../council/CNL-20261209-893E_reject_nocompiler_integration.md) (§1.2, Gate `NC-1`) mandated a freeze on new Lean CI pipelines (`NC-2`) until `2026-12-20`, and [`CNL-20261207-A518`](../COUNCIL_AUDIT_CNL-20261207-A518.md) capped v0.1 at 2 Lean cores. Steps 4.7–4.11 + `cb85de3` expanded the Lean surface to **5 cores** (`wm-policy-core` currently has zero runtime consumer in the workspace prior to `nullg-niri` / Phase 1 `nullg-wm`) and landed `NC-2` in `.github/workflows/ci.yml` on Day 03 (`2026-12-09`) without a formal Council amendment record.
- **Documentation Metric Drift:**
  - [`README.md`](../../README.md): Badges and crate table (`L8, 11, 55–63, 104–105`) reflect Step 4.11 (`5` cores, `11` crates, `1,850` decls, `11/11` modules, `49/49` self-tests, `36/36` pins), whereas prose/status/ledger lines (`L15–17, 32, 71, 95, 106, 108`) still report Step 4.7 figures (`2026-12-08`, `3` cores, `7/7` modules, `1,134` decls, `369` theorems, `31/31` self-tests, `25/25` pins, `5` packages, `67/67` Win / `73/73` Linux tests, `nullg-login 0.1.0-6`).
  - [`ROADMAP.md`](../../ROADMAP.md): Stops at Step 4.9 (omits Steps 4.10–4.11 & `NC-2`).
  - [`docs/SIGNING_KEY_CEREMONY.md`](../SIGNING_KEY_CEREMONY.md) (`L7`): Lists 5 MIT packages (missing `nullg-bar`).
  - [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) & [`docs/README.md`](../README.md) (`L31`): Still describe the initial 2-core / 6-crate layout.
  - [`VERIFICATION.md`](../../VERIFICATION.md) (`L65`): Step 4.11 row notes `98/98` Windows Rust tests vs. actual `99/99` at `cb85de3`.
