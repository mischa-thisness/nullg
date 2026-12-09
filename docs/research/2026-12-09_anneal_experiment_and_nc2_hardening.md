# NullG NC-2 Multi-Kernel ExecSeal Hardening & `google/anneal` (`v0.2.0-alpha.16`) Empirical Experiment (`2026-12-09`)

> **Status:** NC-2 CI hardening **SHIPPED & VERIFIED** on Linux `x86_64` (`linux_bwrap` untainted) and Windows; `google/anneal` remains **standalone / watchlisted** (zero `Cargo.toml`, `sources.lock.json`, or CI coupling until upstream clears Stage 1 [`#27`](https://github.com/google/anneal/issues/27) & `aarch64` / aliasing support [`#33`](https://github.com/google/anneal/issues/33)).

---

## 1. NC-2 + Anneal-Inspired CI Verification Hardening (Shipped)

Implementing `CNL-20261209-893E` (`NC-2`) alongside four TCB-hardening mechanisms borrowed from `google/anneal`'s `trusted/` architecture—without introducing any new external verifier dependencies—NullG's Lean 4 `v4.36.0` verification harness ([`scripts/negative_controls/check_axioms_and_leanchecker.py`](../../scripts/negative_controls/check_axioms_and_leanchecker.py)), guard-mutation suite ([`scripts/negative_controls/test_verification_guards.py`](../../scripts/negative_controls/test_verification_guards.py)), and GitHub Actions workflow ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)) now enforce:

1. **ExecSeal `linux_bwrap` Containment (`--require-sandbox` in CI):** Resolves `LEAN_PATH` and `<sysroot>/bin/*` once, then executes every kernel replay, audit script, NDJSON export, and external checker inside `bwrap --unshare-user --unshare-net --unshare-ipc --unshare-uts --die-with-parent --new-session` with the entire repository and Lean sysroot mounted strictly read-only (`--ro-bind`) and isolated RAM `--tmpfs /tmp`. Non-sandboxed runs are explicitly tainted (`"taint_reasons": ["unsandboxed_elaboration"]`, `"status": "tainted_verified"`).
2. **4-Checker Multi-Kernel Diversity (Excluding `nanoda_bin`):**
   - `leanchecker` (`11/11` modules)
   - `leanchecker-paranoid` (`11/11` modules)
   - Declaration-targeted `leanexport` → **`con-ron --verified`** (independent Rust checker, `6/6` proof & audit modules covering all 5 `Generated.*` cores transitively)
   - Declaration-targeted `leanexport` → **`con-leche --verified`** (independent verified Lean kernel, `6/6` proof & audit modules)
   - Explicitly excludes `nanoda_bin 0.4.17` per `CNL-20261209-893E` (upstream `#94`–`#96`) and binds that exclusion into the verification receipt.
3. **Exhaustive Axiom, Compiler-Override & Statement-Origin Separation Audit:**
   - Enforces `0 sorryAx`, `0 Lean.ofReduceBool`, `0 Lean.trustCompiler`, axioms strictly `⊆ {Classical.choice, Quot.sound, propext}`.
   - Audits `Compiler.getImplementedBy?`, `isExtern`, and `Compiler.CSimp.ext` across every declaration, forbidding all user compiler overrides (exempting only Lean's built-in inductive `<T>.ctorIdx -> <T>.ctorIdx._impl`).
   - Enforces **statement-origin separation** on every theorem type (`Expr.getUsedConstants` → `env.getModuleIdxFor?`): `Proofs.<X>PolicyProofs` statements may reference only `Init.*`, `Std.*`, `Aeneas.*`, `Generated.<X>PolicyCore`, and themselves (with `> 0` `Generated.*`-bound theorems required), while `NullgVerify.PolicyAudit` statements remain strictly `Init.*`/`Std.*`/self (zero `Aeneas`, zero `Mathlib`).
4. **Canonical Verification Receipt Schema v1 (`--receipt-out`) & Regression Diff (`--diff-receipt BASE HEAD --no-regressions`):** Binds `lean-toolchain`, `sources.lock.json`, `spec-pins.sha256`, sandbox posture, checker verdicts, per-module declaration counts, axioms, and statement-origin closure.
5. **Automated Guard-Mutation Negative Controls (`test_verification_guards.py`):** Compiles ephemeral adversarial `.olean` probes and mutated receipts/configs in isolated tempdirs and verifies fail-closed kills across **13/13** attacks (`sorry`, `native_decide`, custom `axiom`, `@[implemented_by]`, unauthorized statement-origin module `UntrustedHelper`, clean receipt parity + 4 seeded receipt regressions, `spec-pins.sha256` byte tamper, `NOPASSWD` sudoers tamper, `xwayland-satellite { on }` tamper).

### Live Verification Measurements (`2026-12-09`)

| Gate / Checker | Linux `x86_64` (`linux_bwrap` ExecSeal) | Windows Host (`sandbox=none`, tainted) | Result |
| :--- | :--- | :--- | :---: |
| **`leanchecker` (11/11 modules)** | `141.49 s` | PASS (11/11) | **PASS** |
| **`leanchecker-paranoid` (11/11 modules)** | `190.32 s` | PASS (11/11) | **PASS** |
| **Axiom + Override + Statement-Origin Audit** | `1,850` decls (`664` thms, `1,186` defs), `0` violations | `1,850` decls (`664` thms, `1,186` defs), `0` violations | **PASS** |
| **`leanexport` (6 proof/audit modules)** | `21.52 s` (`111.74 MiB` total, `< 31 MiB` peak) | `12.30 s` (`111.74 MiB` total) | **PASS** |
| **`con-ron --verified` (Rust, 6/6 modules)** | **`22,304` decls accepted** in `164.78 s` | **`22,304` decls accepted** in `50.51 s` | **PASS** |
| **`con-leche --verified` (6/6 modules)** | **`22,304` decls accepted** in `107.98 s` | **`22,304` decls accepted** in `38.69 s` | **PASS** |
| **Guard-Mutation Suite (`test_verification_guards.py`)** | **13/13 killed** inside `--require-sandbox` (`linux_bwrap`) | **13/13 killed** | **PASS** |
| **`spec-pins.sha256` & `nullg-verify --self-test`** | `36/36` pins, `49/49` self-tests (`0%` Lean churn) | `36/36` pins, `49/49` self-tests | **PASS** |
| **Receipt Schema v1 Status** | `status = "verified"`, `tainted = false`, `backend = "linux_bwrap"` | `status = "tainted_verified"`, `taint = ["unsandboxed_elaboration"]` | **PASS** |

---

## 2. Standalone `google/anneal` (`v0.2.0-alpha.16`) Experiment on `wayland_wire.rs` Slice

To empirically evaluate `google/anneal` (`cargo-anneal 0.2.0-alpha.16`, Stage 0, `x86_64-unknown-linux-gnu`, Lean `v4.35.0`, `nightly-2026-05-31`) without polluting NullG's workspace or lockfiles, an isolated zero-dependency `#![no_std]` + `alloc` slice of [`crates/nullg-login/src/wayland_wire.rs`](../../crates/nullg-login/src/wayland_wire.rs) was extracted and exercised on an ephemeral `x86_64` Linux container (`8` vCPU, `50 GiB` RAM, terminated immediately after the run).

### A. Capture Compatibility Matrix (Live Diagnostics)

| Extracted Function | Construct Profile | Capture Outcome (`0.2.0-alpha.16`) | Observed Adaptation / Friction |
| :--- | :--- | :---: | :--- |
| `slice_to_vec` (`buf[8..].to_vec()`, verbatim) | `alloc::slice::<impl [T]>::to_vec` | **REFUSED** (fail-closed) | Refused at capture (`unsupported core/alloc call alloc::slice::<impl [T]>::to_vec`). Replacing with `Vec::with_capacity` + `extend_from_slice` enters Profile v2 `AllocContracts`. |
| `decode_header` (verbatim `from_ne_bytes`) | `u32::from_ne_bytes` | **REFUSED** (fail-closed) | Refused in `0.2.0-alpha.16` (`ne_bytes` landed on `main` post-`alpha.16`). |
| `decode_header` (`from_le_bytes`, bit-identical on LE `aarch64`/`x86_64`) | `&[u8]`, `Result<Option<DecodedHeader>, WireError>`, `from_le_bytes` | **CAPTURED (Profile v2)** | `68,693 B` `Captured.lean` (`UnitTheoremV2`, experimental Profile v2 taint). |
| `decode_next_message` (`from_le_bytes` + `Vec::with_capacity` + `extend_from_slice` + `?`) | `&[u8]`, `Vec<u8>`, slice range `&buf[8..hdr.size]`, `?` | **CAPTURED (Profile v2)** | Captures cleanly into `UnitTheoremV2` under `--panic abort`. |
| `encode_message` (`to_le_bytes` + `checked_add` + `Vec::with_capacity` + `extend_from_slice`) | `&[u8]`, `Vec<u8>`, `checked_add` | **CAPTURED (Profile v2)** | Captures cleanly into `UnitTheoremV2` under `--panic abort`. |
| `validate_header_word(word1: u32, buf_len: usize) -> u8` | Pure scalar framing validator | **CAPTURED (Profile v1)** | `14,764 B` `Captured.lean` (`UnitTheorem`, grounded scalar MIR). Required `(size & 3) != 0` in place of `size % 4 != 0` because `Anneal.MirSymExec` currently implements `.bitAnd` but not `.rem`. |

### B. End-to-End Machine-Checked Proof, Receipt & Negative Control

For `validate_header_word(word1: u32, buf_len: usize) -> u8`, a zero-`sorry` Lean 4 specification (`Spec.lean`) and symbolic path-tree proof (`Proof.lean`, using bundled `Anneal.MirSymExec.SymTree` `symProgExecTree` + `bodyVerified_of_symProgExecTree` + `symProgExecTree_entry_eq_behavior`) were verified end-to-end:

- **Proved Properties (Universal over all `2^32 × 2^64` inputs):**
  1. Complete UB-freedom, panic-freedom, and termination (`BodyVerified` + `¬ Diverges`).
  2. Exact framing classification: returns `1` (`InvalidHeaderSize`) iff `(word1 >> 16) < 8 ∨ (word1 >> 16) % 4 ≠ 0`; returns `3` (`Incomplete`) iff valid header and `buf_len < size`; returns `0` (`Valid`) iff valid header and `buf_len ≥ size`.
  3. Mechanically proved that the `size > MAX_WAYLAND_MSG_BYTES (65536)` branch (`return 2`) is **unreachable dead code** for any 16-bit Wayland message length (`word1 >> 16 ≤ 65535 < 65536`).
- **Verification Result (`cargo anneal verify`):**
  - **PASS (`RC=0`, `91.80 s` total: `2.34 s` capture + `89.14 s` proof & audit).**
  - **Multi-kernel replay:** `con-ron` accepted **`4,595` replayed kernel declarations** (`0 sorry`, axioms `[Classical.choice, Quot.sound, propext]`).
  - **Receipt Schema v3 (`cargo anneal inspect --passive`):** verified (`receipt_sha256: de4fc8abf3b6`, `exactType: true`, `expectedConeDeclarations: 1835`).
- **Seeded Mutation Negative Control (`size < 8` → `size < 4`):**
  - Re-running `cargo anneal verify` against the mutated Rust source immediately **KILLED (`RC=1`, `27.93 s`, `proof_failed`)**, failing definitional equality on `symProgExecTree`.

### C. Operational Findings & Re-Entry Decision

1. **Container / OverlayFS Quirks:** On Linux container `overlay` filesystems, `anneal-rustc-capture`'s `/proc/self/maps` vs `fstat(2)` `(st_dev, st_ino)` integrity check rejects its own `librustc_driver-*.so` unless the Anneal toolchain cache sits on a single-`st_dev` filesystem (such as `tmpfs` or `ext4`). Furthermore, container masked `/proc` and kernels without Landlock ABI `>= 3` disable both Tier 1 `linux_bwrap` (`--unshare-pid`) and Tier 2 `linux_landlock_seccomp`, forcing `--allow-unsandboxed-elaboration` (tainted). Standard Ubuntu 24.04 VMs avoid both issues.
2. **Proof-Effort Ratio vs Charon + Aeneas:** Proving a 12-line scalar function at the raw MIR level required ~380 LOC of Lean 4 (`SymPathTree` + `evalBinOp`/`decodeScalar` lifting) and `91.8 s`, whereas NullG's Charon + Aeneas functional proofs cover ~20–35 functions per core in comparable Lean LOC. For safe `#![forbid(unsafe_code)]` policy cores, Charon + Aeneas remains decisively more productive; for bounded safe parser panic-freedom, `Kani` remains far cheaper.
3. **Where Anneal Will Fit:** Keep `google/anneal` on a passive watchlist with **zero NullG repo coupling** until upstream clears Stage 1 (`#27` audited TCB), grounds Profile v2 correspondence against `lean-miri`, and ships `aarch64` / ref+ptr aliasing (`#33`)—at which point it becomes a natural candidate for **Phase 2 `unsafe` bare-metal / zero-copy code** (`nullg-uki-boot` UEFI loader and `nullg-diagd` framing).
