# NullG Public Repository Signing Keys (`keys/`)

> **Strict Policy (`CNL-20261207-A518`):** This directory MUST contain **public keys and fingerprints ONLY** — never private keys, passphrases, or revocation certificates.

## Committed Public Keys

| File | Role | Primary Fingerprint | SHA-256 |
| :--- | :--- | :--- | :--- |
| [`aurora-alarm.asc`](aurora-alarm.asc) | Upstream `aurora-silicon/alarm-aurora` `[aurora]` repo signing key | `A33623FB30665BEFAA0FFB6DE35EC749219B20F7` | `61958de67d68a099bb73075da94b244223d811a80e65edd512403a147734236d` |
| [`nullg-testing.asc`](nullg-testing.asc) | First-party `[nullg]` testing repository key (Ed25519 `[C]` offline master + 1-year `[S]` subkey `68C0CAEE4B05602CAE558CE1F9ADB820E4BCBCAF` in protected GitHub Environment `testing-signing`) | `E25C466DDCCE515ECE2E4FD03170B294B5638781` | `79802a23b434df68df444ab7913c7fd34c1bb9b249f594ee0a936a23f6d3c23f` |

## Operator Key Topology & Pending `stable` Key

Full Ed25519 certify-master + signing-subkey ceremony, protected GitHub Environment setup, and `pacman-key` verification commands live in [**`docs/SIGNING_KEY_CEREMONY.md`**](../docs/SIGNING_KEY_CEREMONY.md).

1. **`nullg-testing` (Active):** Public key committed at [`keys/nullg-testing.asc`](nullg-testing.asc) and 40-hex primary fingerprint pinned at [`keys/nullg-testing-fingerprint.txt`](nullg-testing-fingerprint.txt). The offline Ed25519 certify master (`[C]`) and pre-generated revocation certificate remain strictly offline (never uploaded to GitHub). Only the exported 1-year signing subkey (`--export-secret-subkeys`, `sec#` + `ssb`) and passphrase live in protected GitHub Environment **`testing-signing`** (`main` branch only, required reviewer: `mischa-thisness`).
2. **`nullg-stable` (Post-14d Burn-In):** Generated separately after the 14-day physical `j516s` burn-in (`2026-12-20` mandatory Council revisit) and pinned at `keys/nullg-stable.asc` + `keys/nullg-stable-fingerprint.txt`, gated by protected GitHub Environment **`stable-promotion`** (`main` branch only, required reviewer: `mischa-thisness`, verified `testing-YYYYMMDD.N` `soak_tag`).
3. **Offline Verification Boundary:** `scripts/sign_nullg_repo.py` executes inside a `--network none` container, fails closed if the imported signing subkey does not match the committed `keys/*-fingerprint.txt` file, signs with `--digest-algo SHA512`, and independently verifies every generated `.sig` against an isolated verify-only keyring containing strictly the committed public key (`keys/*.asc`).
