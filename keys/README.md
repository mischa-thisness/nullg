# NullG Public Repository Signing Keys (`keys/`)

> **Strict Policy (`CNL-20261207-A518`):** This directory MUST contain **public keys and fingerprints ONLY** — never private keys, passphrases, or revocation certificates.

## Committed Upstream Key

| File | Role | Fingerprint | Pinned SHA-256 (`sources.lock.json`) |
| :--- | :--- | :--- | :--- |
| [`aurora-alarm.asc`](aurora-alarm.asc) | Upstream `aurora-silicon/alarm-aurora` `[aurora]` repo signing key | `A33623FB30665BEFAA0FFB6DE35EC749219B20F7` | `61958de67d68a099bb73075da94b244223d811a80e65edd512403a147734236d` |

## Pending Operator Ceremony — `[nullg]` Signing Keys

Per Step 4 governance, public `[nullg]` signing keys are **not published until explicitly approved by the principal** after offline key generation and protected GitHub Environment setup:

1. Generate two dedicated Ed25519 offline GPG keys (never shared with personal/SSH keys):
   - **`nullg-testing`** → commit public key to `keys/nullg-testing.asc` + 40-hex fingerprint to `keys/nullg-testing-fingerprint.txt`; store private key & passphrase strictly in GitHub Environment **`testing-signing`** secrets (`NULLG_TESTING_SIGNING_KEY`, `NULLG_TESTING_SIGNING_PASSPHRASE`).
   - **`nullg-stable`** → commit public key to `keys/nullg-stable.asc` + 40-hex fingerprint to `keys/nullg-stable-fingerprint.txt`; store private key & passphrase strictly in protected GitHub Environment **`stable-promotion`** (requiring human reviewer approval + verified soak tag).
2. `scripts/sign_nullg_repo.py` fails closed if the imported signing key fingerprint does not match the committed `keys/*-fingerprint.txt` file, and runs inside a `--network none` container.
