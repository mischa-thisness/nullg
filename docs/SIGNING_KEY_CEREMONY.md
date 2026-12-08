# NullG `[nullg]` Pacman Repository Signing Key Ceremony Runbook

> **Governance:** Executive Council Decision Record [`CNL-20261207-A518`](COUNCIL_AUDIT_CNL-20261207-A518.md)  
> **Hard Rules:**
> - **ZERO blind cron auto-signing** (`.github/workflows/repo-signing.yml` runs strictly via human `workflow_dispatch`).
> - **Split Certify Master vs. Signing Subkey:** The offline Ed25519 master key (`[C]`, never uploaded to GitHub) certifies a time-bounded Ed25519 signing subkey (`[S]`). Only the exported signing subkey (`--export-secret-subkeys`) and its passphrase are stored in the protected GitHub Environment.
> - **First-Party MIT Scope Only:** Public `[nullg]` feed signs and publishes the 5 MIT first-party packages (`nullg-bootctl`, `nullg-login`, `nullg-opbroker`, `nullg-confinement`, `nullg-base`). Proprietary fetchers (`antigravity-bin`, `1password-cli-bin`) remain local pinned PKGBUILDs promoted strictly via `scripts/promote_fetcher.py`.
> - **Pause Gate:** Execute this ceremony **only after explicit principal confirmation**.

---

## 1. Key Topology

| Channel | Public Key in Git | Fingerprint Pin in Git | GitHub Protected Environment | GitHub Environment Secrets | Offline Master Backup |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`testing`** | `keys/nullg-testing.asc` | `keys/nullg-testing-fingerprint.txt` | `testing-signing` *(required reviewer: `mischa-thisness`, branch `main` only)* | `NULLG_TESTING_SIGNING_KEY`, `NULLG_TESTING_SIGNING_PASSPHRASE` | 1Password `Bot` / offline encrypted vault + revocation cert |
| **`stable`** *(post-14d burn-in)* | `keys/nullg-stable.asc` | `keys/nullg-stable-fingerprint.txt` | `stable-promotion` *(required reviewer: `mischa-thisness`, requires `soak_tag`)* | `NULLG_STABLE_SIGNING_KEY`, `NULLG_STABLE_SIGNING_PASSPHRASE` | Separate offline Ed25519 master + revocation cert |

---

## 2. Offline Key Generation Ceremony (`nullg-testing`)

Run in an isolated temporary `GNUPGHOME` (`0700`, RAM-backed `/tmp` or encrypted offline host — never in `~/.gnupg`):

```bash
set -euo pipefail
CEREMONY_DIR="$(mktemp -d /tmp/nullg-key-ceremony-XXXXXX)"
chmod 0700 "$CEREMONY_DIR"
trap 'gpgconf --homedir "$CEREMONY_DIR" --kill gpg-agent || true; rm -rf "$CEREMONY_DIR"' EXIT
export GNUPGHOME="$CEREMONY_DIR"

# 1. Generate high-entropy passphrase (store immediately in 1Password / offline backup)
PASS="$(openssl rand -base64 36)"
printf '%s' "$PASS" > "$CEREMONY_DIR/passphrase"
chmod 0600 "$CEREMONY_DIR/passphrase"

# 2. Generate Ed25519 certify-only master key + 1-year Ed25519 signing subkey
gpg --no-options --batch --pinentry-mode loopback --passphrase-file "$CEREMONY_DIR/passphrase" --gen-key <<'EOF'
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert
Subkey-Type: eddsa
Subkey-Curve: ed25519
Subkey-Usage: sign
Name-Real: NullG Testing Repository Signer
Name-Email: 360525990+mischa-thisness@users.noreply.github.com
Expire-Date: 1y
%commit
EOF

# 3. Extract 40-hex primary fingerprint
MASTER_FPR="$(gpg --no-options --with-colons --list-secret-keys | awk -F: '/^fpr:/ { print $10; exit }')"
echo "MASTER_FPR=${MASTER_FPR}"

# 4. Export public key (safe to commit) + revocation certificate (keep offline ONLY)
gpg --no-options --armor --export "$MASTER_FPR" > "$CEREMONY_DIR/nullg-testing.asc"
printf '%s\n' "$MASTER_FPR" > "$CEREMONY_DIR/nullg-testing-fingerprint.txt"
gpg --no-options --batch --pinentry-mode loopback --passphrase-file "$CEREMONY_DIR/passphrase" \
  --armor --export-secret-keys "$MASTER_FPR" > "$CEREMONY_DIR/nullg-testing-master-OFFLINE-BACKUP.asc"
gpg --no-options --batch --pinentry-mode loopback --passphrase-file "$CEREMONY_DIR/passphrase" \
  --armor --export-secret-subkeys "$MASTER_FPR" > "$CEREMONY_DIR/nullg-testing-subkey-CI.asc"
# GnuPG 2.1+ automatically pre-generates the signed revocation certificate here:
cp "$CEREMONY_DIR/openpgp-revocs.d/${MASTER_FPR}.rev" "$CEREMONY_DIR/nullg-testing-revoke.asc"
```

---

## 3. Backup, Protected Environment Setup & Public Key Commit

1. **Offline Master Backup (BEFORE deleting `$CEREMONY_DIR`):**
   - Store `nullg-testing-master-OFFLINE-BACKUP.asc`, `nullg-testing-revoke.asc`, and `passphrase` in your offline hardware backup / 1Password vault (`Bot` or personal offline backup). **Never commit any of these files to git.**
2. **Create Protected GitHub Environments (`testing-signing` & `stable-promotion`):**
   ```bash
   # Create `testing-signing` and `stable-promotion` environments restricted strictly to `main` with Mischa as required reviewer
   USER_ID="$(gh api user --jq .id)"
   for ENV_NAME in testing-signing stable-promotion; do
     jq -n --argjson uid "$USER_ID" '{reviewers:[{type:"User",id:$uid}],deployment_branch_policy:{protected_branches:false,custom_branch_policies:true}}' |
       gh api --method PUT "repos/mischa-thisness/nullg/environments/${ENV_NAME}" --input -
     gh api --method POST "repos/mischa-thisness/nullg/environments/${ENV_NAME}/deployment-branch-policies" \
       -f name=main -f type=branch
   done

   # Upload ONLY the signing subkey + passphrase to `testing-signing`
   gh secret set NULLG_TESTING_SIGNING_KEY --repo mischa-thisness/nullg --env testing-signing < "$CEREMONY_DIR/nullg-testing-subkey-CI.asc"
   gh secret set NULLG_TESTING_SIGNING_PASSPHRASE --repo mischa-thisness/nullg --env testing-signing < "$CEREMONY_DIR/passphrase"
   ```
3. **Commit Public Key & Fingerprint Pin:**
   - Copy `nullg-testing.asc` → `keys/nullg-testing.asc`
   - Copy `nullg-testing-fingerprint.txt` → `keys/nullg-testing-fingerprint.txt`
   - Run `python3 scripts/audit_repo_hygiene.py` (confirms zero private key blocks committed!).

---

## 4. End-to-End Verification Commands

### 4.1 Verify Offline Container Signing (`--network none`)
```bash
# Dry-run verification (zero production secrets needed):
python3 scripts/sign_nullg_repo.py \
  --channel testing \
  --packages /path/to/built-pkgs \
  --output /tmp/nullg-repo-dryrun \
  --ephemeral-dry-run

# Production signing via GitHub Actions (requires reviewer approval in `testing-signing`):
gh workflow run repo-signing.yml --repo mischa-thisness/nullg \
  -f channel=testing -f dry_run=false
```

### 4.2 Verify `pacman-key` Enrollment & Signature Trust on Physical `j516s`
```bash
# On physical j516s (wrapped in `sudo systemd-run --wait --pipe --collect ...` over TB4 SSH):
FPR="$(cat keys/nullg-testing-fingerprint.txt)"
sudo pacman-key --add keys/nullg-testing.asc
sudo pacman-key --finger "$FPR"
sudo pacman-key --lsign-key "$FPR"

# Confirm pacman.conf matches [nullg] -> [aurora] -> [core] / [extra] and Required DatabaseRequired:
lake exe nullg-verify --check-pacman overlay/etc/pacman.conf
```
