# Verifying a QuantumShield AI Release

**Applies to:** Community Edition `0.1.0-alpha.1`
**Signing key fingerprint:** `SHA256:NC50K4xrP6olhjVQ6xtxWUXcbkarteKe9COU6GYppe4` (Ed25519)

This document explains how to verify that a release artifact is authentic and unmodified.
Verification needs **only standard OpenSSH** — `ssh-keygen` ships with Windows 10+, macOS and
nearly every Linux distribution. No project tooling is required.

---

## What you are verifying

A release has three independent things to check. They answer different questions:

| Layer | Question it answers | Method |
|---|---|---|
| **1. File integrity** | Is each file byte-identical to what the project published? | `SHA256SUMS` |
| **2. Manifest authenticity** | Was `SHA256SUMS` produced by the project, or tampered with? | Detached Ed25519 signature |
| **3. Container image identity** | Is this the exact image the project published? | Image digest |

All three are needed. A checksum alone proves nothing if an attacker also replaced the checksum
file — which is why the manifest is signed.

---

## Step 0 — Get the public key out-of-band

**Do not trust a public key delivered alongside the artifacts you are verifying** — an attacker
who can modify artifacts can modify the key too.

Obtain the fingerprint from a channel you trust independently:

```
SHA256:NC50K4xrP6olhjVQ6xtxWUXcbkarteKe9COU6GYppe4
```

Public key:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuiOlBeispHb18gztwobw2dIlrwT860tNfjuP+1hMOc qshield-release-0.1.0-alpha.1-protected
```

Compare it against the fingerprint published in the release announcement or on the project site.
**If it does not match, stop.**

---

## Step 1 — Verify file integrity

```bash
sha256sum -c SHA256SUMS
```

On macOS:

```bash
shasum -a 256 -c SHA256SUMS
```

**Expected output:** every line reports `OK`.

```
2e7be8609138fd0c9f49bd2898a9f45eac2e918047969022b0fdb3a6007f08b0  .gitignore: OK
25861297f4a7aaf28273aea423b78bf612af9e180c40ec15c408bd48fdec97ab  Cargo.lock: OK
...
```

**If any line reports `FAILED`, the file is corrupted or tampered with. Do not use it.**

> **Windows note:** use WSL or Git Bash for `sha256sum`. PowerShell equivalent:
> ```powershell
> Get-FileHash <file> -Algorithm SHA256
> ```
> and compare against the manifest by hand.

---

## Step 2 — Verify the manifest signature

This is the step that makes the checksums trustworthy. It proves `SHA256SUMS` itself was signed by
the project's private key, which never leaves offline storage.

### 2.1 Create the `allowed_signers` file

`ssh-keygen -Y verify` needs an **`allowed_signers`** file, not a raw `.pub`. This is the most
common point of confusion.

```bash
cat > allowed_signers <<'EOF'
qshield-release-0.1.0-alpha.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILuiOlBeispHb18gztwobw2dIlrwT860tNfjuP+1hMOc
EOF
```

Format: `<identity> <keytype> <base64-key>`. The identity string must match exactly.

### 2.2 Verify

The manifest must be fed on **stdin** — this command does not take a file argument for the data.

```bash
ssh-keygen -Y verify -f allowed_signers \
                    -I qshield-release-0.1.0-alpha.1 \
                    -n file \
                    -s SHA256SUMS.sig < SHA256SUMS
```

**Expected output:**

```
Good "file" signature for qshield-release-0.1.0-alpha.1 with ED25519 key SHA256:NC50K4xrP6olhjVQ6xtxWUXcbkarteKe9COU6GYppe4
```

Exit code `0` means the signature is valid **and** the manifest is unmodified.

**If you see any of:**

| Output | Meaning |
|---|---|
| `Could not verify signature` | Manifest modified, wrong key, or wrong identity string |
| `incorrect signature` | Manifest altered after signing |
| `unsupported hash algorithm` | Signature file corrupted |
| `No such file or directory` | `SHA256SUMS.sig` missing |

…then **do not trust the artifacts.** Re-download from the official source and retry.

### 2.3 PowerShell equivalent

PowerShell cannot pipe binary-safe into `ssh-keygen`, so use .NET:

```powershell
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = "ssh-keygen"
$psi.Arguments = '-Y verify -f allowed_signers -I qshield-release-0.1.0-alpha.1 -n file -s SHA256SUMS.sig'
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
$raw = [System.IO.File]::ReadAllBytes("SHA256SUMS")
$p.StandardInput.BaseStream.Write($raw, 0, $raw.Length)
$p.StandardInput.Close()
$p.StandardOutput.ReadToEnd()
$p.StandardError.ReadToEnd()
$p.WaitForExit()
$p.ExitCode    # 0 = valid
```

---

## Step 3 — Verify the container image

The image digest is **content-addressed** — it is derived from the image contents, so it cannot be
forged. It is therefore recorded **separately** from the file checksums.

```bash
docker pull qshield/daemon:0.1.0-alpha.1
docker inspect qshield/daemon:0.1.0-alpha.1 --format '{{.Id}}'
```

**Expected:**

```
sha256:d6cd2439a511f4aaf7bb502906ad4ef35d935274f24674e7c7d67169aecbfdd5
```

If the digest differs, you are not running the published image.

> **This digest is the candidate verified in the RELEASE-READINESS-002 and RELEASE-HARDENING-003
> audits.** It is recorded in `SHA256SUMS` only as a comment, not as a file hash — an image has no
> file to hash.

---

## Complete verification script

```bash
#!/usr/bin/env bash
set -euo pipefail

IDENTITY="qshield-release-0.1.0-alpha.1"
PUBKEY="AAAAC3NzaC1lZDI1NTE5AAAAILuiOlBeispHb18gztwobw2dIlrwT860tNfjuP+1hMOc"
EXPECTED_FP="SHA256:NC50K4xrP6olhjVQ6xtxWUXcbkarteKe9COU6GYppe4"
EXPECTED_DIGEST="sha256:d6cd2439a511f4aaf7bb502906ad4ef35d935274f24674e7c7d67169aecbfdd5"

echo "[1/3] File integrity"
sha256sum -c SHA256SUMS

echo "[2/3] Manifest signature"
printf '%s ssh-ed25519 %s\n' "$IDENTITY" "$PUBKEY" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I "$IDENTITY" -n file \
           -s SHA256SUMS.sig < SHA256SUMS

echo "[3/3] Container image"
ACTUAL=$(docker inspect qshield/daemon:0.1.0-alpha.1 --format '{{.Id}}')
[ "$ACTUAL" = "$EXPECTED_DIGEST" ] || { echo "DIGEST MISMATCH: $ACTUAL"; exit 1; }
echo "image digest OK"

echo "ALL VERIFIED"
```

---

## What verification does NOT tell you

Be clear about the limits:

| Not proven by these steps | Why |
|---|---|
| That the software is **secure** | Signature proves origin and integrity, not absence of vulnerabilities |
| That the build is **bit-for-bit reproducible** | Two builds of this project produce functionally identical but byte-different binaries |
| That the **dependencies** are safe | See the SBOM documents |
| That the image has **no known CVEs** | 15 Critical/High OS findings are **disclosed**, not fixed — see "Known limitations" in the README |
| **FIPS validation** | None is claimed. This is not a FIPS-validated cryptographic module |

---

## Key rotation and revocation

If the key fingerprint changes, that is a **security-relevant event**. A legitimate rotation will
be accompanied by:

1. A release announcement naming the new fingerprint.
2. A transition statement signed by **both** the old and new keys.

If you see a new fingerprint without such an announcement, **do not trust it** — report it via the
private channel in [`SECURITY.md`](../../SECURITY.md).

The previous release signing key —
`SHA256:PLkzkqeAidFxC+CwXV+pWL4HCRq8k+NnZ110Ua+NoIY` — is **REVOKED**. It was generated with an
empty passphrase and must never be used to verify a release.

---

## Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `Could not verify signature` with a correct-looking setup | Passed a `.pub` file to `-f` instead of `allowed_signers` | Build `allowed_signers` as in §2.1 |
| Same error, correct `allowed_signers` | `-I` identity does not match the file | Must be exactly `qshield-release-0.1.0-alpha.1` |
| Command hangs | `ssh-keygen` waiting for a passphrase — you are using a private key | Verification needs only the **public** key |
| `sha256sum: command not found` (Windows) | Not in cmd/PowerShell | Use WSL, Git Bash, or `Get-FileHash` |
| All checksums fail | Archive extracted with line-ending conversion | Re-extract in binary mode |

---

*Last updated: 2026-12-06 · Applies to `0.1.0-alpha.1`*
