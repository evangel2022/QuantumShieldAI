# Security Policy

**QuantumShield AI — Community Edition**

This document describes how to report security vulnerabilities, what we expect from
researchers, and the security posture of this project — including what it does **not** claim.

---

## Project status

QuantumShield AI is currently **pre-release Alpha software** (`0.1.0-alpha.1`).

It is an evaluation build. It is **not** a production security boundary, and it must not be
relied upon to protect real systems or real data.

---

## Supported versions

Because this is a pre-1.0 Alpha, security support is limited to the **latest published
version** only.

| Version | Supported | Notes |
|---|---|---|
| `0.1.0-alpha.1` | ✅ Current | Active development |
| Any earlier pre-release | ❌ | Superseded; please upgrade |

There are no long-term-support (LTS) branches at this stage. Once the project reaches a stable
release line, this section will define supported branches explicitly.

---

## Reporting a vulnerability

> ### ✅ Private reporting is ENABLED
>
> **GitHub Private Vulnerability Reporting is active on this project's repository.**
>
> Use it — do **not** open a public issue. The advisory draft stays private between you and the
> maintainer until a fix is ready.
>
> The repository is not yet populated with the source code, but the private reporting channel is
> already operational and monitored.

### How to report

**Direct link:**

```
https://github.com/evangel2022/QuantumShieldAI/security/advisories/new
```

**Or through the interface:**

```
https://github.com/evangel2022/QuantumShieldAI  →  Security tab
                                                →  "Report a vulnerability"
```

This creates a **private security advisory draft**. It is visible only to you and the maintainer.
You can attach reproduction details, discuss remediation, and coordinate disclosure there.

### Things to know before reporting

| Point | Detail |
|---|---|
| **A GitHub account is required** | The channel is GitHub-hosted. No email or PGP alternative is currently published |
| Do not send to an unlisted address | **Never guess or invent an email address.** If you were given one directly by the maintainer, that is the only address to use |
| Keep it private | Please do not open a public issue, PR, or discussion describing an unfixed vulnerability |
| Sanitize evidence | See [What NOT to include](#what-not-to-include-in-a-report) — never attach credentials, keys, or unsanitized diagnostics |

> **If you are evaluating this build outside the repository** (for example from a handed-over
> bundle), you may also report through the same private channel that delivered the build.


### Please do not

- Open a **public** issue describing an unfixed vulnerability.
- Post proof-of-concept details publicly before a fix is available.
- Test against systems or data you do not own or have written permission to test.

---

## What to include in a report

Please provide enough detail to reproduce the issue:

| Item | Detail |
|---|---|
| **Summary** | One sentence describing the issue |
| **Affected version** | Output of `qshield --version` (e.g. `qshield 0.1.0-alpha.1 (protocol v1)`) |
| **Image digest** | If container-related: the image digest, e.g. `sha256:d6cd2439a511f4aaf7bb502906ad4ef35d935274f24674e7c7d67169aecbfdd5` |
| **Component** | Which crate, page, or gate (`ai-gateway`, `audit-vault`, `identity-security`, TUI page, Docker config, …) |
| **Reproduction** | Minimal numbered steps |
| **Observed vs expected** | What happened, and what you expected |
| **Impact** | What an attacker gains; what data or control is exposed |
| **Evidence** | Log excerpts — **sanitized** (see below) |

### Diagnostic bundle

If the issue is operational, `diagnose-uat.cmd` produces a **sanitized** bundle. It strips
database passwords, KEKs, DEKs, private keys, 64-character hex secrets and canary values
*before* writing, and refuses to write the file if redaction cannot be confirmed.

---

## What NOT to include in a report

**Never send any of the following, in a report or in public:**

| Never disclose | Why |
|---|---|
| The demo agent **credential token** | Grants authenticated Gateway access. It is single-use and unrecoverable — if it leaks, rotate it with `get-credential.cmd` |
| **KEK / DEK** material | Unseals the audit signing key |
| **Audit signing key** seed or private material | Would allow forging audit history |
| **Release signing private key** | Would allow forging release artifacts |
| Database passwords (`.env.uat`, `.env`) | Full data-store access |
| Private keys of any kind | — |
| **Unsigned / unsanitized** diagnostic output | May embed the above |
| Personal data of third parties | — |

If you suspect a secret has leaked, **stop and report that fact alone** — do not reproduce the
secret in your message.

---

## What we commit to

| Commitment | Target |
|---|---|
| Acknowledge receipt | Within **7 days** |
| Initial assessment (severity + validity) | Within **14 days** |
| Coordinated disclosure decision | Within **90 days** of the report, or sooner if a fix ships |
| Credit | Given in the release notes if you wish |

These are targets, not contractual guarantees. This is a pre-release Community project with no
dedicated security team.

---

## Responsible disclosure

We ask that you:

1. Give the maintainer a reasonable opportunity to fix the issue before public disclosure.
2. Avoid privacy violations, data destruction, and service disruption while testing.
3. Only interact with accounts and data you own or have explicit permission to use.
4. Do not use findings to extort, or to demand payment or credit.

We will not pursue legal action against researchers who act in good faith under this policy.

---

## Security posture

### What this build does well

| Control | Implementation |
|---|---|
| **Deny by default** | Gateway serves nothing without an explicit allow rule |
| **Egress disabled by default** | No request can reach an external provider unless an operator deliberately enables it |
| **Every decision audited** | Hash-chained, ML-DSA-65-signed — denials included |
| **Audit key protection** | Seed sealed by a host AES-256-GCM KEK; never plaintext in the database |
| **Credential handling** | One-time TTY delivery; only an HMAC-SHA-384 hash stored; unrecoverable by design |
| **Least-privilege database role** | Daemon connects as `qshield_app`; refuses to start as superuser or migrator |
| **Container hardening** | Non-root `10001:10001`, read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, no Docker socket, loopback-only ports |
| **Fail-closed pipeline** | `validate → authenticate → authorize → security → rate limit → egress → provider → audit` |

### Known limitations and caveats

Please read these before evaluating. Each is a deliberate, disclosed limitation.

| Limitation | Detail |
|---|---|
| **Alpha quality** | Not a production security boundary. APIs and behaviour may change. |
| **Not FIPS-validated** | ML-KEM-768, ML-DSA-65, AES-256-GCM and HKDF-SHA-384 are RustCrypto implementations exercised against NIST ACVP and RFC 5869 test vectors. **ACVP vector coverage is not a certification.** No FIPS claim is made anywhere in this project. |
| **StubProvider only** | No real external model provider is integrated. Nothing in this build demonstrates an actual external AI call. |
| **Disclosed container CVEs** | The runtime image reports **1 Critical and 14 High** OS-package findings. The Critical was proven component-absent; the Highs were individually triaged as unreachable and Debian ships no backport. **These findings are public and were not suppressed.** |
| **Egress cannot be enabled from the UI** | Requires an operator configuration change; deliberately not exposed as a one-click toggle. |
| **Audit signing key is per-environment** | Loss of the KEK means historical signatures can no longer be verified. |
| **Legacy `audit-key-1` rows** | Written by pre-fix builds; permanently unverifiable and reported as `missing_key`. |
| **No bit-for-bit reproducibility claim** | The build procedure reproduces functionally. Byte-identical outputs have not been demonstrated. |
| **No CI pipeline** | Quality gates are run manually; results are recorded in prose reports. |
| **Demo credential is intentionally unrecoverable** | There is no API, endpoint, or file that returns a previously issued token. Rotation is the only recovery path. |

### Non-claims — what this project does NOT assert

To prevent misreading of the above:

- ❌ Not FIPS-validated, FIPS-certified, or FIPS-compliant.
- ❌ Not free of vulnerabilities.
- ❌ Not a guarantee of security, confidentiality, or integrity for any workload.
- ❌ Not validated against any real external AI provider.
- ❌ Not audited by a third party.

---

## Cryptographic implementation

| Primitive | Standard | Purpose |
|---|---|---|
| ML-KEM-768 | FIPS 203 | Key encapsulation |
| ML-DSA-65 | FIPS 204 | Audit-event and model signatures |
| AES-256-GCM | SP 800-38D | Symmetric AEAD (KEK/DEK) |
| HKDF-SHA-384 | RFC 5869 | Key derivation |
| SHA-256 | FIPS 180-4 | Hash chain |

Correctness is demonstrated against published test vectors committed to the repository. This
is evidence of conformance to those vectors — **not** a certification of the implementation.

---

## Release artifact verification

When a signed release exists, artifacts will be verifiable by:

- **SHA-256 checksums** (`SHA256SUMS`)
- **A detached signature** over the checksum file, using an **offline release signing key**
  whose public key is published and whose fingerprint is recorded in the release notes
- **A container image digest**, recorded separately from file checksums

Until such a release is published, no signed artifacts exist and none should be trusted as if
they did.

> The release signing key is independent of the audit signing key, the vault KEK, and all
> runtime credentials. It is never stored in the repository.

---

## Contact

| Purpose | Channel |
|---|---|
| **Security report** | **GitHub Private Vulnerability Reporting** — [open an advisory](https://github.com/evangel2022/QuantumShieldAI/security/advisories/new) (see [§Reporting](#reporting-a-vulnerability)) |
| **General questions** | Not yet available publicly |
| **Public issue tracker** | Not yet available — the repository is not yet populated |

**Outstanding items before general availability:**

- Source code has not yet been published to the repository (the private reporting channel is
  already live and monitored).
- No public issue tracker or discussion channel exists yet.
- No email or PGP reporting alternative is published; adding one requires a verified,
  maintainer-controlled address.

---

*Last updated: 2026-12-06 · Applies to `0.1.0-alpha.1`*
