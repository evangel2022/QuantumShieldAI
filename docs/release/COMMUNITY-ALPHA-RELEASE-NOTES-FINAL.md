# QuantumShield AI — Community Edition `v0.1.0-alpha.1`

**English** · [简体中文](COMMUNITY-ALPHA-RELEASE-NOTES-FINAL.zh-CN.md)

> **STATUS: PREPARED — NOT PUBLISHED**
>
> This release is **approved for release with reservations** but has **not been published**. No Git
> repository has been initialized, no tag created, no artifact uploaded. Publication requires
> separate, explicit authorization.
>
> **Read [Known Limitations](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.md) before evaluating.**

---

## Overview

QuantumShield AI is a **post-quantum AI security daemon with a terminal interface**. It places a
policy-enforcing gateway in front of AI model calls: every request passes identity verification,
authorization, content inspection, rate limiting and an egress gate before any provider is reached —
and every decision, allowed or denied, is written to a cryptographically signed hash chain.

This is the **first Community Edition Alpha**: an evaluation build for people who want to examine
how a security boundary around AI calls can be constructed with post-quantum primitives, and to
critique it early.

It runs locally. Nothing leaves your machine unless you deliberately enable egress.

---

## Scope of Community Edition

The Community Edition is the **complete product**. There is no proprietary tier, no withheld
feature, and no commercial edition.

What is **not** included, and is not claimed:

- Real external model provider integrations
- A hosted or cloud service
- Multi-tenant isolation
- A web interface

---

## Post-quantum cryptography

| Primitive | Standard | Role |
|---|---|---|
| **ML-KEM-768** | FIPS 203 | Key encapsulation |
| **ML-DSA-65** | FIPS 204 | Audit-event and model signatures |
| **AES-256-GCM** | SP 800-38D | Symmetric encryption (KEK/DEK) |
| **HKDF-SHA-384** | RFC 5869 | Key derivation |
| **SHA-256** | FIPS 180-4 | Audit hash chain |

Implemented via RustCrypto. Correctness is exercised against **NIST ACVP** and **RFC 5869** test
vectors committed to the repository.

> **No FIPS validation is claimed.** ACVP vector coverage demonstrates conformance to published test
> vectors; it is **not** a certification of the implementation. No FIPS claim is made anywhere in
> this project.

---

## Architecture

```
        ┌──────────┐
        │   TUI    │  six pages, terminal
        └────┬─────┘
             │ JSON-lines protocol (TCP, loopback)
        ┌────▼──────────────────────────────────┐
        │           qshield-daemon              │
        │  validate → authenticate → authorize  │
        │    → security inspection → rate limit │
        │    → egress gate → provider → audit   │
        │                                       │
        │  audit signing key ── sealed by KEK   │
        └────┬──────────────────────┬───────────┘
             │                      │
        ┌────▼────────┐      ┌──────▼───────┐
        │ PostgreSQL  │      │ StubProvider │
        │ (audit,keys)│      │  (offline)   │
        └─────────────┘      └──────────────┘
```

The daemon and the TUI are separate processes communicating over loopback. Every gate **fails
closed**: an error at any stage denies the request, and the denial is itself audited.

---

## Gateway security pipeline

Every request traverses a fixed, fail-closed sequence:

```
validate → authenticate → authorize → security inspection
        → rate limit → egress gate → provider → audit
```

| Gate | Behaviour |
|---|---|
| **Validate** | Malformed requests rejected before any other work |
| **Authenticate** | Credential verified against an HMAC-SHA-384 hash; failures audited |
| **Authorize** | **Deny by default** — no matching rule, no service |
| **Security inspection** | Prompt-injection and secret-leak (DLP) detection |
| **Rate limit** | Per-agent token bucket (capacity 20, refill 2/s) |
| **Egress gate** | **Disabled by default** — no outbound provider call unless enabled |
| **Provider** | `StubProvider` only in this release |
| **Audit** | Every decision appended to the signed hash chain |

A denial at any gate stops the request **and is still written to the audit chain**. Audit append is
the final step; a signing failure is reported as an error, never silently downgraded to an unsigned
record.

---

## Audit signing and verification

- **SHA-256 hash chain** — each event commits to its predecessor.
- **ML-DSA-65 signature** over every event (3,309-byte signatures).
- **Signing key protection** — the key is generated once, assigned a content-derived key id
  (SHA-256 of its public key), and its seed is **sealed by a host AES-256-GCM KEK**. The seed is
  never stored in plaintext.
- **Independent verification** — `qshield verify-audit --keys <trust-file>` re-derives and verifies
  the entire chain outside the TUI.
- **History survives restarts** — the same signing key id is reloaded after a daemon *or*
  PostgreSQL restart, and the full chain still verifies.
- **An empty chain is never reported as verified.**

---

## Terminal interface

Six pages, navigable with `1`–`6`:

| Page | Key | Contents |
|---|---|---|
| **Overview** | `1` | Daemon version, uptime, counters, subsystem health |
| **PQC** | `2` | Algorithm inventory and validation basis |
| **Gateway** | `3` | Gateway state, counters, provider, egress, **request form** |
| **Agent** | `4` | Registered identity, signing keys, policy rules |
| **Audit** | `5` | Chain length, head, signing status, per-state counts, live log |
| **Help** | `6` / `?` | Keyboard reference, build information |

The Gateway page has a **built-in request form**: `Enter` opens it, `F2` loads the credential from a
file, `F3` clears it, `Tab` switches fields, `Ctrl+C` always quits. Credentials are rendered
**masked** and cleared on submit.

Minimum terminal size: **80×24**.

---

## Docker deployment

- **Multi-stage build** — the runtime image ships only the daemon binary.
- **Hardened container:**

| Control | Value |
|---|---|
| User | non-root `10001:10001` |
| Root filesystem | read-only |
| Capabilities | `cap_drop: ALL` |
| Privilege escalation | `no-new-privileges` |
| Docker socket | **not mounted** |
| Ports | loopback-only `127.0.0.1:7898` |
| Temp | size-limited tmpfs |

- **Least-privilege database access** — the daemon connects as `qshield_app`, which cannot perform
  DDL and is not a member of the owner role. **The daemon refuses to start** as a superuser or
  migrator role.

---

## Offline build

The Rust dependency tree is **vendored** so the project builds without network access:

```bash
cargo build --release --locked --offline
```

The vendor tree (~210 crates, 38 MB compressed) ships as a **separate bundle**, not in the source
repository. The bundle includes the lockfile, toolchain pin, third-party license inventory, and
checksums.

**Verified:** extracting the bundle into a clean directory and building `--locked --offline`
succeeded (exit 0), producing binaries reporting `0.1.0-alpha.1`.

> The build reproduces **functionally**. It does **not** produce byte-identical binaries — see
> [Known Limitations](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.md).

---

## UAT acceptance evidence

> **Historical results from the UAT-002 acceptance run. They were NOT re-run for this release.**

| Check | Result |
|---|---|
| UAT scenarios (UAT-01 … UAT-12) | **12 / 12 passed** |
| Workspace tests | **486 passed, 0 failed** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warnings** |
| `cargo fmt --all -- --check` | **passed** |
| Offline vendored release build | **passed** |
| Audit events after daemon **and** PostgreSQL restart | **75 / 75 signed and verified** |
| Audit signing key id across restarts | **unchanged** |

Five real UI defects were found during that acceptance run and fixed, with 13 regression tests
added: unsupported paste, a hardcoded port in `open-tui.cmd`, an overlapping compose panel, the form
not closing on submission, and a stale credential file.

---

## Security scan status — read this

> **No current-database vulnerability scan of this release image exists.**

Be precise about what was actually done:

| Evidence | Status |
|---|---|
| Full OS package inventory | ✅ **89 packages**, read from the image |
| Package-version verification of all 7 known CVEs | ✅ **performed on the exact candidate image** — zero version drift |
| Critical `CVE-2023-45853` component-absence | ✅ **proven** — the vulnerable minizip code is not shipped (0 files) |
| Container hardening inspection | ✅ verified (non-root, read-only, capabilities dropped) |
| **Fresh scan with a current vulnerability database** | ❌ **NOT PERFORMED** — the database download was infeasible on the release network |

### Disclosed findings

The runtime image has **1 Critical and 14 High** OS-package findings:

| Severity | Count | Disposition |
|---|---|---|
| Critical | 1 | `CVE-2023-45853` (zlib1g) — **component absent**, proven |
| High | 14 | Individually triaged as unreachable; Debian ships no backport |

**No findings were suppressed.** No scanner ignore rules exist. These numbers are published
deliberately rather than omitted.

### What this means for you

The image is **not** vulnerability-free, and this release does **not** claim it is. Additionally,
because the vulnerability database used for triage is now stale, a CVE published since that snapshot
would not appear in any of the above. Evaluate accordingly.

---

## License

**Apache-2.0.** The full license text is in [`LICENSE`](../../LICENSE).

Copyright 2026 Lei Meng.

Third-party dependencies remain under their own licenses — see
[`CONTRIBUTING.md`](../../CONTRIBUTING.md#6-licensing-and-third-party-attribution) and the vendor
bundle's `THIRD-PARTY-LICENSES.txt`.

---

## Verification

Release artifacts are verifiable with standard OpenSSH — no project tooling required:

```bash
sha256sum -c SHA256SUMS
ssh-keygen -Y verify -f allowed_signers -I qshield-release-0.1.0-alpha.1 \
           -n file -s SHA256SUMS.sig < SHA256SUMS
```

**Signing key fingerprint:**

```
SHA256:NC50K4xrP6olhjVQ6xtxWUXcbkarteKe9COU6GYppe4
```

Full instructions, including the common `allowed_signers` pitfall and a complete verification
script: **[VERIFY-RELEASE.md](VERIFY-RELEASE.md)**.

Container image digest (recorded separately from file checksums):

```
sha256:d6cd2439a511f4aaf7bb502906ad4ef35d935274f24674e7c7d67169aecbfdd5
```

---

## Installation

```powershell
cd <package>\dist\uat-002
.\start-uat.cmd          # wait for: OVERALL: HEALTHY
.\get-credential.cmd     # copy the one-time token
.\open-tui.cmd           # press 3 for Gateway
```

**Requirements:** Docker Desktop (running, Linux containers), ~2 GB disk, no administrator rights.

**Ports:** daemon `127.0.0.1:7898`, database `127.0.0.1:55490` — loopback only.

From source: Rust **1.100.0** (pinned in `rust-toolchain.toml`).

---

## Documentation

| Guide | English | 简体中文 |
|---|---|---|
| User Guide | [USER-GUIDE](../../docs/USER-GUIDE.md) | [用户指南](../../docs/USER-GUIDE.zh-CN.md) |
| Getting Started | [GETTING-STARTED](../../docs/GETTING-STARTED.md) | [入门教程](../../docs/GETTING-STARTED.zh-CN.md) |
| Troubleshooting | [TROUBLESHOOTING](../../docs/TROUBLESHOOTING.md) | [故障排查](../../docs/TROUBLESHOOTING.zh-CN.md) |
| Known Limitations | [EN](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.md) | [ZH](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.zh-CN.md) |

---

## Reporting security issues

**GitHub Private Vulnerability Reporting is enabled:**

```
https://github.com/evangel2022/QuantumShieldAI/security/advisories/new
```

This creates a **private advisory draft** visible only to you and the maintainer. **Do not open a
public issue for an unfixed vulnerability.**

A GitHub account is required; no email or PGP alternative is currently published.

See [`SECURITY.md`](../../SECURITY.md) for the full policy, disclosure expectations, and what never
to include in a report.

---

## Known limitations

Full details in **[Known Limitations](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.md)**. Summary:

- **Alpha quality** — not a production security boundary
- **Not FIPS-validated**
- **`StubProvider` only** — no real external AI provider; no external call is demonstrated
- **No current-database vulnerability scan**
- **15 open Critical/High OS findings**, disclosed
- **Egress cannot be enabled from the UI**
- **Audit signing key is ephemeral per environment**
- **Not bit-for-bit reproducible**
- **No CI pipeline**
- **Disclosure requires a GitHub account**

---

## What this release is not

To prevent any ambiguity:

- ❌ Not FIPS-validated, FIPS-certified, or FIPS-compliant
- ❌ Not free of vulnerabilities
- ❌ Not a production-ready system
- ❌ Not validated against any real external AI provider
- ❌ Not bit-for-bit reproducible
- ❌ Not independently audited by a third party
- ❌ **Not yet published** — this document describes a prepared release

---

*Prepared 2026-12-07 · Applies to `0.1.0-alpha.1` · Status: prepared, not published*
