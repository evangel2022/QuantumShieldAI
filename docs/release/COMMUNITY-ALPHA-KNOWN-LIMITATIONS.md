# QuantumShield AI — Known Limitations

**English** · [简体中文](COMMUNITY-ALPHA-KNOWN-LIMITATIONS.zh-CN.md)

**Applies to:** Community Edition `0.1.0-alpha.1`
**Last updated:** 2026-12-07

This is the complete list of known limitations. It is intentionally exhaustive: an Alpha release is
only as trustworthy as its disclosure of what it cannot do.

> **Read this before evaluating.** Several items below are fundamental, not cosmetic.

---

## Quick summary

| # | Limitation | Severity | Blocks use? |
|---|---|---|---|
| 1 | Alpha quality — not a production security boundary | **High** | Depends on use |
| 2 | Not FIPS-validated | **High** | Yes, for regulated use |
| 3 | No current-database vulnerability scan | **High** | Depends on risk appetite |
| 4 | 15 open Critical/High OS findings | **High** | Depends on exposure |
| 5 | `StubProvider` only — no real AI provider | **High** | Yes, for real AI calls |
| 6 | Egress cannot be enabled from the UI | Medium | No |
| 7 | Audit signing key ephemeral per environment | Medium | No |
| 8 | Not bit-for-bit reproducible | Medium | No |
| 9 | No CI pipeline | Medium | No |
| 10 | Disclosure requires a GitHub account | Low | No |
| 11 | Credential is unrecoverable by design | Low | No |
| 12 | Legacy `audit-key-1` rows unverifiable | Low | No |
| 13 | Help page carries stale copy | Low | No |
| 14 | No third-party security audit | Medium | Depends on policy |
| 15 | Single-environment, single-tenant design | Medium | Yes, for multi-tenant |

---

## 1. Alpha quality — not a production security boundary

**What:** This is a pre-release Alpha. It is an evaluation build for studying how a post-quantum
security boundary around AI calls can be constructed.

**Implications:**

- APIs, configuration, and internal structure **may change without notice**
- Behaviour may be incorrect in ways not yet discovered
- It has not been hardened against a determined adversary
- It has not been run in production by anyone

**Do not** deploy this to protect real systems, real credentials, or real user data.

---

## 2. Not FIPS-validated

**What:** ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA-384 and SHA-256 are RustCrypto
implementations exercised against NIST ACVP and RFC 5869 test vectors.

**What that is:** evidence of conformance to published test vectors.

**What that is NOT:** a FIPS 140-3 validation. No CMVP certificate exists for this software or its
RustCrypto dependencies.

**Implications:**

- Do not cite this project as FIPS-compliant
- Do not use it where FIPS-validated cryptography is a regulatory requirement
- The PQC page in the TUI states this explicitly; it is not hidden

---

## 3. No current-database vulnerability scan

**What:** **No vulnerability scan of this release image was performed with an up-to-date database.**

**Why:** The scanner's vulnerability database is ~144 MB and the release network delivered it at
25–45 KiB/s. Two attempts exceeded their timeouts (one reached 7 % in five minutes).

**What was done instead:**

| Evidence | Status |
|---|---|
| Full OS package inventory | ✅ 89 packages read from the image |
| Package-version verification of all 7 known CVEs | ✅ on the exact candidate — zero drift |
| Critical CVE component-absence | ✅ proven — vulnerable code not shipped |
| Container hardening inspection | ✅ verified |
| **Fresh scan with current database** | ❌ **not performed** |

**Implications:**

- A CVE published **after** the triage snapshot (`2026-12-06T07:04:57Z`) **would not appear** in any
  evidence for this release
- The database is now well over a day stale
- Medium and Low severities were never enumerated — their absence is **not** evidence of cleanliness
- Rust crate advisories were never scanned (`cargo audit` unavailable)

**This is the single most significant unverified area.** Evaluate with that in mind.

---

## 4. Fifteen open Critical/High OS findings

**What:** The runtime image reports **1 Critical and 14 High** OS-package findings.

| Severity | Count | Disposition |
|---|---|---|
| Critical | 1 | `CVE-2023-45853` (zlib1g) — **component absent**, proven by five independent lines of evidence |
| High | 14 | Individually triaged as unreachable in this configuration |

**Why they are not fixed:** they affect Debian packages for which no backport exists in the release
line used by the base image.

**What was NOT done:** no `.trivyignore`, no severity-floor change, no suppression rule. The
findings are published rather than hidden.

**Implications:**

- The image is **not** vulnerability-free
- The "unreachable" determinations were reasoned from a scan of a *different* image tag; their
  premises (identical base layer, identical package versions) were re-verified on the candidate, but
  the reasoning itself was not re-derived

---

## 5. `StubProvider` only — no real AI provider

**What:** The only provider integrated is an **offline stub**. It does not call any external model.

**Implications:**

- **Nothing in this release demonstrates an actual external AI call**
- Responses do not come from a real model
- Enabling a real provider requires code changes (credential handling, TLS, provider adapter) that
  are **not** included
- No integration with OpenAI, Anthropic, or any other provider exists

The Gateway UI labels the provider `stub (offline)` so this cannot be mistaken at runtime.

---

## 6. Egress cannot be enabled from the UI

**What:** Outbound egress is **disabled by default** and there is no UI control to enable it.

**Why this is deliberate:** a one-click toggle between "all requests blocked" and "requests leave
your machine" is a footgun. Enabling egress requires an operator configuration change.

**Implication:** in a default installation, **every** Gateway request returns `egress_disabled`. This
is correct behaviour, not a defect.

---

## 7. Audit signing key is ephemeral per environment

**What:** The ML-DSA-65 audit signing key is generated when an environment is first initialized and
sealed by a host KEK.

**Implications:**

- If the **KEK is lost**, historical signatures can no longer be verified
- Two separate environments have **different** signing keys and cannot cross-verify
- The key is not portable between installations

The key id remains stable across daemon and PostgreSQL restarts within one environment — that is
verified.

---

## 8. Not bit-for-bit reproducible

**What:** Two builds of the same source produce **functionally identical but byte-different**
binaries.

**Measured:** isolated build `FBC24DEE…` vs shipped `E6BEA764…` — **byte-identical: FALSE**.

**Why:** Rust embeds absolute paths, and deterministic-build configuration (`SOURCE_DATE_EPOCH`,
`--remap-path-prefix`) is not enabled.

**Implications:**

- You can verify that a build reproduces **functionally**
- You **cannot** verify that a published binary matches the source by hash alone
- Do not claim bit-for-bit reproducibility for this project

---

## 9. No CI pipeline

**What:** There is no `.github/workflows`, no GitLab CI, no Jenkinsfile, no Makefile.

**Implications:**

- Quality gates (fmt, clippy, tests) are run **manually**
- Results are recorded in prose reports rather than machine-verifiable logs
- Nothing prevents a future change from breaking the build unnoticed
- The "486 tests passed" figure is a historical report, not a per-commit guarantee

---

## 10. Disclosure requires a GitHub account

**What:** The private vulnerability reporting channel is GitHub Private Vulnerability Reporting.

**Implication:** a researcher unwilling to create a GitHub account has **no private route** to
report a vulnerability. No email or PGP alternative is published, and inventing one would be worse
than disclosing its absence.

---

## 11. Demo credential is unrecoverable by design

**What:** The demo agent credential is printed once to a terminal and never stored in plaintext.

**Implications:**

- Only an HMAC-SHA-384 hash is stored
- **No API, endpoint, or file returns a previously issued token**
- If lost, rotation is the only recovery path, and rotation invalidates the old token immediately

This is intentional. It is listed here so it is not mistaken for a bug.

---

## 12. Legacy `audit-key-1` rows are permanently unverifiable

**What:** Audit events written by pre-fix builds carry `signing_key_id = audit-key-1`, which no longer
resolves to a key.

**Implication:** these rows will always report `missing_key` and can never be verified. They must not
be presented as valid. A chain containing them will not report `all_valid`.

---

## 13. Help page carries stale copy

**What:** The TUI Help page's About panel still renders static text claiming Gateway, Agent and Audit
are "Phase 2 deliverables."

**Reality:** all three are fully functional.

**Status:** documented in both language user guides as a cosmetic documentation defect. The UI string
was not changed because that is an application change outside the release-hardening scope.

---

## 14. No third-party security audit

**What:** This code has not been audited by an external security firm or an independent researcher.

**Implication:** the security properties described here are the maintainer's claims, supported by the
evidence in this repository — not independently verified findings.

---

## 15. Single-environment, single-tenant design

**What:** The daemon is designed for one operator, one environment, one agent identity.

**Implications:**

- No multi-tenant isolation
- No per-tenant key separation
- No horizontal scaling story
- Not suitable for shared infrastructure serving mutually untrusted parties

---

## Additional operational notes

These are not limitations of correctness, but they affect how you should run it:

| Note | Detail |
|---|---|
| Loopback only | Ports bind to `127.0.0.1`; no remote access without a change |
| Docker required for the packaged path | The evaluation package uses Docker containers |
| Windows-first tooling | Launcher scripts are `.cmd`/`.ps1`; macOS/Linux need adaptation |
| Single audit signing key per environment | No key rotation procedure for the audit chain itself |
| Rate limiter state is in-memory | Resets on daemon restart |

---

## What this project does NOT claim

To state it plainly one final time:

- ❌ Not FIPS-validated, certified, or compliant
- ❌ Not free of vulnerabilities
- ❌ Not production-ready
- ❌ Not validated against any real external AI provider
- ❌ Not bit-for-bit reproducible
- ❌ Not independently audited
- ❌ Not published yet

---

*Last updated: 2026-12-07 · Applies to `0.1.0-alpha.1`*
