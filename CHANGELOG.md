# Changelog

All notable changes to QuantumShield AI Community Edition are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Note on status.** `0.1.0-alpha.1` is **prepared but not yet published**. See
> [Unreleased / Publication status](#unreleased--publication-status) at the end of this file.

---

## [0.1.0-alpha.1] — Prepared 2026-12-06

The first Community Edition Alpha. An evaluation build for studying how a security boundary
around AI model calls can be constructed with post-quantum primitives.

### Implemented

#### Post-quantum cryptography

- **ML-KEM-768** (FIPS 203) key encapsulation, via RustCrypto.
- **ML-DSA-65** (FIPS 204) signatures for audit events and model attestations.
- **AES-256-GCM** (SP 800-38D) symmetric AEAD for KEK/DEK operations.
- **HKDF-SHA-384** (RFC 5869) key derivation.
- **SHA-256** (FIPS 180-4) audit hash chain.

Correctness is exercised against **NIST ACVP** and **RFC 5869** test vectors committed to the
repository. *This is vector conformance, not FIPS certification.*

#### Gateway security pipeline

A fixed, fail-closed ordering:

```
validate → authenticate → authorize → security inspection
        → rate limit → egress gate → provider → audit
```

- **Deny by default** — no explicit allow rule, no service.
- **Egress disabled by default** — no external provider is reachable unless an operator
  deliberately enables it.
- **Every decision audited**, including every denial.
- **Injection and DLP inspection** before the provider hop: prompt-override detection and
  secret-shaped-string detection.
- **Per-agent token-bucket rate limiting** (capacity 20, refill 2/s).
- A failure at any gate denies the request rather than degrading.

#### Audit signing and verification

- SHA-256 hash chain linking each event to its predecessor.
- ML-DSA-65 signature over every event (3,309-byte signatures).
- **Signing key protection** — the key is generated once, assigned a content-derived key id
  (SHA-256 of its public key), and its seed is sealed by a host AES-256-GCM KEK. The seed is
  never stored in plaintext.
- **Independent verification** via `qshield verify-audit --keys <trust-file>`, which re-derives
  and verifies the whole chain outside the TUI.
- **History survives restarts** — the same signing key id is reloaded after a daemon *or*
  PostgreSQL restart, and the full chain still verifies.
- **An empty chain is never reported as verified.**

#### Six-page terminal interface

| Page | Key | Contents |
|---|---|---|
| Overview | `1` | Daemon version, uptime, counters, subsystem health |
| PQC | `2` | Algorithm inventory and validation basis |
| Gateway | `3` | Gateway state, counters, provider, egress, built-in request form |
| Agent | `4` | Registered identity, signing keys, policy rules |
| Audit | `5` | Chain length, head, signing status, per-state counts, live log |
| Help | `6` / `?` | Keyboard reference, build information |

- **Built-in request form** — `Enter` opens it, `F2` loads the credential from a file, `F3`
  clears it, `Tab` switches fields, `Ctrl+C` always quits.
- Credentials are rendered **masked** and cleared on submit.
- Minimum terminal size 80×24; a guidance panel replaces a corrupt layout below that.

#### Secure demo credential

- Issued at startup and delivered **once, to a terminal only** (`stdout.is_terminal()`).
- **Never written to a log** — structurally impossible, since non-TTY output is silent.
- Only an **HMAC-SHA-384 hash** is stored; the plaintext token is never in the database.
- **Unrecoverable by design** — no API, endpoint, or file returns a previously issued token.
- Rotation (`get-credential.cmd`) revokes the previous token immediately, with no grace period.

#### Docker deployment

- Multi-stage build; the runtime image contains only the daemon binary.
- **Hardened container:** non-root `10001:10001`, read-only root filesystem, `cap_drop: ALL`,
  `no-new-privileges`, no Docker socket, loopback-only port binding, size-limited `/tmp`.
- **Offline build path** with vendored crates — no network required.
- Daemon connects to PostgreSQL as a **least-privilege role** and **refuses to start** as a
  superuser or migrator.

#### Bilingual documentation

- English (default) and Simplified Chinese, complete in both languages.
- Project home, user guide, getting-started tutorial, and troubleshooting guide in both.
- Eight screenshots captured from the application's real renderer.

### Fixed during acceptance testing

Five real UI defects were found by hands-on acceptance testing and fixed before this release,
with **13 regression tests** added:

1. **TUI had no paste support** — a 64-character credential could not be entered in a legacy
   console. Added bracketed-paste handling plus `F2` file loading.
2. **`open-tui.cmd` had a hardcoded port** (`7888`) — the TUI connected to the wrong daemon, so
   submissions silently went nowhere. Corrected to `7898`.
3. **The compose form overlapped the status panes** — the panel drew over the page it replaced.
4. **The form did not close on submit** — the result panel was permanently hidden behind it.
5. **The credential file was not refreshed after rotation** — stale tokens caused
   `unauthenticated`.

### Acceptance evidence

> **Historical results from the UAT-002 acceptance run. These were not re-run during release
> preparation.**

| Check | Result |
|---|---|
| UAT scenarios (UAT-01 … UAT-12) | 12 / 12 passed |
| Workspace tests | 486 passed, 0 failed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 warnings |
| `cargo fmt --all -- --check` | passed |
| Offline vendored release build | passed |
| Audit events after daemon **and** PostgreSQL restart | 75 / 75 signed and verified |
| Audit signing key id across restarts | unchanged |

### Security

- **Disclosed container findings.** The runtime image reports **1 Critical and 14 High**
  OS-package findings:
  - The Critical (`CVE-2023-45853`, zlib1g) was proven **component absent** — the vulnerable
    minizip code is not in the image.
  - The 14 High findings were individually triaged as unreachable; Debian ships no backport for
    the affected packages.
  - **No findings were suppressed, and no scanner ignore rules exist.**
- Container hardening verified on the running image (non-root, read-only rootfs, all
  capabilities dropped, no new privileges, no Docker socket, loopback-only ports).
- Audit signing key seed sealed by a host KEK; never plaintext at rest.
- Demo credential delivered once and unrecoverable by design.

### Known limitations

- **Alpha quality** — not a production security boundary; interfaces may change.
- **Not FIPS-validated** — ACVP vector coverage is not certification. No FIPS claim is made.
- **`StubProvider` only** — no real external model provider is integrated. Nothing in this
  release demonstrates an actual external AI call.
- **Egress cannot be enabled from the UI** — requires an operator configuration change.
- **Audit signing key is ephemeral per environment** — loss of the KEK means historical
  signatures can no longer be verified.
- **Legacy `audit-key-1` rows** written by pre-fix builds are permanently unverifiable and
  surface as `missing_key`.
- **No bit-for-bit reproducible builds** — the build procedure reproduces functionally;
  byte-identical output has not been demonstrated.
- **No CI pipeline** — quality gates are run manually.
- **The Help page carries stale copy** claiming Gateway/Agent/Audit are "Phase 2 deliverables".
  They are fully functional; the documentation notes the discrepancy. The UI string has not
  been corrected yet.

### Not yet available

- Public issue tracker, discussion channel, or contribution intake
- A published security-reporting channel (see `SECURITY.md`)
- Any real external model provider integration
- A web interface or hosted service

---

## [Unreleased / Publication status]

**`0.1.0-alpha.1` has been prepared but not published.**

- No Git repository has been initialized.
- No tag has been created.
- No source archive, SBOM, signature, or container image has been uploaded or distributed.
- No GitHub Release exists.

Publication requires separate, explicit authorization.

---

[0.1.0-alpha.1]: #010-alpha1--prepared-2026-12-06
