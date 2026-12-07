# Contributing to QuantumShield AI

Thank you for your interest in QuantumShield AI. This guide covers what the project is, how to
build and test it, and what we expect from contributions.

> **Status:** pre-release Alpha (`v0.1.0-alpha.1`). Interfaces and internals may change without
> notice. There is no public issue tracker yet — see [Reporting](#reporting) below.

---

## 1. Project scope and Community Edition principles

QuantumShield AI is a **post-quantum AI security daemon with a terminal interface**. It places
a policy-enforcing gateway in front of AI model calls and records every decision in a signed,
hash-chained audit log.

The **Community Edition** is the whole product: there is no separate proprietary tier, and no
feature is withheld for a commercial edition.

### Principles we hold to

| Principle | What it means in practice |
|---|---|
| **Fail closed** | Any error at any gate denies the request. Never degrade to "allow" on failure. |
| **Deny by default** | No implicit allow. A request needs an explicit rule. |
| **Egress off by default** | Nothing reaches an external provider unless deliberately enabled. |
| **No silent downgrade** | If signing fails, that is an error — never an unsigned record. |
| **Honest evidence** | Don't claim FIPS validation, zero vulnerabilities, or bit-for-bit reproducibility. |
| **No fabricated UI** | Screenshots and docs show real renderer output, not mockups. |
| **Least privilege** | The daemon refuses superuser database access by design. |
| **Secrets never at rest in plaintext** | Credentials are stored hashed; key seeds are sealed by a KEK. |

### Out of scope for Community Edition

- Real external model provider integrations
- A hosted or cloud service
- Multi-tenant isolation
- A web UI

Please open a discussion before starting work on anything large — especially changes to the
gateway pipeline order, the audit chain format, or the credential model. Those are
security-critical and are not casual refactors.

---

## 2. Development prerequisites

| Requirement | Version | Notes |
|---|---|---|
| **Rust toolchain** | **1.100.0** | Pinned in `rust-toolchain.toml`; `rustup` installs it automatically |
| Docker Desktop | any recent | For the container and PostgreSQL integration tests |
| PostgreSQL | 16 | Provided by Docker; a local instance also works |
| Git | any | For cloning (once published) |

### Verify your toolchain

```bash
rustc --version    # expected: rustc 1.100.0 (...)
cargo --version    # expected: cargo 1.100.0 (...)
```

The pinned components are `rustfmt` and `clippy`; `rustup` installs them from
`rust-toolchain.toml`.

---

## 3. Building

### Online build (needs network for the first fetch)

```bash
cargo build --release --locked
```

`--locked` is not optional in practice: it makes Cargo **fail** if `Cargo.lock` is out of sync
with `Cargo.toml`. Do not commit a `Cargo.lock` update you did not intend.

### Offline build (vendored sources)

The repository ships an offline vendor bundle **separately** (see §3.1). When `target/vendor`
is populated, `.cargo/config.toml` redirects crates.io to it automatically:

```bash
cargo build --release --locked --offline
```

### 3.1 Offline vendor bundle

`target/vendor` is **not** part of the source repository — it is distributed as a separate
archive to keep the repository small. To use it:

```bash
# Extract the bundle so the vendor tree lands at target/vendor
tar -xzf quantumshield-vendor-0.1.0-alpha.1.tar.gz
```

The bundle also contains `cargo-config-offline.toml`, the lockfile, checksums, and
third-party licence notices. Do not commit `target/vendor` — `.gitignore` excludes it
deliberately.

### Docker image

```bash
docker build -f deploy/docker/Dockerfile.daemon.offline -t qshield/daemon:dev .
```

The `offline` Dockerfile expects `target/vendor`, `target/debs` and `target/toolchain` to be
present in the build context.

---

## 4. Formatting, tests and Clippy

All three gates must pass before a change is reviewable.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Integration tests need PostgreSQL

Some tests require a database:

```bash
export QSHIELD_TEST_DATABASE_URL="postgres://bootstrap:<password>@127.0.0.1:<port>/qshield"
cargo test --workspace -- --test-threads=1
```

Drop the `qshield` schema between runs if a test fails with leftover state.

### What each check covers

| Gate | Coverage |
|---|---|
| `cargo test` | Cryptography (ACVP/RFC 5869 vectors), audit chain, policy engine, identity, gateway pipeline, persistence, TUI renderer, secret redaction |
| `cargo clippy -D warnings` | Lints promoted to errors — a warning fails the build |
| `cargo fmt --check` | Formatting is not a matter of taste here |

> **No CI pipeline exists yet.** Run these yourself and say in your PR that they passed.

### Test expectations

- New logic needs tests. Security-relevant code needs tests that **fail** as well as pass —
  a gate that denies, a signature that does not verify, a credential that is rejected.
- Do not weaken an assertion to make a test pass. If a test catches a real defect, fix the
  defect.
- Regression tests for a fixed bug should name the bug in their name or doc comment.

---

## 5. Contribution and review expectations

### Workflow

1. Open an issue or discussion describing the problem **before** large changes.
2. Keep pull requests focused — one logical change per PR.
3. Write a clear description: what changed, why, and how you verified it.
4. List the commands you ran and their results.
5. Expect review comments; security-sensitive changes get closer scrutiny than docs.

### Coding conventions

- Rust edition **2021**.
- `unsafe` is forbidden in most crates (`#![forbid(unsafe_code)]`). Do not add it.
- Public items need doc comments (`#![deny(missing_docs)]` in the UI crates).
- Prefer explicit error types over `unwrap` in non-test code.
- Keep the gateway pipeline order intact:
  `validate → authenticate → authorize → security → rate limit → egress → provider → audit`

### What will be rejected

| Change | Reason |
|---|---|
| Disabling or bypassing a security gate | Non-negotiable |
| Making egress on by default | Violates a core principle |
| Adding a scanner ignore rule to clear findings | Suppresses real issues |
| Deleting audit rows to make a chain validate | Destroys audit integrity |
| Removing or weakening tests to get green | Hides defects |
| Claiming FIPS validation | Factually unsupported |
| Committing a secret, credential, or key | See §6 |

---

## 6. Licensing and third-party attribution

### Project licence

QuantumShield AI Community Edition is licensed under **Apache-2.0**. See [`LICENSE`](LICENSE).

By submitting a contribution, you agree to licence it under the same terms. Every source file
carries:

```rust
// SPDX-License-Identifier: Apache-2.0
```

Keep that header on new files.

### Third-party dependencies

- New dependencies must be **Apache-2.0 compatible**. Permissive licences such as MIT,
  BSD-2/3-Clause, Zlib, ISC, Unicode-3.0 and Unlicense are fine.
- **Copyleft dependencies are not acceptable** (GPL, AGPL, SSPL, BUSL, EUPL, OSL, CPAL,
  Commons Clause). If you believe one is unavoidable, open a discussion first — do not add it.
- Prefer dependencies that are already in `Cargo.lock` to keep the vendor bundle stable.
- Adding a dependency changes the lockfile and the SBOM; call it out explicitly in your PR.

### Attribution

- Do not copy code from another project without checking its licence and retaining its
  attribution notice.
- Do not claim third-party dependencies are owned by this project.
- Screenshots and documentation must be your own work or properly licensed.

---

## 7. Secrets and private credentials — prohibited

**This is the one rule with no exceptions.**

### Never commit

| Never commit |
|---|
| `.env`, `.env.*` — unless it is `.env.example` with placeholders only |
| `current-credential.txt` — the one-time demo agent token |
| `secrets/`, `*.kek`, `*.dek` — KEK and DEK material |
| `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.asc`, `id_rsa`, `id_ed25519` — private keys |
| `dist/*/diagnostics/` — diagnostic bundles |
| Any real password, token, API key or seed |
| Database dumps containing real data |

These are all covered by [`.gitignore`](.gitignore). The rules exist because the consequences
are permanent: **a secret pushed to a public repository is compromised, and Git history cannot
be recalled even if you delete the file afterwards.**

### If you think you committed a secret

1. **Stop.** Do not push.
2. If already pushed: rotate the secret immediately — assume it is public. Rotating is the
   only real fix; history rewriting does not undo exposure.
3. Report it via [SECURITY.md](SECURITY.md).

### Test fixtures containing secret-shaped strings

The DLP test suite deliberately contains canary strings (e.g. `sk-UATCANARY...`,
`sk-SUPERSECRETVALUE...`) and PEM-shaped stubs. These are **synthetic and non-functional** by
design and are not secrets. Do not replace them with real values, and do not add a scanner
ignore rule to hide them.

---

## 8. Reporting

| Purpose | Channel |
|---|---|
| **Security vulnerability** | Follow [SECURITY.md](SECURITY.md) — **never** a public issue |
| **Bug or feature request** | A public issue tracker is **not yet available** |
| **General questions** | Not yet available publicly |

This project is preparing its first public release. Issue tracking and discussion channels will
be announced when the repository is published.

---

## 9. Before you open a pull request

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] New behaviour has tests, including failure paths for security-relevant code
- [ ] `SPDX-License-Identifier: Apache-2.0` header on new files
- [ ] No secrets, credentials, or keys in the diff
- [ ] No new copyleft dependency
- [ ] Documentation updated if behaviour is user-visible (both English and Chinese variants)
- [ ] PR description states what you ran and what the results were

---

*Last updated: 2026-12-06 · Applies to `0.1.0-alpha.1`*
