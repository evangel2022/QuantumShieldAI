# QuantumShield AI

**English** 璺?[缁犫偓娴ｆ挷鑵戦弬鍢?README.zh-CN.md)

> **Status: Alpha (Community Edition).** This is a pre-release build for evaluation
> and acceptance testing. It is not a production system, and it is not
> FIPS-validated. See [Security considerations](#security-considerations).

QuantumShield AI is a post-quantum AI security daemon with a terminal user
interface. It puts a policy-enforcing gateway in front of AI model calls: every
request passes identity checks, authorization, content inspection, rate limiting
and an egress gate before any provider is contacted, and every decision 閳?allowed
or denied 閳?is written to a cryptographically signed, hash-chained audit log.

Everything runs locally. Nothing leaves your machine unless you explicitly enable
egress.

---

## Key features

- **Post-quantum cryptography** 閳?ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204)
  from RustCrypto, validated against NIST ACVP vectors.
- **Default-deny gateway** 閳?no request is served without an explicit policy rule.
- **Egress disabled by default** 閳?the daemon cannot reach an external provider
  unless an operator turns egress on.
- **Signed audit chain** 閳?SHA-256 hash chain with ML-DSA-65 signatures; historical
  events remain verifiable after restarts.
- **Content inspection** 閳?prompt-injection and secret-leak (DLP) detection before
  the provider hop.
- **Token-bucket rate limiting** per agent.
- **Six-page TUI** 閳?health, algorithms, gateway, identity, audit and help, with a
  built-in request form.
- **Least-privilege database access** 閳?the daemon connects as `qshield_app`, which
  cannot perform DDL and is not a member of the owner role.

---

## Security and post-quantum cryptography

| Primitive | Standard | Role |
|---|---|---|
| ML-KEM-768 | FIPS 203 | Key encapsulation |
| ML-DSA-65 | FIPS 204 | Audit-event and model signatures |
| AES-256-GCM | SP 800-38D | Symmetric encryption |
| HKDF-SHA-384 | RFC 5869 | Key derivation |

Algorithm correctness is exercised by NIST ACVP and RFC 5869 test vectors in this
repository.

> **Validation statement.** These are RustCrypto implementations covered by ACVP
> test vectors. They are **not** a FIPS-validated cryptographic module. No FIPS
> claim is made anywhere in this project.

---

## Architecture overview

```
        閳瑰备鏀㈤埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞?        閳?  TUI    閳? six pages, loopback only
        閳规柡鏀㈤埞鈧埞鈧埞鈧埞顑芥敘閳光偓閳光偓閳光偓閳光偓閳?             閳?JSON-lines protocol (TCP, loopback)
        閳瑰备鏀㈤埞鈧埞鈧埞鈧埢灏栨敘閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳?        閳?           qshield-daemon                    閳?        閳?                                             閳?        閳? validate 閳?authenticate 閳?authorize          閳?        閳?      閳?security inspection 閳?rate limit      閳?        閳?      閳?egress gate 閳?provider 閳?audit        閳?        閳?                                             閳?        閳? audit signing key 閳光偓閳光偓 wrapped by host KEK     閳?        閳规柡鏀㈤埞鈧埞鈧埞鈧埞顑芥敘閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳诡兘鏀㈤埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞?             閳?                             閳?        閳瑰备鏀㈤埞鈧埞鈧埞鈧埢灏栨敘閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳?             閳瑰备鏀㈤埞鈧埞鈧埞鈧埞鈧埞鈧埢灏栨敘閳光偓閳光偓閳光偓閳光偓閳光偓閳光偓閳?        閳?PostgreSQL  閳?             閳? StubProvider 閳?        閳?(audit,     閳?             閳? (offline)    閳?        閳? keys)      閳?             閳规柡鏀㈤埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞?        閳规柡鏀㈤埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞鈧埞?```

Every gate fails closed: a failure at any stage denies the request, and the denial
is itself audited. The audit append is the **last** step, and a signing failure is
reported as an error rather than silently downgraded to an unsigned record.

**Signing key protection.** The ML-DSA-65 audit signing key is generated once,
given a content-derived key id (SHA-256 of its public key), and stored with its seed
sealed by a host-protected AES-256-GCM KEK. It is never written in plaintext to the
database.

---

## The six-page TUI

| Page | Key | Shows |
|---|---|---|
| **Overview** | `1` | Daemon version, uptime, counters, subsystem health |
| **PQC** | `2` | ML-KEM-768 / ML-DSA-65 inventory and validation basis |
| **Gateway** | `3` | Gateway state, counters, provider, egress, request form |
| **Agent** | `4` | Registered identity, signing keys, policy rules |
| **Audit** | `5` | Chain length, head, signing status, per-state counts, live log |
| **Help** | `6` / `?` | Keyboard shortcuts and build information |

![Overview page](docs/images/overview.png)

*Figure 1 閳?Overview page: daemon identity, runtime counters and subsystem health.*

Navigate with `1`閳ユ彵6`, `Tab`/`Shift-Tab` or `n`/`p`; quit with `q`, `Esc` or
`Ctrl+C`. The minimum supported terminal is 80鑴?4.

---

## Requirements

| Requirement | Notes |
|---|---|
| Docker Desktop | Running, with Linux containers enabled |
| Windows 11, macOS or Linux | The UAT package scripts target Windows |
| ~2 GB free disk | For the two container images |
| No administrator rights | The scripts run as a normal user |

---

## Installation and quick start

The evaluation build ships as a self-contained package in `dist/uat-002/`:

```powershell
cd E:\AI-Security\QuantumShieldAI\dist\uat-002
.\start-uat.cmd
```

This generates test credentials, installs a test KEK into a Docker volume, starts
PostgreSQL and the daemon, applies the database schema, and prints a health report.
Wait for:

```
OVERALL: HEALTHY
```

Then open the TUI:

```powershell
.\open-tui.cmd
```

To stop (data is preserved) and to clean up completely:

```powershell
.\stop-uat.cmd
.\cleanup-uat.cmd      # asks for confirmation
```

Ports are bound to loopback only: daemon `127.0.0.1:7898`, database
`127.0.0.1:55490`.

**Building from source** requires a Rust toolchain (MSRV 1.88):

```bash
cargo build --release --locked
cargo test --workspace
```

---

## First-run workflow

1. **Start the stack** 閳?`start-uat.cmd`, wait for `OVERALL: HEALTHY`.
2. **Obtain the demo credential** 閳?run `get-credential.cmd` in `dist/uat-002/`. The
   token is printed to the terminal **once** and is never written to any log.
3. **Open the TUI** 閳?`open-tui.cmd`, press `3` for Gateway.
4. **Submit a request** 閳?press `Enter`, then `F2` to load the credential from
   `current-credential.txt`, type a prompt, press `Enter`.
5. **Read the result** 閳?the panel reports the daemon's verdict verbatim.
6. **Inspect the audit trail** 閳?press `5`.

Step-by-step detail, with expected output at every stage, is in
**[docs/GETTING-STARTED.md](docs/GETTING-STARTED.md)**.

---

## Documentation

| Guide | What it covers |
|---|---|
| **[Getting Started](docs/GETTING-STARTED.md)** | Complete first-run tutorial |
| **[User Guide](docs/USER-GUIDE.md)** | Every TUI page in detail |
| **[Troubleshooting](docs/TROUBLESHOOTING.md)** | Symptoms, causes, safe fixes |
| **[缁犫偓娴ｆ挷鑵戦弬鍥ㄦ瀮濡楊枺(README.zh-CN.md)** | Full Chinese documentation |

---

## Testing and UAT acceptance

The workspace test suite covers cryptography (ACVP vectors), the audit chain, the
policy engine, identity, the gateway pipeline, persistence and the TUI renderer.

Historical acceptance results for the **UAT-002** build:

| Check | Result |
|---|---|
| UAT scenarios (UAT-01 閳?UAT-12) | 12 / 12 passed |
| Workspace tests | 486 passed, 0 failed |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 warnings |
| `cargo fmt --all -- --check` | passed |
| Audit events after daemon **and** PostgreSQL restart | 75 / 75 signed and verified |
| Audit signing key id across restarts | unchanged |

> These figures were recorded during the UAT-002 acceptance run. They are
> **historical results, not re-run as part of this documentation update.** Re-run
> the commands above to verify against your own checkout.

Five real UI defects were found and fixed during that acceptance run, with 13
regression tests added (unsupported paste, a hardcoded port in `open-tui.cmd`, an
overlapping compose panel, the form not closing after submission, and a stale
credential file).

---

## Security considerations

**What this build does well**

- Deny-by-default policy; egress off by default.
- Every decision, including denials, is audited and signed.
- The audit signing key seed is sealed by a host KEK and never stored in plaintext.
- The demo credential is printed once to a TTY and is unrecoverable by design.
- Container runs non-root with a read-only root filesystem, `cap_drop: ALL`,
  `no-new-privileges` and no Docker socket.

**Known limitations** 閳?please read these before evaluating:

- **Alpha quality.** Not a production security boundary.
- **Not FIPS-validated.** ACVP vector coverage is not a certification.
- **`StubProvider` only.** No real external model provider is integrated; nothing
  here proves an actual external AI call.
- **The audit signing key is ephemeral per environment.** Losing the KEK means
  historical signatures cannot be verified.
- **Legacy `audit-key-1` rows** written by pre-fix builds are permanently
  unverifiable and surface as `missing_key`.
- **Container OS CVEs.** The image reports 1 Critical and 14 High OS-package
  findings. Each was individually triaged as component-absent or provably
  unreachable; Debian has no backport for the affected packages.
- **Egress cannot be enabled from the UI.** Enabling it requires an operator
  configuration change.

---

## License

Apache-2.0. The full license text is in [`LICENSE`](LICENSE); the workspace
declaration is in [`Cargo.toml`](Cargo.toml).

Copyright 2026 Lei Meng.

Third-party dependencies remain under their own licenses 鈥?see
[`CONTRIBUTING.md`](CONTRIBUTING.md#6-licensing-and-third-party-attribution).

---

## Contributing and reporting issues

This is a pre-release evaluation build. There is **no published public issue
tracker, contribution process or security-disclosure channel yet**, so none is
advertised here rather than inventing one.

If you are evaluating this build, report observations through the channel you were
given the build from, and attach the sanitized diagnostics bundle produced by
`diagnose-uat.cmd` (it strips credentials, keys and canaries before writing).

For security defects, do not open a public issue: contact the maintainer you
received the build from directly.
