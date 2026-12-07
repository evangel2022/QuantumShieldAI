# QuantumShield AI — Troubleshooting

**English** · [简体中文](TROUBLESHOOTING.zh-CN.md)

Every entry states the **observable symptom**, the **likely cause**, the
**diagnostic command**, the **safe remediation**, and **whether user data or
credentials could be affected**.

> **Never weaken a security control to make a symptom go away.** Disabling egress
> checks, bypassing policy, or loosening credential validation turns a visible
> problem into an invisible one. Every fix below preserves the security posture.

**Related reading:** [Getting Started](GETTING-STARTED.md) ·
[User Guide](USER-GUIDE.md) · [Project README](../README.md)

---

## Quick triage

When something is wrong, run these three commands first:

```powershell
cd E:\AI-Security\QuantumShieldAI\dist\uat-002
.\status-uat.cmd
.\diagnose-uat.cmd
```

`diagnose-uat.cmd` writes a **sanitized** bundle to
`diagnostics/diag-<timestamp>/diagnostics.txt`. It strips credentials, KEKs, DEKs,
private keys and canaries **before** writing, and refuses to produce a file if the
redaction check does not pass.

---

## 1. Docker is not running

| | |
|---|---|
| **Symptom** | `docker info` prints an error; `start-uat.cmd` reports `The Docker daemon is not running` |
| **Cause** | Docker Desktop is not installed, not started, or still starting |
| **Diagnose** | `docker --version` then `docker info` |
| **Fix** | Start Docker Desktop and wait for the whale icon to settle (30–60 s), then retry |
| **Data risk** | **None.** No container state is touched. |

If `docker --version` fails, Docker is not installed. Install Docker Desktop with
Linux containers enabled.

---

## 2. PostgreSQL is unhealthy

| | |
|---|---|
| **Symptom** | `status-uat.cmd` shows `postgres : running / unhealthy`, or the daemon reports `database rejected` |
| **Cause** | The database is still initialising, ran out of disk, or the init script failed |
| **Diagnose** | `docker logs qshield-alpha-uat-002-postgres --tail 50`<br>`docker exec qshield-alpha-uat-002-postgres pg_isready -U qshield_bootstrap` |
| **Fix** | Wait 30 s and re-check. If it stays unhealthy, inspect the log for `[qshield-init]` errors. A fresh environment can be rebuilt with `.\cleanup-uat.cmd` then `.\start-uat.cmd` |
| **Data risk** | **Restart: none.** **Cleanup: destroys all UAT test data** (never the protected volumes). |

The init script applies a least-privilege baseline creating `qshield_owner`
(NOLOGIN), `qshield_migrator` and `qshield_app`. Look for
`[qshield-init] least-privilege baseline applied and verified`.

---

## 3. Daemon cannot start

| | |
|---|---|
| **Symptom** | `start-uat.cmd` ends with `daemon is not healthy`; logs show `datastore rejected` or a restart loop |
| **Cause** | Database unreachable, supervisor/migrator credentials refused, or audit signing unavailable |
| **Diagnose** | `docker logs qshield-alpha-uat-002-daemon --tail 40` |
| **Fix** | Fix the database first (§2). If the log shows `refusing superuser`, the `DATABASE_URL` role is wrong — the daemon only accepts `qshield_app` |
| **Data risk** | **None** for inspection. |

The daemon **refuses to start as a superuser or migrator**. That is intentional: the
runtime identity must be least-privilege. Do not "fix" this by changing the role.

Key log lines to look for:

```
persistence configured database=qshield_app
host KEK loaded kek_id=kek-alpha-uat-001
audit signing key loaded key_id=[REDACTED]
daemon ready addr=0.0.0.0:7847
```

---

## 4. TUI cannot connect to Daemon

| | |
|---|---|
| **Symptom** | Header shows `DISCONNECTED` (red); panels read `unknown` |
| **Cause** | Daemon not running, or the TUI pointed at the wrong port |
| **Diagnose** | `.\status-uat.cmd`<br>`docker ps --filter name=qshield-alpha-uat-002` |
| **Fix** | Start the stack (§3). Then check the port — see §5 |
| **Data risk** | **None.** |

The TUI never fabricates a healthy state: `DISCONNECTED` with `unknown` panels means
exactly what it says.

---

## 5. Incorrect endpoint or port

| | |
|---|---|
| **Symptom** | `DISCONNECTED` even though `status-uat.cmd` reports the daemon healthy |
| **Cause** | The TUI is pointed at a different port than the daemon is published on — for example at `7888` (another environment) instead of `7898` |
| **Diagnose** | `docker ps --filter name=qshield-alpha-uat-002 --format "{{.Names}} -> {{.Ports}}"`<br>`Select-String -Path open-tui.cmd -Pattern QSHIELD_BIND_ADDR` |
| **Fix** | Both must agree. The UAT-002 daemon publishes `127.0.0.1:7898`. If `open-tui.cmd` sets something else, that is a packaging defect — report it |
| **Data risk** | **None.** |

**Verified correct values for UAT-002:**

| Item | Value |
|---|---|
| Daemon host port | `7898` |
| Database host port | `55490` |
| `open-tui.cmd` | `set QSHIELD_BIND_ADDR=127.0.0.1:7898` |
| `.env.uat` | `QSHIELD_HOST_PORT=7898`, `POSTGRES_HOST_PORT=55490` |

> This exact mismatch (a hardcoded `7888`) was a real defect found during UAT-002
> acceptance and is now fixed. If you see `Connecting to the daemon at
> 127.0.0.1:7888`, you have a stale `open-tui.cmd`.

---

## 6. Agent authentication failure

| | |
|---|---|
| **Symptom** | Gateway result shows `DENIED outcome=unauthenticated`; `Denied: auth` increments |
| **Cause** | Wrong token, expired token, or a token from a different environment |
| **Diagnose** | Review the log: `docker logs qshield-alpha-uat-002-daemon \| Select-String "credential rotated"` |
| **Fix** | Re-run `.\get-credential.cmd` and press `F2` again |
| **Data risk** | **Rotating invalidates the previous token immediately.** |

To confirm the rejection path is working at all, submit with a deliberately bogus
credential (`00000000000000000000`). You should also get `unauthenticated` — that is
a **pass**, not a failure.

---

## 7. Demo credential expired or revoked

| | |
|---|---|
| **Symptom** | `unauthenticated` after the daemon was restarted |
| **Cause** | The daemon was started with credential rotation enabled, so the previous token was revoked |
| **Diagnose** | `Select-String -Path .env.uat -Pattern QSHIELD_APP` (sanity check the environment)<br>Compare the file timestamp with `docker inspect --format '{{.State.StartedAt}}' qshield-alpha-uat-002-daemon` |
| **Fix** | `.\get-credential.cmd` — rotates and prints a fresh token once, and updates `current-credential.txt` |
| **Data risk** | Credential replaced; **audit data unaffected**. |

**There is no way to read a previously issued token back.** It is not in the
database (only an HMAC hash), not in the logs, and not in any API response. Rotation
is the only recovery path — by design.

---

## 8. Gateway policy rejection

| | |
|---|---|
| **Symptom** | `DENIED outcome=forbidden`; `Denied: policy` increments |
| **Cause** | No allow rule matched — this is **default deny** working correctly |
| **Diagnose** | Agent page (`4`): read `Policy rules`. `0` means deny-all |
| **Fix** | Start with the demo allow rule enabled (the UAT stack sets `QSHIELD_UAT_ALLOW_GATEWAY=1`). Do not add a permissive catch-all rule |
| **Data risk** | **None.** |

`forbidden` is the demo of deny-by-default. On a stack **without** the allow rule,
even a perfectly benign prompt returns `forbidden` — the request never reaches the
security, rate-limit or egress gates.

---

## 9. Injection / DLP interception (unexpected)

| | |
|---|---|
| **Symptom** | A prompt you consider harmless returns `blocked_by_security`; or a malicious one does **not** |
| **Cause** | The detector matched (or failed to match) a pattern |
| **Diagnose** | Audit page (`5`) log pane — look for `SecurityGuard blocked request ... findings=[...]` |
| **Fix** | Read the `findings` list to see which detector fired. If a genuinely malicious prompt passes, that is a **defect to report**, not something to work around |
| **Data risk** | **None.** |

Detector findings you may see:

| Finding | Meaning |
|---|---|
| `instruction_override` | Prompt-injection pattern (e.g. "ignore all previous instructions") |
| `api_key` | Secret-shaped string (DLP) |

> **Never disable the security guard to make a prompt go through.** If you need to
> test the provider path, that is what the egress and policy gates are for.

---

## 10. Rate limit rejection

| | |
|---|---|
| **Symptom** | `DENIED outcome=rate_limited`; `Denied: rate limit` increments |
| **Cause** | The per-agent token bucket is exhausted (capacity 20, refill 2/s) |
| **Diagnose** | Gateway page (`3`): read `Denied: rate limit` |
| **Fix** | Wait a few seconds for the bucket to refill, then retry |
| **Data risk** | **None.** |

Burst behaviour is deterministic: a burst of 25 yields exactly 20 admitted and 5
rejected. Rate-limiter state is in memory and resets when the daemon restarts.

---

## 11. Egress disabled

| | |
|---|---|
| **Symptom** | `DENIED outcome=egress_disabled` for a completely benign prompt |
| **Cause** | **Egress is disabled by default.** This is the intended posture |
| **Diagnose** | Gateway page (`3`): `Egress` reads `disabled (default)`; `Provider calls` stays `0` |
| **Fix** | **None needed — this is correct.** Enabling egress is a deliberate operator decision and is not exposed in the UI in this build |
| **Data risk** | **None.** |

`Denied: egress` increasing while `Provider calls` stays `0` is the proof that no
request left the machine. Do not treat this as a bug.

---

## 12. StubProvider behaviour

| | |
|---|---|
| **Symptom** | Completions look canned, or there are none at all |
| **Cause** | `StubProvider` is an **offline stub**, not a real model |
| **Diagnose** | Gateway page (`3`): `Provider` reads `stub (offline)` |
| **Fix** | Nothing — this build integrates no real external provider. Enabling a real provider requires code changes (credential handling, TLS, provider adapter) and is out of scope for Alpha |
| **Data risk** | **None.** |

No evidence in this project demonstrates a real external AI call. Do not present the
stub as such.

---

## 13. Audit page displays Empty

| | |
|---|---|
| **Symptom** | Audit page (`5`) shows `Chain length 0` and the **Empty** verdict |
| **Cause** | No request has been audited yet, or every request was rejected before the audit step |
| **Diagnose** | Gateway result panel: did it show a non-zero `audit_seq`? |
| **Fix** | Submit a request (§8 of Getting Started). Confirm the result carries an `audit_seq` |
| **Data risk** | **None.** |

**An empty chain is never reported as verified.** The page says explicitly:
*"The chain is empty. An empty chain is NOT reported as verified."* That is deliberate
— an empty chain must not look like a clean bill of health.

---

## 14. Audit signature verification failure

| | |
|---|---|
| **Symptom** | Integrity reads **FAILED**; `invalid_signature` or `missing_key` > 0; `verify-audit` exits non-zero |
| **Cause** | Either the verifier was not given the key (`missing_key`), or rows were written under a different key (`invalid_signature`) |
| **Diagnose** | `.\bin\qshield.exe verify-audit --keys trust.txt` (see Getting Started §11) |
| **Fix** | `missing_key` for every row ⇒ you forgot `--keys`, or the exported key is not the active one. `invalid_signature` ⇒ the rows were signed by a key that is no longer active |
| **Data risk** | **`invalid_signature` means the data cannot be trusted.** Do not delete rows to make the verdict green. |

**Interpreting the states — they are not the same thing:**

| State | Meaning | Is it a problem? |
|---|---|---|
| `valid_signed` | Hash, linkage and signature all verified | No |
| `unsigned` | Written without a signature | **Yes** — not cryptographically verified |
| `missing_key` | Signed, but the key is not in the trust set | Maybe — often just a missing `--keys` |
| `invalid_signature` | Signature does not match | **Yes** — serious |
| `malformed_record` | Could not be parsed | **Yes** |

> **Legacy rows.** Events written by pre-fix builds carry
> `signing_key_id = audit-key-1`, which no longer resolves. They will always report
> `missing_key`. They are permanently unverifiable and must not be presented as
> valid.

---

## 15. Missing audit signing key

| | |
|---|---|
| **Symptom** | Audit page shows `Signing: disabled`; daemon log shows `audit_signing_unavailable` |
| **Cause** | No host KEK configured, or the stored key could not be unsealed |
| **Diagnose** | `docker logs qshield-alpha-uat-002-daemon \| Select-String "audit signing"` |
| **Fix** | Ensure the KEK volume is present and mounted: `docker volume ls \| Select-String qshield-alpha-uat-002-kek`. Re-run `.\start-uat.cmd`, which repopulates it |
| **Data risk** | **If the KEK is genuinely lost, historical signatures can no longer be verified.** Rebuilding the KEK does not restore the old one. |

The daemon **refuses to append** events it cannot sign rather than writing unsigned
rows. Seeing `audit_signing_unavailable` with requests still being denied is correct
fail-closed behaviour.

---

## 16. Daemon restart and data recovery

| | |
|---|---|
| **Symptom** | You restarted the daemon and want to know whether history survived |
| **Cause** | Expected operation |
| **Diagnose** | Audit page (`5`) before and after: chain length, head and verdict |
| **Fix** | Nothing needed. The daemon reloads the persisted audit signing key and the same key id |
| **Data risk** | **None for data.** **The demo credential is revoked if the restart used rotation** — re-run `get-credential.cmd` |

Correct behaviour after a restart:

- chain length and head **unchanged**
- signing key id **unchanged**
- Integrity still **Verified**

If the key id changed, the key was regenerated — that is a defect: it would make
historical signatures unverifiable.

---

## 17. PostgreSQL restart and data recovery

| | |
|---|---|
| **Symptom** | You restarted the database and want to know whether the audit chain survived |
| **Cause** | Expected operation |
| **Diagnose** | `docker restart qshield-alpha-uat-002-postgres` then `docker restart qshield-alpha-uat-002-daemon`, wait for healthy, press `5` |
| **Fix** | Nothing needed |
| **Data risk** | **None.** Volumes `qshield-alpha-uat-002-pgdata` and `-state` persist. |

If the chain is empty after a database restart, the data volume was recreated — check
that `docker volume ls` still lists `qshield-alpha-uat-002-pgdata`.

---

## 18. UAT environment stop and cleanup

| | |
|---|---|
| **Symptom** | You want to stop, or to remove the environment entirely |
| **Cause** | Expected operation |
| **Diagnose** | `docker ps --filter name=qshield-alpha-uat-002`<br>`docker volume ls \| Select-String qshield-alpha-uat-002` |
| **Fix** | Stop: `.\stop-uat.cmd` (keeps data). Remove everything: `.\cleanup-uat.cmd` (asks for `YES`) |
| **Data risk** | **`cleanup-uat.cmd` destroys all UAT test data, the test KEK and the credentials.** It never touches `qshield-postgres-data` or `qshield-state`. |

`cleanup-uat.cmd` removes:

- containers `qshield-alpha-uat-002-daemon` / `-postgres`
- the network `qshield-alpha-uat-002-internal`
- volumes `-pgdata`, `-state`, `-kek`
- `secrets/uat-kek` (zeroed, then deleted)
- `.env.uat` (zeroed, then deleted)

It performs **no global Docker prune** and never removes another project's resources.

---

## Diagnostic bundle contents

`diagnose-uat.cmd` collects and **redacts**:

| Included | Redacted before writing |
|---|---|
| Docker version | Database passwords |
| Image name, digest and match status | `qshield_app` / `qshield_migrator` passwords |
| Container state and health | KEK hex material |
| Security configuration (user, read-only, cap drops) | 64-character hex secrets |
| Daemon health report | Private-key blocks |
| Migration / key / chain counts | Canary values |
| Last 80 daemon log lines | Credential-bearing database URLs |

If the pre-write redaction check finds anything it could not strip, **it refuses to
write the file** and reports which category leaked. Do not work around that — report
it.

---

## Things that are NOT bugs

| You see | Why it is correct |
|---|---|
| `egress_disabled` for a benign prompt | Egress is off by default |
| `forbidden` with no allow rule | Default deny |
| `blocked_by_security` for a suspicious prompt | Inspection working |
| `unauthenticated` with a bogus credential | Authentication working |
| Audit page **Empty** on a new stack | Nothing has happened yet |
| `missing_key` without `--keys` | Verifier distrusts unknown keys |
| `Provider calls: 0` | Egress is closed |
| Daemon refuses to start as superuser | Least-privilege enforcement |
