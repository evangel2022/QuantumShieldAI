# QuantumShield AI — Community Alpha RC — UAT Quickstart

This is a **User Acceptance Test build**, not a release. Everything runs locally on
your Windows 11 machine in an isolated Docker stack. Nothing is published and no data
leaves your computer.

---

## 1. What you need

| Requirement | Notes |
|---|---|
| Windows 11 | Terminal or Command Prompt |
| Docker Desktop | Running, with Linux containers enabled |
| ~2 GB free disk | For the two container images |
| No administrator rights | The scripts run as a normal user |

Check Docker is ready:

```cmd
docker info
```

If that prints an error, start Docker Desktop and wait for the whale icon to settle.

---

## 2. Start it

Open this folder and double-click:

```
start-uat.cmd
```

It will:

1. generate fresh test credentials (`dist/uat-002/.env.uat`),
2. create a test encryption key and install it with correct permissions,
3. start PostgreSQL and the daemon,
4. apply the database schema,
5. restart the daemon so it loads its persisted signing key,
6. print the health report — you are looking for **`OVERALL: HEALTHY`**.

First run takes a few minutes. Later runs are much faster.

> Paths: this file lives next to `start-uat.cmd`. If you moved the folder, run the
> `.cmd` files from wherever they are — they locate themselves automatically.

---

## 3. Open the TUI

Double-click:

```
open-tui.cmd
```

Or open a page directly:

```cmd
open-tui.cmd gateway
```

Inside the TUI:

| Key | Action |
|---|---|
| `1`–`6` | Overview, PQC, Gateway, Agent, Audit, Help |
| `Tab` / arrows | Move between pages |
| `?` | Help |
| `q` | Quit |
| `Ctrl+C` | Quit (safely) |

The TUI needs a terminal of at least **80×24**. If it is smaller, it tells you
instead of drawing garbage.

**If the daemon is not running the TUI says so explicitly** — it never shows a
fake HEALTHY state.

---

## 4. Stop it

```cmd
stop-uat.cmd
```

This stops the containers but **keeps your test data**, so `start-uat.cmd` resumes
where you left off.

To wipe everything (containers, volumes, test key, credentials):

```cmd
cleanup-uat.cmd
```

It will ask you to type `YES`. It never touches the protected production volumes
(`qshield-postgres-data`, `qshield-state`).

---

## 5. Check status

```cmd
status-uat.cmd
```

Shows container state, the image digest, and the daemon health report.

---

## 6. Something went wrong

```cmd
diagnose-uat.cmd
```

This writes a **sanitized** report into `dist/uat-002/diagnostics/`. It automatically
removes passwords, KEKs, DEKs, private keys and test canaries, and it runs a
redaction check **before** writing — if that check fails it refuses to produce the
file rather than leak anything.

Attach the resulting `diagnostics.txt` to a bug report.

---

## 7. Restart scenarios

```cmd
restart-uat.cmd daemon      REM UAT-10
restart-uat.cmd postgres    REM UAT-11
restart-uat.cmd both
```

After restarting, open the TUI Audit page (press `5`) and confirm the signing state
is still reported and the key id is unchanged.

---

## 8. What to read next

- **`ALPHA-UAT-TEST-CASES.md`** — the 12 scenarios to work through.
- **`ALPHA-UAT-KNOWN-LIMITATIONS.md`** — read this first; it tells you honestly
  which parts of the product are thin in this build.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `docker was not found on PATH` | Install/start Docker Desktop |
| `The Docker daemon is not running` | Start Docker Desktop |
| Port 7888 or 55480 already in use | Edit `dist/uat-002/.env.uat` and change `QSHIELD_HOST_PORT` / `POSTGRES_HOST_PORT`, then `stop-uat.cmd` and `start-uat.cmd` |
| `master key file permissions are too permissive` | Should not happen — the KEK is delivered via a Docker volume. Run `diagnose-uat.cmd` and report it. |
| TUI says it cannot connect | The daemon is not up. Run `status-uat.cmd`, then `start-uat.cmd`. |
