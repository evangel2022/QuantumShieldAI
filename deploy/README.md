# QuantumShield AI — Deployment

## Composition

| File | Purpose |
|---|---|
| `docker-compose.yml` | Phase 1 stack: PostgreSQL + daemon. |
| `docker/Dockerfile.daemon` | **Release** image. Multi-stage from `rust:*-bookworm`. |
| `docker/Dockerfile.daemon.offline` | **Verification** image. Same source build, no network needed. |
| `docker/cargo-config-offline.toml` | Cargo source replacement pointing at `target/vendor`. |
| `postgres/init/01_baseline.sql` | Database security baseline, run on first initialisation. |

## Which Dockerfile to use

Use **`Dockerfile.daemon`** unless the build host cannot reach Docker Hub or
crates.io. It is the artifact that ships.

`Dockerfile.daemon.offline` exists because the QS-V2-BOOTSTRAP-CLOSE-001
verification environment blocked Docker Hub and throttled container egress to
about 1.4 KB/s. It performs the *same* `cargo build --release --locked` from the
same commit, but takes every input from the local filesystem:

* base image — the locally present `debian:bookworm-slim`;
* Rust toolchain — the official rust-lang **1.100.0** Linux distribution,
  exactly the version pinned in `rust-toolchain.toml`;
* crates — `target/vendor`, produced by `cargo vendor --locked` from the
  committed `Cargo.lock`;
* C toolchain — a locally staged `.deb` closure.

Select it with:

```bash
QSHIELD_DOCKERFILE=deploy/docker/Dockerfile.daemon.offline \
  docker compose -f deploy/docker-compose.yml build
```

### Preparing the offline build inputs

These steps run on the host, which needs access to crates.io and
`rsproxy.cn` (or any Rust dist mirror):

```bash
# 1. Vendor the dependency graph from the committed lockfile.
cargo vendor --locked target/vendor

# 2. Fetch the official Rust 1.100.0 Linux toolchain.
mkdir -p target/toolchain
curl -L --retry 10 -C - \
  -o target/toolchain/rust.tar.xz \
  https://rsproxy.cn/dist/rust-1.100.0-x86_64-unknown-linux-gnu.tar.xz

# 3. Download the .deb closure (C linker, libc headers, xz-utils).
#    See target/resolve-debs.py in the verification record; any Debian bookworm
#    mirror works, e.g. https://mirrors.aliyun.com/debian
```

`target/` is git-ignored and `.dockerignore` deliberately re-includes exactly
the three staged inputs (`vendor`, `debs`, `toolchain`).

## Running

```bash
cp .env.example .env      # then set a strong POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps
docker compose -f deploy/docker-compose.yml exec qshield-daemon qshield health
```

Note: `.env` is read from the *current directory* by Compose. If you invoke
Compose from a different directory, pass it explicitly:

```bash
docker compose --env-file ../.env -f docker-compose.yml up -d
```

## Ports

Both services publish to **loopback only**:

| Service | Host | Container |
|---|---|---|
| daemon | `127.0.0.1:7847` | `7847` |
| postgres | `127.0.0.1:54329` | `5432` |

Override with `QSHIELD_HOST_PORT` / `POSTGRES_HOST_PORT`.

## Security posture

`qshield-daemon`:

* runs as uid/gid **10001** (never root);
* `read_only: true` root filesystem, with a single named volume at
  `/var/lib/qshield` and a 16 MiB tmpfs at `/tmp`;
* `cap_drop: ALL`, `no-new-privileges: true`, not privileged;
* no Docker socket, no host mounts beyond the named volumes;
* `HEALTHCHECK` driven by `qshield health`;
* `STOPSIGNAL SIGTERM` with a 10 s grace period.

`postgres`:

* `cap_drop: ALL` with only the five capabilities the official entrypoint needs;
* `no-new-privileges: true`, not privileged;
* SCRAM-SHA-256 authentication for local and host connections;
* data on a project-scoped named volume; the init script revokes `PUBLIC`
  privileges and records a schema baseline.

### Known limitation

`POSTGRES_USER` in the official image is a **superuser**. Phase 1 does not issue
SQL, so this is not yet exploitable, but Phase 2 must create a least-privilege
application role and connect with that instead. Tracked as a Phase 2 item.

## Teardown

```bash
docker compose -f deploy/docker-compose.yml down       # keep volumes
docker compose -f deploy/docker-compose.yml down -v    # also remove this project's volumes
```

These commands are scoped to the `qshield` Compose project. They never touch
other projects' containers, images or volumes.
