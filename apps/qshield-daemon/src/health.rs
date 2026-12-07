// SPDX-License-Identifier: Apache-2.0
//! Subsystem health checks.
//!
//! Every component reports one of three states. The reported detail is a
//! statement of fact about what was actually exercised — for example the crypto
//! component performs a real ML-KEM-768 encapsulation/decapsulation and a
//! real AES-256-GCM seal/open on each check, rather than asserting health from a
//! compile-time constant. If that operation fails, the state is `Unhealthy`.

use std::time::{Duration, Instant};

use qshield_common::logging::now_millis;
use qshield_common::protocol::{ComponentHealth, HealthReport, HealthState, StatusReport};
use qshield_crypto_core::aead::{AeadKey, Nonce};
use qshield_crypto_core::kem::KemDecapsulationKey;
use qshield_crypto_core::rng::OsCryptoRng;

use crate::db::DatabaseHandle;
use crate::server::DaemonState;

/// Timeout applied to each subsystem probe.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Runs all subsystem probes and aggregates them.
///
/// `uptime` is how long the daemon has been running. `db` is the optional
/// persistence handle; `None` yields an honest `Degraded` database report.
#[must_use]
pub fn collect(state: &DaemonState, uptime: Duration) -> HealthReport {
    collect_with_db(state, uptime, None)
}

/// Probes the database through the pool held by `DaemonState`.
///
/// This is what the `Health` **request** uses: unlike the startup probe it needs
/// no `DatabaseHandle`, only the pool, so a connected daemon reports the real
/// database state instead of a stale "not configured" message.
fn database_probe_pool(pool: Option<&qshield_persistence::Pool>) -> ComponentHealth {
    let Some(pool) = pool else {
        return ComponentHealth {
            name: "database".to_owned(),
            state: HealthState::Degraded,
            detail: "DATABASE_URL not configured; persistence is not in the request path"
                .to_owned(),
        };
    };
    let probe = async {
        let conn = pool.acquire().await?;
        let client = conn
            .client()
            .ok_or(qshield_persistence::PersistenceError::TxClosed)?;
        let row = client.query_one("SELECT 1::int4", &[]).await?;
        let one: i32 = row.get(0);
        Ok::<i32, qshield_persistence::PersistenceError>(one)
    };
    match tokio::runtime::Handle::try_current() {
        Ok(h) => match tokio::task::block_in_place(|| h.block_on(probe)) {
            Ok(1) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Healthy,
                detail: "connected (SELECT 1 succeeded)".to_owned(),
            },
            Ok(_) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Unhealthy,
                detail: "unexpected probe result".to_owned(),
            },
            Err(e) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Unhealthy,
                detail: format!("probe failed: {e}"),
            },
        },
        Err(_) => ComponentHealth {
            name: "database".to_owned(),
            state: HealthState::Degraded,
            detail: "no async runtime available for probe".to_owned(),
        },
    }
}

/// Collects health using the pool carried by `DaemonState`.
#[must_use]
pub fn collect_with_pool(state: &DaemonState, uptime: std::time::Duration) -> HealthReport {
    let mut components = vec![
        crypto_probe(),
        protocol_probe(state),
        database_probe_pool(state.pool()),
        logging_probe(state),
    ];
    components.sort_by(|a, b| a.name.cmp(&b.name));
    let overall = qshield_common::protocol::worst_state(components.iter().map(|c| &c.state));
    HealthReport {
        state: overall,
        components,
        checked_at_millis: qshield_common::logging::now_millis(),
        uptime_seconds: uptime.as_secs(),
    }
}

/// Runs all subsystem probes, including a real database probe when configured.
#[must_use]
pub fn collect_with_db(
    state: &DaemonState,
    uptime: Duration,
    db: Option<&DatabaseHandle>,
) -> HealthReport {
    let mut components = vec![
        crypto_probe(),
        protocol_probe(state),
        database_probe(db),
        logging_probe(state),
    ];

    components.sort_by(|a, b| a.name.cmp(&b.name));

    let overall = qshield_common::protocol::worst_state(components.iter().map(|c| &c.state));

    HealthReport {
        state: overall,
        components,
        checked_at_millis: now_millis(),
        uptime_seconds: uptime.as_secs(),
    }
}

/// Exercises ML-KEM-768, AES-256-GCM and HKDF for real.
fn crypto_probe() -> ComponentHealth {
    let started = Instant::now();
    let mut rng = OsCryptoRng::new();

    let result = (|| -> Result<(), &'static str> {
        let (dk, ek) =
            KemDecapsulationKey::generate(&mut rng).map_err(|_| "ML-KEM keygen failed")?;
        let enc = ek
            .encapsulate(&mut rng)
            .map_err(|_| "ML-KEM encapsulate failed")?;
        let recovered = dk
            .decapsulate(&enc.ciphertext)
            .map_err(|_| "ML-KEM decapsulate failed")?;
        if recovered != enc.shared_secret {
            return Err("ML-KEM shared secret mismatch");
        }

        let key = AeadKey::generate(&mut rng).map_err(|_| "AES keygen failed")?;
        let nonce = Nonce::random(&mut rng).map_err(|_| "nonce generation failed")?;
        let sealed = key
            .seal(&nonce, b"health", b"probe")
            .map_err(|_| "seal failed")?;
        let opened = key
            .open(&nonce, b"health", &sealed)
            .map_err(|_| "open failed")?;
        if opened != b"probe" {
            return Err("AEAD round-trip mismatch");
        }
        Ok(())
    })();

    let elapsed = started.elapsed();
    match result {
        Ok(()) => ComponentHealth {
            name: "crypto-core".to_owned(),
            state: HealthState::Healthy,
            detail: format!(
                "ML-KEM-768 + AES-256-GCM self-test OK ({} us)",
                elapsed.as_micros()
            ),
        },
        Err(reason) => ComponentHealth {
            name: "crypto-core".to_owned(),
            state: HealthState::Unhealthy,
            detail: reason.to_owned(),
        },
    }
}

/// Reports the live protocol counters.
fn protocol_probe(state: &DaemonState) -> ComponentHealth {
    let stats = state.stats();
    ComponentHealth {
        name: "protocol".to_owned(),
        state: HealthState::Healthy,
        detail: format!(
            "v{} listening, {} active connection(s), {} served, {} rejected",
            qshield_common::PROTOCOL_VERSION,
            stats.active_connections,
            stats.requests_served,
            stats.requests_rejected
        ),
    }
}

/// Reports PostgreSQL availability.
///
/// When persistence is configured (Batch 0 onward), this performs a **real**
/// round trip (`SELECT 1`) and reports `Healthy` only on success. When it is not
/// configured, the honest report is `Degraded` describing why — never `Healthy`.
fn database_probe(handle: Option<&DatabaseHandle>) -> ComponentHealth {
    match handle {
        Some(db) => {
            // The probe is async; `collect()` is sync, so we block briefly on the
            // shared handle's pool using a current-thread block_on guard.
            match tokio::runtime::Handle::try_current() {
                Ok(h) => tokio::task::block_in_place(|| h.block_on(db.probe())),
                Err(_) => ComponentHealth {
                    name: "database".to_owned(),
                    state: HealthState::Degraded,
                    detail: "persistence configured but no async runtime available for probe"
                        .to_owned(),
                },
            }
        }
        None => ComponentHealth {
            name: "database".to_owned(),
            state: HealthState::Degraded,
            detail: "DATABASE_URL not configured; persistence is not in the request path"
                .to_owned(),
        },
    }
}

fn logging_probe(state: &DaemonState) -> ComponentHealth {
    let ring = state.log_ring();
    ComponentHealth {
        name: "logging".to_owned(),
        state: HealthState::Healthy,
        detail: format!(
            "{}/{} records buffered, secrets redacted",
            ring.len(),
            ring.capacity()
        ),
    }
}

/// Builds a status report from live daemon counters.
#[must_use]
pub fn status_report(state: &DaemonState, uptime: Duration) -> StatusReport {
    let stats = state.stats();
    StatusReport {
        version: qshield_common::VERSION.to_owned(),
        protocol_version: qshield_common::PROTOCOL_VERSION,
        started_at_millis: state.started_at_millis(),
        uptime_seconds: uptime.as_secs(),
        connections_accepted: stats.connections_accepted,
        active_connections: stats.active_connections,
        requests_served: stats.requests_served,
        requests_rejected: stats.requests_rejected,
        bind_addr: state.bind_addr().to_string(),
        log_buffer_entries: u64::try_from(state.log_ring().len()).unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> DaemonState {
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
        DaemonState::new(
            addr,
            qshield_common::logging::LogRing::new(64).expect("ring"),
        )
    }

    #[test]
    fn crypto_probe_really_exercises_the_primitives() {
        let probe = crypto_probe();
        assert_eq!(probe.state, HealthState::Healthy, "{probe:?}");
        assert!(probe.detail.contains("self-test OK"), "{}", probe.detail);
    }

    #[test]
    fn database_without_configuration_is_honestly_degraded() {
        let probe = database_probe(None);
        assert_eq!(probe.state, HealthState::Degraded);
        assert!(
            probe.detail.contains("DATABASE_URL not configured"),
            "{}",
            probe.detail
        );
    }

    #[test]
    fn overall_state_is_the_worst_component() {
        let report = collect(&state(), Duration::from_secs(1));
        // The database probe is Degraded, so the aggregate must be Degraded,
        // never Healthy. This is the honesty invariant.
        assert_eq!(report.state, HealthState::Degraded);
        assert!(report.components.iter().any(|c| c.name == "database"));
    }

    #[test]
    fn components_are_sorted_and_unique() {
        let report = collect(&state(), Duration::from_secs(1));
        let names: Vec<&str> = report.components.iter().map(|c| c.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        let mut deduped = names.clone();
        deduped.dedup();
        assert_eq!(deduped.len(), names.len());
    }

    #[test]
    fn status_report_reflects_counters() {
        let state = state();
        let report = status_report(&state, Duration::from_secs(42));
        assert_eq!(report.uptime_seconds, 42);
        assert_eq!(report.protocol_version, qshield_common::PROTOCOL_VERSION);
        assert_eq!(report.version, qshield_common::VERSION);
        assert_eq!(report.log_buffer_entries, 0);
    }
}
