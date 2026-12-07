// SPDX-License-Identifier: Apache-2.0
//! Database wiring for the daemon (Batch 0).
//!
//! Responsibilities:
//!
//! 1. **Fail closed at startup.** If `DATABASE_URL` is configured, it must parse
//!    to a non-superuser runtime role. A superuser URL is refused before any
//!    connection is attempted; the daemon exits rather than running degraded
//!    with elevated rights.
//! 2. **Provide a real health probe.** When persistence is configured, the
//!    probe issues `SELECT 1` and reports `Healthy` only if the query succeeds.
//!    When it is not configured, the probe reports `Degraded` with an honest
//!    explanation — never `Healthy`.
//!
//! No feature tables are created or queried here. Audit objects belong to
//! Batch 6a (taskbook §6.0.1, C3).

use std::sync::Arc;
use std::time::Duration;

use qshield_common::protocol::{ComponentHealth, HealthState};
use qshield_persistence::{DbConfig, PersistenceError, Pool};

/// Timeout applied to the database health probe.
pub const DB_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Optional database handle held by the daemon.
///
/// `None` means persistence is not configured in this deployment; that is a
/// legitimate Phase-1-style configuration and is reported honestly as degraded.
#[derive(Clone)]
pub struct DatabaseHandle {
    inner: Arc<Inner>,
}

struct Inner {
    pool: Pool,
    summary: String,
}

impl std::fmt::Debug for DatabaseHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseHandle")
            .field("summary", &self.inner.summary)
            .finish_non_exhaustive()
    }
}

/// Outcome of attempting to configure persistence at startup.
#[derive(Debug)]
pub enum DatabaseInit {
    /// Persistence is configured and ready to probe.
    Ready(DatabaseHandle),
    /// `DATABASE_URL` is not set: persistence is intentionally absent.
    NotConfigured,
    /// Configuration was present but invalid or unsafe. The daemon must exit.
    Refused(PersistenceError),
}

impl DatabaseHandle {
    /// Completes initialisation for a handle built by [`init_from_url`]: verifies
    /// the live session is the least-privilege runtime role.
    ///
    /// # Errors
    /// Returns [`PersistenceError`] if the initial connection fails or the live
    /// session is not `qshield_app`.
    pub async fn connect_pool(mut handle: Self) -> Result<Self, PersistenceError> {
        let conn = handle.inner.pool.acquire().await?;
        let row = conn
            .client()
            .ok_or(PersistenceError::TxClosed)?
            .query_one(
                "SELECT current_user::text, r.rolsuper
                   FROM pg_roles r WHERE r.rolname = current_user",
                &[],
            )
            .await?;
        let session_user: String = row.get(0);
        let is_superuser: bool = row.get(1);
        DbConfig::verify_runtime_session(&session_user, is_superuser)?;
        drop(conn);
        // Fill in the summary now that the pool proved reachable.
        if let Some(inner) = Arc::get_mut(&mut handle.inner) {
            inner.summary = session_user;
        }
        Ok(handle)
    }

    /// Builds a handle from a validated configuration.
    ///
    /// # Errors
    /// Returns [`PersistenceError`] if the initial connection fails or the live
    /// session is not the least-privilege runtime role.
    pub async fn connect(cfg: DbConfig) -> Result<Self, PersistenceError> {
        let summary = format!("{}@{}/{}", cfg.role(), cfg.host(), cfg.database());
        let pool = Pool::new(cfg);
        let handle = Self {
            inner: Arc::new(Inner { pool, summary }),
        };
        Self::connect_pool(handle).await
    }

    /// The underlying pool.
    #[must_use]
    pub fn pool(&self) -> &Pool {
        &self.inner.pool
    }

    /// A redacted one-line description, safe for logs.
    #[must_use]
    pub fn summary(&self) -> &str {
        &self.inner.summary
    }

    /// Runs the health probe: a real round trip to PostgreSQL.
    #[must_use]
    pub async fn probe(&self) -> ComponentHealth {
        let outcome = tokio::time::timeout(DB_PROBE_TIMEOUT, async {
            let conn = self.inner.pool.acquire().await?;
            let row = conn
                .client()
                .ok_or(PersistenceError::TxClosed)?
                .query_one("SELECT 1::int4", &[])
                .await?;
            let one: i32 = row.get(0);
            Ok::<i32, PersistenceError>(one)
        })
        .await;

        match outcome {
            Ok(Ok(1)) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Healthy,
                detail: format!("connected as {}", self.inner.summary),
            },
            Ok(Ok(_)) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Unhealthy,
                detail: "unexpected probe result".to_owned(),
            },
            Ok(Err(e)) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Unhealthy,
                detail: format!("probe failed: {e}"),
            },
            Err(_) => ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Unhealthy,
                detail: "probe timed out".to_owned(),
            },
        }
    }

    /// Closes the pool. Safe to call during shutdown.
    pub async fn close(&self) {
        self.inner.pool.close().await;
    }
}

/// Builds the database handle from an optional `DATABASE_URL`.
///
/// The URL is never logged. When it is absent, persistence is reported as
/// `NotConfigured` rather than `Healthy`.
#[must_use]
pub fn init_from_url(database_url: Option<&str>) -> DatabaseInit {
    match database_url {
        None => DatabaseInit::NotConfigured,
        Some(url) if url.trim().is_empty() => DatabaseInit::NotConfigured,
        Some(url) => match DbConfig::parse(url) {
            Ok(cfg) => match cfg.role() {
                qshield_persistence::APP_ROLE => DatabaseInit::Ready(DatabaseHandle {
                    // Connection is established asynchronously; see `connect()`.
                    inner: Arc::new(Inner {
                        pool: Pool::new(cfg),
                        summary: String::new(),
                    }),
                }),
                _ => DatabaseInit::Refused(PersistenceError::WrongRole {
                    actual: cfg.role().to_owned(),
                    expected: qshield_persistence::APP_ROLE,
                }),
            },
            Err(e) => DatabaseInit::Refused(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_url_is_not_configured() {
        assert!(matches!(init_from_url(None), DatabaseInit::NotConfigured));
        assert!(matches!(
            init_from_url(Some("   ")),
            DatabaseInit::NotConfigured
        ));
    }

    #[test]
    fn superuser_url_is_refused_before_connect() {
        match init_from_url(Some("postgres://postgres:pw@127.0.0.1:5432/qshield")) {
            DatabaseInit::Refused(PersistenceError::SuperuserRefused(_)) => {}
            other => panic!("expected SuperuserRefused, got {other:?}"),
        }
    }

    #[test]
    fn non_app_role_is_refused() {
        match init_from_url(Some(
            "postgres://qshield_migrator:pw@127.0.0.1:5432/qshield",
        )) {
            DatabaseInit::Refused(PersistenceError::WrongRole { .. }) => {}
            other => panic!("expected WrongRole, got {other:?}"),
        }
    }

    #[test]
    fn app_url_is_accepted() {
        assert!(matches!(
            init_from_url(Some("postgres://qshield_app:pw@127.0.0.1:5432/qshield")),
            DatabaseInit::Ready(_)
        ));
    }
}
