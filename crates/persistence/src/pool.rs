// SPDX-License-Identifier: Apache-2.0
//! A small bounded connection pool.
//!
//! **Proposal-stage by contract.** The taskbook (§9A.6) requires B0 to evaluate the
//! pool's lifecycle, limits, cancellation and shutdown before committing to it;
//! that evaluation is recorded in the B0 report. This implementation is deliberately
//! minimal:
//!
//! - a fixed-capacity semaphore bounds open connections;
//! - idle connections are reused via a `Vec` free list;
//! - acquiring waits with a deadline; timing out is an error, never a block;
//! - `close()` drains and closes every connection, and is safe to call twice.
//!
//! Each acquisition holds one pooled client for the duration of its guard.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, Semaphore};
use tokio_postgres::{Client, NoTls};

use crate::config::DbConfig;
use crate::error::PersistenceError;

/// Default maximum number of simultaneously open connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 8;

/// Default timeout for acquiring a connection from the pool.
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct Idle {
    conns: Vec<Client>,
}

struct Inner {
    cfg: DbConfig,
    max: usize,
    permits: Semaphore,
    idle: Mutex<Idle>,
    acquire_timeout: Duration,
    closed: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolInner")
            .field("max", &self.max)
            .field("acquire_timeout", &self.acquire_timeout)
            .finish_non_exhaustive()
    }
}

/// A bounded PostgreSQL connection pool.
#[derive(Clone)]
pub struct Pool {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("max", &self.inner.max)
            .field(
                "closed",
                &self.inner.closed.load(std::sync::atomic::Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// Creates a pool. No connection is opened until [`Pool::acquire`].
    #[must_use]
    pub fn new(cfg: DbConfig) -> Self {
        Self::with_limits(cfg, DEFAULT_MAX_CONNECTIONS, DEFAULT_ACQUIRE_TIMEOUT)
    }

    /// Creates a pool with explicit limits.
    ///
    /// # Panics
    /// Panics if `max` is zero. Callers in this crate pass validated constants.
    #[must_use]
    pub fn with_limits(cfg: DbConfig, max: usize, acquire_timeout: Duration) -> Self {
        assert!(max > 0, "pool max must be > 0");
        let permits = Semaphore::new(max);
        Self {
            inner: Arc::new(Inner {
                cfg,
                max,
                permits,
                idle: Mutex::new(Idle::default()),
                acquire_timeout,
                closed: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    /// Maximum connection count.
    #[must_use]
    pub fn max_connections(&self) -> usize {
        self.inner.max
    }

    /// True once [`Pool::close`] has been called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn connect(&self) -> Result<Client, PersistenceError> {
        let (client, connection) = self
            .inner
            .cfg
            .connection_string()
            .parse::<tokio_postgres::Config>()
            .map_err(|_| PersistenceError::InvalidConfig)?
            .connect(NoTls)
            .await
            .map_err(|e| PersistenceError::Connect(e.to_string()))?;

        // The connection task drives the socket. It ends when the client is dropped
        // or the connection errors; we log nothing that could contain credentials.
        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, "postgres connection task ended");
            }
        });

        Ok(client)
    }

    /// Acquires a pooled connection, waiting at most the configured timeout.
    ///
    /// # Errors
    /// [`PersistenceError::PoolTimeout`] if no permit becomes available in time,
    /// [`PersistenceError::Connect`] if a new connection cannot be established.
    pub async fn acquire(&self) -> Result<PooledConn<'_>, PersistenceError> {
        if self.is_closed() {
            return Err(PersistenceError::PoolTimeout);
        }
        let permit = tokio::time::timeout(self.inner.acquire_timeout, self.inner.permits.acquire())
            .await
            .map_err(|_| PersistenceError::PoolTimeout)?
            .map_err(|_| PersistenceError::PoolTimeout)?;

        let reused = {
            let mut idle = self.inner.idle.lock().await;
            idle.conns.pop()
        };

        let client = match reused {
            Some(c) if !c.is_closed() => c,
            _ => self.connect().await?,
        };

        Ok(PooledConn {
            client: Some(client),
            pool: self.clone(),
            _permit: permit,
        })
    }

    /// Returns a client to the idle list (or drops it if the pool is closed).
    async fn release(&self, client: Client) {
        if self.is_closed() || client.is_closed() {
            return;
        }
        let mut idle = self.inner.idle.lock().await;
        idle.conns.push(client);
    }

    /// Closes the pool: marks it closed and drops every idle connection.
    /// New acquisitions fail immediately.
    pub async fn close(&self) {
        self.inner
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut idle = self.inner.idle.lock().await;
        idle.conns.clear();
    }
}

/// A connection borrowed from the pool. Returned on drop.
pub struct PooledConn<'a> {
    client: Option<Client>,
    pool: Pool,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl<'a> std::fmt::Debug for PooledConn<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledConn")
            .field("open", &self.client.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> PooledConn<'a> {
    /// Borrows the underlying driver client.
    ///
    /// Returns `None` only after [`PooledConn::discard`] consumed the connection,
    /// which the ownership rules prevent while a borrow is live.
    #[must_use]
    pub fn client(&self) -> Option<&Client> {
        self.client.as_ref()
    }

    /// Returns a mutable client, needed to open a transaction.
    ///
    /// A tokio-postgres transaction needs mutable access; the connection is
    /// still owned by this guard and returned to the pool on drop.
    pub fn client_mut(&mut self) -> Option<&mut Client> {
        self.client.as_mut()
    }

    /// Consumes the guard without returning the connection to the pool.
    /// Used when a connection is known to be broken.
    pub fn discard(mut self) {
        self.client = None;
    }
}

impl<'a> Drop for PooledConn<'a> {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            let pool = self.pool.clone();
            // Spawn the return so `Drop` stays non-blocking. If no runtime is
            // available the connection is simply dropped and closed.
            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    pool.release(client).await;
                });
            }
        }
    }
}
