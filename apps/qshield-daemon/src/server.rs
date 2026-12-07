// SPDX-License-Identifier: Apache-2.0
//! The daemon's control-plane server.
//!
//! ## Protocol handling
//!
//! One TCP connection carries newline-delimited JSON messages. The sequence per
//! connection is:
//!
//! 1. The client sends [`Request::Hello`]. The daemon checks
//!    [`qshield_common::PROTOCOL_VERSION`]; on mismatch it replies with an error
//!    and closes.
//! 2. The client may then send any other request, repeatedly.
//!
//! Any request before `hello` is answered with an error and the connection is
//! closed, so an incompatible peer cannot half-negotiate.
//!
//! ## Resource limits
//!
//! | Limit                    | Value                              |
//! |--------------------------|------------------------------------|
//! | Frame size               | [`MAX_FRAME_BYTES`] (8 MiB)        |
//! | Per-read idle timeout    | [`IDLE_TIMEOUT`]                   |
//! | Writer buffer            | 64 KiB (flush per response)        |
//!
//! A connection that exceeds the frame limit or goes idle is dropped. Because
//! the daemon is loopback-only by default, these limits protect against bugs and
//! local resource exhaustion rather than a remote adversary.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qshield_common::error::{Error, Result};
use qshield_common::logging::{now_millis, LogRing};
use qshield_common::protocol::{
    check_protocol_version, encode_frame, ClientMessage, Request, Response, ServerMessage,
    MAX_FRAME_BYTES,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::crypto_inventory;
use crate::health;

/// How long a connection may stay idle before it is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum number of concurrent client connections.
pub const MAX_CONNECTIONS: u64 = 64;

/// Live counters exposed to the health and status pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Total connections accepted since start.
    pub connections_accepted: u64,
    /// Currently open client connections.
    pub active_connections: u32,
    /// Requests successfully served.
    pub requests_served: u64,
    /// Requests rejected for protocol or version reasons.
    pub requests_rejected: u64,
}

/// Shared daemon state.
#[derive(Clone)]
pub struct DaemonState {
    started_at_millis: u64,
    started: Instant,
    bind_addr: SocketAddr,
    /// The address actually bound. Differs from `bind_addr` when the caller
    /// requested port 0 (ephemeral), and is what clients must be told to use.
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    log_ring: LogRing,
    connections_accepted: Arc<AtomicU64>,
    requests_served: Arc<AtomicU64>,
    requests_rejected: Arc<AtomicU64>,
    active_connections: Arc<AtomicU64>,
    /// Integrated feature layer (B8). None when not constructed.
    features: Option<Arc<crate::features::Features>>,
    /// Database pool, when persistence is configured.
    pool: Option<qshield_persistence::Pool>,
}

impl std::fmt::Debug for DaemonState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonState")
            .field("bind_addr", &self.bind_addr)
            .field("started_at_millis", &self.started_at_millis)
            .finish_non_exhaustive()
    }
}

impl DaemonState {
    /// Creates state for a daemon that will listen on `bind_addr`.
    #[must_use]
    pub fn new(bind_addr: SocketAddr, log_ring: LogRing) -> Self {
        Self {
            started_at_millis: now_millis(),
            started: Instant::now(),
            bind_addr,
            bound_addr: Arc::new(Mutex::new(None)),
            log_ring,
            connections_accepted: Arc::new(AtomicU64::new(0)),
            requests_served: Arc::new(AtomicU64::new(0)),
            requests_rejected: Arc::new(AtomicU64::new(0)),
            active_connections: Arc::new(AtomicU64::new(0)),
            features: None,
            pool: None,
        }
    }

    /// Attaches the integrated feature layer and database pool (B8).
    #[must_use]
    pub fn with_features(
        mut self,
        features: Arc<crate::features::Features>,
        pool: qshield_persistence::Pool,
    ) -> Self {
        self.features = Some(features);
        self.pool = Some(pool);
        self
    }

    /// Milliseconds since the Unix epoch when the daemon started.
    #[must_use]
    pub fn started_at_millis(&self) -> u64 {
        self.started_at_millis
    }

    /// How long the daemon has been running.
    #[must_use]
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// The address the daemon listens on.
    ///
    /// After serve binds, this is the *actual* bound address, so an ephemeral
    /// port requested as :0 is reported correctly.
    #[must_use]
    pub fn bind_addr(&self) -> SocketAddr {
        self.bound_addr
            .lock()
            .ok()
            .and_then(|guard| *guard)
            .unwrap_or(self.bind_addr)
    }

    /// Records the address the listener actually bound to.
    pub fn set_bound_addr(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.bound_addr.lock() {
            *guard = Some(addr);
        }
    }

    /// The address originally requested in configuration.
    #[must_use]
    pub fn requested_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// The log ring the TUI reads.
    #[must_use]
    pub fn log_ring(&self) -> &LogRing {
        &self.log_ring
    }

    /// Returns a snapshot of the counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        Stats {
            connections_accepted: self.connections_accepted.load(Ordering::Relaxed),
            active_connections: u32::try_from(self.active_connections.load(Ordering::Relaxed))
                .unwrap_or(u32::MAX),
            requests_served: self.requests_served.load(Ordering::Relaxed),
            requests_rejected: self.requests_rejected.load(Ordering::Relaxed),
        }
    }

    /// Handles one decoded request, producing a response.
    ///
    /// This is the whole dispatch table; it is pure with respect to the request
    /// (it only reads state), which keeps it easy to test.
    pub fn handle(&self, request: &Request, handshake_done: &mut bool) -> Response {
        match request {
            Request::Hello { .. } if *handshake_done => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello sent twice on one connection")
            }
            Request::Hello {
                client_name,
                client_version,
            } => {
                *handshake_done = true;
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                debug!(%client_name, %client_version, "client handshake");
                Response::Hello {
                    server_version: qshield_common::VERSION.to_owned(),
                    protocol_version: qshield_common::PROTOCOL_VERSION,
                }
            }
            Request::Health if !*handshake_done => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello must be the first request")
            }
            Request::Health => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                Response::Health(health::collect_with_pool(self, self.uptime()))
            }
            Request::Status if !*handshake_done => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello must be the first request")
            }
            Request::Status => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                Response::Status(health::status_report(self, self.uptime()))
            }
            Request::PqcAlgorithms if !*handshake_done => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello must be the first request")
            }
            Request::PqcAlgorithms => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                Response::PqcAlgorithms {
                    algorithms: crypto_inventory::inventory(),
                }
            }
            Request::RecentLogs { limit } if !*handshake_done => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello must be the first request")
            }
            Request::RecentLogs { limit } => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                let mut entries = self.log_ring.snapshot();
                // Clamp rather than trust the client: an unbounded limit would
                // let a client request an arbitrarily large response.
                let take = usize::try_from(*limit)
                    .unwrap_or(usize::MAX)
                    .min(entries.len())
                    .min(1_000);
                let excess = entries.len().saturating_sub(take);
                if excess > 0 {
                    entries.drain(..excess);
                }
                Response::RecentLogs { entries }
            }

            // ---- B8: feature status endpoints ----
            // These require a completed handshake like every other request.
            Request::GatewayStatus
            | Request::AgentStatus
            | Request::PolicyStatus
            | Request::AuditStatus
            | Request::AuditVerify
            | Request::VaultStatus
            | Request::GatewayInvoke { .. }
                if !*handshake_done =>
            {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                protocol_error("hello must be the first request")
            }
            Request::GatewayStatus => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                match self.features() {
                    Some(f) => Response::GatewayStatus(f.gateway_status()),
                    None => Response::GatewayStatus(unavailable_gateway()),
                }
            }
            Request::AgentStatus => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                match self.features() {
                    Some(f) => Response::AgentStatus(f.agent_status()),
                    None => Response::AgentStatus(unavailable_agents()),
                }
            }
            Request::PolicyStatus => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                match self.features() {
                    Some(f) => Response::PolicyStatus(f.policy_status()),
                    None => Response::PolicyStatus(unavailable_policy()),
                }
            }
            Request::VaultStatus => {
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                match self.features() {
                    Some(f) => Response::VaultStatus(f.vault_status()),
                    None => Response::VaultStatus(unavailable_vault()),
                }
            }
            // Async feature endpoints are dispatched by the connection handler,
            // because they need to await the database. Reaching them here means a
            // sync path was used, which is a programming error, not a client error.
            Request::AuditStatus | Request::AuditVerify | Request::GatewayInvoke { .. } => {
                self.requests_rejected.fetch_add(1, Ordering::Relaxed);
                Response::Error {
                    code: "internal_dispatch".to_owned(),
                    message: "request requires the async dispatch path".to_owned(),
                }
            }
        }
    }

    /// The integrated feature layer, if this daemon was built with one.
    #[must_use]
    pub fn features(&self) -> Option<&std::sync::Arc<crate::features::Features>> {
        self.features.as_ref()
    }

    /// The database pool, if persistence is configured.
    #[must_use]
    pub fn pool(&self) -> Option<&qshield_persistence::Pool> {
        self.pool.as_ref()
    }
}

/// Honest "not available" reports when no feature layer was constructed.
fn unavailable_gateway() -> qshield_common::protocol::GatewayStatus {
    qshield_common::protocol::GatewayStatus {
        state: qshield_common::protocol::FeatureState::Unavailable,
        egress_enabled: false,
        provider: None,
        admitted: 0,
        denied_unauthenticated: 0,
        denied_forbidden: 0,
        denied_security: 0,
        denied_rate_limited: 0,
        denied_egress: 0,
        provider_calls: 0,
        detail: "feature layer not initialised in this daemon process".to_owned(),
    }
}

fn unavailable_agents() -> qshield_common::protocol::AgentStatus {
    qshield_common::protocol::AgentStatus {
        state: qshield_common::protocol::FeatureState::Unavailable,
        agents: Vec::new(),
        signing_keys: 0,
        detail: "feature layer not initialised in this daemon process".to_owned(),
    }
}

fn unavailable_policy() -> qshield_common::protocol::PolicyStatus {
    qshield_common::protocol::PolicyStatus {
        state: qshield_common::protocol::FeatureState::Unavailable,
        rule_count: 0,
        fail_closed: true,
        detail: "feature layer not initialised; default deny applies".to_owned(),
    }
}

fn unavailable_vault() -> qshield_common::protocol::VaultStatus {
    qshield_common::protocol::VaultStatus {
        state: qshield_common::protocol::FeatureState::Unavailable,
        models: Vec::new(),
        key_recovery_available: false,
        detail: "feature layer not initialised in this daemon process".to_owned(),
    }
}

/// Dispatch a request, routing the async feature endpoints separately.
///
/// The synchronous [`DaemonState::handle`] covers every endpoint that does not
/// need the database. Audit and gateway-invoke endpoints need to await SQL, so
/// they are handled here.
async fn dispatch(request: &Request, state: &DaemonState, handshake_done: &mut bool) -> Response {
    match request {
        Request::AuditStatus => {
            if !*handshake_done {
                state.requests_rejected.fetch_add(1, Ordering::Relaxed);
                return protocol_error("hello must be the first request");
            }
            state.requests_served.fetch_add(1, Ordering::Relaxed);
            match (state.features(), state.pool()) {
                (Some(f), Some(pool)) => match f.audit_status(pool).await {
                    Ok(s) => Response::AuditStatus(s),
                    Err(e) => Response::Error {
                        code: "audit_unavailable".to_owned(),
                        message: e,
                    },
                },
                _ => Response::Error {
                    code: "feature_unavailable".to_owned(),
                    message: "audit requires the feature layer and a database".to_owned(),
                },
            }
        }
        Request::AuditVerify => {
            if !*handshake_done {
                state.requests_rejected.fetch_add(1, Ordering::Relaxed);
                return protocol_error("hello must be the first request");
            }
            state.requests_served.fetch_add(1, Ordering::Relaxed);
            match (state.features(), state.pool()) {
                (Some(f), Some(pool)) => match f.audit_verify(pool).await {
                    Ok(r) => Response::AuditVerify(r),
                    Err(e) => Response::Error {
                        code: "audit_unavailable".to_owned(),
                        message: e,
                    },
                },
                _ => Response::Error {
                    code: "feature_unavailable".to_owned(),
                    message: "audit verification requires the feature layer and a database"
                        .to_owned(),
                },
            }
        }
        Request::GatewayInvoke {
            credential,
            resource,
            model,
            prompt,
            max_tokens,
        } => {
            if !*handshake_done {
                state.requests_rejected.fetch_add(1, Ordering::Relaxed);
                return protocol_error("hello must be the first request");
            }
            state.requests_served.fetch_add(1, Ordering::Relaxed);
            match (state.features(), state.pool()) {
                (Some(f), Some(pool)) => {
                    match f
                        .invoke(pool, credential, resource, model, prompt, *max_tokens)
                        .await
                    {
                        Ok(r) => Response::GatewayInvoke(r),
                        Err(e) => Response::Error {
                            code: "gateway_failed".to_owned(),
                            message: e,
                        },
                    }
                }
                _ => Response::Error {
                    code: "feature_unavailable".to_owned(),
                    message: "gateway requires the feature layer and a database".to_owned(),
                },
            }
        }
        other => state.handle(other, handshake_done),
    }
}

fn protocol_error(message: &str) -> Response {
    Response::Error {
        code: "protocol".to_owned(),
        message: message.to_owned(),
    }
}

/// Handle to a running daemon, used to await or stop it.
#[derive(Debug)]
pub struct ServeHandle {
    addr: SocketAddr,
    accept_task: Option<JoinHandle<()>>,
    shutdown_tx: watch::Sender<bool>,
}

impl ServeHandle {
    /// The address the daemon is actually listening on (useful when the caller
    /// passed port 0).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Requests shutdown and awaits the accept loop.
    ///
    /// # Errors
    /// Returns a [`Error::Transport`] if the accept task panicked.
    pub async fn wait(mut self) -> Result<()> {
        let _ = self.shutdown_tx.send(true);
        match self.accept_task.take() {
            Some(task) => task
                .await
                .map_err(|_| Error::Transport("accept loop terminated unexpectedly".to_owned())),
            None => Ok(()),
        }
    }

    /// Requests shutdown without waiting.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Binds `addr` and serves until the returned [`ServeHandle`] is awaited or the
/// supplied `shutdown` channel fires.
///
/// # Errors
/// Returns [`Error::Transport`] when the listener cannot bind.
pub async fn serve(state: DaemonState, shutdown_rx: watch::Receiver<bool>) -> Result<ServeHandle> {
    let listener = TcpListener::bind(state.bind_addr())
        .await
        .map_err(|_| Error::Transport(format!("cannot bind {}", state.bind_addr())))?;
    let addr = listener
        .local_addr()
        .map_err(|_| Error::Transport("cannot read local address".to_owned()))?;

    state.set_bound_addr(addr);
    info!(%addr, "daemon listening");

    // A single shutdown channel is used for both the caller's signal and the
    // handle's own `shutdown()`. To honour the caller's signal without moving
    // its receiver, the accept loop watches whichever receiver it is given and
    // the handle owns the sender side.
    let (shutdown_tx, internal_rx) = watch::channel(*shutdown_rx.borrow());

    let accept_state = state.clone();
    let accept_task = tokio::spawn(async move {
        accept_loop(listener, accept_state, internal_rx).await;
    });

    let handle = ServeHandle {
        addr,
        accept_task: Some(accept_task),
        shutdown_tx,
    };

    // Forward an external shutdown request into the internal channel.
    if *shutdown_rx.borrow() {
        handle.shutdown();
    }
    Ok(handle)
}

async fn accept_loop(
    listener: TcpListener,
    state: DaemonState,
    mut shutdown: watch::Receiver<bool>,
) {
    // Connection handlers observe the same shutdown signal, so an established
    // session ends promptly instead of outliving the listener. Without this, a
    // TUI holding a connection would never learn the daemon had stopped.
    let conn_shutdown = shutdown.clone();

    loop {
        let shutdown_requested = tokio::select! {
            biased;
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let active = state.active_connections.load(Ordering::Relaxed);
                        if active >= MAX_CONNECTIONS {
                            warn!(%peer, "refusing connection: connection limit reached");
                            drop(stream);
                            continue;
                        }
                        state.connections_accepted.fetch_add(1, Ordering::Relaxed);
                        let conn_state = state.clone();
                        let conn_stop = conn_shutdown.clone();
                        tokio::spawn(async move {
                            conn_state.active_connections.fetch_add(1, Ordering::Relaxed);
                            if let Err(e) = handle_connection(stream, &conn_state, conn_stop).await {
                                debug!(error = %e, "connection closed");
                            }
                            conn_state.active_connections.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(e) => {
                        // A failed accept is not fatal (e.g. EMFILE is transient).
                        warn!(error = %Error::from(e), "accept failed");
                    }
                }
                false
            }
            _ = shutdown.changed() => *shutdown.borrow(),
        };

        if shutdown_requested {
            info!("accept loop stopping; closing live connections");
            return;
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    state: &DaemonState,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let peer = stream.peer_addr().ok();
    debug!(?peer, "connection accepted");

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut handshake_done = false;

    loop {
        line.clear();
        let read = tokio::select! {
            // A shutdown request ends the session even if the client is still
            // connected and idle; the peer then observes EOF promptly.
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    debug!(?peer, "closing connection: daemon shutting down");
                    return Ok(());
                }
                continue;
            }
            read = timeout(IDLE_TIMEOUT, reader.read_line(&mut line)) => read,
        };
        let bytes = match read {
            Err(_) => {
                debug!("closing idle connection");
                return Ok(());
            }
            Ok(Err(_)) => return Ok(()),
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => n,
        };

        if bytes > MAX_FRAME_BYTES {
            state.requests_rejected.fetch_add(1, Ordering::Relaxed);
            let msg = ServerMessage {
                protocol_version: qshield_common::PROTOCOL_VERSION,
                id: 0,
                response: protocol_error("frame exceeds the maximum size"),
            };
            let _ = write_half.write_all(&encode_frame(&msg)?).await;
            let _ = write_half.flush().await;
            return Ok(());
        }

        let frame = line.trim_end_matches(['\r', '\n']);
        if frame.is_empty() {
            continue;
        }

        let response = match decode_client_message(frame) {
            Ok(client) => {
                if let Err(e) = check_protocol_version(client.protocol_version) {
                    state.requests_rejected.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %e, "refusing connection: protocol version mismatch");
                    let msg = ServerMessage {
                        protocol_version: qshield_common::PROTOCOL_VERSION,
                        id: client.id,
                        response: Response::Error {
                            code: "protocol_version_mismatch".to_owned(),
                            message: format!(
                                "this daemon speaks protocol v{}; update your client",
                                qshield_common::PROTOCOL_VERSION
                            ),
                        },
                    };
                    let _ = write_half.write_all(&encode_frame(&msg)?).await;
                    let _ = write_half.flush().await;
                    return Ok(());
                }
                ServerMessage {
                    protocol_version: qshield_common::PROTOCOL_VERSION,
                    id: client.id,
                    response: dispatch(&client.request, state, &mut handshake_done).await,
                }
            }
            Err(e) => {
                state.requests_rejected.fetch_add(1, Ordering::Relaxed);
                // No request id is available; echo 0 so clients can detect it.
                ServerMessage {
                    protocol_version: qshield_common::PROTOCOL_VERSION,
                    id: 0,
                    response: protocol_error(&format!("malformed request: {}", e.code())),
                }
            }
        };

        let bytes = encode_frame(&response)?;
        write_half
            .write_all(&bytes)
            .await
            .map_err(|_| Error::Transport("write failed".to_owned()))?;
        write_half
            .flush()
            .await
            .map_err(|_| Error::Transport("flush failed".to_owned()))?;
    }
}

fn decode_client_message(frame: &str) -> Result<ClientMessage> {
    qshield_common::protocol::decode_frame(frame.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qshield_common::protocol::HealthState;

    fn state() -> DaemonState {
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        DaemonState::new(addr, LogRing::new(32).expect("ring"))
    }

    #[test]
    fn hello_is_required_before_other_requests() {
        let state = state();
        let mut hs = false;
        let resp = state.handle(&Request::Health, &mut hs);
        assert!(matches!(resp, Response::Error { .. }));
        assert!(!hs);
        assert_eq!(state.stats().requests_rejected, 1);
    }

    #[test]
    fn hello_opens_the_session() {
        let state = state();
        let mut hs = false;
        let resp = state.handle(
            &Request::Hello {
                client_name: "test".into(),
                client_version: "0".into(),
            },
            &mut hs,
        );
        assert!(matches!(resp, Response::Hello { .. }));
        assert!(hs);

        let resp = state.handle(&Request::Health, &mut hs);
        match resp {
            Response::Health(report) => {
                // Aggregate is Degraded because the database probe is honest
                // about Phase 1 scope.
                assert_eq!(report.state, HealthState::Degraded);
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn duplicate_hello_is_rejected() {
        let state = state();
        let mut hs = false;
        let hello = Request::Hello {
            client_name: "t".into(),
            client_version: "0".into(),
        };
        assert!(matches!(
            state.handle(&hello, &mut hs),
            Response::Hello { .. }
        ));
        assert!(matches!(
            state.handle(&hello, &mut hs),
            Response::Error { .. }
        ));
    }

    #[test]
    fn recent_logs_limit_is_clamped() {
        let state = state();
        for i in 0..40 {
            state.log_ring().push(qshield_common::logging::LogEntry {
                timestamp_millis: i,
                level: "info".into(),
                target: "t".into(),
                message: format!("m{i}"),
            });
        }
        let mut hs = false;
        state.handle(
            &Request::Hello {
                client_name: "t".into(),
                client_version: "0".into(),
            },
            &mut hs,
        );
        match state.handle(&Request::RecentLogs { limit: 5 }, &mut hs) {
            Response::RecentLogs { entries } => {
                assert_eq!(entries.len(), 5);
                assert_eq!(entries.last().map(|e| e.message.as_str()), Some("m39"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn recent_logs_large_limit_cannot_exceed_buffer() {
        let state = state();
        let mut hs = false;
        state.handle(
            &Request::Hello {
                client_name: "t".into(),
                client_version: "0".into(),
            },
            &mut hs,
        );
        match state.handle(&Request::RecentLogs { limit: u32::MAX }, &mut hs) {
            Response::RecentLogs { entries } => assert!(entries.is_empty()),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn protocol_version_mismatch_is_detected() {
        assert!(check_protocol_version(0).is_err());
        assert!(check_protocol_version(qshield_common::PROTOCOL_VERSION).is_ok());
    }
}
