// SPDX-License-Identifier: Apache-2.0
//! Background daemon client for the TUI.
//!
//! The render loop must never block, so all network I/O happens on a dedicated
//! thread. The thread owns the connection, polls every [`POLL_INTERVAL`], and
//! publishes an immutable [`Snapshot`] through a mutex.
//!
//! ## Connection lifecycle
//!
//! The thread attempts to connect on start and after every disconnect, with a
//! short backoff. Failure is a normal state, not an error: the UI shows
//! *disconnected* explicitly.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qshield_common::logging::LogEntry;
use qshield_common::protocol::{AlgorithmInfo, HealthReport, Request, Response, StatusReport};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

/// How often the client refreshes daemon data.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// How long to wait between reconnection attempts after a failure.
pub const RECONNECT_DELAY: Duration = Duration::from_millis(750);

/// Per-request timeout inside the poller.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// Whether the TUI currently has a working daemon connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected yet, or reconnecting.
    Disconnected,
    /// Connected and data is flowing.
    Connected,
}

impl ConnectionState {
    /// A short human label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "DISCONNECTED",
            Self::Connected => "CONNECTED",
        }
    }
}

/// Everything the TUI knows about the daemon at a point in time.
///
/// Fields are `Option` on purpose: `None` means "we have never received this
/// datum", which the UI renders as unknown rather than as zero.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Connection state at capture time.
    pub connection: ConnectionState,
    /// Last transport-level error, if any.
    pub last_error: Option<String>,
    /// Daemon address being polled.
    pub addr: String,
    /// Latest health report.
    pub health: Option<HealthReport>,
    /// Latest status report.
    pub status: Option<StatusReport>,
    /// Advertised primitives.
    pub algorithms: Option<Vec<AlgorithmInfo>>,
    /// Recent daemon log records.
    pub logs: Option<Vec<LogEntry>>,
    /// Gateway status (B8).
    pub gateway: Option<qshield_common::protocol::GatewayStatus>,
    /// Agent status (B8).
    pub agents: Option<qshield_common::protocol::AgentStatus>,
    /// Policy status (B8).
    pub policy: Option<qshield_common::protocol::PolicyStatus>,
    /// Audit status (B8).
    pub audit: Option<qshield_common::protocol::AuditStatus>,
    /// Vault status (B8).
    pub vault: Option<qshield_common::protocol::VaultStatus>,
    /// When this snapshot was captured (Unix millis).
    pub captured_at_millis: u64,
}

impl Snapshot {
    /// Creates an empty, disconnected snapshot.
    #[must_use]
    pub fn disconnected(addr: impl Into<String>) -> Self {
        Self {
            connection: ConnectionState::Disconnected,
            last_error: None,
            addr: addr.into(),
            health: None,
            status: None,
            algorithms: None,
            logs: None,
            gateway: None,
            agents: None,
            policy: None,
            audit: None,
            vault: None,
            captured_at_millis: now_millis(),
        }
    }
}

/// Handle to the background poller.
#[derive(Debug)]
pub struct DaemonClientHandle {
    snapshot: Arc<Mutex<Snapshot>>,
    shutdown: watch::Sender<bool>,
    _thread: std::thread::JoinHandle<()>,
}

impl DaemonClientHandle {
    /// Starts polling `addr` in the background.
    #[must_use]
    pub fn spawn(addr: impl Into<String>) -> Self {
        let addr = addr.into();
        let snapshot = Arc::new(Mutex::new(Snapshot::disconnected(addr.clone())));
        let (shutdown, shutdown_rx) = watch::channel(false);

        let thread_snapshot = Arc::clone(&snapshot);
        let thread_addr = addr.clone();
        let thread = std::thread::Builder::new()
            .name("qshield-daemon-poller".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        if let Ok(mut s) = thread_snapshot.lock() {
                            s.last_error = Some(format!("cannot start poller runtime: {e}"));
                        }
                        return;
                    }
                };
                runtime.block_on(poller(thread_addr, thread_snapshot, shutdown_rx));
            })
            .ok();

        Self {
            snapshot,
            shutdown,
            _thread: match thread {
                Some(t) => t,
                None => std::thread::spawn(|| {}),
            },
        }
    }

    /// Returns a copy of the latest snapshot.
    ///
    /// Never blocks for longer than one lock acquisition; if the poller is
    /// mid-update the previous snapshot is returned.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        match self.snapshot.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Signals the poller to stop.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

impl Drop for DaemonClientHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn poller(addr: String, snapshot: Arc<Mutex<Snapshot>>, mut shutdown: watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }

        match Session::connect(&addr).await {
            Ok(mut session) => {
                publish(&snapshot, |s| {
                    s.connection = ConnectionState::Connected;
                    s.last_error = None;
                });
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(POLL_INTERVAL) => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                        }
                    }
                    if let Err(e) = session.refresh(&snapshot).await {
                        publish(&snapshot, |s| {
                            s.connection = ConnectionState::Disconnected;
                            s.last_error = Some(e.to_string());
                        });
                        break;
                    }
                }
            }
            Err(e) => {
                publish(&snapshot, move |s| {
                    s.connection = ConnectionState::Disconnected;
                    s.last_error = Some(e);
                });
            }
        }

        // Brief pause before reconnecting; abort early if asked to stop.
        tokio::select! {
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

fn publish<F: FnOnce(&mut Snapshot)>(snapshot: &Arc<Mutex<Snapshot>>, f: F) {
    if let Ok(mut guard) = snapshot.lock() {
        f(&mut guard);
    }
}

struct Session {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
}

impl Session {
    async fn connect(addr: &str) -> Result<Self, String> {
        let stream = timeout(REQUEST_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| "connect timed out".to_owned())?
            .map_err(|_| "connection refused".to_owned())?;
        let _ = stream.set_nodelay(true);
        let (read_half, write_half) = stream.into_split();
        let mut session = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            next_id: 1,
        };
        let id = session
            .issue(Request::Hello {
                client_name: "qshield-tui".to_owned(),
                client_version: qshield_common::VERSION.to_owned(),
            })
            .await
            .map_err(|e| e.to_string())?;
        match session.await_response(id).await {
            Ok(Response::Hello { .. }) => Ok(session),
            Ok(Response::Error { code, .. }) => Err(format!("daemon refused handshake: {code}")),
            Ok(_) => Err("unexpected handshake response".to_owned()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn refresh(&mut self, snapshot: &Arc<Mutex<Snapshot>>) -> Result<(), ErrorKind> {
        // Send all four requests before reading any response, then collect the
        // replies. Pipelining avoids four round-trips per poll, so the UI stays
        // responsive and disconnect detection is fast.
        let health_id = self.issue(Request::Health).await?;
        let status_id = self.issue(Request::Status).await?;
        let algs_id = self.issue(Request::PqcAlgorithms).await?;
        let logs_id = self.issue(Request::RecentLogs { limit: 200 }).await?;

        let health = match self.await_response(health_id).await? {
            Response::Health(h) => h,
            Response::Error { code, .. } => return Err(ErrorKind(code)),
            _ => return Err(ErrorKind("unexpected response".to_owned())),
        };
        let status = match self.await_response(status_id).await? {
            Response::Status(s) => s,
            Response::Error { code, .. } => return Err(ErrorKind(code)),
            _ => return Err(ErrorKind("unexpected response".to_owned())),
        };
        let algorithms = match self.await_response(algs_id).await? {
            Response::PqcAlgorithms { algorithms } => algorithms,
            Response::Error { code, .. } => return Err(ErrorKind(code)),
            _ => return Err(ErrorKind("unexpected response".to_owned())),
        };
        let logs = match self.await_response(logs_id).await? {
            Response::RecentLogs { entries } => entries,
            Response::Error { code, .. } => return Err(ErrorKind(code)),
            _ => return Err(ErrorKind("unexpected response".to_owned())),
        };

        // ---- B8: feature status endpoints ----
        // Each is optional: an older daemon returns an error for an unknown
        // request type, which must degrade one page, not the connection.
        let gateway = self.try_feature(Request::GatewayStatus).await;
        let agents = self.try_feature(Request::AgentStatus).await;
        let policy = self.try_feature(Request::PolicyStatus).await;
        let audit = self.try_feature(Request::AuditStatus).await;
        let vault = self.try_feature(Request::VaultStatus).await;

        publish(snapshot, move |s| {
            s.connection = ConnectionState::Connected;
            s.last_error = None;
            s.health = Some(health);
            s.status = Some(status);
            s.algorithms = Some(algorithms);
            s.logs = Some(logs);
            if let Some(Response::GatewayStatus(g)) = gateway {
                s.gateway = Some(g);
            }
            if let Some(Response::AgentStatus(a)) = agents {
                s.agents = Some(a);
            }
            if let Some(Response::PolicyStatus(p)) = policy {
                s.policy = Some(p);
            }
            if let Some(Response::AuditStatus(a)) = audit {
                s.audit = Some(a);
            }
            if let Some(Response::VaultStatus(v)) = vault {
                s.vault = Some(v);
            }
            s.captured_at_millis = now_millis();
        });
        Ok(())
    }

    /// Issues an optional request, returning `None` on any error.
    async fn try_feature(&mut self, request: Request) -> Option<Response> {
        let id = self.issue(request).await.ok()?;
        self.await_response(id).await.ok()
    }

    /// Writes a request without waiting for its response; returns the id.
    async fn issue(&mut self, request: Request) -> Result<u64, ErrorKind> {
        let id = self.next_id;
        self.next_id += 1;
        let message = qshield_common::protocol::ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id,
            request,
        };
        let frame = qshield_common::protocol::encode_frame(&message)
            .map_err(|e| ErrorKind(e.code().to_owned()))?;
        self.writer
            .write_all(&frame)
            .await
            .map_err(|_| ErrorKind("write failed".to_owned()))?;
        self.writer
            .flush()
            .await
            .map_err(|_| ErrorKind("flush failed".to_owned()))?;
        Ok(id)
    }

    /// Reads one response, checking that it answers `expected_id`.
    async fn await_response(&mut self, expected_id: u64) -> Result<Response, ErrorKind> {
        let mut line = String::new();
        let read = timeout(REQUEST_TIMEOUT, self.reader.read_line(&mut line))
            .await
            .map_err(|_| ErrorKind("timeout".to_owned()))?
            .map_err(|_| ErrorKind("read failed".to_owned()))?;
        if read == 0 {
            return Err(ErrorKind("daemon closed the connection".to_owned()));
        }
        let message: qshield_common::protocol::ServerMessage =
            qshield_common::protocol::decode_frame(line.trim_end().as_bytes())
                .map_err(|e| ErrorKind(e.code().to_owned()))?;
        if message.id != expected_id {
            return Err(ErrorKind("response id mismatch".to_owned()));
        }
        Ok(message.response)
    }
}

/// A short transport error label. Never carries payload data.
#[derive(Debug, Clone)]
pub struct ErrorKind(String);

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[must_use]
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnected_snapshot_has_no_data() {
        let s = Snapshot::disconnected("127.0.0.1:1");
        assert_eq!(s.connection, ConnectionState::Disconnected);
        assert!(s.health.is_none());
        assert!(s.status.is_none());
        assert!(s.algorithms.is_none());
        assert!(s.logs.is_none());
    }

    #[test]
    fn handle_starts_and_stops_cleanly() {
        let handle = DaemonClientHandle::spawn("127.0.0.1:1");
        let snap = handle.snapshot();
        assert_eq!(snap.connection, ConnectionState::Disconnected);
        handle.shutdown();
    }
}
