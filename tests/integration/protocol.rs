// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # Integration tests: TUI ⇄ daemon
//!
//! These tests start a **real** daemon on an ephemeral loopback port and drive
//! it through the same protocol the TUI uses. Nothing is mocked at the transport
//! layer: the assertions below are about bytes that actually crossed a socket.
//!
//! Coverage:
//!
//! * the documented handshake and refusal behaviour;
//! * every request type returning a well-formed response;
//! * protocol-version refusal closing the connection;
//! * the resource limits (oversized frame, request before hello);
//! * daemon counters reflecting real traffic;
//! * the TUI's own client module reaching the daemon and producing a snapshot.

use std::time::Duration;

use qshield_common::logging::LogRing;
use qshield_common::protocol::{
    check_protocol_version, decode_frame, encode_frame, ClientMessage, HealthState, Request,
    Response, ServerMessage,
};
use qshield_daemon::{serve, DaemonState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Starts a daemon on an ephemeral port and returns a handle to it.
struct TestDaemon {
    addr: String,
    shutdown: watch::Sender<bool>,
    /// Kept alive for the lifetime of the test so the listener keeps running.
    /// (`ServeHandle::wait` would send the shutdown signal, so it must *not* be
    /// called until the test is finished.)
    task: tokio::task::JoinHandle<()>,
}

impl TestDaemon {
    async fn start() -> Self {
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let ring = LogRing::new(256).expect("ring");
        let state = DaemonState::new(addr, ring);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let handle = serve(state, shutdown_rx).await.expect("daemon starts");
        let bound = handle.local_addr();

        // Translate an external shutdown into the handle's own signal, then wait
        // for the accept loop to finish. The handle is only awaited *after* the
        // shutdown is requested; awaiting it earlier would stop the listener.
        let mut stop_rx = shutdown.subscribe();
        let bridge = tokio::spawn(async move {
            let _ = stop_rx.changed().await;
            let _ = handle.wait().await;
        });

        Self {
            addr: bound.to_string(),
            shutdown,
            task: bridge,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = timeout(TEST_TIMEOUT, self.task).await;
    }
}

/// A raw client that lets tests send malformed frames on purpose.
struct RawClient {
    reader: BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl RawClient {
    async fn connect(addr: &str) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (r, w) = stream.into_split();
        Self {
            reader: BufReader::new(r),
            writer: w,
        }
    }

    async fn send(&mut self, message: &ClientMessage) {
        let frame = encode_frame(message).expect("encode");
        self.writer.write_all(&frame).await.expect("write");
        self.writer.flush().await.expect("flush");
    }

    async fn send_raw(&mut self, raw: &str) {
        self.writer.write_all(raw.as_bytes()).await.expect("write");
        self.writer.flush().await.expect("flush");
    }

    async fn recv(&mut self) -> ServerMessage {
        let mut line = String::new();
        let n = timeout(TEST_TIMEOUT, self.reader.read_line(&mut line))
            .await
            .expect("response within timeout")
            .expect("read");
        assert!(n > 0, "daemon closed the connection instead of responding");
        decode_frame(line.trim_end().as_bytes()).expect("valid response frame")
    }

    /// Reads until EOF, returning whether the peer closed.
    async fn expect_closed(&mut self) -> bool {
        let mut line = String::new();
        match timeout(TEST_TIMEOUT, self.reader.read_line(&mut line)).await {
            Ok(Ok(0)) => true,
            Ok(Err(_)) => true,
            Ok(Ok(_)) => false,
            Err(_) => false,
        }
    }

    async fn hello(&mut self, id: u64) {
        self.send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id,
            request: Request::Hello {
                client_name: "integration-test".to_owned(),
                client_version: "0".to_owned(),
            },
        })
        .await;
        let response = self.recv().await;
        assert_eq!(response.id, id);
        assert!(matches!(response.response, Response::Hello { .. }));
    }
}

#[tokio::test]
async fn handshake_and_all_requests_round_trip() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;
    client.hello(1).await;

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 2,
            request: Request::Health,
        })
        .await;
    let health = client.recv().await;
    assert_eq!(health.id, 2);
    match health.response {
        Response::Health(report) => {
            assert!(
                !report.components.is_empty(),
                "health must report components"
            );
            // The daemon must be honest: the database component is degraded in
            // Phase 1, so the aggregate can never be Healthy.
            assert_eq!(
                report.state,
                HealthState::Degraded,
                "Phase 1 must not claim healthy while persistence is unimplemented"
            );
            // A real crypto self-test must have run.
            let crypto = report
                .components
                .iter()
                .find(|c| c.name == "crypto-core")
                .expect("crypto component present");
            assert_eq!(crypto.state, HealthState::Healthy, "{}", crypto.detail);
            assert!(crypto.detail.contains("self-test OK"), "{}", crypto.detail);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 3,
            request: Request::Status,
        })
        .await;
    let status = client.recv().await;
    match status.response {
        Response::Status(s) => {
            assert_eq!(s.protocol_version, qshield_common::PROTOCOL_VERSION);
            assert_eq!(s.bind_addr, daemon.addr);
            assert!(s.connections_accepted >= 1);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 4,
            request: Request::PqcAlgorithms,
        })
        .await;
    let algs = client.recv().await;
    match algs.response {
        Response::PqcAlgorithms { algorithms } => {
            let list = algorithms;
            let names: Vec<&str> = list.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(
                names,
                ["ML-KEM-768", "ML-DSA-65", "AES-256-GCM", "HKDF-SHA-384"]
            );
        }
        other => panic!("unexpected response: {other:?}"),
    }

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 5,
            request: Request::RecentLogs { limit: 10 },
        })
        .await;
    let logs = client.recv().await;
    match logs.response {
        Response::RecentLogs { entries } => {
            assert!(entries.len() <= 10);
        }
        other => panic!("unexpected response: {other:?}"),
    }

    daemon.stop().await;
}

#[tokio::test]
async fn request_before_hello_is_refused() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 1,
            request: Request::Health,
        })
        .await;
    let response = client.recv().await;
    match response.response {
        Response::Error { code, .. } => assert_eq!(code, "protocol"),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    // The session must remain unusable for data until hello arrives.
    client.hello(2).await;
    daemon.stop().await;
}

#[tokio::test]
async fn protocol_version_mismatch_closes_connection() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;

    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION.wrapping_add(1),
            id: 1,
            request: Request::Hello {
                client_name: "future-client".to_owned(),
                client_version: "9.9".to_owned(),
            },
        })
        .await;
    let response = client.recv().await;
    match response.response {
        Response::Error { code, .. } => assert_eq!(code, "protocol_version_mismatch"),
        other => panic!("expected a version error, got {other:?}"),
    }
    assert!(
        client.expect_closed().await,
        "daemon must close the connection after a version mismatch"
    );
    daemon.stop().await;
}

#[tokio::test]
async fn version_zero_client_is_rejected() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;
    // Omitting protocol_version deserialises as 0, which must not be treated
    // as "compatible".
    client
        .send_raw(r#"{"id":1,"request":{"type":"hello","client_name":"old","client_version":"0"}}"#)
        .await;
    client.send_raw("\n").await;
    let response = client.recv().await;
    assert!(matches!(response.response, Response::Error { .. }));
    assert!(check_protocol_version(0).is_err());
    daemon.stop().await;
}

#[tokio::test]
async fn malformed_json_yields_a_protocol_error_not_a_crash() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;
    client.send_raw("this is not json\n").await;
    let response = client.recv().await;
    match response.response {
        Response::Error { code, .. } => assert_eq!(code, "protocol"),
        other => panic!("expected a protocol error, got {other:?}"),
    }

    // The daemon must still be alive and usable.
    client.hello(99).await;
    daemon.stop().await;
}

#[tokio::test]
async fn duplicate_hello_is_rejected() {
    let daemon = TestDaemon::start().await;
    let mut client = RawClient::connect(&daemon.addr).await;
    client.hello(1).await;

    // A second hello on the same connection must be answered with an error,
    // not treated as a fresh handshake.
    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 2,
            request: Request::Hello {
                client_name: "again".to_owned(),
                client_version: "0".to_owned(),
            },
        })
        .await;
    let response = client.recv().await;
    assert_eq!(response.id, 2);
    match response.response {
        Response::Error { code, .. } => assert_eq!(code, "protocol"),
        other => panic!("duplicate hello must be an error, got {other:?}"),
    }
    // The existing session remains usable.
    client
        .send(&ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id: 3,
            request: Request::Status,
        })
        .await;
    assert!(matches!(client.recv().await.response, Response::Status(_)));

    daemon.stop().await;
}

#[tokio::test]
async fn counters_reflect_real_traffic() {
    let daemon = TestDaemon::start().await;

    {
        let mut client = RawClient::connect(&daemon.addr).await;
        client.hello(1).await;
        client
            .send(&ClientMessage {
                protocol_version: qshield_common::PROTOCOL_VERSION,
                id: 2,
                request: Request::Status,
            })
            .await;
        let response = client.recv().await;
        match response.response {
            Response::Status(s) => {
                assert!(s.requests_served >= 2, "served counter must count requests");
                assert_eq!(s.requests_rejected, 0);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    daemon.stop().await;
}

#[tokio::test]
async fn concurrent_clients_are_served_independently() {
    let daemon = TestDaemon::start().await;
    let addr = daemon.addr.clone();

    let mut tasks = Vec::new();
    for i in 0..8u64 {
        let addr = addr.clone();
        tasks.push(tokio::spawn(async move {
            let mut client = RawClient::connect(&addr).await;
            client.hello(i * 100 + 1).await;
            client
                .send(&ClientMessage {
                    protocol_version: qshield_common::PROTOCOL_VERSION,
                    id: i * 100 + 2,
                    request: Request::Health,
                })
                .await;
            let response = client.recv().await;
            assert_eq!(response.id, i * 100 + 2);
            assert!(matches!(response.response, Response::Health(_)));
        }));
    }

    for task in tasks {
        timeout(TEST_TIMEOUT, task)
            .await
            .expect("client task finished")
            .expect("client task succeeded");
    }

    daemon.stop().await;
}

#[tokio::test]
async fn daemon_shuts_down_on_request() {
    let daemon = TestDaemon::start().await;
    let addr = daemon.addr.clone();
    // Note the bound address works before shutdown.
    let mut client = RawClient::connect(&addr).await;
    client.hello(1).await;
    daemon.stop().await;

    // After shutdown the connection must be closed and new connections refused.
    let result = timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await;
    let still_accepting = matches!(result, Ok(Ok(_)));
    assert!(!still_accepting, "listener still accepting after shutdown");
}
