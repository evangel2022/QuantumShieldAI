// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # TUI ⇄ daemon end-to-end test
//!
//! This is the test the Phase 1 acceptance criteria call "TUI 到 Daemon 通信测试".
//! It does not mock: it starts a real daemon on an ephemeral port, runs the TUI's
//! own background client against it, waits for a snapshot to arrive over the
//! socket, and then renders that snapshot to a `TestBackend`. The text asserted
//! on has therefore travelled: daemon state → wire protocol → TUI client →
//! TUI state → ratatui buffer.

use std::time::{Duration, Instant};

use qshield_common::logging::LogRing;
use qshield_daemon::{serve, DaemonState};
use qshield_tui::app::{App, Page};
use qshield_tui::client::{ConnectionState, DaemonClientHandle};
use qshield_tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tokio::sync::watch;

const WAIT: Duration = Duration::from_secs(15);

fn render_text(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal.draw(|f| ui::draw(f, app)).expect("draw");
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..32u16 {
        for x in 0..120u16 {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tui_receives_live_daemon_state_and_renders_it() {
    // Real daemon on an ephemeral loopback port.
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let ring = LogRing::new(128).expect("ring");
    let state = DaemonState::new(addr, ring);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = serve(state, shutdown_rx).await.expect("daemon starts");
    let bound = handle.local_addr().to_string();
    // Keep the listener alive: `handle.wait()` must only be called once the
    // test asks for shutdown, because awaiting it signals shutdown immediately.
    let mut stop_rx = shutdown_tx.subscribe();
    let daemon_task = tokio::spawn(async move {
        let _ = stop_rx.changed().await;
        let _ = handle.wait().await;
    });

    // TUI background client, exactly as the binary uses it.
    let client = DaemonClientHandle::spawn(bound.clone());

    // Wait for the first fully populated snapshot.
    let deadline = Instant::now() + WAIT;
    let snapshot = loop {
        let snap = client.snapshot();
        if snap.connection == ConnectionState::Connected
            && snap.health.is_some()
            && snap.status.is_some()
            && snap.algorithms.is_some()
        {
            break snap;
        }
        assert!(
            Instant::now() < deadline,
            "TUI never received a snapshot: {snap:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // The data must be real: the daemon's own address and version.
    assert_eq!(snapshot.addr, bound);
    let status = snapshot.status.as_ref().expect("status");
    assert_eq!(status.bind_addr, bound);
    assert_eq!(status.version, qshield_common::VERSION);
    assert_eq!(status.protocol_version, qshield_common::PROTOCOL_VERSION);

    let algorithms = snapshot.algorithms.as_ref().expect("algorithms");
    assert!(
        algorithms.iter().any(|a| a.name == "ML-KEM-768"),
        "daemon inventory must include ML-KEM-768"
    );

    // Now feed it to the UI and assert on pixels-as-text.
    let mut app = App::new(Page::Overview, bound.clone());
    app.set_snapshot(snapshot.clone());
    let text = render_text(&app);
    assert!(
        text.contains("CONNECTED"),
        "header must show the live connection:\n{text}"
    );
    assert!(
        text.contains("ML-KEM-768 + AES-256-GCM self-test"),
        "overview must show the daemon's real crypto self-test:\n{text}"
    );
    assert!(!text.contains("DISCONNECTED"), "{text}");

    // PQC page renders the live inventory.
    app.goto_page(Page::Pqc.index());
    let pqc_text = render_text(&app);
    assert!(pqc_text.contains("ML-KEM-768"), "{pqc_text}");
    assert!(pqc_text.contains("FIPS 203"), "{pqc_text}");

    // Audit page renders the daemon's real log records.
    app.goto_page(Page::Audit.index());
    let audit_text = render_text(&app);
    assert!(audit_text.contains("Live daemon log"), "{audit_text}");

    client.shutdown();
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), daemon_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tui_reports_disconnection_when_daemon_stops() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
    let ring = LogRing::new(64).expect("ring");
    let state = DaemonState::new(addr, ring);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = serve(state, shutdown_rx).await.expect("daemon starts");
    let bound = handle.local_addr().to_string();
    // Keep the listener alive: `handle.wait()` must only be called once the
    // test asks for shutdown, because awaiting it signals shutdown immediately.
    let mut stop_rx = shutdown_tx.subscribe();
    let daemon_task = tokio::spawn(async move {
        let _ = stop_rx.changed().await;
        let _ = handle.wait().await;
    });

    let client = DaemonClientHandle::spawn(bound.clone());

    let deadline = Instant::now() + WAIT;
    while client.snapshot().connection != ConnectionState::Connected {
        assert!(Instant::now() < deadline, "TUI never connected");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Stop the daemon; the client must report the loss.
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), daemon_task).await;

    let deadline = Instant::now() + WAIT;
    while client.snapshot().connection == ConnectionState::Connected {
        assert!(
            Instant::now() < deadline,
            "TUI never noticed the daemon stopped"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let mut app = App::new(Page::Overview, bound);
    app.set_snapshot(client.snapshot());
    let text = render_text(&app);
    assert!(text.contains("DISCONNECTED"), "{text}");

    client.shutdown();
}
