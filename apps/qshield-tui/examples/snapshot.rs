// SPDX-License-Identifier: Apache-2.0
//! Renders the TUI to a text snapshot file for visual review.
//!
//! Not part of the product: this exists so the acceptance report can include
//! what the UI actually looks like, produced by the same code path the tests
//! exercise.
//!
//! Usage:
//!   cargo run -p qshield-tui --example snapshot -- <output-dir> [width] [height]

// Development tooling: unwrapping here is how a rendering failure is surfaced.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_common::logging::LogEntry;
use qshield_common::protocol::{ComponentHealth, HealthReport, HealthState, StatusReport};
use qshield_tui::app::{App, Page};
use qshield_tui::client::{ConnectionState, Snapshot};
use qshield_tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn connected_snapshot() -> Snapshot {
    let mut snap = Snapshot::disconnected("127.0.0.1:7847");
    snap.connection = ConnectionState::Connected;
    snap.health = Some(HealthReport {
        state: HealthState::Degraded,
        components: vec![
            ComponentHealth {
                name: "crypto-core".to_owned(),
                state: HealthState::Healthy,
                detail: "ML-KEM-768 + AES-256-GCM self-test OK (713 us)".to_owned(),
            },
            ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Degraded,
                detail: "PostgreSQL not queried in Phase 1 (Phase 2 deliverable)".to_owned(),
            },
            ComponentHealth {
                name: "logging".to_owned(),
                state: HealthState::Healthy,
                detail: "8/2000 records buffered, secrets redacted".to_owned(),
            },
            ComponentHealth {
                name: "protocol".to_owned(),
                state: HealthState::Healthy,
                detail: "v1 listening, 1 active connection(s), 2 served, 0 rejected".to_owned(),
            },
        ],
        checked_at_millis: qshield_common::logging::now_millis(),
        uptime_seconds: 42,
    });
    snap.status = Some(StatusReport {
        version: qshield_common::VERSION.to_owned(),
        protocol_version: qshield_common::PROTOCOL_VERSION,
        started_at_millis: 1,
        uptime_seconds: 42,
        connections_accepted: 3,
        active_connections: 1,
        requests_served: 9,
        requests_rejected: 0,
        bind_addr: "127.0.0.1:7847".to_owned(),
        log_buffer_entries: 8,
    });
    let inventory = qshield_crypto_core::inventory::inventory();
    snap.algorithms = Some(inventory);
    snap.logs = Some(vec![
        LogEntry {
            timestamp_millis: 1,
            level: "info".to_owned(),
            target: "qshield_daemon".to_owned(),
            message: "QuantumShield AI daemon starting version=\"0.1.0-alpha.1\"".to_owned(),
        },
        LogEntry {
            timestamp_millis: 2,
            level: "info".to_owned(),
            target: "qshield_daemon".to_owned(),
            message: "component health component=crypto-core state=\"healthy\"".to_owned(),
        },
        LogEntry {
            timestamp_millis: 3,
            level: "info".to_owned(),
            target: "qshield_daemon::server".to_owned(),
            message: "daemon listening addr=127.0.0.1:7847".to_owned(),
        },
    ]);
    snap
}

fn render_page(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal.draw(|f| ui::draw(f, app)).expect("draw");
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out_dir = args.first().cloned().unwrap_or_else(|| {
        eprintln!("usage: snapshot <output-dir> [width] [height]");
        std::process::exit(2);
    });
    let width: u16 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(80);
    let height: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(24);
    std::fs::create_dir_all(&out_dir).expect("create output dir");

    for page in Page::ALL {
        let mut app = App::new(page, "127.0.0.1:7847");
        app.set_snapshot(connected_snapshot());
        let text = render_page(&app, width, height);
        let header = format!("# {} - {}x{} (connected)\n", page.title(), width, height);
        let path = std::path::Path::new(&out_dir).join(format!(
            "{:02}-{}.txt",
            page.index() + 1,
            page.title().to_lowercase()
        ));
        std::fs::write(&path, format!("{header}{text}")).expect("write snapshot");
        println!("wrote {}", path.display());
    }

    // Also capture the disconnected state and the too-small panel: both are
    // states the acceptance criteria call out explicitly.
    let app = App::new(Page::Overview, "127.0.0.1:7847");
    let text = render_page(&app, width, height);
    let path = std::path::Path::new(&out_dir).join("07-overview-disconnected.txt");
    std::fs::write(
        &path,
        format!("# Overview - {width}x{height} (disconnected)\n{text}"),
    )
    .expect("write");
    println!("wrote {}", path.display());

    let app = App::new(Page::Overview, "127.0.0.1:7847");
    let text = render_page(&app, 60, 16);
    let path = std::path::Path::new(&out_dir).join("08-too-small-60x16.txt");
    std::fs::write(&path, format!("# Too-small panel - 60x16\n{text}")).expect("write");
    println!("wrote {}", path.display());
}
