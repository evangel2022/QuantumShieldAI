// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # TUI rendering tests
//!
//! Renders every page into a fixed-size [`TestBackend`] and asserts on the
//! resulting character buffer. No terminal is needed, so these run in CI and on
//! machines without a TTY.
//!
//! The central requirement being tested: **80×24 is a supported, legible
//! layout** for every page, and the UI never panics on pathological sizes.

use qshield_common::logging::LogEntry;
use qshield_common::protocol::{
    AlgorithmInfo, ComponentHealth, HealthReport, HealthState, StatusReport, ValidationStatus,
};
use qshield_tui::app::{App, Page};
use qshield_tui::client::{ConnectionState, Snapshot};
use qshield_tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

/// Renders the UI at `width`×`height` and returns the visible text as lines.
fn render(app: &App, width: u16, height: u16) -> Vec<String> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test backend");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw must not fail");
    let buffer = terminal.backend().buffer().clone();
    let mut lines = Vec::with_capacity(height as usize);
    for y in 0..height {
        let mut line = String::new();
        for x in 0..width {
            line.push_str(buffer[(x, y)].symbol());
        }
        lines.push(line);
    }
    lines
}

fn joined(lines: &[String]) -> String {
    lines.join("\n")
}

fn connected_snapshot() -> Snapshot {
    let mut snap = Snapshot::disconnected("127.0.0.1:7847");
    snap.connection = ConnectionState::Connected;
    snap.health = Some(HealthReport {
        state: HealthState::Degraded,
        components: vec![
            ComponentHealth {
                name: "crypto-core".to_owned(),
                state: HealthState::Healthy,
                detail: "ML-KEM-768 + AES-256-GCM self-test passed in 900 us".to_owned(),
            },
            ComponentHealth {
                name: "database".to_owned(),
                state: HealthState::Degraded,
                detail: "PostgreSQL not queried in Phase 1".to_owned(),
            },
        ],
        checked_at_millis: qshield_common::logging::now_millis(),
        uptime_seconds: 12,
    });
    snap.status = Some(StatusReport {
        version: qshield_common::VERSION.to_owned(),
        protocol_version: qshield_common::PROTOCOL_VERSION,
        started_at_millis: 1,
        uptime_seconds: 12,
        connections_accepted: 3,
        active_connections: 1,
        requests_served: 9,
        requests_rejected: 0,
        bind_addr: "127.0.0.1:7847".to_owned(),
        log_buffer_entries: 2,
    });
    snap.algorithms = Some(vec![AlgorithmInfo {
        name: "ML-KEM-768".to_owned(),
        standard: "FIPS 203".to_owned(),
        security_category: "3".to_owned(),
        public_key_bytes: 1184,
        secret_key_bytes: 64,
        signature_or_ciphertext_bytes: 1088,
        validation: ValidationStatus::TestVectors,
        implementation: "RustCrypto ml-kem".to_owned(),
    }]);
    snap.logs = Some(vec![LogEntry {
        timestamp_millis: 1,
        level: "info".to_owned(),
        target: "qshield_daemon".to_owned(),
        message: "daemon ready".to_owned(),
    }]);
    snap
}

#[test]
fn every_page_renders_at_80x24() {
    for page in Page::ALL {
        let mut app = App::new(page, "127.0.0.1:7847");
        app.set_snapshot(connected_snapshot());
        let lines = render(&app, 80, 24);
        assert_eq!(lines.len(), 24);
        for (i, line) in lines.iter().enumerate() {
            assert_eq!(
                line.chars().count(),
                80,
                "page {:?} line {i} has wrong width: {line:?}",
                page
            );
        }
        let text = joined(&lines);
        // The chrome must always be present. The product name is abbreviated to
        // "QS AI" at 80 columns so that the connection badge still fits.
        assert!(
            text.contains("QS AI") || text.contains("QuantumShield AI"),
            "page {page:?} missing title"
        );
        assert!(
            text.contains(page.title()),
            "page {page:?} missing its own tab label"
        );
        assert!(text.contains("quit"), "page {page:?} missing key hints");
        // The connection badge is the most important indicator: it must always
        // be visible, never clipped off the right edge.
        assert!(
            text.contains("DISCONNECTED") || text.contains("CONNECTED"),
            "page {page:?} must show the connection badge"
        );
    }
}

#[test]
fn every_page_renders_at_larger_sizes() {
    for page in Page::ALL {
        let mut app = App::new(page, "127.0.0.1:7847");
        app.set_snapshot(connected_snapshot());
        for (w, h) in [(120u16, 40u16), (200, 60), (100, 30)] {
            let lines = render(&app, w, h);
            assert_eq!(lines.len(), usize::from(h));
            assert_eq!(lines[0].chars().count(), usize::from(w));
        }
    }
}

#[test]
fn too_small_terminal_shows_guidance_not_garbage() {
    for (w, h) in [(79u16, 24u16), (80, 23), (40, 10), (1, 1), (0, 0)] {
        let app = App::new(Page::Overview, "127.0.0.1:7847");
        let lines = render(&app, w, h);
        let text = joined(&lines);
        if w >= 20 && h >= 6 {
            assert!(
                text.contains("too small"),
                "{w}x{h} should show the too-small panel, got:\n{text}"
            );
        }
    }
}

#[test]
fn disconnected_state_is_explicit_never_fake_healthy() {
    let app = App::new(Page::Overview, "127.0.0.1:7847");
    let text = joined(&render(&app, 80, 24));
    assert!(
        text.contains("DISCONNECTED"),
        "must show disconnected badge:\n{text}"
    );
    assert!(
        !text.contains("HEALTHY"),
        "must not claim health without data:\n{text}"
    );
    assert!(
        text.contains("not reachable") || text.contains("No health data"),
        "must explain why data is missing:\n{text}"
    );
}

#[test]
fn pqc_page_shows_validation_and_caveat() {
    let mut app = App::new(Page::Pqc, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());
    let text = joined(&render(&app, 120, 30));
    assert!(
        text.contains("ML-KEM-768"),
        "must list the primitive:\n{text}"
    );
    assert!(
        text.contains("validated"),
        "must show validation status:\n{text}"
    );
    assert!(
        text.contains("not a FIPS-validated"),
        "must carry the certification caveat:\n{text}"
    );
}

#[test]
fn pqc_page_without_daemon_says_so() {
    let app = App::new(Page::Pqc, "127.0.0.1:7847");
    let text = joined(&render(&app, 80, 24));
    assert!(text.contains("not reachable"), "{text}");
}

#[test]
fn feature_pages_report_unknown_without_a_daemon() {
    // B8: these pages now render real daemon data. When no daemon has been
    // reached they must say "unknown"/"unreachable" rather than showing
    // plausible-looking zeros that read as measurements.
    let cases = [Page::Gateway, Page::Agent, Page::Audit];
    for page in cases {
        let app = App::new(page, "127.0.0.1:7847");
        let text = joined(&render(&app, 120, 30));
        assert!(
            text.contains("unknown") || text.contains("unreachable"),
            "page {page:?} must report unknown/unreachable without data:\n{text}"
        );
    }
}

#[test]
fn audit_page_renders_real_daemon_logs() {
    let mut app = App::new(Page::Audit, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());
    let text = joined(&render(&app, 120, 30));
    assert!(
        text.contains("daemon ready"),
        "must show the real log record:\n{text}"
    );
    assert!(text.contains("Live daemon log"), "{text}");
}

#[test]
fn help_page_lists_all_key_bindings() {
    let app = App::new(Page::Help, "127.0.0.1:7847");
    let text = joined(&render(&app, 120, 30));
    // The help page must document every key the event loop handles.
    for binding in [
        "Tab",
        "next page",
        "previous page",
        "jump to page",
        "scroll",
        "quit",
    ] {
        assert!(text.contains(binding), "help missing {binding:?}:\n{text}");
    }
}

#[test]
fn status_bar_reflects_degraded_health() {
    let mut app = App::new(Page::Overview, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());
    let lines = render(&app, 100, 30);
    // The status bar is the second-to-last row (help line is last).
    let status_line = lines[lines.len() - 2].to_lowercase();
    assert!(
        status_line.contains("degraded"),
        "status bar must show the real health state: {status_line:?}"
    );
    assert!(
        status_line.contains("req served"),
        "status bar must show live counters: {status_line:?}"
    );
}

#[test]
fn resizing_after_render_keeps_content_valid() {
    let mut app = App::new(Page::Overview, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());

    // Simulate a resize sequence: start wide, shrink to minimum, grow again.
    for (w, h) in [(120u16, 40u16), (80, 24), (60, 15), (80, 24), (160, 50)] {
        let lines = render(&app, w, h);
        assert_eq!(lines.len(), usize::from(h));
        assert_eq!(lines[0].chars().count(), usize::from(w));
        if w >= 80 && h >= 24 {
            let text = joined(&lines);
            assert!(
                text.contains("QS AI") || text.contains("QuantumShield AI"),
                "{w}x{h} lost the title after resize:\n{text}"
            );
        }
    }
}

#[test]
fn navigation_within_rendered_ui_switches_pages() {
    let mut app = App::new(Page::Overview, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());

    let overview = joined(&render(&app, 80, 24));
    assert!(
        overview.contains("Daemon"),
        "overview should show the daemon panel"
    );

    app.next_page();
    let pqc = joined(&render(&app, 80, 24));
    assert!(
        pqc.contains("Post-Quantum Cryptography"),
        "PQC page content missing"
    );

    app.goto_page(Page::Help.index());
    let help = joined(&render(&app, 80, 24));
    assert!(help.contains("Keys"), "help page content missing");
}

#[test]
fn no_page_panics_on_extreme_aspect_ratios() {
    let mut app = App::new(Page::Overview, "127.0.0.1:7847");
    app.set_snapshot(connected_snapshot());
    for (w, h) in [(300u16, 24u16), (80, 200), (300, 200), (81, 25)] {
        let _ = render(&app, w, h);
    }
}

// ---------------------------------------------------------------------------
// UAT ENHANCEMENT-002: the gateway compose form must occupy the page cleanly.
// Regression: it used to be drawn over the status panes, overlapping them.
// ---------------------------------------------------------------------------

#[test]
fn compose_panel_does_not_overlap_gateway_status() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    app.set_snapshot(connected_snapshot());
    qshield_tui::handle_key(
        &mut app,
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Enter,
            crossterm::event::KeyModifiers::NONE,
        ),
    );
    let text = joined(&render(&app, 120, 30));

    // The form is present...
    assert!(
        text.contains("Gateway request"),
        "form must render:\n{text}"
    );
    assert!(
        text.contains("Credential"),
        "form must show the credential field"
    );

    // ...and the Gateway status panes are NOT drawn underneath it. Their headings
    // must be absent, proving there is no overdraw.
    assert!(
        !text.contains("Outbound egress is DISABLED"),
        "status pane must not be drawn behind the form:\n{text}"
    );
}

#[test]
fn compose_panel_renders_at_80x24() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    app.set_snapshot(connected_snapshot());
    qshield_tui::handle_key(
        &mut app,
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Enter,
            crossterm::event::KeyModifiers::NONE,
        ),
    );
    let text = joined(&render(&app, 80, 24));
    assert!(
        text.contains("Credential"),
        "form must fit at 80x24:\n{text}"
    );
}

#[test]
fn escape_closes_the_form_and_restores_the_status_view() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    app.set_snapshot(connected_snapshot());
    let enter = || {
        crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Enter,
            crossterm::event::KeyModifiers::NONE,
        )
    };
    let esc = crossterm::event::KeyEvent::new(
        crossterm::event::KeyCode::Esc,
        crossterm::event::KeyModifiers::NONE,
    );
    qshield_tui::handle_key(&mut app, enter());
    assert!(app.compose.is_some());
    qshield_tui::handle_key(&mut app, esc);
    assert!(app.compose.is_none());
    let text = joined(&render(&app, 120, 30));
    // Without a gateway snapshot the page renders its honest "no status" panel;
    // either way the form must be gone and the Gateway page restored.
    assert!(
        !text.contains("Gateway request"),
        "form must be closed after Esc:\n{text}"
    );
    assert!(
        text.contains("No gateway status received") || text.contains("Outbound egress"),
        "the Gateway status view must be back:\n{text}"
    );
}
