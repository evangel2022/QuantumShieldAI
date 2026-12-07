// SPDX-License-Identifier: Apache-2.0
//! Page renderers.
//!
//! Each function draws one page into the body rectangle. Rendering is pure: it
//! reads [`App`] state and writes to the ratatui buffer, so pages can be tested
//! against a `TestBackend` without a terminal.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use qshield_common::protocol::{HealthState, ValidationStatus};
use qshield_terminal_ui::layout::{body_split, body_three_pane, body_two_pane};
use qshield_terminal_ui::widgets::{
    humanize_uptime, tone_badge, truncate, KeyValueList, Tone, Unavailable,
};

use crate::app::App;

/// Draws the page selected in `app`.
pub fn draw(frame: &mut Frame<'_>, app: &App, body: Rect) {
    match app.page {
        crate::app::Page::Overview => overview(frame, app, body),
        crate::app::Page::Pqc => pqc(frame, app, body),
        crate::app::Page::Gateway => gateway(frame, app, body),
        crate::app::Page::Agent => agent(frame, app, body),
        crate::app::Page::Audit => audit(frame, app, body),
        crate::app::Page::Help => help(frame, app, body),
    }
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

fn overview(frame: &mut Frame<'_>, app: &App, body: Rect) {
    // The health table needs a wider pane than a plain 50/50 split gives it:
    // its detail column carries the daemon's real self-test message, which is
    // the single most important piece of evidence on this screen.
    let (left, right) = if body.width >= 100 {
        let cols = ratatui::layout::Layout::default()
            .direction(ratatui::layout::Direction::Horizontal)
            .constraints([
                ratatui::layout::Constraint::Percentage(45),
                ratatui::layout::Constraint::Percentage(55),
            ])
            .split(body);
        (cols[0], cols[1])
    } else {
        // Narrow terminal: stack daemon info above health so both get full width.
        let parts = ratatui::layout::Layout::default()
            .direction(ratatui::layout::Direction::Vertical)
            .constraints([
                ratatui::layout::Constraint::Length(body.height.saturating_sub(body.height / 2)),
                ratatui::layout::Constraint::Min(6),
            ])
            .split(body);
        (parts[0], parts[1])
    };

    // Left: daemon identity and live counters.
    let mut kv = KeyValueList::new(18);
    match (&app.snapshot.status, app.is_connected()) {
        (Some(status), true) => {
            kv.push("Version", status.version.clone());
            kv.push("Protocol", format!("v{}", status.protocol_version));
            kv.push("Listen address", status.bind_addr.clone());
            kv.push("Uptime", humanize_uptime(status.uptime_seconds));
            kv.push(
                "Connections",
                format!(
                    "{} accepted / {} active",
                    status.connections_accepted, status.active_connections
                ),
            );
            kv.push(
                "Requests",
                format!(
                    "{} served / {} rejected",
                    status.requests_served, status.requests_rejected
                ),
            );
            kv.push(
                "Log buffer",
                format!("{} records", status.log_buffer_entries),
            );
            kv.push(
                "Cryptography",
                "ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA384".to_owned(),
            );
        }
        _ => {
            kv.push("Daemon", "not reachable".to_owned());
            kv.push("Address", app.snapshot.addr.clone());
            if let Some(err) = &app.snapshot.last_error {
                kv.push("Last error", err.clone());
            }
        }
    }
    kv.render(frame, left, "Daemon");

    // Width available for a component's detail text inside the right pane:
    // borders (2) + leading space (1) + badge (~11) + name column.
    let detail_width = usize::from(right.width).saturating_sub(27).max(8);

    // Right: subsystem health, or an explicit no-data marker.
    match (&app.snapshot.health, app.is_connected()) {
        (Some(health), true) => {
            // Render health as aligned text rather than a `Table`: ratatui's
            // table constraint solver allocates `Min` columns last, which
            // truncated the single most important string on the page. Explicit
            // alignment gives the detail column everything that is left.
            let name_width = 13usize;
            let lines: Vec<Line<'_>> = health
                .components
                .iter()
                .map(|c| {
                    Line::from(vec![
                        Span::raw(" "),
                        tone_badge(c.state),
                        Span::styled(
                            format!(" {:<name_width$}", c.name),
                            Style::default().fg(Color::White),
                        ),
                        Span::styled(
                            truncate(&c.detail, detail_width),
                            Style::default().fg(Color::Gray),
                        ),
                    ])
                })
                .collect();
            let block = Block::default().borders(Borders::ALL).title(format!(
                " Health: {} ",
                health.state.as_str().to_uppercase()
            ));
            frame.render_widget(Paragraph::new(lines).block(block), right);
        }
        _ => {
            Unavailable::new(
                "Health",
                "No health data: the daemon is not reachable.",
                "Start qshield-daemon, or set QSHIELD_BIND_ADDR to the running daemon.",
            )
            .render(frame, right);
        }
    }
}

// ---------------------------------------------------------------------------
// PQC
// ---------------------------------------------------------------------------

fn pqc(frame: &mut Frame<'_>, app: &App, body: Rect) {
    let algs = if app.is_connected() {
        app.snapshot.algorithms.as_deref()
    } else {
        None
    };

    let Some(algs) = algs else {
        Unavailable::new(
            "Post-Quantum Cryptography",
            "No algorithm inventory: the daemon is not reachable.",
            "The inventory is reported by the daemon so that it reflects the exact binary in use.",
        )
        .render(frame, body);
        return;
    };

    let (table_area, footnote_area) = body_split(body, body.height.saturating_sub(4));

    let rows: Vec<Row<'_>> = algs
        .iter()
        .map(|a| {
            Row::new(vec![
                Cell::from(a.name.clone()),
                Cell::from(a.standard.clone()),
                Cell::from(a.security_category.clone()),
                Cell::from(a.public_key_bytes.to_string()),
                Cell::from(a.secret_key_bytes.to_string()),
                Cell::from(a.signature_or_ciphertext_bytes.to_string()),
                Cell::from(validation_cell(a.validation)),
            ])
        })
        .collect();

    let widths = [
        ratatui::layout::Constraint::Length(14),
        ratatui::layout::Constraint::Length(22),
        ratatui::layout::Constraint::Length(9),
        ratatui::layout::Constraint::Length(6),
        ratatui::layout::Constraint::Length(6),
        ratatui::layout::Constraint::Length(7),
        ratatui::layout::Constraint::Min(15),
    ];
    let table = Table::new(rows, widths)
        .header(
            Row::new(vec![
                "ALGORITHM",
                "STANDARD",
                "CATEGORY",
                "PK",
                "SK",
                "CT/SIG",
                "VALIDATION",
            ])
            .style(
                Style::default()
                    .add_modifier(Modifier::BOLD)
                    .fg(Color::Cyan),
            ),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Post-Quantum Cryptography "),
        );
    frame.render_widget(table, table_area);

    let footnote = Paragraph::new(vec![
        Line::from(Span::styled(
            "validated = NIST ACVP / RFC 5869 vectors executed by this build's test suite.",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            "These are RustCrypto implementations, not a FIPS-validated cryptographic module.",
            Style::default().fg(Color::DarkGray),
        )),
    ])
    .wrap(Wrap { trim: true });
    frame.render_widget(footnote, footnote_area);
}

fn validation_cell(status: ValidationStatus) -> Span<'static> {
    match status {
        ValidationStatus::TestVectors => {
            Span::styled("validated".to_owned(), Style::default().fg(Color::Green))
        }
        ValidationStatus::UnitTestsOnly => Span::styled(
            "unit tests only".to_owned(),
            Style::default().fg(Color::Yellow),
        ),
        ValidationStatus::Unvalidated => {
            Span::styled("UNVALIDATED".to_owned(), Style::default().fg(Color::Red))
        }
    }
}

// ---------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------

fn gateway(frame: &mut Frame<'_>, app: &App, body: Rect) {
    // When the compose form is open it takes the whole page; the status panes are
    // hidden rather than overdrawn, so the form never overlaps them.
    if let Some(compose) = &app.compose {
        render_compose(frame, app, compose, body);
        return;
    }

    let (left, right) = body_two_pane(body);

    let mut kv = KeyValueList::new(16);

    // Real daemon data when available; honest "unknown" when not.
    match &app.snapshot.gateway {
        Some(g) => {
            kv.push("Status", g.state.as_str().to_owned());
            kv.push(
                "Egress",
                if g.egress_enabled {
                    "ENABLED".to_owned()
                } else {
                    "disabled (default)".to_owned()
                },
            );
            kv.push(
                "Provider",
                g.provider.clone().unwrap_or_else(|| "none".to_owned()),
            );
            kv.push("Admitted", g.admitted.to_string());
            kv.push("Provider calls", g.provider_calls.to_string());
            kv.push("Denied: auth", g.denied_unauthenticated.to_string());
            kv.push("Denied: policy", g.denied_forbidden.to_string());
            kv.push("Denied: security", g.denied_security.to_string());
            kv.push("Denied: rate limit", g.denied_rate_limited.to_string());
            kv.push("Denied: egress", g.denied_egress.to_string());
        }
        None => {
            kv.push("Status", "unknown".to_owned());
            kv.push(
                "Reason",
                if app.is_connected() {
                    "daemon did not report gateway status".to_owned()
                } else {
                    "daemon unreachable".to_owned()
                },
            );
        }
    }
    kv.render(frame, left, "AI Gateway");

    let (state_area, note_area) = body_split(right, right.height.saturating_sub(6));

    match &app.snapshot.gateway {
        Some(g) => {
            let (title, heading, note) = if !g.egress_enabled {
                (
                    "Egress",
                    "Outbound egress is DISABLED (default)",
                    "Admission, policy, identity, security inspection and rate \
                     limiting all run, but no provider call can occur.",
                )
            } else {
                (
                    "Egress",
                    "Outbound egress is ENABLED (operator)",
                    "Provider calls may occur for admitted requests.",
                )
            };
            Unavailable::new(title, heading, note).render(frame, state_area);
            let lines = vec![
                Line::from(Span::styled(
                    g.detail.clone(),
                    Style::default().fg(Color::DarkGray),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    "Provider is an offline stub, not a real external integration.",
                    Style::default().fg(Color::DarkGray),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(Block::default().borders(Borders::TOP)),
                note_area,
            );
        }
        None => {
            Unavailable::new(
                "Gateway",
                "No gateway status received.",
                "Connect to a daemon with the feature layer to see real counters.",
            )
            .render(frame, state_area);
        }
    }

    // UAT ENHANCEMENT-002: show the last invocation result when not composing.
    if let Some(last) = &app.last_invoke {
        render_invoke_result(frame, last, note_area);
    }
}

/// Renders the gateway request composer as a modal-ish full-width panel.
///
/// The credential is **always** masked; only its length is visible, so a shoulder
/// surfer or a screen recording cannot capture it from the UI.
fn render_compose(
    frame: &mut Frame<'_>,
    _app: &App,
    compose: &crate::app::ComposeState,
    body: Rect,
) {
    use crate::app::ComposeField;

    let area = body;
    let mut lines: Vec<Line<'_>> = Vec::new();

    lines.push(Line::from(Span::styled(
        "Send a gateway request (daemon runs every security check)",
        Style::default().fg(Color::Cyan),
    )));
    lines.push(Line::from(""));

    // Credential field: masked.
    let cred_focus = compose.field == ComposeField::Credential;
    let mask: String = "*".repeat(compose.credential.chars().count().min(48));
    let cred_line = format!(
        "  {:<11} [{}]",
        "Credential:",
        if mask.is_empty() { String::new() } else { mask }
    );
    lines.push(Line::from(Span::styled(
        cred_line,
        if cred_focus {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Gray)
        },
    )));

    // Prompt field: visible (it is not secret).
    let prompt_focus = compose.field == ComposeField::Prompt;
    let shown = if compose.prompt.is_empty() {
        "<type the prompt here>".to_owned()
    } else {
        compose.prompt.clone()
    };
    lines.push(Line::from(Span::styled(
        format!("  {:<11} {}", "Prompt:", shown),
        if prompt_focus {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().fg(Color::Gray)
        },
    )));

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab switch field  Enter submit  Esc cancel  F2 load credential  F3 clear",
        Style::default().fg(Color::DarkGray),
    )));
    // F2 hint is the practical path in a legacy console where paste is unavailable.
    lines.push(Line::from(Span::styled(
        "Tip: press F2 to load the credential from current-credential.txt",
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::from(""));
    if compose.sending {
        lines.push(Line::from(Span::styled(
            "sending...",
            Style::default().fg(Color::Yellow),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "The credential is shown masked and is never written to a log.",
        Style::default().fg(Color::DarkGray),
    )));

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Gateway request "),
        ),
        area,
    );
}

/// Renders the verbatim daemon outcome of the last invocation.
///
/// Nothing here is synthesised: an `allowed` line appears only when the daemon
/// itself returned `allowed`.
fn render_invoke_result(frame: &mut Frame<'_>, outcome: &crate::invoke::InvokeOutcome, area: Rect) {
    let mut lines: Vec<Line<'_>> = Vec::new();
    lines.push(Line::from(Span::styled(
        "Last request",
        Style::default().fg(Color::DarkGray),
    )));

    match outcome {
        crate::invoke::InvokeOutcome::Answered(r) => {
            let (label, colour) = if r.allowed {
                ("ALLOWED", Color::Green)
            } else {
                ("DENIED", Color::Red)
            };
            lines.push(Line::from(vec![
                Span::styled(format!("  {label}  "), Style::default().fg(colour)),
                Span::raw(format!("outcome={}", r.outcome)),
            ]));
            lines.push(Line::from(format!(
                "  audit_seq={}",
                r.audit_sequence
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "none".to_owned())
            )));
            if let Some(m) = &r.model {
                lines.push(Line::from(format!("  model={m}")));
            }
            lines.push(Line::from(Span::styled(
                format!("  {}", r.detail),
                Style::default().fg(Color::DarkGray),
            )));
            if let Some(c) = &r.completion {
                let truncated: String = c.chars().take(120).collect();
                lines.push(Line::from(format!("  completion: {truncated}")));
            }
        }
        other => {
            lines.push(Line::from(Span::styled(
                format!("  {}", other.summary()),
                Style::default().fg(Color::Red),
            )));
            lines.push(Line::from(Span::styled(
                "  no result was produced by the daemon",
                Style::default().fg(Color::DarkGray),
            )));
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::TOP)),
        area,
    );
}

// ---------------------------------------------------------------------------
// Agent
// ---------------------------------------------------------------------------

fn agent(frame: &mut Frame<'_>, app: &App, body: Rect) {
    let (left, right) = body_two_pane(body);

    let mut kv = KeyValueList::new(16);
    match &app.snapshot.agents {
        Some(a) => {
            kv.push("Status", a.state.as_str().to_owned());
            kv.push("Identities", format!("{} registered", a.agents.len()));
            kv.push("Signing keys", a.signing_keys.to_string());
            if let Some(first) = a.agents.first() {
                kv.push("Primary agent", first.id.clone());
                kv.push(
                    "Revoked",
                    if first.revoked { "yes" } else { "no" }.to_owned(),
                );
            }
        }
        None => {
            kv.push("Status", "unknown".to_owned());
            kv.push(
                "Reason",
                if app.is_connected() {
                    "daemon did not report agent status".to_owned()
                } else {
                    "daemon unreachable".to_owned()
                },
            );
        }
    }

    // Policy state is part of the same trust decision chain, so show it here.
    if let Some(p) = &app.snapshot.policy {
        kv.push("Policy rules", p.rule_count.to_string());
        kv.push(
            "Default",
            if p.rule_count == 0 {
                "deny all".to_owned()
            } else {
                "deny unless allowed".to_owned()
            },
        );
    }
    kv.render(frame, left, "Agent Zero Trust");

    match &app.snapshot.agents {
        Some(a) => {
            let lines: Vec<Line<'_>> = a
                .agents
                .iter()
                .map(|ag| {
                    Line::from(vec![
                        Span::styled(
                            format!("  {:<16} ", ag.id),
                            Style::default().fg(Color::Cyan),
                        ),
                        Span::raw(ag.name.clone()),
                    ])
                })
                .collect();
            let mut all = vec![Line::from(Span::styled(
                "Registered identities",
                Style::default().fg(Color::DarkGray),
            ))];
            all.extend(lines);
            all.push(Line::from(""));
            all.push(Line::from(Span::styled(
                a.detail.clone(),
                Style::default().fg(Color::DarkGray),
            )));
            if let Some(p) = &app.snapshot.policy {
                all.push(Line::from(""));
                all.push(Line::from(Span::styled(
                    format!("Policy: {}", p.detail),
                    Style::default().fg(Color::DarkGray),
                )));
            }
            all.push(Line::from(""));
            all.push(Line::from(Span::styled(
                "Credentials are never displayed.",
                Style::default().fg(Color::DarkGray),
            )));
            frame.render_widget(
                Paragraph::new(all)
                    .wrap(Wrap { trim: true })
                    .block(Block::default().borders(Borders::ALL).title(" Identity ")),
                right,
            );
        }
        None => {
            Unavailable::new(
                "Identity",
                "No agent status received.",
                "Connect to a daemon with the feature layer to see real identities.",
            )
            .render(frame, right);
        }
    }
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

fn audit(frame: &mut Frame<'_>, app: &App, body: Rect) {
    let (chain_area, logs_area) = body_split(body, 6);

    let (left, right) = body_two_pane(chain_area);
    let mut kv = KeyValueList::new(14);

    // Real chain state from the daemon, with per-state counts. Unsigned events are
    // shown as unsigned and are never presented as verified.
    match &app.snapshot.audit {
        Some(a) => {
            kv.push("Status", a.state.as_str().to_owned());
            kv.push("Chain length", format!("{} events", a.chain_length));
            kv.push(
                "Head",
                a.head_hash
                    .as_deref()
                    .map(|h| h.chars().take(16).collect::<String>())
                    .unwrap_or_else(|| "none".to_owned()),
            );
            kv.push(
                "Signing",
                if a.signing_enabled {
                    "ML-DSA-65 enabled".to_owned()
                } else {
                    "disabled".to_owned()
                },
            );
            kv.push("valid_signed", a.counts.valid_signed.to_string());
            kv.push("unsigned", a.counts.unsigned.to_string());
            kv.push("invalid_signature", a.counts.invalid_signature.to_string());
            kv.push("missing_key", a.counts.missing_key.to_string());
            kv.push("malformed", a.counts.malformed_record.to_string());
        }
        None => {
            kv.push("Status", "unknown".to_owned());
            kv.push(
                "Reason",
                if app.is_connected() {
                    "daemon did not report audit status".to_owned()
                } else {
                    "daemon unreachable".to_owned()
                },
            );
        }
    }
    kv.render(frame, left, "Audit Chain");

    match &app.snapshot.audit {
        Some(a) => {
            let failing =
                a.counts.invalid_signature + a.counts.malformed_record + a.counts.missing_key;
            let (heading, note, colour) = if a.chain_length == 0 {
                (
                    "Empty",
                    "The chain is empty. An empty chain is NOT reported as verified.",
                    Color::DarkGray,
                )
            } else if failing > 0 {
                (
                    "FAILED",
                    "One or more events failed verification.",
                    Color::Red,
                )
            } else if a.counts.unsigned > 0 {
                (
                    "Partially unsigned",
                    "Some events are unsigned. They are NOT cryptographically verified.",
                    Color::Yellow,
                )
            } else {
                (
                    "Verified",
                    "Every event is signed and verifies under a trusted key.",
                    Color::Green,
                )
            };
            let lines = vec![
                Line::from(Span::styled(heading, Style::default().fg(colour))),
                Line::from(""),
                Line::from(Span::styled(note, Style::default().fg(Color::DarkGray))),
                Line::from(""),
                Line::from(Span::styled(
                    "Chain structure, signature validity, key trust and unsigned",
                    Style::default().fg(Color::DarkGray),
                )),
                Line::from(Span::styled(
                    "status are separate verdicts.",
                    Style::default().fg(Color::DarkGray),
                )),
            ];
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(Block::default().borders(Borders::ALL).title(" Integrity ")),
                right,
            );
        }
        None => {
            Unavailable::new(
                "Integrity",
                "No audit status received.",
                "Connect to a daemon with the feature layer to see chain state.",
            )
            .render(frame, right);
        }
    }

    // The log pane shows *real* daemon records, so it is genuinely useful now.
    if !app.is_connected() {
        Unavailable::new(
            "Live daemon log",
            "No log records: the daemon is not reachable.",
            "Records are redacted before they leave the daemon.",
        )
        .render(frame, logs_area);
        return;
    }

    let Some(logs) = app.snapshot.logs.as_deref() else {
        Unavailable::new(
            "Live daemon log",
            "No records received yet.",
            "Waiting for the next poll.",
        )
        .render(frame, logs_area);
        return;
    };

    let lines: Vec<Line<'_>> = logs
        .iter()
        .skip(app.log_scroll)
        .map(|entry| {
            let level_style = match entry.level.as_str() {
                "error" => Style::default().fg(Color::Red),
                "warn" => Style::default().fg(Color::Yellow),
                "info" => Style::default().fg(Color::Green),
                _ => Style::default().fg(Color::DarkGray),
            };
            Line::from(vec![
                Span::styled(format!("{:<5} ", entry.level), level_style),
                Span::styled(
                    format!("{:<24} ", truncate(&entry.target, 24)),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::raw(truncate(&entry.message, 120)),
            ])
        })
        .collect();

    let paragraph = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Live daemon log ({} records) ", logs.len())),
    );
    frame.render_widget(paragraph, logs_area);
}

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------

fn help(frame: &mut Frame<'_>, app: &App, body: Rect) {
    let (a, b, c) = body_three_pane(body);

    let lines: Vec<Line<'_>> = [
        ("Tab / n", "next page"),
        ("Shift-Tab / p", "previous page"),
        ("1 - 6", "jump to page"),
        ("j / Down", "scroll logs down"),
        ("k / Up", "scroll logs up"),
        ("r", "refresh now"),
        ("?", "this page"),
        ("q / Esc / Ctrl-C", "quit"),
    ]
    .into_iter()
    .map(|(key, desc)| {
        Line::from(vec![
            Span::styled(format!("  {key:<18}"), Style::default().fg(Color::Cyan)),
            Span::raw(desc),
        ])
    })
    .collect();
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" Keys ")),
        a,
    );

    let about = Paragraph::new(vec![
        Line::from(Span::styled(
            format!("QuantumShield AI {}", qshield_common::VERSION),
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("Protocol v{}", qshield_common::PROTOCOL_VERSION)),
        Line::from(""),
        Line::from("Community Edition, Alpha"),
        Line::from("Apache-2.0 licensed"),
        Line::from(""),
        Line::from(Span::styled(
            "This build is Phase 1 (bootstrap):",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "Gateway, Agent and Audit runtime",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "are Phase 2 deliverables.",
            Style::default().fg(Color::Yellow),
        )),
    ])
    .wrap(Wrap { trim: true })
    .block(Block::default().borders(Borders::ALL).title(" About "));
    frame.render_widget(about, b);

    let status = Paragraph::new(vec![
        Line::from(format!("  daemon: {}", app.snapshot.addr)),
        Line::from(format!(
            "  state:  {}",
            if app.is_connected() {
                "connected"
            } else {
                "disconnected"
            }
        )),
        Line::from(format!("  health: {}", health_label(app.health_state()))),
        Line::from(format!("  data:   updated {}", app.freshness())),
        Line::from(""),
        Line::from(Span::styled(
            "  Terminal restore on exit is guaranteed",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            "  for normal exit and panics.",
            Style::default().fg(Color::DarkGray),
        )),
    ])
    .wrap(Wrap { trim: true })
    .block(Block::default().borders(Borders::ALL).title(" Session "));
    frame.render_widget(status, c);
}

fn health_label(state: Option<HealthState>) -> &'static str {
    match state {
        Some(HealthState::Healthy) => "healthy",
        Some(HealthState::Degraded) => "degraded",
        Some(HealthState::Unhealthy) => "unhealthy",
        None => "unknown (no data)",
    }
}

/// Exposed for tests: maps a health state to a badge tone.
#[must_use]
pub fn tone_for(state: HealthState) -> Tone {
    Tone::from_health(state)
}
