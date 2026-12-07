// SPDX-License-Identifier: Apache-2.0
//! Window chrome: header with page tabs, status bar, key-hint line, and the
//! too-small panel.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use qshield_common::protocol::HealthState;
use qshield_terminal_ui::layout::{is_usable, page_frame};
use qshield_terminal_ui::session::{MIN_HEIGHT, MIN_WIDTH};
use qshield_terminal_ui::widgets::tone_badge;

use crate::app::{App, Page};
use crate::client::ConnectionState;

/// Draws the entire frame: either the full UI or the too-small panel.
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    if !is_usable(area) {
        draw_too_small(frame, area);
        return;
    }

    let parts = page_frame(area);
    draw_header(frame, app, parts.header);
    crate::pages::draw(frame, app, parts.body);
    draw_status(frame, app, parts.status);
    draw_help_line(frame, app, parts.help);
}

fn draw_too_small(frame: &mut Frame<'_>, area: Rect) {
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  Terminal too small",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "  Current: {}x{}    Required: {}x{}",
            area.width, area.height, MIN_WIDTH, MIN_HEIGHT
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  Resize the window, or press q to quit.",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" QuantumShield AI "),
        ),
        area,
    );
}

fn draw_header(frame: &mut Frame<'_>, app: &App, area: Rect) {
    // The header must fit 80 columns *including* the connection badge, which is
    // the most important status indicator on the screen. Long page tabs are
    // therefore abbreviated once the terminal is narrow.
    let compact = area.width < 100;
    let mut spans: Vec<Span<'_>> = vec![Span::styled(
        if compact {
            " QS AI "
        } else {
            " QuantumShield AI "
        },
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )];

    if !compact {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(
            format!("v{} ", qshield_common::VERSION),
            Style::default().fg(Color::DarkGray),
        ));
    }

    for page in Page::ALL {
        let active = page == app.page;
        let style = if active {
            Style::default()
                .fg(Color::Black)
                .bg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        spans.push(Span::styled(format!(" {} ", page.title()), style));
    }

    spans.push(Span::raw(" "));
    spans.push(connection_badge(app));

    frame.render_widget(
        Paragraph::new(Line::from(spans)).block(Block::default().borders(Borders::BOTTOM)),
        area,
    );
}

fn connection_badge(app: &App) -> Span<'static> {
    match app.snapshot.connection {
        ConnectionState::Connected => Span::styled(
            " CONNECTED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        ConnectionState::Disconnected => Span::styled(
            " DISCONNECTED ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

fn draw_status(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let mut spans: Vec<Span<'_>> = vec![Span::raw(" ")];
    match app.health_state() {
        Some(state) => {
            spans.push(tone_badge(state));
            spans.push(Span::raw(" "));
        }
        None => {
            spans.push(Span::styled(
                " health unknown ",
                Style::default().fg(Color::Black).bg(Color::DarkGray),
            ));
            spans.push(Span::raw(" "));
        }
    }

    if let Some(status) = app.snapshot.status.as_ref().filter(|_| app.is_connected()) {
        spans.push(Span::styled(
            format!(
                "{} req served · {} active conn · log {} ",
                status.requests_served, status.active_connections, status.log_buffer_entries
            ),
            Style::default().fg(Color::Gray),
        ));
    }

    spans.push(Span::styled(
        format!("· updated {}", app.freshness()),
        Style::default().fg(Color::DarkGray),
    ));

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_help_line(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let hints = format!(
        " {}/{}  [Tab] next  [p] prev  [1-6] page  [j/k] scroll  [r] refresh  [q] quit",
        app.page.index() + 1,
        Page::ALL.len()
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            hints,
            Style::default().fg(Color::DarkGray),
        ))),
        area,
    );
}

/// Maps a health state to a hint that is safe to show when unknown.
#[must_use]
pub fn health_text(state: Option<HealthState>) -> &'static str {
    match state {
        Some(HealthState::Healthy) => "healthy",
        Some(HealthState::Degraded) => "degraded",
        Some(HealthState::Unhealthy) => "unhealthy",
        None => "unknown",
    }
}
