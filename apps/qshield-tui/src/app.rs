// SPDX-License-Identifier: Apache-2.0
//! UI state machine.
//!
//! [`App`] owns *what is shown*: the active page, scroll offsets and the newest
//! daemon snapshot. It is deliberately free of I/O so that every transition can
//! be unit tested — press keys, assert on state.

use qshield_common::protocol::HealthState;
use qshield_terminal_ui::widgets::humanize_age;

use crate::client::Snapshot;

/// The pages of the TUI, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Page {
    /// Daemon and security posture summary.
    Overview,
    /// Cryptographic primitives and their validation status.
    Pqc,
    /// AI gateway status.
    Gateway,
    /// Agent identities and zero-trust state.
    Agent,
    /// Cryptographic audit chain.
    Audit,
    /// Key bindings and about information.
    Help,
}

impl Page {
    /// All pages in tab order.
    pub const ALL: [Page; 6] = [
        Page::Overview,
        Page::Pqc,
        Page::Gateway,
        Page::Agent,
        Page::Audit,
        Page::Help,
    ];

    /// The tab label shown in the header.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Page::Overview => "Overview",
            Page::Pqc => "PQC",
            Page::Gateway => "Gateway",
            Page::Agent => "Agent",
            Page::Audit => "Audit",
            Page::Help => "Help",
        }
    }

    /// Returns the next page, wrapping.
    #[must_use]
    pub fn next(self) -> Page {
        let idx = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    /// Returns the previous page, wrapping.
    #[must_use]
    pub fn previous(self) -> Page {
        let idx = Self::ALL.iter().position(|p| *p == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    /// Zero-based index, used for drawing the tab bar.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|p| *p == self).unwrap_or(0)
    }
}

/// Application state.
#[derive(Debug)]
pub struct App {
    /// Currently visible page.
    pub page: Page,
    /// Whether the user asked to quit.
    pub should_quit: bool,
    /// Scroll offset for the log view on the Audit/Overview pages.
    pub log_scroll: usize,
    /// Newest daemon snapshot.
    pub snapshot: Snapshot,
    /// Wall clock at construction, for "age" labels.
    pub started_at_millis: u64,
    /// Gateway compose state (UAT ENHANCEMENT-002). `None` when not composing.
    pub compose: Option<ComposeState>,
    /// Result of the last gateway invocation, for the Gateway page panel.
    pub last_invoke: Option<crate::invoke::InvokeOutcome>,
}

/// Which field of the compose form has focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeField {
    /// The agent credential (masked).
    Credential,
    /// The prompt to send.
    Prompt,
}

/// In-progress gateway request typed by the user.
///
/// Both buffers are cleared on submit so neither lingers in the UI.
#[derive(Debug, Clone)]
pub struct ComposeState {
    /// Which field receives keystrokes.
    pub field: ComposeField,
    /// Credential buffer — ALWAYS masked when rendered.
    pub credential: String,
    /// Prompt buffer.
    pub prompt: String,
    /// Set while the request is in flight.
    pub sending: bool,
}

impl ComposeState {
    /// Starts an empty compose form focused on the credential.
    #[must_use]
    pub fn new() -> Self {
        Self {
            field: ComposeField::Credential,
            credential: String::new(),
            prompt: String::new(),
            sending: false,
        }
    }

    /// The currently-focused buffer, for character input.
    pub fn active_mut(&mut self) -> &mut String {
        match self.field {
            ComposeField::Credential => &mut self.credential,
            ComposeField::Prompt => &mut self.prompt,
        }
    }

    /// Switches focus between the two fields.
    pub fn toggle_field(&mut self) {
        self.field = match self.field {
            ComposeField::Credential => ComposeField::Prompt,
            ComposeField::Prompt => ComposeField::Credential,
        };
    }

    /// True when both fields have content and nothing is in flight.
    #[must_use]
    pub fn is_submittable(&self) -> bool {
        !self.sending && !self.credential.trim().is_empty() && !self.prompt.trim().is_empty()
    }
}

impl Default for ComposeState {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    /// Creates an app showing `page` with no daemon data yet.
    #[must_use]
    pub fn new(page: Page, addr: impl Into<String>) -> Self {
        Self {
            page,
            should_quit: false,
            log_scroll: 0,
            snapshot: Snapshot::disconnected(addr),
            started_at_millis: qshield_common::logging::now_millis(),
            compose: None,
            last_invoke: None,
        }
    }

    /// Switches to the next page.
    pub fn next_page(&mut self) {
        self.page = self.page.next();
    }

    /// Switches to the previous page.
    pub fn previous_page(&mut self) {
        self.page = self.page.previous();
    }

    /// Jumps to a page by Zero-based index; out-of-range is ignored.
    pub fn goto_page(&mut self, index: usize) {
        if let Some(page) = Page::ALL.get(index) {
            self.page = *page;
        }
    }

    /// Replaces the snapshot provided by the poller.
    pub fn set_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = snapshot;
    }

    /// Scrolls the log pane down by `n` lines, clamped.
    pub fn scroll_logs_down(&mut self, n: usize) {
        let max = self.log_len().saturating_sub(1);
        self.log_scroll = (self.log_scroll + n).min(max);
    }

    /// Scrolls the log pane up by `n` lines, clamped at zero.
    pub fn scroll_logs_up(&mut self, n: usize) {
        self.log_scroll = self.log_scroll.saturating_sub(n);
    }

    /// Number of log records currently known.
    #[must_use]
    pub fn log_len(&self) -> usize {
        self.snapshot.logs.as_ref().map_or(0, Vec::len)
    }

    /// Requested quit.
    pub fn quit(&mut self) {
        self.should_quit = true;
    }

    /// Whether the daemon is reachable.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        matches!(
            self.snapshot.connection,
            crate::client::ConnectionState::Connected
        )
    }

    /// The overall health state, if known.
    #[must_use]
    pub fn health_state(&self) -> Option<HealthState> {
        self.snapshot.health.as_ref().map(|h| h.state)
    }

    /// A short "updated N ago" label for the status bar.
    #[must_use]
    pub fn freshness(&self) -> String {
        if self.snapshot.connection != crate::client::ConnectionState::Connected {
            "no data".to_owned()
        } else {
            humanize_age(
                qshield_common::logging::now_millis(),
                self.snapshot.captured_at_millis,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ConnectionState;

    #[test]
    fn page_cycle_wraps_in_both_directions() {
        let mut page = Page::Overview;
        for _ in 0..Page::ALL.len() {
            page = page.next();
        }
        assert_eq!(
            page,
            Page::Overview,
            "cycling all pages returns to the start"
        );

        let mut back = Page::Overview;
        for _ in 0..Page::ALL.len() {
            back = back.previous();
        }
        assert_eq!(back, Page::Overview);
        assert_eq!(Page::Overview.previous(), Page::Help);
    }

    #[test]
    fn page_order_is_stable() {
        let titles: Vec<&str> = Page::ALL.iter().map(|p| p.title()).collect();
        assert_eq!(
            titles,
            ["Overview", "PQC", "Gateway", "Agent", "Audit", "Help"]
        );
        for (i, p) in Page::ALL.iter().enumerate() {
            assert_eq!(p.index(), i);
        }
    }

    #[test]
    fn goto_page_is_bounds_checked() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        app.goto_page(3);
        assert_eq!(app.page, Page::Agent);
        app.goto_page(99);
        assert_eq!(app.page, Page::Agent, "out-of-range index must be ignored");
    }

    #[test]
    fn log_scrolling_is_clamped() {
        let mut app = App::new(Page::Audit, "127.0.0.1:0");
        app.scroll_logs_down(10);
        assert_eq!(app.log_scroll, 0, "cannot scroll with no logs");

        app.snapshot.logs = Some(
            (0..5)
                .map(|i| qshield_common::logging::LogEntry {
                    timestamp_millis: i,
                    level: "info".into(),
                    target: "t".into(),
                    message: format!("m{i}"),
                })
                .collect(),
        );
        app.scroll_logs_down(100);
        assert_eq!(app.log_scroll, 4, "clamped to the last record");
        app.scroll_logs_up(100);
        assert_eq!(app.log_scroll, 0);
    }

    #[test]
    fn disconnect_yields_unknown_health_not_healthy() {
        let app = App::new(Page::Overview, "127.0.0.1:0");
        assert!(!app.is_connected());
        assert_eq!(app.health_state(), None, "no data must not imply Healthy");
        assert_eq!(app.freshness(), "no data");
    }

    #[test]
    fn quit_sets_flag() {
        let mut app = App::new(Page::Help, "127.0.0.1:0");
        assert!(!app.should_quit);
        app.quit();
        assert!(app.should_quit);
    }

    #[test]
    fn snapshot_replacement_updates_connection() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        let mut snap = Snapshot::disconnected("127.0.0.1:0");
        snap.connection = ConnectionState::Connected;
        app.set_snapshot(snap);
        assert!(app.is_connected());
    }
}
