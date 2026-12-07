// SPDX-License-Identifier: Apache-2.0
//! Reusable widgets: status badges, key-value tables and honest-data markers.
//!
//! ## Honesty by construction
//!
//! The product requirement is explicit: *never use fake data to impersonate a
//! security state*. Two widgets enforce that:
//!
//! * [`Unavailable`] renders a clear "not available / no data" block instead of
//!   plausible-looking placeholders. A page that has not yet received data from
//!   the daemon shows this, not zeros that could be mistaken for measurements.
//! * [`Badge`] reserves the colour language: green only ever means "verified by
//!   this build", amber means "degraded or unverified", red means failure.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Widget, Wrap};
use ratatui::Frame;

use qshield_common::protocol::HealthState;

/// A short status badge with a fixed colour meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    /// Text shown inside the badge, without brackets.
    pub label: String,
    /// Semantic tone, which fixes the colour.
    pub tone: Tone,
}

/// Semantic tone of a badge. Colour is derived from tone, never passed in
/// directly, so colour meaning stays consistent across pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Verified / healthy / connected.
    Ok,
    /// Degraded, unverified, or not yet checked.
    Warn,
    /// Failed / unauthorised / disconnected.
    Error,
    /// Neutral information.
    Info,
}

impl Tone {
    /// The foreground colour used for this tone.
    #[must_use]
    pub const fn color(self) -> Color {
        match self {
            Self::Ok => Color::Green,
            Self::Warn => Color::Yellow,
            Self::Error => Color::Red,
            Self::Info => Color::Cyan,
        }
    }

    /// Maps a daemon health state to a tone.
    #[must_use]
    pub const fn from_health(state: HealthState) -> Self {
        match state {
            HealthState::Healthy => Self::Ok,
            HealthState::Degraded => Self::Warn,
            HealthState::Unhealthy => Self::Error,
        }
    }
}

impl Badge {
    /// Creates a badge.
    #[must_use]
    pub fn new(label: impl Into<String>, tone: Tone) -> Self {
        Self {
            label: label.into(),
            tone,
        }
    }

    /// Renders the badge as a styled span.
    #[must_use]
    pub fn span(&self) -> Span<'static> {
        Span::styled(
            format!(" {} ", self.label.to_uppercase()),
            Style::default()
                .fg(Color::Black)
                .bg(self.tone.color())
                .add_modifier(Modifier::BOLD),
        )
    }
}

/// Renders a health state as a coloured badge span.
#[must_use]
pub fn tone_badge(state: HealthState) -> Span<'static> {
    Badge::new(state.as_str(), Tone::from_health(state)).span()
}

/// Renders a widget that explicitly reports an absence of data.
///
/// Used wherever a page would otherwise be tempted to show zeros.
#[derive(Debug, Clone)]
pub struct Unavailable {
    /// Title of the enclosing block.
    pub title: String,
    /// Why the data is unavailable, phrased as a fact.
    pub reason: String,
    /// What the user can do about it.
    pub hint: String,
}

impl Unavailable {
    /// Creates an unavailable marker.
    #[must_use]
    pub fn new(
        title: impl Into<String>,
        reason: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            reason: reason.into(),
            hint: hint.into(),
        }
    }

    /// Renders into `area`.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                format!("  {}", self.reason),
                Style::default().fg(Color::Yellow),
            )),
            Line::from(""),
            Line::from(Span::styled(
                format!("  {}", self.hint),
                Style::default().fg(Color::DarkGray),
            )),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title(format!(" {} ", self.title))
            .border_style(Style::default().fg(Color::DarkGray));
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: true })
            .render(area, frame.buffer_mut());
    }
}

/// A two-column label/value list, rendered as aligned text.
#[derive(Debug, Clone, Default)]
pub struct KeyValueList {
    entries: Vec<(String, String)>,
    /// Column width reserved for labels.
    label_width: usize,
}

impl KeyValueList {
    /// Creates an empty list with the given label column width.
    #[must_use]
    pub fn new(label_width: usize) -> Self {
        Self {
            entries: Vec::new(),
            label_width: label_width.max(8),
        }
    }

    /// Appends a label/value pair.
    pub fn push(&mut self, label: impl Into<String>, value: impl Into<String>) {
        self.entries.push((label.into(), value.into()));
    }

    /// Returns the entries.
    #[must_use]
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    /// Returns `true` when no entries were added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Renders the list into a bordered block within `area`.
    pub fn render(&self, frame: &mut Frame<'_>, area: Rect, title: &str) {
        let lines: Vec<Line<'_>> = self
            .entries
            .iter()
            .map(|(label, value)| {
                Line::from(vec![
                    Span::styled(
                        format!("{:<width$}", label, width = self.label_width),
                        Style::default().fg(Color::DarkGray),
                    ),
                    Span::styled(value.clone(), Style::default().fg(Color::White)),
                ])
            })
            .collect();
        let block = Block::default()
            .borders(Borders::ALL)
            .title(format!(" {title} "));
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: true })
            .render(area, frame.buffer_mut());
    }
}

/// Formats a "time ago" phrase from a Unix millisecond timestamp.
///
/// Returns `"unknown"` for future timestamps, which indicate clock skew rather
/// than a real duration.
#[must_use]
pub fn humanize_age(now_millis: u64, then_millis: u64) -> String {
    if then_millis > now_millis {
        return "unknown".to_owned();
    }
    let delta_secs = (now_millis - then_millis) / 1000;
    match delta_secs {
        0..=4 => "just now".to_owned(),
        5..=59 => format!("{delta_secs}s ago"),
        60..=3_599 => format!("{}m ago", delta_secs / 60),
        3_600..=86_399 => format!("{}h ago", delta_secs / 3_600),
        _ => format!("{}d ago", delta_secs / 86_400),
    }
}

/// Formats a byte count with binary units.
#[must_use]
pub fn humanize_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < KIB * KIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < KIB * KIB * KIB {
        format!("{:.1} MiB", b / (KIB * KIB))
    } else {
        format!("{:.1} GiB", b / (KIB * KIB * KIB))
    }
}

/// Formats a duration in seconds as `HH:MM:SS` (or `Dd HH:MM` past a day).
#[must_use]
pub fn humanize_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let secs = seconds % 60;
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{secs:02}")
    }
}

/// Truncates a string to `max` characters, appending an ellipsis when cut.
///
/// Operates on characters, not bytes, so multi-byte text is never split.
#[must_use]
pub fn truncate(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    if max == 1 {
        return "…".to_owned();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tone_from_health_is_total() {
        assert_eq!(Tone::from_health(HealthState::Healthy), Tone::Ok);
        assert_eq!(Tone::from_health(HealthState::Degraded), Tone::Warn);
        assert_eq!(Tone::from_health(HealthState::Unhealthy), Tone::Error);
        // Colour meaning is fixed.
        assert_eq!(Tone::Ok.color(), Color::Green);
        assert_eq!(Tone::Warn.color(), Color::Yellow);
        assert_eq!(Tone::Error.color(), Color::Red);
    }

    #[test]
    fn badge_uppercases_label() {
        let b = Badge::new("verified", Tone::Ok);
        let text = b.span().content.to_string();
        assert_eq!(text.trim(), "VERIFIED");
    }

    #[test]
    fn humanize_age_boundaries() {
        let now = 1_000_000_000_000u64;
        assert_eq!(humanize_age(now, now), "just now");
        assert_eq!(humanize_age(now, now - 3_000), "just now");
        assert_eq!(humanize_age(now, now - 5_000), "5s ago");
        assert_eq!(humanize_age(now, now - 59_000), "59s ago");
        assert_eq!(humanize_age(now, now - 60_000), "1m ago");
        assert_eq!(humanize_age(now, now - 3_600_000), "1h ago");
        assert_eq!(humanize_age(now, now - 86_400_000), "1d ago");
        // Clock skew must not produce a nonsensical negative duration.
        assert_eq!(humanize_age(now, now + 10_000), "unknown");
    }

    #[test]
    fn humanize_bytes_units() {
        assert_eq!(humanize_bytes(0), "0 B");
        assert_eq!(humanize_bytes(1023), "1023 B");
        assert_eq!(humanize_bytes(1024), "1.0 KiB");
        assert_eq!(humanize_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(humanize_bytes(1024 * 1024 * 1024), "1.0 GiB");
    }

    #[test]
    fn humanize_uptime_formats() {
        assert_eq!(humanize_uptime(0), "00:00:00");
        assert_eq!(humanize_uptime(61), "00:01:01");
        assert_eq!(humanize_uptime(3_661), "01:01:01");
        assert_eq!(humanize_uptime(90_000), "1d 01:00");
    }

    #[test]
    fn truncate_is_character_safe() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("hello", 5), "hello");
        assert_eq!(truncate("hello world", 8), "hello w…");
        assert_eq!(truncate("", 5), "");
        assert_eq!(truncate("abc", 0), "");
        // Multi-byte characters must not be split.
        assert_eq!(truncate("量子安全", 2), "量…");
    }

    #[test]
    fn key_value_list_stores_entries() {
        let mut kv = KeyValueList::new(10);
        assert!(kv.is_empty());
        kv.push("version", "0.1.0");
        assert!(!kv.is_empty());
        assert_eq!(kv.entries()[0].0, "version");
        assert_eq!(kv.entries()[0].1, "0.1.0");
    }
}
