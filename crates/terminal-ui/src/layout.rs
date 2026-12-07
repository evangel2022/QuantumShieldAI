// SPDX-License-Identifier: Apache-2.0
//! Screen layout for QuantumShield's TUI.
//!
//! Every layout is designed for the **80×24** minimum and scales up cleanly.
//! Layout is computed in one place so all pages share the same chrome and so it
//! can be unit tested without a terminal.

use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::session::{MIN_HEIGHT, MIN_WIDTH};

/// The standard QuantumShield page frame: header, body, status bar, help line.
///
/// ```text
/// ┌──────────────────────────────────────────────────────────────┐
/// │ header: product, version, page name, connection state        │  3 rows
/// ├──────────────────────────────────────────────────────────────┤
/// │ body: page-specific content                                  │  flexible
/// ├──────────────────────────────────────────────────────────────┤
/// │ status: health summary, counters                             │  1 row
/// │ help:   context-sensitive key hints                          │  1 row
/// └──────────────────────────────────────────────────────────────┘
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFrame {
    /// Title and connection indicator.
    pub header: Rect,
    /// Main content.
    pub body: Rect,
    /// Health summary line.
    pub status: Rect,
    /// Key-hint line.
    pub help: Rect,
}

/// Splits the full screen into the standard page frame.
///
/// At the minimum height of 24 rows the body still receives 18 rows, enough for
/// every page's primary content.
#[must_use]
pub fn page_frame(area: Rect) -> PageFrame {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header (with border)
            Constraint::Min(1),    // body
            Constraint::Length(1), // status
            Constraint::Length(1), // help
        ])
        .split(area);

    PageFrame {
        header: rows[0],
        body: rows[1],
        status: rows[2],
        help: rows[3],
    }
}

/// A horizontal band for a page's body, e.g. a summary strip over a table.
///
/// Returns `(summary, detail)` with the summary getting `summary_height` rows.
#[must_use]
pub fn body_split(area: Rect, summary_height: u16) -> (Rect, Rect) {
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(summary_height), Constraint::Min(1)])
        .split(area);
    (parts[0], parts[1])
}

/// Splits the body into two side-by-side panes.
///
/// Below 100 columns the split becomes 50/50 so both panes remain usable; above
/// that the left pane gets 60%.
#[must_use]
pub fn body_two_pane(area: Rect) -> (Rect, Rect) {
    let (left_pct, right_pct) = if area.width >= 100 {
        (60, 40)
    } else {
        (50, 50)
    };
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(left_pct),
            Constraint::Percentage(right_pct),
        ])
        .split(area);
    (cols[0], cols[1])
}

/// Splits the body into three equal columns (used by the Help page).
#[must_use]
pub fn body_three_pane(area: Rect) -> (Rect, Rect, Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(area);
    (cols[0], cols[1], cols[2])
}

/// The centered area used when the terminal is too small.
///
/// Returns the whole area; the caller renders a "too small" panel.
#[must_use]
pub fn too_small_panel(area: Rect) -> Rect {
    area
}

/// Returns `true` when the terminal is large enough to render the UI.
#[must_use]
pub fn is_usable(area: Rect) -> bool {
    area.width >= MIN_WIDTH && area.height >= MIN_HEIGHT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(w: u16, h: u16) -> Rect {
        Rect::new(0, 0, w, h)
    }

    #[test]
    fn frame_parts_are_disjoint_and_cover_the_screen() {
        for (w, h) in [(80u16, 24u16), (120, 40), (200, 60), (80, 30)] {
            let screen = area(w, h);
            let frame = page_frame(screen);

            assert_eq!(frame.header.y, 0, "header must start at the top");
            assert_eq!(frame.header.height, 3);
            assert_eq!(frame.header.width, w);

            assert_eq!(frame.body.y, 3);
            assert_eq!(frame.status.y, h - 2, "status sits above the help line");
            assert_eq!(frame.help.y, h - 1, "help is the last row");

            // No overlap and nothing outside the screen.
            assert!(frame.body.bottom() <= frame.status.y + 1);
            assert_eq!(frame.body.y + frame.body.height, frame.status.y);
            assert_eq!(frame.status.height + frame.help.height, 2);
        }
    }

    #[test]
    fn minimum_size_yields_usable_body() {
        let frame = page_frame(area(MIN_WIDTH, MIN_HEIGHT));
        assert!(
            frame.body.height >= 18,
            "body too small at 80x24: {:?}",
            frame.body
        );
        assert_eq!(frame.body.width, MIN_WIDTH);
    }

    #[test]
    fn body_two_pane_is_side_by_side() {
        let (l, r) = body_two_pane(area(80, 18));
        assert_eq!(l.x, 0);
        assert_eq!(l.y, r.y);
        assert!(l.x + l.width <= r.x);
        assert_eq!(l.width + r.width, 80);

        let (l2, _) = body_two_pane(area(160, 40));
        assert_eq!(l2.width, 96, "wide terminals give the left pane 60%");
    }

    #[test]
    fn body_three_pane_covers_width() {
        let (a, b, c) = body_three_pane(area(120, 20));
        assert_eq!(a.x, 0);
        assert!(a.x + a.width <= b.x);
        assert!(b.x + b.width <= c.x);
        assert!(c.x + c.width <= 120);
    }

    #[test]
    fn usability_threshold_is_80x24() {
        assert!(is_usable(area(80, 24)));
        assert!(!is_usable(area(79, 24)));
        assert!(!is_usable(area(80, 23)));
    }
}
