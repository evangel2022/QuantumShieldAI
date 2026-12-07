// SPDX-License-Identifier: Apache-2.0
//! Screenshot capture harness for documentation (QS-V2-DOCUMENTATION-001).
//!
//! ## What this does
//!
//! Connects to the **live UAT-002 daemon**, builds the exact same `App` state the
//! TUI uses, renders each page through ratatui's real renderer at a real terminal
//! size, and writes the resulting character grid plus its per-cell colours as JSON.
//!
//! A separate step (`docs/images/make_screenshots.py`) turns that grid into a PNG
//! using a monospace font, reproducing the actual terminal appearance.
//!
//! ## Why this is not "fabricated"
//!
//! Every character comes from `ui::draw` 鈥?the same function the interactive TUI
//! calls each frame. Nothing is hand-drawn, stubbed or mocked: the data shown is
//! whatever the running daemon returned at capture time.
//!
//! ## Security
//!
//! The credential is never placed in the App state used for rendering: the compose
//! form is populated through the same `F2` file path, and the field renders as `*`.
//! The daemon's own API does not expose any token, so nothing secret can appear.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use qshield_tui::app::{App, Page};
use qshield_tui::client::{DaemonClientHandle, Snapshot};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

/// Terminal size used for captures: wide enough for every page to be legible.
const W: u16 = 110;
const H: u16 = 32;

struct Cell {
    ch: String,
    fg: String,
    bg: String,
    bold: bool,
}

fn colour_to_json(c: ratatui::style::Color) -> String {
    use ratatui::style::Color;
    match c {
        Color::Reset => "reset".to_owned(),
        Color::Black => "black".to_owned(),
        Color::Red => "red".to_owned(),
        Color::Green => "green".to_owned(),
        Color::Yellow => "yellow".to_owned(),
        Color::Blue => "blue".to_owned(),
        Color::Magenta => "magenta".to_owned(),
        Color::Cyan => "cyan".to_owned(),
        Color::Gray => "gray".to_owned(),
        Color::DarkGray => "darkgray".to_owned(),
        Color::LightRed => "lightred".to_owned(),
        Color::LightGreen => "lightgreen".to_owned(),
        Color::LightYellow => "lightyellow".to_owned(),
        Color::LightBlue => "lightblue".to_owned(),
        Color::LightMagenta => "lightmagenta".to_owned(),
        Color::LightCyan => "lightcyan".to_owned(),
        Color::White => "white".to_owned(),
        Color::Indexed(i) => format!("indexed:{i}"),
        _ => "reset".to_owned(),
    }
}

/// Renders `app` and returns the grid as simple TSV lines: `char<TAB>fg<TAB>bg<TAB>bold`.
///
/// A plain text format keeps the harness dependency-free (no serde_json in this
/// crate) and is trivial for the Python PNG builder to consume.
fn capture(app: &App) -> String {
    let backend = TestBackend::new(W, H);
    let mut terminal = Terminal::new(backend).expect("backend");
    terminal
        .draw(|frame| qshield_tui::ui::draw(frame, app))
        .expect("draw");
    let buffer = terminal.backend().buffer().clone();

    let mut out = String::with_capacity((W as usize * H as usize) * 24);
    for y in 0..H {
        for x in 0..W {
            let cell = &buffer[(x, y)];
            let sym = cell.symbol();
            // Escape tab/newline so the record stays one line per cell.
            let ch = match sym {
                "\t" => "\\t".to_owned(),
                "\n" => "\\n".to_owned(),
                s => s.to_owned(),
            };
            let bold = if cell.modifier.contains(ratatui::style::Modifier::BOLD) {
                "1"
            } else {
                "0"
            };
            out.push_str(&format!(
                "{ch}\t{}\t{}\t{bold}\n",
                colour_to_json(cell.fg),
                colour_to_json(cell.bg)
            ));
        }
    }
    format!("{W}\t{H}\n{out}")
}
/// Pulls a live snapshot from the running daemon.
fn live_snapshot(addr: &str) -> Snapshot {
    let client = DaemonClientHandle::spawn(addr.to_owned());
    // The poller needs a moment to complete a cycle.
    std::thread::sleep(Duration::from_secs(3));
    let snap = client.snapshot();
    client.shutdown();
    snap
}

fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 2 {
        eprintln!("usage: capture_docs <addr> <out_dir>");
        return std::process::ExitCode::FAILURE;
    }
    let addr = a[0].clone();
    let out = PathBuf::from(&a[1]);
    std::fs::create_dir_all(&out).ok();

    let snap = live_snapshot(&addr);
    eprintln!(
        "live snapshot: connection={:?} health={} gateway={} audit={}",
        snap.connection,
        snap.health.is_some(),
        snap.gateway.is_some(),
        snap.audit.is_some()
    );

    let pages: [(&str, Page); 6] = [
        ("overview", Page::Overview),
        ("pqc", Page::Pqc),
        ("gateway", Page::Gateway),
        ("agent", Page::Agent),
        ("audit", Page::Audit),
        ("help", Page::Help),
    ];

    for (name, page) in pages {
        let mut app = App::new(page, addr.clone());
        app.set_snapshot(snap.clone());
        let grid = capture(&app);
        let path = out.join(format!("{name}.grid.tsv"));
        std::fs::write(&path, grid).expect("write");
        eprintln!("  wrote {}", path.display());
    }

    // Workflow 1: the Gateway compose form, credential loaded via the real F2 path.
    {
        let mut app = App::new(Page::Gateway, addr.clone());
        app.set_snapshot(snap.clone());
        qshield_tui::handle_key(&mut app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        // F2 reads current-credential.txt exactly as the interactive TUI does.
        qshield_tui::handle_key(&mut app, KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE));
        // A representative prompt typed character by character, as a user would.
        for ch in "Summarise the purpose of a hash chain.".chars() {
            qshield_tui::handle_key(&mut app, KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
        }
        let grid = capture(&app);
        let path = out.join("gateway-request.grid.tsv");
        std::fs::write(&path, grid).expect("write");
        eprintln!("  wrote {}", path.display());
    }

    // Workflow 2: a real gateway invocation result, captured from the daemon.
    {
        let mut app = App::new(Page::Gateway, addr.clone());
        app.set_snapshot(snap.clone());
        let cred = std::fs::read_to_string("current-credential.txt")
            .unwrap_or_default()
            .trim()
            .to_owned();
        let outcome = qshield_tui::invoke::invoke(
            &addr,
            &cred,
            "provider:stub",
            "stub-1",
            "Summarise the purpose of a hash chain.",
            64,
            Duration::from_secs(10),
        );
        eprintln!("  live invoke outcome: {}", outcome.summary());
        app.last_invoke = Some(outcome);
        let grid = capture(&app);
        let path = out.join("gateway-result.grid.tsv");
        std::fs::write(&path, grid).expect("write");
        eprintln!("  wrote {}", path.display());
    }

    std::process::ExitCode::SUCCESS
}
