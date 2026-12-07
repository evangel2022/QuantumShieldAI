// SPDX-License-Identifier: Apache-2.0
//! QuantumShield AI terminal user interface.
//!
//! ## Event loop
//!
//! Single-threaded and non-blocking:
//!
//! ```text
//! poll keyboard (16 ms)  ->  update App  ->  read poller snapshot  ->  draw
//! ```
//!
//! Keyboard polling uses `crossterm::event::poll` with a short timeout, so the
//! loop reacts to input within a frame while still refreshing daemon data (which
//! arrives asynchronously from a background thread) twice a second.
//!
//! ## Terminal safety
//!
//! The terminal is owned by `qshield_terminal_ui::TerminalSession`, whose `Drop`
//! restores it. A panic hook additionally restores the terminal *before* printing
//! the panic message. See that crate's documentation for the full guarantee and
//! its limits (a `SIGKILL` cannot be intercepted).

use std::process::ExitCode;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use qshield_common::config::Config;
use qshield_common::error::format_error_chain;
use qshield_terminal_ui::{reset_terminal_hint, TerminalSession};
use qshield_tui::app::{App, Page};
use qshield_tui::client::DaemonClientHandle;
use qshield_tui::ui;

/// Keyboard poll timeout; also the approximate frame interval.
const TICK: Duration = Duration::from_millis(16);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("qshield-tui {}", qshield_common::VERSION);
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("QuantumShield AI TUI {}\n", qshield_common::VERSION);
        println!("A terminal user interface for the QuantumShield AI daemon.");
        println!("Tabs: Overview, PQC, Gateway, Agent, Audit, Help (press 1-6).");
        println!("Minimum terminal size: 80x24. Requires no browser.");
        return ExitCode::SUCCESS;
    }

    // Configuration decides which daemon to talk to; failure is not fatal here
    // because the TUI is useful as a diagnostic even without a daemon.
    let addr = match Config::from_env() {
        Ok(cfg) => cfg.bind_addr.to_string(),
        Err(e) => {
            eprintln!(
                "qshield-tui: configuration warning: {}",
                format_error_chain(&e)
            );
            eprintln!(
                "qshield-tui: falling back to {}",
                qshield_common::DEFAULT_BIND_ADDR
            );
            qshield_common::DEFAULT_BIND_ADDR.to_owned()
        }
    };

    let start_page = match args.iter().find_map(|a| a.strip_prefix("--page=")) {
        Some(name) => match page_from_name(name) {
            Some(p) => p,
            None => {
                eprintln!("qshield-tui: unknown page {name:?}");
                eprintln!("valid: overview, pqc, gateway, agent, audit, help");
                return ExitCode::from(64);
            }
        },
        None => Page::Overview,
    };

    match run(start_page, &addr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("qshield-tui: {}", format_error_chain(&e));
            eprintln!("qshield-tui: {}", reset_terminal_hint());
            ExitCode::FAILURE
        }
    }
}

fn page_from_name(name: &str) -> Option<Page> {
    match name.to_ascii_lowercase().as_str() {
        "overview" => Some(Page::Overview),
        "pqc" => Some(Page::Pqc),
        "gateway" => Some(Page::Gateway),
        "agent" => Some(Page::Agent),
        "audit" => Some(Page::Audit),
        "help" => Some(Page::Help),
        _ => None,
    }
}

fn run(start_page: Page, addr: &str) -> std::io::Result<()> {
    // Install the panic hook *before* touching the terminal so that a panic
    // during setup still restores cleanly.
    TerminalSession::install_panic_hook();

    let client = DaemonClientHandle::spawn(addr.to_owned());
    let mut app = App::new(start_page, addr);
    let mut session = TerminalSession::enter()?;

    loop {
        app.set_snapshot(client.snapshot());
        session.terminal().draw(|frame| ui::draw(frame, &app))?;

        if event::poll(TICK)? {
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    if handle_key(&mut app, key) {
                        break;
                    }
                }
                // Bracketed paste: the terminal delivers the whole pasted string as
                // one event. This is how a 64-character credential gets entered
                // without typing it (UAT ENHANCEMENT-002).
                Event::Paste(text) => qshield_tui::paste_into_compose(&mut app, &text),
                // Resize is picked up automatically on the next draw, because
                // ratatui re-reads the backend size each frame.
                Event::Resize(_, _) => {}
                _ => {}
            }
        }

        if app.should_quit {
            break;
        }
    }

    client.shutdown();
    // Explicit restore, though Drop would do it too; this makes the intent
    // visible at the one place where the loop ends normally.
    drop(session);
    Ok(())
}

/// Applies a key event. Returns `true` when the app should quit.
///
/// Separated from the loop so key handling is unit testable without a terminal.
/// Re-exported so the event loop and the tests share one implementation.
pub use qshield_tui::keys::handle_key;

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn quit_keys() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        assert!(handle_key(&mut app, key(KeyCode::Char('q'))));
        assert!(handle_key(&mut app, key(KeyCode::Esc)));
        assert!(handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
        ));
    }

    #[test]
    fn tab_navigation() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.page, Page::Pqc);
        handle_key(&mut app, key(KeyCode::BackTab));
        assert_eq!(app.page, Page::Overview);
    }

    #[test]
    fn number_keys_jump_to_pages() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        handle_key(&mut app, key(KeyCode::Char('4')));
        assert_eq!(app.page, Page::Agent);
        handle_key(&mut app, key(KeyCode::Char('6')));
        assert_eq!(app.page, Page::Help);
    }

    #[test]
    fn question_mark_opens_help() {
        let mut app = App::new(Page::Overview, "127.0.0.1:0");
        handle_key(&mut app, key(KeyCode::Char('?')));
        assert_eq!(app.page, Page::Help);
    }

    #[test]
    fn page_names_parse() {
        assert_eq!(page_from_name("pqc"), Some(Page::Pqc));
        assert_eq!(page_from_name("AUDIT"), Some(Page::Audit));
        assert_eq!(page_from_name("nope"), None);
    }
}
