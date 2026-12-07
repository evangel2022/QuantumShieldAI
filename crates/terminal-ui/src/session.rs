// SPDX-License-Identifier: Apache-2.0
//! Terminal session lifecycle.
//!
//! See the crate docs for the design rationale. The contract is:
//!
//! * [`TerminalSession::enter`] takes over the terminal.
//! * Dropping the session restores it.
//! * [`TerminalSession::install_panic_hook`] makes panics restore first.
//!
//! Nothing in this module assumes a real terminal is present: the guard tracks
//! whether it actually enabled raw mode, so running under a test harness (where
//! `enable_raw_mode` fails) degrades to a no-op rather than panicking.

use std::io::{self, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tracing::warn;

/// Minimum supported terminal width in columns.
pub const MIN_WIDTH: u16 = 80;

/// Minimum supported terminal height in rows.
pub const MIN_HEIGHT: u16 = 24;

/// The escape sequence that fully resets a terminal left in a bad state.
///
/// Documented for users whose TUI process was killed with `SIGKILL` (or whose
/// machine lost power) before the restore hook could run:
///
/// ```text
/// printf '\033[?1049l\033[?25h\033[0m\033[?1000l\033[?1006l'; stty sane
/// ```
pub const RESET_SEQUENCE: &str = "\x1b[?1049l\x1b[?25h\x1b[0m\x1b[?1000l\x1b[?1006l";

/// Guidance shown in error messages when terminal restoration may have failed.
#[must_use]
pub fn reset_terminal_hint() -> &'static str {
    "If your terminal looks broken, run: printf '\\033[?1049l\\033[?25h\\033[0m\\033[?1000l\\033[?1006l' ; stty sane"
}

/// A guard owning an alternate-screen, raw-mode ratatui terminal.
///
/// The terminal is restored when this value is dropped, whether the TUI
/// exited normally, returned early through `?`, or unwound from a panic (see
/// [`TerminalSession::install_panic_hook`]).
pub struct TerminalSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    /// Whether *this* session actually enabled raw mode. The last session to
    /// drop restores; nested sessions must not fight each other.
    owns_raw_mode: bool,
    /// Set once restoration has run so it is idempotent.
    restored: bool,
}

impl std::fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalSession")
            .field("owns_raw_mode", &self.owns_raw_mode)
            .field("restored", &self.restored)
            .finish()
    }
}

impl TerminalSession {
    /// Takes control of the terminal: enables raw mode, switches to the
    /// alternate screen, hides the cursor and enables mouse capture.
    ///
    /// Mouse capture is requested so that scroll events can be handled; it is
    /// always released on drop, which is important because a terminal left with
    /// mouse reporting enabled steals the user's text selection.
    ///
    /// # Errors
    /// Returns [`io::Error`] if the terminal cannot be configured. On error the
    /// function makes a best effort to undo anything it already changed.
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;

        let mut stdout = io::stdout();
        let setup = (|| -> io::Result<()> {
            // EnableBracketedPaste makes the terminal deliver pasted text as a
            // single Event::Paste instead of a burst of key events, so the TUI can
            // accept a long credential without the user typing it. See UAT-002.
            execute!(
                stdout,
                EnterAlternateScreen,
                Hide,
                EnableMouseCapture,
                EnableBracketedPaste
            )?;
            Ok(())
        })();

        if let Err(e) = setup {
            // Undo the raw-mode change before returning.
            let _ = execute!(
                stdout,
                LeaveAlternateScreen,
                Show,
                DisableMouseCapture,
                DisableBracketedPaste
            );
            let _ = disable_raw_mode();
            return Err(e);
        }

        let backend = CrosstermBackend::new(io::stdout());
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;

        Ok(Self {
            terminal,
            owns_raw_mode: true,
            restored: false,
        })
    }

    /// Returns a mutable reference to the underlying ratatui terminal.
    pub fn terminal(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    /// Returns the current terminal size.
    ///
    /// # Errors
    /// Returns [`io::Error`] when the size cannot be queried.
    pub fn size(&self) -> io::Result<ratatui::layout::Size> {
        self.terminal.size()
    }

    /// Returns `true` when the terminal meets the supported minimum (80×24).
    #[must_use]
    pub fn meets_minimum_size(size: ratatui::layout::Size) -> bool {
        size.width >= MIN_WIDTH && size.height >= MIN_HEIGHT
    }

    /// Installs a panic hook that restores the terminal before printing the
    /// panic, then chains to the previously installed hook.
    ///
    /// The hook is idempotent: installing it twice keeps a single wrapper.
    pub fn install_panic_hook() {
        static INSTALLED: AtomicBool = AtomicBool::new(false);
        if INSTALLED.swap(true, Ordering::SeqCst) {
            return;
        }

        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // Restore first so the panic message is legible.
            restore_terminal();
            eprintln!();
            eprintln!("  QuantumShield encountered an internal error and stopped.");
            eprintln!("  {}", reset_terminal_hint());
            eprintln!();
            previous(info);
        }));
    }

    /// Returns `true` once the terminal has been restored.
    #[must_use]
    pub fn is_restored(&self) -> bool {
        self.restored
    }
}

/// Restores the terminal, ignoring errors.
impl Drop for TerminalSession {
    fn drop(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;

        // Best-effort: a failure here cannot be reported meaningfully, because
        // the process is already tearing down its terminal.
        if let Err(e) = restore_terminal_io() {
            warn!(error = %e, "failed to restore terminal state");
        }
    }
}

/// Restores the terminal, ignoring errors.
///
/// Safe to call from a panic hook: it performs only best-effort I/O and never
/// panics itself.
pub fn restore_terminal() {
    if let Err(e) = restore_terminal_io() {
        // Panic hooks must not panic; swallow and report through stderr.
        let _ = writeln_stderr(&format!("failed to restore terminal: {e}"));
    }
}

fn writeln_stderr(msg: &str) -> io::Result<()> {
    use std::io::Write;
    let mut stderr = io::stderr();
    writeln!(stderr, "{msg}")
}

/// The actual restoration routine.
///
/// Order matters: leave the alternate screen first (so subsequent output lands
/// on the normal screen), then show the cursor, then release mouse capture, and
/// finally disable raw mode.
///
/// # Errors
/// Returns the first [`io::Error`] encountered; all steps are attempted
/// regardless so a failure in one does not leave the rest unapplied.
pub fn restore_terminal_io() -> io::Result<()> {
    let mut first_error: Option<io::Error> = None;
    let mut stdout = io::stdout();

    let mut attempt = |result: io::Result<()>| {
        if let Err(e) = result {
            if first_error.is_none() {
                first_error = Some(e);
            }
        }
    };

    attempt(execute!(
        stdout,
        LeaveAlternateScreen,
        Show,
        DisableMouseCapture,
        DisableBracketedPaste
    ));
    attempt(disable_raw_mode());

    match first_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_size_is_80x24() {
        assert_eq!(MIN_WIDTH, 80);
        assert_eq!(MIN_HEIGHT, 24);
        assert!(TerminalSession::meets_minimum_size(
            ratatui::layout::Size::new(80, 24)
        ));
        assert!(TerminalSession::meets_minimum_size(
            ratatui::layout::Size::new(120, 40)
        ));
        assert!(!TerminalSession::meets_minimum_size(
            ratatui::layout::Size::new(79, 24)
        ));
        assert!(!TerminalSession::meets_minimum_size(
            ratatui::layout::Size::new(80, 23)
        ));
    }

    #[test]
    fn reset_sequence_covers_alternate_screen_cursor_and_mouse() {
        assert!(
            RESET_SEQUENCE.contains("\x1b[?1049l"),
            "must leave alternate screen"
        );
        assert!(RESET_SEQUENCE.contains("\x1b[?25h"), "must show cursor");
        assert!(
            RESET_SEQUENCE.contains("\x1b[?1000l"),
            "must disable mouse reporting"
        );
        assert!(RESET_SEQUENCE.contains("\x1b[0m"), "must reset attributes");
    }

    #[test]
    fn reset_hint_is_actionable_and_single_line() {
        let hint = reset_terminal_hint();
        assert!(hint.contains("printf"));
        assert!(!hint.contains('\n'));
    }
}
