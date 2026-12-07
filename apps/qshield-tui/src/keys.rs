// SPDX-License-Identifier: Apache-2.0
//! Keyboard handling for the TUI.
//!
//! Factored into the library (rather than the binary's event loop) so the compose
//! state machine and its security properties 鈥?masked credential, page shortcuts
//! captured while typing, explicit cancellation 鈥?are unit testable without a
//! terminal. See `tests/tui/compose.rs`.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, ComposeState, Page};

/// File the UAT package writes the demo credential into.
///
/// get-credential.cmd writes it here so the TUI can load it with F2 when the
/// terminal cannot deliver a paste.
pub const CREDENTIAL_FILE: &str = "current-credential.txt";
/// Applies a key event, returning whether the app should quit.
///
/// Compose mode captures the keyboard first, so typing a prompt cannot navigate
/// pages; Esc cancels the form and Ctrl+C always quits.
pub fn handle_key(app: &mut App, key: KeyEvent) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }

    // Compose mode owns the keyboard while active so typing a prompt cannot
    // accidentally navigate pages. Only Ctrl+C (above) escapes unconditionally.
    if app.compose.is_some() {
        return handle_compose_key(app, key);
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => return true,
        KeyCode::Tab | KeyCode::Char('n') => app.next_page(),
        KeyCode::BackTab | KeyCode::Char('p') => app.previous_page(),
        KeyCode::Char('?') => app.goto_page(Page::Help.index()),
        KeyCode::Char(c @ '1'..='6') => {
            app.goto_page(usize::from(c as u8 - b'1'));
        }
        KeyCode::Down | KeyCode::Char('j') => app.scroll_logs_down(1),
        KeyCode::Up | KeyCode::Char('k') => app.scroll_logs_up(1),
        KeyCode::PageDown => app.scroll_logs_down(10),
        KeyCode::PageUp => app.scroll_logs_up(10),
        KeyCode::Char('r') => {
            // The background poller refreshes on its own schedule; pressing `r`
            // simply asks the UI to re-read the newest snapshot immediately,
            // which the loop does each frame anyway.
        }
        // Enter on the Gateway page opens the compose form (UAT ENHANCEMENT-002).
        KeyCode::Enter if app.page == Page::Gateway => {
            app.compose = Some(ComposeState::new());
        }
        _ => {}
    }
    false
}

/// Key handling while the gateway compose form is open.
///
/// Returns `true` when the app should quit. `Esc` cancels the form rather than
/// quitting, so a mis-typed prompt never drops the session.
fn handle_compose_key(app: &mut App, key: KeyEvent) -> bool {
    match key.code {
        KeyCode::Esc => {
            app.compose = None;
        }
        KeyCode::Tab | KeyCode::BackTab => {
            if let Some(c) = app.compose.as_mut() {
                c.toggle_field();
            }
        }
        KeyCode::Backspace => {
            if let Some(c) = app.compose.as_mut() {
                c.active_mut().pop();
            }
        }
        KeyCode::Char(ch) => {
            if let Some(c) = app.compose.as_mut() {
                if !c.sending {
                    let buf = c.active_mut();
                    if buf.chars().count() < 4096 {
                        buf.push(ch);
                    }
                }
            }
        }
        // F2 loads the credential from a file.
        //
        // WHY: in a legacy Windows console (conhost) the terminal never forwards
        // Ctrl+V to a raw-mode application, and right-click paste does not emit a
        // bracketed-paste sequence either. Typing a 64-character credential is not
        // reasonable, so reading it from the file the UAT package writes is the
        // reliable path. Nothing is echoed to screen, logs or diagnostics.
        KeyCode::F(2) => {
            if let Some(c) = app.compose.as_mut() {
                // Look in the working directory first (normal case: the user runs
                // open-tui.cmd from the UAT folder), then next to the executable and
                // one level above it. Deliberately no parent-tree or PATH search:
                // picking up a stale credential from elsewhere could authenticate
                // against the wrong stack.
                let mut candidates: Vec<std::path::PathBuf> =
                    vec![std::path::PathBuf::from(CREDENTIAL_FILE)];
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(dir) = exe.parent() {
                        candidates.push(dir.join(CREDENTIAL_FILE));
                        if let Some(parent) = dir.parent() {
                            candidates.push(parent.join(CREDENTIAL_FILE));
                        }
                    }
                }
                for path in candidates {
                    if let Ok(text) = std::fs::read_to_string(&path) {
                        let cleaned: String = text.chars().filter(|ch| !ch.is_control()).collect();
                        let trimmed = cleaned.trim();
                        if !trimmed.is_empty() {
                            c.credential = trimmed.to_owned();
                            c.field = crate::app::ComposeField::Prompt;
                            break;
                        }
                    }
                }
            }
        }
        // F3 clears the form so a scenario can be re-run quickly.
        KeyCode::F(3) => {
            if let Some(c) = app.compose.as_mut() {
                c.credential.clear();
                c.prompt.clear();
                c.field = crate::app::ComposeField::Credential;
            }
        }
        KeyCode::Enter => {
            let ready = app
                .compose
                .as_ref()
                .is_some_and(ComposeState::is_submittable);
            if ready {
                submit_from_compose(app);
            }
        }
        _ => {}
    }
    false
}

/// Handles a bracketed-paste payload.
///
/// ## Why this is needed
///
/// The demo credential is 64 hex characters. Requiring a user to type it is not
/// reasonable, but terminals do not deliver `Ctrl+V` to a raw-mode application —
/// they deliver the pasted text as `Event::Paste` when bracketed paste is enabled.
///
/// ## Sanitisation
///
/// Terminal paste can carry trailing newlines (pasting a line from a terminal
/// window often appends `\r\n`). A newline inside the credential field would be
/// invisible because the field is masked, producing a confusing "wrong credential"
/// failure. Control characters are therefore stripped and the payload is trimmed.
///
/// The paste is applied to the focused field only, and only while the form is open
/// and not already sending.
pub fn paste_into_compose(app: &mut App, text: &str) {
    let Some(compose) = app.compose.as_mut() else {
        return;
    };
    if compose.sending {
        return;
    }
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned();
    if cleaned.is_empty() {
        return;
    }
    let buf = compose.active_mut();
    if buf.chars().count() + cleaned.chars().count() > 4096 {
        return;
    }
    buf.push_str(&cleaned);
}

/// Sends the composed request to the daemon and stores the verbatim outcome.
///
/// The credential and prompt buffers are cleared immediately after submission so
/// neither lingers in the UI.
fn submit_from_compose(app: &mut App) {
    let Some(c) = app.compose.as_mut() else {
        return;
    };
    c.sending = true;

    let credential = c.credential.clone();
    let prompt = c.prompt.clone();
    c.credential.clear();
    c.prompt.clear();

    // Bounded timeout: an unresponsive daemon becomes an explicit Timeout panel
    // instead of a frozen UI.
    let outcome = crate::invoke::invoke(
        &app.snapshot.addr,
        &credential,
        "provider:stub",
        "stub-1",
        &prompt,
        64,
        Duration::from_secs(10),
    );

    app.last_invoke = Some(outcome);
    // Close the form so the result panel is visible. The outcome is the point of
    // submitting; leaving the form open would hide it behind the compose panel.
    app.compose = None;
}
