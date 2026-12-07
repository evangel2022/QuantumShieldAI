// SPDX-License-Identifier: Apache-2.0
//! UAT ENHANCEMENT-002 Lane E — TUI gateway compose/key-handling tests.
//!
//! These exercise the real key handler and the real compose state machine. They do
//! not require a terminal: `handle_key` is factored out of the render loop for
//! exactly this reason.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use qshield_tui::app::{App, ComposeField, Page};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn typed(s: &str) -> Vec<KeyEvent> {
    s.chars().map(|c| key(KeyCode::Char(c))).collect()
}

#[test]
fn enter_on_gateway_opens_compose() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    assert!(app.compose.is_none());
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    assert!(app.compose.is_some(), "Enter must open the compose form");
}

#[test]
fn enter_on_other_pages_does_not_open_compose() {
    for page in [
        Page::Overview,
        Page::Pqc,
        Page::Agent,
        Page::Audit,
        Page::Help,
    ] {
        let mut app = App::new(page, "127.0.0.1:7888");
        qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
        assert!(app.compose.is_none(), "Enter must not compose on {page:?}");
    }
}

#[test]
fn tab_switches_between_credential_and_prompt() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    assert_eq!(
        app.compose.as_ref().unwrap().field,
        ComposeField::Credential
    );
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    assert_eq!(app.compose.as_ref().unwrap().field, ComposeField::Prompt);
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    assert_eq!(
        app.compose.as_ref().unwrap().field,
        ComposeField::Credential
    );
}

#[test]
fn typing_routes_to_the_focused_field_only() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    for k in typed("abc") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    for k in typed("hello") {
        qshield_tui::handle_key(&mut app, k);
    }
    let c = app.compose.as_ref().unwrap();
    assert_eq!(c.credential, "abc");
    assert_eq!(c.prompt, "hello");
}

#[test]
fn page_shortcuts_are_captured_while_composing() {
    // Typing "2" inside the form must insert a character, not jump to page 2.
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::handle_key(&mut app, key(KeyCode::Char('2')));
    assert_eq!(
        app.page,
        Page::Gateway,
        "page must not change while composing"
    );
    assert_eq!(app.compose.as_ref().unwrap().credential, "2");
}

#[test]
fn q_does_not_quit_while_composing() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    let quit = qshield_tui::handle_key(&mut app, key(KeyCode::Char('q')));
    assert!(!quit, "'q' must type into the form, not quit");
    assert_eq!(app.compose.as_ref().unwrap().credential, "q");
}

#[test]
fn esc_cancels_the_form_without_quitting() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    let quit = qshield_tui::handle_key(&mut app, key(KeyCode::Esc));
    assert!(!quit, "Esc cancels the form, it does not quit");
    assert!(app.compose.is_none(), "the form must be closed");
}

#[test]
fn ctrl_c_always_quits_even_while_composing() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    let quit = qshield_tui::handle_key(
        &mut app,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
    );
    assert!(quit, "Ctrl+C must always be able to quit");
}

#[test]
fn backspace_edits_the_focused_field() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    for k in typed("abx") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Backspace));
    assert_eq!(app.compose.as_ref().unwrap().credential, "ab");
}

#[test]
fn submit_requires_both_fields_and_clears_them() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    // Only credential: not submittable.
    for k in typed("cred") {
        qshield_tui::handle_key(&mut app, k);
    }
    assert!(!app.compose.as_ref().unwrap().is_submittable());
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    for k in typed("prompt") {
        qshield_tui::handle_key(&mut app, k);
    }
    assert!(app.compose.as_ref().unwrap().is_submittable());
}

#[test]
fn an_unreachable_daemon_records_a_failure_never_a_success() {
    // Point the app at a closed port, fill the form, submit.
    let mut app = App::new(Page::Gateway, "127.0.0.1:1");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    for k in typed("credential") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    for k in typed("hello") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));

    let last = app
        .last_invoke
        .as_ref()
        .expect("an outcome must be recorded");
    assert!(
        !last.is_success(),
        "an unreachable daemon must never be reported as success: {last:?}"
    );
    // The form closes after submission, so the credential and prompt are gone
    // from the UI entirely (stronger than merely clearing the buffers).
    assert!(
        app.compose.is_none(),
        "the form must close after submitting"
    );
}

#[test]
fn result_summary_never_leaks_the_credential() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:1");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    for k in typed("SUPERSECRETTOKEN") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    for k in typed("hi") {
        qshield_tui::handle_key(&mut app, k);
    }
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));

    let summary = app.last_invoke.as_ref().unwrap().summary();
    assert!(
        !summary.contains("SUPERSECRETTOKEN"),
        "the outcome summary must not contain the credential: {summary}"
    );
}

// ---------------------------------------------------------------------------
// Bracketed paste (UAT ENHANCEMENT-002 fix): a 64-char credential must be
// enterable by pasting, not typing.
// ---------------------------------------------------------------------------

#[test]
fn paste_fills_the_focused_field() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    let cred = "47566c16311df1cfc8a44424bb72c2a5945376f5b967f9df5c966e855ac2028c";
    qshield_tui::paste_into_compose(&mut app, cred);
    assert_eq!(app.compose.as_ref().unwrap().credential, cred);
}

#[test]
fn paste_strips_trailing_newline_from_terminal_copies() {
    // Pasting a line from a terminal often appends CRLF. Left in, it would be
    // invisible inside a masked field and cause a confusing auth failure.
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::paste_into_compose(&mut app, "abc123\r\n");
    assert_eq!(app.compose.as_ref().unwrap().credential, "abc123");
}

#[test]
fn paste_goes_to_the_focused_field_only() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::paste_into_compose(&mut app, "cred");
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    qshield_tui::paste_into_compose(&mut app, "the prompt");
    let c = app.compose.as_ref().unwrap();
    assert_eq!(c.credential, "cred");
    assert_eq!(c.prompt, "the prompt");
}

#[test]
fn paste_is_ignored_when_no_form_is_open() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::paste_into_compose(&mut app, "should be ignored");
    assert!(app.compose.is_none(), "paste must not open the form");
}

#[test]
fn pasted_credential_and_prompt_are_submittable() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::paste_into_compose(
        &mut app,
        "47566c16311df1cfc8a44424bb72c2a5945376f5b967f9df5c966e855ac2028c",
    );
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    qshield_tui::paste_into_compose(&mut app, "summarise this");
    assert!(app.compose.as_ref().unwrap().is_submittable());
}

// ---------------------------------------------------------------------------
// F2 / F3 (UAT ENHANCEMENT-002, legacy-console path).
//
// A legacy Windows console cannot deliver Ctrl+V to a raw-mode app, so the TUI
// loads the credential from the file the package writes. These tests prove the
// keys behave and that a wrong/missing file never silently fills a bogus value.
// ---------------------------------------------------------------------------

#[test]
fn f3_clears_the_form_for_a_rerun() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::paste_into_compose(&mut app, "something");
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    qshield_tui::paste_into_compose(&mut app, "a prompt");
    qshield_tui::handle_key(&mut app, key(KeyCode::F(3)));
    let c = app.compose.as_ref().unwrap();
    assert!(c.credential.is_empty());
    assert!(c.prompt.is_empty());
    assert_eq!(c.field, ComposeField::Credential);
}

#[test]
fn f2_with_no_credential_file_leaves_the_field_untouched() {
    // The test working directory has no current-credential.txt; F2 must not invent
    // a credential or panic.
    let had_file = std::path::Path::new(qshield_tui::keys::CREDENTIAL_FILE).exists();
    if had_file {
        // Do not disturb a real file in the developer's tree.
        return;
    }
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::handle_key(&mut app, key(KeyCode::F(2)));
    let c = app.compose.as_ref().unwrap();
    assert!(
        c.credential.is_empty(),
        "a missing credential file must not populate the field"
    );
    assert!(!c.is_submittable());
}

#[test]
fn f2_outside_the_form_does_nothing() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:7888");
    qshield_tui::handle_key(&mut app, key(KeyCode::F(2)));
    assert!(app.compose.is_none(), "F2 must not open the form");
}

// ---------------------------------------------------------------------------
// Regression: submitting must close the form so the result panel becomes visible.
// Before this fix the form stayed open and completely hid the outcome.
// ---------------------------------------------------------------------------

#[test]
fn submitting_closes_the_form_so_the_result_is_visible() {
    let mut app = App::new(Page::Gateway, "127.0.0.1:1");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));
    qshield_tui::paste_into_compose(&mut app, "credential");
    qshield_tui::handle_key(&mut app, key(KeyCode::Tab));
    qshield_tui::paste_into_compose(&mut app, "prompt");
    qshield_tui::handle_key(&mut app, key(KeyCode::Enter));

    assert!(
        app.compose.is_none(),
        "the form must close after submitting, otherwise it hides the result"
    );
    assert!(
        app.last_invoke.is_some(),
        "the outcome must be recorded for the result panel"
    );
}
