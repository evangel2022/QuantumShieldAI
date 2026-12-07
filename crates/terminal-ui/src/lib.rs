// SPDX-License-Identifier: Apache-2.0
//! # `qshield-terminal-ui`
//!
//! Terminal lifecycle and rendering primitives shared by QuantumShield TUI
//! binaries.
//!
//! ## Why this crate exists
//!
//! The single worst TUI failure mode is **leaving the user's terminal broken**:
//! raw mode still active, the alternate screen still showing, a hidden cursor.
//! This crate makes that outcome structurally hard:
//!
//! 1. [`TerminalSession::enter`] is the *only* way to take control of the
//!    terminal. It returns a [`TerminalSession`] guard.
//! 2. The guard's [`Drop`] implementation restores the terminal unconditionally.
//!    Normal exit, early `?` return, and unwinding all run it.
//! 3. [`TerminalSession::install_panic_hook`] additionally installs a panic hook
//!    that restores the terminal *before* the panic message is printed, so the
//!    user sees a readable message instead of a garbled screen.
//! 4. Restoration is **idempotent**: calling it twice is harmless.
//!
//! Violent termination (`SIGKILL`, power loss) cannot run any code; for that
//! case the TUI ships a small reset escape sequence in its error message
//! (`reset_terminal_hint`), which the user can pipe to their shell.
//!
//! ## Minimum size
//!
//! QuantumShield supports an **80×24** terminal, the classic VT100 default. All
//! layouts in [`layout`] are designed and tested at that size; below it the TUI
//! renders a single, readable "terminal too small" panel rather than a garbled
//! frame.

#![forbid(unsafe_code)]
// Tests are allowed to unwrap/expect: a panicking assertion is how a test fails.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod layout;
pub mod session;
pub mod widgets;

pub use session::{reset_terminal_hint, restore_terminal, TerminalSession, MIN_HEIGHT, MIN_WIDTH};

/// Smallest terminal QuantumShield supports: 80 columns.
pub const MIN_COLS: u16 = MIN_WIDTH;
/// Smallest terminal QuantumShield supports: 24 rows.
pub const MIN_ROWS: u16 = MIN_HEIGHT;
