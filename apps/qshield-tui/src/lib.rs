// SPDX-License-Identifier: Apache-2.0
//! # `qshield-tui`
//!
//! The QuantumShield AI terminal user interface.
//!
//! ## Structure
//!
//! * [`app`] — UI state machine: which page is visible, what data has arrived.
//! * [`client`] — background thread that keeps a daemon connection and publishes
//!   snapshots. The render loop never blocks on I/O.
//! * [`pages`] — one render function per page.
//! * [`ui`] — chrome (header, status bar, key hints) and the too-small panel.
//!
//! ## Honesty rules enforced here
//!
//! * A page with no daemon connection renders an explicit *disconnected* state;
//!   it never shows zeroed counters that could be read as measurements.
//! * Cryptographic validation status is rendered verbatim from the daemon's
//!   inventory, including the "not a FIPS-validated module" caveat.
//! * Anything that is a Phase 2 feature is labelled as unavailable, not simulated.

#![forbid(unsafe_code)]
// Tests are allowed to unwrap/expect: a panicking assertion is how a test fails.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![deny(missing_docs)]

pub mod app;
pub mod client;
pub mod invoke;
pub mod keys;
pub mod pages;
pub mod ui;

pub use app::{App, Page};
pub use keys as keys_mod;
pub use keys::{handle_key, paste_into_compose};
