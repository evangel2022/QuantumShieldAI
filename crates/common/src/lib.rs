// SPDX-License-Identifier: Apache-2.0
//! # `qshield-common`
//!
//! Shared foundation for the QuantumShield AI Community Edition.
//!
//! This crate deliberately contains **no** application logic. It provides the
//! pieces every binary in the workspace needs to agree on:
//!
//! | Module          | Responsibility                                            |
//! |-----------------|-----------------------------------------------------------|
//! | [`protocol`]    | Versioned TUI <-> daemon wire protocol (JSON lines).      |
//! | [`config`]      | Fail-closed configuration loading from the environment.   |
//! | [`logging`]     | Structured logging with secret redaction and audit sink.  |
//! | [`redact`]      | The single redaction policy used before anything is logged.|
//! | [`error`]       | Typed error surface shared by all crates.                 |
//!
//! ## Security posture
//!
//! * Secrets never enter log records: every value that leaves the process
//!   through [`logging`] passes through [`redact::Redactor`].
//! * Configuration is parsed fail-closed; an unrecognised or unsafe value
//!   aborts startup rather than silently degrading security.
//! * The wire protocol is explicitly versioned so that a TUI and a daemon of
//!   incompatible builds refuse to talk to each other instead of
//!   misinterpreted messages.

#![forbid(unsafe_code)]
// Tests are allowed to unwrap/expect: a panicking assertion is how a test fails.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod config;
pub mod error;
pub mod logging;
pub mod protocol;
pub mod redact;

pub use config::Config;
pub use error::{Error, Result};

/// The product version, sourced from `Cargo.toml` at compile time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The wire protocol version.
///
/// Bump the major component whenever a message is removed or its meaning
/// changes. A TUI and daemon with different [`PROTOCOL_VERSION`] values refuse
/// to communicate.
pub const PROTOCOL_VERSION: u16 = 1;

/// Product name used in user-visible strings and log records.
pub const PRODUCT_NAME: &str = "QuantumShield AI";

/// Default loopback listen address for the daemon.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:7847";
