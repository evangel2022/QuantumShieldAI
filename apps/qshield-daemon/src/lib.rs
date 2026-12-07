// SPDX-License-Identifier: Apache-2.0
//! # `qshield-daemon`
//!
//! The QuantumShield AI security daemon.
//!
//! ## Responsibility in Phase 1
//!
//! The daemon is the **single source of truth** that the TUI and CLI observe.
//! In Phase 1 it provides:
//!
//! * a length-bounded, versioned JSON-lines control protocol
//!   ([`qshield_common::protocol`]) over TCP, loopback-only by default;
//! * health reporting per subsystem ([`health`]);
//! * an inventory of the cryptographic primitives this build actually links
//!   ([`crypto_inventory`]), each honestly labelled with how it was validated;
//! * structured logging with secret redaction, plus a ring buffer the TUI reads;
//! * graceful shutdown on `Ctrl-C`.
//!
//! It deliberately does **not** yet hold keys, mediate model calls, or evaluate
//! policy: those are Phase 2 deliverables. Any page that needs such data shows
//! an explicit "not available in Phase 1" marker rather than an invented value.
//!
//! ## Security posture
//!
//! * Binds to loopback unless the operator sets `QSHIELD_ALLOW_NON_LOOPBACK`.
//! * Per-connection read timeout and frame-size cap, so a stuck or hostile
//!   client cannot exhaust memory or hold a task forever.
//! * A connection must complete the `hello` handshake before any other request;
//!   protocol-version mismatches are refused, not tolerated.
//! * Error responses never echo client input.

#![forbid(unsafe_code)]
// Tests are allowed to unwrap/expect: a panicking assertion is how a test fails.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod db;
pub mod features;
pub mod health;

/// Re-exported so the daemon and CLI describe primitives identically.
pub use qshield_crypto_core::inventory as crypto_inventory;
pub mod server;
pub mod uat_credential;

pub use server::{serve, DaemonState, ServeHandle};
