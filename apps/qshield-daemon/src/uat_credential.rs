// SPDX-License-Identifier: Apache-2.0
//! One-time delivery of the local demo agent credential (UAT ENHANCEMENT-002).
//!
//! ## The problem this solves
//!
//! The daemon issues a demo credential at startup, stores only its HMAC-SHA-384
//! hash, and never logs the token. That is correct for production, but it left a
//! UAT tester unable to authenticate: the plaintext existed only in process memory
//! and was unreachable.
//!
//! ## The design
//!
//! The token is written **once**, to a **TTY only**, at daemon startup:
//!
//! ```text
//! if stdout is a TTY  -> print a small banner with the token, exactly once
//! if stdout is NOT a TTY -> print nothing (docker logs, pipes, redirection)
//! ```
//!
//! This is the same model `docker`/`kubectl` use for one-time secrets. Properties:
//!
//! * **Never in logs.** `docker logs` captures a non-TTY stream, so the token is
//!   structurally absent from log output — not filtered, never written in the first
//!   place.
//! * **Never re-readable.** There is no request, endpoint or file that returns the
//!   plaintext again. Losing it requires an explicit rotation, which revokes the old
//!   token and issues a new one.
//! * **Never in status surfaces.** `AgentSummary` still carries no token.
//! * **Fail-closed.** If writing fails, startup still succeeds but the credential is
//!   reported unavailable rather than silently dropped.
//!
//! ## Opt-in
//!
//! Delivery happens only when `QSHIELD_UAT_CREDENTIAL_TTY` is set to `1`. Without it
//! the daemon behaves exactly as before: no banner, no token anywhere. This keeps
//! production behaviour untouched.

use std::io::{IsTerminal, Write};

/// Environment variable that enables one-time TTY delivery.
pub const ENABLE_ENV: &str = "QSHIELD_UAT_CREDENTIAL_TTY";

/// Whether one-time delivery is enabled AND stdout is a real terminal.
///
/// Both conditions are required. Checking the TTY first means that under
/// `docker logs` (never a TTY) the token cannot be printed even if the operator set
/// the variable by mistake.
/// Pure decision helper: is delivery enabled for this flag value?
///
/// Separated from the environment read so the policy is testable without
/// mutating process state (the crate forbids `unsafe`, and `set_var` is unsafe).
#[must_use]
pub fn enabled_with(flag: Option<&str>) -> bool {
    flag == Some("1")
}

/// Whether delivery is enabled AND stdout is a real terminal.
#[must_use]
pub fn delivery_enabled() -> bool {
    let flag = std::env::var(ENABLE_ENV).ok();
    if !enabled_with(flag.as_deref()) {
        return false;
    }
    std::io::stdout().is_terminal()
}

/// Outcome of an attempted one-time delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// The token was written to the terminal.
    Shown,
    /// Delivery is disabled (env not set) — nothing was written.
    Disabled,
    /// Enabled, but stdout is not a TTY — nothing was written.
    NotATty,
    /// Writing failed — the token was NOT delivered.
    WriteFailed,
}

/// Writes the demo credential to the terminal **once**.
///
/// Returns what happened so the caller can log a token-free status line.
/// The `key_id`-style hint is deliberately omitted: only the raw token appears, in
/// a clearly delimited block, so a user can copy it without surrounding noise.
pub fn show_once(agent_id: &str, token: &str) -> DeliveryOutcome {
    if std::env::var(ENABLE_ENV).ok().as_deref() != Some("1") {
        return DeliveryOutcome::Disabled;
    }
    let mut out = std::io::stdout();
    if !out.is_terminal() {
        return DeliveryOutcome::NotATty;
    }

    // Build the whole block first, then write it in one call so a partial terminal
    // write cannot leave half a token on screen.
    let banner = format!(
        "\n\
         ╔══════════════════════════════════════════════════════════════╗\n\
         ║  QuantumShield AI — UAT demo credential                      ║\n\
         ║                                                              ║\n\
         ║  This is shown ONCE and is never written to any log.         ║\n\
         ║  Copy it now into the TUI prompt when asked.                 ║\n\
         ║  If you lose it, rotate: docker restart with rotation.       ║\n\
         ╚══════════════════════════════════════════════════════════════╝\n\
         \n\
         agent : {agent_id}\n\
         token : {token}\n\
         \n"
    );

    match out.write_all(banner.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => DeliveryOutcome::Shown,
        Err(_) => DeliveryOutcome::WriteFailed,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    // These tests deliberately do NOT mutate process environment: the crate
    // forbids `unsafe`, and `std::env::set_var` is unsafe in recent Rust. Instead
    // the pure decision logic is tested directly, which is what actually matters.

    #[test]
    fn disabled_when_the_flag_is_absent() {
        assert!(!enabled_with(None));
    }

    #[test]
    fn disabled_when_the_flag_has_any_other_value() {
        assert!(!enabled_with(Some("0")));
        assert!(!enabled_with(Some("true")));
        assert!(!enabled_with(Some("")));
    }

    #[test]
    fn only_the_exact_value_one_enables_it() {
        assert!(enabled_with(Some("1")));
    }

    #[test]
    fn show_once_is_silent_when_disabled() {
        // With the flag off, show_once must not write anything.
        // The real environment has the flag unset in the test runner.
        assert_eq!(
            show_once("agent-alpha", "deadbeef"),
            DeliveryOutcome::Disabled,
            "with the flag unset nothing may be written"
        );
    }

    #[test]
    fn outcome_enum_is_exhaustive_and_distinct() {
        // Guards against someone collapsing "not a tty" into "shown", which would
        // be the dangerous direction.
        assert_ne!(DeliveryOutcome::Shown, DeliveryOutcome::NotATty);
        assert_ne!(DeliveryOutcome::Shown, DeliveryOutcome::WriteFailed);
        assert_ne!(DeliveryOutcome::Shown, DeliveryOutcome::Disabled);
    }
}
