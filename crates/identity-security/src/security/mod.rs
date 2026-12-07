// SPDX-License-Identifier: Apache-2.0
//! AI Security: prompt-injection detection and DLP (Batch 5).
//!
//! ## Contract (taskbook Batch 5)
//!
//! | Requirement | Implementation |
//! |---|---|
//! | Detection **before** egress | The gateway calls [`SecurityGuard::inspect`] before its egress gate |
//! | Block-by-default | Any `Block` verdict stops the request; a detector failure also blocks |
//! | No secret echoed in findings | Findings carry kind + offset only, never matched text |
//! | Fail-closed | [`SecurityGuard::unavailable`] blocks everything |
//!
//! ## Design constraints
//!
//! - **No network access.** All detection is local, deterministic pattern matching.
//! - **Untrusted content is never promoted** to instructions: this module *classifies*
//!   text, it never re-emits it as a system/developer directive.
//! - Findings never contain the matched substring, so logging a finding cannot leak
//!   the secret it matched.

pub mod dlp;
pub mod guard;
pub mod injection;

pub use dlp::{DlpFinding, DlpKind, DlpScanner};
pub use guard::{Direction, Finding, FindingKind, SecurityGuard, SecurityVerdict, Severity};
pub use injection::{InjectionFinding, InjectionKind, InjectionScanner};
