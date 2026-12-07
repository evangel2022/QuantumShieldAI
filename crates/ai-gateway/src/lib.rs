// SPDX-License-Identifier: Apache-2.0
//! # `qshield-ai-gateway` — Batch 4
//!
//! OpenAI-compatible provider abstraction with **fail-closed admission**.
//!
//! ## Admission order (normative)
//!
//! Every request traverses these gates **in order**, and any failure denies:
//!
//! 1. **Structural validation** — empty/oversized fields are rejected.
//! 2. **Authentication** — the presented credential must resolve to an active
//!    agent (`identity-security`). Unknown/revoked/expired ⇒ deny.
//! 3. **Authorization** — the B1 **policy engine** must explicitly allow the
//!    action (`model.invoke`) on the target resource. Default-deny applies.
//! 4. **Egress gate** — provider invocation is disabled unless explicitly enabled.
//!
//! A denial at any gate means **no provider call is attempted**. This is the
//! contract's "fail-closed" requirement, and it is verified by tests that assert
//! the stub provider received nothing.
//!
//! ## Not implemented (deliberately out of Batch 4 scope)
//!
//! - Streaming responses, retry/backoff tuning, multi-provider failover.
//! - Real network egress: [`Egress::Disabled`] is the default and the only mode
//!   exercised by tests.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod admission;
pub mod error;
pub mod provider;
pub mod ratelimit;
pub mod request;
pub mod trace;

pub use admission::{Admission, AdmissionOutcome, Egress, Gateway};
pub use error::GatewayError;
pub use provider::{CompletionRequest, CompletionResponse, Provider, StubProvider};
pub use ratelimit::{RateDecision, RateLimit, RateLimiter};
pub use request::{GatewayRequest, Limits};
pub use trace::{RequestTrace, TraceOutcome};
