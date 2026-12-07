// SPDX-License-Identifier: Apache-2.0
//! Request tracing.
//!
//! A trace records the **outcome** of each gate, never the credential and never
//! the prompt body (which may contain sensitive user data). This is what lets an
//! operator answer "why was this denied?" without creating a new data-exposure
//! surface.

use serde::{Deserialize, Serialize};

/// The outcome recorded for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOutcome {
    /// Served successfully.
    Allowed,
    /// Structurally invalid.
    InvalidRequest,
    /// Authentication failed.
    Unauthenticated,
    /// Policy denied.
    Forbidden,
    /// Batch 5: blocked by the injection / DLP guard.
    BlockedBySecurity,
    /// Egress disabled.
    EgressDisabled,
    /// Rate limited.
    RateLimited,
    /// Provider failed.
    ProviderFailed,
    /// Provider timed out.
    Timeout,
}

impl TraceOutcome {
    /// Stable label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            TraceOutcome::Allowed => "allowed",
            TraceOutcome::InvalidRequest => "invalid_request",
            TraceOutcome::Unauthenticated => "unauthenticated",
            TraceOutcome::Forbidden => "forbidden",
            TraceOutcome::BlockedBySecurity => "blocked_by_security",
            TraceOutcome::EgressDisabled => "egress_disabled",
            TraceOutcome::RateLimited => "rate_limited",
            TraceOutcome::ProviderFailed => "provider_failed",
            TraceOutcome::Timeout => "timeout",
        }
    }

    /// True when the request was served.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        matches!(self, TraceOutcome::Allowed)
    }
}

/// A single request trace record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTrace {
    /// Acting agent id, or `None` when authentication did not succeed.
    pub agent: Option<String>,
    /// Target resource.
    pub resource: String,
    /// Target model.
    pub model: String,
    /// Final outcome.
    pub outcome: TraceOutcome,
    /// Identifier of the rule that permitted the request, when allowed.
    pub rule_id: Option<String>,
    /// Elapsed microseconds.
    pub elapsed_micros: u64,
}

impl RequestTrace {
    /// JSON rendering for the trace log.
    ///
    /// # Errors
    /// Returns the serialization error (unreachable for this struct).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}
