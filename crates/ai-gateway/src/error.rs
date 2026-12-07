// SPDX-License-Identifier: Apache-2.0
//! Gateway errors.
//!
//! **Safe by construction:** every message is a fixed, non-sensitive string.
//! No variant carries a credential, a provider error body, or a DSN, so an error
//! can be returned to a client or written to a log without redaction risk.

use thiserror::Error;

/// A gateway failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// The request was structurally invalid (empty prompt, oversized field).
    #[error("invalid request")]
    InvalidRequest,

    /// Authentication failed: unknown, revoked or expired credential.
    ///
    /// Deliberately uniform — the cause is not disclosed to the caller.
    #[error("authentication failed")]
    Unauthenticated,

    /// The policy engine denied the request, or policy was unavailable.
    #[error("authorization denied")]
    Forbidden,

    /// Batch 5: the security guard (injection / DLP) blocked the request.
    #[error("blocked by security policy")]
    BlockedBySecurity,

    /// Egress is disabled, so no provider call may be made.
    #[error("egress disabled")]
    EgressDisabled,

    /// The provider call failed. The provider's raw error body is never surfaced.
    #[error("provider call failed")]
    ProviderFailed,

    /// The provider call exceeded the configured timeout.
    #[error("provider call timed out")]
    Timeout,

    /// The rate limit for this agent was exceeded.
    #[error("rate limit exceeded")]
    RateLimited,
}

impl GatewayError {
    /// Stable, non-sensitive code suitable for a protocol response.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            GatewayError::InvalidRequest => "gateway_invalid_request",
            GatewayError::Unauthenticated => "gateway_unauthenticated",
            GatewayError::Forbidden => "gateway_forbidden",
            GatewayError::BlockedBySecurity => "gateway_blocked_by_security",
            GatewayError::EgressDisabled => "gateway_egress_disabled",
            GatewayError::ProviderFailed => "gateway_provider_failed",
            GatewayError::Timeout => "gateway_timeout",
            GatewayError::RateLimited => "gateway_rate_limited",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_secret_free() {
        let all = [
            GatewayError::InvalidRequest,
            GatewayError::Unauthenticated,
            GatewayError::Forbidden,
            GatewayError::EgressDisabled,
            GatewayError::ProviderFailed,
            GatewayError::Timeout,
            GatewayError::RateLimited,
        ];
        let mut codes: Vec<&str> = all.iter().map(GatewayError::code).collect();
        codes.sort_unstable();
        let mut deduped = codes.clone();
        deduped.dedup();
        assert_eq!(codes.len(), deduped.len());

        for e in all {
            let text = format!("{e}").to_lowercase();
            for bad in ["password", "token", "postgres://", "sk-", "api_key"] {
                assert!(!text.contains(bad), "{text} leaked {bad}");
            }
        }
    }
}
