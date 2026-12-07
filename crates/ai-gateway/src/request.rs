// SPDX-License-Identifier: Apache-2.0
//! Request shape and resource limits.
//!
//! Limits are enforced **before** authentication and authorization so that an
//! oversized request cannot consume work or memory.

use serde::{Deserialize, Serialize};

use crate::error::GatewayError;

/// Hard limits applied to inbound requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum prompt length in bytes.
    pub max_prompt_bytes: usize,
    /// Maximum number of completion tokens a caller may request.
    pub max_tokens: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_prompt_bytes: 64 * 1024,
            max_tokens: 4096,
        }
    }
}

/// An inbound gateway request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRequest {
    /// Agent credential presented by the caller (never logged).
    #[serde(skip)]
    pub credential: String,
    /// Acted-on resource, e.g. `provider:stub`.
    pub resource: String,
    /// The model identifier to invoke.
    pub model: String,
    /// The prompt text.
    pub prompt: String,
    /// Requested completion length.
    pub max_tokens: u32,
}

impl GatewayRequest {
    /// Structural validation against `limits`.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidRequest`] for any structural violation.
    pub fn validate(&self, limits: &Limits) -> Result<(), GatewayError> {
        if self.credential.trim().is_empty()
            || self.resource.trim().is_empty()
            || self.model.trim().is_empty()
            || self.prompt.trim().is_empty()
        {
            return Err(GatewayError::InvalidRequest);
        }
        if self.prompt.len() > limits.max_prompt_bytes {
            return Err(GatewayError::InvalidRequest);
        }
        if self.max_tokens == 0 || self.max_tokens > limits.max_tokens {
            return Err(GatewayError::InvalidRequest);
        }
        Ok(())
    }

    /// A redacted view suitable for logging: no credential, prompt truncated.
    #[must_use]
    pub fn redacted_summary(&self) -> String {
        let preview: String = self.prompt.chars().take(32).collect();
        format!(
            "resource={} model={} max_tokens={} prompt[{}]={:?}",
            self.resource,
            self.model,
            self.max_tokens,
            self.prompt.len(),
            preview
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> GatewayRequest {
        GatewayRequest {
            credential: "cred".into(),
            resource: "provider:stub".into(),
            model: "stub-1".into(),
            prompt: "hello".into(),
            max_tokens: 16,
        }
    }

    #[test]
    fn valid_request_passes() {
        assert!(req().validate(&Limits::default()).is_ok());
    }

    #[test]
    fn empty_fields_rejected() {
        for mutate in [
            |r: &mut GatewayRequest| r.credential.clear(),
            |r: &mut GatewayRequest| r.resource.clear(),
            |r: &mut GatewayRequest| r.model.clear(),
            |r: &mut GatewayRequest| r.prompt.clear(),
        ] {
            let mut r = req();
            mutate(&mut r);
            assert_eq!(
                r.validate(&Limits::default()),
                Err(GatewayError::InvalidRequest)
            );
        }
    }

    #[test]
    fn oversized_prompt_rejected() {
        let mut r = req();
        r.prompt = "x".repeat(65 * 1024);
        assert!(r.validate(&Limits::default()).is_err());
    }

    #[test]
    fn token_bounds_enforced() {
        let limits = Limits::default();
        let mut r = req();
        r.max_tokens = 0;
        assert!(r.validate(&limits).is_err());
        r.max_tokens = limits.max_tokens + 1;
        assert!(r.validate(&limits).is_err());
        r.max_tokens = limits.max_tokens;
        assert!(r.validate(&limits).is_ok());
    }

    #[test]
    fn redacted_summary_hides_credential() {
        let r = req();
        let s = r.redacted_summary();
        assert!(!s.contains("cred"), "credential leaked: {s}");
        assert!(s.contains("model=stub-1"));
    }
}
