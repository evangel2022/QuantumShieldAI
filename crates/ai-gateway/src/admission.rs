// SPDX-License-Identifier: Apache-2.0
//! Admission: the fail-closed gate chain.
//!
//! ## Order
//!
//! ```text
//! validate -> authenticate -> authorize -> egress gate -> provider
//! ```
//!
//! A failure at any stage returns the corresponding error and **does not call the
//! provider**. Tests assert `provider.call_count() == 0` for every denial path.

use std::time::Instant;

use qshield_identity_security::agents::AgentRegistry;
use qshield_identity_security::security::{Direction, SecurityGuard};
use qshield_policy_engine::{ContextValue, Request as PolicyRequest};
use qshield_policy_engine::{Decision, Engine};

use crate::error::GatewayError;
use crate::provider::{CompletionRequest, CompletionResponse, Provider};
use crate::ratelimit::RateDecision;
use crate::request::{GatewayRequest, Limits};
use crate::trace::{RequestTrace, TraceOutcome};

/// Whether the gateway may perform outbound provider calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Egress {
    /// Default. Every provider call is refused.
    Disabled,
    /// Provider calls are permitted (tests use this with a stub only).
    Enabled,
}

/// The authorization action name used for all gateway invocations.
pub const ACTION_INVOKE: &str = "model.invoke";

/// Gateway configuration.
#[derive(Debug, Clone)]
pub struct Admission {
    /// Request limits.
    pub limits: Limits,
    /// Egress policy.
    pub egress: Egress,
    /// Batch 5 security guard. Defaults to a healthy guard; a rule-loading
    /// failure must use `SecurityGuard::unavailable()` to fail closed.
    pub guard: SecurityGuard,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            egress: Egress::Disabled,
            guard: SecurityGuard::new(),
        }
    }
}

/// The outcome of an admitted request.
#[derive(Debug, Clone)]
pub struct AdmissionOutcome {
    /// The provider response, present only on success.
    pub response: Option<CompletionResponse>,
    /// The trace record.
    pub trace: RequestTrace,
}

/// The gateway.
pub struct Gateway<'a> {
    admission: Admission,
    agents: &'a AgentRegistry,
    policy: &'a Engine,
    provider: &'a dyn Provider,
    now_unix: i64,
    limiter: Option<&'a crate::ratelimit::RateLimiter>,
}

impl std::fmt::Debug for Gateway<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway")
            .field("egress", &self.admission.egress)
            .finish_non_exhaustive()
    }
}

impl<'a> Gateway<'a> {
    /// Creates a gateway.
    #[must_use]
    pub fn new(
        admission: Admission,
        agents: &'a AgentRegistry,
        policy: &'a Engine,
        provider: &'a dyn Provider,
        now_unix: i64,
    ) -> Self {
        Self {
            admission,
            agents,
            policy,
            provider,
            now_unix,
            limiter: None,
        }
    }

    /// Attaches a shared rate limiter.
    ///
    /// Share one limiter across every `Gateway` instance; that is what makes the
    /// budget impossible to escape by constructing a new gateway.
    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: &'a crate::ratelimit::RateLimiter) -> Self {
        self.limiter = Some(limiter);
        self
    }

    /// Admits and (if permitted) executes a request.
    ///
    /// Returns the outcome trace alongside either a response or an error. The
    /// trace is returned even on failure so the caller can log an honest reason.
    ///
    /// # Errors
    /// Any [`GatewayError`]; in every case no provider call is made except for
    /// `ProviderFailed` / `Timeout`.
    pub fn handle(
        &self,
        request: &GatewayRequest,
    ) -> (Result<AdmissionOutcome, GatewayError>, RequestTrace) {
        let started = Instant::now();

        let mut trace = RequestTrace {
            agent: None,
            resource: request.resource.clone(),
            model: request.model.clone(),
            outcome: TraceOutcome::InvalidRequest,
            rule_id: None,
            elapsed_micros: 0,
        };

        let finish = |mut tr: RequestTrace, outcome: TraceOutcome| -> RequestTrace {
            tr.outcome = outcome;
            tr.elapsed_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            tr
        };

        // ---- gate 1: structure ----
        if request.validate(&self.admission.limits).is_err() {
            let tr = finish(trace, TraceOutcome::InvalidRequest);
            return (Err(GatewayError::InvalidRequest), tr);
        }

        // ---- gate 2: authentication ----
        let agent = match self.agents.authenticate(&request.credential, self.now_unix) {
            Ok(a) => a,
            Err(_) => {
                // Deliberately do not distinguish unknown/revoked/expired.
                let tr = finish(trace, TraceOutcome::Unauthenticated);
                return (Err(GatewayError::Unauthenticated), tr);
            }
        };
        trace.agent = Some(agent.id.clone());

        // ---- gate 2b: rate limiting (W3 R-4) ----
        // Keyed on the AUTHENTICATED agent id, so no request field, and no new
        // Gateway instance, can escape the bucket.
        if let Some(limiter) = &self.limiter {
            match limiter.check(&agent.id) {
                RateDecision::Allowed { .. } => {}
                RateDecision::Limited { .. } => {
                    let tr = finish(trace, TraceOutcome::RateLimited);
                    return (Err(GatewayError::RateLimited), tr);
                }
            }
        }

        // ---- gate 3: authorization (B1 default-deny) ----
        let policy_req =
            PolicyRequest::new(agent.id.clone(), ACTION_INVOKE, request.resource.clone())
                .with_context("model", ContextValue::Text(request.model.clone()));

        match self.policy.evaluate(&policy_req) {
            Decision::Allow { rule_id } => {
                trace.rule_id = Some(rule_id);
            }
            Decision::Deny { .. } => {
                let tr = finish(trace, TraceOutcome::Forbidden);
                return (Err(GatewayError::Forbidden), tr);
            }
        }

        // ---- gate 4: security (Batch 5 — detection BEFORE egress) ----
        let verdict = self
            .admission
            .guard
            .inspect(&request.prompt, Direction::Inbound);
        if verdict.is_blocked() {
            // Finding kinds are logged; matched text never is.
            let kinds: Vec<&str> = verdict.findings().iter().map(|f| f.kind.as_str()).collect();
            tracing::warn!(agent = %agent.id, findings = ?kinds, "security guard blocked request");
            let tr = finish(trace, TraceOutcome::BlockedBySecurity);
            return (Err(GatewayError::BlockedBySecurity), tr);
        }

        // ---- gate 5: egress ----
        if self.admission.egress == Egress::Disabled {
            let tr = finish(trace, TraceOutcome::EgressDisabled);
            return (Err(GatewayError::EgressDisabled), tr);
        }

        // ---- provider ----
        let completion = CompletionRequest {
            model: request.model.clone(),
            prompt: request.prompt.clone(),
            max_tokens: request.max_tokens,
        };

        match self.provider.complete(&completion) {
            Ok(response) => {
                let tr = finish(trace, TraceOutcome::Allowed);
                let outcome = AdmissionOutcome {
                    response: Some(response),
                    trace: tr.clone(),
                };
                (Ok(outcome), tr)
            }
            Err(GatewayError::Timeout) => {
                let tr = finish(trace, TraceOutcome::Timeout);
                (Err(GatewayError::Timeout), tr)
            }
            Err(_) => {
                let tr = finish(trace, TraceOutcome::ProviderFailed);
                (Err(GatewayError::ProviderFailed), tr)
            }
        }
    }
}
