// SPDX-License-Identifier: Apache-2.0
//! The evaluation engine.

use std::sync::Arc;

use crate::error::PolicyError;
use crate::model::{Decision, DenyReason, Request};
use crate::repo::PolicyRepo;
use crate::rules::{RuleEffect, RuleSet};

/// Whether the engine currently holds a usable rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineStatus {
    /// Rules loaded successfully; normal evaluation applies.
    Ready,
    /// Rules could not be loaded. **Every** request is denied with
    /// [`DenyReason::PolicyUnavailable`].
    Unavailable {
        /// Redacted reason; never contains rule text or SQL.
        detail: &'static str,
    },
}

/// A policy engine holding an immutable rule snapshot.
///
/// Cloning is cheap (`Arc`); the snapshot is replaced wholesale by [`Engine::reload`].
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Arc<RuleSet>,
    status: EngineStatus,
}

impl Engine {
    /// Builds an engine that already holds `rules`.
    ///
    /// # Errors
    /// Returns the validation error if the rule set is invalid. An invalid set is
    /// never installed; callers must treat the error as deny-all.
    pub fn new(rules: RuleSet) -> Result<Self, PolicyError> {
        rules.validate()?;
        Ok(Self {
            rules: Arc::new(rules),
            status: EngineStatus::Ready,
        })
    }

    /// Builds the shipped default engine: an **empty** rule set, therefore
    /// deny-everything until an operator installs policy.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            rules: Arc::new(RuleSet::empty()),
            status: EngineStatus::Ready,
        }
    }

    /// Builds an engine that fails closed because policy could not be loaded.
    #[must_use]
    pub fn unavailable(detail: &'static str) -> Self {
        Self {
            rules: Arc::new(RuleSet::empty()),
            status: EngineStatus::Unavailable { detail },
        }
    }

    /// Loads rules from `repo` and returns an engine reflecting the outcome.
    ///
    /// A load failure produces a **failing-closed** engine, never one that
    /// silently allows.
    #[must_use]
    pub fn from_repo(repo: &dyn PolicyRepo) -> Self {
        match repo.load() {
            Ok(set) => match Self::new(set) {
                Ok(engine) => engine,
                Err(_) => Self::unavailable("policy validation failed"),
            },
            Err(_) => Self::unavailable("policy source unavailable"),
        }
    }

    /// Reloads rules in place.
    ///
    /// On failure the engine switches to Unavailable and denies everything; it
    /// never retains the previous snapshot as if nothing happened, because a
    /// stale policy could be less restrictive than intended.
    pub fn reload(&mut self, repo: &dyn PolicyRepo) {
        *self = Self::from_repo(repo);
    }

    /// The current status.
    #[must_use]
    pub fn status(&self) -> &EngineStatus {
        &self.status
    }

    /// Number of loaded rules (0 while unavailable).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates a request.
    ///
    /// Precedence: invalid request → deny; engine unavailable → deny; explicit
    /// deny rule → deny; first matching allow rule → allow; otherwise deny.
    #[must_use]
    pub fn evaluate(&self, request: &Request) -> Decision {
        if !request.is_valid() {
            return Decision::Deny {
                reason: DenyReason::InvalidRequest,
            };
        }
        if matches!(self.status, EngineStatus::Unavailable { .. }) {
            return Decision::Deny {
                reason: DenyReason::PolicyUnavailable,
            };
        }

        // Explicit deny wins over any allow.
        if let Some(rule) = self
            .rules
            .rules
            .iter()
            .find(|r| r.effect == RuleEffect::Deny && r.matches(request))
        {
            tracing::debug!(subject = %request.subject.as_str(), action = %request.action.as_str(),
                            rule = %rule.id, "policy: explicit deny");
            return Decision::Deny {
                reason: DenyReason::ExplicitDeny,
            };
        }

        // First matching allow permits.
        if let Some(rule) = self
            .rules
            .rules
            .iter()
            .find(|r| r.effect == RuleEffect::Allow && r.matches(request))
        {
            tracing::debug!(subject = %request.subject.as_str(), action = %request.action.as_str(),
                            rule = %rule.id, "policy: allow");
            return Decision::Allow {
                rule_id: rule.id.clone(),
            };
        }

        // Default deny.
        Decision::Deny {
            reason: DenyReason::NoMatchingRule,
        }
    }
}
