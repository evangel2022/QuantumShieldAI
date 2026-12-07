// SPDX-License-Identifier: Apache-2.0
//! Request and decision types.
//!
//! Nothing here carries secrets. `Debug` implementations are safe to log: they
//! render identifiers, not credentials.

use serde::{Deserialize, Serialize};

/// The acting principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Subject(pub String);

impl Subject {
    /// Creates a subject.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The subject identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The action being attempted, e.g. `model.invoke`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Action(pub String);

impl Action {
    /// Creates an action.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The action identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The resource being acted upon, e.g. `provider:deepseek`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resource(pub String);

impl Resource {
    /// Creates a resource.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The resource identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A context attribute value.
///
/// Kept deliberately small: strings, integers and booleans cover the Batch 1
/// policy model without introducing type-coercion surprises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContextValue {
    /// A string attribute.
    Text(String),
    /// An integer attribute.
    Integer(i64),
    /// A boolean attribute.
    Boolean(bool),
}

impl ContextValue {
    /// Compares this value to a required string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ContextValue::Text(s) => Some(s),
            _ => None,
        }
    }

    /// Compares this value to a required integer.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            ContextValue::Integer(i) => Some(*i),
            _ => None,
        }
    }

    /// Compares this value to a required boolean.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            ContextValue::Boolean(b) => Some(*b),
            _ => None,
        }
    }
}

/// Why a request was denied.
///
/// **Deliberately opaque:** this enum is the only denial detail exposed, so a
/// caller cannot learn rule contents, table names or SQL from a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    /// No rule matched — the default-deny outcome.
    NoMatchingRule,
    /// An explicit deny rule matched.
    ExplicitDeny,
    /// The rule set could not be loaded; the engine fails closed.
    PolicyUnavailable,
    /// The request was structurally invalid (empty identifiers).
    InvalidRequest,
}

impl DenyReason {
    /// Stable machine-readable code, safe to return to a client.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            DenyReason::NoMatchingRule => "policy_no_matching_rule",
            DenyReason::ExplicitDeny => "policy_explicit_deny",
            DenyReason::PolicyUnavailable => "policy_unavailable",
            DenyReason::InvalidRequest => "policy_invalid_request",
        }
    }
}

/// The outcome of evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "decision")]
pub enum Decision {
    /// The request is permitted by a specific rule.
    Allow {
        /// Identifier of the permitting rule.
        rule_id: String,
    },
    /// The request is refused.
    Deny {
        /// Machine-readable reason.
        reason: DenyReason,
    },
}

impl Decision {
    /// True only for [`Decision::Allow`].
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    /// The reasoning code, safe for logs and clients.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Decision::Allow { rule_id } => rule_id.as_str(),
            Decision::Deny { reason } => reason.code(),
        }
    }
}

/// A policy evaluation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Who is acting.
    pub subject: Subject,
    /// What is being attempted.
    pub action: Action,
    /// On what.
    pub resource: Resource,
    /// Optional contextual attributes for rule constraints.
    #[serde(default)]
    pub context: std::collections::BTreeMap<String, ContextValue>,
}

impl Request {
    /// Builds a request with no context.
    #[must_use]
    pub fn new(
        subject: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            subject: Subject::new(subject),
            action: Action::new(action),
            resource: Resource::new(resource),
            context: std::collections::BTreeMap::new(),
        }
    }

    /// Adds a context attribute.
    #[must_use]
    pub fn with_context(mut self, key: impl Into<String>, value: ContextValue) -> Self {
        self.context.insert(key.into(), value);
        self
    }

    /// Structural validation. A request with an empty subject, action or
    /// resource is invalid and must be denied without evaluating rules.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.subject.0.trim().is_empty()
            && !self.action.0.trim().is_empty()
            && !self.resource.0.trim().is_empty()
    }
}
