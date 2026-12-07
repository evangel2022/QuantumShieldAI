// SPDX-License-Identifier: Apache-2.0
//! Policy errors.
//!
//! Every variant is safe to display: none contains policy rule bodies, SQL,
//! filesystem paths, or credentials.

use thiserror::Error;

/// Errors produced while loading or validating policy.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The policy document was not valid JSON or had the wrong shape.
    #[error("policy document is not valid")]
    Malformed,

    /// A rule was structurally invalid (empty id, empty subject/action/resource).
    #[error("rule '{rule_id}' is invalid: {reason}")]
    InvalidRule {
        /// Offending rule identifier, or `<unnamed>`.
        rule_id: String,
        /// Reason the rule was rejected.
        reason: &'static str,
    },

    /// Two rules share the same identifier.
    #[error("duplicate rule id '{0}'")]
    DuplicateRuleId(String),

    /// A shipped default attempted to use a wildcard grant.
    #[error("wildcard grants are not permitted in the shipped default rule set")]
    WildcardNotPermitted,

    /// The repository backing the engine failed.
    #[error("policy source unavailable")]
    Unavailable,
}
