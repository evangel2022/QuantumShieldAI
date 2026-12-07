// SPDX-License-Identifier: Apache-2.0
//! Rule model and validation.

use serde::{Deserialize, Serialize};

use crate::error::PolicyError;
use crate::model::{ContextValue, Request};

/// Whether a rule grants or refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    /// Permit a matching request.
    Allow,
    /// Refuse a matching request. Takes precedence over allow rules.
    Deny,
}

/// A constraint on a context attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    /// Attribute name.
    pub key: String,
    /// Required value.
    pub value: ContextValue,
}

/// A single policy rule.
///
/// `subject`, `action` and `resource` are matched **exactly** unless the field is
/// `"*"`. A `"*"` in a *shipped default* rule set is rejected at load time; it is
/// only meaningful in operator-supplied policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Stable identifier, unique within a rule set.
    pub id: String,
    /// `allow` or `deny`.
    pub effect: RuleEffect,
    /// Subject glob or exact identifier.
    pub subject: String,
    /// Action glob or exact identifier.
    pub action: String,
    /// Resource glob or exact identifier.
    pub resource: String,
    /// Optional additional constraints, all of which must hold.
    #[serde(default)]
    pub constraints: Vec<Constraint>,
}

impl Rule {
    /// True when the rule matches the request (ignoring effect precedence).
    #[must_use]
    pub fn matches(&self, request: &Request) -> bool {
        matches_identifier(&self.subject, request.subject.as_str())
            && matches_identifier(&self.action, request.action.as_str())
            && matches_identifier(&self.resource, request.resource.as_str())
            && self
                .constraints
                .iter()
                .all(|c| request.context.get(&c.key) == Some(&c.value))
    }

    /// Structural validation.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidRule`] for an empty or malformed field.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let id = if self.id.trim().is_empty() {
            "<unnamed>".to_owned()
        } else {
            self.id.clone()
        };
        if self.id.trim().is_empty() {
            return Err(PolicyError::InvalidRule {
                rule_id: id,
                reason: "empty id",
            });
        }
        for (field, value) in [
            ("subject", &self.subject),
            ("action", &self.action),
            ("resource", &self.resource),
        ] {
            if value.trim().is_empty() {
                return Err(PolicyError::InvalidRule {
                    rule_id: id,
                    reason: match field {
                        "subject" => "empty subject",
                        "action" => "empty action",
                        _ => "empty resource",
                    },
                });
            }
        }
        Ok(())
    }

    /// True when this rule uses a wildcard grant.
    #[must_use]
    pub fn uses_wildcard(&self) -> bool {
        self.subject == "*" || self.action == "*" || self.resource == "*"
    }
}

/// Matches an exact identifier, or any identifier when the pattern is `*`.
///
/// A trailing `*` (e.g. `model.*`) matches as a prefix. No other glob syntax is
/// supported, deliberately: a tiny, auditable matcher is safer than a general
/// regex engine on a security path.
fn matches_identifier(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

/// An ordered collection of rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    /// The rules.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// An empty rule set. Evaluation against it always denies.
    #[must_use]
    pub fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Parses a rule set from JSON.
    ///
    /// The document **must** be a JSON object with a `rules` array. Any other
    /// top-level shape (array, string, number, null) is rejected rather than
    /// coerced, so a malformed policy file cannot silently become "no rules"
    /// (which would be deny-all — safe — but would also hide a deployment error).
    ///
    /// # Errors
    /// Returns [`PolicyError::Malformed`] or [`PolicyError::DuplicateRuleId`].
    pub fn from_json(json: &str) -> Result<Self, PolicyError> {
        let raw: serde_json::Value =
            serde_json::from_str(json).map_err(|_| PolicyError::Malformed)?;
        if !raw.is_object() || raw.get("rules").is_some_and(|r| !r.is_array()) {
            return Err(PolicyError::Malformed);
        }
        let parsed: RuleSet = serde_json::from_value(raw).map_err(|_| PolicyError::Malformed)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates every rule and rejects duplicate ids.
    ///
    /// # Errors
    /// Returns the first validation failure.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !seen.insert(rule.id.as_str()) {
                return Err(PolicyError::DuplicateRuleId(rule.id.clone()));
            }
        }
        Ok(())
    }

    /// Validates that this rule set is acceptable as a **shipped default**.
    ///
    /// # Errors
    /// Returns [`PolicyError::WildcardNotPermitted`] when any allow rule uses a
    /// wildcard grant — the Batch 1 stop condition.
    pub fn validate_as_default(&self) -> Result<(), PolicyError> {
        self.validate()?;
        for rule in &self.rules {
            if rule.effect == RuleEffect::Allow && rule.uses_wildcard() {
                return Err(PolicyError::WildcardNotPermitted);
            }
        }
        Ok(())
    }

    /// Number of rules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True when the set has no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(id: &str, subj: &str, act: &str, res: &str) -> Rule {
        Rule {
            id: id.to_owned(),
            effect: RuleEffect::Allow,
            subject: subj.to_owned(),
            action: act.to_owned(),
            resource: res.to_owned(),
            constraints: Vec::new(),
        }
    }

    #[test]
    fn exact_and_wildcard_matching() {
        assert!(matches_identifier("alice", "alice"));
        assert!(!matches_identifier("alice", "bob"));
        assert!(matches_identifier("*", "anything"));
        assert!(matches_identifier("model.*", "model.invoke"));
        assert!(!matches_identifier("model.*", "gateway.invoke"));
    }

    #[test]
    fn rule_matches_on_all_three_fields() {
        let r = allow("r1", "alice", "model.invoke", "provider:deepseek");
        let req = Request::new("alice", "model.invoke", "provider:deepseek");
        assert!(r.matches(&req));
        assert!(!r.matches(&Request::new("bob", "model.invoke", "provider:deepseek")));
        assert!(!r.matches(&Request::new("alice", "model.delete", "provider:deepseek")));
    }

    #[test]
    fn constraints_must_all_hold() {
        let mut r = allow("r1", "alice", "a", "b");
        r.constraints.push(Constraint {
            key: "env".into(),
            value: ContextValue::Text("prod".into()),
        });
        let ok =
            Request::new("alice", "a", "b").with_context("env", ContextValue::Text("prod".into()));
        let bad =
            Request::new("alice", "a", "b").with_context("env", ContextValue::Text("dev".into()));
        assert!(r.matches(&ok));
        assert!(!r.matches(&bad));
        // Missing attribute must not match.
        assert!(!r.matches(&Request::new("alice", "a", "b")));
    }

    #[test]
    fn empty_fields_are_rejected() {
        assert!(allow("", "a", "b", "c").validate().is_err());
        assert!(allow("r", "", "b", "c").validate().is_err());
        assert!(allow("r", "a", " ", "c").validate().is_err());
        assert!(allow("r", "a", "b", "").validate().is_err());
    }

    #[test]
    fn duplicate_ids_rejected() {
        let set = RuleSet {
            rules: vec![allow("dup", "a", "b", "c"), allow("dup", "d", "e", "f")],
        };
        assert_eq!(
            set.validate(),
            Err(PolicyError::DuplicateRuleId("dup".into()))
        );
    }

    #[test]
    fn shipped_default_rejects_wildcard_allow() {
        let set = RuleSet {
            rules: vec![allow("wild", "*", "*", "*")],
        };
        assert_eq!(
            set.validate_as_default(),
            Err(PolicyError::WildcardNotPermitted)
        );
    }

    #[test]
    fn shipped_default_rejects_wildcard_action_only() {
        let set = RuleSet {
            rules: vec![allow("wild", "alice", "*", "res")],
        };
        assert!(set.validate_as_default().is_err());
    }

    #[test]
    fn default_may_contain_specific_allow() {
        let set = RuleSet {
            rules: vec![allow("ok", "alice", "model.invoke", "provider:deepseek")],
        };
        assert!(set.validate_as_default().is_ok());
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert_eq!(RuleSet::from_json("{not json"), Err(PolicyError::Malformed));
        assert_eq!(RuleSet::from_json("[]"), Err(PolicyError::Malformed));
    }
}
