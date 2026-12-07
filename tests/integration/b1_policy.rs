// SPDX-License-Identifier: Apache-2.0
//! Batch 1 — policy engine behaviour, including the default-deny contract.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_policy_engine::{
    Decision, DenyReason, Engine, EngineStatus, InMemoryRepo, Request, Rule, RuleEffect, RuleSet,
};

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

fn deny(id: &str, subj: &str, act: &str, res: &str) -> Rule {
    Rule {
        effect: RuleEffect::Deny,
        ..allow(id, subj, act, res)
    }
}

fn set(rules: Vec<Rule>) -> RuleSet {
    RuleSet { rules }
}

#[test]
fn empty_policy_denies_everything_by_default() {
    let engine = Engine::deny_all();
    assert_eq!(engine.rule_count(), 0);
    for (s, a, r) in [
        ("alice", "model.invoke", "provider:deepseek"),
        ("root", "admin.all", "system"),
        ("", "x", "y"),
    ] {
        let d = engine.evaluate(&Request::new(s, a, r));
        assert!(!d.is_allowed(), "empty policy must deny {s}/{a}/{r}");
    }
}

#[test]
fn no_matching_rule_denies_with_the_documented_reason() {
    let engine = Engine::new(set(vec![allow(
        "r1",
        "alice",
        "model.invoke",
        "provider:deepseek",
    )]))
    .unwrap();

    let d = engine.evaluate(&Request::new("bob", "model.invoke", "provider:deepseek"));
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::NoMatchingRule
        }
    );
    assert_eq!(d.code(), "policy_no_matching_rule");
}

#[test]
fn explicit_allow_permits_and_names_the_rule() {
    let engine = Engine::new(set(vec![allow(
        "allow-deepseek",
        "alice",
        "model.invoke",
        "provider:deepseek",
    )]))
    .unwrap();
    let d = engine.evaluate(&Request::new("alice", "model.invoke", "provider:deepseek"));
    assert_eq!(
        d,
        Decision::Allow {
            rule_id: "allow-deepseek".into()
        }
    );
}

#[test]
fn deny_overrides_allow() {
    let engine = Engine::new(set(vec![
        allow("a1", "alice", "model.invoke", "provider:deepseek"),
        deny("d1", "alice", "model.invoke", "provider:deepseek"),
    ]))
    .unwrap();
    let d = engine.evaluate(&Request::new("alice", "model.invoke", "provider:deepseek"));
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::ExplicitDeny
        }
    );
}

#[test]
fn deny_overrides_allow_regardless_of_order() {
    // Deny rule listed first AND second: precedence must not depend on order.
    for rules in [
        vec![deny("d", "alice", "a", "b"), allow("a", "alice", "a", "b")],
        vec![allow("a", "alice", "a", "b"), deny("d", "alice", "a", "b")],
    ] {
        let engine = Engine::new(set(rules)).unwrap();
        assert!(!engine
            .evaluate(&Request::new("alice", "a", "b"))
            .is_allowed());
    }
}

#[test]
fn invalid_request_is_denied_before_rule_evaluation() {
    // An allow rule that would match '*' action must still not rescue an invalid request.
    let engine = Engine::new(set(vec![allow("r", "alice", "*", "b")])).unwrap();
    let d = engine.evaluate(&Request::new("alice", "   ", "b"));
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::InvalidRequest
        }
    );
}

#[test]
fn load_failure_fails_closed() {
    let engine = Engine::from_repo(&qshield_policy_engine::FailingRepo);
    assert!(matches!(engine.status(), EngineStatus::Unavailable { .. }));
    let d = engine.evaluate(&Request::new("alice", "model.invoke", "provider:deepseek"));
    assert_eq!(
        d,
        Decision::Deny {
            reason: DenyReason::PolicyUnavailable
        }
    );
}

#[test]
fn reload_failure_switches_to_deny_all() {
    let mut engine = Engine::new(set(vec![allow(
        "r1",
        "alice",
        "model.invoke",
        "provider:deepseek",
    )]))
    .unwrap();
    assert!(engine
        .evaluate(&Request::new("alice", "model.invoke", "provider:deepseek"))
        .is_allowed());

    engine.reload(&qshield_policy_engine::FailingRepo);
    assert!(matches!(engine.status(), EngineStatus::Unavailable { .. }));
    let d = engine.evaluate(&Request::new("alice", "model.invoke", "provider:deepseek"));
    assert!(!d.is_allowed());
    assert_eq!(d.code(), "policy_unavailable");
}

#[test]
fn malformed_policy_is_rejected_and_engine_can_be_built_failing() {
    assert!(RuleSet::from_json("{oops").is_err());
    assert!(Engine::new(set(vec![allow("", "a", "b", "c")])).is_err());
}

#[test]
fn in_memory_repo_round_trip() {
    let repo = InMemoryRepo::new(set(vec![allow("r1", "alice", "a", "b")]));
    let engine = Engine::from_repo(&repo);
    assert_eq!(engine.status(), &EngineStatus::Ready);
    assert!(engine
        .evaluate(&Request::new("alice", "a", "b"))
        .is_allowed());
}

#[test]
fn denial_does_not_leak_internals() {
    let engine = Engine::new(set(vec![allow("secret-rule-name", "alice", "a", "b")])).unwrap();
    let d = engine.evaluate(&Request::new("bob", "a", "b"));
    let rendered = format!("{d:?}");
    // The decision must not name the rule, nor any table/SQL token.
    assert!(!rendered.contains("secret-rule-name"), "{rendered}");
    for leaked in ["SELECT", "policies", "qshield."] {
        assert!(!rendered.contains(leaked), "leaked {leaked} in {rendered}");
    }
}

#[test]
fn wildcard_allow_rejected_in_shipped_default() {
    let s = set(vec![allow("w", "*", "*", "*")]);
    assert!(s.validate_as_default().is_err());
}

#[test]
fn deterministic_across_repeated_evaluation() {
    let engine = Engine::new(set(vec![allow("r1", "alice", "a", "b")])).unwrap();
    let req = Request::new("alice", "a", "b");
    let first = engine.evaluate(&req);
    for _ in 0..100 {
        assert_eq!(engine.evaluate(&req), first);
    }
}

#[test]
fn unavailable_engine_reports_zero_rules() {
    let e = Engine::unavailable("test");
    assert_eq!(e.rule_count(), 0);
}
