// SPDX-License-Identifier: Apache-2.0
//! Batch 4 — AI Gateway: fail-closed admission, real policy and identity wiring.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_ai_gateway::{
    Admission, CompletionRequest, Egress, Gateway, GatewayError, GatewayRequest, Limits, Provider,
    StubProvider,
};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::agents::AgentRegistry;
use qshield_policy_engine::{Engine, Rule, RuleEffect, RuleSet};

const NOW: i64 = 1_700_000_000;

fn allow_rule() -> Rule {
    Rule {
        id: "allow-invoke".into(),
        effect: RuleEffect::Allow,
        subject: "agent-a".into(),
        action: "model.invoke".into(),
        resource: "provider:stub".into(),
        constraints: Vec::new(),
    }
}

fn engine_with_allow() -> Engine {
    Engine::new(RuleSet {
        rules: vec![allow_rule()],
    })
    .unwrap()
}

/// Builds a registry with one agent and returns its credential token.
fn registry() -> (AgentRegistry, OsCryptoRng, String) {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "Agent A").unwrap();
    let token = reg
        .issue_credential("agent-a", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();
    (reg, rng, token)
}

fn request(token: &str) -> GatewayRequest {
    GatewayRequest {
        credential: token.to_owned(),
        resource: "provider:stub".into(),
        model: "stub-1".into(),
        prompt: "hello world".into(),
        max_tokens: 16,
    }
}

fn gw<'a>(
    reg: &'a AgentRegistry,
    eng: &'a Engine,
    prov: &'a dyn Provider,
    egress: Egress,
) -> Gateway<'a> {
    Gateway::new(
        Admission {
            limits: Limits::default(),
            egress,
            guard: qshield_identity_security::security::SecurityGuard::new(),
        },
        reg,
        eng,
        prov,
        NOW,
    )
}

// ------------------------- success path -------------------------

#[test]
fn allowed_request_reaches_provider_and_returns_completion() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));

    let outcome = result.expect("allowed");
    assert_eq!(outcome.response.unwrap().model, "stub-1");
    assert_eq!(prov.call_count(), 1, "provider must be called exactly once");
    assert_eq!(trace.outcome.as_str(), "allowed");
    assert_eq!(trace.rule_id.as_deref(), Some("allow-invoke"));
    assert_eq!(trace.agent.as_deref(), Some("agent-a"));
}

// ------------------------- gate 1: structure -------------------------

#[test]
fn invalid_request_is_rejected_before_any_provider_call() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();

    let mut r = request(&token);
    r.prompt.clear();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&r);
    assert_eq!(result.unwrap_err(), GatewayError::InvalidRequest);
    assert_eq!(trace.outcome.as_str(), "invalid_request");
    assert_eq!(prov.call_count(), 0, "provider must NOT be called");
}

#[test]
fn oversized_prompt_rejected() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();
    let mut r = request(&token);
    r.prompt = "x".repeat(65 * 1024);

    let (result, _) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&r);
    assert_eq!(result.unwrap_err(), GatewayError::InvalidRequest);
    assert_eq!(prov.call_count(), 0);
}

// ------------------------- gate 2: authentication -------------------------

#[test]
fn unknown_credential_is_rejected_fail_closed() {
    let (reg, _rng, _token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request("bogus"));
    assert_eq!(result.unwrap_err(), GatewayError::Unauthenticated);
    assert_eq!(trace.outcome.as_str(), "unauthenticated");
    assert!(trace.agent.is_none());
    assert_eq!(prov.call_count(), 0);
}

#[test]
fn revoked_agent_is_rejected_even_with_valid_credential() {
    let (mut reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();
    reg.revoke("agent-a").unwrap();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Unauthenticated);
    assert_eq!(trace.outcome.as_str(), "unauthenticated");
    assert_eq!(prov.call_count(), 0);
}

#[test]
fn expired_credential_is_rejected() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "A").unwrap();
    let token = reg
        .issue_credential("agent-a", Some(NOW), &mut rng) // expires exactly at NOW
        .unwrap()
        .expose()
        .to_owned();

    let eng = engine_with_allow();
    let prov = StubProvider::new();
    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Unauthenticated);
    assert_eq!(trace.outcome.as_str(), "unauthenticated");
    assert_eq!(prov.call_count(), 0);
}

// ------------------------- gate 3: policy -------------------------

#[test]
fn default_deny_blocks_request_when_no_rule_matches() {
    let (reg, _rng, token) = registry();
    let eng = Engine::deny_all(); // B1 default-deny
    let prov = StubProvider::new();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Forbidden);
    assert_eq!(trace.outcome.as_str(), "forbidden");
    assert_eq!(
        prov.call_count(),
        0,
        "policy denial must not reach provider"
    );
}

#[test]
fn policy_for_another_agent_does_not_authorize_this_one() {
    let (reg, _rng, token) = registry();
    let other = Engine::new(RuleSet {
        rules: vec![Rule {
            id: "someone-else".into(),
            effect: RuleEffect::Allow,
            subject: "agent-b".into(), // not the requesting agent
            action: "model.invoke".into(),
            resource: "provider:stub".into(),
            constraints: Vec::new(),
        }],
    })
    .unwrap();
    let prov = StubProvider::new();

    let (result, _) = gw(&reg, &other, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Forbidden);
    assert_eq!(prov.call_count(), 0);
}

#[test]
fn policy_for_another_resource_does_not_authorize_this_one() {
    let (reg, _rng, token) = registry();
    let eng = Engine::new(RuleSet {
        rules: vec![Rule {
            id: "other-resource".into(),
            effect: RuleEffect::Allow,
            subject: "agent-a".into(),
            action: "model.invoke".into(),
            resource: "provider:other".into(),
            constraints: Vec::new(),
        }],
    })
    .unwrap();
    let prov = StubProvider::new();

    let (result, _) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Forbidden);
    assert_eq!(prov.call_count(), 0);
}

#[test]
fn unavailable_policy_engine_denies() {
    let (reg, _rng, token) = registry();
    let eng = Engine::unavailable("test");
    let prov = StubProvider::new();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::Forbidden);
    assert_eq!(trace.outcome.as_str(), "forbidden");
    assert_eq!(prov.call_count(), 0);
}

// ------------------------- gate 4: egress -------------------------

#[test]
fn egress_disabled_by_default_blocks_provider_call() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();

    // Admission::default() has Egress::Disabled — the shipped default.
    let admission = Admission::default();
    assert_eq!(admission.egress, Egress::Disabled);

    let g = Gateway::new(admission, &reg, &eng, &prov, NOW);
    let (result, trace) = g.handle(&request(&token));
    assert_eq!(result.unwrap_err(), GatewayError::EgressDisabled);
    assert_eq!(trace.outcome.as_str(), "egress_disabled");
    assert_eq!(prov.call_count(), 0, "egress-off must prevent the call");
}

// ------------------------- provider errors -------------------------

#[test]
fn provider_failure_is_reported_without_leaking_body() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::failing();

    let (result, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request(&token));
    let err = result.unwrap_err();
    assert_eq!(err, GatewayError::ProviderFailed);
    assert_eq!(trace.outcome.as_str(), "provider_failed");
    // The error text is fixed and safe.
    assert!(!format!("{err}").contains("stub-completion"));
}

// ------------------------- trace safety -------------------------

#[test]
fn trace_never_contains_the_credential_or_prompt_body() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();
    let r = request(&token);

    let (_res, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&r);
    let json = trace.to_json().unwrap();
    assert!(!json.contains(&token), "credential leaked into trace");
    assert!(
        !json.contains("hello world"),
        "prompt body leaked into trace"
    );
    assert!(json.contains("allowed"));
}

#[test]
fn denied_request_still_produces_an_honest_trace() {
    let (reg, _rng, _token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();
    let (_res, trace) = gw(&reg, &eng, &prov, Egress::Enabled).handle(&request("bad"));
    assert_eq!(trace.outcome.as_str(), "unauthenticated");
    assert!(
        trace.agent.is_none(),
        "unauthenticated trace must name no agent"
    );
}

#[test]
fn many_sequential_requests_are_deterministic() {
    let (reg, _rng, token) = registry();
    let eng = engine_with_allow();
    let prov = StubProvider::new();
    let g = gw(&reg, &eng, &prov, Egress::Enabled);
    for _ in 0..50 {
        let (res, _) = g.handle(&request(&token));
        assert!(res.is_ok());
    }
    assert_eq!(prov.call_count(), 50);
    let last: CompletionRequest = prov.last_request().unwrap();
    assert_eq!(last.model, "stub-1");
    assert_eq!(last.max_tokens, 16);
}
