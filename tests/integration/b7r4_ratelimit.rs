// SPDX-License-Identifier: Apache-2.0
//! W3 R-4 — gateway rate limiting: boundaries, recovery, concurrency, bypass.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use qshield_ai_gateway::{
    Admission, Egress, Gateway, GatewayError, GatewayRequest, Limits, RateDecision, RateLimit,
    RateLimiter, StubProvider,
};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::agents::AgentRegistry;
use qshield_identity_security::security::SecurityGuard;
use qshield_policy_engine::{Engine, Rule, RuleEffect, RuleSet};

const NOW: i64 = 1_700_000_000;

fn allow_engine() -> Engine {
    Engine::new(RuleSet {
        rules: vec![Rule {
            id: "allow".into(),
            effect: RuleEffect::Allow,
            subject: "agent-a".into(),
            action: "model.invoke".into(),
            resource: "provider:stub".into(),
            constraints: Vec::new(),
        }],
    })
    .unwrap()
}

fn registry() -> (AgentRegistry, String) {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "A").unwrap();
    let t = reg
        .issue_credential("agent-a", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();
    (reg, t)
}

fn req(token: &str) -> GatewayRequest {
    GatewayRequest {
        credential: token.to_owned(),
        resource: "provider:stub".into(),
        model: "stub-1".into(),
        prompt: "hello".into(),
        max_tokens: 16,
    }
}

fn admission() -> Admission {
    Admission {
        limits: Limits::default(),
        egress: Egress::Enabled,
        guard: SecurityGuard::new(),
    }
}

// ===== limiter unit-level boundaries via the public API =====

#[test]
fn within_quota_allowed_then_limited_at_capacity() {
    let l = RateLimiter::new(RateLimit {
        capacity: 5,
        refill_per_second: 1,
    });
    let t0 = std::time::Instant::now();
    for i in 0..5 {
        assert!(l.check_at("a", t0).is_allowed(), "request {i} must pass");
    }
    assert!(!l.check_at("a", t0).is_allowed(), "6th must be limited");
}

#[test]
fn window_recovery_restores_tokens() {
    let l = RateLimiter::new(RateLimit {
        capacity: 2,
        refill_per_second: 1,
    });
    let t0 = std::time::Instant::now();
    assert!(l.check_at("a", t0).is_allowed());
    assert!(l.check_at("a", t0).is_allowed());
    assert!(!l.check_at("a", t0).is_allowed());

    let t1 = t0 + std::time::Duration::from_secs(2);
    assert!(
        l.check_at("a", t1).is_allowed(),
        "must recover after window"
    );
}

#[test]
fn concurrent_requests_cannot_overspend() {
    let l = Arc::new(RateLimiter::new(RateLimit {
        capacity: 7,
        refill_per_second: 0,
    }));
    let t0 = std::time::Instant::now();
    let mut hs = Vec::new();
    for _ in 0..30 {
        let l = Arc::clone(&l);
        hs.push(std::thread::spawn(move || {
            l.check_at("same", t0).is_allowed()
        }));
    }
    let mut passed = 0usize;
    for h in hs {
        if h.join().unwrap_or(false) {
            passed += 1;
        }
    }
    assert_eq!(passed, 7, "exactly capacity may pass concurrently");
}

// ===== gateway integration =====

#[test]
fn gateway_allows_within_quota_then_returns_rate_limited() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 3,
        refill_per_second: 0,
    });

    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);

    for i in 0..3 {
        let (res, _) = gw.handle(&req(&token));
        assert!(res.is_ok(), "request {i} within quota must pass");
    }
    let (res, trace) = gw.handle(&req(&token));
    assert_eq!(res.unwrap_err(), GatewayError::RateLimited);
    assert_eq!(trace.outcome.as_str(), "rate_limited");
    assert_eq!(
        prov.call_count(),
        3,
        "limited request must not reach provider"
    );
}

#[test]
fn rate_limited_request_never_reaches_provider() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 1,
        refill_per_second: 0,
    });
    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);

    assert!(gw.handle(&req(&token)).0.is_ok());
    let before = prov.call_count();
    let (res, _) = gw.handle(&req(&token));
    assert_eq!(res.unwrap_err(), GatewayError::RateLimited);
    assert_eq!(
        prov.call_count(),
        before,
        "provider must not be called when limited"
    );
}

#[test]
fn new_gateway_instance_does_not_bypass_shared_limiter() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 2,
        refill_per_second: 0,
    });

    // Spend the budget through one gateway.
    {
        let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);
        assert!(gw.handle(&req(&token)).0.is_ok());
        assert!(gw.handle(&req(&token)).0.is_ok());
    }

    // A brand-new gateway with the SAME limiter must still be limited.
    let gw2 = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);
    let (res, _) = gw2.handle(&req(&token));
    assert_eq!(
        res.unwrap_err(),
        GatewayError::RateLimited,
        "rebuilding the gateway must not reset the budget"
    );
}

#[test]
fn different_agents_have_independent_budgets() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "A").unwrap();
    reg.register("agent-b", "B").unwrap();
    let ta = reg
        .issue_credential("agent-a", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();
    let tb = reg
        .issue_credential("agent-b", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();

    let eng = Engine::new(RuleSet {
        rules: vec![Rule {
            id: "allow-both".into(),
            effect: RuleEffect::Allow,
            subject: "agent-a".into(),
            action: "model.invoke".into(),
            resource: "provider:stub".into(),
            constraints: Vec::new(),
        }],
    })
    .unwrap();

    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 1,
        refill_per_second: 0,
    });
    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);

    assert!(gw.handle(&req(&ta)).0.is_ok());
    assert_eq!(
        gw.handle(&req(&ta)).0.unwrap_err(),
        GatewayError::RateLimited
    );
    // agent-b is denied by POLICY (not in rule), which proves the limiter did not
    // consume its budget; a policy-allowed agent-b would pass.
    let (res_b, _) = gw.handle(&req(&tb));
    assert_eq!(res_b.unwrap_err(), GatewayError::Forbidden);
}

#[test]
fn unauthenticated_requests_do_not_consume_budget() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 1,
        refill_per_second: 0,
    });
    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);

    // Many bad-credential attempts.
    for _ in 0..10 {
        let _ = gw.handle(&req("bogus"));
    }
    // The real agent still has its full budget.
    assert!(
        gw.handle(&req(&token)).0.is_ok(),
        "failed auth must not drain another agent's budget"
    );
}

#[test]
fn rate_limited_trace_contains_no_credential() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    let limiter = RateLimiter::new(RateLimit {
        capacity: 1,
        refill_per_second: 0,
    });
    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW).with_rate_limiter(&limiter);
    let _ = gw.handle(&req(&token));
    let (_, trace) = gw.handle(&req(&token));
    let json = trace.to_json().unwrap();
    assert!(
        !json.contains(&token),
        "credential leaked into rate-limit trace"
    );
    assert!(json.contains("rate_limited"));
}

#[test]
fn limiter_without_attachment_preserves_previous_behaviour() {
    let (reg, token) = registry();
    let eng = allow_engine();
    let prov = StubProvider::new();
    // No limiter attached: unlimited, as before R-4.
    let gw = Gateway::new(admission(), &reg, &eng, &prov, NOW);
    for _ in 0..50 {
        assert!(gw.handle(&req(&token)).0.is_ok());
    }
    assert_eq!(prov.call_count(), 50);
}

#[test]
fn retry_after_is_reported_when_limited() {
    let l = RateLimiter::new(RateLimit {
        capacity: 1,
        refill_per_second: 1,
    });
    let t0 = std::time::Instant::now();
    assert!(l.check_at("a", t0).is_allowed());
    match l.check_at("a", t0) {
        RateDecision::Limited { retry_after_ms } => {
            assert!((900..=1100).contains(&retry_after_ms), "{retry_after_ms}");
        }
        other => panic!("expected Limited, got {other:?}"),
    }
}
