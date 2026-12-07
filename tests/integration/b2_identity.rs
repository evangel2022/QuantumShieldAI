// SPDX-License-Identifier: Apache-2.0
//! Lane B2 — identity, credentials, permissions and key lifecycle.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::{
    agents::AgentRegistry,
    credentials::{hash_token, CredentialStore, TOKEN_HASH_LEN},
    error::IdentityError,
    keys::{KeyState, KeyStore},
    permissions::{ApprovalQueue, PermissionStore},
};

const NOW: i64 = 1_700_000_000;

// ---------------- keys ----------------

#[test]
fn key_create_sign_verify_round_trip() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    let v = ks.create("audit-signing", &mut rng).unwrap();
    assert_eq!(v, 1);
    let (ver, sig) = ks.sign("audit-signing", b"payload", b"ctx").unwrap();
    assert_eq!(ver, 1);
    assert_eq!(sig.len(), 3309, "ML-DSA-65 signature length");
    assert!(ks
        .verify("audit-signing", ver, b"payload", b"ctx", &sig)
        .is_ok());
}

#[test]
fn rotation_retires_old_and_old_signatures_still_verify() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    ks.create("k", &mut rng).unwrap();
    let (_, sig_v1) = ks.sign("k", b"m", b"c").unwrap();

    let v2 = ks.rotate("k", &mut rng).unwrap();
    assert_eq!(v2, 2);
    assert_eq!(ks.version("k", 1).unwrap().state, KeyState::Retired);
    assert_eq!(ks.active("k").unwrap().version, 2);

    // Old signature still verifies under the retired key version.
    assert!(ks.verify("k", 1, b"m", b"c", &sig_v1).is_ok());
}

#[test]
fn retired_key_refuses_to_sign() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    ks.create("k", &mut rng).unwrap();
    ks.retire("k", 1).unwrap();
    assert_eq!(
        ks.sign("k", b"m", b"c").unwrap_err(),
        IdentityError::UnknownKey
    );
}

#[test]
fn revoked_key_refuses_to_verify() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    ks.create("k", &mut rng).unwrap();
    let (_, sig) = ks.sign("k", b"m", b"c").unwrap();
    ks.revoke("k", 1).unwrap();
    assert_eq!(
        ks.verify("k", 1, b"m", b"c", &sig).unwrap_err(),
        IdentityError::KeyRevoked
    );
}

#[test]
fn forged_signature_is_rejected() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    ks.create("k", &mut rng).unwrap();
    let (v, mut sig) = ks.sign("k", b"message", b"ctx").unwrap();
    sig[0] ^= 0xFF;
    assert!(ks.verify("k", v, b"message", b"ctx", &sig).is_err());
}

#[test]
fn unknown_key_is_rejected() {
    let ks = KeyStore::new();
    assert_eq!(ks.active("nope").unwrap_err(), IdentityError::UnknownKey);
}

#[test]
fn key_material_debug_is_redacted() {
    let mut rng = OsCryptoRng::new();
    let mut ks = KeyStore::new();
    ks.create("k", &mut rng).unwrap();
    let rendered = format!("{:?}", ks.version("k", 1).unwrap());
    assert!(rendered.contains("<redacted>") || rendered.contains("KeyVersion"));
    assert!(!rendered.to_lowercase().contains("seed"));
}

// ---------------- credentials ----------------

#[test]
fn credential_issue_and_verify() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let token = store.issue("agent-a", None, &mut rng).unwrap();
    let cred = store.verify(token.expose(), NOW).unwrap();
    assert_eq!(cred.agent_id, "agent-a");
}

#[test]
fn unknown_credential_is_rejected() {
    let mut rng = OsCryptoRng::new();
    let store = CredentialStore::new(&mut rng).unwrap();
    assert_eq!(
        store.verify("deadbeef", NOW).unwrap_err(),
        IdentityError::InvalidCredential
    );
}

#[test]
fn expired_credential_is_rejected() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let token = store.issue("a", Some(NOW), &mut rng).unwrap();
    assert_eq!(
        store.verify(token.expose(), NOW).unwrap_err(),
        IdentityError::CredentialExpired
    );
    assert!(store.verify(token.expose(), NOW - 1).is_ok());
}

#[test]
fn revocation_is_immediate() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let token = store.issue("a", None, &mut rng).unwrap();
    assert!(store.verify(token.expose(), NOW).is_ok());
    store.revoke(token.expose()).unwrap();
    assert_eq!(
        store.verify(token.expose(), NOW).unwrap_err(),
        IdentityError::CredentialRevoked
    );
}

#[test]
fn token_hash_is_hmac_sha384_sized_and_stable() {
    let a = hash_token(b"key", "token").unwrap();
    let b = hash_token(b"key", "token").unwrap();
    let c = hash_token(b"key", "other").unwrap();
    assert_eq!(a.len(), TOKEN_HASH_LEN);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn secret_token_debug_is_redacted() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let token = store.issue("a", None, &mut rng).unwrap();
    let plain = token.expose().to_owned();
    let rendered = format!("{token:?}");
    assert!(!rendered.contains(&plain), "token leaked in Debug");
    assert!(rendered.contains("redacted"));
}

#[test]
fn issued_tokens_are_unique() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let t1 = store
        .issue("a", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();
    let t2 = store
        .issue("a", None, &mut rng)
        .unwrap()
        .expose()
        .to_owned();
    assert_ne!(t1, t2);
}

// ---------------- agents ----------------

#[test]
fn agent_authentication_happy_and_failure_paths() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "Agent A").unwrap();
    let token = reg.issue_credential("agent-a", None, &mut rng).unwrap();

    assert_eq!(reg.authenticate(token.expose(), NOW).unwrap().id, "agent-a");
    assert_eq!(
        reg.authenticate("bogus", NOW).unwrap_err(),
        IdentityError::InvalidCredential
    );
}

#[test]
fn revoked_agent_cannot_authenticate_even_with_valid_credential() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("agent-a", "A").unwrap();
    let token = reg.issue_credential("agent-a", None, &mut rng).unwrap();
    assert!(reg.authenticate(token.expose(), NOW).is_ok());

    reg.revoke("agent-a").unwrap();
    assert_eq!(
        reg.authenticate(token.expose(), NOW).unwrap_err(),
        IdentityError::AgentRevoked
    );
}

#[test]
fn revoked_agent_cannot_receive_new_credential() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    reg.register("a", "A").unwrap();
    reg.revoke("a").unwrap();
    assert_eq!(
        reg.issue_credential("a", None, &mut rng).unwrap_err(),
        IdentityError::AgentRevoked
    );
}

#[test]
fn duplicate_and_empty_agent_ids_rejected() {
    let mut reg = AgentRegistry::new();
    reg.register("a", "A").unwrap();
    assert!(reg.register("a", "again").is_err());
    assert!(reg.register("", "x").is_err());
    assert!(reg.register("b", "  ").is_err());
}

#[test]
fn issuing_to_unknown_agent_fails() {
    let mut rng = OsCryptoRng::new();
    let mut reg = AgentRegistry::new();
    reg.init_credentials(&mut rng).unwrap();
    assert_eq!(
        reg.issue_credential("ghost", None, &mut rng).unwrap_err(),
        IdentityError::UnknownAgent
    );
}

// ---------------- permissions ----------------

#[test]
fn permissions_are_default_deny() {
    let store = PermissionStore::new();
    assert!(!store.permits("agent-a", "model.invoke"));
    assert_eq!(
        store.require("agent-a", "model.invoke").unwrap_err(),
        IdentityError::PermissionDenied
    );
}

#[test]
fn grant_then_require_succeeds() {
    let mut store = PermissionStore::new();
    store.grant("agent-a", "model.invoke").unwrap();
    assert!(store.require("agent-a", "model.invoke").is_ok());
    // A different tool stays denied.
    assert!(store.require("agent-a", "model.delete").is_err());
    // A different agent stays denied.
    assert!(store.require("agent-b", "model.invoke").is_err());
}

#[test]
fn revoked_permission_takes_effect_immediately() {
    let mut store = PermissionStore::new();
    store.grant("a", "model.invoke").unwrap();
    assert!(store.permits("a", "model.invoke"));
    store.revoke("a", "model.invoke").unwrap();
    assert!(!store.permits("a", "model.invoke"));
}

#[test]
fn grants_for_lists_sorted_tools() {
    let mut store = PermissionStore::new();
    store.grant("a", "z.tool").unwrap();
    store.grant("a", "a.tool").unwrap();
    assert_eq!(store.grants_for("a"), vec!["a.tool", "z.tool"]);
}

// ---------------- approval ----------------

#[test]
fn undecided_approval_is_not_approved() {
    let mut q = ApprovalQueue::new();
    let req = q.submit("agent-a", "model.invoke").unwrap();
    assert!(!q.is_approved(&req.id), "undecided must not be approved");
}

#[test]
fn approved_and_rejected_paths() {
    let mut q = ApprovalQueue::new();
    let r1 = q.submit("a", "t").unwrap();
    q.decide(&r1.id, true).unwrap();
    assert!(q.is_approved(&r1.id));

    let r2 = q.submit("a", "t").unwrap();
    q.decide(&r2.id, false).unwrap();
    assert!(!q.is_approved(&r2.id));
}

#[test]
fn decision_cannot_be_overwritten() {
    let mut q = ApprovalQueue::new();
    let r = q.submit("a", "t").unwrap();
    q.decide(&r.id, false).unwrap();
    assert!(
        q.decide(&r.id, true).is_err(),
        "a rejection must not be silently flipped to approval"
    );
    assert!(!q.is_approved(&r.id));
}
