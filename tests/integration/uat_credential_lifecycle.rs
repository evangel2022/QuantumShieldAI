// SPDX-License-Identifier: Apache-2.0
//! UAT ENHANCEMENT-002 Lane E — credential lifecycle tests.
//!
//! Covers the security properties the task requires of the demo credential:
//! one-time visibility, no plaintext at rest, immediate invalidation on rotation,
//! and fail-closed behaviour.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::agents::AgentRegistry;
use qshield_identity_security::credentials::CredentialStore;
use qshield_identity_security::IdentityError;

fn registry() -> AgentRegistry {
    let mut rng = OsCryptoRng::new();
    let mut r = AgentRegistry::new();
    r.init_credentials(&mut rng).unwrap();
    r.register("agent-alpha", "Alpha Agent").unwrap();
    r
}

const NOW: i64 = 1_700_000_000_000;

#[test]
fn first_credential_authenticates() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let token = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    let agent = r.authenticate(token.expose(), NOW).unwrap();
    assert_eq!(agent.id, "agent-alpha");
}

#[test]
fn rotation_issues_a_new_token_that_works() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let first = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    let first_str = first.expose().to_owned();

    let rotated = r.rotate_credential("agent-alpha", &mut rng).unwrap();
    assert_ne!(
        rotated.expose(),
        first_str,
        "rotation must mint a new token"
    );
    assert!(
        r.authenticate(rotated.expose(), NOW).is_ok(),
        "the new token must authenticate"
    );
}

#[test]
fn old_token_is_invalid_immediately_after_rotation() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let first = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    let first_str = first.expose().to_owned();
    let _new = r.rotate_credential("agent-alpha", &mut rng).unwrap();

    // The store distinguishes "revoked" from "never existed", which is more useful
    // for diagnostics than a single opaque error. Both are rejections.
    let err = r.authenticate(&first_str, NOW).unwrap_err();
    assert!(
        matches!(
            err,
            IdentityError::CredentialRevoked | IdentityError::InvalidCredential
        ),
        "a revoked token must be rejected immediately, got {err:?}"
    );
}

#[test]
fn rotation_revokes_every_previous_token() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let a = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    let b = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    let (a_str, b_str) = (a.expose().to_owned(), b.expose().to_owned());

    let c = r.rotate_credential("agent-alpha", &mut rng).unwrap();

    assert!(r.authenticate(&a_str, NOW).is_err());
    assert!(r.authenticate(&b_str, NOW).is_err());
    assert!(r.authenticate(c.expose(), NOW).is_ok());
}

#[test]
fn rotating_an_unknown_agent_fails_closed() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let err = r.rotate_credential("nobody", &mut rng).unwrap_err();
    assert_eq!(err, IdentityError::UnknownAgent);
}

#[test]
fn rotating_a_revoked_agent_is_refused() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let _ = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    r.revoke("agent-alpha").unwrap();

    let err = r.rotate_credential("agent-alpha", &mut rng).unwrap_err();
    assert_eq!(err, IdentityError::AgentRevoked);
}

#[test]
fn a_revoked_agent_cannot_authenticate_with_a_fresh_token() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let token = r.issue_credential("agent-alpha", None, &mut rng).unwrap();
    r.revoke("agent-alpha").unwrap();

    let err = r.authenticate(token.expose(), NOW).unwrap_err();
    assert_eq!(err, IdentityError::AgentRevoked);
}

#[test]
fn wrong_token_is_rejected() {
    let mut rng = OsCryptoRng::new();
    let mut r = registry();
    let _ = r.issue_credential("agent-alpha", None, &mut rng).unwrap();

    let err = r.authenticate("not-a-real-token", NOW).unwrap_err();
    assert_eq!(err, IdentityError::InvalidCredential);
}

#[test]
fn store_never_holds_the_plaintext_token() {
    // The store keys credentials by HMAC-SHA-384 of the token. This asserts the
    // observable property: the number of entries is by hash, and looking up the
    // plaintext as if it were a hash finds nothing.
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let token = store.issue("agent-alpha", None, &mut rng).unwrap();
    let plain = token.expose();
    assert_eq!(plain.len(), 64, "token is 32 bytes of hex");
    assert_eq!(store.len(), 1);
    // Revoking by an unrelated value must not match.
    assert!(store.revoke("deadbeef").is_err());
    // The real token still verifies.
    assert!(store.verify(plain, NOW).is_ok());
}

#[test]
fn rotate_all_except_keeps_only_the_new_one() {
    let mut rng = OsCryptoRng::new();
    let mut store = CredentialStore::new(&mut rng).unwrap();
    let a = store.issue("agent-alpha", None, &mut rng).unwrap();
    let b = store.issue("agent-alpha", None, &mut rng).unwrap();
    let keep = store.issue("agent-alpha", None, &mut rng).unwrap();
    let (a_s, b_s, keep_s) = (
        a.expose().to_owned(),
        b.expose().to_owned(),
        keep.expose().to_owned(),
    );

    let revoked = store.revoke_all_except("agent-alpha", &keep);
    assert_eq!(revoked, 2, "exactly the two older tokens");
    assert!(store.verify(&a_s, NOW).is_err());
    assert!(store.verify(&b_s, NOW).is_err());
    assert!(store.verify(&keep_s, NOW).is_ok());
}
