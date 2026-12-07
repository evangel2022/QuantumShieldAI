// SPDX-License-Identifier: Apache-2.0
//! Batch 7 — model vault: content addressing, encryption at rest, signature
//! verification, and tamper refusal against **real files on disk**.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use qshield_audit_vault::vault::{digest_of, Vault, VaultError, MODEL_SIGNING_CONTEXT};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::MlDsaSigningKey;

struct Fixture {
    _dir: tempfile::TempDir,
    vault: Vault,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tmpdir");
    let vault = Vault::open(dir.path()).expect("open vault");
    Fixture { _dir: dir, vault }
}

fn keypair(
    rng: &mut OsCryptoRng,
) -> (MlDsaSigningKey, qshield_crypto_core::sig::MlDsaVerifyingKey) {
    MlDsaSigningKey::generate(rng).expect("keygen")
}

fn sign(key: &MlDsaSigningKey, data: &[u8]) -> Vec<u8> {
    key.sign(&digest_of(data), MODEL_SIGNING_CONTEXT)
        .expect("sign")
}

#[test]
fn register_and_read_round_trip() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let artifact = b"model weights v1".to_vec();
    let sig = sign(&sk, &artifact);

    let rec = f
        .vault
        .register("m1", &artifact, Some(&sig), &vk, "model-key-1", &mut rng)
        .expect("register");

    assert_eq!(rec.digest, digest_of(&artifact));
    assert_eq!(rec.size, artifact.len());

    let read_back = f.vault.read("m1").expect("read");
    assert_eq!(
        read_back, artifact,
        "round trip must return the original bytes"
    );
}

#[test]
fn digest_is_content_addressed() {
    let a = digest_of(b"same");
    let b = digest_of(b"same");
    let c = digest_of(b"different");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(a.len(), 32);
}

#[test]
fn missing_signature_is_refused_not_skipped() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (_sk, vk) = keypair(&mut rng);
    let artifact = b"unsigned artifact".to_vec();

    let err = f
        .vault
        .register("m1", &artifact, None, &vk, "model-key-1", &mut rng)
        .expect_err("absent signature must refuse");
    assert_eq!(err, VaultError::InvalidSignature);
    assert!(
        f.vault.is_empty(),
        "a refused artifact must not be registered"
    );
}

#[test]
fn wrong_key_signature_is_refused() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, _vk) = keypair(&mut rng);
    let (_sk2, vk2) = keypair(&mut rng);
    let artifact = b"artifact".to_vec();
    let sig = sign(&sk, &artifact);

    let err = f
        .vault
        .register("m1", &artifact, Some(&sig), &vk2, "wrong-key", &mut rng)
        .expect_err("wrong key must refuse");
    assert_eq!(err, VaultError::InvalidSignature);
}

#[test]
fn tampered_signature_is_refused() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let artifact = b"artifact".to_vec();
    let mut sig = sign(&sk, &artifact);
    sig[10] ^= 0xFF;

    let err = f
        .vault
        .register("m1", &artifact, Some(&sig), &vk, "model-key-1", &mut rng)
        .expect_err("tampered signature must refuse");
    assert_eq!(err, VaultError::InvalidSignature);
}

#[test]
fn tampered_blob_on_disk_is_detected_on_read() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let artifact = b"weights to protect".to_vec();
    let sig = sign(&sk, &artifact);

    let rec = f
        .vault
        .register("m1", &artifact, Some(&sig), &vk, "model-key-1", &mut rng)
        .expect("register");

    // Flip a byte in the ciphertext on disk (past the 12-byte nonce).
    let mut blob = std::fs::read(&rec.blob_path).expect("read blob");
    let idx = 20.min(blob.len() - 1);
    blob[idx] ^= 0xFF;
    std::fs::write(&rec.blob_path, &blob).expect("write blob");

    let err = f.vault.read("m1").expect_err("tampered blob must fail");
    assert!(
        matches!(err, VaultError::DecryptFailed | VaultError::DigestMismatch),
        "expected tamper detection, got {err:?}"
    );
}

#[test]
fn truncated_blob_is_rejected() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let artifact = b"payload".to_vec();
    let sig = sign(&sk, &artifact);
    let rec = f
        .vault
        .register("m1", &artifact, Some(&sig), &vk, "k", &mut rng)
        .unwrap();

    std::fs::write(&rec.blob_path, b"short").expect("truncate");
    assert!(
        f.vault.read("m1").is_err(),
        "truncated blob must not decrypt"
    );
}

#[test]
fn artifact_is_encrypted_at_rest() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let plaintext = b"TOP-SECRET-MODEL-MARKER-1234567890";
    let sig = sign(&sk, plaintext);

    let rec = f
        .vault
        .register("m1", plaintext, Some(&sig), &vk, "k", &mut rng)
        .unwrap();

    let on_disk = std::fs::read(&rec.blob_path).expect("blob");
    let as_text = String::from_utf8_lossy(&on_disk);
    assert!(
        !as_text.contains("TOP-SECRET-MODEL-MARKER"),
        "plaintext must not appear on disk"
    );
    // And the plaintext bytes must not appear as a subsequence.
    let needle = b"TOP-SECRET-MODEL-MARKER";
    assert!(
        !on_disk.windows(needle.len()).any(|w| w == needle),
        "plaintext subsequence found in blob"
    );
}

#[test]
fn unknown_model_is_rejected() {
    let f = fixture();
    assert_eq!(f.vault.get("nope").unwrap_err(), VaultError::UnknownModel);
    assert_eq!(f.vault.read("nope").unwrap_err(), VaultError::UnknownModel);
}

#[test]
fn empty_inputs_are_rejected() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (_sk, vk) = keypair(&mut rng);
    assert_eq!(
        f.vault
            .register("", b"x", None, &vk, "k", &mut rng)
            .unwrap_err(),
        VaultError::InvalidInput
    );
    assert_eq!(
        f.vault
            .register("m", b"", None, &vk, "k", &mut rng)
            .unwrap_err(),
        VaultError::InvalidInput
    );
}

#[test]
fn two_models_are_independent() {
    let f = fixture();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = keypair(&mut rng);
    let a = b"model-a".to_vec();
    let b = b"model-b".to_vec();
    let sa = sign(&sk, &a);
    let sb = sign(&sk, &b);

    f.vault
        .register("a", &a, Some(&sa), &vk, "k", &mut rng)
        .unwrap();
    f.vault
        .register("b", &b, Some(&sb), &vk, "k", &mut rng)
        .unwrap();

    assert_eq!(f.vault.len(), 2);
    assert_eq!(f.vault.read("a").unwrap(), a);
    assert_eq!(f.vault.read("b").unwrap(), b);
}

#[test]
fn vault_error_messages_are_secret_free() {
    for e in [
        VaultError::UnknownModel,
        VaultError::DigestMismatch,
        VaultError::InvalidSignature,
        VaultError::DecryptFailed,
        VaultError::AccessDenied,
        VaultError::InvalidInput,
        VaultError::Unavailable,
    ] {
        let text = format!("{e}").to_lowercase();
        for bad in ["password", "token", "sk-", "qshield_owner"] {
            assert!(!text.contains(bad), "{text} leaked {bad}");
        }
    }
}
