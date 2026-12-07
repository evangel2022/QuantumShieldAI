// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # AES-256-GCM known-answer tests
//!
//! Vectors are from *The Galois/Counter Mode of Operation (GCM)*, McGrew &
//! Viega, the NIST submission that SP 800-38D is based on
//! (<http://www.cryptobarn.com/papers/gcm-spec.pdf>, Appendix B).
//!
//! **Numbering note.** The published test cases are numbered across both key
//! sizes: Test Cases 1-12 are AES-128, Test Cases 13-18 are AES-256. Many
//! secondary sources mislabel `530f8afb...` as "Test Case 14 (AES-256)" when it
//! is in fact *Test Case 13*, and the famous `522dc1f0...` ciphertext belongs to
//! the AES-128/192 keys of Test Case 15. The mapping used here was verified
//! against two independent sources: the nettle project's transcription of the
//! GCM specification and an independent AES-GCM implementation (OpenSSL via
//! Python `cryptography`).
//!
//! | Test case | Key                              | Nonce                    | AAD           | Plaintext |
//! |-----------|----------------------------------|--------------------------|---------------|-----------|
//! | 13        | 256 zero bits                    | 96 zero bits             | none          | 0 bytes   |
//! | 14        | 256 zero bits                    | 96 zero bits             | none          | 16 bytes  |
//! | 15        | `feffe992...` (256 bits)         | `cafebabefacedbaddecaf888` | none        | 64 bytes  |
//! | 16        | `feffe992...` (256 bits)         | `cafebabefacedbaddecaf888` | 20 bytes    | 60 bytes  |
//! | 17        | `feffe992...` (256 bits)         | `cafebabefacedbad`       | 20 bytes      | 60 bytes  |
//! | 18        | `feffe992...` (256 bits)         | `9313225df884...` (240 bit) | 20 bytes   | 60 bytes  |

use qshield_crypto_core::aead::{AeadKey, Nonce, NoncePolicy, KEY_BYTES, TAG_BYTES};

const ZERO_KEY: [u8; KEY_BYTES] = [0u8; KEY_BYTES];
const FEFFE_KEY: &str = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308";
const AAD_20: &str = "feedfacedeadbeeffeedfacedeadbeefabaddad2";
const PLAINTEXT_64: &str = concat!(
    "d9313225f88406e5a55909c5aff5269a",
    "86a7a9531534f7da2e4c303d8a318a72",
    "1c3c0c95956809532fcf0e2449a6b525",
    "b16aedf5aa0de657ba637b391aafd255"
);

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("test vector hex")
}

/// GCM Test Case 13: AES-256, all-zero key and nonce, empty plaintext.
///
/// The GCM specification prints only the tag: `530f8afbc74536b9a963b4f1c4cb738b`.
#[test]
fn aes_256_gcm_test_case_13_empty_plaintext() {
    let key = AeadKey::with_policy(&ZERO_KEY, NoncePolicy::PermitAll).expect("256-bit key");
    let nonce = Nonce::from_bytes(&[0u8; 12]).expect("nonce");

    let sealed = key.seal(&nonce, &[], &[]).expect("seal empty plaintext");
    assert_eq!(sealed.len(), TAG_BYTES);
    assert_eq!(
        hex::encode(&sealed),
        "530f8afbc74536b9a963b4f1c4cb738b",
        "GCM Test Case 13 tag mismatch"
    );
    assert_eq!(
        key.open(&nonce, &[], &sealed).expect("open"),
        Vec::<u8>::new()
    );
}

/// GCM Test Case 14: AES-256, all-zero key and nonce, one zero block.
///
/// Ciphertext `cea7403d4d606b6e074ec5d3baf39d18`, tag
/// `d0d1c8a799996bf0265b98b5d48ab919`.
#[test]
fn aes_256_gcm_test_case_14_one_block() {
    let key = AeadKey::with_policy(&ZERO_KEY, NoncePolicy::PermitAll).expect("256-bit key");
    let nonce = Nonce::from_bytes(&[0u8; 12]).expect("nonce");

    let sealed = key.seal(&nonce, &[], &[0u8; 16]).expect("seal one block");
    assert_eq!(
        hex::encode(&sealed),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
        "GCM Test Case 14 mismatch"
    );
    assert_eq!(key.open(&nonce, &[], &sealed).expect("open"), vec![0u8; 16]);
}

/// GCM Test Case 15: AES-256, 64-byte plaintext, no AAD.
///
/// Tag `b094dac5d93471bdec1a502270e3cc6c`.
#[test]
fn aes_256_gcm_test_case_15_no_aad() {
    let key = AeadKey::with_policy(&unhex(FEFFE_KEY), NoncePolicy::PermitAll).expect("key");
    let nonce = Nonce::from_bytes(&unhex("cafebabefacedbaddecaf888")).expect("nonce");

    let sealed = key.seal(&nonce, &[], &unhex(PLAINTEXT_64)).expect("seal");
    assert_eq!(
        hex::encode(&sealed),
        concat!(
            "522dc1f099567d07f47f37a32a84427d",
            "643a8cdcbfe5c0c97598a2bd2555d1aa",
            "8cb08e48590dbb3da7b08b1056828838",
            "c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c"
        ),
        "GCM Test Case 15 mismatch"
    );
    assert_eq!(
        key.open(&nonce, &[], &sealed).expect("open"),
        unhex(PLAINTEXT_64)
    );
}

/// GCM Test Case 16: AES-256, 60-byte plaintext, 20-byte AAD.
///
/// Tag `76fc6ece0f4e1768cddf8853bb2d551b`. Compare with Test Case 15: the
/// ciphertext prefix is identical, the tag is not — proving AAD binding.
#[test]
fn aes_256_gcm_test_case_16_with_aad() {
    let key = AeadKey::with_policy(&unhex(FEFFE_KEY), NoncePolicy::PermitAll).expect("key");
    let nonce = Nonce::from_bytes(&unhex("cafebabefacedbaddecaf888")).expect("nonce");
    let plaintext = unhex(PLAINTEXT_64);
    let aad = unhex(AAD_20);

    let sealed = key.seal(&nonce, &aad, &plaintext[..60]).expect("seal");
    assert_eq!(
        hex::encode(&sealed),
        concat!(
            "522dc1f099567d07f47f37a32a84427d",
            "643a8cdcbfe5c0c97598a2bd2555d1aa",
            "8cb08e48590dbb3da7b08b1056828838",
            "c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b"
        ),
        "GCM Test Case 16 mismatch"
    );
    assert_eq!(
        key.open(&nonce, &aad, &sealed).expect("open"),
        plaintext[..60].to_vec()
    );

    // AAD binding: the same ciphertext must not authenticate without the AAD.
    assert!(
        key.open(&nonce, &[], &sealed).is_err(),
        "ciphertext authenticated without its AAD"
    );
}

/// GCM Test Cases 17 and 18 exercise **non-96-bit IVs** (64-bit and 240-bit).
///
/// `qshield_crypto_core::aead::Nonce` is a fixed 96-bit type on purpose: GCM
/// is only proven safe with 96-bit IVs used as a pre-counter block
/// (SP 800-38D §8.2), and for other lengths the security proof degrades and
/// implementations differ in how they derive `J0`. QuantumShield therefore
/// refuses non-96-bit IVs by construction rather than accepting them and hoping
/// callers remember the caveat.
///
/// This test pins that design decision: the type system must not admit a
/// 64-bit or 240-bit nonce. If someone later widens `Nonce`, this test fails
/// and forces a deliberate review.
#[test]
fn gcm_non_96_bit_ivs_are_not_representable() {
    // A 64-bit IV (Test Case 17) must be rejected as a nonce.
    assert!(
        Nonce::from_bytes(&unhex("cafebabefacedbad")).is_err(),
        "8-byte GCM IV must not be accepted as a Nonce"
    );

    // A 240-bit IV (Test Case 18) must be rejected as a nonce.
    assert!(
        Nonce::from_bytes(&unhex(
            "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
             c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b"
        ))
        .is_err(),
        "30-byte GCM IV must not be accepted as a Nonce"
    );

    // The only representable width is exactly 96 bits.
    assert!(Nonce::from_bytes(&[0u8; 12]).is_ok());
    assert!(Nonce::from_bytes(&[0u8; 11]).is_err());
    assert!(Nonce::from_bytes(&[0u8; 13]).is_err());
}

/// Every single-bit corruption of a genuine tag must be rejected.
#[test]
fn aes_256_gcm_rejects_all_single_bit_tag_corruptions() {
    let key = AeadKey::with_policy(&ZERO_KEY, NoncePolicy::PermitAll).expect("key");
    let nonce = Nonce::from_bytes(&[0u8; 12]).expect("nonce");
    let genuine = unhex("530f8afbc74536b9a963b4f1c4cb738b");

    for bit in 0..(TAG_BYTES * 8) {
        let mut tampered = genuine.clone();
        tampered[bit / 8] ^= 1 << (bit % 8);
        assert!(
            key.open(&nonce, &[], &tampered).is_err(),
            "tag corruption at bit {bit} was accepted"
        );
    }
    // Sanity: the unmodified tag is accepted.
    assert!(key.open(&nonce, &[], &genuine).is_ok());
}

/// A forged tag (correct structure, wrong bytes) must be rejected.
#[test]
fn aes_256_gcm_rejects_forged_tag() {
    let key = AeadKey::with_policy(&ZERO_KEY, NoncePolicy::PermitAll).expect("key");
    let nonce = Nonce::from_bytes(&[0u8; 12]).expect("nonce");
    // AES-128 Test Case 1's tag — a well-formed but wrong tag for this key.
    let forged = unhex("58e2fccefa7e3061367f1d57a4e7455a");
    assert!(key.open(&nonce, &[], &forged).is_err());
}

/// Inputs shorter than a tag must be rejected without panicking.
#[test]
fn aes_256_gcm_rejects_truncated_input() {
    let key = AeadKey::with_policy(&ZERO_KEY, NoncePolicy::PermitAll).expect("key");
    let nonce = Nonce::from_bytes(&[0u8; 12]).expect("nonce");
    assert!(key.open(&nonce, &[], &[]).is_err());
    assert!(key.open(&nonce, &[], &[0u8; 15]).is_err());
}
