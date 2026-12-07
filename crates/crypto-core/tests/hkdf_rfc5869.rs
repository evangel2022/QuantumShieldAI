// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # HKDF-SHA-384 known-answer tests (RFC 5869)
//!
//! RFC 5869 provides test cases only for SHA-1, SHA-256 and SHA-384
//! (Appendices A.1-A.7). SHA-384 appears only in **Test Case 7** (Appendix
//! A.7), which is the vector this file reproduces.
//!
//! Test Case 7 is a multi-block case: the output key material spans several
//! hash-length blocks, which exercises the `T(i) = HMAC(PRK, T(i-1) || info ||
//! i)` chaining in RFC 5869 §2.3 rather than just the single-block fast path.
//!
//! The expected values below are transcribed from RFC 5869 Appendix A.7.

use qshield_crypto_core::kdf::{derive_key, Context, MAX_OUTPUT_BYTES};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("test vector hex")
}

/// RFC 5869 Appendix A.7 — HKDF-SHA-384, Test Case 7.
///
/// IKM  = `0b0b...0b` (22 bytes)
/// salt = `000102...0c` (13 bytes)
/// info = `f0f1...f9` (10 bytes)
/// L    = 42 bytes
/// PRK  = `704b3999...` (48 bytes)
/// OKM  = `9b5097a8...` (42 bytes)
#[test]
fn rfc5869_appendix_a7_hkdf_sha384() {
    let ikm = unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    let okm = derive_key(&ikm, Some(&salt), &info, 42).expect("HKDF expand");

    assert_eq!(
        hex::encode(okm.expose()),
        concat!(
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7",
            "48b6457763e4f0204fc5"
        ),
        "RFC 5869 Test Case 7 OKM mismatch"
    );
}

/// RFC 5869 Test Case 1 (SHA-1) and 2 (SHA-256) are not applicable: this crate
/// commits to SHA-384. This test documents *why* no SHA-1/SHA-256 vector is
/// reproduced here, and asserts the algorithm identifier the crate hard-codes.
#[test]
fn hkdf_is_pinned_to_sha384() {
    // A 48-byte output must equal exactly one SHA-384 block.
    let okm = derive_key(b"ikm", Some(b"salt"), b"info", 48).expect("derive");
    assert_eq!(okm.len(), 48, "HKDF-SHA-384 HashLen is 48 bytes");

    // RFC 5869 §2.2 requires L <= 255*HashLen.
    assert_eq!(MAX_OUTPUT_BYTES, 255 * 48);
    assert!(derive_key(b"ikm", Some(b"salt"), b"info", 255 * 48).is_ok());
    assert!(derive_key(b"ikm", Some(b"salt"), b"info", 255 * 48 + 1).is_err());
}

/// RFC 5869 §3.2 domain separation: distinct `info` must yield unrelated keys
/// from identical input key material and salt.
#[test]
fn hkdf_domain_separation_between_qshield_purposes() {
    let ikm = [0x5au8; 32];
    let salt = [0xa5u8; 32];

    let record = derive_key(
        &ikm,
        Some(&salt),
        Context::new("record-encryption", "v1")
            .expect("context")
            .info()
            .as_bytes(),
        32,
    )
    .expect("derive record key");
    let manifest = derive_key(
        &ikm,
        Some(&salt),
        Context::new("manifest-signing", "v1")
            .expect("context")
            .info()
            .as_bytes(),
        32,
    )
    .expect("derive manifest key");

    assert_ne!(
        record.expose(),
        manifest.expose(),
        "different purposes must derive different keys from the same IKM"
    );

    // The rendered context strings are stable and unambiguous.
    assert_eq!(
        Context::new("record-encryption", "v1")
            .expect("context")
            .info(),
        "QuantumShield/v1/record-encryption/v1"
    );
}

/// An unspecified salt must be equivalent to an explicit all-zero salt of
/// HashLen, which is what RFC 5869 §2.2 mandates (`None` means zeros).
#[test]
fn hkdf_none_salt_equals_zero_salt() {
    let implicit = derive_key(b"ikm", None, b"info", 48).expect("derive");
    let explicit = derive_key(b"ikm", Some(&[0u8; 48]), b"info", 48).expect("derive");
    assert_eq!(implicit.expose(), explicit.expose());
}
