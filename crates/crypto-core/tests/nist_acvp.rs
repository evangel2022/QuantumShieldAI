// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! # NIST ACVP conformance tests for ML-KEM-768 and ML-DSA-65
//!
//! These tests prove that `qshield-crypto-core` — and therefore the daemon, the
//! gateways and any future key-management layer built on it — reproduces the
//! **official NIST ACVP expected results** byte-for-byte.
//!
//! ## Provenance of the vectors
//!
//! The JSON files in `tests/vectors/nist-acvp/` are verbatim extractions of the
//! `internalProjection.json` files published in the NIST ACVP-Server repository
//! (<https://github.com/usnistgov/ACVP-Server>, `gen-val/json-files/`), filtered
//! to the algorithm parameter sets QuantumShield uses:
//!
//! | File                              | ACVP algorithm      | What is checked                                  |
//! |-----------------------------------|---------------------|--------------------------------------------------|
//! | `ml_kem_768_keyGen.json`          | ML-KEM-keyGen       | `(d, z) -> ek, dk` exact bytes                   |
//! | `ml_kem_768_encapDecap.json`      | ML-KEM-encapDecap   | encapsulate / decapsulate / key-validation       |
//! | `ml_dsa_65_keyGen.json`           | ML-DSA-keyGen       | `seed -> pk, sk` exact bytes                     |
//! | `ml_dsa_65_sigGen.json`           | ML-DSA-sigGen       | deterministic pure external signatures, exact bytes |
//! | `ml_dsa_65_sigVer.json`           | ML-DSA-sigVer       | accept valid / reject invalid signatures         |
//!
//! ## Why exact bytes matter
//!
//! Reproducing the *decisions* (valid/invalid) is not enough for a security
//! product: two implementations that agree on decisions can still produce
//! different key or signature encodings, breaking interoperability and making
//! audit logs non-reproducible. These tests therefore compare hex byte strings.
//!
//! ## Running
//!
//! ```text
//! cargo test -p qshield-crypto-core --test nist_acvp
//! ```
//!
//! The tests skip nothing: if a vector file is missing the test fails, so a
//! damaged checkout cannot silently downgrade the assurance level.

// The RustCrypto APIs used here are intentionally raw: these tests must sit as
// close as possible to the primitives rather than to our own wrappers.
#![allow(deprecated)]

use std::path::PathBuf;

use ml_dsa::signature::{Keypair, SignatureEncoding};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, KeyExport, MlDsa65,
    Signature, SigningKey as DsaSigningKey, VerifyingKey,
};
use ml_kem::{
    Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey, ExpandedKeyEncoding,
    Key, MlKem768,
};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// Vector loading
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VectorFile {
    #[serde(default)]
    source: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<TestGroup>,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case, dead_code)]
struct TestGroup {
    tgId: u64,
    parameterSet: String,
    #[serde(default)]
    function: Option<String>,
    #[serde(default)]
    deterministic: Option<bool>,
    #[serde(default)]
    externalMu: Option<bool>,
    #[serde(default)]
    signatureInterface: Option<String>,
    #[serde(default)]
    preHash: Option<String>,
    tests: Vec<TestCase>,
}

#[derive(Debug, Default, Deserialize)]
#[allow(non_snake_case, dead_code)]
struct TestCase {
    tcId: u64,
    #[serde(default)]
    z: Option<String>,
    #[serde(default)]
    d: Option<String>,
    #[serde(default)]
    ek: Option<String>,
    #[serde(default)]
    dk: Option<String>,
    #[serde(default)]
    c: Option<String>,
    #[serde(default)]
    k: Option<String>,
    #[serde(default)]
    m: Option<String>,
    #[serde(default)]
    seed: Option<String>,
    #[serde(default)]
    sk: Option<String>,
    #[serde(default)]
    pk: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    testPassed: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/nist-acvp")
}

fn load(name: &str) -> VectorFile {
    let path = vectors_dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read ACVP vector file {}: {e}. \
             This test must not be skipped — a missing vector file is a failure.",
            path.display()
        )
    });
    let file: VectorFile = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()));
    assert!(
        !file.source.is_empty(),
        "vector file {} lacks provenance metadata",
        path.display()
    );
    assert!(
        !file.test_groups.is_empty(),
        "vector file {} has no test groups",
        path.display()
    );
    file
}

fn unhex(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap_or_else(|e| panic!("invalid hex in vector: {e}"))
}

fn hex_or_empty(value: &Option<String>) -> Vec<u8> {
    value.as_deref().map(unhex).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// ML-KEM-768
// ---------------------------------------------------------------------------

/// FIPS 203 §7.1 KeyGen: `(d, z)` must expand to exactly the expected `ek`/`dk`.
#[test]
fn ml_kem_768_keygen_matches_nist_acvp() {
    let file = load("ml_kem_768_keyGen.json");
    let mut checked = 0usize;

    for group in &file.test_groups {
        assert_eq!(group.parameterSet, "ML-KEM-768");
        for case in &group.tests {
            let d = unhex(case.d.as_ref().expect("d"));
            let z = unhex(case.z.as_ref().expect("z"));
            let want_ek = unhex(case.ek.as_ref().expect("ek"));
            let want_dk = unhex(case.dk.as_ref().expect("dk"));

            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&d);
            seed[32..].copy_from_slice(&z);
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
            let ek = dk.encapsulation_key().to_bytes();

            assert_eq!(
                ek.as_slice(),
                want_ek.as_slice(),
                "ML-KEM-768 keyGen tc{}: encapsulation key mismatch",
                case.tcId
            );
            assert_eq!(
                dk.to_expanded_bytes().as_slice(),
                want_dk.as_slice(),
                "ML-KEM-768 keyGen tc{}: decapsulation key mismatch",
                case.tcId
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 20,
        "expected at least 20 keyGen vectors, ran {checked}"
    );
}

/// FIPS 203 §7.2 Encapsulate and §7.3 Decapsulate, plus both key-validation
/// checks. Covers valid and deliberately corrupted keys.
#[test]
fn ml_kem_768_encapdecap_matches_nist_acvp() {
    let file = load("ml_kem_768_encapDecap.json");
    let mut encap = 0usize;
    let mut decap = 0usize;
    let mut dk_checks = 0usize;
    let mut ek_checks = 0usize;

    for group in &file.test_groups {
        assert_eq!(group.parameterSet, "ML-KEM-768");
        let function = group.function.as_deref().unwrap_or("");

        for case in &group.tests {
            match function {
                "encapsulation" => {
                    let ek_bytes = unhex(case.ek.as_ref().expect("ek"));
                    let m = unhex(case.m.as_ref().expect("m"));
                    let want_c = unhex(case.c.as_ref().expect("c"));
                    let want_k = unhex(case.k.as_ref().expect("k"));

                    let ek = EncapsulationKey::<MlKem768>::new(
                        &Key::<EncapsulationKey<MlKem768>>::try_from(&ek_bytes[..])
                            .expect("ek length"),
                    )
                    .expect("valid encapsulation key");
                    let mut m32 = [0u8; 32];
                    m32.copy_from_slice(&m);
                    let (c, k) = ek.encapsulate_deterministic(&m32.into());

                    assert_eq!(
                        c.as_slice(),
                        want_c.as_slice(),
                        "encap tc{}: ciphertext",
                        case.tcId
                    );
                    assert_eq!(
                        k.as_slice(),
                        want_k.as_slice(),
                        "encap tc{}: shared secret",
                        case.tcId
                    );
                    encap += 1;
                }
                "decapsulation" => {
                    let dk_bytes = unhex(case.dk.as_ref().expect("dk"));
                    let c = unhex(case.c.as_ref().expect("c"));
                    let want_k = unhex(case.k.as_ref().expect("k"));

                    let expanded = ExpandedDecapsulationKey::<MlKem768>::try_from(&dk_bytes[..])
                        .expect("dk length");
                    let dk = DecapsulationKey::<MlKem768>::from_expanded(&expanded)
                        .expect("valid expanded decapsulation key");
                    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&c[..]).expect("ct length");
                    let k = dk.decapsulate(&ct);

                    assert_eq!(
                        k.as_slice(),
                        want_k.as_slice(),
                        "decap tc{} ({:?}): shared secret",
                        case.tcId,
                        case.reason
                    );
                    decap += 1;
                }
                "decapsulationKeyCheck" => {
                    // FIPS 203 §7.3: the implementation must accept valid keys
                    // and reject keys with a corrupted hash or out-of-range
                    // coefficients.
                    let dk_bytes = unhex(case.dk.as_ref().expect("dk"));
                    let loaded = ExpandedDecapsulationKey::<MlKem768>::try_from(&dk_bytes[..])
                        .ok()
                        .and_then(|expanded| {
                            DecapsulationKey::<MlKem768>::from_expanded(&expanded).ok()
                        })
                        .is_some();
                    assert_eq!(
                        loaded,
                        case.testPassed.unwrap_or(false),
                        "decapsulationKeyCheck tc{} ({:?})",
                        case.tcId,
                        case.reason
                    );
                    dk_checks += 1;
                }
                "encapsulationKeyCheck" => {
                    let ek_bytes = unhex(case.ek.as_ref().expect("ek"));
                    let valid = Key::<EncapsulationKey<MlKem768>>::try_from(&ek_bytes[..])
                        .ok()
                        .and_then(|key| EncapsulationKey::<MlKem768>::new(&key).ok())
                        .is_some();
                    assert_eq!(
                        valid,
                        case.testPassed.unwrap_or(false),
                        "encapsulationKeyCheck tc{} ({:?})",
                        case.tcId,
                        case.reason
                    );
                    ek_checks += 1;
                }
                other => panic!("unexpected ML-KEM ACVP function {other}"),
            }
        }
    }

    assert!(encap >= 20, "expected encapsulation vectors, ran {encap}");
    assert!(decap >= 5, "expected decapsulation vectors, ran {decap}");
    assert!(dk_checks > 0, "expected decapsulationKeyCheck vectors");
    assert!(ek_checks > 0, "expected encapsulationKeyCheck vectors");
}

// ---------------------------------------------------------------------------
// ML-DSA-65
// ---------------------------------------------------------------------------

/// FIPS 204 §6.1 KeyGen: the 32-byte seed must expand to the expected `pk`/`sk`.
#[test]
fn ml_dsa_65_keygen_matches_nist_acvp() {
    let file = load("ml_dsa_65_keyGen.json");
    let mut checked = 0usize;

    for group in &file.test_groups {
        assert_eq!(group.parameterSet, "ML-DSA-65");
        for case in &group.tests {
            let seed = unhex(case.seed.as_ref().expect("seed"));
            let want_pk = unhex(case.pk.as_ref().expect("pk"));
            let want_sk = unhex(case.sk.as_ref().expect("sk"));

            let mut xi = [0u8; 32];
            xi.copy_from_slice(&seed);
            let sk = DsaSigningKey::<MlDsa65>::from_seed(&xi.into());

            assert_eq!(
                sk.verifying_key().encode().as_slice(),
                want_pk.as_slice(),
                "ML-DSA-65 keyGen tc{}: public key mismatch",
                case.tcId
            );
            assert_eq!(
                sk.expanded_key().to_expanded().as_slice(),
                want_sk.as_slice(),
                "ML-DSA-65 keyGen tc{}: expanded secret key mismatch",
                case.tcId
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 20,
        "expected at least 20 keyGen vectors, ran {checked}"
    );
}

/// FIPS 204 §6.2 Sign, deterministic variant (`rnd = 0`), external interface,
/// pure mode: signatures must match byte-for-byte and verify.
#[test]
fn ml_dsa_65_siggen_matches_nist_acvp() {
    let file = load("ml_dsa_65_sigGen.json");
    let mut checked = 0usize;

    for group in &file.test_groups {
        assert_eq!(group.parameterSet, "ML-DSA-65");
        assert_eq!(
            group.deterministic,
            Some(true),
            "only deterministic sigGen groups are exercised"
        );
        assert_eq!(group.signatureInterface.as_deref(), Some("external"));
        assert_eq!(group.preHash.as_deref(), Some("pure"));
        assert_eq!(group.externalMu, Some(false));

        for case in &group.tests {
            let sk_bytes = unhex(case.sk.as_ref().expect("sk"));
            let msg = unhex(case.message.as_ref().expect("message"));
            let ctx = hex_or_empty(&case.context);
            let want_sig = unhex(case.signature.as_ref().expect("signature"));

            let expanded = ExpandedSigningKeyBytes::<MlDsa65>::try_from(&sk_bytes[..])
                .expect("ML-DSA-65 expanded secret key length");
            let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(&expanded);
            let sig = sk
                .sign_deterministic(&msg, &ctx)
                .expect("deterministic signing");

            assert_eq!(
                sig.to_bytes().as_slice(),
                want_sig.as_slice(),
                "ML-DSA-65 sigGen tc{}: deterministic signature mismatch",
                case.tcId
            );

            // The produced signature must also verify under its own public key
            // and context, and must NOT verify under a different context.
            let vk = sk.verifying_key();
            assert!(
                vk.verify_with_context(&msg, &ctx, &sig),
                "sigGen tc{}: self-verify failed",
                case.tcId
            );
            if !ctx.is_empty() {
                let mut other = ctx.clone();
                other[0] ^= 0x01;
                assert!(
                    !vk.verify_with_context(&msg, &other, &sig),
                    "sigGen tc{}: signature verified under a modified context",
                    case.tcId
                );
            }
            checked += 1;
        }
    }
    assert!(
        checked >= 10,
        "expected at least 10 sigGen vectors, ran {checked}"
    );
}

/// FIPS 204 §6.3 Verify: every ACVP `sigVer` case must be accepted or rejected
/// exactly as NIST expects.
#[test]
fn ml_dsa_65_sigver_matches_nist_acvp() {
    let file = load("ml_dsa_65_sigVer.json");
    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for group in &file.test_groups {
        assert_eq!(group.parameterSet, "ML-DSA-65");
        assert_eq!(group.preHash.as_deref(), Some("pure"));
        assert_eq!(group.externalMu, Some(false));

        for case in &group.tests {
            let pk_bytes = unhex(case.pk.as_ref().expect("pk"));
            let sig_bytes = unhex(case.signature.as_ref().expect("signature"));
            let msg = unhex(case.message.as_ref().expect("message"));
            let ctx = hex_or_empty(&case.context);
            let want = case.testPassed.unwrap_or(false);

            let got = match Signature::<MlDsa65>::try_from(&sig_bytes[..]) {
                Ok(sig) => match EncodedVerifyingKey::<MlDsa65>::try_from(&pk_bytes[..]) {
                    Ok(enc) => {
                        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
                        vk.verify_with_context(&msg, &ctx, &sig)
                    }
                    Err(_) => false,
                },
                // A signature that cannot even be decoded is invalid, which is
                // exactly the FIPS 204 §6.3 "return INVALID" path.
                Err(_) => false,
            };

            assert_eq!(
                got,
                want,
                "ML-DSA-65 sigVer tc{} ({}): expected {}, got {}",
                case.tcId,
                case.reason.as_deref().unwrap_or("no reason given"),
                if want { "VALID" } else { "INVALID" },
                if got { "VALID" } else { "INVALID" }
            );
            if want {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
    }

    assert!(accepted > 0, "vector set contains no valid signatures");
    assert!(
        rejected > 0,
        "vector set contains no invalid signatures (rejection path untested)"
    );
}

/// Every ACVP vector file must carry provenance metadata.
#[test]
fn vector_files_declare_provenance() {
    for name in [
        "ml_kem_768_keyGen.json",
        "ml_kem_768_encapDecap.json",
        "ml_dsa_65_keyGen.json",
        "ml_dsa_65_sigGen.json",
        "ml_dsa_65_sigVer.json",
    ] {
        let file = load(name);
        assert!(
            file.source.contains("NIST"),
            "{name} must name NIST as the source, found {:?}",
            file.source
        );
    }
}
