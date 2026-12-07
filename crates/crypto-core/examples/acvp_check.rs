// SPDX-License-Identifier: Apache-2.0

// Test/example code may unwrap and expect: a panicking assertion is how a test
// reports failure. These lints stay denied in library and binary code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// This harness deliberately uses the *expanded* key encodings, because those are
// exactly the forms NIST ACVP vectors specify. The upstream crate marks them
// deprecated for new code, but they are required here for conformance testing.
#![allow(deprecated)]
// ACVP JSON uses camelCase field names, mirrored here to keep the harness
// obviously faithful to the source document.
#![allow(non_snake_case)]
//! NIST ACVP conformance harness (development aid, *not* shipped in the crate).
//!
//! Verifies that the RustCrypto `ml-kem` / `ml-dsa` crates, as used by
//! `qshield-crypto-core`, reproduce the official NIST ACVP expected results
//! byte-for-byte. Run with the vector directory as the first argument:
//!
//! ```text
//! cargo run --release -p qshield-crypto-core --example acvp_check -- <dir-with-acvp-json>
//! ```

use std::path::{Path, PathBuf};

use ml_dsa::signature::{Keypair, SignatureEncoding};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey as DsaSigningKey};
use ml_kem::{
    Decapsulate as _, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey,
    ExpandedKeyEncoding as _, KeyExport as _, MlKem768,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct AcvpRoot {
    testGroups: Vec<Tg>,
}

#[derive(Debug, Deserialize)]
#[allow(non_snake_case, dead_code)]
struct Tg {
    tgId: u64,
    parameterSet: String,
    testType: String,
    function: Option<String>,
    deterministic: Option<bool>,
    externalMu: Option<bool>,
    signatureInterface: Option<String>,
    preHash: Option<String>,
    tests: Vec<TestCase>,
}

#[derive(Debug, Deserialize)]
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

fn load(path: &Path) -> AcvpRoot {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn hexval(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_else(|e| panic!("bad hex: {e}"))
}

fn kem_keygen(dir: &Path) -> (usize, usize) {
    let root = load(&dir.join("ml_kem_768_keyGen.json"));
    let mut ok = 0;
    let mut total = 0;
    for g in &root.testGroups {
        if g.parameterSet != "ML-KEM-768" {
            continue;
        }
        for t in &g.tests {
            total += 1;
            let d = hexval(t.d.as_ref().expect("d"));
            let z = hexval(t.z.as_ref().expect("z"));
            let want_ek = hexval(t.ek.as_ref().expect("ek"));
            let want_dk = hexval(t.dk.as_ref().expect("dk"));
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&d);
            seed[32..].copy_from_slice(&z);
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
            let ek: &EncapsulationKey<MlKem768> = dk.encapsulation_key();
            let got_ek = ek.to_bytes().to_vec();
            let got_dk = dk.to_expanded_bytes().to_vec();
            assert_eq!(got_ek, want_ek, "{} tc{} ek mismatch", g.testType, t.tcId);
            assert_eq!(got_dk, want_dk, "{} tc{} dk mismatch", g.testType, t.tcId);
            ok += 1;
        }
    }
    (ok, total)
}

fn kem_encapdecap(dir: &Path) -> (usize, usize) {
    let root = load(&dir.join("ml_kem_768_encapDecap.json"));
    let mut ok = 0;
    let mut total = 0;
    for g in &root.testGroups {
        if g.parameterSet != "ML-KEM-768" {
            continue;
        }
        let function = g.function.as_deref().unwrap_or("");
        for t in &g.tests {
            total += 1;
            // FIPS 203 §7.3 key-validation vectors: the expected result is
            // `testPassed`, i.e. whether the implementation must accept or
            // reject the key. A correct rejection is a PASS, not a failure.
            if function == "decapsulationKeyCheck" {
                let dk_bytes = hexval(t.dk.as_ref().expect("dk"));
                let exp =
                    ExpandedDecapsulationKey::<MlKem768>::try_from(&dk_bytes[..]).expect("dk len");
                #[allow(deprecated)]
                let loaded = DecapsulationKey::<MlKem768>::from_expanded(&exp).is_ok();
                let want = t.testPassed.unwrap_or(false);
                assert_eq!(
                    loaded, want,
                    "dkCheck tg{} tc{} ({:?}) loaded={loaded}",
                    g.tgId, t.tcId, t.reason
                );
                ok += 1;
                continue;
            }
            if function == "encapsulationKeyCheck" {
                let ek_bytes = hexval(t.ek.as_ref().expect("ek"));
                let ek_ok = match ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(&ek_bytes[..])
                {
                    Ok(k) => EncapsulationKey::<MlKem768>::new(&k).is_ok(),
                    Err(_) => false,
                };
                let want = t.testPassed.unwrap_or(false);
                assert_eq!(
                    ek_ok, want,
                    "ekCheck tg{} tc{} ({:?})",
                    g.tgId, t.tcId, t.reason
                );
                ok += 1;
                continue;
            }

            // NIST ACVP serialises dk = dkPKE || ek || H(ek) || z. RustCrypto's
            // `from_seed` takes the (d, z) pair; `d` is not recoverable from the
            // expanded key, so we load the expanded form directly.
            let dk_bytes = hexval(t.dk.as_ref().expect("dk"));
            let exp =
                ExpandedDecapsulationKey::<MlKem768>::try_from(&dk_bytes[..]).expect("dk len");
            #[allow(deprecated)]
            let dk = DecapsulationKey::<MlKem768>::from_expanded(&exp)
                .unwrap_or_else(|_| panic!("from_expanded failed at tg{} tc{}", g.tgId, t.tcId));
            match function {
                "encapsulation" => {
                    let want_c = hexval(t.c.as_ref().expect("c"));
                    let want_k = hexval(t.k.as_ref().expect("k"));
                    let m = hexval(t.m.as_ref().expect("m"));
                    let ek_bytes = hexval(t.ek.as_ref().expect("ek"));
                    let ek = EncapsulationKey::<MlKem768>::new(
                        &ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(&ek_bytes[..])
                            .expect("ek len"),
                    )
                    .expect("valid ek");
                    let mut m32 = [0u8; 32];
                    m32.copy_from_slice(&m);
                    let (c, k) = ek.encapsulate_deterministic(&m32.into());
                    assert_eq!(c.to_vec(), want_c, "encap tc{} ciphertext", t.tcId);
                    assert_eq!(k.to_vec(), want_k, "encap tc{} shared key", t.tcId);
                }
                "decapsulation" => {
                    let c = hexval(t.c.as_ref().expect("c"));
                    let want_k = hexval(t.k.as_ref().expect("k"));
                    let c_arr = ml_kem::Ciphertext::<MlKem768>::try_from(&c[..]).expect("ct len");
                    let k = dk.decapsulate(&c_arr);
                    assert_eq!(
                        k.to_vec(),
                        want_k,
                        "decap tc{} ({:?})",
                        t.tcId,
                        t.testPassed
                    );
                }
                other => panic!("unexpected function {other}"),
            }
            ok += 1;
        }
    }
    (ok, total)
}

fn dsa_keygen(dir: &Path) -> (usize, usize) {
    let root = load(&dir.join("ml_dsa_65_keyGen.json"));
    let mut ok = 0;
    let mut total = 0;
    for g in &root.testGroups {
        if g.parameterSet != "ML-DSA-65" {
            continue;
        }
        for t in &g.tests {
            total += 1;
            let seed = hexval(t.seed.as_ref().expect("seed"));
            let want_pk = hexval(t.pk.as_ref().expect("pk"));
            let want_sk = hexval(t.sk.as_ref().expect("sk"));
            let mut s = [0u8; 32];
            s.copy_from_slice(&seed);
            let sk = DsaSigningKey::<MlDsa65>::from_seed(&s.into());
            let got_pk = sk.verifying_key().encode().to_vec();
            let got_sk = {
                let mut s = [0u8; 32];
                s.copy_from_slice(&seed);
                DsaSigningKey::<MlDsa65>::from_seed(&s.into())
                    .expanded_key()
                    .to_expanded()
                    .to_vec()
            };
            assert_eq!(got_pk, want_pk, "keyGen tc{} pk", t.tcId);
            assert_eq!(got_sk, want_sk, "keyGen tc{} sk", t.tcId);
            ok += 1;
        }
    }
    (ok, total)
}

fn dsa_siggen(dir: &Path) -> (usize, usize) {
    let root = load(&dir.join("ml_dsa_65_sigGen.json"));
    let mut ok = 0;
    let mut total = 0;
    for g in &root.testGroups {
        if g.parameterSet != "ML-DSA-65" {
            continue;
        }
        if g.signatureInterface.as_deref() != Some("external")
            || g.preHash.as_deref() != Some("pure")
            || g.externalMu == Some(true)
            || g.deterministic != Some(true)
        {
            continue;
        }
        for t in &g.tests {
            total += 1;
            // NIST ACVP ML-DSA `sk` is the expanded secret key
            // rho || K || tr || s1 || s2 || t0 (FIPS 204 §7.3), not the 32-byte
            // seed, so load it through `from_expanded`.
            let sk_bytes = hexval(t.sk.as_ref().expect("sk"));
            let exp = ml_dsa::ExpandedSigningKeyBytes::<MlDsa65>::try_from(&sk_bytes[..])
                .expect("sk len");
            #[allow(deprecated)]
            let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(&exp);
            let msg = hexval(t.message.as_ref().expect("message"));
            let ctx = hexval(t.context.as_deref().unwrap_or(""));
            let sig = sk.sign_deterministic(&msg, &ctx).expect("det sign");
            let got = sig.to_bytes().to_vec();
            let want = hexval(t.signature.as_ref().expect("signature"));
            if got != want {
                let first = got.iter().zip(want.iter()).position(|(a, b)| a != b);
                let matching = got.iter().zip(want.iter()).filter(|(a, b)| a == b).count();
                panic!(
                    "sigGen tg{} tc{} det signature mismatch (ctx_len={}, msg_len={}, first_diff={:?}, matching_bytes={}/{})",
                    g.tgId, t.tcId, ctx.len(), msg.len(), first, matching, got.len()
                );
            }
            // Also verify the signature with the correct context.
            let vk = sk.verifying_key();
            assert!(
                vk.verify_with_context(&msg, &ctx, &sig),
                "sigGen tc{} self-verify",
                t.tcId
            );
            // And confirm it does NOT verify under a wrong context.
            if !ctx.is_empty() {
                assert!(!vk.verify_with_context(&msg, b"wrong-ctx", &sig));
            }
            ok += 1;
        }
    }
    (ok, total)
}

fn dsa_sigver(dir: &Path) -> (usize, usize) {
    let root = load(&dir.join("ml_dsa_65_sigVer.json"));
    let mut ok = 0;
    let mut total = 0;
    for g in &root.testGroups {
        if g.parameterSet != "ML-DSA-65" {
            continue;
        }
        if g.preHash.as_deref() != Some("pure") || g.externalMu == Some(true) {
            continue;
        }
        for t in &g.tests {
            total += 1;
            let pk_bytes = hexval(t.pk.as_ref().expect("pk"));
            let sig_bytes = hexval(t.signature.as_ref().expect("signature"));
            let msg = hexval(t.message.as_ref().expect("message"));
            let ctx = hexval(t.context.as_deref().unwrap_or(""));
            let got = match Signature::<MlDsa65>::try_from(&sig_bytes[..]) {
                Ok(sig) => {
                    let pk = ml_dsa::VerifyingKey::<MlDsa65>::decode(
                        &EncodedVerifyingKey::<MlDsa65>::try_from(&pk_bytes[..]).expect("vk len"),
                    );
                    pk.verify_with_context(&msg, &ctx, &sig)
                }
                Err(_) => false,
            };
            let want = t.testPassed.unwrap_or(false);
            assert_eq!(got, want, "sigVer tc{} ({:?})", t.tcId, t.reason);
            ok += 1;
        }
    }
    (ok, total)
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            eprintln!("usage: acvp_check <vector-dir>");
            std::process::exit(2);
        });
    let results = [
        ("ML-KEM-768 keyGen", kem_keygen(&dir)),
        ("ML-KEM-768 encapDecap", kem_encapdecap(&dir)),
        ("ML-DSA-65 keyGen", dsa_keygen(&dir)),
        ("ML-DSA-65 sigGen", dsa_siggen(&dir)),
        ("ML-DSA-65 sigVer", dsa_sigver(&dir)),
    ];
    let mut failed = false;
    for (name, (ok, total)) in results {
        println!("{name}: {ok}/{total}");
        if ok == 0 || ok != total {
            failed = true;
        }
    }
    if failed {
        std::process::exit(1);
    }
    println!("ALL ACVP CHECKS PASSED");
}
