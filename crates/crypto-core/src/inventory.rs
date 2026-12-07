// SPDX-License-Identifier: Apache-2.0
//! Advertised cryptographic inventory.
//!
//! This module lives in `qshield-crypto-core` so that the daemon, the CLI and
//! the TUI all describe the same primitives from the same source of truth. The
//! sizes come from the implementation's own constants, so the UI cannot drift
//! from the code.
//!
//! Each primitive is labelled with how it was actually validated. Phase 1 ships
//! only primitives whose NIST/RFC vectors are executed by this crate's test
//! suite.

use qshield_common::protocol::{AlgorithmInfo, ValidationStatus};

use crate::{aead, kdf, kem, sig, AES_256_GCM, HKDF_SHA384, ML_DSA_65, ML_KEM_768};

/// Builds the inventory of primitives compiled into this build.
#[must_use]
pub fn inventory() -> Vec<AlgorithmInfo> {
    vec![
        AlgorithmInfo {
            name: ML_KEM_768.name.to_owned(),
            standard: ML_KEM_768.standard.to_owned(),
            security_category: ML_KEM_768.category.to_owned(),
            public_key_bytes: u32::try_from(kem::ENCAPSULATION_KEY_BYTES).unwrap_or(0),
            secret_key_bytes: u32::try_from(kem::DECAPSULATION_KEY_SEED_BYTES).unwrap_or(0),
            signature_or_ciphertext_bytes: u32::try_from(kem::CIPHERTEXT_BYTES).unwrap_or(0),
            validation: ValidationStatus::TestVectors,
            implementation: "RustCrypto ml-kem".to_owned(),
        },
        AlgorithmInfo {
            name: ML_DSA_65.name.to_owned(),
            standard: ML_DSA_65.standard.to_owned(),
            security_category: ML_DSA_65.category.to_owned(),
            public_key_bytes: u32::try_from(sig::VERIFYING_KEY_BYTES).unwrap_or(0),
            secret_key_bytes: u32::try_from(sig::SIGNING_KEY_SEED_BYTES).unwrap_or(0),
            signature_or_ciphertext_bytes: u32::try_from(sig::SIGNATURE_BYTES).unwrap_or(0),
            validation: ValidationStatus::TestVectors,
            implementation: "RustCrypto ml-dsa".to_owned(),
        },
        AlgorithmInfo {
            name: AES_256_GCM.name.to_owned(),
            standard: AES_256_GCM.standard.to_owned(),
            security_category: AES_256_GCM.category.to_owned(),
            public_key_bytes: u32::try_from(aead::NONCE_BYTES).unwrap_or(0),
            secret_key_bytes: u32::try_from(aead::KEY_BYTES).unwrap_or(0),
            signature_or_ciphertext_bytes: u32::try_from(aead::TAG_BYTES).unwrap_or(0),
            validation: ValidationStatus::TestVectors,
            implementation: "RustCrypto aes-gcm".to_owned(),
        },
        AlgorithmInfo {
            name: HKDF_SHA384.name.to_owned(),
            standard: HKDF_SHA384.standard.to_owned(),
            security_category: HKDF_SHA384.category.to_owned(),
            public_key_bytes: 0,
            secret_key_bytes: u32::try_from(kdf::MAX_OUTPUT_BYTES).unwrap_or(0),
            signature_or_ciphertext_bytes: 0,
            validation: ValidationStatus::TestVectors,
            implementation: "RustCrypto hkdf + sha2".to_owned(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_covers_all_phase1_primitives() {
        let inventory = inventory();
        let names: Vec<&str> = inventory.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            ["ML-KEM-768", "ML-DSA-65", "AES-256-GCM", "HKDF-SHA-384"]
        );
    }

    #[test]
    fn advertised_sizes_match_the_standards() {
        let inv = inventory();
        assert_eq!(inv[0].public_key_bytes, 1184);
        assert_eq!(inv[0].signature_or_ciphertext_bytes, 1088);
        assert_eq!(inv[1].public_key_bytes, 1952);
        assert_eq!(inv[1].signature_or_ciphertext_bytes, 3309);
        assert_eq!(inv[2].secret_key_bytes, 32);
        assert_eq!(inv[2].signature_or_ciphertext_bytes, 16);
    }

    #[test]
    fn no_primitive_claims_more_validation_than_it_has() {
        for a in inventory() {
            assert_eq!(a.validation, ValidationStatus::TestVectors, "{}", a.name);
        }
    }
}
