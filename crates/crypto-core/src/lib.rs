// SPDX-License-Identifier: Apache-2.0
//! # `qshield-crypto-core`
//!
//! The cryptographic core of QuantumShield AI Community Edition.
//!
//! ## Primitives
//!
//! | Primitive  | Standard                  | Role in QuantumShield                     |
//! |------------|---------------------------|-------------------------------------------|
//! | ML-KEM-768 | FIPS 203                  | Post-quantum key encapsulation             |
//! | ML-DSA-65  | FIPS 204                  | Post-quantum digital signatures            |
//! | AES-256-GCM| FIPS 197 + SP 800-38D     | Record encryption for key material at rest |
//! | HKDF-SHA-384 | RFC 5869                | Key derivation                            |
//!
//! ## Validation statement
//!
//! The *implementations* are provided by the RustCrypto `ml-kem`, `ml-dsa`,
//! `aes-gcm` and `hkdf` crates. They are **not** FIPS-validated modules; this
//! project makes no CMVP claim. What this crate does guarantee, and what the
//! test suite proves is:
//!
//! * **ML-KEM-768** reproduces the NIST ACVP *keyGen* and *encapDecap*
//!   expected results byte-for-byte (FIPS 203 §7.1, §7.2).
//! * **ML-DSA-65** reproduces the NIST ACVP *keyGen* and deterministic
//!   (external interface, pure mode) *sigGen* expected signatures
//!   byte-for-byte, and rejects corrupted signatures.
//! * **AES-256-GCM** is checked against the known-answer vectors from
//!   *The Galois/Counter Mode of Operation (GCM)*, §B and §C, and against
//!   authentication-failure vectors (wrong key, wrong tag, truncated tag).
//!
//! Vectors are embedded in `tests/` so the guarantee is reproducible offline.
//!
//! ## Non-goals in Phase 1
//!
//! No key storage, no rotation, no PKI, no HSM. Those arrive in Phase 2
//! (key-management crate). This crate is deliberately *stateless*: every
//! operation takes explicit inputs and returns explicit outputs.
//!
//! ## Memory hygiene
//!
//! Secret key material is wrapped in [`SecretBytes`], which zeroizes on drop and
//! never implements `Debug`/`Display`.

#![forbid(unsafe_code)]
// Tests are allowed to unwrap/expect: a panicking assertion is how a test fails.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod aead;
pub mod inventory;
pub mod kdf;
pub mod kem;
pub mod rng;
pub mod sig;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A byte buffer holding secret material.
///
/// * Zeroized on drop via [`ZeroizeOnDrop`].
/// * `Debug` prints only a length, never contents.
/// * Comparison uses [`subtle`] constant-time equality.
///
/// Cloning is explicit: `SecretBytes` intentionally does *not* implement
/// `Clone`, to make accidental fan-out of key material a compile error.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps owned bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Wraps a fixed-size array, copying it into the heap buffer.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Returns the bytes for use at a single trust boundary.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the raw bytes.
    ///
    /// The caller becomes responsible for zeroizing them.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        // Move out without running Drop on the moved vec contents twice:
        // `ManuallyDrop` would require unsafe, which is forbidden here.
        // Cloning is acceptable at this explicit boundary.
        self.0.clone()
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBytes({} bytes, redacted)", self.0.len())
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        subtle::ConstantTimeEq::ct_eq(self.0.as_slice(), other.0.as_slice()).into()
    }
}

impl Eq for SecretBytes {}

/// A non-secret public key or value, formatted as uppercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicValue(pub Vec<u8>);

impl PublicValue {
    /// Returns the raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    /// Produces a short, stable fingerprint for display in the UI.
    ///
    /// This is the first 8 bytes of SHA-256, rendered as 16 hex characters.
    /// It is a *display aid only*, **not** a security identifier: it is too
    /// short to resist collision attacks.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&self.0);
        hex::encode(&digest[..8])
    }
}

/// The primitive identity used by diagnostics and the UI.
///
/// A `(name, standard, category)` triple plus the sizes the implementation
/// actually exports, so that documentation, wire responses and tests cannot
/// drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrimitiveSpec {
    /// Canonical name, e.g. `ML-KEM-768`.
    pub name: &'static str,
    /// Standard, e.g. `FIPS 203`.
    pub standard: &'static str,
    /// NIST security category as a string (`"3"`, `"5"`, ...).
    pub category: &'static str,
    /// Public key size in bytes.
    pub public_key_bytes: u32,
    /// Secret key size in bytes.
    pub secret_key_bytes: u32,
    /// Ciphertext size in bytes (KEM) or signature size (signature scheme).
    pub payload_bytes: u32,
}

/// Specification of ML-KEM-768 (FIPS 203).
pub const ML_KEM_768: PrimitiveSpec = PrimitiveSpec {
    name: "ML-KEM-768",
    standard: "FIPS 203",
    category: "3",
    public_key_bytes: 1184,
    secret_key_bytes: 64,
    payload_bytes: 1088,
};

/// Specification of ML-DSA-65 (FIPS 204).
pub const ML_DSA_65: PrimitiveSpec = PrimitiveSpec {
    name: "ML-DSA-65",
    standard: "FIPS 204",
    category: "3",
    public_key_bytes: 1952,
    secret_key_bytes: 32,
    payload_bytes: 3309,
};

/// Specification of AES-256-GCM (FIPS 197, SP 800-38D).
pub const AES_256_GCM: PrimitiveSpec = PrimitiveSpec {
    name: "AES-256-GCM",
    standard: "FIPS 197 / SP 800-38D",
    category: "N/A (symmetric)",
    public_key_bytes: 12,
    secret_key_bytes: 32,
    payload_bytes: 16,
};

/// Specification of HKDF-SHA-384 (RFC 5869).
pub const HKDF_SHA384: PrimitiveSpec = PrimitiveSpec {
    name: "HKDF-SHA-384",
    standard: "RFC 5869",
    category: "N/A (symmetric)",
    public_key_bytes: 0,
    secret_key_bytes: 48,
    payload_bytes: 48,
};

/// All primitives advertised by this build.
pub const ALL_PRIMITIVES: [PrimitiveSpec; 4] = [ML_KEM_768, ML_DSA_65, AES_256_GCM, HKDF_SHA384];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_redact_debug_output() {
        let s = SecretBytes::from_slice(b"super-secret-key");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("super-secret"), "{dbg}");
        assert!(dbg.contains("16 bytes"));
    }

    #[test]
    fn secret_bytes_compare_constant_time() {
        let a = SecretBytes::from_slice(b"abc");
        let b = SecretBytes::from_slice(b"abc");
        let c = SecretBytes::from_slice(b"abd");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn secret_bytes_validate() {
        let mut s = SecretBytes::from_slice(b"xyzzy");
        assert_eq!(s.len(), 5);
        assert!(!s.is_empty());
        assert!(!s.expose().is_empty());
        s.zeroize();
        assert!(s.expose().iter().all(|b| *b == 0));
    }

    #[test]
    fn primitive_sizes_match_standards() {
        // FIPS 203 Table 3: ML-KEM-768 ek = 1184, dk encoded = 2400.
        assert_eq!(ML_KEM_768.public_key_bytes, 1184);
        assert_eq!(ML_KEM_768.payload_bytes, 1088);
        // FIPS 204 Table 2: ML-DSA-65 pk = 1952, sig = 3309.
        assert_eq!(ML_DSA_65.public_key_bytes, 1952);
        assert_eq!(ML_DSA_65.payload_bytes, 3309);
        assert_eq!(AES_256_GCM.secret_key_bytes, 32);
    }

    #[test]
    fn fingerprints_are_stable() {
        let v = PublicValue(vec![0u8; 1184]);
        assert_eq!(v.fingerprint().len(), 16);
        assert_eq!(v.fingerprint(), v.fingerprint());
    }
}
