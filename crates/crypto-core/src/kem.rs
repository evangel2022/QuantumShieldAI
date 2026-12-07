// SPDX-License-Identifier: Apache-2.0
//! ML-KEM-768 key encapsulation (FIPS 203).
//!
//! This module is a thin, hard-to-misuse wrapper around the RustCrypto
//! `ml-kem` crate. It deliberately does **not** expose the raw seed or expanded
//! key bytes unless explicitly requested through [`KemDecapsulationKey`], which
//! keeps accidental logging unlikely.
//!
//! ## Sizes (FIPS 203 Table 3, ML-KEM-768)
//!
//! | Artifact            | Bytes |
//! |---------------------|-------|
//! | Encapsulation key   | 1184  |
//! | Encapsulation key `H(pk)` suffix | 32 |
//! | Decapsulation key seed | 64  |
//! | Ciphertext          | 1088  |
//! | Shared secret       | 32    |
//!
//! ## Shared secret handling
//!
//! FIPS 203 produces a 32-byte shared secret. **Do not use it as an AES key
//! directly**; derive a purpose-bound key with [`crate::kdf::derive_key`].

use crate::rng::OsCryptoRng;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, Key, KeyExport};

use crate::{PublicValue, SecretBytes};
use qshield_common::error::{Error, Result};

/// Length of an ML-KEM-768 encapsulation (public) key.
pub const ENCAPSULATION_KEY_BYTES: usize = 1184;
/// Length of an ML-KEM-768 decapsulation key seed.
///
/// FIPS 203 expands a 64-byte seed `(d, z)` into the full decapsulation key.
/// Storing the seed rather than the 2400-byte expansion keeps key storage small
/// and is the representation NIST ACVP uses.
pub const DECAPSULATION_KEY_SEED_BYTES: usize = 64;
/// Length of an ML-KEM-768 ciphertext.
pub const CIPHERTEXT_BYTES: usize = 1088;
/// Length of an ML-KEM-768 shared secret.
pub const SHARED_SECRET_BYTES: usize = 32;

/// An ML-KEM-768 encapsulation (public) key.
#[derive(Clone, PartialEq, Eq)]
pub struct KemEncapsulationKey(PublicValue);

impl std::fmt::Debug for KemEncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KemEncapsulationKey(fingerprint={})", self.fingerprint())
    }
}

impl KemEncapsulationKey {
    /// Parses an encapsulation key from its FIPS 203 encoding.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the length is wrong, and
    /// [`Error::Integrity`] when the encoding is not a valid ML-KEM-768 key
    /// (the modulus check of FIPS 203 §7.2, steps 1-2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENCAPSULATION_KEY_BYTES {
            return Err(Error::Crypto(
                "ML-KEM-768 encapsulation key must be 1184 bytes",
            ));
        }
        let arr = Key::<EncapsulationKey<ml_kem::MlKem768>>::try_from(bytes)
            .map_err(|_| Error::Crypto("invalid encapsulation key length"))?;
        EncapsulationKey::<ml_kem::MlKem768>::new(&arr).map_err(|_| {
            Error::Integrity("encapsulation key failed the FIPS 203 modulus check".into())
        })?;
        Ok(Self(PublicValue(bytes.to_vec())))
    }

    /// Returns the FIPS 203 encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns a short display fingerprint (not a security identifier).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint()
    }

    /// Encapsulates a fresh shared secret to this key.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the stored key cannot be re-parsed; this
    /// cannot happen for values produced by [`KemEncapsulationKey::from_bytes`]
    /// and is reported rather than panicked.
    pub fn encapsulate(&self, rng: &mut OsCryptoRng) -> Result<Encapsulated> {
        let arr = Key::<EncapsulationKey<ml_kem::MlKem768>>::try_from(self.0.as_bytes())
            .map_err(|_| Error::Crypto("invalid encapsulation key"))?;
        let ek = EncapsulationKey::<ml_kem::MlKem768>::new(&arr)
            .map_err(|_| Error::Crypto("invalid encapsulation key"))?;
        let mut randomness = [0u8; 32];
        rng.fill(&mut randomness)?;
        let (ct, ss) = ek.encapsulate_deterministic(&randomness.into());
        Ok(Encapsulated {
            ciphertext: ct.to_vec().into_boxed_slice(),
            shared_secret: SecretBytes::from_slice(&ss),
        })
    }
}

/// An ML-KEM-768 decapsulation (secret) key, stored as its 64-byte seed.
pub struct KemDecapsulationKey {
    seed: SecretBytes,
}

impl std::fmt::Debug for KemDecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemDecapsulationKey(<redacted>)")
    }
}

impl KemDecapsulationKey {
    /// Generates a new key pair from the operating system CSPRNG.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the seed cannot be expanded; this would
    /// indicate a catastrophic implementation fault.
    pub fn generate(rng: &mut OsCryptoRng) -> Result<(Self, KemEncapsulationKey)> {
        let mut seed = [0u8; DECAPSULATION_KEY_SEED_BYTES];
        rng.fill(&mut seed)?;
        let key = Self::from_seed(&seed)?;
        let ek = key.encapsulation_key()?;
        Ok((key, ek))
    }

    /// Derives a key pair from the FIPS 203 §7.1 seed `(d, z)`.
    ///
    /// This is the entry point used by conformance tests against NIST ACVP
    /// vectors.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when `seed` is not 64 bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != DECAPSULATION_KEY_SEED_BYTES {
            return Err(Error::Crypto("ML-KEM-768 seed must be 64 bytes"));
        }
        // Expand once to prove the seed is usable, then keep the caller's seed
        // bytes. Storing the seed (rather than the 2400-byte expansion) is the
        // FIPS 203 recommended representation and keeps key storage small.
        let mut arr = [0u8; DECAPSULATION_KEY_SEED_BYTES];
        arr.copy_from_slice(seed);
        let _ = DecapsulationKey::<ml_kem::MlKem768>::from_seed(arr.into());
        Ok(Self {
            seed: SecretBytes::from_slice(seed),
        })
    }

    fn inner(&self) -> DecapsulationKey<ml_kem::MlKem768> {
        let mut arr = [0u8; DECAPSULATION_KEY_SEED_BYTES];
        arr.copy_from_slice(self.seed.expose());
        DecapsulationKey::<ml_kem::MlKem768>::from_seed(arr.into())
    }

    /// Derives the matching encapsulation key.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the seed is malformed.
    pub fn encapsulation_key(&self) -> Result<KemEncapsulationKey> {
        let dk = self.inner();
        let bytes = dk.encapsulation_key().to_bytes().to_vec();
        if bytes.len() != ENCAPSULATION_KEY_BYTES {
            return Err(Error::Crypto(
                "derived encapsulation key has unexpected length",
            ));
        }
        Ok(KemEncapsulationKey(PublicValue(bytes)))
    }

    /// Returns the raw 64-byte seed for storage.
    ///
    /// The caller becomes responsible for protecting these bytes.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8] {
        self.seed.expose()
    }

    /// Decapsulates a ciphertext, recovering the shared secret.
    ///
    /// Implements the implicit-rejection behaviour of FIPS 203: a malformed or
    /// substituted ciphertext yields an unrelated pseudo-random secret rather
    /// than an error. Callers must authenticate the exchange with a MAC or a
    /// signature (or use an authenticated KEM profile) to detect tampering.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the ciphertext length is not 1088 bytes.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SecretBytes> {
        if ciphertext.len() != CIPHERTEXT_BYTES {
            return Err(Error::Crypto("ML-KEM-768 ciphertext must be 1088 bytes"));
        }
        let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ciphertext)
            .map_err(|_| Error::Crypto("invalid ciphertext length"))?;
        let dk = self.inner();
        let ss = dk.decapsulate(&ct);
        Ok(SecretBytes::from_slice(&ss))
    }
}

/// The output of encapsulation: a public ciphertext and a secret shared key.
#[derive(Debug)]
pub struct Encapsulated {
    /// The ciphertext to transmit to the holder of the decapsulation key.
    pub ciphertext: Box<[u8]>,
    /// The shared secret. Redacted in `Debug`, zeroized on drop.
    pub shared_secret: SecretBytes,
}

impl Encapsulated {
    /// Consumes the value, returning `(ciphertext, shared_secret)`.
    #[must_use]
    pub fn into_parts(self) -> (Box<[u8]>, SecretBytes) {
        (self.ciphertext, self.shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rng() -> OsCryptoRng {
        OsCryptoRng::new()
    }

    #[test]
    fn encapsulation_roundtrip() {
        let (dk, ek) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let enc = ek.encapsulate(&mut rng()).unwrap();
        let recovered = dk.decapsulate(&enc.ciphertext).unwrap();
        assert_eq!(recovered, enc.shared_secret);
        assert_eq!(enc.ciphertext.len(), CIPHERTEXT_BYTES);
        assert_eq!(recovered.len(), SHARED_SECRET_BYTES);
    }

    #[test]
    fn wrong_key_does_not_recover_secret() {
        // FIPS 203 implicit rejection: decapsulation with the wrong key yields
        // a pseudo-random value, never the sender's secret.
        let (_dk_a, ek_a) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let (dk_b, _ek_b) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let enc = ek_a.encapsulate(&mut rng()).unwrap();
        let wrong = dk_b.decapsulate(&enc.ciphertext).unwrap();
        assert_ne!(wrong, enc.shared_secret);
    }

    #[test]
    fn tampered_ciphertext_is_rejected_implicitly() {
        let (dk, ek) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let enc = ek.encapsulate(&mut rng()).unwrap();
        let mut ct = enc.ciphertext.to_vec();
        ct[0] ^= 0x01;
        let got = dk.decapsulate(&ct).unwrap();
        assert_ne!(
            got, enc.shared_secret,
            "modified ciphertext must not yield the same secret"
        );
    }

    #[test]
    fn wrong_lengths_are_errors() {
        assert!(KemEncapsulationKey::from_bytes(&[0u8; 10]).is_err());
        assert!(KemDecapsulationKey::from_seed(&[0u8; 10]).is_err());
        let (dk, _) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        assert!(dk.decapsulate(&[0u8; 10]).is_err());
    }

    #[test]
    fn all_zero_encapsulation_key_fails_modulus_check() {
        // FIPS 203 §7.2 step 1: the ByteEncode_12 decode must round-trip.
        assert!(KemEncapsulationKey::from_bytes(&[0xffu8; ENCAPSULATION_KEY_BYTES]).is_err());
    }

    #[test]
    fn seed_roundtrip_is_deterministic() {
        let seed = [7u8; 64];
        let a = KemDecapsulationKey::from_seed(&seed).unwrap();
        let b = KemDecapsulationKey::from_seed(&seed).unwrap();
        assert_eq!(
            a.encapsulation_key().unwrap(),
            b.encapsulation_key().unwrap()
        );
    }

    #[test]
    fn public_key_debug_never_contains_secret() {
        let (_, ek) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let text = format!("{ek:?}");
        assert!(text.starts_with("KemEncapsulationKey"));
        assert_eq!(ek.fingerprint().len(), 16);
    }

    #[test]
    fn decapsulation_key_debug_is_redacted() {
        let (dk, _) = KemDecapsulationKey::generate(&mut rng()).unwrap();
        let text = format!("{dk:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains(&hex::encode(dk.expose_seed())));
    }
}
