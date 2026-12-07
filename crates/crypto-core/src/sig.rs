// SPDX-License-Identifier: Apache-2.0
//! ML-DSA-65 digital signatures (FIPS 204).
//!
//! Signing is **deterministic** (FIPS 204 Algorithm 2, `rnd = 0`), which makes
//! signatures reproducible for conformance testing against NIST ACVP and
//! removes the single most dangerous failure mode of ECDSA-style schemes
//! (nonce reuse). The hedged variant is available as
//! [`MlDsaSigningKey::sign_randomized`] for callers that prefer fault-injection
//! resistance over determinism.
//!
//! ## Sizes (FIPS 204 Table 2, ML-DSA-65)
//!
//! | Artifact      | Bytes |
//! |---------------|-------|
//! | Public key    | 1952  |
//! | Private seed  | 32    |
//! | Signature     | 3309  |
//!
//! ## Context strings
//!
//! Every signature should carry a context string identifying the protocol it
//! belongs to (RFC 9500 domain separation). Calls without a context use the
//! empty string, which FIPS 204 permits but which makes cross-protocol reuse
//! possible; production code should pass a context.

use crate::rng::{OsCryptoRng, SrcRng};
use ml_dsa::signature::{Keypair, SignatureEncoding};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};

use crate::{PublicValue, SecretBytes};
use qshield_common::error::{Error, Result};

/// Length of an ML-DSA-65 verifying (public) key.
pub const VERIFYING_KEY_BYTES: usize = 1952;
/// Length of an ML-DSA-65 private-key seed.
pub const SIGNING_KEY_SEED_BYTES: usize = 32;
/// Length of an ML-DSA-65 signature.
pub const SIGNATURE_BYTES: usize = 3309;

/// An ML-DSA-65 verifying (public) key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaVerifyingKey(PublicValue);

impl std::fmt::Debug for MlDsaVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsaVerifyingKey(fingerprint={})", self.fingerprint())
    }
}

impl MlDsaVerifyingKey {
    /// Parses a verifying key from its FIPS 204 encoding.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the length is not 1952 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != VERIFYING_KEY_BYTES {
            return Err(Error::Crypto("ML-DSA-65 verifying key must be 1952 bytes"));
        }
        if EncodedVerifyingKey::<MlDsa65>::try_from(bytes).is_err() {
            return Err(Error::Crypto("invalid verifying key encoding"));
        }
        Ok(Self(PublicValue(bytes.to_vec())))
    }

    /// Returns the FIPS 204 encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns a short display fingerprint (not a security identifier).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint()
    }

    /// Verifies `signature` over `message` with the given context string.
    ///
    /// Returns `Ok(())` only if the signature is valid. Any failure — malformed
    /// signature encoding, wrong key, wrong context — is an
    /// [`Error::Integrity`] error carrying no distinguishing detail, so the
    /// caller cannot build an oracle from error strings.
    ///
    /// # Errors
    /// Returns [`Error::Integrity`] when verification fails.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() != SIGNATURE_BYTES {
            return Err(Error::Integrity("invalid ML-DSA-65 signature".into()));
        }
        let sig = Signature::<MlDsa65>::try_from(signature)
            .map_err(|_| Error::Integrity("invalid ML-DSA-65 signature".into()))?;
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(self.0.as_bytes())
            .map_err(|_| Error::Crypto("invalid verifying key encoding"))?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
        if vk.verify_with_context(message, context, &sig) {
            Ok(())
        } else {
            Err(Error::Integrity(
                "ML-DSA-65 signature verification failed".into(),
            ))
        }
    }
}

/// An ML-DSA-65 signing (private) key, stored as its 32-byte seed.
pub struct MlDsaSigningKey {
    seed: SecretBytes,
}

impl std::fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlDsaSigningKey(<redacted>)")
    }
}

impl MlDsaSigningKey {
    /// Generates a new key pair from the operating system CSPRNG.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the seed cannot be expanded.
    pub fn generate(rng: &mut OsCryptoRng) -> Result<(Self, MlDsaVerifyingKey)> {
        let mut seed = [0u8; SIGNING_KEY_SEED_BYTES];
        rng.fill(&mut seed)?;
        let key = Self::from_seed(&seed)?;
        let vk = key.verifying_key()?;
        Ok((key, vk))
    }

    /// Derives a key pair from the FIPS 204 §6.1 seed `ξ`.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when `seed` is not 32 bytes.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != SIGNING_KEY_SEED_BYTES {
            return Err(Error::Crypto("ML-DSA-65 seed must be 32 bytes"));
        }
        Ok(Self {
            seed: SecretBytes::from_slice(seed),
        })
    }

    fn inner(&self) -> SigningKey<MlDsa65> {
        let mut arr = [0u8; SIGNING_KEY_SEED_BYTES];
        arr.copy_from_slice(self.seed.expose());
        SigningKey::<MlDsa65>::from_seed(&arr.into())
    }

    /// Derives the matching verifying key.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the derived key has an unexpected length.
    pub fn verifying_key(&self) -> Result<MlDsaVerifyingKey> {
        let vk = self.inner().verifying_key();
        let bytes = vk.encode().to_vec();
        MlDsaVerifyingKey::from_bytes(&bytes)
    }

    /// Returns the raw 32-byte seed for storage.
    ///
    /// The caller becomes responsible for protecting these bytes.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8] {
        self.seed.expose()
    }

    /// Signs `message` deterministically (FIPS 204 Algorithm 2, `rnd = 0`).
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the context string exceeds 255 bytes
    /// (FIPS 204 caps `ctx` at 255 bytes) or if rejection sampling fails.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if context.len() > 255 {
            return Err(Error::Crypto("ML-DSA-65 context must be at most 255 bytes"));
        }
        let sk = self.inner();
        let sig = sk
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| Error::Crypto("ML-DSA-65 signing failed"))?;
        Ok(sig.to_bytes().to_vec())
    }

    /// Signs `message` with a fresh random nonce (hedged / randomized variant).
    ///
    /// Use this when protection against fault-injection attacks on the
    /// deterministic derivation matters more than reproducibility. The
    /// signature is still fully interoperable with [`MlDsaVerifyingKey::verify`].
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] if the context is too long, the OS entropy
    /// source fails, or signing fails.
    pub fn sign_randomized(
        &self,
        message: &[u8],
        context: &[u8],
        rng: &mut OsCryptoRng,
    ) -> Result<Vec<u8>> {
        if context.len() > 255 {
            return Err(Error::Crypto("ML-DSA-65 context must be at most 255 bytes"));
        }
        let mut rnd = SrcRng::new(rng);
        let sk = self.inner();
        let sig = sk
            .expanded_key()
            .sign_randomized(message, context, &mut rnd)
            .map_err(|_| Error::Crypto("ML-DSA-65 randomized signing failed"))?;
        Ok(sig.to_bytes().to_vec())
    }

    /// Verifies a signature with this key's verifying key.
    ///
    /// # Errors
    /// Propagates [`Error::Crypto`] (key derivation) or [`Error::Integrity`]
    /// (verification failure).
    pub fn verify_self(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
        self.verifying_key()?.verify(message, context, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rng() -> OsCryptoRng {
        OsCryptoRng::new()
    }

    #[test]
    fn sign_verify_roundtrip() {
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let sig = sk.sign(b"hello quantum world", b"qshield-test").unwrap();
        assert_eq!(sig.len(), SIGNATURE_BYTES);
        vk.verify(b"hello quantum world", b"qshield-test", &sig)
            .unwrap();
    }

    #[test]
    fn deterministic_signatures_are_stable() {
        let (sk, _vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let a = sk.sign(b"msg", b"").unwrap();
        let b = sk.sign(b"msg", b"").unwrap();
        assert_eq!(a, b, "deterministic signing must be reproducible");
    }

    #[test]
    fn randomized_signatures_verify_but_differ() {
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let a = sk.sign_randomized(b"msg", b"ctx", &mut rng()).unwrap();
        let b = sk.sign_randomized(b"msg", b"ctx", &mut rng()).unwrap();
        assert_ne!(a, b);
        vk.verify(b"msg", b"ctx", &a).unwrap();
        vk.verify(b"msg", b"ctx", &b).unwrap();
    }

    #[test]
    fn wrong_context_is_rejected() {
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let sig = sk.sign(b"msg", b"context-a").unwrap();
        assert!(vk.verify(b"msg", b"context-b", &sig).is_err());
        assert!(vk.verify(b"msg", b"", &sig).is_err());
    }

    #[test]
    fn tampered_message_is_rejected() {
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let sig = sk.sign(b"transfer 10", b"").unwrap();
        assert!(vk.verify(b"transfer 999", b"", &sig).is_err());
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let mut sig = sk.sign(b"msg", b"").unwrap();
        sig[100] ^= 0xff;
        assert!(vk.verify(b"msg", b"", &sig).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let (sk_a, _vk_a) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let (_sk_b, vk_b) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let sig = sk_a.sign(b"msg", b"").unwrap();
        assert!(vk_b.verify(b"msg", b"", &sig).is_err());
    }

    #[test]
    fn malformed_sizes_are_errors() {
        assert!(MlDsaVerifyingKey::from_bytes(&[0u8; 3]).is_err());
        assert!(MlDsaSigningKey::from_seed(&[0u8; 3]).is_err());
        let (sk, vk) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        assert!(vk.verify(b"m", b"", &[0u8; 5]).is_err());
        assert!(sk.sign(b"m", &[0u8; 256]).is_err());
    }

    #[test]
    fn seed_derivation_is_deterministic() {
        let seed = [9u8; 32];
        let a = MlDsaSigningKey::from_seed(&seed).unwrap();
        let b = MlDsaSigningKey::from_seed(&seed).unwrap();
        assert_eq!(a.verifying_key().unwrap(), b.verifying_key().unwrap());
        assert_eq!(a.sign(b"x", b"").unwrap(), b.sign(b"x", b"").unwrap());
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        let (sk, _) = MlDsaSigningKey::generate(&mut rng()).unwrap();
        let text = format!("{sk:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains(&hex::encode(sk.expose_seed())));
    }
}
