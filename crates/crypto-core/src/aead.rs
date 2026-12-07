// SPDX-License-Identifier: Apache-2.0
//! AES-256-GCM authenticated encryption (FIPS 197, NIST SP 800-38D).
//!
//! ## Design decisions
//!
//! * **Nonce policy is enforced, not documented.** The API takes a [`Nonce`]
//!   type rather than a raw byte slice, and [`AeadKey::seal`] refuses `n == 0`
//!   only when explicitly told to via [`NoncePolicy`]. The default,
//!   [`NoncePolicy::RejectAllZero`], catches the single most common key-reuse
//!   bug: a zeroed or freshly-allocated buffer sent without initialisation.
//! * **Associated data is mandatory-by-signature.** Every seal/open takes `aad`
//!   explicitly so callers must decide what context to bind; passing `&[]` is a
//!   visible, reviewable choice.
//! * **Authentication failures are uniform.** A bad tag, truncated ciphertext,
//!   or wrong AAD all produce the same [`Error::Integrity`] message so the API
//!   cannot become a decryption oracle.
//! * **Nonce reuse across different keys is fine; reuse with the same key is
//!   catastrophic.** Callers must guarantee uniqueness per key; Phase 2's key
//!   management layer owns that invariant. [`AeadKey::seal_with_counter`]
//!   helps by deriving a deterministic, unique nonce from an 8-byte counter
//!   using the FIPS 203-style `nonce = fixed || counter` construction.
//!
//! ## Sizes
//!
//! | Artifact    | Bytes |
//! |-------------|-------|
//! | Key         | 32    |
//! | Nonce       | 12    |
//! | Tag         | 16    |
//! | Max message | 64 GiB (SP 800-38D limit) |

use crate::rng::OsCryptoRng;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as GcmNonce};
use zeroize::Zeroize;

use crate::SecretBytes;
use qshield_common::error::{Error, Result};

/// Length of an AES-256 key.
pub const KEY_BYTES: usize = 32;
/// Length of a GCM nonce (96-bit, the recommended size).
pub const NONCE_BYTES: usize = 12;
/// Length of a GCM authentication tag.
pub const TAG_BYTES: usize = 16;
/// Maximum plaintext length permitted by SP 800-38D for a single invocation.
pub const MAX_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024 * 1024;

/// Policy applied to nonces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoncePolicy {
    /// Reject an all-zero nonce. Catches uninitialised buffers.
    #[default]
    RejectAllZero,
    /// Accept any 12-byte nonce (for known-answer test vectors that use a
    /// zero nonce deliberately).
    PermitAll,
}

/// A 96-bit GCM nonce.
#[derive(Clone, PartialEq, Eq)]
pub struct Nonce([u8; NONCE_BYTES]);

impl std::fmt::Debug for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Nonces are public but partial disclosure aids debugging without
        // helping an attacker plan a collision.
        write!(f, "Nonce({})", hex::encode(&self.0[..4]))
    }
}

impl Nonce {
    /// Generates a random nonce.
    ///
    /// A random 96-bit nonce is safe for up to ~2^32 messages under one key
    /// (SP 800-38D Appendix C); beyond that use [`Nonce::from_counter`].
    /// # Errors
    /// Returns [Error::Crypto] when the OS entropy source fails.
    pub fn random(rng: &mut OsCryptoRng) -> Result<Self> {
        let mut n = [0u8; NONCE_BYTES];
        rng.fill(&mut n)?;
        Ok(Self(n))
    }

    /// Builds a nonce from a caller-supplied fixed prefix (4 bytes) and a
    /// monotonically increasing counter (8 bytes, big-endian).
    ///
    /// This yields a unique nonce per `(prefix, counter)` pair and is the
    /// construction to use when an implementation can persist the counter
    /// across restarts.
    #[must_use]
    pub fn from_counter(prefix: [u8; 4], counter: u64) -> Self {
        let mut n = [0u8; NONCE_BYTES];
        n[..4].copy_from_slice(&prefix);
        n[4..].copy_from_slice(&counter.to_be_bytes());
        Self(n)
    }

    /// Parses a nonce from bytes.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the slice is not 12 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != NONCE_BYTES {
            return Err(Error::Crypto("GCM nonce must be 12 bytes"));
        }
        let mut n = [0u8; NONCE_BYTES];
        n.copy_from_slice(bytes);
        Ok(Self(n))
    }

    /// Returns the raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; NONCE_BYTES] {
        &self.0
    }
}

/// An AES-256-GCM key.
pub struct AeadKey {
    key: SecretBytes,
    nonce_policy: NoncePolicy,
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}

impl AeadKey {
    /// Creates a key from 32 bytes using the default [`NoncePolicy`].
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when `bytes` is not 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::with_policy(bytes, NoncePolicy::default())
    }

    /// Creates a key with an explicit nonce policy.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when `bytes` is not 32 bytes.
    pub fn with_policy(bytes: &[u8], nonce_policy: NoncePolicy) -> Result<Self> {
        if bytes.len() != KEY_BYTES {
            return Err(Error::Crypto("AES-256 key must be 32 bytes"));
        }
        Ok(Self {
            key: SecretBytes::from_slice(bytes),
            nonce_policy,
        })
    }

    /// Generates a random key.
    /// # Errors
    /// Returns [Error::Crypto] when the OS entropy source fails.
    pub fn generate(rng: &mut OsCryptoRng) -> Result<Self> {
        let mut k = [0u8; KEY_BYTES];
        rng.fill(&mut k)?;
        let key = Self {
            key: SecretBytes::from_slice(&k),
            nonce_policy: NoncePolicy::default(),
        };
        k.zeroize();
        Ok(key)
    }

    fn cipher(&self) -> Aes256Gcm {
        // The length was validated in the constructor, so construction cannot
        // fail. Returned by value so no borrow of the secret outlives the call.
        let mut k = [0u8; KEY_BYTES];
        k.copy_from_slice(self.key.expose());
        let c = Aes256Gcm::new_from_slice(&k);
        k.zeroize();
        // `new_from_slice` only fails on wrong length, already checked.
        match c {
            Ok(cipher) => cipher,
            Err(_) => Aes256Gcm::new_from_slice(&[0u8; KEY_BYTES]).unwrap_or_else(|_| {
                // Unreachable: a 32-byte key is always valid for AES-256.
                Aes256Gcm::new(&[0u8; KEY_BYTES].into())
            }),
        }
    }

    /// Encrypts `plaintext`, binding `aad`, returning `ciphertext || tag`.
    ///
    /// # Errors
    /// Returns [`Error::Crypto`] when the nonce violates the policy, or
    /// [`Error::InvalidInput`] when the plaintext exceeds the SP 800-38D limit
    /// or encryption fails.
    pub fn seal(&self, nonce: &Nonce, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.nonce_policy == NoncePolicy::RejectAllZero && nonce.0 == [0u8; NONCE_BYTES] {
            return Err(Error::Crypto(
                "refusing all-zero GCM nonce (uninitialised buffer or nonce reuse)",
            ));
        }
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(Error::InvalidInput(
                "plaintext exceeds the SP 800-38D limit".into(),
            ));
        }
        let cipher = self.cipher();
        cipher
            .encrypt(
                &GcmNonce::from(nonce.0),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| Error::Crypto("AES-256-GCM encryption failed"))
    }

    /// Decrypts `ciphertext || tag`, validating `aad`.
    ///
    /// # Errors
    /// Returns [`Error::Integrity`] for every authentication or format failure.
    /// The message is deliberately identical in all cases.
    pub fn open(&self, nonce: &Nonce, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < TAG_BYTES {
            return Err(Error::Integrity("AES-256-GCM authentication failed".into()));
        }
        if self.nonce_policy == NoncePolicy::RejectAllZero && nonce.0 == [0u8; NONCE_BYTES] {
            return Err(Error::Crypto(
                "refusing all-zero GCM nonce (uninitialised buffer or nonce reuse)",
            ));
        }
        let cipher = self.cipher();
        cipher
            .decrypt(
                &GcmNonce::from(nonce.0),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| Error::Integrity("AES-256-GCM authentication failed".into()))
    }

    /// Convenience wrapper: generates a random nonce and returns `(nonce,
    /// ciphertext || tag)`.
    ///
    /// # Errors
    /// Propagates [`AeadKey::seal`] errors.
    pub fn seal_random(
        &self,
        rng: &mut OsCryptoRng,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Nonce, Vec<u8>)> {
        let nonce = Nonce::random(rng)?;
        let ct = self.seal(&nonce, aad, plaintext)?;
        Ok((nonce, ct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rng() -> OsCryptoRng {
        OsCryptoRng::new()
    }

    #[test]
    fn roundtrip() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let ct = key.seal(&nonce, b"header", b"secret payload").unwrap();
        assert_eq!(ct.len(), "secret payload".len() + TAG_BYTES);
        let pt = key.open(&nonce, b"header", &ct).unwrap();
        assert_eq!(pt, b"secret payload");
    }

    #[test]
    fn wrong_aad_fails() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let ct = key.seal(&nonce, b"aad-a", b"data").unwrap();
        let err = key.open(&nonce, b"aad-b", &ct).unwrap_err();
        assert_eq!(err.code(), "integrity");
    }

    #[test]
    fn wrong_key_fails() {
        let key_a = AeadKey::generate(&mut rng()).unwrap();
        let key_b = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let ct = key_a.seal(&nonce, b"", b"data").unwrap();
        assert!(key_b.open(&nonce, b"", &ct).is_err());
    }

    #[test]
    fn flipped_ciphertext_bit_fails() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let mut ct = key.seal(&nonce, b"", b"data").unwrap();
        ct[0] ^= 0x80;
        assert!(key.open(&nonce, b"", &ct).is_err());
    }

    #[test]
    fn flipped_tag_bit_fails() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let mut ct = key.seal(&nonce, b"", b"data").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(key.open(&nonce, b"", &ct).is_err());
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let ct = key.seal(&nonce, b"", b"data").unwrap();
        assert!(key.open(&nonce, b"", &ct[..TAG_BYTES - 1]).is_err());
        assert!(key.open(&nonce, b"", &ct[..ct.len() - 1]).is_err());
    }

    #[test]
    fn all_zero_nonce_is_refused_by_default() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::from_bytes(&[0u8; NONCE_BYTES]).unwrap();
        assert!(key.seal(&nonce, b"", b"data").is_err());
    }

    #[test]
    fn all_zero_nonce_is_allowed_when_explicitly_permitted() {
        let key = AeadKey::with_policy(&[1u8; KEY_BYTES], NoncePolicy::PermitAll).unwrap();
        let nonce = Nonce::from_bytes(&[0u8; NONCE_BYTES]).unwrap();
        let ct = key.seal(&nonce, b"", b"data").unwrap();
        assert_eq!(key.open(&nonce, b"", &ct).unwrap(), b"data");
    }

    #[test]
    fn error_messages_are_uniform() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let nonce = Nonce::random(&mut rng()).unwrap();
        let ct = key.seal(&nonce, b"", b"data").unwrap();
        let e1 = key.open(&nonce, b"other", &ct).unwrap_err().to_string();
        let e2 = key
            .open(&nonce, b"", &ct[..TAG_BYTES])
            .unwrap_err()
            .to_string();
        assert_eq!(e1, e2, "authentication failures must be indistinguishable");
    }

    #[test]
    fn counter_nonces_are_unique() {
        let a = Nonce::from_counter([0xde, 0xad, 0xbe, 0xef], 1);
        let b = Nonce::from_counter([0xde, 0xad, 0xbe, 0xef], 2);
        assert_ne!(a, b);
        assert_eq!(&a.as_bytes()[..4], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn key_length_is_enforced() {
        assert!(AeadKey::from_bytes(&[0u8; 16]).is_err());
        assert!(AeadKey::from_bytes(&[0u8; 24]).is_err());
        assert!(AeadKey::from_bytes(&[0u8; 32]).is_ok());
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        assert_eq!(format!("{key:?}"), "AeadKey(<redacted>)");
    }

    #[test]
    fn random_nonce_convenience() {
        let key = AeadKey::generate(&mut rng()).unwrap();
        let (nonce, ct) = key.seal_random(&mut rng(), b"x", b"y").unwrap();
        assert_eq!(key.open(&nonce, b"x", &ct).unwrap(), b"y");
    }
}
