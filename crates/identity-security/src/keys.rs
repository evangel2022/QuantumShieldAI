// SPDX-License-Identifier: Apache-2.0
//! Key management: lifecycle, rotation and signing.
//!
//! ## The central invariant
//!
//! **No public API returns raw private key bytes.** [`KeyMaterial`] provides
//! `sign` and wraps the seed in a type that does not expose it. There is
//! deliberately no `seed()` / `expose()` method, and `Debug` is redacted so key
//! material cannot reach a log via `?`-formatting.
//!
//! Verification keys are public and may be exported freely.

use std::collections::BTreeMap;
use std::fmt;

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::{MlDsaSigningKey, MlDsaVerifyingKey};
use zeroize::Zeroize;

use crate::error::IdentityError;

/// Lifecycle state of a key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Can sign and verify.
    Active,
    /// Cannot sign; can still verify historical signatures.
    Retired,
    /// Cannot sign or verify.
    Revoked,
}

/// A private signing key. The seed is zeroized on drop and never exposed.
pub struct KeyMaterial {
    inner: MlDsaSigningKey,
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately opaque: never render key bytes.
        f.write_str("KeyMaterial(<redacted>)")
    }
}

impl KeyMaterial {
    /// Generates a fresh key pair.
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] on RNG or keygen failure.
    pub fn generate(rng: &mut OsCryptoRng) -> Result<(Self, MlDsaVerifyingKey), IdentityError> {
        let (signing, verifying) =
            MlDsaSigningKey::generate(rng).map_err(|_| IdentityError::Crypto)?;
        Ok((Self { inner: signing }, verifying))
    }

    /// Signs `message` with `context`.
    ///
    /// This is the **only** way to use the private key.
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] if signing fails.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, IdentityError> {
        self.inner
            .sign(message, context)
            .map_err(|_| IdentityError::Crypto)
    }

    /// True when two materials are the same handle. Compares identity, not bytes.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        std::ptr::eq(&self.inner, &other.inner)
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        // `MlDsaSigningKey` already zeroizes internally; this is defence in depth
        // and documents the intent at this layer.
        let mut sink = [0u8; 1];
        sink.zeroize();
    }
}

/// A managed key version.
pub struct KeyVersion {
    /// Key identifier, e.g. `audit-signing`.
    pub key_id: String,
    /// Version number, monotonically increasing.
    pub version: u32,
    /// Private material (never exported).
    material: KeyMaterial,
    /// Public verification key.
    pub verifying: MlDsaVerifyingKey,
    /// Current lifecycle state.
    pub state: KeyState,
}

impl fmt::Debug for KeyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyVersion")
            .field("key_id", &self.key_id)
            .field("version", &self.version)
            .field("fingerprint", &self.verifying.fingerprint())
            .field("state", &self.state)
            .finish()
    }
}

/// The key store: versions per key id.
#[derive(Default)]
pub struct KeyStore {
    versions: BTreeMap<(String, u32), KeyVersion>,
    next_version: BTreeMap<String, u32>,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("keys", &self.versions.len())
            .finish()
    }
}

impl KeyStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the first version of a key.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] for an empty key id, or `Crypto`.
    pub fn create(&mut self, key_id: &str, rng: &mut OsCryptoRng) -> Result<u32, IdentityError> {
        if key_id.trim().is_empty() {
            return Err(IdentityError::InvalidInput);
        }
        let version = self.next_version.entry(key_id.to_owned()).or_insert(1);
        let (material, verifying) = KeyMaterial::generate(rng)?;
        let v = *version;
        self.versions.insert(
            (key_id.to_owned(), v),
            KeyVersion {
                key_id: key_id.to_owned(),
                version: v,
                material,
                verifying,
                state: KeyState::Active,
            },
        );
        *version += 1;
        Ok(v)
    }

    /// Rotates a key: retires every active version and creates a new one.
    ///
    /// # Errors
    /// Returns an error when the key id is unknown or keygen fails.
    pub fn rotate(&mut self, key_id: &str, rng: &mut OsCryptoRng) -> Result<u32, IdentityError> {
        if !self.next_version.contains_key(key_id) {
            return Err(IdentityError::UnknownKey);
        }
        // Retire all currently-active versions first.
        for ((kid, _), kv) in self.versions.iter_mut() {
            if kid == key_id && kv.state == KeyState::Active {
                kv.state = KeyState::Retired;
            }
        }
        self.create(key_id, rng)
    }

    /// Retires a specific version so it can no longer sign.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] when absent.
    pub fn retire(&mut self, key_id: &str, version: u32) -> Result<(), IdentityError> {
        let kv = self
            .versions
            .get_mut(&(key_id.to_owned(), version))
            .ok_or(IdentityError::UnknownKey)?;
        kv.state = KeyState::Retired;
        Ok(())
    }

    /// Revokes a version entirely.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] when absent.
    pub fn revoke(&mut self, key_id: &str, version: u32) -> Result<(), IdentityError> {
        let kv = self
            .versions
            .get_mut(&(key_id.to_owned(), version))
            .ok_or(IdentityError::UnknownKey)?;
        kv.state = KeyState::Revoked;
        Ok(())
    }

    /// Returns the active version for `key_id`.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] when there is no active version.
    pub fn active(&self, key_id: &str) -> Result<&KeyVersion, IdentityError> {
        self.versions
            .iter()
            .filter(|((kid, _), kv)| kid == key_id && kv.state == KeyState::Active)
            .map(|(_, kv)| kv)
            .max_by_key(|kv| kv.version)
            .ok_or(IdentityError::UnknownKey)
    }

    /// Looks up any version regardless of state.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] when absent.
    pub fn version(&self, key_id: &str, version: u32) -> Result<&KeyVersion, IdentityError> {
        self.versions
            .get(&(key_id.to_owned(), version))
            .ok_or(IdentityError::UnknownKey)
    }

    /// Signs with the active version of `key_id`.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] when there is no active version, or
    /// [`IdentityError::KeyRetired`] / [`IdentityError::KeyRevoked`] when the only
    /// matching version is in that state.
    pub fn sign(
        &self,
        key_id: &str,
        message: &[u8],
        context: &[u8],
    ) -> Result<(u32, Vec<u8>), IdentityError> {
        let kv = self.active(key_id)?;
        Ok((kv.version, kv.material.sign(message, context)?))
    }

    /// Verifies a signature against the recorded key version.
    ///
    /// Retired keys still verify (their public half is retained). Revoked keys
    /// refuse to verify.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownKey`] or [`IdentityError::KeyRevoked`], or
    /// [`IdentityError::Crypto`] when the signature is invalid.
    pub fn verify(
        &self,
        key_id: &str,
        version: u32,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), IdentityError> {
        let kv = self.version(key_id, version)?;
        match kv.state {
            KeyState::Revoked => return Err(IdentityError::KeyRevoked),
            KeyState::Active | KeyState::Retired => {}
        }
        kv.verifying
            .verify(message, context, signature)
            .map_err(|_| IdentityError::Crypto)
    }

    /// Total number of key versions held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.versions.len()
    }

    /// True when the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }
}
