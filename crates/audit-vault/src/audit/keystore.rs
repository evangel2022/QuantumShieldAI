// SPDX-License-Identifier: Apache-2.0
//! Persistent audit signing key (Alpha RC Fix 005, Lane A).
//!
//! ## Why
//!
//! The daemon used to generate a fresh ML-DSA-65 keypair on every start while
//! always labelling it `audit-key-1`. Events written by one process therefore could
//! not be verified by the next, so historical audit signatures did not survive a
//! restart. This module gives the audit key a **stable content-derived identity** and
//! persists the private key **sealed by the host-protected KEK**.
//!
//! ## Storage
//!
//! | Field | Content |
//! |---|---|
//! | `key_id` | `SHA-256(DOMAIN || canonical(public_key))`, 64 hex chars |
//! | `public_key` | ML-DSA-65 verifying key (1952 bytes), plaintext — public data |
//! | `wrapped_seed` | the 32-byte ML-DSA seed, AES-256-GCM sealed by the KEK |
//! | `kek_id`, `kek_version` | which KEK wrapped it |
//!
//! The ML-DSA **private key / seed is never stored unwrapped**, never logged, and
//! never appears in `Debug`.
//!
//! ## Domain separation
//!
//! The private-key wrap uses its own AAD domain,
//! [`AUDIT_KEY_WRAP_CONTEXT`] = `QSHIELD-AUDIT-SIGNING-KEY-v1`, which is distinct
//! from the vault DEK domain `QSHIELD-VAULT-DEK-v1`. A vault DEK envelope can
//! therefore never be accepted as an audit-key envelope, and vice versa.
//!
//! ## Key taxonomy (enforced)
//!
//! - **KEK** — AES-256-GCM, wraps the seed. Loaded from the host key file.
//! - **ML-DSA-65 signing key** — signs audit hashes. Never used as an AES key.
//! - The KEK is **not** derived from the ML-DSA seed, and the seed is **not** the
//!   vault DEK.

use std::fmt;

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::{MlDsaSigningKey, MlDsaVerifyingKey, SIGNING_KEY_SEED_BYTES};
use qshield_identity_security::kek::{KekStore, WrappedDek};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::SignError;

/// Domain tag for the audit signing key identifier.
pub const AUDIT_KEY_ID_DOMAIN: &[u8] = b"QSHIELD-AUDIT-SIGNING-KEY-ID-v1";

/// AAD domain for wrapping the audit signing seed. Distinct from
/// `QSHIELD-VAULT-DEK-v1`.
pub const AUDIT_KEY_WRAP_CONTEXT: &[u8] = b"QSHIELD-AUDIT-SIGNING-KEY-v1";

/// The only supported algorithm label.
pub const ALGORITHM: &str = "ml-dsa-65";

/// Lifecycle state of a stored key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// The key used for new events.
    Active,
    /// No longer used for new events; retained so history stays verifiable.
    Retired,
    /// Explicitly distrusted. Retained for forensic verification only.
    Revoked,
}

impl KeyState {
    /// Stable database label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            KeyState::Active => "active",
            KeyState::Retired => "retired",
            KeyState::Revoked => "revoked",
        }
    }

    /// Parses a database label.
    ///
    /// # Errors
    /// Returns an error string for an unknown label.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "active" => Ok(KeyState::Active),
            "retired" => Ok(KeyState::Retired),
            "revoked" => Ok(KeyState::Revoked),
            other => Err(format!("unknown key state: {other}")),
        }
    }
}

/// The stable, content-derived identity of an audit signing key.
///
/// ## Rule (documented and tested)
///
/// ```text
/// key_id = lowercase_hex( SHA-256( "QSHIELD-AUDIT-SIGNING-KEY-ID-v1"
///                                  || algorithm_label_utf8
///                                  || 0x00
///                                  || public_key_bytes ) )
/// ```
///
/// The same public key always yields the same id in every process and on every
/// platform; different public keys yield different ids (collision resistance rests
/// on SHA-256). A random or constant id is never used.
#[must_use]
pub fn derive_key_id(verifying: &MlDsaVerifyingKey) -> String {
    let mut h = Sha256::new();
    h.update(AUDIT_KEY_ID_DOMAIN);
    h.update(ALGORITHM.as_bytes());
    // Length-independent separator so the domain cannot run into the key bytes.
    h.update([0x00u8]);
    h.update(verifying.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Builds the AAD binding a sealed seed to its exact key identity.
///
/// Binding both the id and the public key means an attacker cannot move a sealed
/// seed onto a different public key row, nor swap rows between keys.
#[must_use]
pub fn audit_key_aad(key_id: &str, verifying: &MlDsaVerifyingKey) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AUDIT_KEY_WRAP_CONTEXT.len() + 1 + key_id.len() + 1952);
    aad.extend_from_slice(AUDIT_KEY_WRAP_CONTEXT);
    aad.push(0x00);
    aad.extend_from_slice(key_id.as_bytes());
    aad.extend_from_slice(verifying.as_bytes());
    aad
}

/// An audit signing key held in memory, plus everything needed to persist it.
pub struct AuditKey {
    key_id: String,
    signing: MlDsaSigningKey,
    verifying: MlDsaVerifyingKey,
    wrapped_seed: Vec<u8>,
    kek_id: String,
    kek_version: u32,
}

impl fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately shows no key material whatsoever.
        f.debug_struct("AuditKey")
            .field("key_id", &self.key_id)
            .field("kek_id", &self.kek_id)
            .field("kek_version", &self.kek_version)
            .finish_non_exhaustive()
    }
}

impl AuditKey {
    /// Generates a brand-new key and seals its seed under `kek`.
    ///
    /// Used only for first initialisation, or for an explicit rotation.
    ///
    /// # Errors
    /// Returns [`SignError::Crypto`] on keygen or sealing failure.
    pub fn generate(kek: &KekStore, rng: &mut OsCryptoRng) -> Result<Self, SignError> {
        let (signing, verifying) = MlDsaSigningKey::generate(rng).map_err(|_| SignError::Crypto)?;
        let key_id = derive_key_id(&verifying);

        let mut seed = Zeroizing::new([0u8; SIGNING_KEY_SEED_BYTES]);
        seed.copy_from_slice(signing.expose_seed());

        let aad = audit_key_aad(&key_id, &verifying);
        // Reuse the audited KEK wrap primitive, but under the audit domain AAD.
        let wrapped = kek
            .wrap_dek(&seed, &aad, rng)
            .map_err(|_| SignError::Crypto)?;

        Ok(Self {
            key_id,
            signing,
            verifying,
            wrapped_seed: wrapped.to_bytes(),
            kek_id: kek.active_id().to_owned(),
            kek_version: kek.active_version(),
        })
    }

    /// Rebuilds a key from its persisted row, unsealing the seed with `kek`.
    ///
    /// The AAD is recomputed from the stored public key and key id, so a row whose
    /// `key_id` does not match its `public_key`, or whose envelope was tampered
    /// with, or which was wrapped by a different KEK, fails to open.
    ///
    /// # Errors
    /// Returns [`SignError::Crypto`] on any failure. No partial key is returned.
    pub fn unseal(
        stored_key_id: &str,
        public_key: &[u8],
        wrapped_seed: &[u8],
        kek_id: &str,
        kek_version: u32,
        kek: &KekStore,
    ) -> Result<Self, SignError> {
        let verifying = MlDsaVerifyingKey::from_bytes(public_key).map_err(|_| SignError::Crypto)?;

        // The stored id MUST match the id derived from the stored public key.
        if derive_key_id(&verifying) != stored_key_id {
            return Err(SignError::Crypto);
        }

        // Resolve the KEK recorded in the row; a different active KEK is a
        // mismatch unless it is the very KEK that wrapped this envelope.
        if kek.active_id() != kek_id || kek.active_version() != kek_version {
            return Err(SignError::Crypto);
        }

        let envelope = WrappedDek::parse(wrapped_seed).map_err(|_| SignError::Crypto)?;
        if envelope.kek_id != kek_id || envelope.kek_version != kek_version {
            return Err(SignError::Crypto);
        }

        let aad = audit_key_aad(stored_key_id, &verifying);
        let seed = kek
            .unwrap_dek(&envelope, &aad)
            .map_err(|_| SignError::Crypto)?;

        let signing = MlDsaSigningKey::from_seed(&seed[..]).map_err(|_| SignError::Crypto)?;

        // Sanity: the reconstructed signing key must produce the stored public key.
        let derived = signing.verifying_key().map_err(|_| SignError::Crypto)?;
        if derived.as_bytes() != verifying.as_bytes() {
            return Err(SignError::Crypto);
        }

        Ok(Self {
            key_id: stored_key_id.to_owned(),
            signing,
            verifying,
            wrapped_seed: wrapped_seed.to_vec(),
            kek_id: kek_id.to_owned(),
            kek_version,
        })
    }

    /// The stable content-derived key id.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The public verifying key.
    #[must_use]
    pub fn verifying(&self) -> &MlDsaVerifyingKey {
        &self.verifying
    }

    /// Public key bytes, safe to persist.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.verifying.as_bytes()
    }

    /// The sealed seed, safe to persist.
    #[must_use]
    pub fn wrapped_seed(&self) -> &[u8] {
        &self.wrapped_seed
    }

    /// The KEK that wrapped this key.
    #[must_use]
    pub fn kek_id(&self) -> &str {
        &self.kek_id
    }

    /// The KEK version that wrapped this key.
    #[must_use]
    pub fn kek_version(&self) -> u32 {
        self.kek_version
    }

    /// Signs an event hash with the audit signing context.
    ///
    /// # Errors
    /// Returns [`SignError::Crypto`] on failure.
    pub fn sign_hash(&self, event_hash: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        self.signing
            .sign(event_hash, crate::SIGNING_CONTEXT)
            .map_err(|_| SignError::Crypto)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::path::Path;

    fn kek_at(dir: &Path, id: &str) -> KekStore {
        let p = dir.join(format!("kek-{id}"));
        let mut rng = OsCryptoRng::new();
        KekStore::generate_key_file(&p, id, &mut rng).unwrap();
        KekStore::load_from_file(&p).unwrap()
    }

    #[test]
    fn key_id_is_stable_for_the_same_public_key() {
        let mut rng = OsCryptoRng::new();
        let (_sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
        let a = derive_key_id(&vk);
        let b = derive_key_id(&vk);
        assert_eq!(a, b, "same public key must give the same id");
        assert_eq!(a.len(), 64, "sha-256 hex is 64 chars");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn different_keys_get_different_ids() {
        let mut rng = OsCryptoRng::new();
        let (_, v1) = MlDsaSigningKey::generate(&mut rng).unwrap();
        let (_, v2) = MlDsaSigningKey::generate(&mut rng).unwrap();
        assert_ne!(derive_key_id(&v1), derive_key_id(&v2));
    }

    #[test]
    fn generated_key_round_trips_through_unseal() {
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        let back = AuditKey::unseal(
            key.key_id(),
            key.public_key_bytes(),
            key.wrapped_seed(),
            key.kek_id(),
            key.kek_version(),
            &kek,
        )
        .unwrap();

        assert_eq!(back.key_id(), key.key_id());
        assert_eq!(back.public_key_bytes(), key.public_key_bytes());

        // Both must produce a signature the other's public key verifies.
        let h = [7u8; 32];
        let sig = back.sign_hash(&h).unwrap();
        key.verifying()
            .verify(&h, crate::SIGNING_CONTEXT, &sig)
            .unwrap();
    }

    #[test]
    fn wrong_kek_cannot_unseal() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        // Same id, different key bytes.
        let kek1 = kek_at(d1.path(), "kek-a");
        let kek2 = kek_at(d2.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek1, &mut rng).unwrap();

        let r = AuditKey::unseal(
            key.key_id(),
            key.public_key_bytes(),
            key.wrapped_seed(),
            key.kek_id(),
            key.kek_version(),
            &kek2,
        );
        assert!(r.is_err(), "a different KEK must not unseal the seed");
    }

    #[test]
    fn aad_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        // Different public key -> different AAD -> must fail.
        let (_, other_vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
        let r = AuditKey::unseal(
            key.key_id(),
            other_vk.as_bytes(),
            key.wrapped_seed(),
            key.kek_id(),
            key.kek_version(),
            &kek,
        );
        assert!(r.is_err(), "mismatched public key must fail AAD check");
    }

    #[test]
    fn tampered_envelope_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        let mut bad = key.wrapped_seed().to_vec();
        let n = bad.len();
        bad[n - 20] ^= 0xFF;

        let r = AuditKey::unseal(
            key.key_id(),
            key.public_key_bytes(),
            &bad,
            key.kek_id(),
            key.kek_version(),
            &kek,
        );
        assert!(r.is_err(), "tampered envelope must be rejected");
    }

    #[test]
    fn mismatched_key_id_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        // A key id that does not derive from the stored public key.
        let wrong = "0".repeat(64);
        let r = AuditKey::unseal(
            &wrong,
            key.public_key_bytes(),
            key.wrapped_seed(),
            key.kek_id(),
            key.kek_version(),
            &kek,
        );
        assert!(r.is_err(), "key id must bind to the public key");
    }

    #[test]
    fn debug_never_exposes_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        let rendered = format!("{key:?}");
        assert!(rendered.contains("AuditKey"));
        assert!(rendered.contains(key.key_id()));

        // The seed must not appear, in hex or bytes.
        let seed_hex: String = key
            .signing
            .expose_seed()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!rendered.contains(&seed_hex), "debug leaked the seed");
        assert!(
            !rendered.contains(&seed_hex[..16]),
            "debug leaked seed prefix"
        );
    }

    #[test]
    fn domains_are_distinct_from_vault_dek() {
        assert_ne!(
            AUDIT_KEY_WRAP_CONTEXT,
            qshield_identity_security::kek::DEK_WRAP_CONTEXT,
            "audit key wrapping must not share the vault DEK domain"
        );
    }

    #[test]
    fn envelope_is_not_interchangeable_with_a_vault_dek_envelope() {
        // A DEK wrapped under the vault domain must not open as an audit key.
        let dir = tempfile::tempdir().unwrap();
        let kek = kek_at(dir.path(), "kek-a");
        let mut rng = OsCryptoRng::new();
        let key = AuditKey::generate(&kek, &mut rng).unwrap();

        let dek = [9u8; 32];
        let vault_aad = qshield_identity_security::kek::dek_aad("model", &[3u8; 32]);
        let dek_env = kek.wrap_dek(&dek, &vault_aad, &mut rng).unwrap();

        let r = AuditKey::unseal(
            key.key_id(),
            key.public_key_bytes(),
            &dek_env.to_bytes(),
            key.kek_id(),
            key.kek_version(),
            &kek,
        );
        assert!(
            r.is_err(),
            "a vault DEK envelope must not unseal as an audit key"
        );
    }
}
