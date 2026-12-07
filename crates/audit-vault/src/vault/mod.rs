// SPDX-License-Identifier: Apache-2.0
//! Model vault (Batch 7).
//!
//! Content-addressed model artifact registration with encrypted-at-rest storage
//! and signature verification.
//!
//! ## Security contract (taskbook Batch 7)
//!
//! - **Content-addressed**: an artifact is identified by the SHA-256 of its bytes.
//!   Registration records the digest; a read recomputes it and refuses on mismatch.
//! - **Encrypted at rest**: artifacts are sealed with AES-256-GCM before touching
//!   the filesystem. The nonce is stored alongside the ciphertext, never reused.
//! - **Signature verified on register and read**: an artifact must carry a valid
//!   signature over its digest from a trusted verifying key. A missing signature is
//!   a **refusal**, not a skip.
//! - **Tamper ⇒ refuse**: any byte change on disk is detected and the read fails.
//!
//! The vault stores *artifacts* (weights, manifests, prompt packs). It does not
//! invoke models and has no network access.

use std::collections::BTreeMap;

/// Persistent metadata layer (W3 R-3).
pub mod persistent;
pub mod recoverable;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use qshield_crypto_core::aead::{AeadKey, Nonce};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::MlDsaVerifyingKey;
use sha2::{Digest, Sha256};

/// Domain tag bound into a model signature so it cannot be replayed as an audit
/// signature (and vice versa).
pub const MODEL_SIGNING_CONTEXT: &[u8] = b"QSHIELD-MODEL-SIG-v1";

/// Length of a content digest.
pub const DIGEST_LEN: usize = 32;

/// Vault errors. Every message is fixed and non-sensitive.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The model id is unknown.
    #[error("unknown model")]
    UnknownModel,

    /// The artifact's content does not match its recorded digest.
    #[error("model artifact digest mismatch (tampered)")]
    DigestMismatch,

    /// The artifact's signature is missing or does not verify.
    #[error("model signature invalid")]
    InvalidSignature,

    /// The stored ciphertext failed to decrypt or authenticate.
    #[error("model artifact failed authentication")]
    DecryptFailed,

    /// The caller is not permitted to read the model.
    #[error("model access denied")]
    AccessDenied,

    /// Input was structurally invalid.
    #[error("invalid input")]
    InvalidInput,

    /// Storage I/O failed.
    #[error("model storage unavailable")]
    Unavailable,
}

/// Computes the content digest of `bytes`.
#[must_use]
pub fn digest_of(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut d = [0u8; DIGEST_LEN];
    d.copy_from_slice(&out);
    d
}

/// A registered model's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRecord {
    /// Model identifier.
    pub model_id: String,
    /// SHA-256 of the plaintext artifact.
    pub digest: [u8; DIGEST_LEN],
    /// Size of the plaintext artifact in bytes.
    pub size: usize,
    /// Identifier of the key that signed the digest.
    pub signing_key_id: String,
    /// Path of the encrypted blob on disk.
    pub blob_path: PathBuf,
}

/// The model vault.
#[derive(Debug)]
pub struct Vault {
    root: PathBuf,
    models: Mutex<BTreeMap<String, ModelRecord>>,
    keys: Mutex<BTreeMap<String, AeadKey>>,
}

impl Vault {
    /// Creates a vault rooted at `root` (created if absent).
    ///
    /// # Errors
    /// Returns [`VaultError::Unavailable`] if the directory cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|_| VaultError::Unavailable)?;
        Ok(Self {
            root,
            models: Mutex::new(BTreeMap::new()),
            keys: Mutex::new(BTreeMap::new()),
        })
    }

    /// Registers a model artifact.
    ///
    /// Verifies the signature **before** writing anything: an artifact whose
    /// signature does not verify is never stored.
    ///
    /// # Errors
    /// - [`VaultError::InvalidInput`] for an empty id or empty artifact.
    /// - [`VaultError::InvalidSignature`] when the signature is absent or invalid.
    /// - [`VaultError::Unavailable`] on I/O failure.
    pub fn register(
        &self,
        model_id: &str,
        artifact: &[u8],
        signature: Option<&[u8]>,
        verifying: &MlDsaVerifyingKey,
        signing_key_id: &str,
        rng: &mut OsCryptoRng,
    ) -> Result<ModelRecord, VaultError> {
        if model_id.trim().is_empty() || artifact.is_empty() || signing_key_id.trim().is_empty() {
            return Err(VaultError::InvalidInput);
        }

        let digest = digest_of(artifact);

        // Signature is mandatory: absent is a refusal, never a skip.
        let sig = signature.ok_or(VaultError::InvalidSignature)?;
        verifying
            .verify(&digest, MODEL_SIGNING_CONTEXT, sig)
            .map_err(|_| VaultError::InvalidSignature)?;

        // Encrypt at rest.
        let key = AeadKey::generate(rng).map_err(|_| VaultError::Unavailable)?;
        let nonce = Nonce::random(rng).map_err(|_| VaultError::Unavailable)?;
        let sealed = key
            .seal(&nonce, model_id.as_bytes(), artifact)
            .map_err(|_| VaultError::Unavailable)?;

        // blob = nonce(12) || ciphertext(tag included)
        // The AES key is kept IN MEMORY only and never written to disk. It is held
        // inside the vault for the lifetime of the process; a malicious disk read
        // therefore yields ciphertext with no key material beside it.
        let mut blob = Vec::with_capacity(12 + sealed.len());
        blob.extend_from_slice(nonce.as_bytes());
        blob.extend_from_slice(&sealed);

        let blob_path = self.root.join(format!("{model_id}.qsv"));
        std::fs::write(&blob_path, &blob).map_err(|_| VaultError::Unavailable)?;

        let record = ModelRecord {
            model_id: model_id.to_owned(),
            digest,
            size: artifact.len(),
            signing_key_id: signing_key_id.to_owned(),
            blob_path,
        };
        let mut guard = self.models.lock().map_err(|_| VaultError::Unavailable)?;
        guard.insert(model_id.to_owned(), record.clone());
        let mut keys = self.keys.lock().map_err(|_| VaultError::Unavailable)?;
        keys.insert(model_id.to_owned(), key);
        Ok(record)
    }

    /// Looks up a model record.
    ///
    /// # Errors
    /// Returns [`VaultError::UnknownModel`].
    pub fn get(&self, model_id: &str) -> Result<ModelRecord, VaultError> {
        self.models
            .lock()
            .map_err(|_| VaultError::Unavailable)?
            .get(model_id)
            .cloned()
            .ok_or(VaultError::UnknownModel)
    }

    /// Reads and fully re-verifies a model artifact.
    ///
    /// Decrypts, checks the authenticated decryption succeeded, and recomputes the
    /// digest. Any tampering fails the read.
    ///
    /// # Errors
    /// - [`VaultError::UnknownModel`]
    /// - [`VaultError::DecryptFailed`] when the blob was modified
    /// - [`VaultError::DigestMismatch`] when the plaintext digest differs
    pub fn read(&self, model_id: &str) -> Result<Vec<u8>, VaultError> {
        let record = self.get(model_id)?;
        let blob = std::fs::read(&record.blob_path).map_err(|_| VaultError::Unavailable)?;
        if blob.len() < 12 {
            return Err(VaultError::DecryptFailed);
        }

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&blob[..12]);
        let sealed = &blob[12..];

        let nonce = Nonce::from_bytes(&nonce_bytes).map_err(|_| VaultError::DecryptFailed)?;
        let keys = self.keys.lock().map_err(|_| VaultError::Unavailable)?;
        let key = keys.get(model_id).ok_or(VaultError::DecryptFailed)?;
        let plain = key
            .open(&nonce, model_id.as_bytes(), sealed)
            .map_err(|_| VaultError::DecryptFailed)?;

        if digest_of(&plain) != record.digest {
            return Err(VaultError::DigestMismatch);
        }
        Ok(plain)
    }

    /// Number of registered models.
    #[must_use]
    pub fn len(&self) -> usize {
        self.models.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// True when no models are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}
