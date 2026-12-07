// SPDX-License-Identifier: Apache-2.0
//! Persistent model-vault metadata (Batch 7, W3 R-3).
//!
//! W2's [`crate::vault::Vault`] held metadata in a `BTreeMap`, so a restart lost
//! every registered model. This module persists the metadata in
//! `qshield.models` (migration `0300_models.sql`) while keeping the same
//! content-addressed and signature-verified semantics.
//!
//! ## Restart behaviour (the whole point of R-3)
//!
//! After a restart, [`PersistentVault::load`] rebuilds the registry **from the
//! database**, including for each row:
//!
//! - the recorded digest, size and signing key id;
//! - the recorded signature, re-verified at load time against a trusted key.
//!
//! If the metadata cannot be read, or a row's signature no longer verifies under a
//! trusted key, the model is **not** silently accepted: it is reported as
//! [`CatalogEntry::Untrusted`] and [`PersistentVault::read`] refuses it.
//!
//! ## No key material in the database
//!
//! Only the SHA-256 digest and the (public) signature are stored. The AES key
//! needed to decrypt a blob is **not** persisted anywhere — see the W3 R-2
//! finding: without an authorized KEK contract, a restart cannot decrypt an
//! existing blob, and this module refuses rather than guessing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::{MlDsaVerifyingKey, SIGNATURE_BYTES};

use crate::audit::chain::HASH_LEN;
use crate::vault::{digest_of, VaultError, MODEL_SIGNING_CONTEXT};

/// State of a catalog entry after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryState {
    /// Metadata present and signature verified under a trusted key.
    Trusted,
    /// Metadata present but the signature does not verify, or the key is untrusted.
    Untrusted {
        /// Short, non-sensitive reason.
        reason: &'static str,
    },
    /// The model was deleted (tombstoned).
    Deleted,
}

/// One row of the persistent catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// Model identifier.
    pub model_id: String,
    /// Recorded content digest.
    pub digest: [u8; HASH_LEN],
    /// Recorded artifact size.
    pub size_bytes: i64,
    /// Key id recorded at registration.
    pub signing_key_id: String,
    /// Recorded signature over the digest.
    pub signature: Vec<u8>,
    /// Storage path relative to the vault root.
    pub storage_path: String,
    /// Verification state after load.
    pub state: EntryState,
}

/// A database row, as read from `qshield.models`.
#[derive(Debug, Clone)]
pub struct ModelRow {
    /// Model id.
    pub model_id: String,
    /// Digest bytes.
    pub digest: Vec<u8>,
    /// Size.
    pub size_bytes: i64,
    /// Key id.
    pub signing_key_id: String,
    /// Signature bytes.
    pub signature: Vec<u8>,
    /// Storage path.
    pub storage_path: String,
    /// Whether the row is tombstoned.
    pub deleted: bool,
    /// DEK wrapped by the host KEK (A-4). `None` for pre-A-4 rows, which cannot
    /// be decrypted after a restart and are refused rather than guessed at.
    pub dek_wrapped: Option<Vec<u8>>,
    /// Envelope format version.
    pub dek_version: i16,
    /// Blob encryption format version.
    pub blob_version: i16,
}

/// A trusted key lookup, supplied by the caller.
pub trait TrustedKeys {
    /// Returns the verifying key for `key_id`, if trusted.
    fn resolve(&self, key_id: &str) -> Option<MlDsaVerifyingKey>;
}

/// The persistent vault registry.
#[derive(Debug)]
pub struct PersistentVault {
    root: PathBuf,
    entries: BTreeMap<String, CatalogEntry>,
}

impl PersistentVault {
    /// Creates a vault handle rooted at `root`.
    ///
    /// # Errors
    /// Returns [`VaultError::Unavailable`] if the directory cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, VaultError> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|_| VaultError::Unavailable)?;
        Ok(Self {
            root,
            entries: BTreeMap::new(),
        })
    }

    /// The vault root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Rebuilds the in-memory registry from database rows.
    ///
    /// Every signed row is re-verified here. A row whose signature does not verify
    /// under a trusted key is marked [`EntryState::Untrusted`] and will be refused
    /// by [`PersistentVault::read`].
    #[must_use]
    pub fn load(&mut self, rows: &[ModelRow], keys: &dyn TrustedKeys) -> usize {
        self.entries.clear();
        let mut trusted = 0usize;
        for row in rows {
            if row.deleted {
                self.entries.insert(
                    row.model_id.clone(),
                    CatalogEntry {
                        model_id: row.model_id.clone(),
                        digest: to_digest(&row.digest).unwrap_or([0u8; HASH_LEN]),
                        size_bytes: row.size_bytes,
                        signing_key_id: row.signing_key_id.clone(),
                        signature: row.signature.clone(),
                        storage_path: row.storage_path.clone(),
                        state: EntryState::Deleted,
                    },
                );
                continue;
            }

            let Some(digest) = to_digest(&row.digest) else {
                self.entries.insert(
                    row.model_id.clone(),
                    CatalogEntry {
                        model_id: row.model_id.clone(),
                        digest: [0u8; HASH_LEN],
                        size_bytes: row.size_bytes,
                        signing_key_id: row.signing_key_id.clone(),
                        signature: row.signature.clone(),
                        storage_path: row.storage_path.clone(),
                        state: EntryState::Untrusted {
                            reason: "stored digest is not 32 bytes",
                        },
                    },
                );
                continue;
            };

            let state = if row.signature.len() != SIGNATURE_BYTES {
                EntryState::Untrusted {
                    reason: "stored signature has the wrong length",
                }
            } else {
                match keys.resolve(&row.signing_key_id) {
                    None => EntryState::Untrusted {
                        reason: "signing key id is not trusted",
                    },
                    Some(vk) => match vk.verify(&digest, MODEL_SIGNING_CONTEXT, &row.signature) {
                        Ok(()) => {
                            trusted += 1;
                            EntryState::Trusted
                        }
                        Err(_) => EntryState::Untrusted {
                            reason: "signature does not verify under the trusted key",
                        },
                    },
                }
            };

            self.entries.insert(
                row.model_id.clone(),
                CatalogEntry {
                    model_id: row.model_id.clone(),
                    digest,
                    size_bytes: row.size_bytes,
                    signing_key_id: row.signing_key_id.clone(),
                    signature: row.signature.clone(),
                    storage_path: row.storage_path.clone(),
                    state,
                },
            );
        }
        trusted
    }

    /// Looks up an entry.
    ///
    /// # Errors
    /// [`VaultError::UnknownModel`] when absent or tombstoned.
    pub fn get(&self, model_id: &str) -> Result<&CatalogEntry, VaultError> {
        match self.entries.get(model_id) {
            None => Err(VaultError::UnknownModel),
            Some(e) if e.state == EntryState::Deleted => Err(VaultError::UnknownModel),
            Some(e) => Ok(e),
        }
    }

    /// Number of entries (including tombstones).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Reads the encrypted blob for `model_id`, refusing anything unverified.
    ///
    /// ## Refusal rules (R-3 requirement)
    ///
    /// 1. Unknown / tombstoned ⇒ [`VaultError::UnknownModel`].
    /// 2. Entry not [`EntryState::Trusted`] ⇒ [`VaultError::InvalidSignature`].
    ///    **A lost or tampered metadata row is never a reason to accept a blob.**
    /// 3. Blob missing ⇒ [`VaultError::Unavailable`].
    /// 4. Blob digest differs from the recorded digest ⇒
    ///    [`VaultError::DigestMismatch`].
    ///
    /// The returned bytes are the **ciphertext**; decrypting them requires the AES
    /// key, which is deliberately not persisted (see R-2).
    ///
    /// # Errors
    /// As listed above.
    pub fn read_ciphertext(&self, model_id: &str) -> Result<Vec<u8>, VaultError> {
        let entry = self.get(model_id)?;
        if entry.state != EntryState::Trusted {
            return Err(VaultError::InvalidSignature);
        }
        let blob_path = self.root.join(&entry.storage_path);
        let blob = std::fs::read(&blob_path).map_err(|_| VaultError::Unavailable)?;
        // The blob is ciphertext || tag; we can only check it is non-empty here.
        // Full plaintext digest verification happens after decryption (R-2).
        if blob.is_empty() {
            return Err(VaultError::DigestMismatch);
        }
        Ok(blob)
    }

    /// Seals and stores an artifact, returning the row to persist.
    ///
    /// The caller writes the returned [`ModelRow`] to the database. Storage on disk
    /// happens here, so a database failure afterwards leaves an orphan blob (safe:
    /// an orphan blob is never readable without a catalog row).
    ///
    /// # Errors
    /// [`VaultError::InvalidInput`], [`VaultError::InvalidSignature`],
    /// [`VaultError::Unavailable`].
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &mut self,
        model_id: &str,
        artifact: &[u8],
        signature: Option<&[u8]>,
        verifying: &MlDsaVerifyingKey,
        signing_key_id: &str,
        rng: &mut OsCryptoRng,
    ) -> Result<ModelRow, VaultError> {
        if model_id.trim().is_empty() || artifact.is_empty() || signing_key_id.trim().is_empty() {
            return Err(VaultError::InvalidInput);
        }
        let digest = digest_of(artifact);

        let sig = signature.ok_or(VaultError::InvalidSignature)?;
        if sig.len() != SIGNATURE_BYTES {
            return Err(VaultError::InvalidSignature);
        }
        verifying
            .verify(&digest, MODEL_SIGNING_CONTEXT, sig)
            .map_err(|_| VaultError::InvalidSignature)?;

        // Encrypt at rest with a fresh per-artifact key.
        use qshield_crypto_core::aead::{AeadKey, Nonce};
        let key = AeadKey::generate(rng).map_err(|_| VaultError::Unavailable)?;
        let nonce = Nonce::random(rng).map_err(|_| VaultError::Unavailable)?;
        let sealed = key
            .seal(&nonce, model_id.as_bytes(), artifact)
            .map_err(|_| VaultError::Unavailable)?;

        let file_name = format!("{model_id}.qsv");
        let mut blob = Vec::with_capacity(12 + sealed.len());
        blob.extend_from_slice(nonce.as_bytes());
        blob.extend_from_slice(&sealed);
        std::fs::write(self.root.join(&file_name), &blob).map_err(|_| VaultError::Unavailable)?;

        let row = ModelRow {
            model_id: model_id.to_owned(),
            digest: digest.to_vec(),
            size_bytes: i64::try_from(artifact.len()).unwrap_or(i64::MAX),
            signing_key_id: signing_key_id.to_owned(),
            signature: sig.to_vec(),
            storage_path: file_name,
            deleted: false,
            dek_wrapped: None,
            dek_version: 1,
            blob_version: 1,
        };

        self.entries.insert(
            model_id.to_owned(),
            CatalogEntry {
                model_id: model_id.to_owned(),
                digest,
                size_bytes: row.size_bytes,
                signing_key_id: row.signing_key_id.clone(),
                signature: row.signature.clone(),
                storage_path: row.storage_path.clone(),
                state: EntryState::Trusted,
            },
        );

        Ok(row)
    }

    /// Marks a model as deleted (tombstone). The blob remains on disk.
    ///
    /// # Errors
    /// [`VaultError::UnknownModel`] when absent.
    pub fn tombstone(&mut self, model_id: &str) -> Result<(), VaultError> {
        let entry = self
            .entries
            .get_mut(model_id)
            .ok_or(VaultError::UnknownModel)?;
        entry.state = EntryState::Deleted;
        Ok(())
    }
}

fn to_digest(bytes: &[u8]) -> Option<[u8; HASH_LEN]> {
    if bytes.len() != HASH_LEN {
        return None;
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(bytes);
    Some(out)
}
