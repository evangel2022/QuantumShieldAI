// SPDX-License-Identifier: Apache-2.0
//! Restart-safe model vault using a host-protected KEK (Alpha Closure A-4).
//!
//! ## Why this module exists
//!
//! The W3 vault kept AES keys in a `BTreeMap` in process memory, so a restart made
//! every blob unreadable. This module wraps each per-model **DEK** with a
//! host-protected **KEK** and persists only the *wrapped* envelope, so the vault
//! survives process, container and database restarts.
//!
//! ## Key roles (strictly separated)
//!
//! - **KEK** (`identity_security::kek::KekStore`) — AES-256-GCM, wraps DEKs. From a
//!   read-only host file. Never in the database, never in an image layer.
//! - **DEK** — AES-256-GCM, encrypts one model blob. Held in memory only, and
//!   persisted **only** wrapped by the KEK.
//! - **Audit Signing Key** — ML-DSA-65, unrelated to either of the above.
//!
//! ## Fail-closed contract
//!
//! Anything that prevents a verified unwrap — missing KEK file, wrong KEK, tampered
//! envelope, mismatched AAD, missing metadata — results in the model being
//! **unavailable**, never in serving unverified plaintext.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use qshield_crypto_core::aead::{AeadKey, Nonce, TAG_BYTES};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::kek::{dek_aad, KekStore, WrappedDek, DEK_BYTES};
use zeroize::Zeroizing;

use crate::vault::persistent::{EntryState, ModelRow};
use crate::vault::{digest_of, VaultError, MODEL_SIGNING_CONTEXT};

/// Length of the block nonce prepended to a blob.
const BLOB_NONCE: usize = 12;

/// A model open for reading after unwrap.
#[derive(Debug)]
struct OpenedModel {
    dek: Zeroizing<[u8; DEK_BYTES]>,
    blob_path: PathBuf,
    digest: [u8; 32],
}

/// A vault whose DEKs survive restart via KEK wrapping.
#[derive(Debug)]
pub struct RecoverableVault {
    root: PathBuf,
    kek: KekStore,
    open: BTreeMap<String, OpenedModel>,
}

impl RecoverableVault {
    /// Creates a vault rooted at `root`, using `kek` for DEK wrapping.
    ///
    /// # Errors
    /// Returns [`VaultError::Unavailable`] if the directory cannot be created.
    pub fn open(root: impl Into<PathBuf>, kek: KekStore) -> Result<Self, VaultError> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|_| VaultError::Unavailable)?;
        Ok(Self {
            root,
            kek,
            open: BTreeMap::new(),
        })
    }

    /// The vault root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Number of models successfully opened (decryptable) this run.
    #[must_use]
    pub fn opened_count(&self) -> usize {
        self.open.len()
    }

    /// The active KEK id, for display/diagnostics.
    #[must_use]
    pub fn kek_id(&self) -> &str {
        self.kek.active_id()
    }

    /// Registers a model: seals the artifact with a fresh DEK, wraps the DEK under
    /// the active KEK, and returns the row to persist.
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
        verifying: &qshield_crypto_core::sig::MlDsaVerifyingKey,
        signing_key_id: &str,
        rng: &mut OsCryptoRng,
    ) -> Result<ModelRow, VaultError> {
        if model_id.trim().is_empty() || artifact.is_empty() || signing_key_id.trim().is_empty() {
            return Err(VaultError::InvalidInput);
        }

        let digest = digest_of(artifact);

        // Signature is mandatory and verified BEFORE anything is written.
        let sig = signature.ok_or(VaultError::InvalidSignature)?;
        verifying
            .verify(&digest, MODEL_SIGNING_CONTEXT, sig)
            .map_err(|_| VaultError::InvalidSignature)?;

        // Fresh DEK for this model.
        let mut dek = Zeroizing::new([0u8; DEK_BYTES]);
        let raw = rng.bytes(DEK_BYTES).map_err(|_| VaultError::Unavailable)?;
        dek.copy_from_slice(&raw);
        let dek_key = AeadKey::from_bytes(dek.as_ref()).map_err(|_| VaultError::Unavailable)?;

        let nonce = Nonce::random(rng).map_err(|_| VaultError::Unavailable)?;
        let aad = dek_aad(model_id, &digest);
        let sealed = dek_key
            .seal(&nonce, &aad, artifact)
            .map_err(|_| VaultError::Unavailable)?;

        let file_name = format!("{model_id}.qsv");
        let mut blob = Vec::with_capacity(BLOB_NONCE + sealed.len());
        blob.extend_from_slice(nonce.as_bytes());
        blob.extend_from_slice(&sealed);
        std::fs::write(self.root.join(&file_name), &blob).map_err(|_| VaultError::Unavailable)?;

        // Wrap the DEK for persistence.
        let wrapped = self
            .kek
            .wrap_dek(&dek, &aad, rng)
            .map_err(|_| VaultError::Unavailable)?;

        self.open.insert(
            model_id.to_owned(),
            OpenedModel {
                dek,
                blob_path: self.root.join(&file_name),
                digest,
            },
        );

        Ok(ModelRow {
            model_id: model_id.to_owned(),
            digest: digest.to_vec(),
            size_bytes: i64::try_from(artifact.len()).unwrap_or(i64::MAX),
            signing_key_id: signing_key_id.to_owned(),
            signature: sig.to_vec(),
            storage_path: file_name,
            deleted: false,
            dek_wrapped: Some(wrapped.to_bytes()),
            dek_version: i16::from(wrapped.version),
            blob_version: 1,
        })
    }

    /// Re-opens previously registered models from their persisted rows.
    ///
    /// This is the restart path. For each row it:
    /// 1. parses the wrapped DEK envelope;
    /// 2. unwraps it with the KEK, binding AAD to `(model_id, digest)`;
    /// 3. records the model as open **only** if the unwrap succeeded.
    ///
    /// Returns `(opened, refused)` counts. A refused model is not cached and
    /// [`RecoverableVault::read`] will reject it.
    pub fn recover(&mut self, rows: &[ModelRow]) -> (usize, usize) {
        self.open.clear();
        let mut refused = 0usize;
        for row in rows {
            if row.deleted {
                continue;
            }
            let Some(bytes) = row.dek_wrapped.as_deref() else {
                // Pre-A-4 row: the DEK was never persisted. Refuse (do not guess).
                refused += 1;
                continue;
            };
            let Ok(wrapped) = WrappedDek::parse(bytes) else {
                refused += 1;
                continue;
            };
            let Ok(digest) = <[u8; 32]>::try_from(row.digest.as_slice()) else {
                refused += 1;
                continue;
            };
            let aad = dek_aad(&row.model_id, &digest);
            match self.kek.unwrap_dek(&wrapped, &aad) {
                Ok(dek) => {
                    self.open.insert(
                        row.model_id.clone(),
                        OpenedModel {
                            dek,
                            blob_path: self.root.join(&row.storage_path),
                            digest,
                        },
                    );
                }
                Err(_) => refused += 1,
            }
        }
        (self.open.len(), refused)
    }

    /// True when `model_id` is open (its DEK was successfully unwrapped).
    #[must_use]
    pub fn is_open(&self, model_id: &str) -> bool {
        self.open.contains_key(model_id)
    }

    /// Reads and authenticates a model artifact.
    ///
    /// # Errors
    /// [`VaultError::UnknownModel`] when not open, [`VaultError::DecryptFailed`] on
    /// any authentication failure, [`VaultError::DigestMismatch`] if plaintext does
    /// not match the recorded digest.
    pub fn read(&self, model_id: &str) -> Result<Vec<u8>, VaultError> {
        let m = self.open.get(model_id).ok_or(VaultError::UnknownModel)?;
        let blob = std::fs::read(&m.blob_path).map_err(|_| VaultError::Unavailable)?;
        if blob.len() < BLOB_NONCE + TAG_BYTES {
            return Err(VaultError::DecryptFailed);
        }
        let nonce =
            Nonce::from_bytes(&blob[..BLOB_NONCE]).map_err(|_| VaultError::DecryptFailed)?;
        let key = AeadKey::from_bytes(&m.dek[..]).map_err(|_| VaultError::DecryptFailed)?;
        let aad = dek_aad(model_id, &m.digest);
        let plain = key
            .open(&nonce, &aad, &blob[BLOB_NONCE..])
            .map_err(|_| VaultError::DecryptFailed)?;
        if digest_of(&plain) != m.digest {
            return Err(VaultError::DigestMismatch);
        }
        Ok(plain)
    }

    /// Maps a row to the entry state the UI should display.
    #[must_use]
    pub fn entry_state(&self, row: &ModelRow) -> EntryState {
        if row.deleted {
            return EntryState::Deleted;
        }
        if self.open.contains_key(&row.model_id) {
            EntryState::Trusted
        } else {
            EntryState::Untrusted {
                reason: "DEK could not be unwrapped with the configured KEK",
            }
        }
    }
}
