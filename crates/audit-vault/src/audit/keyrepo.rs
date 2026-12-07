// SPDX-License-Identifier: Apache-2.0
//! Database-backed audit signing key repository (Alpha RC Fix 005, Lane A).
//!
//! ## Lifecycle
//!
//! ```text
//!  state='active'  -> used for NEW events. At most one row (enforced by a
//!                     partial unique index in migration 0600).
//!  state='retired' -> no longer signs. RETAINED so historical events that
//!                     reference this key_id stay verifiable.
//!  state='revoked' -> explicitly distrusted. Also retained.
//! ```
//!
//! ## Concurrency
//!
//! First initialisation is guarded by a **PostgreSQL transaction-scoped advisory
//! lock**. Two daemons starting at the same moment therefore cannot both insert an
//! active key: the second waits, then observes the first's key and reuses it.
//! On top of that, migration 0600's partial unique index makes a second active row
//! impossible at the storage layer.
//!
//! ## Fail-closed
//!
//! [`KeyRepository::load_or_init`] returns an error rather than generating a new key
//! when key rows exist but cannot be unsealed. It never silently starts over with a
//! fresh key, because that would make every historical signature unverifiable.

use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::MlDsaVerifyingKey;
use qshield_identity_security::kek::KekStore;

use crate::audit::keystore::{derive_key_id, AuditKey, KeyState, ALGORITHM};
use crate::SignError;

/// Advisory lock key for audit signing key initialisation.
///
/// Distinct from the migration runner's lock so key init and migration cannot
/// deadlock against each other.
pub const KEY_INIT_LOCK: i64 = 0x5153_4155_4454_4B31; // "QSAUDTK1"

/// A key row as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKey {
    /// Content-derived key id.
    pub key_id: String,
    /// Algorithm label.
    pub algorithm: String,
    /// Public verifying key bytes.
    pub public_key: Vec<u8>,
    /// Envelope version.
    pub envelope_version: i16,
    /// KEK that wrapped the seed.
    pub kek_id: String,
    /// KEK version.
    pub kek_version: i32,
    /// Sealed seed.
    pub wrapped_seed: Vec<u8>,
    /// Lifecycle state.
    pub state: KeyState,
}

impl StoredKey {
    /// Parses the verifying key.
    ///
    /// # Errors
    /// Returns [`SignError::Crypto`] when the bytes are not an ML-DSA-65 public key.
    pub fn verifying(&self) -> Result<MlDsaVerifyingKey, SignError> {
        MlDsaVerifyingKey::from_bytes(&self.public_key).map_err(|_| SignError::Crypto)
    }

    /// True when the stored id matches the id derived from the stored public key.
    #[must_use]
    pub fn id_binds_public_key(&self) -> bool {
        self.verifying()
            .map(|vk| derive_key_id(&vk) == self.key_id)
            .unwrap_or(false)
    }
}

const COLUMNS: &str = "key_id, algorithm, public_key, envelope_version, kek_id, kek_version, \
                       wrapped_seed, state";

fn row_to_stored(row: &tokio_postgres::Row) -> Result<StoredKey, String> {
    let state_str: String = row.get(7);
    Ok(StoredKey {
        key_id: row.get(0),
        algorithm: row.get(1),
        public_key: row.get(2),
        envelope_version: row.get(3),
        kek_id: row.get(4),
        kek_version: row.get(5),
        wrapped_seed: row.get(6),
        state: KeyState::parse(&state_str)?,
    })
}

/// Reads and writes audit signing keys.
#[derive(Debug)]
pub struct KeyRepository;

impl KeyRepository {
    /// Reads the single active key, if any.
    ///
    /// # Errors
    /// Returns a diagnostic string when the query fails or the database holds more
    /// than one active key (which migration 0600 should make impossible).
    pub async fn active_row(client: &tokio_postgres::Client) -> Result<Option<StoredKey>, String> {
        let rows = client
            .query(
                &format!("SELECT {COLUMNS} FROM qshield.audit_signing_keys WHERE state = 'active'"),
                &[],
            )
            .await
            .map_err(|e| format!("audit key query failed: {e}"))?;
        match rows.len() {
            0 => Ok(None),
            1 => Ok(Some(row_to_stored(&rows[0])?)),
            n => Err(format!("invariant violated: {n} active audit keys")),
        }
    }

    /// Reads all keys, newest first, for diagnostics and verification.
    ///
    /// # Errors
    /// Returns a diagnostic string when the query fails.
    pub async fn all_rows(client: &tokio_postgres::Client) -> Result<Vec<StoredKey>, String> {
        let rows = client
            .query(
                &format!(
                    "SELECT {COLUMNS} FROM qshield.audit_signing_keys \
                     ORDER BY created_at DESC, key_id"
                ),
                &[],
            )
            .await
            .map_err(|e| format!("audit key list failed: {e}"))?;
        rows.iter().map(row_to_stored).collect()
    }

    /// Returns the number of events signed by `key_id`.
    ///
    /// # Errors
    /// Returns a diagnostic string when the query fails.
    pub async fn events_using(
        client: &tokio_postgres::Client,
        key_id: &str,
    ) -> Result<i64, String> {
        let row = client
            .query_one(
                "SELECT count(*)::bigint FROM qshield.events WHERE signing_key_id = $1",
                &[&key_id],
            )
            .await
            .map_err(|e| format!("event count failed: {e}"))?;
        Ok(row.get(0))
    }

    /// Returns the number of signed events whose key is missing from the key table.
    ///
    /// A non-zero result means history references a key we cannot verify, which must
    /// stop initialisation from quietly minting a replacement.
    ///
    /// # Errors
    /// Returns a diagnostic string when the query fails.
    pub async fn orphaned_signed_events(client: &tokio_postgres::Client) -> Result<i64, String> {
        let row = client
            .query_one(
                "SELECT count(*)::bigint
                   FROM qshield.events e
                  WHERE e.signature_state = 'signed'
                    AND NOT EXISTS (
                        SELECT 1 FROM qshield.audit_signing_keys k
                         WHERE k.key_id = e.signing_key_id)",
                &[],
            )
            .await
            .map_err(|e| format!("orphan query failed: {e}"))?;
        Ok(row.get(0))
    }

    /// Loads the active key, creating and persisting a first key only when the store
    /// is genuinely empty.
    ///
    /// ## Concurrency
    /// The whole operation runs inside a transaction holding
    /// `pg_advisory_xact_lock(KEY_INIT_LOCK)`, so concurrent daemons serialise here.
    ///
    /// ## Fail-closed rules
    /// - active row present and unsealable -> **error**, never regenerate;
    /// - no active row but historical signed events reference a missing key ->
    ///   **error**, never regenerate;
    /// - no active row, no key rows at all, no orphaned signed events -> create one.
    ///
    /// # Errors
    /// Returns a diagnostic string for any of the above.
    pub async fn load_or_init(
        client: &mut tokio_postgres::Client,
        kek: &KekStore,
        rng: &mut OsCryptoRng,
        now_millis: i64,
    ) -> Result<AuditKey, String> {
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("tx begin failed: {e}"))?;

        // Serialise first-time initialisation across daemons.
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&KEY_INIT_LOCK])
            .await
            .map_err(|e| format!("advisory lock failed: {e}"))?;

        let existing = {
            let rows = tx
                .query(
                    &format!(
                        "SELECT {COLUMNS} FROM qshield.audit_signing_keys WHERE state = 'active'"
                    ),
                    &[],
                )
                .await
                .map_err(|e| format!("audit key query failed: {e}"))?;
            rows.iter()
                .map(row_to_stored)
                .collect::<Result<Vec<_>, String>>()?
        };

        if existing.len() > 1 {
            return Err(format!(
                "invariant violated: {} active audit signing keys",
                existing.len()
            ));
        }

        if let Some(row) = existing.into_iter().next() {
            // Active key exists: it MUST unseal, otherwise fail closed.
            let key = AuditKey::unseal(
                &row.key_id,
                &row.public_key,
                &row.wrapped_seed,
                &row.kek_id,
                u32::try_from(row.kek_version).map_err(|_| "bad kek version")?,
                kek,
            )
            .map_err(|_| {
                "audit signing key could not be unsealed with the configured KEK; \
                 refusing to generate a replacement key"
                    .to_owned()
            })?;
            tx.commit().await.map_err(|e| format!("tx commit: {e}"))?;
            return Ok(key);
        }

        // No active key. Before minting one, make sure history does not depend on a
        // key we have lost.
        let orphans: i64 = tx
            .query_one(
                "SELECT count(*)::bigint
                   FROM qshield.events e
                  WHERE e.signature_state = 'signed'
                    AND NOT EXISTS (
                        SELECT 1 FROM qshield.audit_signing_keys k
                         WHERE k.key_id = e.signing_key_id)",
                &[],
            )
            .await
            .map_err(|e| format!("orphan query failed: {e}"))?
            .get(0);

        let total_keys: i64 = tx
            .query_one(
                "SELECT count(*)::bigint FROM qshield.audit_signing_keys",
                &[],
            )
            .await
            .map_err(|e| format!("key count failed: {e}"))?
            .get(0);

        if orphans > 0 {
            return Err(format!(
                "audit_signing_unavailable: {orphans} signed audit event(s) reference a key \
                 that is not in the key table; refusing to generate a new key over unverifiable history"
            ));
        }
        if total_keys > 0 {
            return Err(
                "audit_signing_unavailable: key rows exist but none is active; refusing to \
                 auto-activate or regenerate"
                    .to_owned(),
            );
        }

        // Genuine first initialisation.
        let key = AuditKey::generate(kek, rng).map_err(|_| "audit key generation failed")?;
        tx.execute(
            "INSERT INTO qshield.audit_signing_keys
                (key_id, algorithm, public_key, envelope_version, kek_id, kek_version,
                 wrapped_seed, state, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,'active', to_timestamp($8::double precision/1000.0))",
            &[
                &key.key_id().to_owned(),
                &ALGORITHM.to_owned(),
                &key.public_key_bytes().to_vec(),
                &1i16,
                &key.kek_id().to_owned(),
                &i32::try_from(key.kek_version()).map_err(|_| "bad kek version")?,
                &key.wrapped_seed().to_vec(),
                &(now_millis as f64),
            ],
        )
        .await
        .map_err(|e| format!("audit key insert failed: {e}"))?;

        tx.commit().await.map_err(|e| format!("tx commit: {e}"))?;
        Ok(key)
    }

    /// Rotates to a fresh key: the current active key becomes `retired`.
    ///
    /// Historical rows keep their original `signing_key_id`, and the retired row is
    /// retained so those signatures remain verifiable. Rotation runs in a
    /// transaction, so a failure leaves the previous active key untouched.
    ///
    /// # Errors
    /// Returns a diagnostic string when there is no active key or the update fails.
    pub async fn rotate(
        client: &mut tokio_postgres::Client,
        kek: &KekStore,
        rng: &mut OsCryptoRng,
        now_millis: i64,
    ) -> Result<AuditKey, String> {
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("tx begin failed: {e}"))?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&KEY_INIT_LOCK])
            .await
            .map_err(|e| format!("advisory lock failed: {e}"))?;

        let current = {
            let rows = tx
                .query(
                    &format!(
                        "SELECT {COLUMNS} FROM qshield.audit_signing_keys WHERE state = 'active' \
                         FOR UPDATE"
                    ),
                    &[],
                )
                .await
                .map_err(|e| format!("active key query failed: {e}"))?;
            rows.first().map(row_to_stored).transpose()?
        };
        let Some(current) = current else {
            return Err("rotation requires an existing active key".to_owned());
        };

        // Retire the old key FIRST so the partial unique index allows the new one.
        tx.execute(
            "UPDATE qshield.audit_signing_keys
                SET state='retired', retired_at = to_timestamp($2::double precision/1000.0)
              WHERE key_id = $1",
            &[&current.key_id, &(now_millis as f64)],
        )
        .await
        .map_err(|e| format!("retire failed: {e}"))?;

        let new_key = AuditKey::generate(kek, rng).map_err(|_| "audit key generation failed")?;
        tx.execute(
            "INSERT INTO qshield.audit_signing_keys
                (key_id, algorithm, public_key, envelope_version, kek_id, kek_version,
                 wrapped_seed, state, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,'active', to_timestamp($8::double precision/1000.0))",
            &[
                &new_key.key_id().to_owned(),
                &ALGORITHM.to_owned(),
                &new_key.public_key_bytes().to_vec(),
                &1i16,
                &new_key.kek_id().to_owned(),
                &i32::try_from(new_key.kek_version()).map_err(|_| "bad kek version")?,
                &new_key.wrapped_seed().to_vec(),
                &(now_millis as f64),
            ],
        )
        .await
        .map_err(|e| format!("rotate insert failed: {e}"))?;

        tx.commit().await.map_err(|e| format!("tx commit: {e}"))?;
        Ok(new_key)
    }
}
