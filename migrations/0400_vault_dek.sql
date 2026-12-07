-- SPDX-License-Identifier: Apache-2.0
-- QS-A4-0400 — Vault DEK envelope persistence (Alpha Closure, A-4)
--
-- MIGRATION OWNER: this file is authored and owned by the single Migration Owner
-- lane. No other lane may write migrations/*.
--
-- Numbering: 00xx=B0, 01xx=6a, 03xx=B7, 04xx=A-4 (this), 05xx=A-2.
--
-- PURPOSE
--   Vault blobs are encrypted with a per-model AES-256-GCM DEK. That DEK was
--   previously held only in process memory, so a restart made every blob
--   unreadable. This migration adds the column that stores the DEK **wrapped**
--   (encrypted) by the host-protected Master Key / KEK.
--
-- HARD RULES ENCODED HERE
--   * No plaintext DEK column. Only `dek_wrapped` (ciphertext) and public
--     envelope metadata.
--   * No Master Key material is accepted by this schema at all.
--   * `qshield_app` may read and update the envelope, but cannot DELETE history
--     (deletion is a tombstone on models.deleted_at, already in 0300).
--
-- ENVELOPE FORMAT (v1), stored verbatim in dek_wrapped:
--   version(1) || kek_id_len(2 BE) || kek_id || kek_version(4 BE)
--       || nonce(12) || ciphertext(32) || tag(16)
--   AAD = "QSHIELD-VAULT-DEK-v1" || model_id || digest(32)

ALTER TABLE qshield.models
    ADD COLUMN IF NOT EXISTS dek_wrapped bytea NULL,
    ADD COLUMN IF NOT EXISTS dek_version smallint NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS blob_version smallint NOT NULL DEFAULT 1;

-- A wrapped envelope is never plaintext-sized: minimum is version+len+id+ver+nonce+ct+tag.
ALTER TABLE qshield.models
    DROP CONSTRAINT IF EXISTS models_dek_envelope_size_chk;
ALTER TABLE qshield.models
    ADD CONSTRAINT models_dek_envelope_size_chk CHECK (
        dek_wrapped IS NULL OR octet_length(dek_wrapped) >= 1 + 2 + 1 + 4 + 12 + 32 + 16
    );

ALTER TABLE qshield.models
    DROP CONSTRAINT IF EXISTS models_dek_version_chk;
ALTER TABLE qshield.models
    ADD CONSTRAINT models_dek_version_chk CHECK (dek_version >= 1 AND blob_version >= 1);

-- Runtime privileges: envelope is updated when a DEK is (re)wrapped.
GRANT SELECT, INSERT, UPDATE ON qshield.models TO qshield_app;

-- Self-verification: refuse to apply if the contract is violated.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'qshield' AND table_name = 'models'
           AND column_name IN ('dek', 'dek_plain', 'master_key', 'kek', 'aes_key', 'encryption_key')
    ) THEN
        RAISE EXCEPTION 'A4-0400 failed: models must not have a plaintext key/DEK column';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'qshield' AND table_name = 'models'
           AND column_name = 'dek_wrapped' AND data_type = 'bytea'
    ) THEN
        RAISE EXCEPTION 'A4-0400 failed: models.dek_wrapped bytea column missing';
    END IF;

    IF has_table_privilege('qshield_app', 'qshield.models', 'DELETE') THEN
        RAISE EXCEPTION 'A4-0400 failed: qshield_app must not DELETE model rows';
    END IF;
END
$$;
