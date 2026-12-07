-- SPDX-License-Identifier: Apache-2.0
-- QS-B7-0300 — model vault metadata (Batch 7, W2 reservation R-3)
--
-- Creates ONLY the `models` table. Blob bytes live on disk (encrypted); this table
-- holds the content address and the metadata needed to refuse a tampered or
-- unverifiable artifact after a restart.
--
-- SECURITY NOTES
--   * NO encryption key material is stored here. The AES-256-GCM key is never
--     persisted (see the W3 R-2 finding); only the *digest* and signature metadata
--     are recorded, which are not secrets.
--   * qshield_app may SELECT/INSERT/UPDATE (registration and deletion), but not
--     DELETE freely — deletion is modelled as a tombstone so a removed model can be
--     audited rather than silently vanishing.
--   * The digest CHECK makes a malformed 32-byte content address impossible.

CREATE TABLE IF NOT EXISTS qshield.models (
    model_id          text        PRIMARY KEY CHECK (length(model_id) > 0),
    digest            bytea       NOT NULL CHECK (octet_length(digest) = 32),
    size_bytes        bigint      NOT NULL CHECK (size_bytes > 0),
    signing_key_id    text        NOT NULL CHECK (length(signing_key_id) > 0),
    signature         bytea       NOT NULL CHECK (octet_length(signature) = 3309),
    storage_path      text        NOT NULL CHECK (length(storage_path) > 0),
    registered_at     timestamptz NOT NULL DEFAULT now(),
    -- Tombstone: a deleted model keeps its row so history is preserved.
    deleted_at        timestamptz NULL
);

CREATE INDEX IF NOT EXISTS models_digest_idx ON qshield.models (digest);

ALTER TABLE qshield.models OWNER TO qshield_owner;

REVOKE ALL ON qshield.models FROM PUBLIC, qshield_app;
GRANT SELECT, INSERT, UPDATE ON qshield.models TO qshield_app;
-- No DELETE: removal is a tombstone update. No TRUNCATE.
REVOKE DELETE, TRUNCATE ON qshield.models FROM qshield_app;

-- Self-verification: fail the migration if the contract is not met.
DO $$
BEGIN
    IF has_table_privilege('qshield_app', 'qshield.models', 'DELETE') THEN
        RAISE EXCEPTION 'B7-0300 verification failed: qshield_app must not DELETE models';
    END IF;
    IF has_table_privilege('qshield_app', 'qshield.models', 'TRUNCATE') THEN
        RAISE EXCEPTION 'B7-0300 verification failed: qshield_app must not TRUNCATE models';
    END IF;
    IF NOT has_table_privilege('qshield_app', 'qshield.models', 'SELECT') THEN
        RAISE EXCEPTION 'B7-0300 verification failed: qshield_app must SELECT models';
    END IF;
    IF has_table_privilege('public', 'qshield.models', 'SELECT') THEN
        RAISE EXCEPTION 'B7-0300 verification failed: PUBLIC must not read models';
    END IF;
    -- No column may be named like a key store.
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema='qshield' AND table_name='models'
           AND column_name IN ('key','aes_key','encryption_key','kek','dek','secret')
    ) THEN
        RAISE EXCEPTION 'B7-0300 verification failed: models must not store key material';
    END IF;
END
$$;
