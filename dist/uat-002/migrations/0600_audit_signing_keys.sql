-- SPDX-License-Identifier: Apache-2.0
-- QS-A5-0600 — Audit signing key persistence (Alpha RC Fix 005, Lane A)
--
-- MIGRATION OWNER: single owner lane. Highest prior migration is 0500.
-- Forward-only. Does not modify any existing migration or audit row.
--
-- PROBLEM THIS SOLVES
--   The daemon previously generated a fresh ML-DSA-65 audit keypair on every
--   start while always labelling it "audit-key-1". Events written by an earlier
--   process therefore failed verification under the next process's key, so
--   historical audit signatures were NOT verifiable across a restart.
--
-- WHAT IS STORED
--   Only: a content-derived key id, the PUBLIC verifying key, the private key
--   WRAPPED by the host-protected KEK, and lifecycle metadata.
--
--   NEVER stored here: an unwrapped ML-DSA private key, a seed, or any KEK.
--   The wrapping AAD is domain-separated from the vault DEK domain, so an
--   audit-key envelope cannot be confused with a model DEK envelope.

CREATE TABLE IF NOT EXISTS qshield.audit_signing_keys (
    -- Content-derived id: SHA-256 over a domain tag and the canonical public key.
    key_id            text        PRIMARY KEY CHECK (length(key_id) = 64),
    algorithm         text        NOT NULL CHECK (algorithm = 'ml-dsa-65'),
    -- FIPS 204 ML-DSA-65 verifying key.
    public_key        bytea       NOT NULL CHECK (octet_length(public_key) = 1952),
    -- Envelope version of the private-key wrap (independent of the DEK format).
    envelope_version  smallint    NOT NULL CHECK (envelope_version >= 1),
    -- KEK identity used to wrap, recorded so unwrap can resolve the right KEK.
    kek_id            text        NOT NULL CHECK (length(kek_id) > 0),
    kek_version       integer     NOT NULL CHECK (kek_version >= 1),
    -- ML-DSA-65 seed, sealed with AES-256-GCM by the KEK. Never plaintext.
    wrapped_seed      bytea       NOT NULL
                      CHECK (octet_length(wrapped_seed) >= 1 + 2 + 1 + 4 + 12 + 32 + 16),
    -- Lifecycle: exactly one 'active' row is permitted by the partial index below.
    state             text        NOT NULL DEFAULT 'active'
                      CHECK (state IN ('active','retired','revoked')),
    created_at        timestamptz NOT NULL DEFAULT now(),
    retired_at        timestamptz NULL,
    revoked_at        timestamptz NULL,
    CONSTRAINT state_timestamps_chk CHECK (
        (state = 'active'  AND retired_at IS NULL AND revoked_at IS NULL)
     OR (state = 'retired' AND retired_at IS NOT NULL AND revoked_at IS NULL)
     OR (state = 'revoked' AND revoked_at IS NOT NULL)
    )
);

-- At most ONE active key at any time. This is the database-level guarantee that
-- two concurrently starting daemons cannot both install a different active key.
CREATE UNIQUE INDEX IF NOT EXISTS audit_signing_keys_single_active
    ON qshield.audit_signing_keys ((true))
    WHERE state = 'active';

-- Retired/revoked keys are KEPT: historical events still reference their key_id
-- and must remain verifiable. Never delete verification material.
CREATE INDEX IF NOT EXISTS audit_signing_keys_state_idx
    ON qshield.audit_signing_keys (state, created_at DESC);

ALTER TABLE qshield.audit_signing_keys OWNER TO qshield_owner;

-- Runtime role: may read all keys (to verify history) and write key rows.
-- Forbids deleting verification material outright.
REVOKE ALL ON qshield.audit_signing_keys FROM PUBLIC, qshield_app;
GRANT SELECT, INSERT, UPDATE ON qshield.audit_signing_keys TO qshield_app;
REVOKE DELETE, TRUNCATE ON qshield.audit_signing_keys FROM qshield_app;

-- Guard: deleting key material would silently destroy the ability to verify
-- history, so block it for every role including the owner.
CREATE OR REPLACE FUNCTION qshield.audit_signing_keys_no_delete()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    RAISE EXCEPTION 'audit signing key material is immutable (no DELETE)';
END
$fn$;

ALTER FUNCTION qshield.audit_signing_keys_no_delete() OWNER TO qshield_owner;

DROP TRIGGER IF EXISTS audit_signing_keys_immutable ON qshield.audit_signing_keys;
CREATE TRIGGER audit_signing_keys_immutable
    BEFORE DELETE ON qshield.audit_signing_keys
    FOR EACH ROW EXECUTE FUNCTION qshield.audit_signing_keys_no_delete();

-- Self-verification.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'qshield' AND table_name = 'audit_signing_keys'
           AND column_name = 'wrapped_seed' AND data_type = 'bytea'
    ) THEN
        RAISE EXCEPTION 'A5-0600 failed: wrapped_seed bytea column missing';
    END IF;

    -- No plaintext private-key/seed column may exist.
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema = 'qshield' AND table_name = 'audit_signing_keys'
           AND column_name IN ('private_key','seed','signing_key','plaintext_seed','kek')
    ) THEN
        RAISE EXCEPTION 'A5-0600 failed: audit signing key must not store a plaintext private key';
    END IF;

    IF has_table_privilege('qshield_app','qshield.audit_signing_keys','DELETE') THEN
        RAISE EXCEPTION 'A5-0600 failed: qshield_app must not DELETE key material';
    END IF;

    IF NOT has_table_privilege('qshield_app','qshield.audit_signing_keys','SELECT') THEN
        RAISE EXCEPTION 'A5-0600 failed: qshield_app must be able to read keys for verification';
    END IF;
END
$$;
