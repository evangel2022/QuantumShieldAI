-- SPDX-License-Identifier: Apache-2.0
-- QS-6a-0100 — audit chain foundation (Batch 6a, taskbook §3.3, §3.5, §4.1, §4.2, C1, C2, C4, C5)
--
-- Creates ONLY audit objects (C3: this batch owns them; B0 created none).
--
-- Key properties enforced here:
--   * NO PostgreSQL sequence for the audit chain (C2). Sequence numbers are
--     allocated as chain_head.last_sequence + 1 under the row lock, so a rollback
--     consumes nothing and the chain stays gapless.
--   * qshield_app may SELECT (and therefore SELECT ... FOR UPDATE) the chain head,
--     but may NOT insert/update/delete it. Only qshield.audit_append (SECURITY
--     DEFINER, owned by qshield_owner) writes it (C5).
--   * events are append-only: qshield_app gets SELECT only, never INSERT
--     (append goes through the function), never UPDATE/DELETE/TRUNCATE.
--   * unsigned events use signature = NULL, signing_key_id = NULL and
--     signature_state = 'unsigned'. A CHECK constraint makes a "half-signed" or
--     fabricated row impossible (C1). There is no zero-filled placeholder concept.

CREATE TABLE IF NOT EXISTS qshield.audit_chain_head (
    chain_id      text        PRIMARY KEY,
    last_sequence bigint      NOT NULL CHECK (last_sequence >= 0),
    last_hash     bytea       NOT NULL CHECK (octet_length(last_hash) = 32),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_chain_head_singleton_chk CHECK (chain_id = 'main')
);

INSERT INTO qshield.audit_chain_head (chain_id, last_sequence, last_hash)
VALUES ('main', 0, decode(repeat('00', 32), 'hex'))
ON CONFLICT (chain_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS qshield.events (
    sequence          bigint      PRIMARY KEY,
    event_id          uuid        NOT NULL UNIQUE,
    event_type        text        NOT NULL CHECK (length(event_type) > 0),
    actor             text        NOT NULL CHECK (length(actor) > 0),
    payload           jsonb       NOT NULL,
    occurred_at       timestamptz NOT NULL,
    prev_hash         bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    event_hash        bytea       NOT NULL CHECK (octet_length(event_hash) = 32),
    signature         bytea       NULL,
    signing_key_id    text        NULL,
    signature_state   text        NOT NULL CHECK (signature_state IN ('unsigned','signed')),
    idempotency_key   text        NOT NULL,
    request_digest    bytea       NOT NULL CHECK (octet_length(request_digest) = 32),
    appended_at       timestamptz NOT NULL DEFAULT now(),

    -- C1: unsigned <=> both signature columns NULL; signed <=> both non-NULL.
    CONSTRAINT signature_state_matches_columns CHECK (
        (signature_state = 'unsigned' AND signature IS NULL     AND signing_key_id IS NULL)
     OR (signature_state = 'signed'   AND signature IS NOT NULL AND signing_key_id IS NOT NULL)
    ),
    -- ML-DSA-65 signature length.
    CONSTRAINT signature_length_chk CHECK (signature IS NULL OR octet_length(signature) = 3309),
    -- C4: one row per idempotency key.
    CONSTRAINT events_idempotency_unique UNIQUE (idempotency_key),
    -- C2: no gaps possible because sequence is contiguous by construction.
    CONSTRAINT events_sequence_positive CHECK (sequence >= 1)
);

CREATE INDEX IF NOT EXISTS events_occurred_at_idx ON qshield.events (occurred_at);

-- Owner and privileges (C5).
ALTER TABLE qshield.events            OWNER TO qshield_owner;
ALTER TABLE qshield.audit_chain_head  OWNER TO qshield_owner;

REVOKE ALL ON qshield.events           FROM PUBLIC, qshield_app;
REVOKE ALL ON qshield.audit_chain_head FROM PUBLIC, qshield_app;

-- Read-only for the runtime role. SELECT on the head also permits SELECT ... FOR UPDATE.
GRANT SELECT ON qshield.events           TO qshield_app;
GRANT SELECT ON qshield.audit_chain_head TO qshield_app;

-- Explicitly deny the write privileges (they were never granted; revoking is a
-- belt-and-braces statement so an operator cannot widen them by accident).
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON qshield.events           FROM qshield_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON qshield.audit_chain_head FROM qshield_app;

-- The chain head must survive even owner-level DML mistakes.
CREATE OR REPLACE FUNCTION qshield.audit_chain_head_protect()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit_chain_head is a singleton and cannot be deleted';
    END IF;
    RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS audit_chain_head_no_delete ON qshield.audit_chain_head;
CREATE TRIGGER audit_chain_head_no_delete
    BEFORE DELETE ON qshield.audit_chain_head
    FOR EACH ROW EXECUTE FUNCTION qshield.audit_chain_head_protect();

-- ---------------------------------------------------------------------------
-- Chain-head lock helper (resolves contract conflict C5-a)
--
-- Revision-004 §3.2 stated that "SELECT ... FOR UPDATE requires only SELECT
-- privilege in PostgreSQL". That is NOT correct: PostgreSQL requires the UPDATE
-- privilege for a locking read (verified: `permission denied for table
-- audit_chain_head` with SELECT only).
--
-- Granting UPDATE to qshield_app would violate C5 ("may NOT update the head").
-- The security-preserving resolution is to expose the lock through a SECURITY
-- DEFINER function owned by qshield_owner: qshield_app calls it, the function
-- performs the locking read as the owner, and qshield_app never receives any
-- write privilege. The function returns the head so Rust can compute the hash.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION qshield.audit_lock_head()
RETURNS TABLE (
    last_sequence bigint,
    last_hash     bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    RETURN QUERY
    SELECT h.last_sequence, h.last_hash
      FROM qshield.audit_chain_head h
     WHERE h.chain_id = 'main'
       FOR UPDATE;
END
$fn$;

ALTER FUNCTION qshield.audit_lock_head() OWNER TO qshield_owner;
REVOKE ALL ON FUNCTION qshield.audit_lock_head() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qshield.audit_lock_head() TO qshield_app;

-- ---------------------------------------------------------------------------
-- The append function (taskbook §3.5.2 — WC-1 corrected interface)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION qshield.audit_append(
    p_event_id            uuid,
    p_idempotency_key     text,
    p_request_digest      bytea,
    p_event_type          text,
    p_actor               text,
    p_payload             jsonb,
    p_occurred_at         timestamptz,
    p_expected_prev_hash  bytea,
    p_expected_seq        bigint,
    p_event_hash          bytea,
    p_signature           bytea,
    p_signing_key_id      text
) RETURNS TABLE (
    sequence      bigint,
    event_hash    bytea,
    was_duplicate boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_head_seq   bigint;
    v_head_hash  bytea;
    v_state      text;
    v_existing   record;
BEGIN
    -- ---- parameter validation (§3.5.3) ----
    IF p_event_id IS NULL OR p_idempotency_key IS NULL OR length(p_idempotency_key) = 0 THEN
        RAISE EXCEPTION 'audit_append: event_id and idempotency_key are required'
              USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_request_digest) <> 32 THEN
        RAISE EXCEPTION 'audit_append: request_digest must be 32 bytes'
              USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_expected_prev_hash) <> 32 THEN
        RAISE EXCEPTION 'audit_append: expected_prev_hash must be 32 bytes'
              USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_event_hash) <> 32 THEN
        RAISE EXCEPTION 'audit_append: event_hash must be 32 bytes'
              USING ERRCODE = '22023';
    END IF;

    -- C1: the signature pair is all-or-nothing. No placeholder is ever a signature.
    IF (p_signature IS NULL) <> (p_signing_key_id IS NULL) THEN
        RAISE EXCEPTION 'audit_append: signature and signing_key_id must both be NULL or both be set'
              USING ERRCODE = '22023';
    END IF;
    IF p_signature IS NOT NULL AND octet_length(p_signature) <> 3309 THEN
        RAISE EXCEPTION 'audit_append: ML-DSA-65 signature must be 3309 bytes'
              USING ERRCODE = '22023';
    END IF;
    v_state := CASE WHEN p_signature IS NULL THEN 'unsigned' ELSE 'signed' END;

    -- ---- C4: idempotency, resolved before consuming anything ----
    SELECT e.sequence, e.event_hash, e.request_digest
      INTO v_existing
      FROM qshield.events e
     WHERE e.idempotency_key = p_idempotency_key;

    IF FOUND THEN
        IF v_existing.request_digest = p_request_digest THEN
            -- Same key, same digest: return the original result. No new event,
            -- and (C2) no sequence consumed.
            sequence      := v_existing.sequence;
            event_hash    := v_existing.event_hash;
            was_duplicate := true;
            RETURN NEXT;
            RETURN;
        ELSE
            -- Same key, different digest: reject. Never silently return the original.
            RAISE EXCEPTION 'audit_append: idempotency conflict (same key, different request digest)'
                  USING ERRCODE = '23505';
        END IF;
    END IF;

    -- ---- C5/C2: lock the singleton head and re-validate the caller's expectation ----
    SELECT h.last_sequence, h.last_hash
      INTO v_head_seq, v_head_hash
      FROM qshield.audit_chain_head h
     WHERE h.chain_id = 'main'
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_append: chain head is missing'
              USING ERRCODE = '55000';
    END IF;

    -- Stale or inconsistent expectation: fail instead of forking the chain.
    IF v_head_hash <> p_expected_prev_hash OR (v_head_seq + 1) <> p_expected_seq THEN
        RAISE EXCEPTION 'audit_append: stale chain head (expected seq %, actual head seq %)',
                        p_expected_seq, v_head_seq
              USING ERRCODE = '40001';
    END IF;

    -- ---- atomic insert + head advance (C2: last_sequence + 1, no sequence object) ----
    INSERT INTO qshield.events (
        sequence, event_id, event_type, actor, payload, occurred_at,
        prev_hash, event_hash, signature, signing_key_id, signature_state,
        idempotency_key, request_digest
    ) VALUES (
        v_head_seq + 1, p_event_id, p_event_type, p_actor, p_payload, p_occurred_at,
        p_expected_prev_hash, p_event_hash, p_signature, p_signing_key_id, v_state,
        p_idempotency_key, p_request_digest
    );

    UPDATE qshield.audit_chain_head h
       SET last_sequence = v_head_seq + 1,
           last_hash     = p_event_hash,
           updated_at    = now()
     WHERE h.chain_id = 'main';

    sequence      := v_head_seq + 1;
    event_hash    := p_event_hash;
    was_duplicate := false;
    RETURN NEXT;
END
$fn$;

-- Read-only helper used by verification (owned by qshield_owner, no side effects).
CREATE OR REPLACE FUNCTION qshield.audit_verify_range(p_from bigint, p_to bigint)
RETURNS TABLE (
    sequence        bigint,
    event_hash      bytea,
    prev_hash       bytea,
    signature_state text,
    signing_key_id  text
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
    SELECT e.sequence, e.event_hash, e.prev_hash, e.signature_state, e.signing_key_id
      FROM qshield.events e
     WHERE e.sequence >= p_from AND e.sequence <= p_to
     ORDER BY e.sequence
$fn$;

-- Function ownership (C5): the SECURITY DEFINER functions must execute as the
-- NOLOGIN owner role, never as whichever account happened to run the migration.
ALTER FUNCTION qshield.audit_append(
    uuid, text, bytea, text, text, jsonb, timestamptz, bytea, bigint, bytea, bytea, text
) OWNER TO qshield_owner;

ALTER FUNCTION qshield.audit_verify_range(bigint, bigint) OWNER TO qshield_owner;

ALTER FUNCTION qshield.audit_chain_head_protect() OWNER TO qshield_owner;

-- Explicit EXECUTE grants only (never PUBLIC).
REVOKE ALL ON FUNCTION qshield.audit_append(
    uuid, text, bytea, text, text, jsonb, timestamptz, bytea, bigint, bytea, bytea, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qshield.audit_append(
    uuid, text, bytea, text, text, jsonb, timestamptz, bytea, bigint, bytea, bytea, text
) TO qshield_app;

REVOKE ALL ON FUNCTION qshield.audit_verify_range(bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION qshield.audit_verify_range(bigint, bigint) TO qshield_app;

-- ---------------------------------------------------------------------------
-- Self-verification (fails the migration if the contract is not met)
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    -- C2: no audit sequence exists.
    IF EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'qshield' AND c.relkind = 'S' AND c.relname = 'events_sequence_seq'
    ) THEN
        RAISE EXCEPTION '6a verification failed: events_sequence_seq must not exist (C2)';
    END IF;

    -- C5: app cannot write the head or events.
    IF has_table_privilege('qshield_app', 'qshield.audit_chain_head', 'INSERT')
       OR has_table_privilege('qshield_app', 'qshield.audit_chain_head', 'UPDATE')
       OR has_table_privilege('qshield_app', 'qshield.audit_chain_head', 'DELETE')
       OR has_table_privilege('qshield_app', 'qshield.audit_chain_head', 'TRUNCATE') THEN
        RAISE EXCEPTION '6a verification failed: qshield_app can write the chain head';
    END IF;
    IF has_table_privilege('qshield_app', 'qshield.events', 'INSERT')
       OR has_table_privilege('qshield_app', 'qshield.events', 'UPDATE')
       OR has_table_privilege('qshield_app', 'qshield.events', 'DELETE')
       OR has_table_privilege('qshield_app', 'qshield.events', 'TRUNCATE') THEN
        RAISE EXCEPTION '6a verification failed: qshield_app can write events directly';
    END IF;
    IF NOT has_table_privilege('qshield_app', 'qshield.audit_chain_head', 'SELECT') THEN
        RAISE EXCEPTION '6a verification failed: qshield_app must be able to read the chain head';
    END IF;

    -- The function must be executable by the app and NOT by PUBLIC.
    IF NOT has_function_privilege('qshield_app',
        'qshield.audit_append(uuid,text,bytea,text,text,jsonb,timestamptz,bytea,bigint,bytea,bytea,text)',
        'EXECUTE') THEN
        RAISE EXCEPTION '6a verification failed: qshield_app cannot execute audit_append';
    END IF;
    IF has_function_privilege('public',
        'qshield.audit_append(uuid,text,bytea,text,text,jsonb,timestamptz,bytea,bigint,bytea,bytea,text)',
        'EXECUTE') THEN
        RAISE EXCEPTION '6a verification failed: PUBLIC can execute audit_append';
    END IF;

    -- SECURITY DEFINER with a fixed search_path.
    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'qshield' AND p.proname = 'audit_append'
           AND p.prosecdef
           AND pg_get_userbyid(p.proowner) = 'qshield_owner'
           AND 'search_path=pg_catalog, pg_temp' = ANY (p.proconfig)
    ) THEN
        RAISE EXCEPTION '6a verification failed: audit_append is not SECURITY DEFINER with hardened search_path';
    END IF;

    -- Exactly one chain-head row.
    IF (SELECT count(*) FROM qshield.audit_chain_head) <> 1 THEN
        RAISE EXCEPTION '6a verification failed: chain head must have exactly one row';
    END IF;
END
$$;
