-- SPDX-License-Identifier: Apache-2.0
-- QS-A2-0500 — Security events persistence (Alpha Closure, A-2)
--
-- MIGRATION OWNER: authored by the single Migration Owner lane. 0400 (A-4) is
-- frozen; this is the second and final new migration in this task.
--
-- Numbering: 00xx=B0, 01xx=6a, 03xx=B7, 04xx=A-4, 05xx=A-2 (this).
--
-- DATA MINIMISATION (contract §3.2)
--   Stored: event type, severity, verdict, a correlation id, the acting agent id
--   (only when a request was authenticated), and NORMALISED finding metadata
--   (kind + offset only, never the matched text).
--   NOT stored: prompt text, full request bodies, passwords, tokens, API keys,
--   private keys, master keys, or any canary value. Redaction happens in Rust
--   BEFORE the INSERT; the schema additionally rejects oversize payloads.
--
-- WRITE SEMANTICS
--   Append-only. qshield_app may INSERT and SELECT, never UPDATE or DELETE, so a
--   security event cannot be rewritten after the fact (same shape as `events`).

CREATE TABLE IF NOT EXISTS qshield.security_events (
    event_id        uuid        PRIMARY KEY,
    occurred_at     timestamptz NOT NULL,
    event_type      text        NOT NULL CHECK (length(event_type) > 0),
    severity        text        NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    verdict         text        NOT NULL CHECK (verdict IN ('allow','block')),
    correlation_id  text        NULL CHECK (correlation_id IS NULL OR length(correlation_id) <= 128),
    agent_id        text        NULL CHECK (agent_id IS NULL OR length(agent_id) <= 128),
    -- Normalised findings: JSON array of {kind, offset, severity}. No matched text.
    findings        jsonb       NOT NULL DEFAULT '[]'::jsonb,
    finding_count   integer     NOT NULL CHECK (finding_count >= 0),
    schema_version  smallint    NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- Query indexes: recent-first scans, and per-agent investigations.
CREATE INDEX IF NOT EXISTS security_events_occurred_idx
    ON qshield.security_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_type_idx
    ON qshield.security_events (event_type, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_agent_idx
    ON qshield.security_events (agent_id, occurred_at DESC)
    WHERE agent_id IS NOT NULL;

ALTER TABLE qshield.security_events OWNER TO qshield_owner;

REVOKE ALL ON qshield.security_events FROM PUBLIC, qshield_app;
GRANT SELECT, INSERT ON qshield.security_events TO qshield_app;
-- Append-only: explicitly withhold UPDATE/DELETE/TRUNCATE.
REVOKE UPDATE, DELETE, TRUNCATE ON qshield.security_events FROM qshield_app;

-- Defensive guard: even qshield_owner cannot rewrite history through DML.
CREATE OR REPLACE FUNCTION qshield.security_events_no_mutate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
    RAISE EXCEPTION 'security_events is append-only';
END
$fn$;

ALTER FUNCTION qshield.security_events_no_mutate() OWNER TO qshield_owner;

DROP TRIGGER IF EXISTS security_events_append_only ON qshield.security_events;
CREATE TRIGGER security_events_append_only
    BEFORE UPDATE OR DELETE ON qshield.security_events
    FOR EACH ROW EXECUTE FUNCTION qshield.security_events_no_mutate();

-- Self-verification.
DO $$
BEGIN
    IF has_table_privilege('qshield_app', 'qshield.security_events', 'UPDATE')
       OR has_table_privilege('qshield_app', 'qshield.security_events', 'DELETE')
       OR has_table_privilege('qshield_app', 'qshield.security_events', 'TRUNCATE') THEN
        RAISE EXCEPTION 'A2-0500 failed: qshield_app must not mutate security_events';
    END IF;
    IF NOT has_table_privilege('qshield_app', 'qshield.security_events', 'INSERT') THEN
        RAISE EXCEPTION 'A2-0500 failed: qshield_app must be able to INSERT security events';
    END IF;
    IF has_table_privilege('public', 'qshield.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'A2-0500 failed: PUBLIC must not read security events';
    END IF;
    -- No column may hold raw request text.
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_schema='qshield' AND table_name='security_events'
           AND column_name IN ('prompt','request_body','raw_payload','token','password','api_key')
    ) THEN
        RAISE EXCEPTION 'A2-0500 failed: security_events must not store raw request content';
    END IF;
END
$$;
