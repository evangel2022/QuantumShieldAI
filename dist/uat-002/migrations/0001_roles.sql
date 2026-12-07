-- SPDX-License-Identifier: Apache-2.0
-- QS-B0-0001 — least-privilege role model (taskbook §3.1)
--
-- Creates the three QShield roles:
--   qshield_owner    NOLOGIN  owns schema and objects
--   qshield_migrator LOGIN    applies DDL, member of qshield_owner
--   qshield_app      LOGIN    runtime, NOT a member of owner/migrator
--
-- This migration is transactional (default). It creates NO feature tables:
-- audit tables are owned by Batch 6a (taskbook §6.0.1, C3).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qshield_owner') THEN
        CREATE ROLE qshield_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qshield_migrator') THEN
        CREATE ROLE qshield_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qshield_app') THEN
        CREATE ROLE qshield_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
            NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

-- The migrator acts as the owner to create owner-owned objects.
GRANT qshield_owner TO qshield_migrator;

-- The runtime role must NOT be able to escalate into owner or migrator.
-- (No GRANT qshield_owner/qshield_migrator TO qshield_app, deliberately.)

-- Verify the invariants this migration relies on.
DO $$
DECLARE
    bad integer;
BEGIN
    SELECT count(*) INTO bad
      FROM pg_roles
     WHERE rolname IN ('qshield_owner','qshield_migrator','qshield_app')
       AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
    IF bad > 0 THEN
        RAISE EXCEPTION 'B0-0001 verification failed: % role(s) carry elevated attributes', bad;
    END IF;

    IF (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'qshield_owner') THEN
        RAISE EXCEPTION 'B0-0001 verification failed: qshield_owner must be NOLOGIN';
    END IF;
END
$$;
