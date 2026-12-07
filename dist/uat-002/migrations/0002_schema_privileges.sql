-- SPDX-License-Identifier: Apache-2.0
-- QS-B0-0002 — schema ownership and default privileges (taskbook §3.1, §3.2)
--
-- Moves the qshield schema and the baseline objects to qshield_owner, and
-- removes every default privilege that would let PUBLIC or the runtime role
-- create objects. Creates NO feature tables and NO audit objects (C3).

-- Schema ownership.
ALTER SCHEMA qshield OWNER TO qshield_owner;

-- PUBLIC must not be able to create in, or even read from, the app schema.
REVOKE ALL ON SCHEMA qshield FROM PUBLIC;
GRANT USAGE ON SCHEMA qshield TO qshield_app, qshield_migrator;

-- The runtime role may not create objects in the schema.
REVOKE CREATE ON SCHEMA qshield FROM qshield_app;

-- Objects created later by the owner must not be world-accessible.
ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON FUNCTIONS FROM PUBLIC;

-- Migration ledger objects are owned by qshield_owner and readable by the app
-- (the runner creates them earlier; they exist by the time this runs because
-- ensure_ledger() executes before any migration).
ALTER TABLE IF EXISTS qshield.schema_migrations OWNER TO qshield_owner;
ALTER TABLE IF EXISTS qshield.migration_progress OWNER TO qshield_owner;
REVOKE ALL ON qshield.schema_migrations FROM PUBLIC;
REVOKE ALL ON qshield.migration_progress FROM PUBLIC;
GRANT SELECT ON qshield.schema_migrations TO qshield_app;
-- qshield_app gets no access to migration_progress: it is runner-internal state.

-- The runtime role must never hold DDL rights on these ledger tables.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON qshield.schema_migrations FROM qshield_app;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON qshield.migration_progress FROM qshield_app;

-- Baseline table, if the Phase 1 init script created it. It is optional: a
-- database initialised without deploy/postgres/init/01_baseline.sql legitimately
-- has no schema_baseline, and that must not fail the migration.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.tables
         WHERE table_schema = 'qshield' AND table_name = 'schema_baseline'
    ) THEN
        ALTER TABLE qshield.schema_baseline OWNER TO qshield_owner;
        REVOKE ALL ON qshield.schema_baseline FROM PUBLIC;
    END IF;
END
$$;

DO $$
BEGIN
    IF has_schema_privilege('qshield_app', 'qshield', 'CREATE') THEN
        RAISE EXCEPTION 'B0-0002 verification failed: qshield_app has CREATE on schema qshield';
    END IF;
    IF NOT has_schema_privilege('qshield_app', 'qshield', 'USAGE') THEN
        RAISE EXCEPTION 'B0-0002 verification failed: qshield_app lacks USAGE on schema qshield';
    END IF;
END
$$;
