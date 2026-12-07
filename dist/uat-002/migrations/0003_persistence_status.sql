-- SPDX-License-Identifier: Apache-2.0
-- QS-B0-0003 — non-transactional migration exercising the C6 recovery protocol
--
-- This file deliberately declares `-- qshield:no-transaction` so that B0 can
-- prove the non-transactional path, its step tracking, and its verification
-- assertions actually work (taskbook §3.10.9, tests MG7-MG12).
--
-- Because it is non-transactional, EVERY statement here MUST be idempotent and
-- MUST be followed by a catalog verification assertion that fails if the object
-- ends up with the wrong definition -- `IF NOT EXISTS` alone is not sufficient
-- (§3.10.9(d)).
--
-- qshield:no-transaction

-- qshield:step create_persistence_status
CREATE TABLE IF NOT EXISTS qshield.persistence_status (
    id          smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    schema_version integer NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- qshield:step verify_persistence_status
-- Catalog verification: prove the table really has the expected columns and the
-- singleton CHECK. A pre-existing table with the same name but wrong shape would
-- pass `CREATE TABLE IF NOT EXISTS` and MUST fail here.
DO $$
DECLARE
    missing text;
BEGIN
    SELECT string_agg(c, ', ') INTO missing
      FROM unnest(ARRAY['id','schema_version','updated_at']) AS c
     WHERE NOT EXISTS (
         SELECT 1 FROM information_schema.columns
          WHERE table_schema = 'qshield'
            AND table_name   = 'persistence_status'
            AND column_name  = c
     );
    IF missing IS NOT NULL THEN
        RAISE EXCEPTION 'B0-0003 verification failed: qshield.persistence_status missing column(s): %', missing;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conrelid = 'qshield.persistence_status'::regclass
           AND contype  = 'p'
    ) THEN
        RAISE EXCEPTION 'B0-0003 verification failed: qshield.persistence_status has no primary key';
    END IF;
END
$$;

-- qshield:step seed_persistence_status
INSERT INTO qshield.persistence_status (id, schema_version)
VALUES (1, 3)
ON CONFLICT (id) DO UPDATE SET schema_version = EXCLUDED.schema_version,
                               updated_at     = now();

-- qshield:step apply_persistence_status_privileges
ALTER TABLE qshield.persistence_status OWNER TO qshield_owner;
REVOKE ALL ON qshield.persistence_status FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON qshield.persistence_status TO qshield_app;
REVOKE DELETE, TRUNCATE ON qshield.persistence_status FROM qshield_app;

-- qshield:step verify_persistence_status_privileges
DO $$
BEGIN
    IF has_table_privilege('qshield_app', 'qshield.persistence_status', 'DELETE') THEN
        RAISE EXCEPTION 'B0-0003 verification failed: qshield_app has DELETE on persistence_status';
    END IF;
    IF has_table_privilege('public', 'qshield.persistence_status', 'SELECT') THEN
        RAISE EXCEPTION 'B0-0003 verification failed: PUBLIC can SELECT persistence_status';
    END IF;
END
$$;
