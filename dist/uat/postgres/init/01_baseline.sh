#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# QuantumShield AI — PostgreSQL least-privilege baseline (R4)
#
# The official postgres image runs this file with the environment available and a
# temporary server listening, so we can read the role passwords from the
# environment and never bake them into an SQL file or the image.
#
# ROLE SEPARATION
#   $POSTGRES_USER        container bootstrapper. Superuser. Creates the cluster
#                         and the managed roles. The daemon NEVER uses it.
#   qshield_owner         NOLOGIN. Owns schema and objects.
#   qshield_migrator      LOGIN, member of qshield_owner. Applies DDL only.
#   qshield_app           LOGIN, least privilege. The ONLY role the daemon uses.
#
# Idempotent: re-running repairs drift. Fails closed on missing passwords.

set -euo pipefail

: "${QSHIELD_APP_PASSWORD:?QSHIELD_APP_PASSWORD must be set}"
: "${QSHIELD_MIGRATOR_PASSWORD:?QSHIELD_MIGRATOR_PASSWORD must be set}"
: "${POSTGRES_USER:?POSTGRES_USER must be set}"
: "${POSTGRES_DB:?POSTGRES_DB must be set}"

echo "[qshield-init] applying least-privilege baseline for database ${POSTGRES_DB}"

# Passwords are passed through the environment of psql's own session using
# psql variables, never echoed and never written to disk.
psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     -v qshield_app_password="$QSHIELD_APP_PASSWORD" \
     -v qshield_migrator_password="$QSHIELD_MIGRATOR_PASSWORD" \
     -v dbname="$POSTGRES_DB" \
     <<'SQL'
CREATE SCHEMA IF NOT EXISTS qshield;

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

    -- Repair drift on every run.
    ALTER ROLE qshield_owner    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    ALTER ROLE qshield_migrator LOGIN   NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    ALTER ROLE qshield_app      LOGIN   NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
END
$$;

ALTER ROLE qshield_app      PASSWORD :'qshield_app_password';
ALTER ROLE qshield_migrator PASSWORD :'qshield_migrator_password';

GRANT qshield_owner TO qshield_migrator;

ALTER SCHEMA qshield OWNER TO qshield_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA qshield FROM PUBLIC;
GRANT USAGE ON SCHEMA qshield TO qshield_app, qshield_migrator;
REVOKE CREATE ON SCHEMA qshield FROM qshield_app;

ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE qshield_owner IN SCHEMA qshield
    REVOKE ALL ON FUNCTIONS FROM PUBLIC;

CREATE TABLE IF NOT EXISTS qshield.schema_baseline (
    id             smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    product        text        NOT NULL,
    phase          text        NOT NULL,
    initialised_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE qshield.schema_baseline OWNER TO qshield_owner;
REVOKE ALL ON qshield.schema_baseline FROM PUBLIC;

INSERT INTO qshield.schema_baseline (id, product, phase)
VALUES (1, 'QuantumShield AI Community', 'Phase 2 (B0/R4 least privilege)')
ON CONFLICT (id) DO UPDATE SET phase = EXCLUDED.phase, initialised_at = now();

-- Fail closed if the contract is not satisfied.
DO $$
DECLARE bad integer;
BEGIN
    SELECT count(*) INTO bad
      FROM pg_roles
     WHERE rolname IN ('qshield_owner','qshield_migrator','qshield_app')
       AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
    IF bad > 0 THEN
        RAISE EXCEPTION 'R4 verification failed: % managed role(s) carry elevated attributes', bad;
    END IF;

    IF (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'qshield_owner') THEN
        RAISE EXCEPTION 'R4 verification failed: qshield_owner must be NOLOGIN';
    END IF;

    IF pg_has_role('qshield_app', 'qshield_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'R4 verification failed: qshield_app must not be member of qshield_owner';
    END IF;

    IF pg_has_role('qshield_app', 'qshield_migrator', 'MEMBER') THEN
        RAISE EXCEPTION 'R4 verification failed: qshield_app must not be member of qshield_migrator';
    END IF;

    IF has_schema_privilege('qshield_app', 'qshield', 'CREATE') THEN
        RAISE EXCEPTION 'R4 verification failed: qshield_app must not CREATE in schema qshield';
    END IF;
END
$$;
SQL

echo "[qshield-init] least-privilege baseline applied and verified"
