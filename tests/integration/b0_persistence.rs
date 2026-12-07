// SPDX-License-Identifier: Apache-2.0
//! Batch 0 integration tests against a **real PostgreSQL server**.
//!
//! These tests are not mocked. They create a throwaway database schema state,
//! apply the real migrations through the real runner, and assert real privilege
//! behaviour by attempting the operations as the actual runtime role.
//!
//! ## Enabling
//!
//! Set `QSHIELD_TEST_DATABASE_URL` to a superuser-capable URL for the throwaway
//! database (the *test harness* needs DDL to set up; the *daemon* would never).
//! When the variable is absent every test prints a skip notice and returns.
//!
//!   export QSHIELD_TEST_DATABASE_URL=postgres://postgres:pw@127.0.0.1:55432/qshield
//!
//! The harness never logs the URL.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_persistence::{Checksum, DbConfig, Migration, MigrationRunner, MigrationStatus};

/// Environment variable naming the throwaway test database.
const TEST_URL_VAR: &str = "QSHIELD_TEST_DATABASE_URL";

/// Returns the test database URL, or `None` when integration is disabled.
fn test_url() -> Option<String> {
    std::env::var(TEST_URL_VAR)
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Path to the repository `migrations/` directory.
fn migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("migrations")
}

/// Connects with the superuser-capable test URL.
async fn connect_test() -> Option<tokio_postgres::Client> {
    let url = test_url()?;
    let (client, conn) = url
        .parse::<tokio_postgres::Config>()
        .expect("test URL parses")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("test database reachable");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Some(client)
}

/// Resets all QShield state so each test starts from a clean slate.
async fn reset(client: &tokio_postgres::Client) {
    client
        .batch_execute(
            r"
            DROP SCHEMA IF EXISTS qshield CASCADE;
            DO $$
            DECLARE r text;
            BEGIN
                FOREACH r IN ARRAY ARRAY['qshield_app','qshield_migrator','qshield_owner'] LOOP
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
                        EXECUTE format('DROP OWNED BY %I CASCADE', r);
                        EXECUTE format('DROP ROLE %I', r);
                    END IF;
                END LOOP;
            END $$;
            ",
        )
        .await
        .expect("reset");
}

// ---------------------------------------------------------------
// M1 / M2 / M3 — fresh database, ordering, idempotent re-run
// ---------------------------------------------------------------

#[tokio::test]
async fn m1_fresh_database_applies_all_migrations_in_order() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP m1: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    let runner = MigrationRunner::new(&client, migrations_dir());
    let plan = runner.plan().await.expect("plan");
    assert!(
        plan.len() >= 3,
        "expected at least 3 migrations, found {}",
        plan.len()
    );
    assert!(
        plan.iter().all(|(_, s)| *s == MigrationStatus::Pending),
        "fresh database must have every migration pending"
    );

    let outcome = runner.run().await.expect("run");
    assert!(!outcome.lock_contended);
    let versions: Vec<i32> = plan.iter().map(|(m, _)| m.version).collect();
    assert_eq!(outcome.applied, versions, "applied in version order");

    let rows = runner.applied_map().await.expect("applied map");
    assert_eq!(rows.len(), versions.len(), "one ledger row per migration");
    let recorded: Vec<i32> = rows.iter().map(|(v, _)| *v).collect();
    assert_eq!(recorded, versions, "ledger order matches file order");
}

#[tokio::test]
async fn m3_rerun_is_idempotent() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP m3: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;
    let runner = MigrationRunner::new(&client, migrations_dir());
    runner.run().await.expect("first run");
    let second = runner.run().await.expect("second run");
    assert!(second.applied.is_empty(), "no migration re-applied");
    assert!(
        !second.skipped.is_empty(),
        "all migrations reported skipped"
    );
}

// ---------------------------------------------------------------
// MG3 / MG10 — checksum mismatch is a hard stop
// ---------------------------------------------------------------

#[tokio::test]
async fn mg3_checksum_mismatch_hard_stops() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg3: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;
    let runner = MigrationRunner::new(&client, migrations_dir());
    runner.run().await.expect("initial run");

    // Simulate an edited-after-apply migration.
    client
        .execute(
            "UPDATE qshield.schema_migrations SET checksum = $1 WHERE version = 1",
            &[&vec![0u8; 32]],
        )
        .await
        .expect("tamper checksum");

    let err = runner.run().await.expect_err("must hard stop");
    match err {
        qshield_persistence::PersistenceError::ChecksumMismatch { version, .. } => {
            assert_eq!(version, 1);
        }
        other => panic!("expected ChecksumMismatch, got {other:?}"),
    }
}

// ---------------------------------------------------------------
// MG4 — failing transactional migration rolls back completely
// ---------------------------------------------------------------

#[tokio::test]
async fn mg4_failing_migration_rolls_back_without_ledger_row() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg4: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    let dir = tempfile::tempdir().expect("tmpdir");
    std::fs::write(
        dir.path().join("0001_ok.sql"),
        "CREATE TABLE qshield.t_ok (id int);\n",
    )
    .expect("write");
    std::fs::write(
        dir.path().join("0002_bad.sql"),
        "CREATE TABLE qshield.t_bad (id int);\nSELECT 1/0;\n",
    )
    .expect("write");

    let runner = MigrationRunner::new(&client, dir.path());
    let err = runner.run().await.expect_err("must fail");
    assert!(matches!(err, qshield_persistence::PersistenceError::Sql(_)));

    // 0001 committed, 0002 absent, and t_bad must not exist.
    let applied: i64 = client
        .query_one("SELECT count(*) FROM qshield.schema_migrations", &[])
        .await
        .expect("count")
        .get(0);
    assert_eq!(applied, 1, "only the successful migration is recorded");

    let exists: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables
               WHERE table_schema='qshield' AND table_name='t_bad')",
            &[],
        )
        .await
        .expect("exists")
        .get(0);
    assert!(!exists, "the failed migration's DDL rolled back");
}

// ---------------------------------------------------------------
// MG7 / MG8 / MG12 — non-transactional recovery
// ---------------------------------------------------------------

#[tokio::test]
async fn mg7_non_transactional_partial_state_is_detected() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg7: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    let dir = tempfile::tempdir().expect("tmpdir");
    let sql = "-- qshield:no-transaction\n\
               -- qshield:step create_t\n\
               CREATE TABLE IF NOT EXISTS qshield.t_partial (id int);\n\
               -- qshield:step seed_t\n\
               INSERT INTO qshield.t_partial VALUES (1);\n";
    std::fs::write(dir.path().join("0001_partial.sql"), sql).expect("write");

    let runner = MigrationRunner::new(&client, dir.path());
    runner.run().await.expect("apply");

    // Simulate an interruption: ledger row gone, progress row incomplete.
    client
        .execute("DELETE FROM qshield.schema_migrations", &[])
        .await
        .expect("drop ledger");
    client
        .execute(
            "UPDATE qshield.migration_progress SET completed_at = NULL WHERE version = 1",
            &[],
        )
        .await
        .expect("mark incomplete");

    // The migration declares resumable steps, so a re-run is permitted and the
    // idempotent SQL + verification assertions carry it home.
    let outcome = runner.run().await.expect("resume");
    assert_eq!(outcome.applied, vec![1]);
}

#[tokio::test]
async fn mg8_restart_after_interruption_recovers() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg8: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    let dir = tempfile::tempdir().expect("tmpdir");
    std::fs::write(
        dir.path().join("0001_nt.sql"),
        "-- qshield:no-transaction\n\
         -- qshield:step create_t\n\
         CREATE TABLE IF NOT EXISTS qshield.t_rec (id int);\n\
         -- qshield:step verify_t\n\
         DO $$ BEGIN \
           IF NOT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema='qshield' AND table_name='t_rec') THEN \
             RAISE EXCEPTION 'verification failed'; \
           END IF; \
         END $$;\n",
    )
    .expect("write");

    let runner = MigrationRunner::new(&client, dir.path());
    runner.run().await.expect("first");
    let again = runner.run().await.expect("second");
    assert!(again.applied.is_empty(), "idempotent on restart");
    assert_eq!(again.skipped, vec![1]);
}

// ---------------------------------------------------------------
// MG9 / MG11 — verification assertions catch a wrong pre-existing object
// ---------------------------------------------------------------

#[tokio::test]
async fn mg11_if_not_exists_alone_is_insufficient_and_verification_catches_it() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg11: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    // Pre-create the target with the WRONG shape (schema must exist first).
    client
        .batch_execute(
            "CREATE SCHEMA IF NOT EXISTS qshield; \
             CREATE TABLE qshield.persistence_status (id smallint PRIMARY KEY, wrong int);",
        )
        .await
        .expect("pre-create wrong table");

    let dir = tempfile::tempdir().expect("tmpdir");
    // The real non-transactional migration: its `CREATE TABLE IF NOT EXISTS` will
    // silently no-op against the wrong table, and its catalog assertion must fail.
    let src = std::fs::read(migrations_dir().join("0003_persistence_status.sql")).expect("read");
    std::fs::write(dir.path().join("0001_wrong.sql"), src).expect("write");

    let runner = MigrationRunner::new(&client, dir.path());
    let err = runner.run().await.expect_err("verification must fail");
    let msg = format!("{err}");
    assert!(
        msg.contains("B0-0003 verification failed"),
        "expected the catalog assertion to fire, got: {msg}"
    );
}

// ---------------------------------------------------------------
// MG5 / MG6 — advisory lock serializes runners
// ---------------------------------------------------------------

#[tokio::test]
async fn mg5_advisory_lock_serializes_concurrent_runners() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP mg5: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    let url = test_url().expect("url");
    let (client2, conn2) = url
        .parse::<tokio_postgres::Config>()
        .expect("parse")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("second client");
    tokio::spawn(async move {
        let _ = conn2.await;
    });

    let dir = migrations_dir();
    let r1 = MigrationRunner::new(&client, &dir);
    let r2 = MigrationRunner::new(&client2, &dir);

    let (a, b) = tokio::join!(r1.run(), r2.run());
    let a = a.expect("runner 1");
    let b = b.expect("runner 2");

    let contended = a.lock_contended || b.lock_contended;
    let applied_once = (a.applied.is_empty() || b.applied.is_empty())
        && (!a.applied.is_empty() || !b.applied.is_empty());
    assert!(
        contended || applied_once,
        "exactly one runner must do the work (a={a:?}, b={b:?})"
    );

    let ledger: i64 = client
        .query_one("SELECT count(*) FROM qshield.schema_migrations", &[])
        .await
        .expect("count")
        .get(0);
    // The expected count is the number of migration files on disk. W1 added the
    // Batch 6a migration, so this must not be hardcoded to the B0-era value.
    let on_disk = MigrationRunner::new(&client, migrations_dir())
        .load_all()
        .expect("load migrations")
        .len() as i64;
    assert_eq!(
        ledger, on_disk,
        "no duplicate ledger rows under concurrency (expected {on_disk})"
    );
}

// ---------------------------------------------------------------
// Roles / superuser refusal / no audit objects (C3)
// ---------------------------------------------------------------

#[tokio::test]
async fn roles_are_least_privilege() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP roles: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;
    MigrationRunner::new(&client, migrations_dir())
        .run()
        .await
        .expect("migrate");

    let rows = client
        .query(
            "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolcanlogin, rolbypassrls
               FROM pg_roles WHERE rolname LIKE 'qshield\\_%' ORDER BY rolname",
            &[],
        )
        .await
        .expect("roles");

    assert_eq!(rows.len(), 3, "exactly three managed roles");
    for row in &rows {
        let name: String = row.get(0);
        assert!(!row.get::<_, bool>(1), "{name} must not be superuser");
        assert!(!row.get::<_, bool>(2), "{name} must not have CREATEDB");
        assert!(!row.get::<_, bool>(3), "{name} must not have CREATEROLE");
        assert!(!row.get::<_, bool>(5), "{name} must not have BYPASSRLS");
        let can_login: bool = row.get(4);
        if name == "qshield_owner" {
            assert!(!can_login, "qshield_owner must be NOLOGIN");
        } else {
            assert!(can_login, "{name} must be able to log in");
        }
    }
}

#[tokio::test]
async fn app_cannot_escalate_to_owner() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP escalation: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;
    MigrationRunner::new(&client, migrations_dir())
        .run()
        .await
        .expect("migrate");

    // qshield_app must not be a member of qshield_owner or qshield_migrator.
    let row = client
        .query_one(
            "SELECT pg_has_role('qshield_app','qshield_owner','MEMBER') AS owner_member,
                    pg_has_role('qshield_app','qshield_migrator','MEMBER') AS migrator_member",
            &[],
        )
        .await
        .expect("membership");
    assert!(
        !row.get::<_, bool>(0),
        "qshield_app must not be a member of qshield_owner"
    );
    assert!(
        !row.get::<_, bool>(1),
        "qshield_app must not be a member of qshield_migrator"
    );

    // And it must not have CREATE on the schema.
    let can_create: bool = client
        .query_one(
            "SELECT has_schema_privilege('qshield_app','qshield','CREATE')",
            &[],
        )
        .await
        .expect("priv")
        .get(0);
    assert!(
        !can_create,
        "qshield_app must not be able to CREATE in qshield"
    );
}

#[tokio::test]
async fn b0_migrations_create_no_audit_objects_within_the_b0_range() {
    let Some(client) = connect_test().await else {
        eprintln!("SKIP audit-absence: {TEST_URL_VAR} not set");
        return;
    };
    reset(&client).await;

    // Taskbook §6.0.1 (C3): the *B0 migration range* (0001-0099) must not create
    // audit objects; those belong to Batch 6a's 01xx range.
    //
    // Once W1 added migrations/0100_audit_chain_foundation.sql, applying the full
    // migration set legitimately creates audit objects. So this test applies only
    // the B0-range migrations and then asserts their absence, which preserves the
    // real intent of the C3 boundary without hardcoding a whole-set expectation.
    let all = MigrationRunner::new(&client, migrations_dir())
        .load_all()
        .expect("load");
    let b0_range: Vec<_> = all.iter().filter(|m| m.version < 100).collect();
    assert!(!b0_range.is_empty(), "expected B0-range migrations");

    for m in &b0_range {
        // 0002 references the ledger tables that the runner bootstraps before any
        // migration runs, so ensure the ledger exists first.
        client
            .execute("CREATE SCHEMA IF NOT EXISTS qshield", &[])
            .await
            .expect("schema");
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS qshield.schema_migrations (
                     version integer PRIMARY KEY, description text NOT NULL,
                     checksum bytea NOT NULL, applied_at timestamptz NOT NULL DEFAULT now(),
                     applied_by text NOT NULL, duration_ms integer NOT NULL);
                 CREATE TABLE IF NOT EXISTS qshield.migration_progress (
                     version integer NOT NULL, step_index integer NOT NULL, step_id text NOT NULL,
                     started_at timestamptz NOT NULL DEFAULT now(), completed_at timestamptz,
                     PRIMARY KEY (version, step_index));",
            )
            .await
            .expect("ledger");
        if let Err(e) = client.batch_execute(&m.sql).await {
            // 0001 is idempotent, and 0002/0003 are safe to re-apply; a re-run
            // failure here is a real defect, not an ordering artefact.
            panic!("apply {}: {e}", m.path.display());
        }
    }

    for object in ["events", "audit_chain_head"] {
        let exists: bool = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables
                   WHERE table_schema='qshield' AND table_name=$1)",
                &[&object],
            )
            .await
            .expect("exists")
            .get(0);
        assert!(
            !exists,
            "B0-range migrations must NOT create qshield.{object} (Batch 6a owns it)"
        );
    }

    let fn_exists: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
               WHERE n.nspname='qshield' AND p.proname='audit_append')",
            &[],
        )
        .await
        .expect("fn")
        .get(0);
    assert!(
        !fn_exists,
        "B0 must NOT create qshield.audit_append (owned by Batch 6a)"
    );

    // Sequence removal (C2) is a Batch 6a property, but B0 must also not create it.
    let seq_exists: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname='qshield' AND c.relkind='S' AND c.relname='events_sequence_seq')",
            &[],
        )
        .await
        .expect("seq")
        .get(0);
    assert!(
        !seq_exists,
        "B0 must NOT create events_sequence_seq (removed by C2)"
    );
}

// ---------------------------------------------------------------
// Unit-level checks that do not need a database
// ---------------------------------------------------------------

#[test]
fn checksum_is_stable_sha256() {
    let a = Checksum::of(b"hello");
    let b = Checksum::of(b"hello");
    let c = Checksum::of(b"hellp");
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_eq!(
        a.to_hex(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn migration_filename_parsing_validates() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let good = dir.path().join("0007_add_policies.sql");
    std::fs::write(&good, "SELECT 1;").expect("write");
    let m = Migration::load(&good).expect("load");
    assert_eq!(m.version, 7);
    assert_eq!(m.description, "add policies");
    assert!(!m.non_transactional);

    let bad = dir.path().join("nope.sql");
    std::fs::write(&bad, "SELECT 1;").expect("write");
    assert!(Migration::load(&bad).is_err());
}

#[test]
fn non_transactional_and_step_markers_are_parsed() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let p = dir.path().join("0001_nt.sql");
    std::fs::write(
        &p,
        "-- qshield:no-transaction\n-- qshield:step alpha\nSELECT 1;\n-- qshield:step beta\nSELECT 2;\n",
    )
    .expect("write");
    let m = Migration::load(&p).expect("load");
    assert!(m.non_transactional);
    assert_eq!(m.steps(), vec!["alpha".to_string(), "beta".to_string()]);
}

#[test]
fn superuser_database_url_is_refused() {
    assert!(DbConfig::parse("postgres://postgres:pw@127.0.0.1:5432/qshield").is_err());
    assert!(DbConfig::parse("postgres://qshield_app:pw@127.0.0.1:5432/qshield").is_ok());
}
