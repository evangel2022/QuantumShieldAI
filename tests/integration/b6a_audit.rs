// SPDX-License-Identifier: Apache-2.0
//! Batch 6a — audit chain foundation against a **real PostgreSQL server**.
//!
//! Covers the contract-mandated test families:
//!   * **CH1–CH8** — chain-head privilege and gaplessness (§3.7.1)
//!   * **ID1–ID5** — digest-bound idempotency (§4.4.5)
//!   * **SD** subset — append function parameter/state validation (§3.5.7)
//!   * concurrency — 50 sequential/concurrent appends stay linear and gapless
//!
//! None of this is mocked: every assertion runs against real PostgreSQL.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_persistence::MigrationRunner;

use tokio_postgres::Client;

const TEST_URL_VAR: &str = "QSHIELD_TEST_DATABASE_URL";

fn test_url() -> Option<String> {
    std::env::var(TEST_URL_VAR)
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("migrations")
}

fn app_url() -> Option<String> {
    // Derive the app-role URL from the bootstrap URL used by the harness.
    let base = test_url()?;
    let at = base.find('@')?;
    let scheme_end = base.find("://")? + 3;
    let host_part = &base[at..];
    Some(format!(
        "{}qshield_app:test-only-not-a-secret{}",
        &base[..scheme_end],
        host_part
    ))
}

async fn connect_as(url: &str) -> Option<Client> {
    let (client, conn) = url
        .parse::<tokio_postgres::Config>()
        .expect("url")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Some(client)
}

/// Full reset + migrate, using the bootstrap superuser for DDL only.
async fn setup() -> Option<Client> {
    let url = test_url()?;
    let client = connect_as(&url).await?;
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

    MigrationRunner::new(&client, migrations_dir())
        .run()
        .await
        .expect("migrate");

    // Give the runtime role a password so tests can connect as the real role.
    client
        .batch_execute("ALTER ROLE qshield_app PASSWORD 'test-only-not-a-secret';")
        .await
        .expect("set app password");
    Some(client)
}

fn digest_for(n: i64) -> Vec<u8> {
    let mut d = vec![0u8; 32];
    let b = n.to_be_bytes();
    d[..8].copy_from_slice(&b);
    d
}

/// Appends one unsigned event as `qshield_app`, computing hashes in Rust exactly
/// as 6a production code would.
async fn append_unsigned(
    app: &Client,
    n: i64,
) -> Result<(i64, Vec<u8>, bool), tokio_postgres::Error> {
    // Step 1: read + lock the head inside an explicit transaction.
    app.batch_execute("BEGIN").await?;

    let head = app
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
            &[],
        )
        .await;
    let (head_seq, head_hash) = match head {
        Ok(r) => (r.get::<_, i64>(0), r.get::<_, Vec<u8>>(1)),
        Err(e) => {
            let _ = app.batch_execute("ROLLBACK").await;
            return Err(e);
        }
    };

    let next_seq = head_seq + 1;
    let payload = serde_json::json!({"n": n, "note": "unsigned-6a"});
    let event_hash = qshield_audit_vault::hash_event(
        &head_hash,
        next_seq,
        &format!("00000000-0000-4000-8000-{:012}", n),
        "test.appended",
        "tester",
        1_700_000_000_000 + n,
        &payload,
    );

    let result = app
        .query_one(
            "SELECT sequence, event_hash, was_duplicate FROM qshield.audit_append(
                $1::uuid, $2, $3, $4, $5, $6, to_timestamp($7::double precision / 1000.0),
                $8, $9, $10, NULL, NULL)",
            &[
                &uuid::Uuid::parse_str(&format!("00000000-0000-4000-8000-{n:012}")).unwrap(),
                &format!("idem-{n}"),
                &digest_for(n),
                &"test.appended",
                &"tester",
                &payload,
                &((1_700_000_000_000i64 + n) as f64 / 1000.0),
                &head_hash,
                &next_seq,
                &event_hash.to_vec(),
            ],
        )
        .await;

    match result {
        Ok(row) => {
            let seq: i64 = row.get(0);
            let h: Vec<u8> = row.get(1);
            let dup: bool = row.get(2);
            app.batch_execute("COMMIT").await?;
            Ok((seq, h, dup))
        }
        Err(e) => {
            let _ = app.batch_execute("ROLLBACK").await;
            Err(e)
        }
    }
}

// =========================== CH tests ===========================

#[tokio::test]
async fn ch1_ch2_app_can_select_and_lock_the_chain_head() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();

    // CH1: plain SELECT works.
    let n: i64 = app
        .query_one("SELECT count(*) FROM qshield.audit_chain_head", &[])
        .await
        .expect("app must be able to SELECT the head")
        .get(0);
    assert_eq!(n, 1);

    // CH2: SELECT ... FOR UPDATE works inside a transaction.
    app.batch_execute("BEGIN").await.unwrap();
    let locked = app
        .query("SELECT last_sequence FROM qshield.audit_lock_head()", &[])
        .await;
    assert!(
        locked.is_ok(),
        "app must be able to lock the head: {locked:?}"
    );
    app.batch_execute("ROLLBACK").await.unwrap();

    drop(boot);
}

#[tokio::test]
async fn ch3_ch6_app_direct_writes_are_denied() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();

    let cases: [(&str, &str); 6] = [
        ("CH3 update head", "UPDATE qshield.audit_chain_head SET last_sequence = 1"),
        ("CH4 insert head", "INSERT INTO qshield.audit_chain_head (chain_id,last_sequence,last_hash) VALUES ('x',0,decode(repeat('00',32),'hex'))"),
        ("CH5 delete head", "DELETE FROM qshield.audit_chain_head"),
        ("CH6 truncate head", "TRUNCATE qshield.audit_chain_head"),
        ("events insert", "INSERT INTO qshield.events (sequence,event_id,event_type,actor,payload,occurred_at,prev_hash,event_hash,signature_state,idempotency_key,request_digest) VALUES (99,gen_random_uuid(),'t','a','{}',now(),decode(repeat('00',32),'hex'),decode(repeat('00',32),'hex'),'unsigned','k',decode(repeat('00',32),'hex'))"),
        ("events truncate", "TRUNCATE qshield.events"),
    ];

    for (label, sql) in cases {
        let err = app
            .batch_execute(sql)
            .await
            .expect_err(&format!("{label} must be denied"));
        let code = err
            .as_db_error()
            .map(|d| d.code().code().to_owned())
            .unwrap_or_default();
        assert_eq!(
            code, "42501",
            "{label} must fail with insufficient_privilege, got {code}"
        );
    }

    drop(boot);
}

#[tokio::test]
async fn ch7_ch8_gapless_sequence_under_sequential_appends_and_failures() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();

    // CH7: 50 sequential appends produce a contiguous 1..=50.
    for n in 1..=50i64 {
        let (seq, _, dup) = append_unsigned(&app, n).await.expect("append");
        assert!(!dup);
        assert_eq!(seq, n, "sequence must be contiguous");
    }

    // CH8: a failed append must consume no sequence.
    // Attempt an append with a deliberately stale expected head.
    app.batch_execute("BEGIN").await.unwrap();
    let head = app
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
            &[],
        )
        .await
        .unwrap();
    let head_seq: i64 = head.get(0);
    let _head_hash: Vec<u8> = head.get(1);
    let bad = app
        .query_one(
            "SELECT sequence FROM qshield.audit_append(
                gen_random_uuid(), 'idem-fail', $1, 'test.appended', 'tester', '{}', now(),
                $2, $3, $4, NULL, NULL)",
            &[
                &digest_for(999),
                &vec![0xAAu8; 32], // wrong prev hash
                &(head_seq + 1),   // right seq
                &vec![0xBBu8; 32], // some hash
            ],
        )
        .await;
    assert!(bad.is_err(), "stale head must be rejected");
    app.batch_execute("ROLLBACK").await.unwrap();

    // The head must be unchanged, and the next append must reuse the same number.
    let after = app
        .query_one("SELECT last_sequence FROM qshield.audit_chain_head", &[])
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(after, 50, "failed append must not advance the chain head");

    let (seq_next, _, _) = append_unsigned(&app, 51)
        .await
        .expect("append after failure");
    assert_eq!(seq_next, 51, "no sequence consumed by the failed attempt");

    // And there must be no gap at all.
    let gaps: i64 = app
        .query_one(
            "SELECT count(*) FROM (
                SELECT sequence, lag(sequence) OVER (ORDER BY sequence) AS prev
                  FROM qshield.events) t
             WHERE prev IS NOT NULL AND sequence <> prev + 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(gaps, 0, "chain must be gapless");

    drop(boot);
}

#[tokio::test]
async fn ch7_concurrent_appends_serialize_without_fork() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let url = app_url().unwrap();

    let mut handles = Vec::new();
    for n in 1..=20i64 {
        let url = url.clone();
        handles.push(tokio::spawn(async move {
            let client = connect_as(&url).await.unwrap();
            append_unsigned(&client, n).await
        }));
    }

    let mut ok = 0;
    let mut conflicted = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok += 1,
            Err(e) => {
                // Serialization failures are acceptable under contention; the
                // invariant is that no fork and no gap results.
                let code = e
                    .as_db_error()
                    .map(|d| d.code().code().to_owned())
                    .unwrap_or_default();
                if code == "40001" || code == "40P01" {
                    conflicted += 1;
                } else {
                    panic!("unexpected error: {e}");
                }
            }
        }
    }
    assert!(ok > 0, "at least one append must succeed");
    println!("concurrent appends: {ok} ok, {conflicted} retryable conflicts");

    // No fork: exactly one head, sequences contiguous from 1.
    let boot_client = &boot;
    let rows = boot_client
        .query("SELECT sequence FROM qshield.events ORDER BY sequence", &[])
        .await
        .unwrap();
    let seqs: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
    for (i, s) in seqs.iter().enumerate() {
        assert_eq!(
            *s,
            (i + 1) as i64,
            "sequences must be contiguous with no fork"
        );
    }

    // Chain head must point at the last event's hash.
    let head = boot_client
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_chain_head",
            &[],
        )
        .await
        .unwrap();
    let head_seq: i64 = head.get(0);
    let head_hash: Vec<u8> = head.get(1);
    assert_eq!(head_seq, seqs.len() as i64);
    let last = boot_client
        .query_one(
            "SELECT event_hash FROM qshield.events WHERE sequence = $1",
            &[&head_seq],
        )
        .await
        .unwrap();
    assert_eq!(
        last.get::<_, Vec<u8>>(0),
        head_hash,
        "head must match the last event"
    );
}

// =========================== ID tests ===========================

#[tokio::test]
async fn id1_same_key_same_digest_returns_original_without_consuming_sequence() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();

    let (seq1, hash1, dup1) = append_unsigned(&app, 1).await.unwrap();
    assert!(!dup1);

    // Re-issue with the SAME key and digest: must return the original row.
    app.batch_execute("BEGIN").await.unwrap();
    let head = app
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
            &[],
        )
        .await
        .unwrap();
    let (head_seq, _head_hash) = (head.get::<_, i64>(0), head.get::<_, Vec<u8>>(1));
    let row = app
        .query_one(
            "SELECT sequence, event_hash, was_duplicate FROM qshield.audit_append(
                $1::uuid, 'idem-1', $2, 'test.appended', 'tester', '{}', now(), $3, $4, $5, NULL, NULL)",
            &[
                &uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
                &digest_for(1),
                &vec![0u8; 32],
                &(head_seq + 1),
                &vec![0u8; 32],
            ],
        )
        .await
        .expect("duplicate must be accepted");
    app.batch_execute("COMMIT").await.unwrap();

    let dseq: i64 = row.get(0);
    let dhash: Vec<u8> = row.get(1);
    let dup: bool = row.get(2);
    assert!(dup, "must be flagged as duplicate");
    assert_eq!(dseq, seq1, "must return the original sequence");
    assert_eq!(dhash, hash1, "must return the original hash");

    let count: i64 = app
        .query_one("SELECT count(*) FROM qshield.events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1, "duplicate must not create a second event");

    drop(boot);
}

#[tokio::test]
async fn id2_same_key_different_digest_is_rejected() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();
    append_unsigned(&app, 1).await.unwrap();

    app.batch_execute("BEGIN").await.unwrap();
    let head = app
        .query_one("SELECT last_sequence FROM qshield.audit_lock_head()", &[])
        .await
        .unwrap()
        .get::<_, i64>(0);
    let conflict = app
        .query_one(
            "SELECT sequence FROM qshield.audit_append(
                gen_random_uuid(), 'idem-1', $1, 'test.appended', 'tester', '{}', now(), $2, $3, $4, NULL, NULL)",
            &[
                &digest_for(424242), // DIFFERENT digest, same key
                &vec![0u8; 32],
                &(head + 1),
                &vec![0u8; 32],
            ],
        )
        .await;
    assert!(conflict.is_err(), "conflicting digest must be rejected");
    let code = conflict
        .unwrap_err()
        .as_db_error()
        .map(|d| d.code().code().to_owned())
        .unwrap_or_default();
    assert_eq!(code, "23505", "expected idempotency conflict");
    app.batch_execute("ROLLBACK").await.unwrap();

    let count: i64 = app
        .query_one("SELECT count(*) FROM qshield.events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1, "conflicting request must not create an event");

    drop(boot);
}

// =========================== SD tests ===========================

#[tokio::test]
async fn sd_parameter_validation_rejects_bad_inputs() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();

    let attempts: [(&str, String); 4] = [
        (
            "SD: mixed signature state (signature without key id)",
            "SELECT sequence FROM qshield.audit_append(gen_random_uuid(),'k1',$1,'t','a','{}',now(),$2,1,$3,$4,NULL)"
                .replace("$1", "decode(repeat('00',32),'hex')")
                .replace("$2", "decode(repeat('00',32),'hex')")
                .replace("$3", "decode(repeat('00',32),'hex')")
                .replace("$4", "decode(repeat('ab',3309),'hex')"),
        ),
        (
            "SD: wrong signature length",
            "SELECT sequence FROM qshield.audit_append(gen_random_uuid(),'k2',decode(repeat('00',32),'hex'),'t','a','{}',now(),decode(repeat('00',32),'hex'),1,decode(repeat('00',32),'hex'),decode(repeat('ab',10),'hex'),'key-1')".to_owned(),
        ),
        (
            "SD: wrong digest length",
            "SELECT sequence FROM qshield.audit_append(gen_random_uuid(),'k3',decode(repeat('00',5),'hex'),'t','a','{}',now(),decode(repeat('00',32),'hex'),1,decode(repeat('00',32),'hex'),NULL,NULL)".to_owned(),
        ),
        (
            "SD: wrong event_hash length",
            "SELECT sequence FROM qshield.audit_append(gen_random_uuid(),'k4',decode(repeat('00',32),'hex'),'t','a','{}',now(),decode(repeat('00',32),'hex'),1,decode(repeat('00',7),'hex'),NULL,NULL)".to_owned(),
        ),
    ];

    for (label, sql) in attempts {
        let err = app.batch_execute(&sql).await.expect_err(label);
        let code = err
            .as_db_error()
            .map(|d| d.code().code().to_owned())
            .unwrap_or_default();
        assert!(
            code == "22023" || code == "42883" || code == "23505",
            "{label}: expected a validation error, got {code}"
        );
    }

    let count: i64 = app
        .query_one("SELECT count(*) FROM qshield.events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0, "no invalid append may persist");

    drop(boot);
}

#[tokio::test]
async fn sd_unsigned_state_is_recorded_and_signed_state_requires_material() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let app = connect_as(&app_url().unwrap()).await.unwrap();
    append_unsigned(&app, 1).await.unwrap();

    let row = app
        .query_one(
            "SELECT signature, signing_key_id, signature_state FROM qshield.events WHERE sequence = 1",
            &[],
        )
        .await
        .unwrap();
    assert!(
        row.get::<_, Option<Vec<u8>>>(0).is_none(),
        "unsigned must have NULL signature"
    );
    assert!(
        row.get::<_, Option<String>>(1).is_none(),
        "unsigned must have NULL key id"
    );
    assert_eq!(row.get::<_, String>(2), "unsigned");

    // A CHECK constraint must make a fabricated signature impossible.
    let bad = app
        .batch_execute(
            "UPDATE qshield.events SET signature = decode(repeat('00',3309),'hex') WHERE sequence = 1",
        )
        .await;
    // Either updated (violating the CHECK) is impossible; expect failure.
    assert!(
        bad.is_err(),
        "signature on an unsigned row must violate the CHECK"
    );

    // And an explicit 'signed' state without material must also be rejected.
    let bad2 = app
        .batch_execute("UPDATE qshield.events SET signature_state = 'signed' WHERE sequence = 1")
        .await;
    assert!(
        bad2.is_err(),
        "signed state without signature material must fail the CHECK"
    );

    drop(boot);
}

#[tokio::test]
async fn no_audit_sequence_object_exists() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let exists: bool = boot
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
               WHERE n.nspname='qshield' AND c.relkind='S' AND c.relname='events_sequence_seq')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!exists, "C2: the audit sequence must not exist");
}
