// SPDX-License-Identifier: Apache-2.0
//! Alpha RC Fix 005 Lane A — audit signing key persistence against **real PostgreSQL**.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_audit_vault::audit::keyrepo::KeyRepository;
use qshield_audit_vault::audit::keystore::{derive_key_id, AuditKey};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::kek::KekStore;
use qshield_persistence::MigrationRunner;
use tokio_postgres::Client;

fn test_url() -> Option<String> {
    std::env::var("QSHIELD_TEST_DATABASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn migrations_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("migrations")
}

async fn setup() -> Option<Client> {
    let url = test_url()?;
    let (c, conn) = url
        .parse::<tokio_postgres::Config>()
        .unwrap()
        .connect(tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    c.batch_execute(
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
    .unwrap();
    MigrationRunner::new(&c, migrations_dir())
        .run()
        .await
        .unwrap();
    Some(c)
}

fn kek_at(dir: &std::path::Path) -> KekStore {
    let p = dir.join("kek");
    let mut rng = OsCryptoRng::new();
    KekStore::generate_key_file(&p, "kek-audit-test", &mut rng).unwrap();
    KekStore::load_from_file(&p).unwrap()
}

const NOW: i64 = 1_700_000_000_000;

async fn reset_keys(c: &Client) {
    c.batch_execute("TRUNCATE qshield.audit_signing_keys CASCADE")
        .await
        .unwrap();
}

// ======================= first init + restart =======================

#[tokio::test]
async fn first_init_creates_key_and_second_start_reuses_it() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;

    // --- boot 1: create ---
    let k1 = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .expect("first init");
    let id1 = k1.key_id().to_owned();

    // --- boot 2: same process restart ---
    let k2 = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW + 1000)
        .await
        .expect("second init");
    assert_eq!(id1, k2.key_id(), "restart must reuse the SAME key id");

    // exactly one key row, active
    let rows = KeyRepository::all_rows(&c).await.unwrap();
    assert_eq!(rows.len(), 1, "only one key row after two boots");
    assert_eq!(
        rows[0].state,
        qshield_audit_vault::audit::keystore::KeyState::Active
    );

    // the id in the DB binds to the stored public key
    assert!(
        rows[0].id_binds_public_key(),
        "key_id must bind to public key"
    );
    assert_eq!(rows[0].key_id, derive_key_id(&rows[0].verifying().unwrap()));
}

#[tokio::test]
async fn public_key_and_key_id_mutually_verify() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;
    KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();

    let rows = KeyRepository::all_rows(&c).await.unwrap();
    let r = &rows[0];
    assert_eq!(r.algorithm, "ml-dsa-65");
    assert_eq!(r.public_key.len(), 1952);
    assert_eq!(r.key_id.len(), 64);
    // Deriving again from the stored public key reproduces the stored id.
    assert_eq!(derive_key_id(&r.verifying().unwrap()), r.key_id);
}

#[tokio::test]
async fn no_plaintext_seed_column_and_no_delete_privilege() {
    let Some(c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let cols: Vec<String> = c
        .query(
            "SELECT column_name::text FROM information_schema.columns
              WHERE table_schema='qshield' AND table_name='audit_signing_keys'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(cols.iter().any(|c| c == "wrapped_seed"));
    for forbidden in [
        "private_key",
        "seed",
        "signing_key",
        "plaintext_seed",
        "kek",
    ] {
        assert!(
            !cols.iter().any(|c| c == forbidden),
            "found {forbidden}: {cols:?}"
        );
    }
    let del: bool = c
        .query_one(
            "SELECT has_table_privilege('qshield_app','qshield.audit_signing_keys','DELETE')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!del, "app must not delete key material");
}

// ======================= concurrency =======================

#[tokio::test]
async fn concurrent_initialisation_yields_exactly_one_key() {
    let Some(c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    reset_keys(&c).await;
    let dir = tempfile::tempdir().unwrap();
    let _kek = kek_at(dir.path());
    let kek_path = dir.path().join("kek");

    let url = test_url().unwrap();
    let mut handles = Vec::new();
    for _ in 0..6 {
        let u = url.clone();
        let kp = kek_path.clone();
        handles.push(tokio::spawn(async move {
            let (mut cl, conn) = u
                .parse::<tokio_postgres::Config>()
                .unwrap()
                .connect(tokio_postgres::NoTls)
                .await
                .unwrap();
            let h = tokio::spawn(async move {
                let _ = conn.await;
            });
            let k = KekStore::load_from_file(&kp).unwrap();
            let mut rng = OsCryptoRng::new();
            let r = KeyRepository::load_or_init(&mut cl, &k, &mut rng, NOW).await;
            drop(cl);
            let _ = h.await;
            r.map(|k| k.key_id().to_owned())
        }));
    }

    let mut ids = Vec::new();
    for h in handles {
        if let Ok(id) = h.await.unwrap() {
            ids.push(id);
        }
    }
    assert!(!ids.is_empty(), "at least one init must succeed");
    let first = ids[0].clone();
    assert!(
        ids.iter().all(|i| *i == first),
        "all concurrent boots must converge on ONE key: {ids:?}"
    );

    let n: i64 = c
        .query_one("SELECT count(*) FROM qshield.audit_signing_keys", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 1, "exactly one key row may exist");
}

#[tokio::test]
async fn database_rejects_a_second_active_key() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;
    let k = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();

    // Try to insert a second active row directly: the partial unique index must stop it.
    let other = AuditKey::generate(&kek, &mut rng).unwrap();
    let r = c
        .execute(
            "INSERT INTO qshield.audit_signing_keys
                (key_id, algorithm, public_key, envelope_version, kek_id, kek_version, wrapped_seed, state)
             VALUES ($1,'ml-dsa-65',$2,1,$3,$4,$5,'active')",
            &[
                &other.key_id().to_owned(),
                &other.public_key_bytes().to_vec(),
                &other.kek_id().to_owned(),
                &i32::try_from(other.kek_version()).unwrap(),
                &other.wrapped_seed().to_vec(),
            ],
        )
        .await;
    assert!(r.is_err(), "a second active key must be rejected by the DB");
    assert_ne!(k.key_id(), other.key_id());
}

// ======================= fail-closed =======================

#[tokio::test]
async fn wrong_kek_does_not_regenerate_the_key() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;

    let good = kek_at(d1.path());
    let original = KeyRepository::load_or_init(&mut c, &good, &mut rng, NOW)
        .await
        .unwrap();
    let original_id = original.key_id().to_owned();

    // Different KEK: must fail closed, not mint a replacement.
    let bad = kek_at(d2.path());
    let r = KeyRepository::load_or_init(&mut c, &bad, &mut rng, NOW + 1).await;
    assert!(r.is_err(), "wrong KEK must fail closed");

    // Key set unchanged.
    let rows = KeyRepository::all_rows(&c).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key_id, original_id, "key must not be replaced");

    // Good KEK still works afterwards.
    let again = KeyRepository::load_or_init(&mut c, &good, &mut rng, NOW + 2)
        .await
        .unwrap();
    assert_eq!(again.key_id(), original_id);
}

#[tokio::test]
async fn corrupted_envelope_fails_closed() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;
    let k = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();

    c.execute(
        "UPDATE qshield.audit_signing_keys
            SET wrapped_seed = set_byte(wrapped_seed, 40, 255)
          WHERE key_id = $1",
        &[&k.key_id()],
    )
    .await
    .unwrap();

    let r = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW + 1).await;
    assert!(
        r.is_err(),
        "corrupted envelope must fail closed, not regenerate"
    );
}

#[tokio::test]
async fn history_referencing_a_missing_key_blocks_regeneration() {
    let Some(c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    reset_keys(&c).await;

    // Simulate: signed events exist whose key is NOT in the key table.
    c.batch_execute(
        "INSERT INTO qshield.audit_chain_head (chain_id, last_sequence, last_hash)
           VALUES ('main', 1, decode(repeat('11',32),'hex'))
         ON CONFLICT (chain_id) DO UPDATE SET last_sequence=1,
             last_hash=decode(repeat('11',32),'hex');
         INSERT INTO qshield.events
            (sequence, event_id, event_type, actor, occurred_at, prev_hash, event_hash,
             signature, signing_key_id, signature_state, idempotency_key, request_digest, payload)
         VALUES
            (1, gen_random_uuid(), 'test.event', 'test', now(),
             decode(repeat('00',32),'hex'), decode(repeat('22',32),'hex'),
             decode(repeat('33',3309),'hex'), 'ghost-key-absent', 'signed',
             'idem-orphan-1', decode(repeat('44',32),'hex'), jsonb_build_object())",
    )
    .await
    .unwrap();

    let orphans = KeyRepository::orphaned_signed_events(&c).await.unwrap();
    assert_eq!(orphans, 1, "the orphaned signed event must be detected");

    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    let mut c2 = c;
    let r = KeyRepository::load_or_init(&mut c2, &kek, &mut rng, NOW).await;
    assert!(
        r.is_err(),
        "must refuse to generate a key over unverifiable history"
    );
    let msg = r.unwrap_err();
    assert!(
        msg.contains("audit_signing_unavailable") || msg.contains("refusing"),
        "diagnostic must name the failure: {msg}"
    );
}

// ======================= rotation =======================

#[tokio::test]
async fn rotation_preserves_old_key_and_history() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;

    let old = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();
    let old_id = old.key_id().to_owned();

    // Append one event signed by the OLD key so we can verify it after rotation.
    c.batch_execute(&format!(
        "INSERT INTO qshield.audit_chain_head (chain_id, last_sequence, last_hash)
           VALUES ('main', 1, decode(repeat('11',32),'hex'))
         ON CONFLICT (chain_id) DO UPDATE SET last_sequence=1,
             last_hash=decode(repeat('11',32),'hex');
         INSERT INTO qshield.events
            (sequence, event_id, event_type, actor, occurred_at, prev_hash, event_hash,
             signature, signing_key_id, signature_state, idempotency_key, request_digest, payload)
         VALUES
            (1, gen_random_uuid(), 'pre.rotate', 'test', now(),
             decode(repeat('00',32),'hex'), decode(repeat('22',32),'hex'),
             decode(repeat('33',3309),'hex'), '{old_id}', 'signed',
             'idem-pre-rotate', decode(repeat('44',32),'hex'), jsonb_build_object())"
    ))
    .await
    .unwrap();

    let new = KeyRepository::rotate(&mut c, &kek, &mut rng, NOW + 5000)
        .await
        .expect("rotate");
    assert_ne!(new.key_id(), old_id, "rotation must mint a new key id");

    let rows = KeyRepository::all_rows(&c).await.unwrap();
    assert_eq!(rows.len(), 2, "old key must be RETAINED, not deleted");

    let active: Vec<_> = rows
        .iter()
        .filter(|r| r.state == qshield_audit_vault::audit::keystore::KeyState::Active)
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].key_id, new.key_id());

    let retired: Vec<_> = rows
        .iter()
        .filter(|r| r.state == qshield_audit_vault::audit::keystore::KeyState::Retired)
        .collect();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].key_id, old_id, "old key retired, still present");

    // Historical event still references the OLD id.
    let n = KeyRepository::events_using(&c, &old_id).await.unwrap();
    assert_eq!(n, 1, "history must still reference the old key id");

    // The retired key's envelope is still openable (verification material intact).
    let unsealed = AuditKey::unseal(
        &retired[0].key_id,
        &retired[0].public_key,
        &retired[0].wrapped_seed,
        &retired[0].kek_id,
        u32::try_from(retired[0].kek_version).unwrap(),
        &kek,
    );
    assert!(
        unsealed.is_ok(),
        "retired key must remain usable for verification"
    );
}

#[tokio::test]
async fn rotation_requires_an_active_key() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;
    let r = KeyRepository::rotate(&mut c, &kek, &mut rng, NOW).await;
    assert!(r.is_err(), "rotation without an active key must fail");
}

#[tokio::test]
async fn key_material_cannot_be_deleted() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;
    KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();

    let r = c
        .batch_execute("DELETE FROM qshield.audit_signing_keys")
        .await;
    assert!(
        r.is_err(),
        "deleting key material must be blocked by the trigger"
    );
}

#[tokio::test]
async fn restart_after_rotation_loads_the_new_active_key() {
    let Some(mut c) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let kek = kek_at(dir.path());
    let mut rng = OsCryptoRng::new();
    reset_keys(&c).await;

    let _old = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW)
        .await
        .unwrap();
    let new = KeyRepository::rotate(&mut c, &kek, &mut rng, NOW + 1000)
        .await
        .unwrap();

    // Next boot must pick up the NEW active key, not the retired one.
    let booted = KeyRepository::load_or_init(&mut c, &kek, &mut rng, NOW + 2000)
        .await
        .unwrap();
    assert_eq!(booted.key_id(), new.key_id());
}
