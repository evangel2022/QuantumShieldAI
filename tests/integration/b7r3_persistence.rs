// SPDX-License-Identifier: Apache-2.0
//! Batch 7 / W3 R-3 — persistent model vault against a **real PostgreSQL database**.
//!
//! Proves: metadata persists, restart recovers it, and a lost/tampered metadata row
//! never causes an unverified blob to be accepted.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_audit_vault::vault::persistent::{EntryState, ModelRow, PersistentVault, TrustedKeys};
use qshield_audit_vault::vault::{digest_of, VaultError, MODEL_SIGNING_CONTEXT};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::{MlDsaSigningKey, MlDsaVerifyingKey};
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

async fn setup() -> Option<Client> {
    let url = test_url()?;
    let (c, conn) = url
        .parse::<tokio_postgres::Config>()
        .expect("url")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("connect");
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
    .expect("reset");
    MigrationRunner::new(&c, migrations_dir())
        .run()
        .await
        .expect("migrate");
    Some(c)
}

struct Keys {
    map: std::collections::BTreeMap<String, MlDsaVerifyingKey>,
}

impl TrustedKeys for Keys {
    fn resolve(&self, id: &str) -> Option<MlDsaVerifyingKey> {
        self.map.get(id).cloned()
    }
}

fn keyset(id: &str, vk: MlDsaVerifyingKey) -> Keys {
    let mut map = std::collections::BTreeMap::new();
    map.insert(id.to_owned(), vk);
    Keys { map }
}

fn sign(sk: &MlDsaSigningKey, data: &[u8]) -> Vec<u8> {
    sk.sign(&digest_of(data), MODEL_SIGNING_CONTEXT)
        .expect("sign")
}

async fn insert_row(c: &Client, row: &ModelRow) {
    c.execute(
        "INSERT INTO qshield.models
            (model_id, digest, size_bytes, signing_key_id, signature, storage_path)
         VALUES ($1,$2,$3,$4,$5,$6)",
        &[
            &row.model_id,
            &row.digest,
            &row.size_bytes,
            &row.signing_key_id,
            &row.signature,
            &row.storage_path,
        ],
    )
    .await
    .expect("insert");
}

async fn load_rows(c: &Client) -> Vec<ModelRow> {
    let rows = c
        .query(
            "SELECT model_id, digest, size_bytes, signing_key_id, signature,
                    storage_path, (deleted_at IS NOT NULL) AS deleted
               FROM qshield.models ORDER BY model_id",
            &[],
        )
        .await
        .expect("select");
    rows.iter()
        .map(|r| ModelRow {
            model_id: r.get(0),
            digest: r.get(1),
            size_bytes: r.get(2),
            signing_key_id: r.get(3),
            signature: r.get(4),
            storage_path: r.get(5),
            deleted: r.get(6),
            dek_wrapped: None,
            dek_version: 1,
            blob_version: 1,
        })
        .collect()
}

// ============ CRUD ============

#[tokio::test]
async fn register_persist_and_reload_from_database() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"model-weights-v1".to_vec();
    let sig = sign(&sk, &artifact);

    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let row = vault
        .register("m1", &artifact, Some(&sig), &vk, "k1", &mut rng)
        .expect("register");
    insert_row(&db, &row).await;

    // ---- simulate a process restart: new vault object, load from DB ----
    let mut restarted = PersistentVault::open(dir.path()).unwrap();
    let rows = load_rows(&db).await;
    let trusted = restarted.load(&rows, &keyset("k1", vk.clone()));

    assert_eq!(trusted, 1, "one trusted entry after restart");
    let entry = restarted.get("m1").expect("recovered");
    assert_eq!(
        entry.digest,
        digest_of(&artifact),
        "digest must survive restart"
    );
    assert_eq!(entry.size_bytes as usize, artifact.len());
    assert_eq!(entry.signing_key_id, "k1");
    assert_eq!(entry.state, EntryState::Trusted);

    // And the blob is still readable.
    let blob = restarted.read_ciphertext("m1").expect("read after restart");
    assert!(!blob.is_empty());
}

#[tokio::test]
async fn duplicate_registration_updates_rather_than_duplicating() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();

    let a1 = b"version-one".to_vec();
    let s1 = sign(&sk, &a1);
    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let r1 = vault
        .register("m1", &a1, Some(&s1), &vk, "k1", &mut rng)
        .unwrap();
    insert_row(&db, &r1).await;

    let a2 = b"version-two".to_vec();
    let s2 = sign(&sk, &a2);
    let r2 = vault
        .register("m1", &a2, Some(&s2), &vk, "k1", &mut rng)
        .unwrap();
    db.execute(
        "UPDATE qshield.models SET digest=$2, size_bytes=$3, signature=$4 WHERE model_id=$1",
        &[&r2.model_id, &r2.digest, &r2.size_bytes, &r2.signature],
    )
    .await
    .expect("update");

    let count: i64 = db
        .query_one("SELECT count(*) FROM qshield.models", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1, "re-registration must not duplicate the row");

    let rows = load_rows(&db).await;
    let mut re = PersistentVault::open(dir.path()).unwrap();
    let _ = re.load(&rows, &keyset("k1", vk.clone()));
    assert_eq!(
        re.get("m1").unwrap().digest,
        digest_of(&a2),
        "digest must update"
    );
}

#[tokio::test]
async fn deletion_is_a_tombstone_and_hides_the_model() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let art = b"to-be-deleted".to_vec();
    let sig = sign(&sk, &art);

    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let row = vault
        .register("m1", &art, Some(&sig), &vk, "k1", &mut rng)
        .unwrap();
    insert_row(&db, &row).await;

    vault.tombstone("m1").expect("tombstone");
    db.execute(
        "UPDATE qshield.models SET deleted_at = now() WHERE model_id='m1'",
        &[],
    )
    .await
    .expect("mark deleted");

    let rows = load_rows(&db).await;
    let mut re = PersistentVault::open(dir.path()).unwrap();
    let _ = re.load(&rows, &keyset("k1", vk.clone()));

    assert_eq!(re.get("m1").unwrap_err(), VaultError::UnknownModel);
    assert_eq!(
        re.read_ciphertext("m1").unwrap_err(),
        VaultError::UnknownModel
    );
}

// ============ restart safety: lost / tampered metadata ============

#[tokio::test]
async fn lost_metadata_row_refuses_blob_rather_than_accepting_it() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let art = b"important-model".to_vec();
    let sig = sign(&sk, &art);

    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let row = vault
        .register("m1", &art, Some(&sig), &vk, "k1", &mut rng)
        .unwrap();
    insert_row(&db, &row).await;

    // Simulate metadata loss: the row disappears but the blob remains on disk.
    db.execute("DELETE FROM qshield.models WHERE model_id='m1'", &[])
        .await
        .expect("delete metadata");

    let rows = load_rows(&db).await;
    assert!(rows.is_empty());
    let mut re = PersistentVault::open(dir.path()).unwrap();
    let _ = re.load(&rows, &keyset("k1", vk.clone()));

    // The blob file still exists...
    assert!(dir.path().join("m1.qsv").exists());
    // ...but it must NOT be readable: no silently-accepted unverified blob.
    assert_eq!(
        re.read_ciphertext("m1").unwrap_err(),
        VaultError::UnknownModel
    );
}

#[tokio::test]
async fn tampered_signature_in_metadata_is_untrusted_after_restart() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let art = b"model-x".to_vec();
    let sig = sign(&sk, &art);

    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let row = vault
        .register("m1", &art, Some(&sig), &vk, "k1", &mut rng)
        .unwrap();
    insert_row(&db, &row).await;

    // Tamper the stored signature.
    db.execute(
        "UPDATE qshield.models SET signature = overlay(signature placing '\\xff'::bytea from 1 for 1) WHERE model_id='m1'",
        &[],
    )
    .await
    .expect("tamper");

    let rows = load_rows(&db).await;
    let mut re = PersistentVault::open(dir.path()).unwrap();
    let trusted = re.load(&rows, &keyset("k1", vk.clone()));
    assert_eq!(trusted, 0, "tampered signature must not be trusted");
    assert!(matches!(
        re.get("m1").unwrap().state,
        EntryState::Untrusted { .. }
    ));
    assert_eq!(
        re.read_ciphertext("m1").unwrap_err(),
        VaultError::InvalidSignature
    );
}

#[tokio::test]
async fn untrusted_signing_key_is_refused_after_restart() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let art = b"model-y".to_vec();
    let sig = sign(&sk, &art);

    let mut vault = PersistentVault::open(dir.path()).unwrap();
    let row = vault
        .register("m1", &art, Some(&sig), &vk, "k1", &mut rng)
        .unwrap();
    insert_row(&db, &row).await;

    // Restart trusting NO keys.
    let rows = load_rows(&db).await;
    let empty = Keys {
        map: std::collections::BTreeMap::new(),
    };
    let mut re = PersistentVault::open(dir.path()).unwrap();
    let _ = re.load(&rows, &empty);
    assert_eq!(
        re.read_ciphertext("m1").unwrap_err(),
        VaultError::InvalidSignature
    );
}

// ============ schema guarantees ============

#[tokio::test]
async fn models_table_stores_no_key_material_and_has_no_key_column() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let cols: Vec<String> = db
        .query(
            "SELECT column_name::text FROM information_schema.columns
              WHERE table_schema='qshield' AND table_name='models'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    for forbidden in ["key", "aes_key", "encryption_key", "kek", "dek", "secret"] {
        assert!(
            !cols.iter().any(|c| c == forbidden),
            "models must not have a {forbidden} column; has {cols:?}"
        );
    }
    assert!(cols.iter().any(|c| c == "digest"));
    assert!(cols.iter().any(|c| c == "signature"));
}

#[tokio::test]
async fn app_role_cannot_delete_model_rows() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let del: bool = db
        .query_one(
            "SELECT has_table_privilege('qshield_app','qshield.models','DELETE')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!del, "qshield_app must not be able to DELETE models");

    let pub_select: bool = db
        .query_one(
            "SELECT has_table_privilege('public','qshield.models','SELECT')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!pub_select, "PUBLIC must not read models");
}

#[tokio::test]
async fn malformed_digest_row_is_untrusted_not_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = OsCryptoRng::new();
    let (_sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();

    let bad = ModelRow {
        model_id: "bad".into(),
        digest: vec![1u8; 7], // wrong length
        size_bytes: 10,
        signing_key_id: "k1".into(),
        signature: vec![0u8; 3309],
        storage_path: "bad.qsv".into(),
        deleted: false,
        dek_wrapped: None,
        dek_version: 1,
        blob_version: 1,
    };
    let mut v = PersistentVault::open(dir.path()).unwrap();
    let _ = v.load(&[bad], &keyset("k1", vk));
    assert!(matches!(
        v.get("bad").unwrap().state,
        EntryState::Untrusted { .. }
    ));
}
