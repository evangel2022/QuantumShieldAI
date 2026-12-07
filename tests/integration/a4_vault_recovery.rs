// SPDX-License-Identifier: Apache-2.0
//! Alpha Closure A-4 — Vault DEK recovery across restart, against **real PostgreSQL**.
//!
//! Proves the central A-4 requirement: a model encrypted in one process is readable
//! by a *new* process that reloads the KEK from the host file and the wrapped DEK
//! from the database.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_audit_vault::vault::persistent::ModelRow;
use qshield_audit_vault::vault::recoverable::RecoverableVault;
use qshield_audit_vault::vault::{digest_of, VaultError, MODEL_SIGNING_CONTEXT};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::MlDsaSigningKey;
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

async fn insert_row(c: &Client, r: &ModelRow) {
    c.execute(
        "INSERT INTO qshield.models
            (model_id, digest, size_bytes, signing_key_id, signature, storage_path,
             dek_wrapped, dek_version, blob_version)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (model_id) DO UPDATE SET
             digest=EXCLUDED.digest, size_bytes=EXCLUDED.size_bytes,
             signature=EXCLUDED.signature, storage_path=EXCLUDED.storage_path,
             dek_wrapped=EXCLUDED.dek_wrapped, dek_version=EXCLUDED.dek_version,
             blob_version=EXCLUDED.blob_version",
        &[
            &r.model_id,
            &r.digest,
            &r.size_bytes,
            &r.signing_key_id,
            &r.signature,
            &r.storage_path,
            &r.dek_wrapped,
            &r.dek_version,
            &r.blob_version,
        ],
    )
    .await
    .expect("insert model");
}

async fn load_rows(c: &Client) -> Vec<ModelRow> {
    let rows = c
        .query(
            "SELECT model_id, digest, size_bytes, signing_key_id, signature,
                    storage_path, (deleted_at IS NOT NULL), dek_wrapped,
                    dek_version, blob_version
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
            dek_wrapped: r.get(7),
            dek_version: r.get(8),
            blob_version: r.get(9),
        })
        .collect()
}

fn keyfile(dir: &std::path::Path, id: &str) -> PathBuf {
    let p = dir.join("kek");
    let mut rng = OsCryptoRng::new();
    KekStore::generate_key_file(&p, id, &mut rng).unwrap();
    p
}

// ===================== the central restart test =====================

#[tokio::test]
async fn model_readable_after_process_restart() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: QSHIELD_TEST_DATABASE_URL not set");
        return;
    };
    let keydir = tempfile::tempdir().unwrap();
    let vaultdir = tempfile::tempdir().unwrap();
    let kf = keyfile(keydir.path(), "kek-alpha-1");

    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"model-weights-alpha-v1-content".to_vec();
    let sig = sk
        .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
        .unwrap();

    // ---- process 1: register ----
    {
        let kek = KekStore::load_from_file(&kf).unwrap();
        let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
        let row = vault
            .register(
                "alpha-model",
                &artifact,
                Some(&sig),
                &vk,
                "model-key-1",
                &mut rng,
            )
            .expect("register");
        assert!(row.dek_wrapped.is_some(), "DEK must be persisted wrapped");
        insert_row(&db, &row).await;
        assert_eq!(vault.read("alpha-model").unwrap(), artifact);
    }
    // vault + kek dropped here = simulated process death

    // ---- verify the database holds only a WRAPPED DEK ----
    let stored: Option<Vec<u8>> = db
        .query_one(
            "SELECT dek_wrapped FROM qshield.models WHERE model_id='alpha-model'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let stored = stored.expect("envelope present");
    assert!(stored.len() >= 1 + 2 + 1 + 4 + 12 + 32 + 16);
    assert!(
        !stored.windows(16).any(|w| w == &artifact[..16]),
        "plaintext artifact marker must not appear in the envelope"
    );

    // ---- process 2: recover from DB + key file ----
    {
        let kek = KekStore::load_from_file(&kf).unwrap();
        let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
        let rows = load_rows(&db).await;
        let (opened, refused) = vault.recover(&rows);
        assert_eq!(opened, 1, "model must be reopened after restart");
        assert_eq!(refused, 0);
        let recovered = vault.read("alpha-model").expect("read after restart");
        assert_eq!(recovered, artifact, "restart must return identical bytes");
    }
}

#[tokio::test]
async fn missing_key_file_fails_closed() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let keydir = tempfile::tempdir().unwrap();
    let vaultdir = tempfile::tempdir().unwrap();
    let kf = keyfile(keydir.path(), "kek-alpha-1");

    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"secret-model".to_vec();
    let sig = sk
        .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
        .unwrap();

    {
        let kek = KekStore::load_from_file(&kf).unwrap();
        let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
        let row = vault
            .register("m", &artifact, Some(&sig), &vk, "k", &mut rng)
            .unwrap();
        insert_row(&db, &row).await;
    }

    // Delete the key file: loading must fail closed.
    std::fs::remove_file(&kf).unwrap();
    assert!(
        KekStore::load_from_file(&kf).is_err(),
        "missing key file must not yield a usable KEK"
    );

    // And a vault built with a DIFFERENT key cannot open the model.
    let other_kf = keyfile(keydir.path(), "kek-alpha-1"); // same id, different bytes
    let kek = KekStore::load_from_file(&other_kf).unwrap();
    let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
    let rows = load_rows(&db).await;
    let (opened, refused) = vault.recover(&rows);
    assert_eq!(opened, 0, "wrong KEK must not open the model");
    assert_eq!(refused, 1);
    assert_eq!(vault.read("m").unwrap_err(), VaultError::UnknownModel);
}

#[tokio::test]
async fn tampered_envelope_is_refused_after_restart() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let keydir = tempfile::tempdir().unwrap();
    let vaultdir = tempfile::tempdir().unwrap();
    let kf = keyfile(keydir.path(), "kek-alpha-1");

    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"tamper-target".to_vec();
    let sig = sk
        .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
        .unwrap();

    {
        let kek = KekStore::load_from_file(&kf).unwrap();
        let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
        let row = vault
            .register("m", &artifact, Some(&sig), &vk, "k", &mut rng)
            .unwrap();
        insert_row(&db, &row).await;
    }

    // Flip a byte inside the wrapped ciphertext region.
    db.execute(
        "UPDATE qshield.models
            SET dek_wrapped = overlay(dek_wrapped placing '\\xff'::bytea from 30 for 1)
          WHERE model_id='m'",
        &[],
    )
    .await
    .unwrap();

    let kek = KekStore::load_from_file(&kf).unwrap();
    let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
    let rows = load_rows(&db).await;
    let (opened, refused) = vault.recover(&rows);
    assert_eq!(opened, 0, "tampered envelope must not unwrap");
    assert_eq!(refused, 1);
}

#[tokio::test]
async fn tampered_blob_is_refused() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let keydir = tempfile::tempdir().unwrap();
    let vaultdir = tempfile::tempdir().unwrap();
    let kf = keyfile(keydir.path(), "kek-alpha-1");
    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"blob-tamper-test".to_vec();
    let sig = sk
        .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
        .unwrap();

    let row = {
        let kek = KekStore::load_from_file(&kf).unwrap();
        let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
        let row = vault
            .register("m", &artifact, Some(&sig), &vk, "k", &mut rng)
            .unwrap();
        insert_row(&db, &row).await;
        row
    };

    // Flip a byte in the on-disk blob past the nonce.
    let blob_path = vaultdir.path().join(&row.storage_path);
    let mut blob = std::fs::read(&blob_path).unwrap();
    let idx = blob.len() / 2;
    blob[idx] ^= 0xFF;
    std::fs::write(&blob_path, &blob).unwrap();

    let kek = KekStore::load_from_file(&kf).unwrap();
    let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
    vault.recover(&load_rows(&db).await);
    assert!(
        vault.read("m").is_err(),
        "tampered blob must fail authentication"
    );
}

#[tokio::test]
async fn pre_a4_row_without_envelope_is_refused_not_guessed() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: not set");
        return;
    };
    let keydir = tempfile::tempdir().unwrap();
    let vaultdir = tempfile::tempdir().unwrap();
    let kf = keyfile(keydir.path(), "kek-alpha-1");

    let mut rng = OsCryptoRng::new();
    let (sk, vk) = MlDsaSigningKey::generate(&mut rng).unwrap();
    let artifact = b"legacy".to_vec();
    let sig = sk
        .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
        .unwrap();

    let kek = KekStore::load_from_file(&kf).unwrap();
    let mut vault = RecoverableVault::open(vaultdir.path(), kek).unwrap();
    let mut row = vault
        .register("legacy", &artifact, Some(&sig), &vk, "k", &mut rng)
        .unwrap();
    row.dek_wrapped = None; // simulate a pre-A-4 row
    insert_row(&db, &row).await;

    let kek = KekStore::load_from_file(&kf).unwrap();
    let mut v2 = RecoverableVault::open(vaultdir.path(), kek).unwrap();
    let (opened, refused) = v2.recover(&load_rows(&db).await);
    assert_eq!(opened, 0);
    assert_eq!(refused, 1, "row without a wrapped DEK must be refused");
}

#[tokio::test]
async fn migration_adds_envelope_columns_and_no_plaintext_key_column() {
    let Some(db) = setup().await else {
        eprintln!("SKIP: not set");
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

    assert!(cols.iter().any(|c| c == "dek_wrapped"), "cols={cols:?}");
    assert!(cols.iter().any(|c| c == "dek_version"));
    assert!(cols.iter().any(|c| c == "blob_version"));
    for forbidden in ["dek", "dek_plain", "master_key", "kek", "aes_key"] {
        assert!(
            !cols.iter().any(|c| c == forbidden),
            "plaintext key column {forbidden} must not exist"
        );
    }

    // App may read/update the envelope but never DELETE rows.
    let del: bool = db
        .query_one(
            "SELECT has_table_privilege('qshield_app','qshield.models','DELETE')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!del);
}
