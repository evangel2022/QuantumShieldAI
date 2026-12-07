// SPDX-License-Identifier: Apache-2.0
//! V-1 harness: seeds and re-reads a vault model for container-path verification.
//!
//! This is a **test harness**, not product code. It exists so the Alpha final
//! verification can prove that the *containerised* daemon — not just a Rust unit
//! test — can recover a model across a restart using a host-mounted KEK.
//!
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//!
//! Usage:
//! ```text
//! vault_harness register <kek_file> <vault_dir> <db_url> <model_id> <artifact_text>
//! vault_harness read     <kek_file> <vault_dir> <db_url> <model_id>
//! vault_harness list     <db_url>
//! ```
//!
//! The harness never prints key material.

use std::path::PathBuf;

use qshield_audit_vault::vault::digest_of;
use qshield_audit_vault::vault::persistent::ModelRow;
use qshield_audit_vault::vault::recoverable::RecoverableVault;
use qshield_audit_vault::vault::MODEL_SIGNING_CONTEXT;
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::MlDsaSigningKey;
use qshield_identity_security::kek::KekStore;
use qshield_persistence::{DbConfig, Pool};

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    match rt.block_on(run(&args)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("vault_harness: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(args: &[String]) -> Result<std::process::ExitCode, String> {
    match args.first().map(String::as_str) {
        Some("register") => {
            if args.len() < 6 {
                return Err("register <kek> <vaultdir> <dburl> <model_id> <text>".into());
            }
            let pool = connect(&args[3]).await?;
            let kek = KekStore::load_from_file(&PathBuf::from(&args[1]))
                .map_err(|e| format!("kek: {e}"))?;
            let mut vault =
                RecoverableVault::open(&args[2], kek).map_err(|e| format!("open: {e}"))?;

            let mut rng = OsCryptoRng::new();
            let (sk, vk) = MlDsaSigningKey::generate(&mut rng).map_err(|_| "keygen")?;
            let artifact = args[5].as_bytes().to_vec();
            let sig = sk
                .sign(&digest_of(&artifact), MODEL_SIGNING_CONTEXT)
                .map_err(|_| "sign")?;

            let row = vault
                .register(
                    &args[4],
                    &artifact,
                    Some(&sig),
                    &vk,
                    "model-key-1",
                    &mut rng,
                )
                .map_err(|e| format!("register: {e}"))?;

            persist(&pool, &row).await?;
            println!(
                "registered model {} digest_len=32 dek_wrapped_bytes={}",
                row.model_id,
                row.dek_wrapped.as_ref().map(|d| d.len()).unwrap_or(0)
            );
            println!(
                "public_key_hex={}",
                vk.as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            Ok(std::process::ExitCode::SUCCESS)
        }
        Some("read") => {
            if args.len() < 5 {
                return Err("read <kek> <vaultdir> <dburl> <model_id>".into());
            }
            let pool = connect(&args[3]).await?;
            let kek = KekStore::load_from_file(&PathBuf::from(&args[1]))
                .map_err(|e| format!("kek: {e}"))?;
            let mut vault =
                RecoverableVault::open(&args[2], kek).map_err(|e| format!("open: {e}"))?;
            let rows = load(&pool).await?;
            let (opened, refused) = vault.recover(&rows);
            println!("recover opened={opened} refused={refused}");
            match vault.read(&args[4]) {
                Ok(bytes) => {
                    println!("read_ok len={}", bytes.len());
                    println!("artifact={}", String::from_utf8_lossy(&bytes));
                    Ok(std::process::ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("read_failed: {e}");
                    Ok(std::process::ExitCode::from(2))
                }
            }
        }
        Some("list") => {
            if args.len() < 2 {
                return Err("list <dburl>".into());
            }
            let pool = connect(&args[1]).await?;
            let rows = load(&pool).await?;
            println!("models={}", rows.len());
            for r in rows {
                println!(
                    "  {} digest_len={} dek_wrapped={} state_deleted={}",
                    r.model_id,
                    r.digest.len(),
                    r.dek_wrapped.as_ref().map(|d| d.len()).unwrap_or(0),
                    r.deleted
                );
            }
            Ok(std::process::ExitCode::SUCCESS)
        }
        Some("genkek") => {
            if args.len() < 3 {
                return Err("genkek <path> <kek_id>".into());
            }
            let mut rng = OsCryptoRng::new();
            KekStore::generate_key_file(&PathBuf::from(&args[1]), &args[2], &mut rng)
                .map_err(|e| format!("genkek: {e}"))?;
            println!("generated test KEK at {} (id={})", args[1], args[2]);
            Ok(std::process::ExitCode::SUCCESS)
        }
        _ => Err("register|read|list|genkek".into()),
    }
}

async fn connect(url: &str) -> Result<Pool, String> {
    let cfg = DbConfig::parse(url).map_err(|e| format!("db: {e}"))?;
    Ok(Pool::new(cfg))
}

async fn persist(pool: &Pool, row: &ModelRow) -> Result<(), String> {
    let conn = pool.acquire().await.map_err(|e| format!("db: {e}"))?;
    let c = conn.client().ok_or("db closed")?;
    c.execute(
        "INSERT INTO qshield.models
            (model_id, digest, size_bytes, signing_key_id, signature, storage_path,
             dek_wrapped, dek_version, blob_version)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (model_id) DO UPDATE SET
             digest=EXCLUDED.digest, signature=EXCLUDED.signature,
             dek_wrapped=EXCLUDED.dek_wrapped, blob_version=EXCLUDED.blob_version",
        &[
            &row.model_id,
            &row.digest,
            &row.size_bytes,
            &row.signing_key_id,
            &row.signature,
            &row.storage_path,
            &row.dek_wrapped,
            &row.dek_version,
            &row.blob_version,
        ],
    )
    .await
    .map_err(|e| format!("insert: {e}"))?;
    Ok(())
}

async fn load(pool: &Pool) -> Result<Vec<ModelRow>, String> {
    let conn = pool.acquire().await.map_err(|e| format!("db: {e}"))?;
    let c = conn.client().ok_or("db closed")?;
    let rows = c
        .query(
            "SELECT model_id, digest, size_bytes, signing_key_id, signature,
                    storage_path, (deleted_at IS NOT NULL), dek_wrapped,
                    dek_version, blob_version
               FROM qshield.models ORDER BY model_id",
            &[],
        )
        .await
        .map_err(|e| format!("query: {e}"))?;
    Ok(rows
        .iter()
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
        .collect())
}
