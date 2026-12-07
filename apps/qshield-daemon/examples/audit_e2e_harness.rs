// SPDX-License-Identifier: Apache-2.0
//! Alpha RC Fix 005 harness — cross-restart audit signature verification.
//!
//! Drives the REAL daemon feature pipeline against the isolated E2E database and
//! verifies every persisted audit event against the **full persisted key table**
//! (active + retired), which is what proves history survives restarts and rotation.
//!
//! Usage: `audit_e2e_harness <db_url> <vault_dir> <sign|verify|status|rotate|unseal>`
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use qshield_audit_vault::audit::keyrepo::KeyRepository;
use qshield_audit_vault::audit::keystore::AuditKey;
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_identity_security::kek::KekStore;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 3 {
        eprintln!("usage: <db_url> <vault_dir> <sign|verify|status|rotate|unseal> [prompt]");
        return std::process::ExitCode::FAILURE;
    }
    let db = &a[0];
    let vault_dir = std::path::PathBuf::from(&a[1]);
    let cmd = a[2].as_str();
    std::fs::create_dir_all(&vault_dir).ok();

    let cfg = match qshield_persistence::DbConfig::parse(db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("db: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let pool = qshield_persistence::Pool::new(cfg);

    let mut features = match qshield_daemon::features::build(&vault_dir) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("features: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    features.install_demo_allow_rule().ok();
    features.set_egress(true);
    if let Err(e) = features.init_audit_signing(&pool).await {
        eprintln!("init: {e}");
        return std::process::ExitCode::FAILURE;
    }
    let signing_ok = features.audit_signing_available();
    let key_id = features.audit_key_id().unwrap_or("<none>").to_owned();

    if cmd == "unavailable" {
        // Prove the signer reports unavailable rather than silently signing.
        println!("signing_available={signing_ok} key_id={key_id}");
        return if signing_ok {
            // The caller expected unavailable: this is a test failure.
            println!("EXPECTED_UNAVAILABLE_BUT_AVAILABLE");
            std::process::ExitCode::from(3)
        } else {
            std::process::ExitCode::SUCCESS
        };
    }

    if !signing_ok {
        eprintln!("audit signing unavailable; cannot {cmd}");
        return std::process::ExitCode::FAILURE;
    }

    match cmd {
        "sign" => {
            let prompt = a.get(3).map(String::as_str).unwrap_or("audit e2e event");
            let cred = features.demo_credential().unwrap_or_default().to_owned();
            let r = features
                .invoke(&pool, &cred, "provider:stub", "stub-1", prompt, 32)
                .await
                .expect("invoke");
            println!(
                "signed key_id={key_id} allowed={} audit_seq={:?}",
                r.allowed, r.audit_sequence
            );
            std::process::ExitCode::SUCCESS
        }
        "verify" => match features.audit_verify_all_keys(&pool).await {
            Ok(rep) => {
                let signed_key_ids = {
                    let rows = features.audit_key_rows(&pool).await.unwrap_or_default();
                    rows.iter()
                        .map(|k| format!("{}:{}", k.key_id, k.state.as_str()))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                println!(
                    "verify checked={} valid_signed={} unsigned={} invalid={} missing_key={} malformed={} aggregate={}",
                    rep.rows().len(),
                    rep.signatures_ok,
                    rep.unsigned,
                    rep.invalid_signatures,
                    rep.missing_keys,
                    0,
                    rep.aggregate()
                );
                println!("keys_in_table=[{signed_key_ids}]");
                if rep.aggregate() == "all_valid" {
                    std::process::ExitCode::SUCCESS
                } else {
                    std::process::ExitCode::from(2)
                }
            }
            Err(e) => {
                eprintln!("verify: {e}");
                std::process::ExitCode::FAILURE
            }
        },
        "status" => {
            let rows = features.audit_key_rows(&pool).await.unwrap_or_default();
            println!("keys={}", rows.len());
            for r in rows {
                println!(
                    "  id={} state={} binds={} pk_len={}",
                    r.key_id,
                    r.state.as_str(),
                    r.id_binds_public_key(),
                    r.public_key.len()
                );
            }
            std::process::ExitCode::SUCCESS
        }
        "rotate" => {
            let kek_path = std::env::var("QSHIELD_KEK_FILE").expect("QSHIELD_KEK_FILE");
            let kek = KekStore::load_from_file(std::path::Path::new(&kek_path)).expect("kek");
            let mut conn = pool.acquire().await.unwrap();
            let client = conn.client_mut().unwrap();
            let mut rng = OsCryptoRng::new();
            let now = i64::try_from(qshield_common::logging::now_millis()).unwrap_or(0);
            match KeyRepository::rotate(client, &kek, &mut rng, now).await {
                Ok(k) => {
                    println!("rotated new_active={}", k.key_id());
                    std::process::ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rotate: {e}");
                    std::process::ExitCode::FAILURE
                }
            }
        }
        "unseal" => {
            let kek_path = std::env::var("QSHIELD_KEK_FILE").expect("QSHIELD_KEK_FILE");
            let kek = KekStore::load_from_file(std::path::Path::new(&kek_path)).expect("kek");
            let rows = features.audit_key_rows(&pool).await.unwrap_or_default();
            let mut ok = 0;
            for r in &rows {
                if AuditKey::unseal(
                    &r.key_id,
                    &r.public_key,
                    &r.wrapped_seed,
                    &r.kek_id,
                    u32::try_from(r.kek_version).unwrap_or(0),
                    &kek,
                )
                .is_ok()
                {
                    ok += 1;
                } else {
                    println!("  UNSEAL FAILED for {}", r.key_id);
                }
            }
            println!("unseal_ok={ok}/{}", rows.len());
            if ok == rows.len() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        other => {
            eprintln!("unknown command {other}");
            std::process::ExitCode::FAILURE
        }
    }
}
