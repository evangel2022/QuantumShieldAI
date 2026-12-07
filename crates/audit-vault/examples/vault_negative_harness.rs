// SPDX-License-Identifier: Apache-2.0
//! V-1 negative-test harness: proves fail-closed behaviour using the REAL loader,
//! the REAL KEK, and REAL database rows produced by the container stack.
//!
//! Every case must fail. Success is a test failure.
//!
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//!
//! Usage: `vault_negative_harness <kek_dir> <vault_dir> <db_url> <model_id>`

use std::path::{Path, PathBuf};

use qshield_audit_vault::vault::persistent::ModelRow;
use qshield_audit_vault::vault::recoverable::RecoverableVault;
use qshield_audit_vault::vault::VaultError;
use qshield_identity_security::kek::KekStore;
use qshield_persistence::{DbConfig, Pool};

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 4 {
        eprintln!("usage: <kek_dir> <vault_dir> <db_url> <model_id>");
        return std::process::ExitCode::FAILURE;
    }
    let kek_dir = PathBuf::from(&a[0]);
    let vault_dir = PathBuf::from(&a[1]);
    let db_url = &a[2];
    let model_id = &a[3];

    let cfg = match DbConfig::parse(db_url) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("db: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let pool = Pool::new(cfg);
    let rows = match load(&pool).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("load: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut record = |name: &str, ok: bool, detail: String| {
        if ok {
            println!("  PASS  {name}  ({detail})");
            pass += 1;
        } else {
            println!("  FAIL  {name}  ({detail})");
            fail += 1;
        }
    };

    println!("=== V-1 NEGATIVE TESTS (real loader, real DB rows) ===");
    println!("rows loaded from DB: {}", rows.len());

    // ---- N0 baseline: the real KEK DOES open the model ----
    match load_vault(&kek_dir.join("test-kek"), &vault_dir, &rows) {
        Ok(()) => record("N0 baseline real KEK opens model", true, "opened".into()),
        Err(e) => record("N0 baseline real KEK opens model", false, e),
    }

    // ---- N1: KEK file missing ----
    let missing = kek_dir.join("does-not-exist");
    let ok = KekStore::load_from_file(&missing).is_err();
    record(
        "N1 KEK file missing -> loader Err",
        ok,
        format!("{:?}", KekStore::load_from_file(&missing).err()),
    );

    // ---- N2: KEK file corrupt ----
    let corrupt = kek_dir.join("corrupt-kek");
    let _ = std::fs::write(&corrupt, b"version=1\nthis is not a valid record\n");
    set_0600(&corrupt);
    let ok = KekStore::load_from_file(&corrupt).is_err();
    record(
        "N2 KEK file corrupt -> loader Err",
        ok,
        format!("{:?}", KekStore::load_from_file(&corrupt).err()),
    );

    // ---- N3: KEK wrong content (valid format, different key) ----
    let wrong = kek_dir.join("wrong-kek");
    {
        use qshield_crypto_core::rng::OsCryptoRng;
        let mut rng = OsCryptoRng::new();
        let _ = KekStore::generate_key_file(&wrong, "kek-alpha-final-004", &mut rng);
    }
    set_0600(&wrong);
    let (opened, refused) = match load_vault_counts(&wrong, &vault_dir, &rows) {
        Ok(v) => v,
        Err(e) => {
            record("N3 wrong KEK -> cannot open", true, e);
            (0, 0)
        }
    };
    record(
        "N3 wrong KEK -> opened=0 refused>0",
        opened == 0 && refused > 0,
        format!("opened={opened} refused={refused}"),
    );

    // ---- N4: KEK with unknown id ----
    let unknown = kek_dir.join("unknown-id-kek");
    {
        use qshield_crypto_core::rng::OsCryptoRng;
        let mut rng = OsCryptoRng::new();
        let _ = KekStore::generate_key_file(&unknown, "kek-SOMETHING-ELSE", &mut rng);
    }
    set_0600(&unknown);
    let (opened, refused) = load_vault_counts(&unknown, &vault_dir, &rows).unwrap_or((0, 0));
    record(
        "N4 unknown KEK id -> opened=0 refused>0",
        opened == 0 && refused > 0,
        format!("opened={opened} refused={refused}"),
    );

    // ---- N5: over-permissive permissions ----
    let perm = kek_dir.join("perm-kek");
    let _ = std::fs::copy(kek_dir.join("test-kek"), &perm);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&perm, std::fs::Permissions::from_mode(0o644));
    }
    #[cfg(not(unix))]
    {
        // NTFS cannot express POSIX bits, so the loader's permission check is a
        // Unix-only control. Report it as not-applicable rather than fake a pass.
        println!("  N/A   N5 permission check is Unix-only (host is not Unix)");
    }
    #[cfg(unix)]
    {
        let ok = KekStore::load_from_file(&perm).is_err();
        record("N5 0644 KEK -> loader Err", ok, "permission gate".into());
    }

    // ---- N6: blob tampered ----
    let blob = vault_dir.join(format!("{model_id}.qsv"));
    if let Ok(orig) = std::fs::read(&blob) {
        let mut bad = orig.clone();
        if bad.len() > 14 {
            bad[14] ^= 0xFF;
        }
        let _ = std::fs::write(&blob, &bad);
        let res = read_model(&kek_dir.join("test-kek"), &vault_dir, &rows, model_id);
        record(
            "N6 tampered blob -> read err, no plaintext",
            res.is_err(),
            format!("{:?}", res.err()),
        );
        let _ = std::fs::write(&blob, &orig); // restore
    } else {
        record("N6 tampered blob", false, "blob missing".into());
    }

    // ---- N7: blob truncated ----
    if let Ok(orig) = std::fs::read(&blob) {
        let _ = std::fs::write(&blob, &orig[..orig.len() / 2]);
        let res = read_model(&kek_dir.join("test-kek"), &vault_dir, &rows, model_id);
        record(
            "N7 truncated blob -> read err",
            res.is_err(),
            format!("{:?}", res.err()),
        );
        let _ = std::fs::write(&blob, &orig); // restore
    }

    // ---- N8: AAD mismatch (swap digest in the row) ----
    {
        let mut tampered = rows.clone();
        for r in &mut tampered {
            if r.digest.len() == 32 {
                r.digest[0] ^= 0xFF;
            }
        }
        let (opened, refused) =
            load_vault_counts(&kek_dir.join("test-kek"), &vault_dir, &tampered).unwrap_or((0, 0));
        record(
            "N8 digest changed -> AAD mismatch, opened=0",
            opened == 0 && refused > 0,
            format!("opened={opened} refused={refused}"),
        );
    }

    // ---- N9: envelope tampered ----
    {
        let mut tampered = rows.clone();
        for r in &mut tampered {
            if let Some(w) = r.dek_wrapped.as_mut() {
                if w.len() > 30 {
                    w[30] ^= 0xFF;
                }
            }
        }
        let (opened, refused) =
            load_vault_counts(&kek_dir.join("test-kek"), &vault_dir, &tampered).unwrap_or((0, 0));
        record(
            "N9 tampered DEK envelope -> opened=0",
            opened == 0 && refused > 0,
            format!("opened={opened} refused={refused}"),
        );
    }

    // ---- N10: original still readable after all negative cases ----
    let res = read_model(&kek_dir.join("test-kek"), &vault_dir, &rows, model_id);
    record(
        "N10 original model still readable (no state corruption)",
        res.is_ok(),
        format!("{:?}", res.map(|v| v.len())),
    );

    println!();
    println!("=== RESULT: pass={pass} fail={fail} ===");
    if fail == 0 {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}

fn set_0600(_p: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(_p, std::fs::Permissions::from_mode(0o600));
    }
}

fn load_vault(kek: &Path, vault_dir: &Path, rows: &[ModelRow]) -> Result<(), String> {
    let k = KekStore::load_from_file(kek).map_err(|e| e.to_string())?;
    let mut v = RecoverableVault::open(vault_dir, k).map_err(|e| e.to_string())?;
    let (opened, refused) = v.recover(rows);
    if opened == 0 {
        return Err(format!("opened=0 refused={refused}"));
    }
    Ok(())
}

fn load_vault_counts(
    kek: &Path,
    vault_dir: &Path,
    rows: &[ModelRow],
) -> Result<(usize, usize), String> {
    let k = KekStore::load_from_file(kek).map_err(|e| e.to_string())?;
    let mut v = RecoverableVault::open(vault_dir, k).map_err(|e| e.to_string())?;
    Ok(v.recover(rows))
}

fn read_model(
    kek: &Path,
    vault_dir: &Path,
    rows: &[ModelRow],
    model_id: &str,
) -> Result<Vec<u8>, VaultError> {
    let k = KekStore::load_from_file(kek).map_err(|_| VaultError::Unavailable)?;
    let mut v = RecoverableVault::open(vault_dir, k)?;
    v.recover(rows);
    v.read(model_id)
}

async fn load(pool: &Pool) -> Result<Vec<ModelRow>, String> {
    let conn = pool.acquire().await.map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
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
