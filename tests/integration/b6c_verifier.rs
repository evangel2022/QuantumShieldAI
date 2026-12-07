// SPDX-License-Identifier: Apache-2.0
//! Batch 6c — independent verifier against a **real PostgreSQL chain** and **real
//! ML-DSA-65 signatures**.
//!
//! Proves the four separate judgements stay separate:
//!   chain structure / signature validity / key trust / unsigned status.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_audit_vault::{
    hash_event, sign_event, verify_independent, EventRecord, KeySet, NoKeys, SignError,
    SignatureState, Signer,
};
use qshield_crypto_core::rng::OsCryptoRng;
use qshield_crypto_core::sig::{MlDsaSigningKey, MlDsaVerifyingKey};
use qshield_persistence::MigrationRunner;
use tokio_postgres::Client;

const TEST_URL_VAR: &str = "QSHIELD_TEST_DATABASE_URL";
const NOW_MS: i64 = 1_700_000_000_000;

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

async fn connect_boot() -> Option<Client> {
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
    Some(c)
}

async fn setup() -> Option<Client> {
    let boot = connect_boot().await?;
    boot.batch_execute(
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
    MigrationRunner::new(&boot, migrations_dir())
        .run()
        .await
        .expect("migrate");
    Some(boot)
}

struct RealSigner {
    key_id: String,
    signing: MlDsaSigningKey,
    verifying: MlDsaVerifyingKey,
}

impl std::fmt::Debug for RealSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RealSigner(<redacted>)")
    }
}

impl Signer for RealSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }
    fn sign_hash(&self, h: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        self.signing
            .sign(h, qshield_audit_vault::SIGNING_CONTEXT)
            .map_err(|_| SignError::Crypto)
    }
}

fn real_signer(id: &str, rng: &mut OsCryptoRng) -> RealSigner {
    let (signing, verifying) = MlDsaSigningKey::generate(rng).expect("keygen");
    RealSigner {
        key_id: id.to_owned(),
        signing,
        verifying,
    }
}

fn digest(n: i64) -> Vec<u8> {
    let mut d = vec![0u8; 32];
    d[..8].copy_from_slice(&n.to_be_bytes());
    d
}

/// Appends via the real `audit_lock_head` + `audit_append` path.
async fn append(boot: &Client, n: i64, signer: Option<&RealSigner>) -> Result<(), String> {
    boot.batch_execute("BEGIN")
        .await
        .map_err(|e| e.to_string())?;
    let head = boot
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    let head_seq: i64 = head.get(0);
    let head_hash: Vec<u8> = head.get(1);
    let next = head_seq + 1;
    let event_id = format!("00000000-0000-4000-8000-{n:012}");
    let payload = serde_json::json!({"n": n});
    let h = hash_event(
        &head_hash,
        next,
        &event_id,
        "test.evt",
        "tester",
        NOW_MS + n,
        &payload,
    );

    let (sig, kid) = match signer {
        Some(s) => {
            let se = sign_event(s, &h).map_err(|e| e.to_string())?;
            (Some(se.signature), Some(se.signing_key_id))
        }
        None => (None, None),
    };

    boot.query_one(
        "SELECT sequence FROM qshield.audit_append(
            $1::uuid,$2,$3,$4,$5,$6::jsonb,to_timestamp($7::double precision / 1000.0),$8,$9,$10,$11,$12)",
        &[
            &uuid::Uuid::parse_str(&event_id).unwrap(),
            &format!("idem-{n}"),
            &digest(n),
            &"test.evt",
            &"tester",
            &payload,
            &((NOW_MS + n) as f64),
            &head_hash,
            &next,
            &h.to_vec(),
            &sig,
            &kid,
        ],
    )
    .await
    .map_err(|e| e.to_string())?;

    boot.batch_execute("COMMIT")
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn load_rows(c: &Client) -> Vec<EventRecord> {
    let rows = c
        .query(
            "SELECT sequence, event_id::text, event_type, actor,
                    round(extract(epoch from occurred_at)*1000)::bigint, payload,
                    prev_hash, event_hash, signature, signing_key_id, signature_state
               FROM qshield.events ORDER BY sequence",
            &[],
        )
        .await
        .expect("query");
    rows.iter()
        .map(|r| {
            let st: String = r.get(10);
            EventRecord {
                sequence: r.get(0),
                event_id: r.get(1),
                event_type: r.get(2),
                actor: r.get(3),
                occurred_at_millis: r.get(4),
                payload: r.get(5),
                prev_hash: r.get(6),
                event_hash: r.get(7),
                signature: r.get(8),
                signing_key_id: r.get(9),
                signature_state: SignatureState::parse(&st).unwrap_or(SignatureState::Signed),
            }
        })
        .collect()
}

// ============ happy path ============

#[tokio::test]
async fn fully_signed_chain_reports_all_valid() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=5 {
        append(&boot, n, Some(&s)).await.expect("append");
    }

    let rows = load_rows(&boot).await;
    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());

    let report = verify_independent(&rows, &keys);
    assert!(report.fully_verified, "{report:?}");
    assert_eq!(report.signatures_ok, 5);
    assert_eq!(report.unsigned, 0);
    assert_eq!(report.aggregate(), "all_valid");
    assert_eq!(report.exit_code(), 0);
}

// ============ unsigned is NOT verified ============

#[tokio::test]
async fn unsigned_chain_reports_has_unsigned_never_all_valid() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    for n in 1..=3 {
        append(&boot, n, None).await.expect("append");
    }
    let rows = load_rows(&boot).await;
    let report = verify_independent(&rows, &NoKeys);

    assert!(
        !report.fully_verified,
        "unsigned chain must never be fully verified"
    );
    assert_eq!(report.unsigned, 3);
    assert_eq!(report.aggregate(), "has_unsigned");
    assert_eq!(report.exit_code(), 2);
    // Every row must be labelled unsigned, never valid_signed.
    for r in report.rows() {
        assert_eq!(r.state.as_str(), "unsigned");
    }
}

// ============ key trust separation ============

#[tokio::test]
async fn signed_but_untrusted_key_reports_missing_key_not_valid() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    append(&boot, 1, Some(&s)).await.unwrap();

    let rows = load_rows(&boot).await;
    // Signatures are valid, but we trust NO keys.
    let report = verify_independent(&rows, &NoKeys);
    assert!(!report.fully_verified, "unknown key must not verify");
    assert_eq!(report.missing_keys, 1);
    assert_eq!(report.exit_code(), 1);
}

#[tokio::test]
async fn wrong_key_in_set_reports_invalid_signature() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    let other = real_signer("k1", &mut rng); // same id, different key!
    append(&boot, 1, Some(&s)).await.unwrap();

    let rows = load_rows(&boot).await;
    let mut keys = KeySet::new();
    keys.add("k1", other.verifying.clone()); // trusted id, wrong material

    let report = verify_independent(&rows, &keys);
    assert!(!report.fully_verified);
    assert_eq!(report.invalid_signatures, 1, "{report:?}");
    assert_eq!(report.exit_code(), 1);
}

// ============ tampering detection ============

#[tokio::test]
async fn tampered_hash_is_detected_at_the_right_index() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=4 {
        append(&boot, n, Some(&s)).await.unwrap();
    }

    // Tamper directly as the superuser (the app role cannot).
    boot.batch_execute(
        "UPDATE qshield.events SET event_hash = decode(repeat('ab',32),'hex') WHERE sequence = 3",
    )
    .await
    .expect("tamper");

    let rows = load_rows(&boot).await;
    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());
    let report = verify_independent(&rows, &keys);

    assert!(!report.fully_verified, "tampered chain must not verify");
    assert_eq!(report.exit_code(), 1);
    assert_eq!(
        report.first_failure(),
        Some(3),
        "must pinpoint sequence 3: {report:?}"
    );
}

#[tokio::test]
async fn deleted_event_is_detected_as_a_gap() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=4 {
        append(&boot, n, Some(&s)).await.unwrap();
    }

    boot.batch_execute("DELETE FROM qshield.events WHERE sequence = 2")
        .await
        .expect("delete");

    let rows = load_rows(&boot).await;
    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());
    let report = verify_independent(&rows, &keys);

    assert!(!report.fully_verified);
    assert_eq!(report.exit_code(), 1);
    assert_eq!(
        report.first_failure(),
        Some(3),
        "gap surfaces at first missing seq+1: {report:?}"
    );
}

#[tokio::test]
async fn reordered_rows_are_detected() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=4 {
        append(&boot, n, Some(&s)).await.unwrap();
    }
    let mut rows = load_rows(&boot).await;
    rows.swap(1, 2);

    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());
    let report = verify_independent(&rows, &keys);
    assert!(!report.fully_verified, "reordered chain must not verify");
    assert_eq!(report.exit_code(), 1);
}

#[tokio::test]
async fn truncated_chain_prefix_still_verifies_its_rows() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=4 {
        append(&boot, n, Some(&s)).await.unwrap();
    }
    let rows = load_rows(&boot).await;
    let prefix = &rows[..2];

    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());
    let report = verify_independent(prefix, &keys);
    assert!(
        report.fully_verified,
        "a valid prefix should verify: {report:?}"
    );
    assert_eq!(report.structural.checked, 2);
}

// ============ determinism ============

#[tokio::test]
async fn verification_is_deterministic() {
    let Some(boot) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let s = real_signer("k1", &mut rng);
    for n in 1..=3 {
        append(&boot, n, Some(&s)).await.unwrap();
    }
    let rows = load_rows(&boot).await;
    let mut keys = KeySet::new();
    keys.add("k1", s.verifying.clone());

    let first = verify_independent(&rows, &keys);
    for _ in 0..20 {
        assert_eq!(verify_independent(&rows, &keys), first);
    }
}
