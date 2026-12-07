// SPDX-License-Identifier: Apache-2.0
//! Batch 6b — audit signing integration against a **real PostgreSQL server** with
//! **real ML-DSA-65** keys.
//!
//! Proves: real signatures are produced and verified; tampering is detected; the
//! wrong key fails; signing failure denies the append (no silent downgrade to
//! unsigned); rotation keeps old events verifiable; unsigned -> signed transition
//! is legal and one-way.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use qshield_audit_vault::{
    hash_event, sign_event, verify_event, SignError, SignatureState, SignedEvent, Signer,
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

fn app_url() -> Option<String> {
    let base = test_url()?;
    let at = base.find('@')?;
    let scheme_end = base.find("://")? + 3;
    Some(format!(
        "{}qshield_app:test-only-not-a-secret{}",
        &base[..scheme_end],
        &base[at..]
    ))
}

async fn connect_as(url: &str) -> Client {
    let (client, conn) = url
        .parse::<tokio_postgres::Config>()
        .expect("url")
        .connect(tokio_postgres::NoTls)
        .await
        .expect("connect");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn setup() -> Option<(Client, Client)> {
    let url = test_url()?;
    let boot = connect_as(&url).await;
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
    boot.batch_execute("ALTER ROLE qshield_app PASSWORD 'test-only-not-a-secret';")
        .await
        .expect("pw");

    let app = connect_as(&app_url().unwrap()).await;
    Some((boot, app))
}

/// A real ML-DSA-65 signer backed by a generated key pair.
struct RealSigner {
    key_id: String,
    signing: MlDsaSigningKey,
    #[allow(dead_code)]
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
    fn sign_hash(&self, event_hash: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        self.signing
            .sign(event_hash, qshield_audit_vault::SIGNING_CONTEXT)
            .map_err(|_| SignError::Crypto)
    }
}

fn real_signer(key_id: &str, rng: &mut OsCryptoRng) -> RealSigner {
    let (signing, verifying) = MlDsaSigningKey::generate(rng).expect("keygen");
    RealSigner {
        key_id: key_id.to_owned(),
        signing,
        verifying,
    }
}

/// A signer that always fails, to prove no silent downgrade to unsigned.
#[derive(Debug)]
struct FailingSigner;
impl Signer for FailingSigner {
    fn key_id(&self) -> &str {
        "failing-key"
    }
    fn sign_hash(&self, _h: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        Err(SignError::Crypto)
    }
}

fn digest(n: i64) -> Vec<u8> {
    let mut d = vec![0u8; 32];
    d[..8].copy_from_slice(&n.to_be_bytes());
    d
}

/// Appends an event through the 6a path, signing it with `signer`.
/// Returns `(sequence, event_hash)`.
async fn append_signed(
    app: &Client,
    n: i64,
    signer: Option<&dyn Signer>,
) -> Result<(i64, [u8; 32]), String> {
    app.batch_execute("BEGIN")
        .await
        .map_err(|e| e.to_string())?;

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
            return Err(e.to_string());
        }
    };

    let next_seq = head_seq + 1;
    let event_id = format!("00000000-0000-4000-8000-{n:012}");
    let payload = serde_json::json!({"n": n, "kind": "signed-6b"});
    let event_hash = hash_event(
        &head_hash,
        next_seq,
        &event_id,
        "test.signed",
        "tester",
        NOW_MS + n,
        &payload,
    );

    // Sign BEFORE the append. A signing failure must abort the append entirely.
    let signed: Option<SignedEvent> = match signer {
        Some(s) => match sign_event(s, &event_hash) {
            Ok(se) => Some(se),
            Err(e) => {
                let _ = app.batch_execute("ROLLBACK").await;
                return Err(format!("signing failed: {e}"));
            }
        },
        None => None,
    };

    let (sig_bytes, key_id): (Option<Vec<u8>>, Option<String>) = match &signed {
        Some(se) => (Some(se.signature.clone()), Some(se.signing_key_id.clone())),
        None => (None, None),
    };

    let res = app
        .query_one(
            "SELECT sequence, event_hash FROM qshield.audit_append(
                $1::uuid, $2, $3, $4, $5, $6::jsonb, to_timestamp($7::double precision / 1000.0),
                $8, $9, $10, $11, $12)",
            &[
                &uuid::Uuid::parse_str(&event_id).unwrap(),
                &format!("idem-{n}"),
                &digest(n),
                &"test.signed",
                &"tester",
                &payload,
                &((NOW_MS + n) as f64),
                &head_hash,
                &next_seq,
                &event_hash.to_vec(),
                &sig_bytes,
                &key_id,
            ],
        )
        .await;

    match res {
        Ok(row) => {
            let seq: i64 = row.get(0);
            app.batch_execute("COMMIT")
                .await
                .map_err(|e| e.to_string())?;
            Ok((seq, event_hash))
        }
        Err(e) => {
            let _ = app.batch_execute("ROLLBACK").await;
            Err(e.to_string())
        }
    }
}

// ===================== real signing =====================

#[tokio::test]
async fn signed_append_persists_real_signature_and_verifies() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let signer = real_signer("audit-key-1", &mut rng);

    let (seq, hash) = append_signed(&app, 1, Some(&signer)).await.expect("append");
    assert_eq!(seq, 1);

    let row = app
        .query_one(
            "SELECT signature, signing_key_id, signature_state, event_hash
               FROM qshield.events WHERE sequence = 1",
            &[],
        )
        .await
        .unwrap();

    let sig: Vec<u8> = row.get(0);
    let key_id: String = row.get(1);
    let state: String = row.get(2);
    let stored_hash: Vec<u8> = row.get(3);

    assert_eq!(sig.len(), 3309, "ML-DSA-65 signature must be 3309 bytes");
    assert_eq!(key_id, "audit-key-1");
    assert_eq!(state, "signed");
    assert_eq!(stored_hash, hash.to_vec());

    // Verify with the REAL verifying key.
    verify_event(&signer.verifying, &hash, &sig).expect("signature must verify");
}

#[tokio::test]
async fn tampered_signature_is_rejected() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let signer = real_signer("audit-key-1", &mut rng);
    let (_seq, hash) = append_signed(&app, 1, Some(&signer)).await.unwrap();

    let mut sig: Vec<u8> = app
        .query_one(
            "SELECT signature FROM qshield.events WHERE sequence = 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    sig[0] ^= 0xFF;

    assert!(
        verify_event(&signer.verifying, &hash, &sig).is_err(),
        "tampered signature must not verify"
    );
}

#[tokio::test]
async fn wrong_key_fails_verification() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let signer = real_signer("audit-key-1", &mut rng);
    let other = real_signer("audit-key-2", &mut rng);

    let (_seq, hash) = append_signed(&app, 1, Some(&signer)).await.unwrap();
    let sig: Vec<u8> = app
        .query_one(
            "SELECT signature FROM qshield.events WHERE sequence = 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    assert!(
        verify_event(&other.verifying, &hash, &sig).is_err(),
        "a different key must not verify this signature"
    );
}

#[tokio::test]
async fn signing_failure_denies_append_and_does_not_downgrade_to_unsigned() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };

    let err = append_signed(&app, 1, Some(&FailingSigner))
        .await
        .expect_err("signing failure must deny the append");
    assert!(err.contains("signing failed"), "{err}");

    // Nothing may be persisted: no silent unsigned fallback.
    let count: i64 = app
        .query_one("SELECT count(*) FROM qshield.events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0, "failed signing must not append anything");

    let head: i64 = app
        .query_one("SELECT last_sequence FROM qshield.audit_chain_head", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(head, 0, "failed signing must not advance the chain head");
}

// ===================== state transition =====================

#[tokio::test]
async fn unsigned_to_signed_transition_is_legal_and_preserved() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let signer = real_signer("audit-key-1", &mut rng);

    // 1: unsigned (6a-era row, left unsigned per contract option A)
    append_signed(&app, 1, None).await.expect("unsigned append");
    // 2: signed
    append_signed(&app, 2, Some(&signer))
        .await
        .expect("signed append");

    let rows = app
        .query(
            "SELECT sequence, signature_state, signature IS NULL AS sig_null,
                    signing_key_id IS NULL AS key_null
               FROM qshield.events ORDER BY sequence",
            &[],
        )
        .await
        .unwrap();

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, String>(1), "unsigned");
    assert!(
        rows[0].get::<_, bool>(2),
        "unsigned row must have NULL signature"
    );
    assert!(
        rows[0].get::<_, bool>(3),
        "unsigned row must have NULL key id"
    );
    assert_eq!(rows[1].get::<_, String>(1), "signed");
    assert!(!rows[1].get::<_, bool>(2));
}

#[tokio::test]
async fn signed_state_cannot_be_forged_without_signature_material() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    append_signed(&app, 1, None).await.unwrap();

    // Marking an unsigned row 'signed' must violate the CHECK constraint.
    let r = app
        .batch_execute("UPDATE qshield.events SET signature_state = 'signed' WHERE sequence = 1")
        .await;
    assert!(
        r.is_err(),
        "signed state without signature must be rejected"
    );

    // Zero-filling a signature must also violate the CHECK constraint.
    let r2 = app
        .batch_execute(
            "UPDATE qshield.events SET signature = decode(repeat('00',3309),'hex'),
                                       signing_key_id = 'k' WHERE sequence = 1",
        )
        .await;
    assert!(
        r2.is_err(),
        "zero-filled signature must be rejected by the state CHECK"
    );
}

// ===================== rotation =====================

#[tokio::test]
async fn rotation_keeps_old_events_verifiable() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let v1 = real_signer("audit-key-v1", &mut rng);
    let v2 = real_signer("audit-key-v2", &mut rng);

    let (_s1, hash1) = append_signed(&app, 1, Some(&v1)).await.unwrap();
    let (_s2, hash2) = append_signed(&app, 2, Some(&v2)).await.unwrap();

    let rows = app
        .query(
            "SELECT sequence, signature, signing_key_id FROM qshield.events ORDER BY sequence",
            &[],
        )
        .await
        .unwrap();

    let sig1: Vec<u8> = rows[0].get(1);
    let sig2: Vec<u8> = rows[1].get(1);
    assert_eq!(rows[0].get::<_, String>(2), "audit-key-v1");
    assert_eq!(rows[1].get::<_, String>(2), "audit-key-v2");

    // Each event verifies under ITS OWN recorded key id.
    verify_event(&v1.verifying, &hash1, &sig1).expect("v1 event must verify with v1");
    verify_event(&v2.verifying, &hash2, &sig2).expect("v2 event must verify with v2");

    // And mixing them up fails.
    assert!(verify_event(&v2.verifying, &hash1, &sig1).is_err());
}

// ===================== idempotency with signatures =====================

#[tokio::test]
async fn duplicate_signed_append_returns_original_without_resigning() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    let mut rng = OsCryptoRng::new();
    let signer = real_signer("audit-key-1", &mut rng);

    let (seq1, hash1) = append_signed(&app, 1, Some(&signer)).await.unwrap();
    assert_eq!(seq1, 1);

    // Replay the identical request (same idem key + digest) inside a transaction.
    app.batch_execute("BEGIN").await.unwrap();
    let head = app
        .query_one(
            "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
            &[],
        )
        .await
        .unwrap();
    let (hseq, hhash) = (head.get::<_, i64>(0), head.get::<_, Vec<u8>>(1));

    let payload = serde_json::json!({"n": 1, "kind": "signed-6b"});
    let event_hash = hash_event(
        &hhash,
        hseq + 1,
        "00000000-0000-4000-8000-000000000001",
        "test.signed",
        "tester",
        NOW_MS + 1,
        &payload,
    );
    let signed = sign_event(&signer, &event_hash).unwrap();

    let row = app
        .query_one(
            "SELECT sequence, event_hash, was_duplicate FROM qshield.audit_append(
                $1::uuid,$2,$3,$4,$5,$6::jsonb,to_timestamp($7::double precision/1000.0),$8,$9,$10,$11,$12)",
            &[
                &uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap(),
                &"idem-1",
                &digest(1),
                &"test.signed",
                &"tester",
                &payload,
                &((NOW_MS + 1) as f64),
                &hhash,
                &(hseq + 1),
                &event_hash.to_vec(),
                &Some(signed.signature.clone()),
                &Some(signed.signing_key_id.clone()),
            ],
        )
        .await
        .expect("duplicate accepted");
    app.batch_execute("COMMIT").await.unwrap();

    assert!(row.get::<_, bool>(2), "must be flagged duplicate");
    assert_eq!(
        row.get::<_, i64>(0),
        seq1,
        "must return the original sequence"
    );
    assert_eq!(
        row.get::<_, Vec<u8>>(1),
        hash1.to_vec(),
        "must return the original hash"
    );

    let count: i64 = app
        .query_one("SELECT count(*) FROM qshield.events", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1, "replay must not create a second event");
}

// ===================== no placeholder signatures =====================

#[tokio::test]
async fn zero_filled_signature_is_rejected_by_the_state_machine() {
    let mut rng = OsCryptoRng::new();
    let _ = &mut rng;
    // The pure-Rust guard rejects a zero-filled signature before it is persisted.
    struct ZeroSigner;
    impl std::fmt::Debug for ZeroSigner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("ZeroSigner")
        }
    }
    impl Signer for ZeroSigner {
        fn key_id(&self) -> &str {
            "zero-key"
        }
        fn sign_hash(&self, _h: &[u8; 32]) -> Result<Vec<u8>, SignError> {
            Ok(vec![0u8; 3309])
        }
    }
    assert_eq!(
        sign_event(&ZeroSigner, &[0u8; 32]).unwrap_err(),
        SignError::Crypto
    );
}

#[tokio::test]
async fn unsigned_events_report_unsigned_not_verified() {
    let Some((_boot, app)) = setup().await else {
        eprintln!("SKIP: {TEST_URL_VAR} not set");
        return;
    };
    append_signed(&app, 1, None).await.unwrap();
    let state: String = app
        .query_one(
            "SELECT signature_state FROM qshield.events WHERE sequence = 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, SignatureState::Unsigned.as_str());
    assert!(!SignatureState::Unsigned.is_verified_signed());
}
