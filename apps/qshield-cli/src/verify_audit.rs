// SPDX-License-Identifier: Apache-2.0
//! `qshield verify-audit` — independent audit-chain verification (Batch 6c).
//!
//! ## Read-only by construction
//!
//! This command only issues `SELECT`s. It never writes, repairs or re-signs an
//! audit row, and it never asks the daemon for a verdict.
//!
//! ## Exit codes (contract §4.9.5)
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | `all_valid` — every row structurally valid, signed, and verified under a trusted key |
//! | 1 | `failed` — structural damage, bad signature, or untrusted key |
//! | 2 | `has_unsigned` — structure sound but at least one unsigned row |
//! | 3 | `verification_error` — the verifier could not complete |
//! | 64 | usage error |
//! | 78 | configuration error (no DB URL / unreadable key file) |
//!
//! ## Privacy
//!
//! Only sequence numbers, states and failure kinds are printed. Event payloads and
//! actor names are never emitted.

use std::path::Path;

use qshield_audit_vault::{
    verify_independent, EventRecord, IndependentReport, KeySet, SignatureState,
};

const EX_USAGE: u8 = 64;
const EX_CONFIG: u8 = 78;

/// Runs the verifier.
///
/// `args` after `verify-audit` may contain `--keys <path>` and `--from N`/`--to N`.
pub async fn run(args: &[String]) -> u8 {
    let opts = match Options::parse(args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("qshield verify-audit: {msg}");
            eprintln!("usage: qshield verify-audit [--keys <path>] [--from N] [--to N]");
            return EX_USAGE;
        }
    };

    let database_url =
        match std::env::var("QSHIELD_DATABASE_URL").or_else(|_| std::env::var("DATABASE_URL")) {
            Ok(u) if !u.trim().is_empty() => u,
            _ => {
                eprintln!(
                "qshield verify-audit: no database URL; set QSHIELD_DATABASE_URL or DATABASE_URL"
            );
                return EX_CONFIG;
            }
        };

    let keys = match &opts.keys_path {
        None => {
            eprintln!(
                "qshield verify-audit: warning: no --keys given; every signed row will be \
                 reported missing_key"
            );
            KeySet::new()
        }
        Some(path) => match load_keys(path) {
            Ok(k) => k,
            Err(msg) => {
                eprintln!("qshield verify-audit: {msg}");
                return EX_CONFIG;
            }
        },
    };

    match verify(&database_url, &keys, &opts).await {
        Ok(report) => {
            print_report(&report);
            u8::try_from(report.exit_code()).unwrap_or(1)
        }
        Err(msg) => {
            eprintln!("qshield verify-audit: {msg}");
            3
        }
    }
}

struct Options {
    keys_path: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut keys_path = None;
        let mut from = None;
        let mut to = None;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--keys" => {
                    let v = args.get(i + 1).ok_or("--keys needs a path")?;
                    keys_path = Some(v.clone());
                    i += 2;
                }
                "--from" => {
                    let v = args.get(i + 1).ok_or("--from needs a number")?;
                    from = Some(v.parse::<i64>().map_err(|_| "--from must be a number")?);
                    i += 2;
                }
                "--to" => {
                    let v = args.get(i + 1).ok_or("--to needs a number")?;
                    to = Some(v.parse::<i64>().map_err(|_| "--to must be a number")?);
                    i += 2;
                }
                other => return Err(format!("unexpected argument {other:?}")),
            }
        }
        Ok(Self {
            keys_path,
            from,
            to,
        })
    }
}

/// Loads trusted verifying keys from a text file.
///
/// Format: one `key_id=<lowercase hex public key>` per line. `#` starts a comment.
/// Loads trusted verifying keys from a versioned key file (Alpha Closure A-3).
///
/// Supports the v1 format (`version=1` header, `key=<id>,ml-dsa-65,<hex>`) and the
/// legacy W3 format (`<id>=<hex>`). Rejects duplicate ids, unknown algorithms,
/// unsupported versions, corrupt records, empty files and over-permissive
/// permissions. Only **public** keys are ever loaded.
fn load_keys(path: &str) -> Result<KeySet, String> {
    crate::keyfile::load_key_file(Path::new(path))
        .map(|(set, loaded)| {
            eprintln!(
                "qshield verify-audit: loaded {} trusted public key(s) from {}",
                loaded.count, path
            );
            set
        })
        .map_err(|e| e.to_string())
}
async fn verify(url: &str, keys: &KeySet, opts: &Options) -> Result<IndependentReport, String> {
    let (client, connection) = url
        .parse::<tokio_postgres::Config>()
        .map_err(|_| "invalid database URL".to_owned())?
        .connect(tokio_postgres::NoTls)
        .await
        .map_err(|e| format!("cannot connect: {e}"))?;

    let handle = tokio::spawn(async move {
        let _ = connection.await;
    });

    let rows = fetch_events(&client, opts)
        .await
        .map_err(|e| format!("cannot read audit rows: {e}"))?;
    drop(client);
    let _ = handle.await;

    Ok(verify_independent(&rows, keys))
}

async fn fetch_events(
    client: &tokio_postgres::Client,
    opts: &Options,
) -> Result<Vec<EventRecord>, tokio_postgres::Error> {
    let from = opts.from.unwrap_or(1);
    let to = opts.to.unwrap_or(i64::MAX);

    // READ-ONLY: a single SELECT. Sequence, hashes, signature metadata and the
    // payload are needed to recompute the canonical hash.
    let rows = client
        .query(
            "SELECT sequence, event_id::text, event_type, actor,
                    round(extract(epoch from occurred_at) * 1000)::bigint AS occurred_ms,
                    payload, prev_hash, event_hash, signature, signing_key_id, signature_state
               FROM qshield.events
              WHERE sequence >= $1 AND sequence <= $2
              ORDER BY sequence",
            &[&from, &to],
        )
        .await?;

    Ok(rows
        .iter()
        .map(|r| {
            let state_text: String = r.get(10);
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
                signature_state: SignatureState::parse(&state_text)
                    .unwrap_or(SignatureState::Signed),
            }
        })
        .collect())
}

fn print_report(report: &IndependentReport) {
    println!("AUDIT CHAIN VERIFICATION (read-only)");
    println!("{}", "-".repeat(72));
    println!(
        "rows checked: {}   signed+verified: {}   unsigned: {}   missing_key: {}   invalid: {}",
        report.structural.checked,
        report.signatures_ok,
        report.unsigned,
        report.missing_keys,
        report.invalid_signatures
    );
    println!();

    for row in report.rows() {
        // Only the sequence, state and a short detail. Never the payload or actor.
        println!(
            "  seq {:<6} {:<20} {}",
            row.sequence,
            row.state.as_str(),
            row.detail
        );
    }

    println!();
    match report.aggregate() {
        "all_valid" => println!("RESULT: all_valid — every event is signed and verified"),
        "has_unsigned" => println!(
            "RESULT: has_unsigned — structure is sound but {} event(s) are NOT signed",
            report.unsigned
        ),
        _ => {
            if let Some(seq) = report.first_failure() {
                println!("RESULT: failed — first failure at sequence {seq}");
            } else {
                println!("RESULT: failed");
            }
        }
    }
    println!(
        "NOTE: chain structure, signature validity and key trust are checked separately; \
         a row passes only when all applicable checks pass."
    );
}
