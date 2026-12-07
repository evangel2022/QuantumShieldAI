// SPDX-License-Identifier: Apache-2.0
//! Independent audit-chain verifier (Batch 6c).
//!
//! ## Distinctions the verifier must NOT conflate
//!
//! The contract requires four *separate* judgements:
//!
//! 1. **Chain structural validity** — sequence contiguity, `prev_hash` linkage,
//!    hash recomputation.
//! 2. **Signature validity** — the ML-DSA-65 signature verifies under the key that
//!    the row *nominates*.
//! 3. **Key trustworthiness** — the nominating key id is one the verifier actually
//!    trusts (resolved from a key set, and not revoked).
//! 4. **Unsigned status** — the row has no signature at all; it is **not** verified.
//!
//! A row passes only when **all applicable** checks pass. Passing (1) alone is
//! never reported as success.
//!
//! ## Read-only
//!
//! This module performs no writes and never re-signs or repairs a row.

use qshield_crypto_core::sig::MlDsaVerifyingKey;

use crate::audit::chain::{EventRecord, SignatureState, HASH_LEN};
use crate::audit::signing::{verify_event, SignError};
use crate::audit::verify::{verify_rows, RowOutcome, VerifyReport, VerifyState};

/// Resolves a signing key id to a trusted ML-DSA-65 verifying key.
///
/// Implementations are supplied by the caller (the CLI loads them from a key
/// file); the verifier never invents or derives keys.
pub trait KeyResolver {
    /// Returns the verifying key for `key_id`, or `None` when unknown/revoked.
    fn resolve(&self, key_id: &str) -> Option<MlDsaVerifyingKey>;
}

/// An in-memory key set, used by the CLI and by tests.
#[derive(Debug, Default)]
pub struct KeySet {
    keys: std::collections::BTreeMap<String, MlDsaVerifyingKey>,
}

impl KeySet {
    /// An empty key set. Every signed row will then report `missing_key`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted key.
    pub fn add(&mut self, key_id: impl Into<String>, key: MlDsaVerifyingKey) {
        self.keys.insert(key_id.into(), key);
    }

    /// Number of trusted keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when no keys are trusted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl KeyResolver for KeySet {
    fn resolve(&self, key_id: &str) -> Option<MlDsaVerifyingKey> {
        self.keys.get(key_id).cloned()
    }
}

/// A key set that trusts nothing. Every signed row is `missing_key`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoKeys;

impl KeyResolver for NoKeys {
    fn resolve(&self, _key_id: &str) -> Option<MlDsaVerifyingKey> {
        None
    }
}

/// The result of an independent verification run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentReport {
    /// Structural verification result (6a logic).
    pub structural: VerifyReport,
    /// Number of rows whose signature verified under a trusted key.
    pub signatures_ok: usize,
    /// Number of rows reported `missing_key`.
    pub missing_keys: usize,
    /// Number of rows reported `invalid_signature`.
    pub invalid_signatures: usize,
    /// Number of unsigned rows.
    pub unsigned: usize,
    /// True only when **every** row is structurally valid AND signed AND verified
    /// under a trusted key.
    pub fully_verified: bool,
}

impl IndependentReport {
    /// Aggregate label: `all_valid` / `has_unsigned` / `failed`.
    #[must_use]
    pub fn aggregate(&self) -> &'static str {
        if self.structural.failed() {
            "failed"
        } else if self.unsigned > 0 {
            "has_unsigned"
        } else if self.fully_verified {
            "all_valid"
        } else {
            "failed"
        }
    }

    /// CLI exit code per the contract: 0 / 1 / 2 / 3.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self
            .structural
            .rows
            .iter()
            .any(|r| r.state == VerifyState::VerificationError)
        {
            3
        } else if self.structural.failed() {
            1
        } else if self.unsigned > 0 {
            2
        } else if self.fully_verified {
            0
        } else {
            1
        }
    }

    /// The first failing sequence, if any.
    #[must_use]
    pub fn first_failure(&self) -> Option<i64> {
        self.structural.first_failure()
    }

    /// Per-row outcomes.
    #[must_use]
    pub fn rows(&self) -> &[RowOutcome] {
        &self.structural.rows
    }
}

/// Verifies a chain from persisted rows, including signatures.
///
/// Structural checks come first; then, for each **structurally valid** row, the
/// signature is checked against the key the row nominates. A row whose key cannot
/// be resolved is `missing_key` — never silently treated as verified.
#[must_use]
pub fn verify_independent(rows: &[EventRecord], keys: &dyn KeyResolver) -> IndependentReport {
    let structural = verify_rows(rows);

    let mut signatures_ok = 0usize;
    let mut missing_keys = 0usize;
    let mut invalid_signatures = 0usize;
    let mut unsigned = 0usize;
    let mut upgraded: Vec<RowOutcome> = Vec::with_capacity(structural.rows.len());

    for (idx, outcome) in structural.rows.iter().enumerate() {
        // Only rows that reached a signature-checkable state are re-examined.
        if outcome.state != VerifyState::Unsigned
            && outcome.state != VerifyState::InvalidSignature
            && outcome.state != VerifyState::ValidSigned
        {
            upgraded.push(outcome.clone());
            continue;
        }

        let Some(row) = rows.get(idx) else {
            upgraded.push(outcome.clone());
            continue;
        };

        match row.signature_state {
            SignatureState::Unsigned => {
                // Structurally fine, but explicitly NOT verified.
                unsigned += 1;
                upgraded.push(RowOutcome {
                    sequence: row.sequence,
                    state: VerifyState::Unsigned,
                    detail: "unsigned (not cryptographically verified)",
                });
            }
            SignatureState::Signed => {
                let Some(key_id) = row.signing_key_id.as_deref() else {
                    missing_keys += 1;
                    upgraded.push(RowOutcome {
                        sequence: row.sequence,
                        state: VerifyState::MissingKey,
                        detail: "signed row has no signing_key_id",
                    });
                    continue;
                };
                let Some(vk) = keys.resolve(key_id) else {
                    // Nominating a key we do not trust is NOT success.
                    missing_keys += 1;
                    upgraded.push(RowOutcome {
                        sequence: row.sequence,
                        state: VerifyState::MissingKey,
                        detail: "signing key id is not in the trusted key set",
                    });
                    continue;
                };
                let Some(sig) = row.signature.as_deref() else {
                    invalid_signatures += 1;
                    upgraded.push(RowOutcome {
                        sequence: row.sequence,
                        state: VerifyState::InvalidSignature,
                        detail: "signed row has no signature bytes",
                    });
                    continue;
                };

                let hash = to_hash(&row.event_hash);
                match hash {
                    Some(h) => match verify_event(&vk, &h, sig) {
                        Ok(()) => {
                            signatures_ok += 1;
                            upgraded.push(RowOutcome {
                                sequence: row.sequence,
                                state: VerifyState::ValidSigned,
                                detail: "hash + linkage + signature verified",
                            });
                        }
                        Err(SignError::InvalidSignature) => {
                            invalid_signatures += 1;
                            upgraded.push(RowOutcome {
                                sequence: row.sequence,
                                state: VerifyState::InvalidSignature,
                                detail: "signature does not verify under the nominated key",
                            });
                        }
                        Err(_) => {
                            upgraded.push(RowOutcome {
                                sequence: row.sequence,
                                state: VerifyState::VerificationError,
                                detail: "signature verification could not complete",
                            });
                        }
                    },
                    None => upgraded.push(RowOutcome {
                        sequence: row.sequence,
                        state: VerifyState::MalformedRecord,
                        detail: "stored event_hash is not 32 bytes",
                    }),
                }
            }
        }
    }

    let structural = VerifyReport {
        checked: structural.checked,
        rows: upgraded,
    };

    let fully_verified = !structural.failed()
        && !structural.rows.is_empty()
        && unsigned == 0
        && signatures_ok == structural.rows.len();

    IndependentReport {
        structural,
        signatures_ok,
        missing_keys,
        invalid_signatures,
        unsigned,
        fully_verified,
    }
}

fn to_hash(bytes: &[u8]) -> Option<[u8; HASH_LEN]> {
    if bytes.len() != HASH_LEN {
        return None;
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(bytes);
    Some(out)
}
