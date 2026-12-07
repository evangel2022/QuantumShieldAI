// SPDX-License-Identifier: Apache-2.0
//! Verification from persisted rows (Batch 6a scope).
//!
//! This module recomputes hashes and linkage **from the rows alone**. It does not
//! contact a daemon and does not trust any reported state.
//!
//! ## Batch 6a boundary
//!
//! Signature **verification** requires ML-DSA-65 public keys and is Batch 6b's
//! responsibility. In 6a an event can only be `unsigned`, so this verifier:
//!
//! - fully checks hash recomputation and linkage;
//! - reports `unsigned` distinctly from any failure;
//! - reports a present-but-unverifiable signature as [`VerifyState::InvalidSignature`]
//!   rather than assuming it is good, because 6a has no signer to validate it with.
//!
//! The six-state output vocabulary of §4.9.5 is defined here so 6c can reuse it.

use crate::audit::canonical::CanonicalEvent;
use crate::audit::chain::{compute_event_hash, EventRecord, SignatureState, GENESIS_PREV_HASH};

/// Per-row verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyState {
    /// Hash recomputes, linkage holds, and a signature is present.
    ///
    /// NOTE: in 6a this state is unreachable, because 6a cannot produce or check
    /// a signature. It is defined for 6b/6c.
    ValidSigned,
    /// Hash recomputes and linkage holds, but the row is unsigned.
    Unsigned,
    /// A signature is present but could not be verified.
    InvalidSignature,
    /// The row references a key that cannot be resolved.
    MissingKey,
    /// The row is structurally inconsistent (wrong lengths, broken linkage data).
    MalformedRecord,
    /// The verifier could not complete a check.
    VerificationError,
}

impl VerifyState {
    /// Stable machine-readable label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyState::ValidSigned => "valid_signed",
            VerifyState::Unsigned => "unsigned",
            VerifyState::InvalidSignature => "invalid_signature",
            VerifyState::MissingKey => "missing_key",
            VerifyState::MalformedRecord => "malformed_record",
            VerifyState::VerificationError => "verification_error",
        }
    }

    /// Whether this state counts as a hard failure.
    #[must_use]
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            VerifyState::InvalidSignature
                | VerifyState::MissingKey
                | VerifyState::MalformedRecord
                | VerifyState::VerificationError
        )
    }
}

/// One row's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowOutcome {
    /// Chain position.
    pub sequence: i64,
    /// Outcome state.
    pub state: VerifyState,
    /// Short, non-sensitive explanation.
    pub detail: &'static str,
}

/// Aggregate verification report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Per-row outcomes, in sequence order.
    pub rows: Vec<RowOutcome>,
    /// Number of rows checked.
    pub checked: usize,
}

impl VerifyReport {
    /// True when every row is `ValidSigned`. An unsigned chain is **not** valid.
    #[must_use]
    pub fn all_valid(&self) -> bool {
        self.checked > 0
            && self
                .rows
                .iter()
                .all(|r| r.state == VerifyState::ValidSigned)
    }

    /// True when structure is sound but at least one row is unsigned.
    #[must_use]
    pub fn has_unsigned(&self) -> bool {
        self.rows.iter().any(|r| r.state == VerifyState::Unsigned)
    }

    /// True when any row failed.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.rows.iter().any(|r| r.state.is_failure())
    }

    /// Aggregate label.
    #[must_use]
    pub fn aggregate(&self) -> &'static str {
        if self.failed() {
            "failed"
        } else if self.has_unsigned() {
            "has_unsigned"
        } else if self.all_valid() {
            "all_valid"
        } else {
            "empty"
        }
    }

    /// Exit code for the CLI contract (§4.9.5).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self
            .rows
            .iter()
            .any(|r| r.state == VerifyState::VerificationError)
        {
            3
        } else if self.failed() {
            1
        } else if self.has_unsigned() {
            2
        } else if self.all_valid() {
            0
        } else {
            3
        }
    }

    /// The first failing sequence, if any.
    #[must_use]
    pub fn first_failure(&self) -> Option<i64> {
        self.rows
            .iter()
            .find(|r| r.state.is_failure())
            .map(|r| r.sequence)
    }
}

/// Verifies a full chain from persisted rows.
///
/// Checks, per row: structural validity, hash recomputation, `prev_hash` linkage
/// to the previous row, and signature presence consistency.
#[must_use]
pub fn verify_rows(rows: &[EventRecord]) -> VerifyReport {
    let mut outcomes = Vec::with_capacity(rows.len());
    let mut expected_prev: Vec<u8> = GENESIS_PREV_HASH.to_vec();

    for (idx, row) in rows.iter().enumerate() {
        // Structural checks first.
        if row.prev_hash.len() != 32 || row.event_hash.len() != 32 {
            outcomes.push(RowOutcome {
                sequence: row.sequence,
                state: VerifyState::MalformedRecord,
                detail: "hash field is not 32 bytes",
            });
            // Cannot continue meaningfully; record and stop.
            break;
        }

        // Sequence continuity: a gap is indistinguishable from deletion.
        let expected_seq = idx as i64 + 1;
        if row.sequence != expected_seq {
            outcomes.push(RowOutcome {
                sequence: row.sequence,
                state: VerifyState::MalformedRecord,
                detail: "sequence is not contiguous (gap or reorder)",
            });
            break;
        }

        // Linkage to previous row.
        if row.prev_hash != expected_prev {
            outcomes.push(RowOutcome {
                sequence: row.sequence,
                state: VerifyState::MalformedRecord,
                detail: "prev_hash does not link to previous event",
            });
            break;
        }

        // Hash recomputation.
        let canonical = CanonicalEvent {
            event_id: &row.event_id,
            event_type: &row.event_type,
            actor: &row.actor,
            occurred_at_millis: row.occurred_at_millis,
            payload: &row.payload,
        };
        let recomputed = compute_event_hash(&row.prev_hash, row.sequence, &canonical);
        if recomputed.as_slice() != row.event_hash.as_slice() {
            outcomes.push(RowOutcome {
                sequence: row.sequence,
                state: VerifyState::MalformedRecord,
                detail: "recomputed event_hash does not match stored value",
            });
            break;
        }

        // Signature state consistency.
        let state = match (row.signature_state, &row.signature, &row.signing_key_id) {
            (SignatureState::Unsigned, None, None) => VerifyState::Unsigned,
            (SignatureState::Unsigned, _, _) => {
                outcomes.push(RowOutcome {
                    sequence: row.sequence,
                    state: VerifyState::MalformedRecord,
                    detail: "unsigned row carries signature material",
                });
                break;
            }
            (SignatureState::Signed, Some(_), Some(_)) => VerifyState::InvalidSignature,
            (SignatureState::Signed, Some(_), None) => {
                outcomes.push(RowOutcome {
                    sequence: row.sequence,
                    state: VerifyState::MissingKey,
                    detail: "signed row has no signing_key_id",
                });
                break;
            }
            (SignatureState::Signed, None, _) => {
                outcomes.push(RowOutcome {
                    sequence: row.sequence,
                    state: VerifyState::MalformedRecord,
                    detail: "signed row has no signature",
                });
                break;
            }
        };

        outcomes.push(RowOutcome {
            sequence: row.sequence,
            state,
            detail: match state {
                VerifyState::Unsigned => "unsigned (not cryptographically verified)",
                VerifyState::InvalidSignature => {
                    "signature present but unverifiable in 6a (signing is 6b)"
                }
                _ => "ok",
            },
        });

        expected_prev = row.event_hash.clone();
    }

    VerifyReport {
        checked: outcomes.len(),
        rows: outcomes,
    }
}
