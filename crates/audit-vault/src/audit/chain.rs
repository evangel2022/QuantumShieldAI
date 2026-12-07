// SPDX-License-Identifier: Apache-2.0
//! The audit hash chain: hash computation, linkage and the unsigned lifecycle.
//!
//! ## Contract (taskbook §4.2, C1, C2)
//!
//! - `event_hash = SHA-256(DOMAIN_TAG || prev_hash || sequence || canonical_bytes)`
//! - `sequence` is `last_sequence + 1`, allocated under the chain-head row lock.
//! - An unsigned event has `signature = None`, `signing_key_id = None` and
//!   [`SignatureState::Unsigned`]. **No fabricated signature value exists** — see
//!   [`SignatureState`].
//! - A failed append must never advance the chain head. This module only computes;
//!   atomicity is provided by the database transaction (§4.2).

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::audit::canonical::{canonical_bytes, CanonicalEvent};

/// Length of a chain hash.
pub const HASH_LEN: usize = 32;

/// Domain-separation tag, so an event hash can never collide with a hash computed
/// for another purpose from the same material.
pub const DOMAIN_TAG: &[u8] = b"QSHIELD-AUDIT-CHAIN-v1";

/// The genesis `prev_hash` for the first event (all-zero, 32 bytes).
pub const GENESIS_PREV_HASH: [u8; HASH_LEN] = [0u8; HASH_LEN];

/// The signature state of an event.
///
/// **Unsigned is `None`, never a placeholder.** `NullSigner`, zero-filled
/// signatures and any other fabricated value are unrepresentable in this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureState {
    /// No signature exists yet (Batch 6a). Explicitly **not** cryptographically verified.
    Unsigned,
    /// A real ML-DSA-65 signature is present (Batch 6b onward).
    Signed,
}

impl SignatureState {
    /// Stable database text value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureState::Unsigned => "unsigned",
            SignatureState::Signed => "signed",
        }
    }

    /// Parses the database text value.
    ///
    /// # Errors
    /// Returns `None` for any value other than `unsigned` or `signed`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "unsigned" => Some(SignatureState::Unsigned),
            "signed" => Some(SignatureState::Signed),
            _ => None,
        }
    }

    /// True only for a genuinely signed event. Unsigned is never "verified".
    #[must_use]
    pub fn is_verified_signed(self) -> bool {
        matches!(self, SignatureState::Signed)
    }
}

/// The singleton chain head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    /// Last committed sequence number (`0` before the first event).
    pub last_sequence: i64,
    /// Hash of the last committed event, or [`GENESIS_PREV_HASH`].
    pub last_hash: [u8; HASH_LEN],
}

impl Default for ChainHead {
    fn default() -> Self {
        Self::genesis()
    }
}

impl ChainHead {
    /// The genesis head.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            last_sequence: 0,
            last_hash: GENESIS_PREV_HASH,
        }
    }

    /// The **next** sequence number, computed under the row lock (C2).
    ///
    /// This is the entire sequence-allocation rule: no PostgreSQL sequence is
    /// involved, so a rollback consumes nothing.
    #[must_use]
    pub fn next_sequence(&self) -> i64 {
        self.last_sequence + 1
    }
}

/// A persisted audit event, as read back for verification.
#[derive(Debug, Clone)]
pub struct EventRecord {
    /// Chain position.
    pub sequence: i64,
    /// Event UUID text.
    pub event_id: String,
    /// Event type.
    pub event_type: String,
    /// Acting principal.
    pub actor: String,
    /// Occurrence time in Unix milliseconds.
    pub occurred_at_millis: i64,
    /// Payload JSON.
    pub payload: Value,
    /// Stored previous hash.
    pub prev_hash: Vec<u8>,
    /// Stored event hash.
    pub event_hash: Vec<u8>,
    /// Signature bytes, `None` when unsigned.
    pub signature: Option<Vec<u8>>,
    /// Signing key id, `None` when unsigned.
    pub signing_key_id: Option<String>,
    /// Stored signature state.
    pub signature_state: SignatureState,
}

/// Computes the chain hash for an event.
///
/// `event_hash = SHA-256(DOMAIN_TAG || prev_hash || sequence || canonical_bytes)`
#[must_use]
pub fn compute_event_hash(
    prev_hash: &[u8],
    sequence: i64,
    event: &CanonicalEvent<'_>,
) -> [u8; HASH_LEN] {
    let mut h = Sha256::new();
    h.update(DOMAIN_TAG);
    h.update(prev_hash);
    h.update(sequence.to_be_bytes());
    h.update(canonical_bytes(event));
    let digest = h.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Convenience wrapper building a [`CanonicalEvent`] and hashing it.
#[must_use]
pub fn hash_event(
    prev_hash: &[u8],
    sequence: i64,
    event_id: &str,
    event_type: &str,
    actor: &str,
    occurred_at_millis: i64,
    payload: &Value,
) -> [u8; HASH_LEN] {
    let ev = CanonicalEvent {
        event_id,
        event_type,
        actor,
        occurred_at_millis,
        payload,
    };
    compute_event_hash(prev_hash, sequence, &ev)
}
