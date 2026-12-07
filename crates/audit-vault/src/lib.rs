// SPDX-License-Identifier: Apache-2.0
//! # `qshield-audit-vault` — Batch 6a (chain foundation, unsigned lifecycle)
//!
//! ## What 6a owns
//!
//! The audit **hash chain foundation** and the **unsigned** event lifecycle:
//!
//! - canonical serialization for hashing ([`audit::canonical`]);
//! - the chain hash function and linkage rules ([`audit::chain`]);
//! - verification from persisted rows ([`audit::verify`]).
//!
//! ## What 6a deliberately does NOT own
//!
//! - **Signing** — provided by Batch 6b in `audit::signing`. It is a *trait*, so
//!   placeholder signature exists here. Unsigned is represented by `None`, never
//!   by a fabricated value.
//! - **The independent verifier CLI** — that is Batch 6c.
//!
//! ## Unsigned lifecycle (taskbook C1, §3.5.8, §4.9)
//!
//! An event appended during 6a has `signature = None` and `signing_key_id = None`
//! and is recorded as [`SignatureState::Unsigned`]. Nothing in this crate may ever
//! describe such an event as cryptographically verified; [`audit::verify`] reports
//! it as `unsigned`, which is distinct from `valid_signed`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod audit;
pub mod security_events;
pub mod vault;

pub use audit::canonical::{canonical_bytes, CanonicalEvent};
pub use audit::chain::{
    compute_event_hash, hash_event, ChainHead, EventRecord, SignatureState, DOMAIN_TAG,
    GENESIS_PREV_HASH, HASH_LEN,
};
pub use audit::independent::{verify_independent, IndependentReport, KeyResolver, KeySet, NoKeys};
pub use audit::signing::{
    sign_event, verify_event, SignError, SignedEvent, Signer, SIGNING_CONTEXT,
};
pub use audit::verify::{verify_rows, RowOutcome, VerifyReport, VerifyState};
