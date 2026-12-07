// SPDX-License-Identifier: Apache-2.0
//! # `qshield-identity-security` — Batch 2
//!
//! Agent identity, credential handling, tool permissions, and key lifecycle.
//!
//! ## Security contract (taskbook §6 Batch 2)
//!
//! | Requirement | How it is met |
//! |---|---|
//! | No API returns raw private key bytes | Key material lives in [`keys::KeyMaterial`], which exposes only a sign operation; there is no accessor returning bytes |
//! | Credentials stored as HMAC-SHA-384 hashes | [`credentials::hash_token`] — the plaintext token is returned **once**, at issue time, and never stored |
//! | Revocation immediate | [`credentials::CredentialStore::revoke`] and [`permissions::PermissionStore::revoke`] take effect on the next check |
//! | Constant-time comparison | All secret comparisons use `subtle::ConstantTimeEq` |
//! | Key material never in logs | Every type's `Debug` is hand-written to redact secrets |
//!
//! ## Scope
//!
//! This batch implements the **in-memory reference model** plus the persistence
//! seam. Wiring to PostgreSQL tables (`keys`, `agents`, `agent_credentials`, ...)
//! is done through the `persistence` crate by the daemon; the tables themselves
//! are created by migration `02xx_identity.sql` owned by this batch.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod agents;
pub mod credentials;
pub mod error;
pub mod kek;
pub mod keys;
pub mod permissions;
pub mod security;

pub use error::IdentityError;
