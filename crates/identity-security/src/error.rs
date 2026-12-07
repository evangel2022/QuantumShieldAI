// SPDX-License-Identifier: Apache-2.0
//! Identity and key errors.
//!
//! Every variant is safe to display: no key material, no token plaintext, no SQL.

use thiserror::Error;

/// Errors from the identity subsystem.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// The agent identity does not exist.
    #[error("unknown agent")]
    UnknownAgent,

    /// The agent identity has been revoked.
    #[error("agent revoked")]
    AgentRevoked,

    /// The credential is not recognised.
    #[error("invalid credential")]
    InvalidCredential,

    /// The credential exists but has expired.
    #[error("credential expired")]
    CredentialExpired,

    /// The credential has been revoked.
    #[error("credential revoked")]
    CredentialRevoked,

    /// The requested operation is not permitted for this agent.
    #[error("permission denied")]
    PermissionDenied,

    /// The key does not exist.
    #[error("unknown key")]
    UnknownKey,

    /// The key has been retired and may no longer sign.
    #[error("key retired")]
    KeyRetired,

    /// The key has been revoked.
    #[error("key revoked")]
    KeyRevoked,

    /// Cryptographic operation failed.
    #[error("cryptographic operation failed")]
    Crypto,

    /// Input was structurally invalid.
    #[error("invalid input")]
    InvalidInput,

    /// The backing store failed.
    #[error("identity store unavailable")]
    Unavailable,
}
