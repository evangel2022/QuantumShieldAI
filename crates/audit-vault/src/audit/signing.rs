// SPDX-License-Identifier: Apache-2.0
//! Audit signing (Batch 6b).
//!
//! ## What 6b adds
//!
//! Real ML-DSA-65 signing over the event hash produced by 6a, and the legal
//! `unsigned -> signed` state transition. It plugs into the **existing 6a append
//! path**: the hash is computed in Rust exactly as 6a does, then signed, then the
//! signature and key id are passed to `qshield.audit_append`.
//!
//! ## Absolute prohibitions (contract C1)
//!
//! - There is **no `NullSigner`**, no zero-filled signature and no placeholder.
//!   Unsigned is `None`; it is never a fabricated value.
//! - A signing failure **must** deny the append. It must never be recorded as a
//!   success, and must never silently fall back to unsigned.
//! - The private key is never exposed as bytes: [`Signer`] has no accessor for it.
//!
//! ## Boundary with Batch 6c
//!
//! This module verifies an individual signature. It does **not** implement the
//! standalone chain verifier or CLI; that is 6c.

use qshield_crypto_core::sig::{MlDsaVerifyingKey, SIGNATURE_BYTES};

use crate::audit::chain::{SignatureState, HASH_LEN};

/// Context string bound into every ML-DSA-65 signature.
///
/// Fixing this makes signatures non-transferable: a signature produced for an
/// audit event cannot be replayed as a signature over anything else.
pub const SIGNING_CONTEXT: &[u8] = b"QSHIELD-AUDIT-SIG-v1";

/// Errors from signing.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SignError {
    /// The signer is not configured. Appending must then be refused, not downgraded.
    #[error("no signing key available")]
    NoKey,

    /// The key is retired or revoked and may not sign.
    #[error("signing key unavailable for signing")]
    KeyUnavailable,

    /// The cryptographic operation failed.
    #[error("signing failed")]
    Crypto,

    /// A signature failed verification.
    #[error("signature verification failed")]
    InvalidSignature,
}

/// A signer for audit events.
///
/// Implementations live outside this crate (the daemon adapter backed by
/// `identity-security`), which is what keeps `audit-vault` free of any dependency
/// on key management and breaks the B2/B6 cycle.
pub trait Signer: Send + Sync + std::fmt::Debug {
    /// Identifier of the key that will be used. Stored beside the signature.
    fn key_id(&self) -> &str;

    /// Signs a 32-byte event hash in the audit context.
    ///
    /// # Errors
    /// [`SignError::NoKey`] / [`SignError::KeyUnavailable`] / [`SignError::Crypto`].
    fn sign_hash(&self, event_hash: &[u8; HASH_LEN]) -> Result<Vec<u8>, SignError>;
}

/// A signature ready to be persisted alongside an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEvent {
    /// The ML-DSA-65 signature (always exactly [`SIGNATURE_BYTES`] long).
    pub signature: Vec<u8>,
    /// The key id used.
    pub signing_key_id: String,
    /// Always [`SignatureState::Signed`].
    pub state: SignatureState,
}

/// Signs an event hash, enforcing the state-transition contract.
///
/// This is the **only** sanctioned way to move an event from unsigned to signed.
///
/// # Errors
/// - [`SignError::Crypto`] if the signature length is wrong for ML-DSA-65.
/// - Any [`SignError`] from the signer; the caller must then **deny the append**.
pub fn sign_event(
    signer: &dyn Signer,
    event_hash: &[u8; HASH_LEN],
) -> Result<SignedEvent, SignError> {
    let key_id = signer.key_id();
    if key_id.trim().is_empty() {
        return Err(SignError::NoKey);
    }
    let signature = signer.sign_hash(event_hash)?;

    // Never accept a fabricated or malformed signature: an incorrect length is a
    // defect, not something to pad, zero-fill or otherwise "repair".
    if signature.len() != SIGNATURE_BYTES {
        return Err(SignError::Crypto);
    }
    // Reject the degenerate all-zero signature explicitly. It can never be a real
    // ML-DSA-65 signature, and C1 names zero-filled signatures as forbidden.
    if signature.iter().all(|b| *b == 0) {
        return Err(SignError::Crypto);
    }

    Ok(SignedEvent {
        signature,
        signing_key_id: key_id.to_owned(),
        state: SignatureState::Signed,
    })
}

/// Verifies a signature over an event hash using the recorded key id.
///
/// # Errors
/// Returns [`SignError::InvalidSignature`] when it does not verify. The caller may
/// not treat any error as success.
pub fn verify_event(
    verifying: &MlDsaVerifyingKey,
    event_hash: &[u8; HASH_LEN],
    signature: &[u8],
) -> Result<(), SignError> {
    verifying
        .verify(event_hash, SIGNING_CONTEXT, signature)
        .map_err(|_| SignError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedSigner {
        key: String,
        out: Vec<u8>,
    }

    impl std::fmt::Debug for FixedSigner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FixedSigner(<redacted>)")
        }
    }

    impl Signer for FixedSigner {
        fn key_id(&self) -> &str {
            &self.key
        }
        fn sign_hash(&self, _h: &[u8; HASH_LEN]) -> Result<Vec<u8>, SignError> {
            Ok(self.out.clone())
        }
    }

    #[test]
    fn short_signature_is_rejected_not_padded() {
        let s = FixedSigner {
            key: "k".into(),
            out: vec![7u8; 10],
        };
        assert_eq!(sign_event(&s, &[0u8; 32]), Err(SignError::Crypto));
    }

    #[test]
    fn zero_filled_signature_is_rejected() {
        let s = FixedSigner {
            key: "k".into(),
            out: vec![0u8; SIGNATURE_BYTES],
        };
        assert_eq!(sign_event(&s, &[0u8; 32]), Err(SignError::Crypto));
    }

    #[test]
    fn empty_key_id_is_rejected() {
        let s = FixedSigner {
            key: "  ".into(),
            out: vec![1u8; SIGNATURE_BYTES],
        };
        assert_eq!(sign_event(&s, &[0u8; 32]), Err(SignError::NoKey));
    }

    #[test]
    fn correct_length_signature_marks_event_signed() {
        let s = FixedSigner {
            key: "audit-key".into(),
            out: vec![3u8; SIGNATURE_BYTES],
        };
        let signed = sign_event(&s, &[9u8; 32]).unwrap();
        assert_eq!(signed.state, SignatureState::Signed);
        assert_eq!(signed.state.as_str(), "signed");
        assert_eq!(signed.signing_key_id, "audit-key");
    }
}
