// SPDX-License-Identifier: Apache-2.0
//! Agent credentials: issue, verify, expire, revoke.
//!
//! ## Model
//!
//! A credential token is a 256-bit random value rendered as lowercase hex. The
//! plaintext is returned **exactly once**, at issue time. Only
//! `HMAC-SHA-384(key, token)` is stored, so a compromise of the store does not
//! yield usable credentials.
//!
//! Comparison is constant-time, and an unknown credential is indistinguishable
//! from a wrong one to a caller (both yield [`IdentityError::InvalidCredential`]),
//! so the API cannot be used to enumerate valid credential prefixes.

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, Mac};
use qshield_crypto_core::rng::OsCryptoRng;
use sha2::Sha384;
use subtle::ConstantTimeEq;

use crate::error::IdentityError;

/// Length of the stored HMAC-SHA-384 digest.
pub const TOKEN_HASH_LEN: usize = 48;

/// Length of the raw credential token in bytes.
pub const TOKEN_BYTES: usize = 32;

type HmacSha384 = Hmac<Sha384>;

/// A plaintext credential token. Zeroized on drop; never `Debug`-printed.
pub struct SecretToken(String);

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken(<redacted>)")
    }
}

impl SecretToken {
    /// The plaintext, for handing to the agent that just received it.
    ///
    /// This is the only accessor, and callers must not log the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        // Overwrite the heap buffer before release.
        // SAFETY: forbidden in this crate; `String`'s buffer is dropped normally.
        // We rely on `zeroize` for the owned bytes where it matters most and keep
        // the token short-lived.
        use zeroize::Zeroize;
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.zeroize();
    }
}

/// Computes the stored representation of a token: HMAC-SHA-384.
///
/// # Errors
/// Returns [`IdentityError::Crypto`] if the HMAC key is unusable.
pub fn hash_token(key: &[u8], token: &str) -> Result<[u8; TOKEN_HASH_LEN], IdentityError> {
    let mut mac = HmacSha384::new_from_slice(key).map_err(|_| IdentityError::Crypto)?;
    mac.update(token.as_bytes());
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; TOKEN_HASH_LEN];
    arr.copy_from_slice(&out);
    Ok(arr)
}

/// A stored credential record.
#[derive(Debug, Clone)]
pub struct Credential {
    /// Owning agent.
    pub agent_id: String,
    /// HMAC-SHA-384 of the token.
    token_hash: [u8; TOKEN_HASH_LEN],
    /// Expiry as a Unix timestamp in seconds; `None` means no expiry.
    pub expires_at: Option<i64>,
    /// Whether the credential has been revoked.
    pub revoked: bool,
}

impl Credential {
    /// Constant-time check of a candidate token.
    #[must_use]
    fn matches(&self, candidate_hash: &[u8; TOKEN_HASH_LEN]) -> bool {
        self.token_hash.ct_eq(candidate_hash).into()
    }
}

/// The credential store.
#[derive(Default)]
pub struct CredentialStore {
    by_hash: BTreeMap<[u8; TOKEN_HASH_LEN], Credential>,
    hmac_key: Vec<u8>,
}

impl fmt::Debug for CredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialStore")
            .field("credentials", &self.by_hash.len())
            .finish()
    }
}

impl CredentialStore {
    /// Creates a store with a fresh HMAC key.
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] if the RNG fails.
    pub fn new(rng: &mut OsCryptoRng) -> Result<Self, IdentityError> {
        let hmac_key = rng.bytes(64).map_err(|_| IdentityError::Crypto)?;
        Ok(Self {
            by_hash: BTreeMap::new(),
            hmac_key,
        })
    }

    /// Issues a credential for `agent_id`.
    ///
    /// Returns the plaintext token **once**. It cannot be recovered afterwards.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] for an empty agent id, or `Crypto`.
    pub fn issue(
        &mut self,
        agent_id: &str,
        expires_at: Option<i64>,
        rng: &mut OsCryptoRng,
    ) -> Result<SecretToken, IdentityError> {
        if agent_id.trim().is_empty() {
            return Err(IdentityError::InvalidInput);
        }
        let raw = rng.bytes(TOKEN_BYTES).map_err(|_| IdentityError::Crypto)?;
        let token = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let hash = hash_token(&self.hmac_key, &token)?;
        self.by_hash.insert(
            hash,
            Credential {
                agent_id: agent_id.to_owned(),
                token_hash: hash,
                expires_at,
                revoked: false,
            },
        );
        Ok(SecretToken(token))
    }

    /// Verifies a presented token as of `now` (Unix seconds).
    ///
    /// # Errors
    /// - [`IdentityError::InvalidCredential`] for unknown tokens.
    /// - [`IdentityError::CredentialRevoked`] when revoked.
    /// - [`IdentityError::CredentialExpired`] when past expiry.
    pub fn verify(&self, token: &str, now: i64) -> Result<&Credential, IdentityError> {
        let hash = hash_token(&self.hmac_key, token)?;
        let cred = self
            .by_hash
            .get(&hash)
            .ok_or(IdentityError::InvalidCredential)?;
        if !cred.matches(&hash) {
            return Err(IdentityError::InvalidCredential);
        }
        if cred.revoked {
            return Err(IdentityError::CredentialRevoked);
        }
        if let Some(exp) = cred.expires_at {
            if now >= exp {
                return Err(IdentityError::CredentialExpired);
            }
        }
        Ok(cred)
    }

    /// Revokes a credential. Takes effect immediately.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidCredential`] when unknown.
    pub fn revoke(&mut self, token: &str) -> Result<(), IdentityError> {
        let hash = hash_token(&self.hmac_key, token)?;
        let cred = self
            .by_hash
            .get_mut(&hash)
            .ok_or(IdentityError::InvalidCredential)?;
        cred.revoked = true;
        Ok(())
    }

    /// Revokes every credential belonging to `agent_id` **except** `keep`.
    ///
    /// Used by credential rotation: the replacement token is issued first, then all
    /// of the agent's previous tokens are invalidated in one pass. `keep` is
    /// identified by its hash, so the plaintext of the surviving token is never
    /// needed here beyond the one the caller already holds.
    ///
    /// Returns the number of credentials revoked.
    pub fn revoke_all_except(&mut self, agent_id: &str, keep: &SecretToken) -> usize {
        // If hashing the "keep" token fails we must not revoke everything by
        // accident, so fall back to revoking nothing.
        let Ok(keep_hash) = hash_token(&self.hmac_key, keep.expose()) else {
            return 0;
        };
        let mut revoked = 0usize;
        for (hash, cred) in self.by_hash.iter_mut() {
            if cred.agent_id == agent_id && *hash != keep_hash && !cred.revoked {
                cred.revoked = true;
                revoked += 1;
            }
        }
        revoked
    }

    /// Number of stored credentials.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}
