// SPDX-License-Identifier: Apache-2.0
//! HKDF-SHA-384 key derivation (RFC 5869).
//!
//! QuantumShield never uses raw shared secrets or passwords as encryption keys.
//! Every key is derived through HKDF with an explicit, structured `info`
//! string so that the *same* input key material cannot yield interchangeable
//! keys in two different roles (domain separation, RFC 5869 §3.2).
//!
//! ## Rationale for SHA-384
//!
//! SHA-384 gives 192-bit collision resistance, matching the ~192-bit classical
//! strength target of ML-KEM-768 / ML-DSA-65 (NIST category 3) and giving a
//! wide margin against Grover-assisted pre-image search.

use hkdf::Hkdf;
use sha2::Sha384;
use zeroize::Zeroize;

use crate::SecretBytes;
use qshield_common::error::{Error, Result};

/// The maximum output length of HKDF-SHA-384 in one expand call (255 × 48).
pub const MAX_OUTPUT_BYTES: usize = 255 * 48;

/// Derives `out.len()` bytes of key material using HKDF-SHA-384.
///
/// # Arguments
/// * `ikm` — input key material (e.g. an ML-KEM shared secret). May be empty
///   but this is discouraged; use `salt` instead.
/// * `salt` — non-secret random salt. Pass `None` to use a zero-filled salt of
///   hash-length as RFC 5869 permits, though an explicit salt is preferred.
/// * `info` — domain-separation string identifying the derived key's purpose.
///   Build one with [`Context::info`] rather than hand-writing it.
/// * `out_len` — number of bytes to derive, at most [`MAX_OUTPUT_BYTES`].
///
/// # Errors
/// Returns [`Error::Crypto`] when `out_len` exceeds [`MAX_OUTPUT_BYTES`].
pub fn derive_key(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out_len: usize,
) -> Result<SecretBytes> {
    if out_len > MAX_OUTPUT_BYTES {
        return Err(Error::Crypto("HKDF output length exceeds 255*HashLen"));
    }
    let hk = Hkdf::<Sha384>::new(salt, ikm);
    let mut okm = vec![0u8; out_len];
    hk.expand(info, &mut okm)
        .map_err(|_| Error::Crypto("HKDF expand failed"))?;
    let out = SecretBytes::new(okm.clone());
    okm.zeroize();
    Ok(out)
}

/// Structured domain-separation context for derived keys.
///
/// The rendered `info` is
/// `"QuantumShield/v1/{purpose}/{epoch}"`, an unambiguous prefix that cannot
/// collide with a context string from another protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context<'a> {
    /// Purpose label, e.g. `record-encryption`.
    pub purpose: &'a str,
    /// Protocol or key epoch, e.g. `2026-q1` or a key version number.
    pub epoch: &'a str,
}

impl<'a> Context<'a> {
    /// Creates a context.
    ///
    /// # Errors
    /// Returns [`Error::InvalidInput`] when either part is empty, contains a
    /// `/` (which would make the encoding ambiguous), or exceeds 64 bytes.
    pub fn new(purpose: &'a str, epoch: &'a str) -> Result<Self> {
        for (label, value) in [("purpose", purpose), ("epoch", epoch)] {
            if value.is_empty() {
                return Err(Error::invalid_input(format!("{label} must not be empty")));
            }
            if value.contains('/') {
                return Err(Error::invalid_input(format!(
                    "{label} must not contain '/' so the encoding stays unambiguous"
                )));
            }
            if value.len() > 64 {
                return Err(Error::invalid_input(format!("{label} is too long")));
            }
            if !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            {
                return Err(Error::invalid_input(format!(
                    "{label} may only contain ASCII alphanumerics, '-', '_' and '.'"
                )));
            }
        }
        Ok(Self { purpose, epoch })
    }

    /// Renders the HKDF `info` string.
    #[must_use]
    pub fn info(&self) -> String {
        format!("QuantumShield/v1/{}/{}", self.purpose, self.epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic() {
        let a = derive_key(b"ikm", Some(b"salt"), b"info", 32).unwrap();
        let b = derive_key(b"ikm", Some(b"salt"), b"info", 32).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn info_separates_domains() {
        let a = derive_key(b"ikm", Some(b"salt"), b"purpose-a", 32).unwrap();
        let b = derive_key(b"ikm", Some(b"salt"), b"purpose-b", 32).unwrap();
        assert_ne!(a, b, "different info must yield different keys");
    }

    #[test]
    fn salt_changes_output() {
        let a = derive_key(b"ikm", Some(b"salt-1"), b"i", 32).unwrap();
        let b = derive_key(b"ikm", Some(b"salt-2"), b"i", 32).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn length_is_respected() {
        for len in [0usize, 1, 16, 32, 48, 64, 128] {
            let k = derive_key(b"ikm", None, b"i", len).unwrap();
            assert_eq!(k.len(), len);
        }
    }

    #[test]
    fn oversized_output_is_rejected() {
        assert!(derive_key(b"ikm", None, b"i", MAX_OUTPUT_BYTES + 1).is_err());
        assert!(derive_key(b"ikm", None, b"i", MAX_OUTPUT_BYTES).is_ok());
    }

    #[test]
    fn output_is_redacted() {
        let k = derive_key(b"ikm", Some(b"s"), b"i", 32).unwrap();
        let dbg = format!("{k:?}");
        assert!(!dbg.contains(&hex::encode(k.expose())));
    }

    #[test]
    fn context_validates_and_renders() {
        let c = Context::new("record-encryption", "2026-q1").unwrap();
        assert_eq!(c.info(), "QuantumShield/v1/record-encryption/2026-q1");

        assert!(Context::new("", "x").is_err());
        assert!(Context::new("a/b", "x").is_err());
        assert!(Context::new("ok", "").is_err());
        assert!(Context::new("has space", "x").is_err());
        assert!(Context::new(&"x".repeat(65), "x").is_err());
    }

    #[test]
    fn contexts_distinguish_purposes() {
        let k1 = derive_key(
            &[1u8; 32],
            Some(&[2u8; 32]),
            Context::new("record-encryption", "v1")
                .unwrap()
                .info()
                .as_bytes(),
            32,
        )
        .unwrap();
        let k2 = derive_key(
            &[1u8; 32],
            Some(&[2u8; 32]),
            Context::new("manifest-signing", "v1")
                .unwrap()
                .info()
                .as_bytes(),
            48,
        )
        .unwrap();
        assert_ne!(k1.expose()[..32], k2.expose()[..32]);
    }
}
