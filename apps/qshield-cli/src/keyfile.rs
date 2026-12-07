// SPDX-License-Identifier: Apache-2.0
//! Trusted-key file loading for `qshield verify-audit` (Alpha Closure A-3).
//!
//! ## Format (versioned)
//!
//! ```text
//! # comments allowed
//! version=1
//! algorithm=ml-dsa-65
//! key=<key-id>,ml-dsa-65,<hex public key>[,expires=YYYY-MM-DD]
//! ```
//!
//! The legacy W3 form (`key_id=<hex>`, no header) is still accepted and treated as
//! v0 with an implicit `ml-dsa-65` algorithm, so existing files keep working.
//!
//! ## Trust rules (normative)
//!
//! | Rule | Behaviour |
//! |---|---|
//! | Only **public** keys are ever loaded | private key material is not accepted by any field |
//! | Duplicate key id | **rejected** (conflicting trust) |
//! | Unknown algorithm | **rejected** |
//! | Unsupported version | **rejected** |
//! | Corrupt hex / wrong length | **rejected** |
//! | Empty file | **rejected** — an empty trust set would silently make every row `missing_key` |
//! | Missing file | **rejected** |
//! | Permissions too permissive (Unix) | **rejected** |
//!
//! A public key supplied by a caller is **never** automatically trusted: it must be
//! present in this explicitly-provided trust file.

use std::collections::BTreeSet;
use std::path::Path;

use qshield_audit_vault::KeySet;
use qshield_crypto_core::sig::MlDsaVerifyingKey;

/// Current file format version.
pub const KEYFILE_VERSION: u32 = 1;

/// The only supported public-key algorithm.
pub const ALGORITHM: &str = "ml-dsa-65";

/// Why a key file was rejected. Messages are deliberately free of key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    /// The file could not be read.
    Unreadable,
    /// Group/other permission bits are set (Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    InsecurePermissions,
    /// The file has no key records.
    Empty,
    /// No `version=` line, or an unsupported value.
    UnsupportedVersion,
    /// An `algorithm=` line names something other than ml-dsa-65.
    UnsupportedAlgorithm,
    /// Two records share a key id.
    DuplicateKeyId,
    /// A record is syntactically invalid.
    MalformedRecord(usize),
    /// A public key fails to parse as ML-DSA-65.
    InvalidPublicKey(usize),
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyFileError::Unreadable => f.write_str("key file is not readable"),
            KeyFileError::InsecurePermissions => {
                f.write_str("key file permissions are too permissive (expected 0600/0400)")
            }
            KeyFileError::Empty => f.write_str("key file contains no trusted keys"),
            KeyFileError::UnsupportedVersion => f.write_str("unsupported key file version"),
            KeyFileError::UnsupportedAlgorithm => f.write_str("unsupported key algorithm"),
            KeyFileError::DuplicateKeyId => f.write_str("duplicate key id in key file"),
            KeyFileError::MalformedRecord(n) => {
                write!(f, "key file record {n} is malformed")
            }
            KeyFileError::InvalidPublicKey(n) => {
                write!(f, "key file record {n} is not a valid ML-DSA-65 public key")
            }
        }
    }
}

impl std::error::Error for KeyFileError {}

/// Number of keys loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedKeys {
    /// How many trusted keys were accepted.
    pub count: usize,
}

/// Loads a trusted-key file.
///
/// # Errors
/// Returns the first [`KeyFileError`] encountered. **A partial trust set is never
/// returned**: either the whole file is valid or nothing is trusted.
pub fn load_key_file(path: &Path) -> Result<(KeySet, LoadedKeys), KeyFileError> {
    let meta = std::fs::metadata(path).map_err(|_| KeyFileError::Unreadable)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(KeyFileError::InsecurePermissions);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }

    let text = std::fs::read_to_string(path).map_err(|_| KeyFileError::Unreadable)?;
    parse(&text)
}

/// Parses key-file text. Exposed for tests.
///
/// # Errors
/// See [`KeyFileError`].
pub fn parse(text: &str) -> Result<(KeySet, LoadedKeys), KeyFileError> {
    let mut version_seen = false;
    let mut algorithm_ok = true;
    let mut legacy_mode = true;
    let mut set = KeySet::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut any = false;

    let mut record_no = 0usize;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        record_no += 1;

        // Header lines.
        if let Some(v) = line.strip_prefix("version=") {
            let n: u32 = v
                .trim()
                .parse()
                .map_err(|_| KeyFileError::UnsupportedVersion)?;
            if n != KEYFILE_VERSION {
                return Err(KeyFileError::UnsupportedVersion);
            }
            version_seen = true;
            legacy_mode = false;
            continue;
        }
        if let Some(v) = line.strip_prefix("algorithm=") {
            if !v.trim().eq_ignore_ascii_case(ALGORITHM) {
                return Err(KeyFileError::UnsupportedAlgorithm);
            }
            algorithm_ok = true;
            legacy_mode = false;
            continue;
        }

        // Key records.
        let (id, algo, hex) = if let Some(rest) = line.strip_prefix("key=") {
            let parts: Vec<&str> = rest.split(',').collect();
            if parts.len() < 2 {
                return Err(KeyFileError::MalformedRecord(record_no));
            }
            let id = parts[0].trim().to_owned();
            let algo = parts[1].trim().to_owned();
            let hex = parts
                .get(2)
                .map(|s| s.trim().to_owned())
                .ok_or(KeyFileError::MalformedRecord(record_no))?;
            (id, Some(algo), hex)
        } else if let Some((k, v)) = line.split_once('=') {
            // Legacy form: key_id=<hex>
            (k.trim().to_owned(), None, v.trim().to_owned())
        } else {
            return Err(KeyFileError::MalformedRecord(record_no));
        };

        if id.is_empty() {
            return Err(KeyFileError::MalformedRecord(record_no));
        }
        if let Some(a) = algo {
            if !a.eq_ignore_ascii_case(ALGORITHM) {
                return Err(KeyFileError::UnsupportedAlgorithm);
            }
        }
        if !algorithm_ok {
            return Err(KeyFileError::UnsupportedAlgorithm);
        }

        // Duplicate ids are a trust conflict, never "last one wins".
        if !ids.insert(id.clone()) {
            return Err(KeyFileError::DuplicateKeyId);
        }

        let bytes = decode_hex(&hex).ok_or(KeyFileError::MalformedRecord(record_no))?;
        let vk = MlDsaVerifyingKey::from_bytes(&bytes)
            .map_err(|_| KeyFileError::InvalidPublicKey(record_no))?;
        set.add(id, vk);
        any = true;
    }

    // A v1 file must declare its version; legacy files are tolerated.
    if !legacy_mode && !version_seen {
        return Err(KeyFileError::UnsupportedVersion);
    }
    if !any {
        return Err(KeyFileError::Empty);
    }

    let count = set.len();
    Ok((set, LoadedKeys { count }))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use qshield_audit_vault::KeyResolver;
    use qshield_crypto_core::rng::OsCryptoRng;
    use qshield_crypto_core::sig::MlDsaSigningKey;

    fn hex_pub(rng: &mut OsCryptoRng) -> String {
        let (_sk, vk) = MlDsaSigningKey::generate(rng).unwrap();
        vk.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn v1_single_key_loads() {
        let mut rng = OsCryptoRng::new();
        let h = hex_pub(&mut rng);
        let text = format!("version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,{h}\n");
        let (set, loaded) = parse(&text).unwrap();
        assert_eq!(loaded.count, 1);
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn multiple_keys_load() {
        let mut rng = OsCryptoRng::new();
        let (h1, h2) = (hex_pub(&mut rng), hex_pub(&mut rng));
        let text = format!(
            "version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,{h1}\nkey=k2,ml-dsa-65,{h2}\n"
        );
        let (set, loaded) = parse(&text).unwrap();
        assert_eq!(loaded.count, 2);
        assert_eq!(set.len(), 2);
        assert!(set.resolve("k1").is_some());
        assert!(set.resolve("k2").is_some());
        assert!(set.resolve("k3").is_none());
    }

    #[test]
    fn duplicate_key_id_rejected() {
        let mut rng = OsCryptoRng::new();
        let (h1, h2) = (hex_pub(&mut rng), hex_pub(&mut rng));
        let text = format!(
            "version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,{h1}\nkey=k1,ml-dsa-65,{h2}\n"
        );
        assert_eq!(parse(&text).unwrap_err(), KeyFileError::DuplicateKeyId);
    }

    #[test]
    fn unsupported_version_rejected() {
        let mut rng = OsCryptoRng::new();
        let h = hex_pub(&mut rng);
        let text = format!("version=2\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,{h}\n");
        assert_eq!(parse(&text).unwrap_err(), KeyFileError::UnsupportedVersion);
    }

    #[test]
    fn unsupported_algorithm_rejected() {
        let mut rng = OsCryptoRng::new();
        let h = hex_pub(&mut rng);
        let text = format!("version=1\nalgorithm=ml-dsa-65\nkey=k1,rsa-2048,{h}\n");
        assert_eq!(
            parse(&text).unwrap_err(),
            KeyFileError::UnsupportedAlgorithm
        );

        let text2 = format!("version=1\nalgorithm=ed25519\nkey=k1,ml-dsa-65,{h}\n");
        assert_eq!(
            parse(&text2).unwrap_err(),
            KeyFileError::UnsupportedAlgorithm
        );
    }

    #[test]
    fn empty_file_rejected() {
        assert_eq!(parse("").unwrap_err(), KeyFileError::Empty);
        assert_eq!(
            parse("# only comments\n\n").unwrap_err(),
            KeyFileError::Empty
        );
    }

    #[test]
    fn corrupt_hex_rejected() {
        let text = "version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,zzzz\n";
        assert!(matches!(
            parse(text).unwrap_err(),
            KeyFileError::MalformedRecord(_)
        ));
    }

    #[test]
    fn wrong_length_key_rejected() {
        let text = "version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,00ff\n";
        assert!(matches!(
            parse(text).unwrap_err(),
            KeyFileError::InvalidPublicKey(_)
        ));
    }

    #[test]
    fn legacy_format_still_supported() {
        // W3 compatibility: `key_id=<hex>` with no header.
        let mut rng = OsCryptoRng::new();
        let h = hex_pub(&mut rng);
        let text = format!("k1={h}\n");
        let (set, loaded) = parse(&text).unwrap();
        assert_eq!(loaded.count, 1);
        assert!(set.resolve("k1").is_some());
    }

    #[test]
    fn missing_file_rejected() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_key_file(&dir.path().join("nope")).unwrap_err(),
            KeyFileError::Unreadable
        );
    }

    #[test]
    fn error_messages_contain_no_key_material() {
        let mut rng = OsCryptoRng::new();
        let h = hex_pub(&mut rng);
        let text =
            format!("version=1\nalgorithm=ml-dsa-65\nkey=k1,ml-dsa-65,{h}\nkey=k1,ml-dsa-65,{h}\n");
        let err = parse(&text).unwrap_err();
        let msg = format!("{err}");
        assert!(!msg.contains(&h[..16]), "error leaked key bytes: {msg}");
    }
}
