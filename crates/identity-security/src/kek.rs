// SPDX-License-Identifier: Apache-2.0
//! Master Key / KEK handling for the model vault (Alpha Closure A-4, Option C).
//!
//! ## What this module is
//!
//! The **root of trust** for vault data encryption: an AES-256-GCM key read from a
//! **host-protected key file** that is bind-mounted read-only into the daemon
//! container. It wraps and unwraps per-model **DEKs**; it never touches model
//! plaintext directly.
//!
//! ## Key taxonomy (enforced, not merely documented)
//!
//! | Key | Algorithm | This module |
//! |---|---|---|
//! | Audit Signing Key | ML-DSA-65 (signature) | **not used here** |
//! | **Master Key / KEK** | AES-256-GCM | loaded and used for wrap/unwrap |
//! | Vault DEK | AES-256-GCM | wrapped/unwrapped, never persisted in plaintext |
//!
//! The KEK is **never derived from the ML-DSA seed** — there is no code path from a
//! signature key to this type. Wrapping is AES-256-GCM only.
//!
//! ## Security boundary (honest statement)
//!
//! A read-only bind mount protects against **database and blob exfiltration**, and
//! against image/registry leakage (the key is not in any image layer). It does
//! **not** protect against a compromised host: anyone with root on the host can
//! read the key file. This is stated plainly rather than dressed up.

use std::fmt;
use std::path::{Path, PathBuf};

use qshield_crypto_core::aead::{AeadKey, Nonce, KEY_BYTES, NONCE_BYTES, TAG_BYTES};
use qshield_crypto_core::rng::OsCryptoRng;
use zeroize::{Zeroize, Zeroizing};

use crate::error::IdentityError;

/// Domain separation for DEK wrapping.
pub const DEK_WRAP_CONTEXT: &[u8] = b"QSHIELD-VAULT-DEK-v1";

/// Current envelope version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length of a DEK.
pub const DEK_BYTES: usize = 32;

/// Errors that are specific to KEK handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KekError {
    /// The key file was not found. Fail closed: the vault must not serve data.
    FileMissing,
    /// The key file exists but cannot be read (permissions, I/O).
    FileUnreadable,
    /// The key file content is malformed.
    MalformedFile,
    /// The KEK id in the file does not match the requested one.
    UnknownKekId,
    /// The file's group/other permission bits are too permissive.
    InsecurePermissions,
}

impl fmt::Display for KekError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately path-free and value-free: no filesystem layout, no key bytes.
        let s = match self {
            KekError::FileMissing => "master key file is missing",
            KekError::FileUnreadable => "master key file is not readable",
            KekError::MalformedFile => "master key file is malformed",
            KekError::UnknownKekId => "master key id is not recognised",
            KekError::InsecurePermissions => "master key file permissions are too permissive",
        };
        f.write_str(s)
    }
}

impl std::error::Error for KekError {}

impl From<KekError> for IdentityError {
    fn from(_: KekError) -> Self {
        // Collapse to a non-diagnostic identity error at the API boundary so a
        // caller cannot distinguish "wrong key" from "corrupt key" by timing or
        // message. Callers that need the detail use KekStore directly.
        IdentityError::Crypto
    }
}

/// A wrapped DEK envelope, persisted beside the model metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    /// Envelope format version.
    pub version: u8,
    /// Identifier of the KEK that wrapped this DEK.
    pub kek_id: String,
    /// Version of that KEK.
    pub kek_version: u32,
    /// Nonce used for the wrap.
    pub nonce: [u8; NONCE_BYTES],
    /// Wrapped DEK ciphertext (32 bytes).
    pub ciphertext: [u8; DEK_BYTES],
    /// GCM tag over the wrap.
    pub tag: [u8; TAG_BYTES],
}

impl WrappedDek {
    /// Serialises the envelope to the exact bytes stored in `models.dek_wrapped`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let id = self.kek_id.as_bytes();
        let id_len = u16::try_from(id.len()).unwrap_or(u16::MAX);
        let mut out =
            Vec::with_capacity(1 + 2 + id.len() + 4 + NONCE_BYTES + DEK_BYTES + TAG_BYTES);
        out.push(self.version);
        out.extend_from_slice(&id_len.to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(&self.kek_version.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    /// Parses the envelope back from storage.
    ///
    /// # Errors
    /// Returns [`KekError::MalformedFile`] when the buffer is truncated or has an
    /// unsupported version.
    pub fn parse(bytes: &[u8]) -> Result<Self, KekError> {
        if bytes.len() < 1 + 2 + 1 + 4 + NONCE_BYTES + DEK_BYTES + TAG_BYTES {
            return Err(KekError::MalformedFile);
        }
        let version = bytes[0];
        if version != ENVELOPE_VERSION {
            return Err(KekError::MalformedFile);
        }
        let id_len = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        let mut cursor = 3;
        let id_end = cursor + id_len;
        if bytes.len() < id_end + 4 + NONCE_BYTES + DEK_BYTES + TAG_BYTES {
            return Err(KekError::MalformedFile);
        }
        let kek_id = String::from_utf8(bytes[cursor..id_end].to_vec())
            .map_err(|_| KekError::MalformedFile)?;
        cursor = id_end;
        let kek_version = u32::from_be_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        cursor += 4;
        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(&bytes[cursor..cursor + NONCE_BYTES]);
        cursor += NONCE_BYTES;
        let mut ciphertext = [0u8; DEK_BYTES];
        ciphertext.copy_from_slice(&bytes[cursor..cursor + DEK_BYTES]);
        cursor += DEK_BYTES;
        let mut tag = [0u8; TAG_BYTES];
        tag.copy_from_slice(&bytes[cursor..cursor + TAG_BYTES]);
        Ok(Self {
            version,
            kek_id,
            kek_version,
            nonce,
            ciphertext,
            tag,
        })
    }
}

/// One KEK version held in memory.
struct Kek {
    id: String,
    version: u32,
    key: AeadKey,
}

impl fmt::Debug for Kek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render key bytes.
        f.debug_struct("Kek")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The in-memory KEK set loaded from the host key file.
///
pub struct KekStore {
    active: Kek,
    retired: Vec<Kek>,
}

impl fmt::Debug for KekStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KekStore")
            .field("active_id", &self.active.id)
            .field("active_version", &self.active.version)
            .field("retired", &self.retired.len())
            .finish()
    }
}

/// The on-disk key file format (v1).
///
/// ```text
/// # comment lines allowed
/// version=1
/// active=kek-2026-01,1,<64 hex chars>
/// retired=kek-2025-12,1,<64 hex chars>
/// ```
#[derive(Debug)]
struct ParsedKeyFile {
    active: (String, u32, [u8; KEY_BYTES]),
    retired: Vec<(String, u32, [u8; KEY_BYTES])>,
}

fn parse_hex_key(s: &str) -> Result<[u8; KEY_BYTES], KekError> {
    let s = s.trim();
    if s.len() != KEY_BYTES * 2 {
        return Err(KekError::MalformedFile);
    }
    let mut out = [0u8; KEY_BYTES];
    let b = s.as_bytes();
    let mut i = 0;
    while i < KEY_BYTES {
        let hi = (b[i * 2] as char)
            .to_digit(16)
            .ok_or(KekError::MalformedFile)?;
        let lo = (b[i * 2 + 1] as char)
            .to_digit(16)
            .ok_or(KekError::MalformedFile)?;
        out[i] = u8::try_from(hi * 16 + lo).map_err(|_| KekError::MalformedFile)?;
        i += 1;
    }
    Ok(out)
}

fn parse_key_file(text: &str) -> Result<ParsedKeyFile, KekError> {
    let mut version_seen = false;
    let mut active: Option<(String, u32, [u8; KEY_BYTES])> = None;
    let mut retired = Vec::new();

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(KekError::MalformedFile)?;
        match k.trim() {
            "version" => {
                if v.trim() != "1" {
                    return Err(KekError::MalformedFile);
                }
                version_seen = true;
            }
            "active" | "retired" => {
                let parts: Vec<&str> = v.split(',').collect();
                if parts.len() != 3 {
                    return Err(KekError::MalformedFile);
                }
                let id = parts[0].trim();
                if id.is_empty() {
                    return Err(KekError::MalformedFile);
                }
                let ver: u32 = parts[1]
                    .trim()
                    .parse()
                    .map_err(|_| KekError::MalformedFile)?;
                let key = parse_hex_key(parts[2])?;
                if k.trim() == "active" {
                    if active.is_some() {
                        return Err(KekError::MalformedFile);
                    }
                    active = Some((id.to_owned(), ver, key));
                } else {
                    retired.push((id.to_owned(), ver, key));
                }
            }
            _ => return Err(KekError::MalformedFile),
        }
    }

    if !version_seen {
        return Err(KekError::MalformedFile);
    }
    let active = active.ok_or(KekError::MalformedFile)?;
    Ok(ParsedKeyFile { active, retired })
}

impl KekStore {
    /// Loads the KEK set from a host-protected key file.
    ///
    /// ## Checks performed (all fail closed)
    ///
    /// 1. the file exists;
    /// 2. on Unix, group/other permission bits are clear (`0600`/`0400`);
    /// 3. the content parses, declares `version=1`, and has exactly one `active`;
    /// 4. every key is 32 bytes of hex.
    ///
    /// # Errors
    /// Returns the specific [`KekError`].
    pub fn load_from_file(path: &Path) -> Result<Self, KekError> {
        let _meta = std::fs::metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                KekError::FileMissing
            } else {
                KekError::FileUnreadable
            }
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = _meta.permissions().mode();
            // Reject group/other read+write+execute.
            if mode & 0o077 != 0 {
                return Err(KekError::InsecurePermissions);
            }
        }

        let mut text = std::fs::read_to_string(path).map_err(|_| KekError::FileUnreadable)?;
        let parsed = parse_key_file(&text);
        text.zeroize();
        let parsed = parsed?;

        // Build each KEK; a 32-byte key always converts, but propagate rather than
        // panic so no path in this module can abort the process.
        fn to_kek(
            (id, version, mut bytes): (String, u32, [u8; KEY_BYTES]),
        ) -> Result<Kek, KekError> {
            let key = AeadKey::from_bytes(&bytes).map_err(|_| KekError::MalformedFile)?;
            bytes.zeroize();
            Ok(Kek { id, version, key })
        }

        let active = to_kek(parsed.active)?;
        let mut retired = Vec::with_capacity(parsed.retired.len());
        for r in parsed.retired {
            retired.push(to_kek(r)?);
        }
        Ok(Self { active, retired })
    }

    /// Generates a fresh key file **for tests and first-time initialisation**.
    ///
    /// Writes with `0600` on Unix. Returns the active KEK id.
    ///
    /// # Errors
    /// Returns [`KekError::FileUnreadable`] on I/O failure.
    pub fn generate_key_file(
        path: &Path,
        kek_id: &str,
        rng: &mut OsCryptoRng,
    ) -> Result<(), KekError> {
        use std::fmt::Write as _;
        let mut key = rng.bytes(KEY_BYTES).map_err(|_| KekError::FileUnreadable)?;
        let mut content = String::new();
        content.push_str("# QuantumShield AI — Vault Master Key (KEK)\n");
        content.push_str("# Host-protected file, bind-mounted read-only into the daemon.\n");
        content
            .push_str("# KEEP THIS FILE OUT OF IMAGES, BACKUPS OF THE REPO, AND SOURCE CONTROL.\n");
        content.push_str("version=1\nactive=");
        content.push_str(kek_id);
        content.push_str(",1,");
        for b in &key {
            let _ = write!(content, "{b:02x}");
        }
        content.push('\n');
        key.zeroize();

        std::fs::write(path, content.as_bytes()).map_err(|_| KekError::FileUnreadable)?;
        content.zeroize();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// The active KEK identifier.
    #[must_use]
    pub fn active_id(&self) -> &str {
        &self.active.id
    }

    /// The active KEK version.
    #[must_use]
    pub fn active_version(&self) -> u32 {
        self.active.version
    }

    /// Number of retired KEKs still available for unwrapping.
    #[must_use]
    pub fn retired_count(&self) -> usize {
        self.retired.len()
    }

    fn find(&self, id: &str, version: u32) -> Option<&Kek> {
        if self.active.id == id && self.active.version == version {
            return Some(&self.active);
        }
        self.retired
            .iter()
            .find(|k| k.id == id && k.version == version)
    }

    /// Wraps `dek` under the **active** KEK with the given AAD.
    ///
    /// The AAD must bind the envelope to one model (see [`dek_aad`]).
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] on sealing failure.
    pub fn wrap_dek(
        &self,
        dek: &[u8; DEK_BYTES],
        aad: &[u8],
        rng: &mut OsCryptoRng,
    ) -> Result<WrappedDek, IdentityError> {
        let nonce = Nonce::random(rng).map_err(|_| IdentityError::Crypto)?;
        let sealed = self
            .active
            .key
            .seal(&nonce, aad, dek)
            .map_err(|_| IdentityError::Crypto)?;
        // crypto-core appends the 16-byte tag to the ciphertext.
        if sealed.len() != DEK_BYTES + TAG_BYTES {
            return Err(IdentityError::Crypto);
        }
        let mut ciphertext = [0u8; DEK_BYTES];
        ciphertext.copy_from_slice(&sealed[..DEK_BYTES]);
        let mut tag = [0u8; TAG_BYTES];
        tag.copy_from_slice(&sealed[DEK_BYTES..]);
        Ok(WrappedDek {
            version: ENVELOPE_VERSION,
            kek_id: self.active.id.clone(),
            kek_version: self.active.version,
            nonce: *nonce.as_bytes(),
            ciphertext,
            tag,
        })
    }

    /// Unwraps a recorded envelope.
    ///
    /// Every failure mode returns [`IdentityError::Crypto`] and **no plaintext**:
    /// unknown KEK id, wrong KEK version, tampered ciphertext, tampered tag, or a
    /// mismatched AAD all fail identically.
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] on any failure.
    pub fn unwrap_dek(
        &self,
        wrapped: &WrappedDek,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; DEK_BYTES]>, IdentityError> {
        if wrapped.version != ENVELOPE_VERSION {
            return Err(IdentityError::Crypto);
        }
        let kek = self
            .find(&wrapped.kek_id, wrapped.kek_version)
            .ok_or(IdentityError::Crypto)?;

        let nonce = Nonce::from_bytes(&wrapped.nonce).map_err(|_| IdentityError::Crypto)?;

        // Reassemble ciphertext||tag for crypto-core.
        let mut sealed = Vec::with_capacity(DEK_BYTES + TAG_BYTES);
        sealed.extend_from_slice(&wrapped.ciphertext);
        sealed.extend_from_slice(&wrapped.tag);

        let plain = kek
            .key
            .open(&nonce, aad, &sealed)
            .map_err(|_| IdentityError::Crypto)?;
        sealed.zeroize();

        if plain.len() != DEK_BYTES {
            return Err(IdentityError::Crypto);
        }
        let mut out = Zeroizing::new([0u8; DEK_BYTES]);
        out.copy_from_slice(&plain);
        Ok(out)
    }
}

/// Builds the AAD that binds a wrapped DEK to one model and one artifact digest.
#[must_use]
pub fn dek_aad(model_id: &str, digest: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DEK_WRAP_CONTEXT.len() + model_id.len() + 32);
    aad.extend_from_slice(DEK_WRAP_CONTEXT);
    aad.extend_from_slice(model_id.as_bytes());
    aad.extend_from_slice(digest);
    aad
}

/// Convenience: the default host key-file location inside the container.
#[must_use]
pub fn default_key_file() -> PathBuf {
    PathBuf::from("/run/secrets/qshield-kek")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (KekStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kek");
        let mut rng = OsCryptoRng::new();
        KekStore::generate_key_file(&path, "kek-test-1", &mut rng).unwrap();
        let store = KekStore::load_from_file(&path).unwrap();
        (store, dir)
    }

    #[test]
    fn generate_and_load_key_file() {
        let (s, _d) = store();
        assert_eq!(s.active_id(), "kek-test-1");
        assert_eq!(s.active_version(), 1);
        assert_eq!(s.retired_count(), 0);
    }

    #[test]
    fn wrap_then_unwrap_round_trips() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let dek = [7u8; DEK_BYTES];
        let aad = dek_aad("model-1", &[9u8; 32]);
        let w = s.wrap_dek(&dek, &aad, &mut rng).unwrap();
        let back = s.unwrap_dek(&w, &aad).unwrap();
        assert_eq!(*back, dek);
    }

    #[test]
    fn envelope_serialisation_round_trips() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let w = s
            .wrap_dek(&[3u8; DEK_BYTES], &dek_aad("m", &[0u8; 32]), &mut rng)
            .unwrap();
        let bytes = w.to_bytes();
        let parsed = WrappedDek::parse(&bytes).unwrap();
        assert_eq!(parsed, w);
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let good = dek_aad("model-1", &[1u8; 32]);
        let bad = dek_aad("model-2", &[1u8; 32]);
        let w = s.wrap_dek(&[5u8; DEK_BYTES], &good, &mut rng).unwrap();
        assert!(s.unwrap_dek(&w, &bad).is_err(), "mismatched AAD must fail");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let aad = dek_aad("m", &[0u8; 32]);
        let mut w = s.wrap_dek(&[5u8; DEK_BYTES], &aad, &mut rng).unwrap();
        w.ciphertext[0] ^= 0xFF;
        assert!(s.unwrap_dek(&w, &aad).is_err());
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let aad = dek_aad("m", &[0u8; 32]);
        let mut w = s.wrap_dek(&[5u8; DEK_BYTES], &aad, &mut rng).unwrap();
        w.tag[0] ^= 0xFF;
        assert!(s.unwrap_dek(&w, &aad).is_err());
    }

    #[test]
    fn unknown_kek_id_is_rejected() {
        let (s, _d) = store();
        let mut rng = OsCryptoRng::new();
        let aad = dek_aad("m", &[0u8; 32]);
        let mut w = s.wrap_dek(&[5u8; DEK_BYTES], &aad, &mut rng).unwrap();
        w.kek_id = "does-not-exist".to_owned();
        assert!(s.unwrap_dek(&w, &aad).is_err());
    }

    #[test]
    fn missing_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let err = KekStore::load_from_file(&dir.path().join("absent")).unwrap_err();
        assert_eq!(err, KekError::FileMissing);
    }

    #[test]
    fn malformed_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad");
        std::fs::write(&p, b"not a key file").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(KekStore::load_from_file(&p).is_err());
    }

    #[test]
    fn wrong_version_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("badver");
        let hex = "00".repeat(32);
        std::fs::write(&p, format!("version=2\nactive=k,1,{hex}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(KekStore::load_from_file(&p).is_err());
    }

    #[test]
    fn debug_never_renders_key_material() {
        let (s, _d) = store();
        let rendered = format!("{s:?}");
        assert!(!rendered.contains("00"));
        assert!(rendered.contains("kek-test-1"));
    }
}
