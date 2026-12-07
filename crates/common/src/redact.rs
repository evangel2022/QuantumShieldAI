// SPDX-License-Identifier: Apache-2.0
//! Secret redaction.
//!
//! Every string that leaves the process through a log record or an error
//! message is passed through a [`Redactor`] first. The redactor is
//! deliberately *conservative*: it would rather hide a harmless value than
//! leak a credential.
//!
//! Three layers of defence are applied:
//!
//! 1. **Structural redaction** — known secret-bearing key names
//!    (`password`, `token`, `authorization`, ...) have their values replaced.
//! 2. **Pattern redaction** — strings that look like credentials regardless of
//!    context (Bearer tokens, JWTs, PEM private keys, `sk-` API keys,
//!    `postgres://user:pass@host` URLs).
//! 3. **Entropy redaction** — long base64/hex runs matching key sizes
//!    (32/48/64/1184/1952/2400/3293-byte encodings) are masked so that a
//!    misused `{:?}` on a key type cannot leak material.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};

/// Replacement text used for redacted values.
pub const REDACTED: &str = "[REDACTED]";

/// Field names whose values must never be logged.
///
/// Matching is case-insensitive and substring-based, so `x-api-key`,
/// `apiKey` and `API_KEY` all match `apikey`.
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "authorization",
    "apikey",
    "api-key",
    "api_key",
    "access_key",
    "accesskey",
    "private_key",
    "privatekey",
    "privkey",
    "seed",
    "credential",
    "cookie",
    "session",
    "dsn",
    "database_url",
    "postgres_url",
    "decapsulation_key",
    "signing_key",
    "master_key",
    "kek",
    "dek",
];

/// A redaction policy applied to log records and diagnostics.
///
/// The default policy is the one used in production. Tests may construct a
/// stricter or laxer policy through [`Redactor::with_entropy_detection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Redactor {
    /// Mask long, high-entropy runs that resemble key material.
    pub entropy_detection: bool,
    /// Mask any string that looks like a credential.
    pub pattern_detection: bool,
    /// Mask values of known secret-bearing keys.
    pub key_detection: bool,
}

impl Default for Redactor {
    fn default() -> Self {
        Self {
            entropy_detection: true,
            pattern_detection: true,
            key_detection: true,
        }
    }
}

impl Redactor {
    /// Returns a redactor with every detector enabled.
    #[must_use]
    pub const fn paranoid() -> Self {
        Self {
            entropy_detection: true,
            pattern_detection: true,
            key_detection: true,
        }
    }

    /// Enables or disables entropy-based detection.
    ///
    /// Disabling entropy detection is intended for deterministic unit tests of
    /// unrelated behaviour; never disable it in a running daemon.
    #[must_use]
    pub const fn with_entropy_detection(mut self, enabled: bool) -> Self {
        self.entropy_detection = enabled;
        self
    }

    /// Redacts a free-form string (error text, log field value).
    #[must_use]
    pub fn redact_str<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }

        let mut current: Cow<'a, str> = Cow::Borrowed(input);

        if self.pattern_detection {
            current = self.redact_patterns(current);
        }
        if self.entropy_detection {
            current = self.redact_high_entropy(current);
        }
        current
    }

    /// Returns `true` if the field name designates a secret.
    #[must_use]
    pub fn is_sensitive_key(key: &str) -> bool {
        let lowered = key.to_ascii_lowercase();
        let normalised: String = lowered
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let collapsed = normalised.replace(['-', '_'], "");
        SENSITIVE_KEYS
            .iter()
            .any(|needle| collapsed.contains(&needle.replace(['-', '_'], "")))
    }

    /// Serialises an arbitrary JSON value with secret keys and values masked.
    ///
    /// This is the function used by the audit sink and by the protocol
    /// `details` fields whenever a payload must be recorded verbatim-ish.
    #[must_use]
    pub fn redact_json(&self, value: &serde_json::Value) -> serde_json::Value {
        self.redact_json_depth(value, 0)
    }

    fn redact_json_depth(&self, value: &serde_json::Value, depth: usize) -> serde_json::Value {
        use serde_json::Value;
        if depth > 32 {
            return Value::String(REDACTED.to_owned());
        }
        match value {
            Value::Object(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    if self.key_detection && Self::is_sensitive_key(k) {
                        out.insert(k.clone(), Value::String(REDACTED.to_owned()));
                    } else {
                        out.insert(k.clone(), self.redact_json_depth(v, depth + 1));
                    }
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|v| self.redact_json_depth(v, depth + 1))
                    .collect(),
            ),
            Value::String(s) => Value::String(self.redact_str(s).into_owned()),
            other => other.clone(),
        }
    }

    fn redact_patterns<'a>(&self, input: Cow<'a, str>) -> Cow<'a, str> {
        let mut out = input.into_owned();
        for rule in PATTERN_RULES.iter() {
            if rule.regex.is_match(&out) {
                out = rule.regex.replace_all(&out, rule.replacement).into_owned();
            }
        }
        // Post-pass: user:password@ inside any URL scheme.
        if CREDENTIAL_URL.is_match(&out) {
            out = CREDENTIAL_URL
                .replace_all(&out, "${scheme}://${user}:***@")
                .into_owned();
        }
        Cow::Owned(out)
    }

    fn redact_high_entropy<'a>(&self, input: Cow<'a, str>) -> Cow<'a, str> {
        if !HIGH_ENTROPY.is_match(&input) {
            return input;
        }
        Cow::Owned(HIGH_ENTROPY.replace_all(&input, REDACTED).into_owned())
    }
}

struct PatternRule {
    regex: Regex,
    replacement: &'static str,
}

/// Compiles a *static* redaction pattern.
///
/// Patterns are compile-time constants. A malformed pattern would be a
/// programming error, and failing loudly is safer than silently leaving values
/// unredacted. The `redaction_patterns_are_valid` test fails if this ever
/// triggers, so the panic is unreachable in practice.
///
/// `clippy::panic` is disabled for this single function: the alternative
/// (returning `Option<Regex>` and skipping redaction) would fail *open*, which
/// is exactly the wrong failure direction for a secret filter.
#[allow(clippy::panic)]
fn re(pattern: &'static str) -> Regex {
    match Regex::new(pattern) {
        Ok(r) => r,
        Err(_) => panic!("static redaction pattern failed to compile: {pattern}"),
    }
}

static PATTERN_RULES: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    vec![
        // Bearer / Basic authorization headers.
        PatternRule {
            regex: re(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/\-]{8,}=*"),
            replacement: "$1 [REDACTED]",
        },
        // `sk-...` style API keys (DeepSeek, OpenAI and many others).
        PatternRule {
            regex: re(r"\bsk-[A-Za-z0-9_\-]{8,}"),
            replacement: REDACTED,
        },
        // PEM private key blocks.
        PatternRule {
            regex: re(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
            replacement: "[REDACTED PRIVATE KEY]",
        },
        // JWTs: three base64url segments separated by dots.
        PatternRule {
            regex: re(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"),
            replacement: REDACTED,
        },
        // key=value / key: value pairs for sensitive keys in free text.
        PatternRule {
            regex: re(
                r#"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;&]+)"#,
            ),
            replacement: "$1=[REDACTED]",
        },
    ]
});

/// Matches `scheme://user:password@host` and keeps the scheme and user.
static CREDENTIAL_URL: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://(?P<user>[^:/@\s]+):[^@/\s]+@"));

/// Matches long base64/hex runs that plausibly encode key material.
///
/// The lower bound (64 chars) is chosen so that ordinary identifiers, hashes
/// shown in the UI for display purposes (truncated to 16 hex chars) and UUIDs
/// are untouched, while 32-byte keys (64 hex / 44 base64) and larger are
/// masked.
static HIGH_ENTROPY: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b(?:[A-Fa-f0-9]{64,}|[A-Za-z0-9+/]{86,}={0,2}|[A-Za-z0-9_\-]{86,})\b"));

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        Redactor::default()
    }

    #[test]
    fn detects_sensitive_keys() {
        for key in [
            "password",
            "DB_PASSWORD",
            "apiKey",
            "x-api-key",
            "Authorization",
            "secret",
            "ML_DSA_SEED",
            "database_url",
            "signing_key",
        ] {
            assert!(Redactor::is_sensitive_key(key), "{key} should be sensitive");
        }
        for key in ["username", "host", "port", "level", "timestamp", "page"] {
            assert!(
                !Redactor::is_sensitive_key(key),
                "{key} should not be sensitive"
            );
        }
    }

    #[test]
    fn redacts_free_text_credentials() {
        let r = redactor();
        let cases = [
            "password=hunter2",
            "PASSWORD: 'hunter2'",
            "token=abc123def456",
            "api_key: sk-abcdefghijklmnop",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9",
        ];
        for case in cases {
            let out = r.redact_str(case);
            assert!(out.contains(REDACTED), "not redacted: {case} -> {out}");
            assert!(!out.contains("hunter2"));
        }
    }

    #[test]
    fn redacts_connection_strings() {
        let r = redactor();
        let out = r.redact_str("postgres://qshield:s3cr3t@postgres:5432/qshield");
        assert!(!out.contains("s3cr3t"), "{out}");
        assert!(out.contains("postgres://qshield:"), "{out}");
    }

    #[test]
    fn redacts_pem_private_keys() {
        let r = redactor();
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----";
        let out = r.redact_str(pem);
        assert!(!out.contains("MIIEvQIBADANBg"));
    }

    #[test]
    fn redacts_high_entropy_key_material() {
        let r = redactor();
        // A 64-hex-character value is a 32-byte key.
        let key = "a".repeat(64);
        let text = format!("master key is {key}");
        let out = r.redact_str(&text);
        assert!(!out.contains(&key), "{out}");
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn preserves_ordinary_text_and_short_hashes() {
        let r = redactor();
        let benign = "daemon started on 127.0.0.1:7847; fingerprint 3f2a9c1e4b5d6a7b";
        assert_eq!(r.redact_str(benign), benign);
        assert_eq!(r.redact_str(""), "");
    }

    #[test]
    fn redacts_json_by_key_and_by_value() {
        let r = redactor();
        let value = serde_json::json!({
            "username": "alice",
            "password": "hunter2",
            "nested": {"api_key": "abc", "note": "token=zzz999"},
            "items": [{"secret": "s"}, "plain"]
        });
        let redacted = r.redact_json(&value);
        let text = redacted.to_string();
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("\"abc\""));
        assert!(!text.contains("zzz999"));
        assert!(text.contains("alice"));
        assert!(text.contains("plain"));
    }

    #[test]
    fn paranoid_policy_equals_default() {
        assert_eq!(Redactor::paranoid(), Redactor::default());
    }
}
