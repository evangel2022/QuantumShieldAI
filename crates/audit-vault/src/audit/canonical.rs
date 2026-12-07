// SPDX-License-Identifier: Apache-2.0
//! Deterministic canonical serialization for audit hashing.
//!
//! The hash of an event must be reproducible by any party from the persisted row
//! alone. That requires a canonical byte encoding with no ambiguity:
//!
//! - fields are emitted in a **fixed order**, never map order;
//! - every field is length-prefixed, so no two distinct field values can produce
//!   the same concatenation (no delimiter-injection ambiguity);
//! - integers are big-endian fixed-width;
//! - `Option` is tagged so `None` differs from `Some("")`.
//!
//! This module performs **no I/O** and has **no** dependency on a DB, so 6c's
//! independent verifier can reuse it verbatim.

use serde_json::Value;

/// A canonical domain-event representation.
///
/// The field set mirrors the persisted `qshield.events` row (excluding the
/// derived `event_hash`, `prev_hash`, `sequence`, and signature columns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalEvent<'a> {
    /// Event UUID as canonical lowercase text.
    pub event_id: &'a str,
    /// Event type discriminator.
    pub event_type: &'a str,
    /// Acting principal.
    pub actor: &'a str,
    /// Occurrence time as Unix milliseconds (integer, never a float).
    pub occurred_at_millis: i64,
    /// Payload, canonicalized to a deterministic JSON byte string.
    pub payload: &'a Value,
}

/// Encodes a length-prefixed byte field as `u32 big-endian length` + bytes.
fn push_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encodes an optional tagged field.
fn push_optional(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        None => {
            out.push(0u8);
            push_field(out, &0u32.to_be_bytes());
        }
        Some(v) => {
            out.push(1u8);
            push_field(out, v);
        }
    }
}

/// Produces the canonical byte representation of `event`.
///
/// The encoding is stable across platforms, Rust versions and JSON
/// implementations, because object keys are sorted and numbers are rendered
/// deterministically.
#[must_use]
pub fn canonical_bytes(event: &CanonicalEvent<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);

    // Fixed field order. Adding a field requires bumping the domain tag.
    push_field(&mut out, event.event_id.as_bytes());
    push_field(&mut out, event.event_type.as_bytes());
    push_field(&mut out, event.actor.as_bytes());
    out.extend_from_slice(&event.occurred_at_millis.to_be_bytes());

    let payload = canonical_json(event.payload);
    push_optional(&mut out, Some(&payload));

    out
}

/// Serializes JSON deterministically: object keys sorted, no whitespace, numbers
/// rendered from their exact representation.
#[must_use]
pub fn canonical_json(value: &Value) -> Vec<u8> {
    let mut buf = Vec::new();
    write_json(value, &mut buf);
    buf
}

fn write_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            // JSON-escape via serde so the byte representation is canonical.
            let escaped = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
            out.extend_from_slice(escaped.as_bytes());
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            // BTreeMap ordering from serde_json::Map preserves insertion order by
            // default, so sort explicitly to be independent of `preserve_order`.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let escaped = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned());
                out.extend_from_slice(escaped.as_bytes());
                out.push(b':');
                if let Some(v) = map.get(*key) {
                    write_json(v, out);
                }
            }
            out.push(b'}');
        }
    }
}
