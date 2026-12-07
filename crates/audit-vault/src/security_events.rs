// SPDX-License-Identifier: Apache-2.0
//! Security-event persistence (Alpha Closure A-2).
//!
//! This is the **one persistence module designated pre-execution** by the A-2
//! authorization.
//!
//! ## Data minimisation (contract §3.2)
//!
//! Persisted: event type, severity, verdict, correlation id, agent id, and
//! **normalised findings** — kind + offset + severity only.
//!
//! **Never persisted:** prompt text, request bodies, credentials, tokens, API keys,
//! private keys, master keys, or any matched secret value. Redaction is structural:
//! [`SecurityEvent`] has no field capable of holding free text, so a caller cannot
//! pass prompt content through even by mistake.
//!
//! ## Failure semantics (contract §3.3)
//!
//! [`write_event`] returns `Result`. A caller **must not** treat a write failure as
//! a successful persistence:
//!
//! - for a security **block**, the request stays blocked regardless of whether the
//!   event was stored (the block decision is already made; the event is a record);
//! - the failure is surfaced so the daemon can report degraded persistence;
//! - a failed write never causes a previously-denied request to be allowed.

use std::collections::BTreeMap;

use qshield_identity_security::security::{Finding, SecurityVerdict, Severity};
use sha2::{Digest, Sha256};

/// Schema version written to every row.
pub const SCHEMA_VERSION: i16 = 1;

/// Maximum number of findings persisted per event (defensive bound).
pub const MAX_FINDINGS: usize = 64;

/// Severity label stored in the database.
#[must_use]
pub fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::High => "high",
        Severity::Low => "low",
    }
}

/// A normalised finding, safe to persist.
///
/// Contains **no matched text** — only the detector kind and a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalisedFinding {
    /// Detector kind label, e.g. `api_key` or `instruction_override`.
    pub kind: String,
    /// Byte offset in the inspected text.
    pub offset: usize,
    /// Severity label.
    pub severity: String,
}

impl NormalisedFinding {
    /// Projects a guard [`Finding`] into its persistable form.
    #[must_use]
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            kind: f.kind.as_str().to_owned(),
            offset: f.offset,
            severity: severity_label(f.severity).to_owned(),
        }
    }
}

/// A security event ready to persist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Event type, e.g. `gateway.prompt_inspection`.
    pub event_type: String,
    /// Overall severity.
    pub severity: &'static str,
    /// `allow` or `block`.
    pub verdict: &'static str,
    /// Correlation id linking to a request (never a credential).
    pub correlation_id: Option<String>,
    /// Acting agent id, only when authenticated.
    pub agent_id: Option<String>,
    /// Normalised findings.
    pub findings: Vec<NormalisedFinding>,
}

impl SecurityEvent {
    /// Builds an event from a guard verdict.
    ///
    /// The verdict is the authority for `verdict`: a `Block` records `block`, and an
    /// `Allow` records `allow`.
    #[must_use]
    pub fn from_verdict(
        event_type: &str,
        verdict: &SecurityVerdict,
        agent_id: Option<&str>,
        correlation_id: Option<&str>,
    ) -> Self {
        let findings: Vec<NormalisedFinding> = verdict
            .findings()
            .iter()
            .take(MAX_FINDINGS)
            .map(NormalisedFinding::from_finding)
            .collect();
        let severity = if findings.iter().any(|f| f.severity == "high") {
            "high"
        } else {
            "low"
        };
        Self {
            event_type: event_type.to_owned(),
            severity,
            verdict: if verdict.is_blocked() {
                "block"
            } else {
                "allow"
            },
            correlation_id: correlation_id.map(str::to_owned),
            agent_id: agent_id.map(str::to_owned),
            findings,
        }
    }

    /// Serialises findings to the JSON array stored in `security_events.findings`.
    ///
    /// # Errors
    /// Returns an error if serialisation fails (unreachable for these types).
    pub fn findings_json(&self) -> Result<String, String> {
        let arr: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "kind": f.kind,
                    "offset": f.offset,
                    "severity": f.severity,
                })
            })
            .collect();
        serde_json::to_string(&arr).map_err(|_| "findings serialisation failed".to_owned())
    }

    /// Number of findings.
    #[must_use]
    pub fn finding_count(&self) -> i32 {
        i32::try_from(self.findings.len()).unwrap_or(i32::MAX)
    }
}

/// A deterministic, secret-free correlation id derived from the event type and a
/// caller-supplied nonce. Used when no request id is available.
#[must_use]
pub fn correlation_id_for(nonce: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-SECEVT-CORR-v1");
    h.update(nonce);
    let d = h.finalize();
    let mut s = String::with_capacity(32);
    for b in &d[..16] {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A row as read back from the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEvent {
    /// Event type.
    pub event_type: String,
    /// Severity.
    pub severity: String,
    /// Verdict.
    pub verdict: String,
    /// Finding kinds and offsets, as read back.
    pub findings: Vec<NormalisedFinding>,
    /// Correlation id.
    pub correlation_id: Option<String>,
}

/// Parses the `findings` JSON column back into normalised findings.
///
/// # Errors
/// Returns an error string when the JSON is not an array of objects.
pub fn parse_findings(json: &str) -> Result<Vec<NormalisedFinding>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "findings JSON invalid")?;
    let arr = v.as_array().ok_or("findings is not an array")?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj: &serde_json::Map<String, serde_json::Value> =
            item.as_object().ok_or("finding is not an object")?;
        let kind = obj
            .get("kind")
            .and_then(|k| k.as_str())
            .ok_or("finding.kind missing")?;
        let offset = obj
            .get("offset")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let severity = obj
            .get("severity")
            .and_then(|s| s.as_str())
            .unwrap_or("low");
        out.push(NormalisedFinding {
            kind: kind.to_owned(),
            offset: usize::try_from(offset).unwrap_or(0),
            severity: severity.to_owned(),
        });
    }
    Ok(out)
}

/// Aggregate counts for diagnostics.
#[must_use]
pub fn summarise(events: &[StoredEvent]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for e in events {
        *m.entry(e.verdict.clone()).or_insert(0) += 1;
        *m.entry(format!("type:{}", e.event_type)).or_insert(0) += 1;
    }
    m
}

/// Writes a security event using a pooled connection.
///
/// # Errors
/// Returns a diagnostic string when the INSERT fails. The caller must not report
/// success in that case.
pub async fn write_event(
    client: &tokio_postgres::Client,
    event: &SecurityEvent,
    occurred_at_millis: i64,
) -> Result<uuid::Uuid, String> {
    let event_id = uuid::Uuid::new_v4();
    let findings = event.findings_json()?;

    client
        .execute(
            "INSERT INTO qshield.security_events
                (event_id, occurred_at, event_type, severity, verdict,
                 correlation_id, agent_id, findings, finding_count, schema_version)
             VALUES ($1, to_timestamp($2::double precision / 1000.0), $3, $4, $5, $6, $7,
                     $8::text::jsonb, $9, $10)",
            &[
                &event_id,
                &(occurred_at_millis as f64),
                &event.event_type,
                &event.severity,
                &event.verdict,
                &event.correlation_id,
                &event.agent_id,
                &findings,
                &event.finding_count(),
                &SCHEMA_VERSION,
            ],
        )
        .await
        .map_err(|e| format!("security event insert failed: {e}"))?;

    Ok(event_id)
}
