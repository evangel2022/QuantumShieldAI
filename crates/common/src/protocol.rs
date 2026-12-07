// SPDX-License-Identifier: Apache-2.0
//! TUI <-> daemon wire protocol.
//!
//! ## Framing
//!
//! One JSON object per line (newline-delimited JSON, UTF-8). Lines are bounded
//! by [`MAX_FRAME_BYTES`]; a peer that exceeds the bound is disconnected rather
//! than allowed to exhaust memory. This makes the framing trivially
//! implementable by any language, which keeps the door open for future
//! language bindings without changing the protocol.
//!
//! ## Handshake
//!
//! ```text
//! client -> {"protocol_version":1,"id":1,"request":{"type":"hello","client_name":"qshield-tui","client_version":"0.1.0"}}
//! server <- {"protocol_version":1,"id":1,"response":{"type":"hello","server_version":"0.1.0-alpha.1","protocol_version":1}}
//! ```
//!
//! If the versions differ the server answers with an `error` whose code is
//! `protocol_version_mismatch` and closes the connection.
//!
//! ## Security notes
//!
//! * The protocol is unauthenticated and loopback-only in Phase 1. The daemon
//!   refuses non-loopback binds without an explicit operator acknowledgement
//!   (see [`crate::config`]). Authenticated transports arrive in Phase 2.
//! * Request IDs are echoed verbatim and matched by clients; a mismatch is a
//!   protocol error rather than a silently misattributed response.

use serde::{Deserialize, Serialize};

use crate::logging::LogEntry;
use crate::PROTOCOL_VERSION;

/// Maximum accepted length of a single protocol frame, in bytes.
///
/// 8 MiB accommodates key material transported in future phases while bounding
/// per-connection memory.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// A request envelope sent by a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMessage {
    /// Wire protocol version the client speaks.
    #[serde(default)]
    pub protocol_version: u16,
    /// Monotonic request identifier chosen by the client.
    pub id: u64,
    /// The request body.
    pub request: Request,
}

/// A response envelope sent by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerMessage {
    /// Wire protocol version the server speaks.
    pub protocol_version: u16,
    /// Echo of the request identifier.
    pub id: u64,
    /// The response body.
    pub response: Response,
}

/// Requests a client may issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Version handshake; must be the first request on a connection.
    Hello {
        /// Human-readable client identifier.
        client_name: String,
        /// Client build version.
        client_version: String,
    },
    /// Process and subsystem health.
    Health,
    /// Runtime statistics shared by the Overview page.
    Status,
    /// Cryptographic primitives advertised by this build.
    PqcAlgorithms,
    /// Recent redacted daemon log records.
    RecentLogs {
        /// Maximum number of records to return.
        limit: u32,
    },
    /// Gateway status: provider configuration, admission counters, egress state.
    GatewayStatus,
    /// Agent/identity status: registered agents, credentials, permissions.
    AgentStatus,
    /// Policy engine status: rule count, engine state.
    PolicyStatus,
    /// Audit chain status: head, length, signature state breakdown.
    AuditStatus,
    /// Verify the audit chain and return a per-state summary.
    AuditVerify,
    /// Submit a prompt through the full admission pipeline.
    ///
    /// The pipeline is: validate -> authenticate -> authorize -> security
    /// inspection -> rate limit -> egress gate -> provider -> audit.
    GatewayInvoke {
        /// Agent credential (never logged).
        credential: String,
        /// Target provider resource, e.g. `provider:stub`.
        resource: String,
        /// Model identifier.
        model: String,
        /// Prompt text (never logged).
        prompt: String,
        /// Requested completion tokens.
        max_tokens: u32,
    },
    /// Model vault status: registered models and load state.
    VaultStatus,
}

/// Responses the daemon may return.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// Handshake acknowledgement.
    Hello {
        /// Daemon build version.
        server_version: String,
        /// Daemon protocol version.
        protocol_version: u16,
    },
    /// Health snapshot.
    Health(HealthReport),
    /// Runtime statistics.
    Status(StatusReport),
    /// PQC algorithm inventory.
    ///
    /// This is a struct variant rather than a bare newtype because serde's
    /// internally tagged representation cannot serialise a newtype variant
    /// containing a sequence (it would be ambiguous with the tag). Wrapping the
    /// list in a named field keeps the wire format unambiguous and evolvable.
    PqcAlgorithms {
        /// Advertised primitives, in display order.
        algorithms: Vec<AlgorithmInfo>,
    },
    /// Recent log records, oldest first.
    RecentLogs {
        /// Records, oldest first.
        entries: Vec<LogEntry>,
    },
    /// An error. `code` matches [`crate::error::Error::code`] where possible.
    Error {
        /// Stable machine-readable code.
        code: String,
        /// Human-readable, secret-free description.
        message: String,
    },
    /// Gateway status snapshot.
    GatewayStatus(GatewayStatus),
    /// Agent/identity status snapshot.
    AgentStatus(AgentStatus),
    /// Policy engine status snapshot.
    PolicyStatus(PolicyStatus),
    /// Audit chain status snapshot.
    AuditStatus(AuditStatus),
    /// Audit verification summary.
    AuditVerify(AuditVerifyReport),
    /// Outcome of a gateway invocation.
    GatewayInvoke(GatewayInvokeResult),
    /// Model vault status snapshot.
    VaultStatus(VaultStatus),
}

/// Whether a feature is wired into this daemon build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    /// The feature is implemented and active.
    Active,
    /// The feature is implemented but not configured (e.g. egress disabled).
    Inactive,
    /// The feature is not available in this build or configuration.
    Unavailable,
}

impl FeatureState {
    /// Stable label for display.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            FeatureState::Active => "active",
            FeatureState::Inactive => "inactive",
            FeatureState::Unavailable => "unavailable",
        }
    }
}

/// Gateway status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStatus {
    /// Whether the gateway is wired and usable.
    pub state: FeatureState,
    /// Whether outbound egress is permitted (default: false).
    pub egress_enabled: bool,
    /// Configured provider name, if any.
    pub provider: Option<String>,
    /// Requests admitted through the full pipeline.
    pub admitted: u64,
    /// Requests refused by authentication.
    pub denied_unauthenticated: u64,
    /// Requests refused by policy.
    pub denied_forbidden: u64,
    /// Requests refused by the security guard.
    pub denied_security: u64,
    /// Requests refused by rate limiting.
    pub denied_rate_limited: u64,
    /// Requests refused because egress was disabled.
    pub denied_egress: u64,
    /// Provider calls actually attempted.
    pub provider_calls: u64,
    /// Honest explanation of the current state.
    pub detail: String,
}

/// One registered agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Agent identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Whether the agent is revoked.
    pub revoked: bool,
    /// Number of tool permissions granted.
    pub permissions: u64,
}

/// Agent/identity status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatus {
    /// Whether identity is wired.
    pub state: FeatureState,
    /// Registered agents.
    pub agents: Vec<AgentSummary>,
    /// Number of managed signing keys.
    pub signing_keys: u64,
    /// Honest explanation of the current state.
    pub detail: String,
}

/// Policy engine status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatus {
    /// Whether policy is wired.
    pub state: FeatureState,
    /// Number of loaded rules.
    pub rule_count: u64,
    /// Whether the engine is failing closed (deny-all).
    pub fail_closed: bool,
    /// Honest explanation of the current state.
    pub detail: String,
}

/// Per-state audit row counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCounts {
    /// Rows verified as signed.
    pub valid_signed: u64,
    /// Rows with no signature.
    pub unsigned: u64,
    /// Rows whose signature does not verify.
    pub invalid_signature: u64,
    /// Rows whose signing key is not trusted.
    pub missing_key: u64,
    /// Structurally malformed rows.
    pub malformed_record: u64,
    /// Rows the verifier could not check.
    pub verification_error: u64,
}

/// Audit chain status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStatus {
    /// Whether the audit chain is wired.
    pub state: FeatureState,
    /// Current chain head sequence (0 when empty).
    pub chain_length: u64,
    /// Hex of the head hash, if any.
    pub head_hash: Option<String>,
    /// Whether a signer is configured.
    pub signing_enabled: bool,
    /// Per-state counts from the last verification.
    pub counts: AuditCounts,
    /// Honest explanation of the current state.
    pub detail: String,
}

/// Audit verification summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    /// Rows checked.
    pub checked: u64,
    /// Per-state counts.
    pub counts: AuditCounts,
    /// Aggregate verdict: `all_valid` / `has_unsigned` / `failed` / `empty`.
    pub aggregate: String,
    /// First failing sequence, if any.
    pub first_failure: Option<i64>,
    /// Honest explanation.
    pub detail: String,
}

/// Outcome of a gateway invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayInvokeResult {
    /// Whether the request was served.
    pub allowed: bool,
    /// Stable outcome code (`allowed`, `unauthenticated`, `forbidden`, ...).
    pub outcome: String,
    /// Completion text when allowed.
    pub completion: Option<String>,
    /// Model used, when allowed.
    pub model: Option<String>,
    /// Identifier of the audit event appended for this request, when audited.
    pub audit_sequence: Option<i64>,
    /// Honest explanation.
    pub detail: String,
}

/// One registered model in the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultModelSummary {
    /// Model identifier.
    pub model_id: String,
    /// Hex digest.
    pub digest: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Verification state label.
    pub state: String,
}

/// Model vault status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// Whether the vault is wired.
    pub state: FeatureState,
    /// Registered models.
    pub models: Vec<VaultModelSummary>,
    /// Whether DEK recovery on restart is available.
    pub key_recovery_available: bool,
    /// Honest explanation of the current state.
    pub detail: String,
}

/// Health of the daemon overall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// All subsystems healthy.
    Healthy,
    /// Running but a non-critical subsystem is degraded.
    Degraded,
    /// A critical subsystem has failed.
    Unhealthy,
}

impl HealthState {
    /// Returns the lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }
}

/// Health of a single subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    /// Component name, e.g. `crypto-core`.
    pub name: String,
    /// Component state.
    pub state: HealthState,
    /// Redacted, secret-free explanation.
    pub detail: String,
}

/// Aggregated health report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Overall state, derived from `components` by the worst state.
    pub state: HealthState,
    /// Per-component health, sorted by name.
    pub components: Vec<ComponentHealth>,
    /// Milliseconds since the Unix epoch when the report was produced.
    pub checked_at_millis: u64,
    /// Daemon uptime in seconds.
    pub uptime_seconds: u64,
}

/// Runtime statistics for the Overview page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// Daemon build version.
    pub version: String,
    /// Wire protocol version.
    pub protocol_version: u16,
    /// Milliseconds since the Unix epoch at daemon start.
    pub started_at_millis: u64,
    /// Uptime in seconds.
    pub uptime_seconds: u64,
    /// Total connections accepted since start.
    pub connections_accepted: u64,
    /// Currently open client connections.
    pub active_connections: u32,
    /// Requests served since start.
    pub requests_served: u64,
    /// Requests rejected (protocol or version errors).
    pub requests_rejected: u64,
    /// Configured listen address.
    pub bind_addr: String,
    /// Number of records currently held in the log ring.
    pub log_buffer_entries: u64,
}

/// Description of a cryptographic primitive, honestly labelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmInfo {
    /// Canonical algorithm name, e.g. `ML-KEM-768`.
    pub name: String,
    /// Standard it implements, e.g. `FIPS 203`.
    pub standard: String,
    /// Security category (1, 3, 5 or N/A).
    pub security_category: String,
    /// Public key size in bytes, if a public key is exported.
    pub public_key_bytes: u32,
    /// Secret key size in bytes, if exported.
    pub secret_key_bytes: u32,
    /// Ciphertext / signature size in bytes.
    pub signature_or_ciphertext_bytes: u32,
    /// How this build's implementation was validated.
    pub validation: ValidationStatus,
    /// Implementation crate and version, for auditability.
    pub implementation: String,
}

/// How thoroughly an implementation has been validated.
///
/// This type exists so the UI can never claim more assurance than is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    /// Passes published NIST/RFC vectors executed in this build's test suite.
    TestVectors,
    /// Exercised by unit tests only; no independent vectors.
    UnitTestsOnly,
    /// Not validated.
    Unvalidated,
}

impl ValidationStatus {
    /// Returns the lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestVectors => "test_vectors",
            Self::UnitTestsOnly => "unit_tests_only",
            Self::Unvalidated => "unvalidated",
        }
    }
}

/// Computes the worst of several health states.
#[must_use]
pub fn worst_state<'a>(states: impl IntoIterator<Item = &'a HealthState>) -> HealthState {
    let mut worst = HealthState::Healthy;
    for s in states {
        worst = match (worst, s) {
            (HealthState::Unhealthy, _) | (_, HealthState::Unhealthy) => HealthState::Unhealthy,
            (HealthState::Degraded, _) | (_, HealthState::Degraded) => HealthState::Degraded,
            _ => HealthState::Healthy,
        };
    }
    worst
}

/// Serialises a message to a single newline-terminated JSON frame.
///
/// # Errors
/// Returns [`crate::error::Error::Protocol`] when serialisation fails or the
/// frame would exceed [`MAX_FRAME_BYTES`].
pub fn encode_frame<T: Serialize>(message: &T) -> crate::error::Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(message)?;
    if bytes.len() + 1 > MAX_FRAME_BYTES {
        return Err(crate::error::Error::protocol(format!(
            "frame of {} bytes exceeds the {MAX_FRAME_BYTES}-byte limit",
            bytes.len()
        )));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// Parses a single frame (without its trailing newline).
///
/// # Errors
/// Returns [`crate::error::Error::Protocol`] when the bytes are not valid UTF-8
/// JSON for `T`, or exceed [`MAX_FRAME_BYTES`].
pub fn decode_frame<T: for<'de> Deserialize<'de>>(frame: &[u8]) -> crate::error::Result<T> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(crate::error::Error::protocol(format!(
            "frame of {} bytes exceeds the {MAX_FRAME_BYTES}-byte limit",
            frame.len()
        )));
    }
    Ok(serde_json::from_slice(frame)?)
}

/// Checks a client-declared protocol version against this build.
///
/// # Errors
/// Returns [`crate::error::Error::Protocol`] naming both versions.
pub fn check_protocol_version(client_version: u16) -> crate::error::Result<()> {
    if client_version == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(crate::error::Error::protocol(format!(
            "protocol mismatch: client speaks v{client_version}, daemon speaks v{PROTOCOL_VERSION}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_message_round_trips() {
        let msg = ClientMessage {
            protocol_version: PROTOCOL_VERSION,
            id: 7,
            request: Request::Hello {
                client_name: "qshield-tui".into(),
                client_version: "0.1.0".into(),
            },
        };
        let frame = encode_frame(&msg).unwrap();
        assert_eq!(frame.last(), Some(&b'\n'));
        let decoded: ClientMessage = decode_frame(&frame[..frame.len() - 1]).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn request_tags_are_stable() {
        let encoded = serde_json::to_value(Request::Health).unwrap();
        assert_eq!(encoded["type"], "health");
        let encoded = serde_json::to_value(Request::RecentLogs { limit: 5 }).unwrap();
        assert_eq!(encoded["type"], "recent_logs");
        assert_eq!(encoded["limit"], 5);
    }

    #[test]
    fn old_client_without_version_field_is_rejected_by_check() {
        // A client that omits `protocol_version` deserialises as v0 and must be
        // rejected, never treated as compatible.
        let raw = br#"{"id":1,"request":{"type":"health"}}"#;
        let decoded: ClientMessage = decode_frame(raw).unwrap();
        assert_eq!(decoded.protocol_version, 0);
        assert!(check_protocol_version(decoded.protocol_version).is_err());
    }

    #[test]
    fn version_mismatch_is_explicit() {
        let err = check_protocol_version(PROTOCOL_VERSION + 1).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("protocol mismatch"), "{text}");
    }

    #[test]
    fn oversized_frame_is_rejected_on_encode() {
        let big = "x".repeat(MAX_FRAME_BYTES + 10);
        assert!(encode_frame(&big).is_err());
    }

    #[test]
    fn malformed_json_is_a_protocol_error() {
        let err = decode_frame::<ClientMessage>(b"{not json").unwrap_err();
        assert_eq!(err.code(), "protocol");
    }

    #[test]
    fn worst_state_aggregates() {
        use HealthState::{Degraded, Healthy, Unhealthy};
        assert_eq!(worst_state([&Healthy, &Healthy]), Healthy);
        assert_eq!(worst_state([&Healthy, &Degraded]), Degraded);
        assert_eq!(worst_state([&Degraded, &Unhealthy]), Unhealthy);
        assert_eq!(worst_state(Vec::<&HealthState>::new().into_iter()), Healthy);
    }

    #[test]
    fn response_round_trips() {
        let report = StatusReport {
            version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            started_at_millis: 1,
            uptime_seconds: 2,
            connections_accepted: 3,
            active_connections: 1,
            requests_served: 9,
            requests_rejected: 0,
            bind_addr: "127.0.0.1:7847".into(),
            log_buffer_entries: 4,
        };
        let msg = ServerMessage {
            protocol_version: PROTOCOL_VERSION,
            id: 1,
            response: Response::Status(report),
        };
        let frame = encode_frame(&msg).unwrap();
        let decoded: ServerMessage = decode_frame(&frame[..frame.len() - 1]).unwrap();
        assert_eq!(decoded, msg);
    }
}
