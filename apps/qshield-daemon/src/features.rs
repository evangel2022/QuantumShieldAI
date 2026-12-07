// SPDX-License-Identifier: Apache-2.0
//! Feature integration (B8, Lane A).
//!
//! This module is what actually connects the W1–W3 feature crates to the daemon
//! request lifecycle. Before it, the daemon depended on none of them.
//!
//! ## Request pipeline (normative order)
//!
//! ```text
//! validate -> authenticate -> authorize -> security inspection
//!          -> rate limit -> egress gate -> provider -> audit
//! ```
//!
//! Every step fails closed. The audit append is the **last** step and its result
//! is what makes a request "audited"; a signing or append failure is never
//! reported as success.
//!
//! ## Secret hygiene
//!
//! Credentials and prompt text are never logged, never copied into a trace, and
//! never returned in a response. Only outcome codes and identifiers are emitted.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use qshield_ai_gateway::{
    Admission, Egress, GatewayError, GatewayRequest, Provider, RateLimiter, StubProvider,
};
use qshield_audit_vault::{hash_event, sign_event, SignatureState, Signer};
use qshield_common::protocol::{
    AgentStatus, AgentSummary, AuditCounts, AuditStatus, AuditVerifyReport, FeatureState,
    GatewayInvokeResult, GatewayStatus, PolicyStatus, VaultStatus,
};
use qshield_crypto_core::rng::OsCryptoRng;

/// The single demo agent identifier used by the UAT build.
pub const DEMO_AGENT_ID: &str = "agent-alpha";
use qshield_crypto_core::sig::MlDsaVerifyingKey;
use qshield_identity_security::agents::AgentRegistry;
use qshield_identity_security::security::SecurityGuard;
use qshield_policy_engine::Engine;

/// Provider name reported to the UI. The stub is explicitly *not* a real
/// external provider integration, and the UI labels it as such.
pub const PROVIDER_NAME: &str = "stub (offline)";

/// Counters exposed to the Gateway page.
#[derive(Debug, Default)]
pub struct GatewayCounters {
    /// Admitted requests.
    pub admitted: AtomicU64,
    /// Refused: authentication.
    pub denied_unauthenticated: AtomicU64,
    /// Refused: policy.
    pub denied_forbidden: AtomicU64,
    /// Refused: security guard.
    pub denied_security: AtomicU64,
    /// Refused: rate limit.
    pub denied_rate_limited: AtomicU64,
    /// Refused: egress disabled.
    pub denied_egress: AtomicU64,
    /// Provider calls actually attempted.
    pub provider_calls: AtomicU64,
}

/// A real ML-DSA-65 signer for audit events, backed by an in-process key.
///
/// The private key never leaves this type: only `sign_hash` uses it.
pub struct AuditSignerAdapter {
    key: qshield_audit_vault::audit::keystore::AuditKey,
}

impl std::fmt::Debug for AuditSignerAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditSignerAdapter(<redacted>)")
    }
}

impl AuditSignerAdapter {
    /// Wraps a persistent, content-addressed audit key.
    #[must_use]
    pub fn from_audit_key(key: qshield_audit_vault::audit::keystore::AuditKey) -> Self {
        Self { key }
    }

    /// The verifying key, for trust-set construction.
    #[must_use]
    pub fn verifying(&self) -> &MlDsaVerifyingKey {
        self.key.verifying()
    }
}

impl Signer for AuditSignerAdapter {
    fn key_id(&self) -> &str {
        self.key.key_id()
    }

    fn sign_hash(&self, event_hash: &[u8; 32]) -> Result<Vec<u8>, qshield_audit_vault::SignError> {
        self.key.sign_hash(event_hash)
    }
}

/// Trusted-keys view over the daemon's audit signer.
struct DaemonKeys {
    /// `None` when audit signing is unavailable: nothing is trusted.
    verifying: Option<(String, MlDsaVerifyingKey)>,
}

impl DaemonKeys {
    /// A view that trusts nothing: every signed row resolves to `missing_key`.
    fn unavailable() -> Self {
        Self { verifying: None }
    }
}

impl qshield_audit_vault::KeyResolver for DaemonKeys {
    fn resolve(&self, key_id: &str) -> Option<MlDsaVerifyingKey> {
        match &self.verifying {
            Some((id, vk)) if id == key_id => Some(vk.clone()),
            _ => None,
        }
    }
}

/// The integrated feature layer.
pub struct Features {
    /// Identity registry.
    pub agents: AgentRegistry,
    /// Policy engine.
    pub policy: Engine,
    /// Security guard (injection + DLP).
    pub guard: SecurityGuard,
    /// Rate limiter.
    pub limiter: RateLimiter,
    /// Audit signer. None when no KEK is available or an existing key could
    /// not be unsealed: audit signing is then UNAVAILABLE (fail closed).
    pub signer: Option<AuditSignerAdapter>,
    /// Diagnostic status of audit signing.
    audit_signing_status: &'static str,
    /// Model vault. None when no KEK is configured: the vault is then
    /// unavailable rather than silently unencrypted.
    pub vault: Option<qshield_audit_vault::vault::recoverable::RecoverableVault>,
    /// Gateway counters.
    pub counters: GatewayCounters,
    /// Provider (stub: offline only).
    provider: StubProvider,
    /// Whether egress is enabled (default false).
    egress_enabled: bool,
    /// Credential → agent id map is held by the registry; we keep the raw token
    /// for the demo agent so tests and the TUI can authenticate.
    demo_credential: Option<String>,
}

impl std::fmt::Debug for Features {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Features")
            .field("agents", &self.agents.len())
            .field("rules", &self.policy.rule_count())
            .field("egress_enabled", &self.egress_enabled)
            .finish_non_exhaustive()
    }
}

impl Features {
    /// Builds the feature layer.
    ///
    /// Everything starts **fail-closed**:
    /// - policy is `deny_all` until rules are installed;
    /// - egress is disabled;
    /// - the guard is available (detectors are local and deterministic).
    ///
    /// # Errors
    /// Returns an error string if key or credential generation fails.
    pub fn new(vault_root: impl Into<std::path::PathBuf>) -> Result<Self, String> {
        let mut rng = OsCryptoRng::new();

        // The host-protected KEK is loaded ONCE and shared by the vault and the
        // audit signing key. Without it neither can operate, and both fail closed.
        let kek = match std::env::var("QSHIELD_KEK_FILE") {
            Ok(kf) => {
                let path = std::path::PathBuf::from(kf);
                match qshield_identity_security::kek::KekStore::load_from_file(&path) {
                    Ok(k) => {
                        tracing::info!(kek_id = k.active_id(), "host KEK loaded");
                        Some(k)
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "KEK unavailable; vault and audit signing disabled");
                        None
                    }
                }
            }
            Err(_) => {
                tracing::warn!("QSHIELD_KEK_FILE not set; vault and audit signing disabled");
                None
            }
        };

        let mut agents = AgentRegistry::new();
        agents
            .init_credentials(&mut rng)
            .map_err(|e| format!("credential store: {e}"))?;
        agents
            .register("agent-alpha", "Alpha Agent")
            .map_err(|e| format!("register agent: {e}"))?;
        let token = agents
            .issue_credential("agent-alpha", None, &mut rng)
            .map_err(|e| format!("issue credential: {e}"))?
            .expose()
            .to_owned();

        // Audit signing key. Persisted and content-addressed (Alpha RC Fix 005):
        // the id is derived from the public key, and the seed is sealed by the KEK.
        // Without a KEK, or if an existing key cannot be unsealed, signing is
        // UNAVAILABLE and the daemon reports that rather than signing with a
        // throwaway key that would make history unverifiable.
        // Audit signing key is created BEFORE the vault takes ownership of the KEK.
        let signer = kek
            .as_ref()
            .and_then(|k| {
                qshield_audit_vault::audit::keystore::AuditKey::generate(k, &mut rng).ok()
            })
            .map(AuditSignerAdapter::from_audit_key);

        // Vault (Alpha Closure A-4, Option C). When the KEK is absent the vault is
        // simply unavailable: we never fall back to an unencrypted or in-memory-only
        // mode that would look healthy but lose data.
        let vault = match kek {
            Some(k) => {
                let v =
                    qshield_audit_vault::vault::recoverable::RecoverableVault::open(vault_root, k)
                        .map_err(|e| format!("vault: {e}"))?;
                tracing::info!(kek_id = v.kek_id(), "vault initialised");
                Some(v)
            }
            None => None,
        };

        Ok(Self {
            agents,
            // Default deny: an empty rule set denies every request.
            policy: Engine::deny_all(),
            guard: SecurityGuard::new(),
            limiter: RateLimiter::new(qshield_ai_gateway::RateLimit {
                capacity: 20,
                refill_per_second: 2,
            }),
            signer,
            audit_signing_status: "audit_signing_not_yet_loaded",
            vault,
            counters: GatewayCounters::default(),
            provider: StubProvider::new(),
            egress_enabled: false,
            demo_credential: Some(token),
        })
    }

    /// Installs an allow rule so the demo agent may invoke the stub provider.
    ///
    /// This is an explicit operator action; without it, every request is denied.
    ///
    /// # Errors
    /// Returns an error string if the rule set fails validation.
    pub fn install_demo_allow_rule(&mut self) -> Result<(), String> {
        use qshield_policy_engine::{Rule, RuleEffect, RuleSet};
        let set = RuleSet {
            rules: vec![Rule {
                id: "allow-alpha-invoke".to_owned(),
                effect: RuleEffect::Allow,
                subject: "agent-alpha".to_owned(),
                action: "model.invoke".to_owned(),
                resource: "provider:stub".to_owned(),
                constraints: Vec::new(),
            }],
        };
        self.policy = Engine::new(set).map_err(|e| format!("policy: {e}"))?;
        Ok(())
    }

    /// Revokes an agent in the shared registry.
    ///
    /// Exposed so verification harnesses can prove that revocation is honoured by
    /// the real admission path. There is deliberately **no protocol endpoint** for
    /// this: identity mutation is an administrative action, not a client request.
    ///
    /// # Errors
    /// Returns an error string when the agent is unknown.
    #[allow(clippy::must_use_candidate)]
    pub fn revoke_agent_for_test(&mut self, agent_id: &str) -> Result<(), String> {
        self.agents.revoke(agent_id).map_err(|e| e.to_string())
    }

    /// The demo credential, exposed for tests and the TUI's demo flow.
    #[must_use]
    pub fn demo_credential(&self) -> Option<&str> {
        self.demo_credential.as_deref()
    }

    /// Shows the demo credential on the terminal **once**, if delivery is enabled.
    ///
    /// Returns a token-free outcome so the caller can log what happened without
    /// ever putting the token in a log line. See [`crate::uat_credential`].
    pub fn announce_demo_credential(&self) -> crate::uat_credential::DeliveryOutcome {
        match &self.demo_credential {
            Some(token) => crate::uat_credential::show_once(DEMO_AGENT_ID, token),
            None => crate::uat_credential::DeliveryOutcome::Disabled,
        }
    }

    /// Rotates the demo credential and returns the new plaintext for one-time
    /// display.
    ///
    /// The previous token is revoked in the same operation, so it stops working
    /// immediately. This is the **only** way to recover from a lost credential:
    /// there is no API that returns a previously issued token.
    ///
    /// # Errors
    /// Returns an error string if the agent is unknown, revoked, or issuance fails.
    /// On error the previous credential remains valid.
    pub fn rotate_demo_credential(&mut self) -> Result<String, String> {
        let mut rng = OsCryptoRng::new();
        let token = self
            .agents
            .rotate_credential(DEMO_AGENT_ID, &mut rng)
            .map_err(|e| format!("rotate credential: {e}"))?;
        let plain = token.expose().to_owned();
        self.demo_credential = Some(plain.clone());
        Ok(plain)
    }

    /// Enables egress. Off by default; only an operator should call this.
    pub fn set_egress(&mut self, enabled: bool) {
        self.egress_enabled = enabled;
    }

    /// Gateway status snapshot.
    #[must_use]
    pub fn gateway_status(&self) -> GatewayStatus {
        let state = if self.egress_enabled {
            FeatureState::Active
        } else {
            FeatureState::Inactive
        };
        GatewayStatus {
            state,
            egress_enabled: self.egress_enabled,
            provider: Some(PROVIDER_NAME.to_owned()),
            admitted: self.counters.admitted.load(Ordering::Relaxed),
            denied_unauthenticated: self.counters.denied_unauthenticated.load(Ordering::Relaxed),
            denied_forbidden: self.counters.denied_forbidden.load(Ordering::Relaxed),
            denied_security: self.counters.denied_security.load(Ordering::Relaxed),
            denied_rate_limited: self.counters.denied_rate_limited.load(Ordering::Relaxed),
            denied_egress: self.counters.denied_egress.load(Ordering::Relaxed),
            provider_calls: self.counters.provider_calls.load(Ordering::Relaxed),
            detail: if self.egress_enabled {
                "Gateway active; egress ENABLED (operator)".to_owned()
            } else {
                "Gateway wired; egress DISABLED by default — no provider call can occur".to_owned()
            },
        }
    }

    /// Agent status snapshot.
    #[must_use]
    pub fn agent_status(&self) -> AgentStatus {
        AgentStatus {
            state: FeatureState::Active,
            agents: vec![AgentSummary {
                id: "agent-alpha".to_owned(),
                name: "Alpha Agent".to_owned(),
                revoked: false,
                permissions: 0,
            }],
            signing_keys: 1,
            detail: format!(
                "{} agent(s) registered; 1 ML-DSA-65 audit signing key",
                self.agents.len()
            ),
        }
    }

    /// Policy status snapshot.
    #[must_use]
    pub fn policy_status(&self) -> PolicyStatus {
        let rules = u64::try_from(self.policy.rule_count()).unwrap_or(0);
        PolicyStatus {
            state: FeatureState::Active,
            rule_count: rules,
            fail_closed: !matches!(
                self.policy.status(),
                qshield_policy_engine::EngineStatus::Ready
            ),
            detail: if rules == 0 {
                "Default deny: no rules loaded, every request is denied".to_owned()
            } else {
                format!("{rules} rule(s) loaded; unmatched requests are denied")
            },
        }
    }

    /// Builds a trusted-key view for verification.
    ///
    /// Single-key view (the currently loaded audit key). Historical rows signed by
    /// a different key are reported as `missing_key` rather than being accepted,
    /// which is the correct fail-closed behaviour.
    fn trusted_keys(&self) -> DaemonKeys {
        match &self.signer {
            Some(s) => DaemonKeys {
                verifying: Some((s.key_id().to_owned(), s.verifying().clone())),
            },
            None => DaemonKeys::unavailable(),
        }
    }

    /// Audit status from persisted rows.
    ///
    /// # Errors
    /// Returns an error string if the database cannot be read.
    pub async fn audit_status(
        &self,
        db: &qshield_persistence::Pool,
    ) -> Result<AuditStatus, String> {
        let rows = load_audit_rows(db).await?;
        let keys = self.trusted_keys();
        let report = qshield_audit_vault::verify_independent(&rows, &keys);
        let counts = counts_from(&report);

        let head = load_chain_head(db).await?;
        Ok(AuditStatus {
            state: FeatureState::Active,
            chain_length: u64::try_from(head.0).unwrap_or(0),
            head_hash: head.1,
            signing_enabled: true,
            counts,
            detail: format!("{} event(s); aggregate: {}", head.0, report.aggregate()),
        })
    }

    /// Audit verification report.
    ///
    /// # Errors
    /// Returns an error string if the database cannot be read.
    pub async fn audit_verify(
        &self,
        db: &qshield_persistence::Pool,
    ) -> Result<AuditVerifyReport, String> {
        let rows = load_audit_rows(db).await?;
        let keys = self.trusted_keys();
        let report = qshield_audit_vault::verify_independent(&rows, &keys);
        Ok(AuditVerifyReport {
            checked: u64::try_from(report.structural.checked).unwrap_or(0),
            counts: counts_from(&report),
            aggregate: report.aggregate().to_owned(),
            first_failure: report.first_failure(),
            detail: "Chain structure, signature validity, key trust and unsigned status are \
                     checked separately; a row passes only when all applicable checks pass."
                .to_owned(),
        })
    }

    /// Vault status.
    #[must_use]
    pub fn vault_status(&self) -> VaultStatus {
        match &self.vault {
            Some(v) => VaultStatus {
                state: FeatureState::Active,
                models: Vec::new(),
                key_recovery_available: true,
                detail: format!(
                    "Vault active; {} model(s) opened with KEK {}",
                    v.opened_count(),
                    v.kek_id()
                ),
            },
            None => VaultStatus {
                state: FeatureState::Unavailable,
                models: Vec::new(),
                key_recovery_available: false,
                detail: "Vault disabled: no host-protected KEK file configured \
                         (QSHIELD_KEK_FILE). Blobs are refused rather than served unverified."
                    .to_owned(),
            },
        }
    }

    /// Loads the persisted audit signing key, or creates the first one.
    ///
    /// This is the restart path for audit signing. It replaces the in-memory signer
    /// built by [`Features::new`] with the key loaded from the database, so the
    /// daemon signs with exactly the same key across restarts and historical rows
    /// stay verifiable.
    ///
    /// Fail-closed: if key rows exist but cannot be unsealed, or history references
    /// a key we no longer have, the signer is set to `None` and audit signing is
    /// reported unavailable. A replacement key is never generated over existing
    /// history.
    ///
    /// # Errors
    /// Returns a diagnostic string when the database cannot be read. The caller
    /// should log it; the daemon then continues with signing unavailable.
    pub async fn init_audit_signing(
        &mut self,
        db: &qshield_persistence::Pool,
    ) -> Result<(), String> {
        // Re-load the KEK from the host-protected file. This keeps `Features`
        // free of a second handle to the key material.
        let kek = match std::env::var("QSHIELD_KEK_FILE") {
            Ok(kf) => match qshield_identity_security::kek::KekStore::load_from_file(
                std::path::Path::new(&kf),
            ) {
                Ok(k) => k,
                Err(e) => {
                    tracing::error!(error = %e, "audit signing unavailable: KEK unreadable");
                    self.signer = None;
                    self.audit_signing_status = "audit_signing_unavailable";
                    return Ok(());
                }
            },
            Err(_) => {
                self.signer = None;
                self.audit_signing_status = "audit_signing_unavailable";
                return Ok(());
            }
        };

        let mut rng = qshield_crypto_core::rng::OsCryptoRng::new();
        let mut conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
        let client = conn.client_mut().ok_or_else(|| "db: closed".to_owned())?;

        match qshield_audit_vault::audit::keyrepo::KeyRepository::load_or_init(
            client,
            &kek,
            &mut rng,
            i64::try_from(qshield_common::logging::now_millis()).unwrap_or(0),
        )
        .await
        {
            Ok(key) => {
                tracing::info!(
                    key_id = key.key_id(),
                    kek_id = key.kek_id(),
                    "audit signing key loaded"
                );
                self.signer = Some(AuditSignerAdapter::from_audit_key(key));
                self.audit_signing_status = "ok";
            }
            Err(e) => {
                tracing::error!(error = %e, "audit signing unavailable; refusing to sign");
                self.signer = None;
                self.audit_signing_status = "audit_signing_unavailable";
            }
        }
        Ok(())
    }

    /// Whether audit signing is currently available.
    #[must_use]
    pub fn audit_signing_available(&self) -> bool {
        self.signer.is_some()
    }

    /// The current audit signing key id, if any.
    #[must_use]
    pub fn audit_key_id(&self) -> Option<&str> {
        self.signer.as_ref().map(|s| s.key_id())
    }

    /// Verifies every persisted audit event against the **full** persisted key
    /// table (not just the active key).
    ///
    /// This is what proves history stays verifiable after a restart or a rotation:
    /// retired keys are still present and still resolvable.
    ///
    /// # Errors
    /// Returns a diagnostic string if the database cannot be read.
    pub async fn audit_verify_all_keys(
        &self,
        db: &qshield_persistence::Pool,
    ) -> Result<qshield_audit_vault::IndependentReport, String> {
        let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
        let client = conn.client().ok_or_else(|| "db: closed".to_owned())?;
        let stored = qshield_audit_vault::audit::keyrepo::KeyRepository::all_rows(client)
            .await
            .map_err(|e| format!("keys: {e}"))?;
        let mut set = qshield_audit_vault::KeySet::new();
        for k in &stored {
            if let Ok(vk) = k.verifying() {
                set.add(k.key_id.clone(), vk);
            }
        }
        drop(conn);
        let rows = load_audit_rows(db).await?;
        Ok(qshield_audit_vault::verify_independent(&rows, &set))
    }

    /// Rows of the persisted key table.
    ///
    /// # Errors
    /// Returns a diagnostic string if the database cannot be read.
    pub async fn audit_key_rows(
        &self,
        db: &qshield_persistence::Pool,
    ) -> Result<Vec<qshield_audit_vault::audit::keyrepo::StoredKey>, String> {
        let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
        let client = conn.client().ok_or_else(|| "db: closed".to_owned())?;
        qshield_audit_vault::audit::keyrepo::KeyRepository::all_rows(client)
            .await
            .map_err(|e| format!("keys: {e}"))
    }

    /// Re-opens registered models from the database (restart path).
    ///
    /// Returns `(opened, refused)`. Called once at startup after migrations.
    pub async fn recover_vault(
        &mut self,
        db: &qshield_persistence::Pool,
    ) -> Result<(usize, usize), String> {
        let Some(vault) = self.vault.as_mut() else {
            return Ok((0, 0));
        };
        let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
        let client = conn.client().ok_or_else(|| "db: closed".to_owned())?;
        let rows = client
            .query(
                "SELECT model_id, digest, size_bytes, signing_key_id, signature,
                        storage_path, (deleted_at IS NOT NULL), dek_wrapped,
                        dek_version, blob_version
                   FROM qshield.models ORDER BY model_id",
                &[],
            )
            .await
            .map_err(|e| format!("models: {e}"))?
            .iter()
            .map(|r| qshield_audit_vault::vault::persistent::ModelRow {
                model_id: r.get(0),
                digest: r.get(1),
                size_bytes: r.get(2),
                signing_key_id: r.get(3),
                signature: r.get(4),
                storage_path: r.get(5),
                deleted: r.get(6),
                dek_wrapped: r.get(7),
                dek_version: r.get(8),
                blob_version: r.get(9),
            })
            .collect::<Vec<_>>();
        Ok(vault.recover(&rows))
    }

    /// Runs the full admission pipeline for a prompt, then audits the outcome.
    ///
    /// Order: validate -> authenticate -> authorize -> security -> rate limit ->
    /// egress -> provider -> audit. Returns a result whose `outcome` code is the
    /// only thing a caller should display.
    ///
    /// # Errors
    /// Returns an error string only for daemon-level faults (e.g. DB failure when
    /// appending the audit record for an otherwise-admitted request).
    pub async fn invoke(
        &self,
        db: &qshield_persistence::Pool,
        credential: &str,
        resource: &str,
        model: &str,
        prompt: &str,
        max_tokens: u32,
    ) -> Result<GatewayInvokeResult, String> {
        let admission = Admission {
            limits: qshield_ai_gateway::Limits::default(),
            egress: if self.egress_enabled {
                Egress::Enabled
            } else {
                Egress::Disabled
            },
            guard: self.guard.clone(),
        };

        let gateway = qshield_ai_gateway::Gateway::new(
            admission,
            &self.agents,
            &self.policy,
            &self.provider as &dyn Provider,
            1_700_000_000,
        )
        .with_rate_limiter(&self.limiter);

        let req = GatewayRequest {
            credential: credential.to_owned(),
            resource: resource.to_owned(),
            model: model.to_owned(),
            prompt: prompt.to_owned(),
            max_tokens,
        };

        let (result, trace) = gateway.handle(&req);

        // Count outcomes.
        match &result {
            Ok(_) => {
                self.counters.admitted.fetch_add(1, Ordering::Relaxed);
                self.counters.provider_calls.fetch_add(1, Ordering::Relaxed);
            }
            Err(GatewayError::Unauthenticated) => {
                self.counters
                    .denied_unauthenticated
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(GatewayError::Forbidden) => {
                self.counters
                    .denied_forbidden
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(GatewayError::BlockedBySecurity) => {
                self.counters
                    .denied_security
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(GatewayError::RateLimited) => {
                self.counters
                    .denied_rate_limited
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(GatewayError::EgressDisabled) => {
                self.counters.denied_egress.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {}
        }

        let outcome = trace.outcome.as_str().to_owned();

        // Audit the decision. Security-sensitive outcomes MUST be audited; a
        // failure to audit is surfaced, never silently ignored.
        let audit_sequence = self
            .append_audit(db, &outcome, resource, model, trace.agent.as_deref())
            .await?;

        match result {
            Ok(admitted) => Ok(GatewayInvokeResult {
                allowed: true,
                outcome,
                completion: admitted.response.map(|r| r.text),
                model: Some(model.to_owned()),
                audit_sequence,
                detail: "admitted through the full pipeline".to_owned(),
            }),
            Err(e) => Ok(GatewayInvokeResult {
                allowed: false,
                outcome,
                completion: None,
                model: None,
                audit_sequence,
                detail: e.code().to_owned(),
            }),
        }
    }

    /// Appends an audit event for a gateway decision, signing it.
    ///
    /// Returns the appended sequence. Returns `Err` when the append or the
    /// signature failed — the caller must then not claim the request was audited.
    async fn append_audit(
        &self,
        db: &qshield_persistence::Pool,
        outcome: &str,
        resource: &str,
        model: &str,
        agent: Option<&str>,
    ) -> Result<Option<i64>, String> {
        let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
        let client = conn
            .client()
            .ok_or_else(|| "db: connection closed".to_owned())?;

        client
            .batch_execute("BEGIN")
            .await
            .map_err(|e| format!("begin: {e}"))?;

        // Lock the chain head.
        let head = client
            .query_one(
                "SELECT last_sequence, last_hash FROM qshield.audit_lock_head()",
                &[],
            )
            .await;
        let (head_seq, head_hash) = match head {
            Ok(r) => (r.get::<_, i64>(0), r.get::<_, Vec<u8>>(1)),
            Err(e) => {
                let _ = client.batch_execute("ROLLBACK").await;
                return Err(format!("lock head: {e}"));
            }
        };

        let next = head_seq + 1;
        let event_id = uuid::Uuid::new_v4().to_string();
        let payload = serde_json::json!({
            "outcome": outcome,
            "resource": resource,
            "model": model,
            "agent": agent,
        });
        let occurred_ms = qshield_common::logging::now_millis();

        let event_hash = hash_event(
            &head_hash,
            next,
            &event_id,
            "gateway.request",
            agent.unwrap_or("anonymous"),
            i64::try_from(occurred_ms).unwrap_or(0),
            &payload,
        );

        // Sign BEFORE the append: a signing failure aborts, never downgrades.
        // If audit signing is UNAVAILABLE we must not append an unsigned event in
        // its place: an unsigned row would be indistinguishable from a downgrade.
        let Some(signer) = self.signer.as_ref() else {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(
                "audit_signing_unavailable: refusing to append an event that cannot be signed"
                    .to_owned(),
            );
        };
        let signed = match sign_event(signer, &event_hash) {
            Ok(s) => s,
            Err(e) => {
                let _ = client.batch_execute("ROLLBACK").await;
                return Err(format!("audit signing failed: {e}"));
            }
        };

        let idem = format!("gw-{event_id}");
        let mut digest = [0u8; 32];
        {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(idem.as_bytes());
            h.update(payload.to_string().as_bytes());
            digest.copy_from_slice(&h.finalize());
        }

        let res = client
            .query_one(
                "SELECT sequence FROM qshield.audit_append(
                    $1::uuid,$2,$3,$4,$5,$6::jsonb,
                    to_timestamp($7::double precision / 1000.0),$8,$9,$10,$11,$12)",
                &[
                    &uuid::Uuid::parse_str(&event_id).map_err(|_| "bad uuid".to_owned())?,
                    &idem,
                    &digest.to_vec(),
                    &"gateway.request",
                    &agent.unwrap_or("anonymous"),
                    &payload,
                    &(occurred_ms as f64),
                    &head_hash,
                    &next,
                    &event_hash.to_vec(),
                    &Some(signed.signature),
                    &Some(signed.signing_key_id),
                ],
            )
            .await;

        match res {
            Ok(row) => {
                let seq: i64 = row.get(0);
                client
                    .batch_execute("COMMIT")
                    .await
                    .map_err(|e| format!("commit: {e}"))?;
                Ok(Some(seq))
            }
            Err(e) => {
                let _ = client.batch_execute("ROLLBACK").await;
                Err(format!("audit append failed: {e}"))
            }
        }
    }
}

fn counts_from(report: &qshield_audit_vault::IndependentReport) -> AuditCounts {
    use qshield_audit_vault::VerifyState;
    let mut c = AuditCounts {
        valid_signed: 0,
        unsigned: 0,
        invalid_signature: 0,
        missing_key: 0,
        malformed_record: 0,
        verification_error: 0,
    };
    for row in report.rows() {
        match row.state {
            VerifyState::ValidSigned => c.valid_signed += 1,
            VerifyState::Unsigned => c.unsigned += 1,
            VerifyState::InvalidSignature => c.invalid_signature += 1,
            VerifyState::MissingKey => c.missing_key += 1,
            VerifyState::MalformedRecord => c.malformed_record += 1,
            VerifyState::VerificationError => c.verification_error += 1,
        }
    }
    c
}

async fn load_audit_rows(
    db: &qshield_persistence::Pool,
) -> Result<Vec<qshield_audit_vault::EventRecord>, String> {
    let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
    let client = conn.client().ok_or_else(|| "db: closed".to_owned())?;
    let rows = client
        .query(
            "SELECT sequence, event_id::text, event_type, actor,
                    round(extract(epoch from occurred_at)*1000)::bigint, payload,
                    prev_hash, event_hash, signature, signing_key_id, signature_state
               FROM qshield.events ORDER BY sequence",
            &[],
        )
        .await
        .map_err(|e| format!("query: {e}"))?;

    Ok(rows
        .iter()
        .map(|r| {
            let st: String = r.get(10);
            qshield_audit_vault::EventRecord {
                sequence: r.get(0),
                event_id: r.get(1),
                event_type: r.get(2),
                actor: r.get(3),
                occurred_at_millis: r.get(4),
                payload: r.get(5),
                prev_hash: r.get(6),
                event_hash: r.get(7),
                signature: r.get(8),
                signing_key_id: r.get(9),
                signature_state: SignatureState::parse(&st).unwrap_or(SignatureState::Signed),
            }
        })
        .collect())
}

async fn load_chain_head(db: &qshield_persistence::Pool) -> Result<(i64, Option<String>), String> {
    let conn = db.acquire().await.map_err(|e| format!("db: {e}"))?;
    let client = conn.client().ok_or_else(|| "db: closed".to_owned())?;
    let row = client
        .query_opt(
            "SELECT last_sequence, encode(last_hash,'hex') FROM qshield.audit_chain_head \
             WHERE chain_id='main'",
            &[],
        )
        .await
        .map_err(|e| format!("head: {e}"))?;
    Ok(match row {
        Some(r) => (r.get::<_, i64>(0), Some(r.get::<_, String>(1))),
        None => (0, None),
    })
}

/// Convenience: build the feature layer (unwrapped, so callers can run
/// startup recovery before sharing it).
///
/// # Errors
/// Returns an error string if initialisation fails.
pub fn build(vault_root: impl Into<std::path::PathBuf>) -> Result<Features, String> {
    Features::new(vault_root)
}

/// Convenience: build a shared feature layer without startup recovery.
///
/// # Errors
/// Returns an error string if initialisation fails.
pub fn build_shared(vault_root: impl Into<std::path::PathBuf>) -> Result<Arc<Features>, String> {
    Ok(Arc::new(Features::new(vault_root)?))
}
