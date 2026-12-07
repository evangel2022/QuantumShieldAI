// SPDX-License-Identifier: Apache-2.0
//! Agent identities: registration, authentication and revocation.
//!
//! ## Fail-closed rules
//!
//! - A revoked agent cannot authenticate, even with a valid credential.
//! - An unknown agent, an unknown credential and a wrong credential are
//!   indistinguishable to the caller.
//! - Every failure path returns an error; nothing falls through to "allow".

use std::collections::BTreeMap;
use std::fmt;

use qshield_crypto_core::rng::OsCryptoRng;

use crate::credentials::{CredentialStore, SecretToken};
use crate::error::IdentityError;

/// A registered agent identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// Stable identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Whether the agent has been revoked.
    pub revoked: bool,
}

/// The agent registry, paired with its credential store.
#[derive(Default)]
pub struct AgentRegistry {
    agents: BTreeMap<String, Agent>,
    credentials: Option<CredentialStore>,
}

impl fmt::Debug for AgentRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRegistry")
            .field("agents", &self.agents.len())
            .field("has_credentials", &self.credentials.is_some())
            .finish()
    }
}

impl AgentRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialises the credential store.
    ///
    /// # Errors
    /// Returns [`IdentityError::Crypto`] if the RNG fails.
    pub fn init_credentials(&mut self, rng: &mut OsCryptoRng) -> Result<(), IdentityError> {
        self.credentials = Some(CredentialStore::new(rng)?);
        Ok(())
    }

    /// Registers an agent.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] for empty or duplicate ids.
    pub fn register(&mut self, id: &str, name: &str) -> Result<&Agent, IdentityError> {
        if id.trim().is_empty() || name.trim().is_empty() {
            return Err(IdentityError::InvalidInput);
        }
        if self.agents.contains_key(id) {
            return Err(IdentityError::InvalidInput);
        }
        self.agents.insert(
            id.to_owned(),
            Agent {
                id: id.to_owned(),
                name: name.to_owned(),
                revoked: false,
            },
        );
        self.agents.get(id).ok_or(IdentityError::InvalidInput)
    }

    /// Looks up an agent.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownAgent`].
    pub fn get(&self, id: &str) -> Result<&Agent, IdentityError> {
        self.agents.get(id).ok_or(IdentityError::UnknownAgent)
    }

    /// Revokes an agent and all of its credentials.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownAgent`] when absent.
    pub fn revoke(&mut self, id: &str) -> Result<(), IdentityError> {
        let agent = self.agents.get_mut(id).ok_or(IdentityError::UnknownAgent)?;
        agent.revoked = true;
        Ok(())
    }

    /// Issues a credential to an existing, active agent.
    ///
    /// # Errors
    /// - [`IdentityError::UnknownAgent`] when absent.
    /// - [`IdentityError::AgentRevoked`] when revoked.
    /// - [`IdentityError::Unavailable`] when credentials are not initialised.
    pub fn issue_credential(
        &mut self,
        agent_id: &str,
        expires_at: Option<i64>,
        rng: &mut OsCryptoRng,
    ) -> Result<SecretToken, IdentityError> {
        let agent = self.get(agent_id)?;
        if agent.revoked {
            return Err(IdentityError::AgentRevoked);
        }
        let store = self
            .credentials
            .as_mut()
            .ok_or(IdentityError::Unavailable)?;
        store.issue(agent_id, expires_at, rng)
    }

    /// Authenticates a presented token as of `now`.
    ///
    /// **Order matters:** the credential is validated first, then the agent's
    /// revocation is checked, so a revoked agent is rejected even with a
    /// structurally valid credential.
    ///
    /// # Errors
    /// See [`CredentialStore::verify`], plus [`IdentityError::AgentRevoked`].
    pub fn authenticate(&self, token: &str, now: i64) -> Result<&Agent, IdentityError> {
        let store = self
            .credentials
            .as_ref()
            .ok_or(IdentityError::Unavailable)?;
        let cred = store.verify(token, now)?;
        let agent = self
            .agents
            .get(&cred.agent_id)
            .ok_or(IdentityError::InvalidCredential)?;
        if agent.revoked {
            return Err(IdentityError::AgentRevoked);
        }
        Ok(agent)
    }

    /// Revokes every credential held by `agent_id` and issues a fresh one.
    ///
    /// ## Why this exists (UAT ENHANCEMENT-002)
    ///
    /// The demo credential is shown to the operator exactly once, on a terminal, and
    /// is never retrievable afterwards. If it is lost, this is the **only** supported
    /// way to regain access: the old token is revoked in the same operation that a
    /// new one is minted, so there is never a window with two valid tokens and never
    /// a path to read the old plaintext back.
    ///
    /// ## Atomicity
    ///
    /// The new credential is issued first; only if that succeeds are the old ones
    /// revoked. If issuance fails, the previous token remains valid and the caller
    /// gets an error — never a state with no credential at all.
    ///
    /// # Errors
    /// - [`IdentityError::UnknownAgent`] when the agent is absent.
    /// - [`IdentityError::AgentRevoked`] when the agent itself is revoked.
    /// - [`IdentityError::Unavailable`] when credentials are not initialised.
    pub fn rotate_credential(
        &mut self,
        agent_id: &str,
        rng: &mut OsCryptoRng,
    ) -> Result<SecretToken, IdentityError> {
        let agent = self.get(agent_id)?;
        if agent.revoked {
            return Err(IdentityError::AgentRevoked);
        }

        let store = self
            .credentials
            .as_mut()
            .ok_or(IdentityError::Unavailable)?;

        // 1. Mint the replacement first so a failure leaves the old token usable.
        let token = store.issue(agent_id, None, rng)?;

        // 2. Revoke every OTHER credential belonging to this agent. The credential
        //    just issued must survive, so it is excluded by its own hash.
        store.revoke_all_except(agent_id, &token);

        Ok(token)
    }

    /// Number of registered agents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.agents.len()
    }

    /// True when no agents are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.agents.is_empty()
    }
}
