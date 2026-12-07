// SPDX-License-Identifier: Apache-2.0
//! Tool permissions and the approval queue.
//!
//! Permissions are **default-deny**: an agent has no tool permission until one is
//! explicitly granted, and a revoked grant takes effect on the next check.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::error::IdentityError;

/// A granted tool permission.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Permission {
    /// The tool identifier, e.g. `model.invoke`.
    pub tool: String,
}

/// The permission store.
#[derive(Default)]
pub struct PermissionStore {
    grants: BTreeMap<String, BTreeSet<String>>,
}

impl fmt::Debug for PermissionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionStore")
            .field("agents_with_grants", &self.grants.len())
            .finish()
    }
}

impl PermissionStore {
    /// An empty store (nothing is permitted to anyone).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Grants `tool` to `agent_id`.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] for empty arguments.
    pub fn grant(&mut self, agent_id: &str, tool: &str) -> Result<(), IdentityError> {
        if agent_id.trim().is_empty() || tool.trim().is_empty() {
            return Err(IdentityError::InvalidInput);
        }
        self.grants
            .entry(agent_id.to_owned())
            .or_default()
            .insert(tool.to_owned());
        Ok(())
    }

    /// Revokes `tool` from `agent_id`. Immediate.
    ///
    /// # Errors
    /// Returns [`IdentityError::UnknownAgent`] when the agent has no grants.
    pub fn revoke(&mut self, agent_id: &str, tool: &str) -> Result<(), IdentityError> {
        let set = self
            .grants
            .get_mut(agent_id)
            .ok_or(IdentityError::UnknownAgent)?;
        set.remove(tool);
        Ok(())
    }

    /// Returns whether `agent_id` may use `tool`.
    #[must_use]
    pub fn permits(&self, agent_id: &str, tool: &str) -> bool {
        self.grants.get(agent_id).is_some_and(|s| s.contains(tool))
    }

    /// Enforces a permission, returning a denial error when absent.
    ///
    /// # Errors
    /// Returns [`IdentityError::PermissionDenied`].
    pub fn require(&self, agent_id: &str, tool: &str) -> Result<(), IdentityError> {
        if self.permits(agent_id, tool) {
            Ok(())
        } else {
            Err(IdentityError::PermissionDenied)
        }
    }

    /// Lists an agent's granted tools (sorted).
    #[must_use]
    pub fn grants_for(&self, agent_id: &str) -> Vec<String> {
        self.grants
            .get(agent_id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// A request awaiting human approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Request identifier.
    pub id: String,
    /// Requesting agent.
    pub agent_id: String,
    /// Tool the agent wants to use.
    pub tool: String,
    /// Whether a decision has been recorded.
    pub decided: bool,
    /// Whether the request was approved (`None` until decided).
    pub approved: Option<bool>,
}

/// The approval queue. Undecided requests are **not** approved.
#[derive(Default)]
pub struct ApprovalQueue {
    requests: BTreeMap<String, ApprovalRequest>,
    next_id: u64,
}

impl fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalQueue")
            .field("requests", &self.requests.len())
            .finish()
    }
}

impl ApprovalQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a request.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] for empty arguments.
    pub fn submit(&mut self, agent_id: &str, tool: &str) -> Result<ApprovalRequest, IdentityError> {
        if agent_id.trim().is_empty() || tool.trim().is_empty() {
            return Err(IdentityError::InvalidInput);
        }
        self.next_id += 1;
        let id = format!("approval-{}", self.next_id);
        let req = ApprovalRequest {
            id: id.clone(),
            agent_id: agent_id.to_owned(),
            tool: tool.to_owned(),
            decided: false,
            approved: None,
        };
        self.requests.insert(id, req.clone());
        Ok(req)
    }

    /// Records a decision.
    ///
    /// # Errors
    /// Returns [`IdentityError::InvalidInput`] when the request is unknown or
    /// already decided (a decision cannot be silently overwritten).
    pub fn decide(&mut self, id: &str, approved: bool) -> Result<(), IdentityError> {
        let req = self
            .requests
            .get_mut(id)
            .ok_or(IdentityError::InvalidInput)?;
        if req.decided {
            return Err(IdentityError::InvalidInput);
        }
        req.decided = true;
        req.approved = Some(approved);
        Ok(())
    }

    /// Whether an operation is authorised by an **approved** request.
    #[must_use]
    pub fn is_approved(&self, id: &str) -> bool {
        self.requests
            .get(id)
            .is_some_and(|r| r.decided && r.approved == Some(true))
    }

    /// Number of queued requests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}
