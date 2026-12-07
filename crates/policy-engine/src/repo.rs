// SPDX-License-Identifier: Apache-2.0
//! Policy source abstraction.
//!
//! Batch 1 does not persist policies. This trait exists so a later batch can load
//! policies from PostgreSQL **without changing evaluation semantics**.

use std::sync::Arc;

use crate::error::PolicyError;
use crate::rules::RuleSet;

/// A source of policy rules.
pub trait PolicyRepo: Send + Sync + std::fmt::Debug {
    /// Loads the current rule set.
    ///
    /// # Errors
    /// Returns [`PolicyError::Unavailable`] when the source cannot be read. The
    /// engine treats any error as **deny-all**, never as "no rules, therefore allow".
    fn load(&self) -> Result<RuleSet, PolicyError>;
}

/// An in-memory policy source, used for tests and for the shipped default.
#[derive(Debug, Clone)]
pub struct InMemoryRepo {
    set: Arc<RuleSet>,
}

impl InMemoryRepo {
    /// Wraps a rule set.
    #[must_use]
    pub fn new(set: RuleSet) -> Self {
        Self { set: Arc::new(set) }
    }

    /// An empty rule set — every request is then denied by default.
    #[must_use]
    pub fn empty() -> Self {
        Self::new(RuleSet::empty())
    }
}

impl PolicyRepo for InMemoryRepo {
    fn load(&self) -> Result<RuleSet, PolicyError> {
        Ok((*self.set).clone())
    }
}

/// A source that always fails, used to prove fail-closed behaviour.
#[derive(Debug, Clone, Copy, Default)]
pub struct FailingRepo;

impl PolicyRepo for FailingRepo {
    fn load(&self) -> Result<RuleSet, PolicyError> {
        Err(PolicyError::Unavailable)
    }
}
