// SPDX-License-Identifier: Apache-2.0
//! # `qshield-policy-engine` — Batch 1
//!
//! Deterministic, **default-deny** authorization evaluation.
//!
//! ## Guarantees
//!
//! | Requirement (taskbook §6 Batch 1) | How it is met |
//! |---|---|
//! | Default deny | [`Engine::evaluate`] returns [`Decision::Deny`] whenever no rule matches, and when the rule set fails to load |
//! | No wildcard allow shipped | The built-in rule set is **empty**; a `*` subject/action in a *shipped* default is rejected at load time |
//! | Denial reasons do not leak internals | [`Decision::Deny`] carries only a [`DenyReason`] enum value, never table names, SQL, or rule text |
//! | Deterministic | Evaluation is a pure function of the request and an immutable rule snapshot |
//! | Failure never degrades to allow | A load/parse failure yields an [`Engine`] in *failing* state where every request is denied |
//!
//! ## Model
//!
//! A request is a [`Request`] of (subject, action, resource) plus optional
//! [`Context`] attributes. A [`Rule`] grants an action on a resource to a subject
//! when its match constraints hold. Evaluation is:
//!
//! 1. **Deny rules win** over allow rules (explicit deny has higher precedence).
//! 2. Otherwise the **first matching allow rule** permits.
//! 3. Otherwise **deny** (default deny).
//!
//! ## Not implemented (deliberately out of Batch 1 scope)
//!
//! No database access, no persistence of policies, no Enterprise RBAC
//! hierarchies, no remote policy distribution. Loading policies from PostgreSQL is
//! deferred; this crate exposes a [`PolicyRepo`] trait so a later batch can inject
//! one without changing evaluation semantics.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod engine;
mod error;
mod model;
mod repo;
mod rules;

pub use engine::{Engine, EngineStatus};
pub use error::PolicyError;
pub use model::{Action, ContextValue, Decision, DenyReason, Request, Resource, Subject};
pub use repo::{FailingRepo, InMemoryRepo, PolicyRepo};
pub use rules::{Constraint, Rule, RuleEffect, RuleSet};
