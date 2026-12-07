// SPDX-License-Identifier: Apache-2.0
//! QuantumShield AI — persistence foundation (Batch 0).
//!
//! This crate owns **only generic persistence infrastructure**:
//!
//! - connection configuration and a small bounded connection pool;
//! - explicit transaction boundaries (`Tx`);
//! - the migration runner (version tracking, checksums, advisory lock,
//!   transactional-by-default execution, and non-transactional recovery);
//! - least-privilege role constants and superuser refusal.
//!
//! It deliberately contains **no feature-specific schema**. In particular it does
//! *not* define audit tables, the audit chain head, or `audit_append` — those are
//! owned by Batch 6a (taskbook §6.0.1, C3). B0 asserts their absence.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod config;
pub mod error;
pub mod migrate;
pub mod pool;
pub mod roles;
pub mod tx;

pub use config::DbConfig;
pub use error::PersistenceError;
pub use migrate::{Checksum, MigrateOutcome, Migration, MigrationRunner, MigrationStatus};
pub use pool::Pool;
pub use roles::{RolePrivilege, APP_ROLE, MIGRATOR_ROLE, OWNER_ROLE, SUPERUSER_FORBIDDEN_MESSAGE};
pub use tx::Tx;
