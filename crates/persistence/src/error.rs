// SPDX-License-Identifier: Apache-2.0
//! Persistence error type.
//!
//! Every variant is deliberately **secret-free**: `DATABASE_URL`, passwords and
//! any connection string content are never interpolated into an error message.
//! PostgreSQL's own message text is included only for server-reported errors,
//! which never contain the client's password.

use thiserror::Error;

/// Errors produced by the persistence layer.
#[derive(Debug, Error)]
pub enum PersistenceError {
    /// The connection string could not be parsed or is malformed.
    #[error("invalid database configuration")]
    InvalidConfig,

    /// The configured role is a superuser. The daemon must never run as one.
    #[error("{0}")]
    SuperuserRefused(&'static str),

    /// The configured role is not the expected least-privilege role.
    #[error("configured role '{actual}' is not the permitted runtime role '{expected}'")]
    WrongRole {
        /// Role discovered on the live connection.
        actual: String,
        /// Role the runtime is required to use.
        expected: &'static str,
    },

    /// Establishing a connection failed.
    #[error("failed to connect: {0}")]
    Connect(String),

    /// The pool has no free connection and the acquire deadline elapsed.
    #[error("timed out acquiring a pooled connection")]
    PoolTimeout,

    /// A migration file is invalid (bad name, duplicate version, unreadable).
    #[error("invalid migration: {0}")]
    InvalidMigration(String),

    /// An already-applied migration's content no longer matches its checksum.
    #[error("migration {version} checksum mismatch: database has {recorded}, file has {actual}")]
    ChecksumMismatch {
        /// Migration version.
        version: i32,
        /// Checksum recorded when the migration was applied.
        recorded: String,
        /// Checksum of the file on disk now.
        actual: String,
    },

    /// A migration's declared or observed state is unsafe to continue from.
    #[error("migration {version} cannot proceed: {reason}")]
    MigrationBlocked {
        /// Migration version.
        version: i32,
        /// Human-readable reason (never contains credentials).
        reason: String,
    },

    /// SQL execution failed.
    #[error("database error: {0}")]
    Sql(String),

    /// A transaction was used after being consumed or after a rollback.
    #[error("transaction is no longer usable")]
    TxClosed,
}

impl From<tokio_postgres::Error> for PersistenceError {
    fn from(e: tokio_postgres::Error) -> Self {
        // `tokio_postgres::Error`'s own Display is often the useless string
        // "db error". Reconstruct a diagnosable message from the DbError, which
        // carries SQLSTATE and the server's message. Neither contains the
        // connection string or password.
        if let Some(db) = e.as_db_error() {
            return PersistenceError::Sql(format!(
                "{} (SQLSTATE {})",
                db.message(),
                db.code().code()
            ));
        }
        PersistenceError::Sql(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_never_contain_a_dsn_or_password() {
        let errs = [
            PersistenceError::InvalidConfig,
            PersistenceError::SuperuserRefused(crate::roles::SUPERUSER_FORBIDDEN_MESSAGE),
            PersistenceError::PoolTimeout,
            PersistenceError::TxClosed,
            PersistenceError::ChecksumMismatch {
                version: 1,
                recorded: "aa".into(),
                actual: "bb".into(),
            },
        ];
        for e in errs {
            let text = format!("{e}").to_lowercase();
            assert!(!text.contains("postgres://"), "{text}");
            assert!(!text.contains("password="), "{text}");
        }
    }
}
