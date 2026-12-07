// SPDX-License-Identifier: Apache-2.0
//! Database configuration and fail-closed validation (D3 flavour).
//!
//! The connection string is held in a [`SecretString`]-style wrapper so that it is
//! **never** rendered by `Debug`, and is zeroed on drop. Superuser refusal is part
//! of configuration validation, not of query execution, so a misconfigured daemon
//! fails before it can perform any work.

use std::fmt;

use qshield_common::config::Secret;
use tokio_postgres::Config as PgConfig;

use crate::error::PersistenceError;
use crate::roles::{APP_ROLE, SUPERUSER_FORBIDDEN_MESSAGE};

/// Runtime database configuration.
pub struct DbConfig {
    conn: Secret,
    role: String,
    host: String,
    port: u16,
    database: String,
}

impl fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Deliberately omits the connection string and any credential.
        f.debug_struct("DbConfig")
            .field("role", &self.role)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

impl DbConfig {
    /// Parse and validate a PostgreSQL connection URL.
    ///
    /// # Errors
    /// Returns [`PersistenceError::InvalidConfig`] when the URL is malformed, and
    /// [`PersistenceError::SuperuserRefused`] when the URL names `postgres` (or
    /// supplies no user, which libpq defaults to the superuser).
    pub fn parse(url: &str) -> Result<Self, PersistenceError> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(PersistenceError::InvalidConfig);
        }
        // Refuse obviously-superuser URLs before parsing, so the refusal is
        // independent of driver behaviour.
        if names_superuser(trimmed) {
            return Err(PersistenceError::SuperuserRefused(
                SUPERUSER_FORBIDDEN_MESSAGE,
            ));
        }

        let pg = trimmed
            .parse::<PgConfig>()
            .map_err(|_| PersistenceError::InvalidConfig)?;

        let role = pg
            .get_user()
            .ok_or(PersistenceError::SuperuserRefused(
                SUPERUSER_FORBIDDEN_MESSAGE,
            ))?
            .to_owned();
        if role == "postgres" {
            return Err(PersistenceError::SuperuserRefused(
                SUPERUSER_FORBIDDEN_MESSAGE,
            ));
        }

        // `Host` has a `Unix` variant on Unix targets only, so this match must be
        // exhaustive on both platforms. A Unix socket path is not a TCP host and is
        // deliberately not used as one; it falls through to the default.
        let host = pg
            .get_hosts()
            .iter()
            .map(|h| match h {
                tokio_postgres::config::Host::Tcp(t) => t.clone(),
                #[cfg(unix)]
                tokio_postgres::config::Host::Unix(_) => "localhost".to_owned(),
            })
            .next()
            .unwrap_or_else(|| "localhost".to_owned());
        let port = pg.get_ports().first().copied().unwrap_or(5432);
        let database = pg.get_dbname().unwrap_or("qshield").to_owned();

        Ok(Self {
            conn: Secret::new(trimmed.to_owned()),
            role,
            host,
            port,
            database,
        })
    }

    /// The connection string, exposed only for handing to the driver.
    #[must_use]
    pub fn connection_string(&self) -> &str {
        self.conn.expose()
    }

    /// Role requested by the connection string.
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Host component.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port component.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Database name.
    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Ensures the live session is the least-privilege runtime role and not a
    /// superuser. This is the D3-style fail-closed check performed after connect.
    ///
    /// # Errors
    /// Returns [`PersistenceError::SuperuserRefused`] or
    /// [`PersistenceError::WrongRole`].
    pub fn verify_runtime_session(
        session_user: &str,
        is_superuser: bool,
    ) -> Result<(), PersistenceError> {
        if is_superuser {
            return Err(PersistenceError::SuperuserRefused(
                SUPERUSER_FORBIDDEN_MESSAGE,
            ));
        }
        if session_user != APP_ROLE {
            return Err(PersistenceError::WrongRole {
                actual: session_user.to_owned(),
                expected: APP_ROLE,
            });
        }
        Ok(())
    }
}

/// Detects a superuser identity in a URL without logging it.
fn names_superuser(url: &str) -> bool {
    // Accept both `postgres://user:...` and keyword/value forms.
    let lower = url.to_ascii_lowercase();
    lower.starts_with("postgres://postgres:")
        || lower.starts_with("postgresql://postgres:")
        || lower.starts_with("postgres://postgres@")
        || lower.starts_with("postgresql://postgres@")
        || lower.contains("user=postgres ")
        || lower.ends_with("user=postgres")
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP_URL: &str = "postgres://qshield_app:pw@127.0.0.1:5432/qshield";

    #[test]
    fn accepts_least_privilege_app_url() {
        let c = DbConfig::parse(APP_URL).unwrap();
        assert_eq!(c.role(), APP_ROLE);
        assert_eq!(c.host(), "127.0.0.1");
        assert_eq!(c.port(), 5432);
        assert_eq!(c.database(), "qshield");
    }

    #[test]
    fn refuses_superuser_url() {
        let err = DbConfig::parse("postgres://postgres:pw@127.0.0.1:5432/qshield").unwrap_err();
        assert!(matches!(err, PersistenceError::SuperuserRefused(_)));
    }

    #[test]
    fn refuses_superuser_before_parsing() {
        // Even a URL that the driver would reject must surface as a refusal.
        let err = DbConfig::parse("postgres://postgres@").unwrap_err();
        assert!(matches!(err, PersistenceError::SuperuserRefused(_)));
    }

    #[test]
    fn refuses_empty_url() {
        assert!(matches!(
            DbConfig::parse("   ").unwrap_err(),
            PersistenceError::InvalidConfig
        ));
    }

    #[test]
    fn debug_output_never_contains_password() {
        let c = DbConfig::parse(APP_URL).unwrap();
        let rendered = format!("{c:?}");
        assert!(!rendered.contains("pw"));
        assert!(!rendered.contains("postgres://"));
    }

    #[test]
    fn runtime_session_must_be_app_and_not_superuser() {
        assert!(DbConfig::verify_runtime_session("qshield_app", false).is_ok());
        assert!(matches!(
            DbConfig::verify_runtime_session("qshield_app", true).unwrap_err(),
            PersistenceError::SuperuserRefused(_)
        ));
        assert!(matches!(
            DbConfig::verify_runtime_session("postgres", false).unwrap_err(),
            PersistenceError::WrongRole { .. }
        ));
    }
}
