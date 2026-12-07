// SPDX-License-Identifier: Apache-2.0
//! Fail-closed configuration.
//!
//! Configuration is read from the process environment. Every value is validated
//! and any value that would silently weaken security aborts startup. In
//! particular:
//!
//! * the daemon refuses to bind to a non-loopback address unless the operator
//!   explicitly acknowledges the risk with `QSHIELD_ALLOW_NON_LOOPBACK=true`;
//! * an unparseable value is an error, never a silent fallback;
//! * unknown `QSHIELD_ENV` values are rejected.
//!
//! Secrets are held in [`Secret`] wrappers that zero memory on drop and print
//! as `[REDACTED]`.

use std::net::SocketAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{Error, Result};

/// A string wrapper that never reveals its contents through `Debug`/`Display`.
///
/// Memory is zeroed on drop. Use [`Secret::expose`] at the one place that
/// genuinely needs the value — never in a log record.
#[derive(Clone, Default)]
pub struct Secret(String);

impl Secret {
    /// Wraps a value.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the secret for use at a trust boundary.
    ///
    /// Callers must not log, format, or serialise the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the secret is empty or absent.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            f.write_str("Secret(<unset>)")
        } else {
            f.write_str("Secret([REDACTED])")
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Deployment environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Human-readable logs, verbose diagnostics.
    Development,
    /// JSON logs, no verbose diagnostics.
    Production,
}

impl Environment {
    /// Parses an environment label, rejecting anything unrecognised.
    ///
    /// # Errors
    /// Returns [`Error::Config`] for unknown values.
    pub fn parse_strict(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "development" | "dev" => Ok(Self::Development),
            "production" | "prod" => Ok(Self::Production),
            other => Err(Error::config(format!(
                "QSHIELD_ENV must be 'development' or 'production', got {other:?}"
            ))),
        }
    }

    /// Returns `true` in production.
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// Fully validated daemon configuration.
#[derive(Clone)]
pub struct Config {
    /// Deployment environment.
    pub environment: Environment,
    /// `tracing` filter directive (e.g. `info,qshield_daemon=debug`).
    pub log_filter: String,
    /// Address the daemon listens on.
    pub bind_addr: SocketAddr,
    /// Explicit acknowledgement required to bind beyond loopback.
    pub allow_non_loopback: bool,
    /// PostgreSQL connection string, if configured. Never logged.
    pub database_url: Secret,
    /// Optional directory for rotating on-disk logs. `None` logs to stderr.
    pub log_dir: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("environment", &self.environment)
            .field("log_filter", &self.log_filter)
            .field("bind_addr", &self.bind_addr)
            .field("allow_non_loopback", &self.allow_non_loopback)
            .field("database_url", &self.database_url)
            .field("log_dir", &self.log_dir)
            .finish()
    }
}

impl Config {
    /// Loads configuration from an iterator of `(key, value)` pairs.
    ///
    /// This is the testable core of [`Config::from_env`].
    ///
    /// # Errors
    /// Returns [`Error::Config`] when a value is malformed or unsafe.
    pub fn from_pairs<I, K, V>(pairs: I) -> Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut environment_raw = None;
        let mut log_filter = None;
        let mut bind_addr_raw = None;
        let mut allow_non_loopback_raw = None;
        let mut database_url = None;
        let mut log_dir = None;

        for (k, v) in pairs {
            let k = k.into();
            let v = v.into();
            match k.as_str() {
                "QSHIELD_ENV" => environment_raw = Some(v),
                "QSHIELD_LOG" => log_filter = Some(v),
                "QSHIELD_BIND_ADDR" => bind_addr_raw = Some(v),
                "QSHIELD_ALLOW_NON_LOOPBACK" => allow_non_loopback_raw = Some(v),
                "DATABASE_URL" | "QSHIELD_DATABASE_URL" => database_url = Some(v),
                "QSHIELD_LOG_DIR" => log_dir = Some(v),
                _ => {}
            }
        }

        let environment = match environment_raw {
            Some(v) => Environment::parse_strict(&v)?,
            None => Environment::Development,
        };

        let log_filter = log_filter.unwrap_or_else(|| "info".to_owned());
        validate_log_filter(&log_filter)?;

        let bind_addr = match bind_addr_raw {
            Some(v) => parse_socket_addr(&v)?,
            None => parse_socket_addr(crate::DEFAULT_BIND_ADDR)?,
        };

        let allow_non_loopback = match allow_non_loopback_raw {
            Some(v) => parse_bool(&v)?,
            None => false,
        };

        if !bind_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(Error::config(format!(
                "refusing to bind to non-loopback address {bind_addr}; \
                 set QSHIELD_ALLOW_NON_LOOPBACK=true only if the socket is \
                 protected by an authenticated transport"
            )));
        }

        let log_dir = log_dir
            .filter(|d| !d.trim().is_empty())
            .map(std::path::PathBuf::from);

        Ok(Self {
            environment,
            log_filter,
            bind_addr,
            allow_non_loopback,
            database_url: Secret::new(database_url.unwrap_or_default()),
            log_dir,
        })
    }

    /// Loads configuration from the process environment.
    ///
    /// # Errors
    /// Returns [`Error::Config`] when a value is malformed or unsafe.
    pub fn from_env() -> Result<Self> {
        Self::from_pairs(std::env::vars())
    }

    /// The base URL used by clients to reach the daemon health endpoint.
    ///
    /// Only loopback is returned verbatim; anything else requires the explicit
    /// acknowledgement flag (already enforced at load time).
    #[must_use]
    pub fn loopback_url(&self) -> String {
        format!("tcp://{}", self.bind_addr)
    }
}

fn parse_socket_addr(value: &str) -> Result<SocketAddr> {
    SocketAddr::from_str(value.trim()).map_err(|_| {
        Error::config(format!(
            "invalid socket address {value:?} (expected IP:PORT)"
        ))
    })
}

fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        other => Err(Error::config(format!(
            "invalid boolean {other:?} (expected true/false)"
        ))),
    }
}

fn validate_log_filter(filter: &str) -> Result<()> {
    if filter.trim().is_empty() {
        return Err(Error::config("QSHIELD_LOG must not be empty"));
    }
    if filter.len() > 512 {
        return Err(Error::config("QSHIELD_LOG is unreasonably long"));
    }
    // Reject characters that would allow log-injection of ANSI escapes or
    // newlines through the filter directive itself.
    if filter.chars().any(|c| c.is_control()) {
        return Err(Error::config(
            "QSHIELD_LOG must not contain control characters",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config> {
        Config::from_pairs(pairs.iter().map(|(k, v)| (*k, *v)))
    }

    #[test]
    fn defaults_are_loopback_and_development() {
        let c = cfg(&[]).expect("defaults are valid");
        assert_eq!(c.environment, Environment::Development);
        assert_eq!(c.bind_addr.to_string(), crate::DEFAULT_BIND_ADDR);
        assert!(!c.allow_non_loopback);
        assert!(c.database_url.is_empty());
    }

    #[test]
    fn rejects_non_loopback_without_acknowledgement() {
        let err = cfg(&[("QSHIELD_BIND_ADDR", "0.0.0.0:7847")]).unwrap_err();
        assert!(err.to_string().contains("non-loopback"), "{err}");
    }

    #[test]
    fn allows_non_loopback_with_acknowledgement() {
        let c = cfg(&[
            ("QSHIELD_BIND_ADDR", "0.0.0.0:7847"),
            ("QSHIELD_ALLOW_NON_LOOPBACK", "true"),
        ])
        .expect("explicit acknowledgement permits binding");
        assert!(c.allow_non_loopback);
    }

    #[test]
    fn rejects_malformed_values() {
        assert!(cfg(&[("QSHIELD_BIND_ADDR", "not-an-addr")]).is_err());
        assert!(cfg(&[("QSHIELD_ENV", "staging")]).is_err());
        assert!(cfg(&[("QSHIELD_ALLOW_NON_LOOPBACK", "maybe")]).is_err());
        assert!(cfg(&[("QSHIELD_LOG", "")]).is_err());
        assert!(cfg(&[("QSHIELD_LOG", "info\ninjected")]).is_err());
    }

    #[test]
    fn database_url_is_never_printed() {
        let c = cfg(&[("DATABASE_URL", "postgres://u:supersecret@h/db")]).unwrap();
        let debug = format!("{c:?}");
        assert!(!debug.contains("supersecret"), "{debug}");
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn secret_zeroizes_and_hides() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s:?}"), "Secret([REDACTED])");
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(format!("{:?}", Secret::default()), "Secret(<unset>)");
    }

    #[test]
    fn environment_parsing_is_strict() {
        assert_eq!(
            Environment::parse_strict("prod").unwrap(),
            Environment::Production
        );
        assert_eq!(
            Environment::parse_strict("DEV").unwrap(),
            Environment::Development
        );
        assert!(Environment::parse_strict("qa").is_err());
        assert!(Environment::Production.is_production());
    }
}
