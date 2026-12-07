// SPDX-License-Identifier: Apache-2.0
//! Error types shared across the QuantumShield workspace.

use std::fmt;

/// Workspace-wide error type.
///
/// Variants are intentionally coarse-grained at the boundary between
/// components. Detailed diagnostics are attached through the `source` chain
/// and surfaced only to operators, never to remote peers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A configuration value was missing, malformed, or unsafe.
    #[error("configuration error: {0}")]
    Config(String),

    /// The wire protocol was violated (framing, version, schema).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// A transport-level failure (socket, connectivity).
    #[error("transport error: {0}")]
    Transport(String),

    /// A cryptographic operation failed.
    ///
    /// The payload is a static, non-secret description. Cryptographic failures
    /// must never leak key material into error strings.
    #[error("cryptographic error: {0}")]
    Crypto(&'static str),

    /// The peer presented a malformed or unexpected payload.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// An operation exceeded its deadline.
    #[error("operation timed out after {0:?}")]
    Timeout(std::time::Duration),

    /// Data failed a structural or integrity check.
    #[error("integrity check failed: {0}")]
    Integrity(String),
}

impl Error {
    /// Creates a [`Error::Config`] from anything printable.
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// Creates a [`Error::Protocol`] from anything printable.
    pub fn protocol(msg: impl Into<String>) -> Self {
        Self::Protocol(msg.into())
    }

    /// Creates a [`Error::InvalidInput`] from anything printable.
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }

    /// A stable, machine-readable error code for wire responses.
    ///
    /// The codes form part of the protocol. Adding codes is backwards
    /// compatible; renaming or removing them is not.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config",
            Self::Protocol(_) => "protocol",
            Self::Transport(_) => "transport",
            Self::Crypto(_) => "crypto",
            Self::InvalidInput(_) => "invalid_input",
            Self::Timeout(_) => "timeout",
            Self::Integrity(_) => "integrity",
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        // Never forward OS error text blindly: paths can contain secrets.
        Self::Transport(io_kind_label(&err).to_owned())
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Protocol(format!(
            "invalid JSON at line {} column {}",
            err.line(),
            err.column()
        ))
    }
}

fn io_kind_label(err: &std::io::Error) -> &'static str {
    use std::io::ErrorKind::*;
    match err.kind() {
        NotFound => "resource not found",
        PermissionDenied => "permission denied",
        ConnectionRefused => "connection refused",
        ConnectionReset => "connection reset",
        ConnectionAborted => "connection aborted",
        AddrInUse => "address already in use",
        AddrNotAvailable => "address not available",
        NotConnected => "not connected",
        UnexpectedEof => "unexpected end of stream",
        TimedOut => "i/o timed out",
        BrokenPipe => "broken pipe",
        WouldBlock => "operation would block",
        _ => "i/o failure",
    }
}

/// Convenience result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Renders an error and its source chain as a single operator-facing line.
///
/// Sources are joined with `: `; this keeps log lines single-line and
/// greppable, which matters for an audit-oriented product.
pub fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut out = String::new();
    let mut current: Option<&dyn std::error::Error> = Some(err);
    let mut depth = 0usize;
    while let Some(e) = current {
        if depth > 0 {
            out.push_str(": ");
        }
        let _ = fmt::Write::write_fmt(&mut out, format_args!("{e}"));
        current = e.source();
        depth += 1;
        if depth >= 8 {
            // Defensive bound: cyclic `source` implementations exist.
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(Error::config("x").code(), "config");
        assert_eq!(Error::protocol("x").code(), "protocol");
        assert_eq!(Error::Crypto("x").code(), "crypto");
        assert_eq!(Error::invalid_input("x").code(), "invalid_input");
        assert_eq!(
            Error::Timeout(std::time::Duration::from_secs(1)).code(),
            "timeout"
        );
        assert_eq!(Error::Integrity("x".into()).code(), "integrity");
        assert_eq!(Error::Transport("x".into()).code(), "transport");
    }

    #[test]
    fn io_errors_do_not_leak_paths() {
        let io = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "C:\\Users\\secretuser\\private.env",
        );
        let err = Error::from(io);
        let rendered = err.to_string();
        assert!(!rendered.contains("secretuser"), "path leaked: {rendered}");
        assert!(rendered.contains("resource not found"));
    }

    #[test]
    fn json_errors_report_position_not_payload() {
        let json =
            serde_json::from_str::<serde_json::Value>("{\"password\": \"hunter2\" ").unwrap_err();
        let err = Error::from(json);
        let rendered = err.to_string();
        assert!(!rendered.contains("hunter2"));
        assert!(rendered.contains("line"));
    }

    #[test]
    fn error_chain_is_bounded_and_single_line() {
        let err = Error::config("outer");
        let rendered = format_error_chain(&err);
        assert_eq!(rendered, "configuration error: outer");
        assert!(!rendered.contains('\n'));
    }
}
