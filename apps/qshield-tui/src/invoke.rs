// SPDX-License-Identifier: Apache-2.0
//! Outbound gateway invocation from the TUI (UAT ENHANCEMENT-002, Lane B).
//!
//! ## Design rule
//!
//! The TUI performs **no security decisions of its own**. It takes a prompt and a
//! credential, sends a single `GatewayInvoke` request over the existing JSON-lines
//! connection, and renders whatever the daemon returns.
//!
//! Every gate runs inside the daemon, in the established order:
//!
//! ```text
//! validate -> authenticate -> authorize -> security -> rate limit
//!          -> egress -> provider -> audit
//! ```
//!
//! The TUI never inspects the prompt for injection, never checks policy, and never
//! decides whether egress is allowed. If the daemon says `denied`, the UI shows a
//! denial; it cannot fabricate an `allowed`.
//!
//! ## Credential handling
//!
//! The credential is held only in the compose buffer while the user types it, and
//! in the outbound request value. It is:
//!
//! * **masked** in the UI (dots, never cleartext),
//! * **never** written to the snapshot, a log, or the diagnostics bundle,
//! * **never** echoed in the result panel,
//! * cleared from the input buffer as soon as the request is submitted.
//!
//! ## Timeouts
//!
//! A connect/read timeout turns an unresponsive daemon into an explicit
//! `Timeout` outcome rather than a hung UI.

use std::time::Duration;

use qshield_common::protocol::{ClientMessage, Request, Response, ServerMessage};

/// Outcome of one invocation attempt, as the UI should render it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvokeOutcome {
    /// The daemon answered. Carries its verbatim result.
    Answered(qshield_common::protocol::GatewayInvokeResult),
    /// The daemon could not be reached.
    Unreachable(String),
    /// The daemon did not answer within the timeout.
    Timeout,
    /// The daemon rejected the request at the protocol level.
    ProtocolError(String),
}

impl InvokeOutcome {
    /// One-line summary for the status bar.
    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            InvokeOutcome::Answered(r) => {
                if r.allowed {
                    format!("allowed (audit seq {:?})", r.audit_sequence)
                } else {
                    format!("denied: {}", r.outcome)
                }
            }
            InvokeOutcome::Unreachable(e) => format!("daemon unreachable: {e}"),
            InvokeOutcome::Timeout => "daemon timed out".to_owned(),
            InvokeOutcome::ProtocolError(e) => format!("protocol error: {e}"),
        }
    }

    /// True only when the daemon explicitly reported success.
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, InvokeOutcome::Answered(r) if r.allowed)
    }
}

/// Sends one `GatewayInvoke` on a fresh connection with a bounded timeout.
///
/// A fresh connection per submission keeps this independent of the background
/// poller's connection, so a slow request cannot stall the UI refresh.
///
/// # Errors
/// Never returns `Err`; transport problems become [`InvokeOutcome`] variants so the
/// UI always has something concrete to show.
#[must_use]
pub fn invoke(
    addr: &str,
    credential: &str,
    resource: &str,
    model: &str,
    prompt: &str,
    max_tokens: u32,
    timeout: Duration,
) -> InvokeOutcome {
    match invoke_inner(
        addr, credential, resource, model, prompt, max_tokens, timeout,
    ) {
        Ok(o) => o,
        Err(e) => InvokeOutcome::Unreachable(e),
    }
}

fn invoke_inner(
    addr: &str,
    credential: &str,
    resource: &str,
    model: &str,
    prompt: &str,
    max_tokens: u32,
    timeout: Duration,
) -> Result<InvokeOutcome, String> {
    use std::io::BufReader;
    use std::net::{TcpStream, ToSocketAddrs};

    let sa = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("resolve {addr}: no address"))?;

    let stream =
        TcpStream::connect_timeout(&sa, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();

    let reader_stream = stream.try_clone().map_err(|e| format!("clone: {e}"))?;
    let mut reader = BufReader::new(reader_stream);
    let mut writer = stream;

    // Handshake first: the daemon requires it before feature requests.
    let hello = ClientMessage {
        protocol_version: qshield_common::PROTOCOL_VERSION,
        id: 1,
        request: Request::Hello {
            client_name: "qshield-tui".to_owned(),
            client_version: qshield_common::VERSION.to_owned(),
        },
    };
    write_frame(&mut writer, &hello)?;
    match read_reply(&mut reader)? {
        Response::Hello { .. } => {}
        Response::Error { code, .. } => {
            return Ok(InvokeOutcome::ProtocolError(format!(
                "handshake refused: {code}"
            )))
        }
        other => {
            return Ok(InvokeOutcome::ProtocolError(format!(
                "unexpected reply: {other:?}"
            )))
        }
    }

    let msg = ClientMessage {
        protocol_version: qshield_common::PROTOCOL_VERSION,
        id: 2,
        request: Request::GatewayInvoke {
            credential: credential.to_owned(),
            resource: resource.to_owned(),
            model: model.to_owned(),
            prompt: prompt.to_owned(),
            max_tokens,
        },
    };
    write_frame(&mut writer, &msg)?;

    match read_reply(&mut reader) {
        Ok(Response::GatewayInvoke(r)) => Ok(InvokeOutcome::Answered(r)),
        Ok(Response::Error { code, message }) => {
            Ok(InvokeOutcome::ProtocolError(format!("{code}: {message}")))
        }
        Ok(other) => Ok(InvokeOutcome::ProtocolError(format!(
            "unexpected reply: {other:?}"
        ))),
        Err(e) => {
            // A read timeout surfaces as WouldBlock / TimedOut depending on platform.
            let s = e.to_string().to_lowercase();
            if s.contains("timed out") || s.contains("would block") {
                Ok(InvokeOutcome::Timeout)
            } else {
                Err(e)
            }
        }
    }
}

fn write_frame(writer: &mut std::net::TcpStream, msg: &ClientMessage) -> Result<(), String> {
    use std::io::Write;
    let frame = qshield_common::protocol::encode_frame(msg).map_err(|e| format!("encode: {e}"))?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write: {e}"))
}

fn read_reply(reader: &mut std::io::BufReader<std::net::TcpStream>) -> Result<Response, String> {
    use std::io::BufRead;
    let mut line = String::new();
    let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("daemon closed the connection".to_owned());
    }
    let reply: ServerMessage = qshield_common::protocol::decode_frame(line.trim().as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(reply.response)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn unreachable_daemon_is_reported_not_hidden() {
        // Port 1 on loopback is closed; this must produce a concrete failure, never
        // a synthetic success.
        let out = invoke(
            "127.0.0.1:1",
            "x",
            "provider:stub",
            "stub-1",
            "hello",
            8,
            Duration::from_millis(300),
        );
        assert!(!out.is_success(), "an unreachable daemon is never success");
        assert!(
            matches!(out, InvokeOutcome::Unreachable(_)),
            "expected Unreachable, got {out:?}"
        );
    }

    #[test]
    fn summary_never_contains_the_credential() {
        let r = qshield_common::protocol::GatewayInvokeResult {
            allowed: false,
            outcome: "unauthenticated".to_owned(),
            completion: None,
            model: None,
            audit_sequence: None,
            detail: "denied".to_owned(),
        };
        let s = InvokeOutcome::Answered(r).summary();
        assert!(!s.contains("token"));
        assert!(s.contains("unauthenticated"));
    }

    #[test]
    fn success_requires_explicit_allow() {
        let denied = qshield_common::protocol::GatewayInvokeResult {
            allowed: false,
            outcome: "forbidden".to_owned(),
            completion: None,
            model: None,
            audit_sequence: Some(5),
            detail: "policy".to_owned(),
        };
        assert!(!InvokeOutcome::Answered(denied).is_success());

        let allowed = qshield_common::protocol::GatewayInvokeResult {
            allowed: true,
            outcome: "allowed".to_owned(),
            completion: Some("ok".to_owned()),
            model: Some("stub-1".to_owned()),
            audit_sequence: Some(6),
            detail: "served".to_owned(),
        };
        assert!(InvokeOutcome::Answered(allowed).is_success());
    }
}
