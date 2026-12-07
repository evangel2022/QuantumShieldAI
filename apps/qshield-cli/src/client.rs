// SPDX-License-Identifier: Apache-2.0
//! Minimal client for the QuantumShield daemon control protocol.
//!
//! Used by the `qshield` CLI and by integration tests. The TUI ships its own
//! non-blocking client because it must never stall the render loop; this one is
//! linear and easy to audit.

use std::time::Duration;

use qshield_common::error::{Error, Result};
use qshield_common::protocol::{
    decode_frame, encode_frame, ClientMessage, Request, Response, ServerMessage,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Default timeout applied to connect, handshake and each request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// A connected, handshaken daemon client.
pub struct DaemonClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("next_id", &self.next_id)
            .finish_non_exhaustive()
    }
}

impl DaemonClient {
    /// Connects to `addr` and performs the `hello` handshake.
    ///
    /// # Errors
    /// Returns [`Error::Transport`] when the connection fails and
    /// [`Error::Protocol`] when the handshake is refused.
    pub async fn connect(addr: &str, client_name: &str) -> Result<Self> {
        Self::connect_with_timeout(addr, client_name, REQUEST_TIMEOUT).await
    }

    /// Connects with an explicit timeout.
    ///
    /// # Errors
    /// As [`DaemonClient::connect`], plus [`Error::Timeout`].
    pub async fn connect_with_timeout(
        addr: &str,
        client_name: &str,
        timeout_duration: Duration,
    ) -> Result<Self> {
        let stream = timeout(timeout_duration, TcpStream::connect(addr))
            .await
            .map_err(|_| Error::Timeout(timeout_duration))?
            .map_err(|_| Error::Transport(format!("cannot connect to {addr}")))?;
        stream
            .set_nodelay(true)
            .map_err(|_| Error::Transport("cannot configure socket".to_owned()))?;

        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            next_id: 1,
        };
        client.handshake(client_name, timeout_duration).await?;
        Ok(client)
    }

    /// Sends a request and awaits the matching response.
    ///
    /// # Errors
    /// Returns [`Error::Transport`] on socket failure, [`Error::Protocol`] on a
    /// malformed or mismatched response, and [`Error::Timeout`].
    pub async fn request(&mut self, request: Request) -> Result<Response> {
        let response = self.exchange(request, REQUEST_TIMEOUT).await?;
        Ok(response)
    }

    /// Sends a request and awaits a response with an explicit timeout.
    ///
    /// # Errors
    /// As [`DaemonClient::request`].
    pub async fn exchange(
        &mut self,
        request: Request,
        timeout_duration: Duration,
    ) -> Result<Response> {
        let id = self.next_id;
        self.next_id += 1;
        let message = ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id,
            request,
        };
        self.write_frame(&encode_frame(&message)?).await?;

        let mut line = String::new();
        let read = timeout(timeout_duration, self.reader.read_line(&mut line))
            .await
            .map_err(|_| Error::Timeout(timeout_duration))?
            .map_err(|_| transport("read failed"))?;
        if read == 0 {
            return Err(transport("daemon closed the connection"));
        }

        let response: ServerMessage = decode_frame(line.trim_end().as_bytes())?;
        if response.id != id {
            return Err(Error::protocol(format!(
                "response id {} does not match request id {id}",
                response.id
            )));
        }
        Ok(response.response)
    }

    async fn write_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.writer
            .write_all(frame)
            .await
            .map_err(|_| transport("write failed"))?;
        self.writer
            .flush()
            .await
            .map_err(|_| transport("flush failed"))
    }

    /// Handshake convenience: sends `hello` and validates the reply.
    ///
    /// `connect` already performs the handshake, so this is for callers that
    /// want to observe the daemon version explicitly.
    ///
    /// # Errors
    /// As [`DaemonClient::exchange`].
    #[allow(dead_code)]
    pub async fn hello(&mut self, client_name: &str) -> Result<String> {
        match self
            .request(Request::Hello {
                client_name: client_name.to_owned(),
                client_version: qshield_common::VERSION.to_owned(),
            })
            .await?
        {
            Response::Hello { server_version, .. } => Ok(server_version),
            Response::Error { code, message } => Err(Error::protocol(format!("{code}: {message}"))),
            other => Err(Error::protocol(format!(
                "expected hello response, got {}",
                response_type_name(&other)
            ))),
        }
    }

    async fn handshake(&mut self, client_name: &str, timeout_duration: Duration) -> Result<()> {
        let id = self.next_id;
        self.next_id += 1;
        let message = ClientMessage {
            protocol_version: qshield_common::PROTOCOL_VERSION,
            id,
            request: Request::Hello {
                client_name: client_name.to_owned(),
                client_version: qshield_common::VERSION.to_owned(),
            },
        };
        self.write_frame(&encode_frame(&message)?).await?;

        let mut line = String::new();
        let read = timeout(timeout_duration, self.reader.read_line(&mut line))
            .await
            .map_err(|_| Error::Timeout(timeout_duration))?
            .map_err(|_| transport("read failed"))?;
        if read == 0 {
            return Err(transport("daemon closed the connection during handshake"));
        }
        let response: ServerMessage = decode_frame(line.trim_end().as_bytes())?;
        match response.response {
            Response::Hello {
                protocol_version, ..
            } => {
                if protocol_version != qshield_common::PROTOCOL_VERSION {
                    return Err(Error::protocol(format!(
                        "daemon speaks protocol v{protocol_version}, this client speaks v{}",
                        qshield_common::PROTOCOL_VERSION
                    )));
                }
                Ok(())
            }
            Response::Error { code, message } => Err(Error::protocol(format!("{code}: {message}"))),
            other => Err(Error::protocol(format!(
                "expected hello response, got {}",
                response_type_name(&other)
            ))),
        }
    }
}

fn transport(message: &str) -> Error {
    Error::Transport(message.to_owned())
}

fn response_type_name(response: &Response) -> &'static str {
    match response {
        Response::Hello { .. } => "hello",
        Response::Health(_) => "health",
        Response::Status(_) => "status",
        Response::PqcAlgorithms { .. } => "pqc_algorithms",
        Response::RecentLogs { .. } => "recent_logs",
        // B8 feature responses. The CLI does not currently render these, but the
        // type name mapping must stay exhaustive so a new variant cannot be
        // silently ignored.
        Response::GatewayStatus(_) => "gateway_status",
        Response::AgentStatus(_) => "agent_status",
        Response::PolicyStatus(_) => "policy_status",
        Response::AuditStatus(_) => "audit_status",
        Response::AuditVerify(_) => "audit_verify",
        Response::GatewayInvoke(_) => "gateway_invoke",
        Response::VaultStatus(_) => "vault_status",
        Response::Error { .. } => "error",
    }
}
