//! Private RPC to verify current T3 owner state before approval redemption.

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::BrokerError;

const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: u64 = 256;

#[derive(Serialize)]
struct CheckRequest<'a> {
    op: &'static str,
    pod: &'a str,
    request_id: &'a str,
    jti: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckResponse {
    ok: bool,
    allowed: bool,
}

/// Checks authoritative owner state through the trusted agent-resource socket.
#[derive(Debug, Clone)]
pub struct T3SshCheckClient {
    socket: PathBuf,
    peer_uid: u32,
}

impl T3SshCheckClient {
    /// Pins the private producer socket and exact server UID.
    #[must_use]
    pub fn new(socket: impl Into<PathBuf>, peer_uid: u32) -> Self {
        Self {
            socket: socket.into(),
            peer_uid,
        }
    }

    /// Requires the original owner decision to still authorise the SSH request.
    pub async fn check(&self, pod: &str, request_id: &str, jti: &str) -> Result<(), BrokerError> {
        let request = CheckRequest {
            op: "check_t3_ssh",
            pod,
            request_id,
            jti,
        };
        tokio::time::timeout(CHECK_TIMEOUT, self.call(&request))
            .await
            .map_err(|_| unavailable("owner check timed out"))?
    }

    async fn call(&self, request: &CheckRequest<'_>) -> Result<(), BrokerError> {
        let mut stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|e| unavailable(format!("connect: {e}")))?;
        let peer = stream
            .peer_cred()
            .map_err(|e| unavailable(format!("SO_PEERCRED: {e}")))?;
        if peer.uid() != self.peer_uid {
            return Err(unavailable("owner check peer UID mismatch"));
        }
        let mut payload =
            serde_json::to_vec(request).map_err(|e| unavailable(format!("encode request: {e}")))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .await
            .map_err(|e| unavailable(format!("write: {e}")))?;

        let mut line = String::new();
        BufReader::new(stream)
            .take(MAX_RESPONSE_BYTES)
            .read_line(&mut line)
            .await
            .map_err(|e| unavailable(format!("read: {e}")))?;
        if !line.ends_with('\n') {
            return Err(unavailable("incomplete or oversized owner check response"));
        }
        match serde_json::from_str::<CheckResponse>(&line) {
            Ok(CheckResponse {
                ok: true,
                allowed: true,
            }) => Ok(()),
            Ok(CheckResponse {
                ok: true,
                allowed: false,
            }) => Err(BrokerError::TokenCancelled),
            _ => Err(unavailable("invalid or unsuccessful owner check response")),
        }
    }
}

fn unavailable(message: impl Into<String>) -> BrokerError {
    BrokerError::T3SshCheckUnavailable(message.into())
}
