//! Unix domain socket client for `keywarden-signer` with `SO_PEERCRED` verification.

use std::path::{Path, PathBuf};
use std::time::Duration;

use keywarden_signer::{
    HealthzResponse, RevokeGrantRequest, RevokeGrantResponse, RpcRequest, RpcResponse,
    SignPeerResponseRequest, SignRequest, SignResponse, SignedPeerResponse,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::error::BrokerError;

/// Maximum accepted signer response line (Prometheus text can be large).
const MAX_SIGNER_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Client that calls `keywarden-signer` over a local Unix domain socket.
///
/// Verifies `SO_PEERCRED` on every connection to ensure the peer runs under
/// the expected signer UID.
#[derive(Debug, Clone)]
pub struct SignerClient {
    socket_path: PathBuf,
    expected_signer_uid: u32,
    timeout: Duration,
}

impl SignerClient {
    /// Creates a new signer client targeting `socket_path` and `expected_signer_uid`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, expected_signer_uid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_signer_uid,
            timeout: Duration::from_secs(5),
        }
    }

    /// Returns the configured signer socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Calls `healthz` on the signer and verifies its peer UID.
    pub async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        match self.call(&RpcRequest::Healthz).await? {
            RpcResponse::Healthz { ok: true, healthz } => Ok(healthz),
            RpcResponse::Error { code, error, .. } => Err(BrokerError::SignerFailed {
                code,
                message: error,
            }),
            other => Err(BrokerError::SignerUnavailable(format!(
                "unexpected signer healthz response: {other:?}"
            ))),
        }
    }

    /// Scrapes Prometheus text metrics from the signer.
    pub async fn metrics(&self) -> Result<String, BrokerError> {
        match self.call(&RpcRequest::Metrics).await? {
            RpcResponse::Metrics { ok: true, metrics } => Ok(metrics),
            RpcResponse::Error { code, error, .. } => Err(BrokerError::SignerFailed {
                code,
                message: error,
            }),
            other => Err(BrokerError::SignerUnavailable(format!(
                "unexpected signer metrics response: {other:?}"
            ))),
        }
    }

    /// Calls `sign` on the signer with a verified token and fresh node attestations.
    pub async fn sign(&self, req: SignRequest) -> Result<SignResponse, BrokerError> {
        match self.call(&RpcRequest::Sign(Box::new(req))).await? {
            RpcResponse::Sign { ok: true, sign } => Ok(sign),
            RpcResponse::Error { code, error, .. } => Err(BrokerError::SignerFailed {
                code,
                message: error,
            }),
            other => Err(BrokerError::SignerUnavailable(format!(
                "unexpected signer sign response: {other:?}"
            ))),
        }
    }

    /// Notifies the signer to mark matching grant record(s) revoked for `(pod, session)` (F-06).
    pub async fn revoke(
        &self,
        pod: &str,
        session: Option<&str>,
        expected_jti: Option<&str>,
    ) -> Result<RevokeGrantResponse, BrokerError> {
        let req = RevokeGrantRequest {
            pod: pod.to_owned(),
            session: session.map(str::to_owned),
            expected_jti: expected_jti.map(str::to_owned),
        };
        match self.call(&RpcRequest::Revoke(req)).await? {
            RpcResponse::Revoke { ok: true, revoke } => Ok(revoke),
            RpcResponse::Error { code, error, .. } => Err(BrokerError::SignerFailed {
                code,
                message: error,
            }),
            other => Err(BrokerError::SignerUnavailable(format!(
                "unexpected signer revoke response: {other:?}"
            ))),
        }
    }

    /// Calls `sign_peer_response` on the signer to wrap a peer-relay response in a
    /// domain-separated CA-signed PASETO token (`keywarden-peer-relay-resp-v1`).
    pub async fn sign_peer_response(
        &self,
        req: SignPeerResponseRequest,
    ) -> Result<SignedPeerResponse, BrokerError> {
        match self
            .call(&RpcRequest::SignPeerResponse(Box::new(req)))
            .await?
        {
            RpcResponse::SignPeerResponse {
                ok: true,
                peer_response,
            } => Ok(peer_response),
            RpcResponse::Error { code, error, .. } => Err(BrokerError::SignerFailed {
                code,
                message: error,
            }),
            other => Err(BrokerError::SignerUnavailable(format!(
                "unexpected signer sign_peer_response response: {other:?}"
            ))),
        }
    }

    async fn call(&self, req: &RpcRequest) -> Result<RpcResponse, BrokerError> {
        tokio::time::timeout(self.timeout, self.call_inner(req))
            .await
            .map_err(|_| BrokerError::SignerUnavailable("signer request timed out".to_owned()))?
    }

    async fn call_inner(&self, req: &RpcRequest) -> Result<RpcResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            BrokerError::SignerUnavailable(format!(
                "failed to connect to signer '{}': {e}",
                self.socket_path.display()
            ))
        })?;

        let cred = stream.peer_cred().map_err(|e| {
            BrokerError::SignerUnavailable(format!("signer SO_PEERCRED failed: {e}"))
        })?;
        if cred.uid() != self.expected_signer_uid {
            return Err(BrokerError::SignerUnavailable(format!(
                "signer UID mismatch: expected {}, got {}",
                self.expected_signer_uid,
                cred.uid()
            )));
        }

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| BrokerError::InvalidRequest(format!("encode signer request: {e}")))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .await
            .map_err(|e| BrokerError::SignerUnavailable(format!("write to signer failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| BrokerError::SignerUnavailable(format!("flush to signer failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = (&mut reader)
            .take(MAX_SIGNER_RESPONSE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|e| BrokerError::SignerUnavailable(format!("read from signer failed: {e}")))?;
        if n == 0 {
            return Err(BrokerError::SignerUnavailable(
                "signer closed connection without response".to_owned(),
            ));
        }
        if n as u64 > MAX_SIGNER_RESPONSE_BYTES {
            return Err(BrokerError::SignerUnavailable(
                "signer response exceeds maximum size".to_owned(),
            ));
        }

        serde_json::from_str(line.trim())
            .map_err(|e| BrokerError::SignerUnavailable(format!("invalid JSON from signer: {e}")))
    }
}
