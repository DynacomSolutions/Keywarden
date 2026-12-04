//! Unix domain socket client for `keywarden-gws-gate` with `SO_PEERCRED` verification.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use keywarden_gws_gate::{
    GwsGateRequest, GwsGateResponse, GwsTokenResponse as GateGwsTokenResponse, HealthzResponse,
    MintTokenRequest,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::error::BrokerError;

/// Maximum accepted `gws-gate` response line (256 KiB).
const MAX_GWS_GATE_RESPONSE_BYTES: u64 = 256 * 1024;

/// Default RPC timeout for `gws-gate` calls (exceeds the 25 s gate read timeout).
const DEFAULT_GWS_GATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Transport abstraction for `keywarden-gws-gate` operations.
#[async_trait]
pub trait GwsGateTransport: Send + Sync + fmt::Debug {
    /// Checks `gws-gate` health.
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError>;

    /// Mints a short-lived Google Workspace OAuth2 access token through `gws-gate`.
    async fn mint_token(&self, req: &MintTokenRequest)
        -> Result<GateGwsTokenResponse, BrokerError>;
}

/// Client that calls `keywarden-gws-gate` over its private Unix domain socket.
///
/// Verifies `SO_PEERCRED` on every connection to ensure the peer runs under
/// the expected `gws-gate` UID.
#[derive(Debug, Clone)]
pub struct GwsGateClient {
    socket_path: PathBuf,
    expected_uid: u32,
    timeout: Duration,
}

impl GwsGateClient {
    /// Creates a new `gws-gate` client targeting `socket_path` and `expected_uid`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_uid,
            timeout: DEFAULT_GWS_GATE_TIMEOUT,
        }
    }

    /// Overrides the per-call RPC timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the configured `gws-gate` socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the expected peer UID of the `gws-gate` daemon.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Calls `healthz` on `gws-gate` and verifies its peer UID.
    pub async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        match self.call(&GwsGateRequest::Healthz).await? {
            GwsGateResponse::Healthz { ok: true, status } => Ok(HealthzResponse { status }),
            GwsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::GwsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::GwsGateUnavailable(format!(
                "unexpected gws-gate healthz response: {other:?}"
            ))),
        }
    }

    /// Mints a short-lived Google Workspace OAuth2 access token through `gws-gate`.
    pub async fn mint_token(
        &self,
        req: &MintTokenRequest,
    ) -> Result<GateGwsTokenResponse, BrokerError> {
        let envelope = GwsGateRequest::MintToken(req.clone());
        match self.call(&envelope).await? {
            GwsGateResponse::MintToken { ok: true, token } => Ok(token),
            GwsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::GwsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::GwsGateUnavailable(format!(
                "unexpected gws-gate mint_token response: {other:?}"
            ))),
        }
    }

    async fn call(&self, req: &GwsGateRequest) -> Result<GwsGateResponse, BrokerError> {
        tokio::time::timeout(self.timeout, self.call_inner(req))
            .await
            .map_err(|_| BrokerError::GwsGateUnavailable("gws-gate request timed out".to_owned()))?
    }

    async fn call_inner(&self, req: &GwsGateRequest) -> Result<GwsGateResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            BrokerError::GwsGateUnavailable(format!(
                "failed to connect to gws-gate '{}': {e}",
                self.socket_path.display()
            ))
        })?;

        let cred = stream.peer_cred().map_err(|e| {
            BrokerError::GwsGateUnavailable(format!("gws-gate SO_PEERCRED failed: {e}"))
        })?;
        let pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if pid == 0 {
            return Err(BrokerError::GwsGateUnavailable(
                "gws-gate peer PID is missing or zero".to_owned(),
            ));
        }
        if cred.uid() != self.expected_uid {
            return Err(BrokerError::GwsGateUnavailable(format!(
                "gws-gate UID mismatch: expected {}, got {}",
                self.expected_uid,
                cred.uid()
            )));
        }

        let mut payload = Zeroizing::new(serde_json::to_vec(req).map_err(|_| {
            BrokerError::InvalidRequest("failed to encode gws-gate request".to_owned())
        })?);
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            BrokerError::GwsGateUnavailable(format!("write to gws-gate failed: {e}"))
        })?;
        stream.flush().await.map_err(|e| {
            BrokerError::GwsGateUnavailable(format!("flush to gws-gate failed: {e}"))
        })?;

        let mut reader = BufReader::new(stream);
        let mut line = Zeroizing::new(String::new());
        let n = (&mut reader)
            .take(MAX_GWS_GATE_RESPONSE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|e| {
                BrokerError::GwsGateUnavailable(format!("read from gws-gate failed: {e}"))
            })?;
        if n == 0 {
            return Err(BrokerError::GwsGateUnavailable(
                "gws-gate closed connection without response".to_owned(),
            ));
        }
        if n as u64 > MAX_GWS_GATE_RESPONSE_BYTES {
            return Err(BrokerError::GwsGateUnavailable(
                "gws-gate response exceeds maximum size".to_owned(),
            ));
        }

        serde_json::from_str(line.trim())
            .map_err(|_| BrokerError::GwsGateUnavailable("invalid JSON from gws-gate".to_owned()))
    }
}

#[async_trait]
impl GwsGateTransport for GwsGateClient {
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        Self::healthz(self).await
    }

    async fn mint_token(
        &self,
        req: &MintTokenRequest,
    ) -> Result<GateGwsTokenResponse, BrokerError> {
        Self::mint_token(self, req).await
    }
}
