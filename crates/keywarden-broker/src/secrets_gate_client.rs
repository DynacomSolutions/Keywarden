//! Unix domain socket client for `keywarden-secrets-gate` with `SO_PEERCRED` verification.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use keywarden_secrets_gate::{
    HealthzResponse, SecretRelayRequest, SecretRelayResponse, SecretsGateRequest,
    SecretsGateResponse,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::error::BrokerError;

/// Maximum accepted `secrets-gate` response line (2 MiB).
const MAX_SECRETS_GATE_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

/// Default RPC timeout for `secrets-gate` calls (exceeds the 45 s gate read timeout).
const DEFAULT_SECRETS_GATE_TIMEOUT: Duration = Duration::from_secs(50);

/// Transport abstraction for `keywarden-secrets-gate` operations.
#[async_trait]
pub trait SecretsGateTransport: Send + Sync + fmt::Debug {
    /// Checks `secrets-gate` health.
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError>;

    /// Relays a validated secret read or write request through `secrets-gate`.
    async fn relay(&self, req: &SecretRelayRequest) -> Result<SecretRelayResponse, BrokerError>;
}

/// Client that calls `keywarden-secrets-gate` over its private Unix domain socket.
///
/// Verifies `SO_PEERCRED` on every connection to ensure the peer runs under
/// the expected `secrets-gate` UID.
#[derive(Debug, Clone)]
pub struct SecretsGateClient {
    socket_path: PathBuf,
    expected_uid: u32,
    timeout: Duration,
}

impl SecretsGateClient {
    /// Creates a new `secrets-gate` client targeting `socket_path` and `expected_uid`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_uid,
            timeout: DEFAULT_SECRETS_GATE_TIMEOUT,
        }
    }

    /// Overrides the per-call RPC timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the configured `secrets-gate` socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the expected peer UID of the `secrets-gate` daemon.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Calls `healthz` on `secrets-gate` and verifies its peer UID.
    pub async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        match self.call(&SecretsGateRequest::Healthz).await? {
            SecretsGateResponse::Healthz { ok: true, status } => Ok(HealthzResponse { status }),
            SecretsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::SecretsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::SecretsGateUnavailable(format!(
                "unexpected secrets-gate healthz response: {other:?}"
            ))),
        }
    }

    /// Relays a secret read or write request through `secrets-gate`.
    pub async fn relay(
        &self,
        req: &SecretRelayRequest,
    ) -> Result<SecretRelayResponse, BrokerError> {
        let envelope = SecretsGateRequest::Relay(req.clone());
        match self.call(&envelope).await? {
            SecretsGateResponse::Relay { ok: true, relay } => Ok(relay),
            SecretsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::SecretsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::SecretsGateUnavailable(format!(
                "unexpected secrets-gate relay response: {other:?}"
            ))),
        }
    }

    async fn call(&self, req: &SecretsGateRequest) -> Result<SecretsGateResponse, BrokerError> {
        tokio::time::timeout(self.timeout, self.call_inner(req))
            .await
            .map_err(|_| {
                BrokerError::SecretsGateUnavailable("secrets-gate request timed out".to_owned())
            })?
    }

    async fn call_inner(
        &self,
        req: &SecretsGateRequest,
    ) -> Result<SecretsGateResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            BrokerError::SecretsGateUnavailable(format!(
                "failed to connect to secrets-gate '{}': {e}",
                self.socket_path.display()
            ))
        })?;

        let cred = stream.peer_cred().map_err(|e| {
            BrokerError::SecretsGateUnavailable(format!("secrets-gate SO_PEERCRED failed: {e}"))
        })?;
        let pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if pid == 0 {
            return Err(BrokerError::SecretsGateUnavailable(
                "secrets-gate peer PID is missing or zero".to_owned(),
            ));
        }
        if cred.uid() != self.expected_uid {
            return Err(BrokerError::SecretsGateUnavailable(format!(
                "secrets-gate UID mismatch: expected {}, got {}",
                self.expected_uid,
                cred.uid()
            )));
        }

        let mut payload = Zeroizing::new(serde_json::to_vec(req).map_err(|_| {
            BrokerError::InvalidRequest("failed to encode secrets-gate request".to_owned())
        })?);
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            BrokerError::SecretsGateUnavailable(format!("write to secrets-gate failed: {e}"))
        })?;
        stream.flush().await.map_err(|e| {
            BrokerError::SecretsGateUnavailable(format!("flush to secrets-gate failed: {e}"))
        })?;

        let mut reader = BufReader::new(stream);
        let mut line = Zeroizing::new(String::new());
        let n = (&mut reader)
            .take(MAX_SECRETS_GATE_RESPONSE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|e| {
                BrokerError::SecretsGateUnavailable(format!("read from secrets-gate failed: {e}"))
            })?;
        if n == 0 {
            return Err(BrokerError::SecretsGateUnavailable(
                "secrets-gate closed connection without response".to_owned(),
            ));
        }
        if n as u64 > MAX_SECRETS_GATE_RESPONSE_BYTES {
            return Err(BrokerError::SecretsGateUnavailable(
                "secrets-gate response exceeds maximum size".to_owned(),
            ));
        }

        serde_json::from_str(line.trim()).map_err(|_| {
            BrokerError::SecretsGateUnavailable("invalid JSON from secrets-gate".to_owned())
        })
    }
}

#[async_trait]
impl SecretsGateTransport for SecretsGateClient {
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        Self::healthz(self).await
    }

    async fn relay(&self, req: &SecretRelayRequest) -> Result<SecretRelayResponse, BrokerError> {
        Self::relay(self, req).await
    }
}
