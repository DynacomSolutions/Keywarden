//! Unix domain socket client for `keywarden-aws-gate` with `SO_PEERCRED` verification.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use keywarden_aws_gate::{
    AwsCredentials, AwsGateRequest, AwsGateResponse, GetCredentialsRequest, HealthzResponse,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

use crate::error::BrokerError;

/// Maximum accepted `aws-gate` response line (256 KiB).
const MAX_AWS_GATE_RESPONSE_BYTES: u64 = 256 * 1024;

/// Default RPC timeout for `aws-gate` calls (exceeds the 25 s gate read timeout).
const DEFAULT_AWS_GATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Transport abstraction for `keywarden-aws-gate` operations.
#[async_trait]
pub trait AwsGateTransport: Send + Sync + fmt::Debug {
    /// Checks `aws-gate` health.
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError>;

    /// Mints short-lived read-only AWS SSO temporary credentials through `aws-gate`.
    async fn get_credentials(
        &self,
        req: &GetCredentialsRequest,
    ) -> Result<AwsCredentials, BrokerError>;
}

/// Client that calls `keywarden-aws-gate` over its private Unix domain socket.
///
/// Verifies `SO_PEERCRED` on every connection to ensure the peer runs under
/// the expected `aws-gate` UID.
#[derive(Debug, Clone)]
pub struct AwsGateClient {
    socket_path: PathBuf,
    expected_uid: u32,
    timeout: Duration,
}

impl AwsGateClient {
    /// Creates a new `aws-gate` client targeting `socket_path` and `expected_uid`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_uid,
            timeout: DEFAULT_AWS_GATE_TIMEOUT,
        }
    }

    /// Overrides the per-call RPC timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the configured `aws-gate` socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the expected peer UID of the `aws-gate` daemon.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Calls `healthz` on `aws-gate` and verifies its peer UID.
    pub async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        match self.call(&AwsGateRequest::Healthz).await? {
            AwsGateResponse::Healthz { ok: true, status } => Ok(HealthzResponse { status }),
            AwsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::AwsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::AwsGateUnavailable(format!(
                "unexpected aws-gate healthz response: {other:?}"
            ))),
        }
    }

    /// Mints short-lived read-only AWS SSO temporary credentials through `aws-gate`.
    pub async fn get_credentials(
        &self,
        req: &GetCredentialsRequest,
    ) -> Result<AwsCredentials, BrokerError> {
        let envelope = AwsGateRequest::GetCredentials(req.clone());
        match self.call(&envelope).await? {
            AwsGateResponse::GetCredentials {
                ok: true,
                credentials,
            } => Ok(credentials),
            AwsGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::AwsGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::AwsGateUnavailable(format!(
                "unexpected aws-gate get_credentials response: {other:?}"
            ))),
        }
    }

    async fn call(&self, req: &AwsGateRequest) -> Result<AwsGateResponse, BrokerError> {
        tokio::time::timeout(self.timeout, self.call_inner(req))
            .await
            .map_err(|_| BrokerError::AwsGateUnavailable("aws-gate request timed out".to_owned()))?
    }

    async fn call_inner(&self, req: &AwsGateRequest) -> Result<AwsGateResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            BrokerError::AwsGateUnavailable(format!(
                "failed to connect to aws-gate '{}': {e}",
                self.socket_path.display()
            ))
        })?;

        let cred = stream.peer_cred().map_err(|e| {
            BrokerError::AwsGateUnavailable(format!("aws-gate SO_PEERCRED failed: {e}"))
        })?;
        let pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if pid == 0 {
            return Err(BrokerError::AwsGateUnavailable(
                "aws-gate peer PID is missing or zero".to_owned(),
            ));
        }
        if cred.uid() != self.expected_uid {
            return Err(BrokerError::AwsGateUnavailable(format!(
                "aws-gate UID mismatch: expected {}, got {}",
                self.expected_uid,
                cred.uid()
            )));
        }

        let mut payload = Zeroizing::new(serde_json::to_vec(req).map_err(|_| {
            BrokerError::InvalidRequest("failed to encode aws-gate request".to_owned())
        })?);
        payload.push(b'\n');
        stream.write_all(&payload).await.map_err(|e| {
            BrokerError::AwsGateUnavailable(format!("write to aws-gate failed: {e}"))
        })?;
        stream.flush().await.map_err(|e| {
            BrokerError::AwsGateUnavailable(format!("flush to aws-gate failed: {e}"))
        })?;

        let mut reader = BufReader::new(stream);
        let mut line = Zeroizing::new(String::new());
        let n = (&mut reader)
            .take(MAX_AWS_GATE_RESPONSE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|e| {
                BrokerError::AwsGateUnavailable(format!("read from aws-gate failed: {e}"))
            })?;
        if n == 0 {
            return Err(BrokerError::AwsGateUnavailable(
                "aws-gate closed connection without response".to_owned(),
            ));
        }
        if n as u64 > MAX_AWS_GATE_RESPONSE_BYTES {
            return Err(BrokerError::AwsGateUnavailable(
                "aws-gate response exceeds maximum size".to_owned(),
            ));
        }

        serde_json::from_str(line.trim())
            .map_err(|_| BrokerError::AwsGateUnavailable("invalid JSON from aws-gate".to_owned()))
    }
}

#[async_trait]
impl AwsGateTransport for AwsGateClient {
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        Self::healthz(self).await
    }

    async fn get_credentials(
        &self,
        req: &GetCredentialsRequest,
    ) -> Result<AwsCredentials, BrokerError> {
        Self::get_credentials(self, req).await
    }
}
