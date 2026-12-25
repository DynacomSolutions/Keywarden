//! Unix domain socket client for `keywarden-db-gate` with `SO_PEERCRED` verification.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use keywarden_db_gate::{
    DbGateRequest, DbGateResponse, DbQueryResult, DropResponse, HealthzResponse, MintResponse,
    SweepResponse,
};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::error::BrokerError;

/// Maximum accepted `db-gate` response line (query rows can reach 1 MiB plus JSON framing).
const MAX_DB_GATE_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

/// Default RPC timeout for `db-gate` calls (exceeds the 35 s backend query timeout).
const DEFAULT_DB_GATE_TIMEOUT: Duration = Duration::from_secs(40);

/// Transport abstraction for `keywarden-db-gate` operations.
#[async_trait]
pub trait DbGateTransport: Send + Sync + fmt::Debug {
    /// Checks `db-gate` health.
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError>;

    /// Mints or refreshes the ephemeral read-only role for `(pod_hash, tenant)`.
    async fn mint(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
    ) -> Result<MintResponse, BrokerError>;

    /// Executes a validated read-only SQL query using the pod's ephemeral role.
    async fn query(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
        sql: &str,
    ) -> Result<DbQueryResult, BrokerError>;

    /// Drops all ephemeral `agro_<pod_hash>_*` roles for `pod_hash`.
    async fn drop_pod(&self, pod_hash: &str) -> Result<DropResponse, BrokerError>;

    /// Drops the ephemeral `agro_<pod_hash>_<tenant>` role for a single tenant.
    async fn drop_tenant(&self, pod_hash: &str, tenant: &str) -> Result<DropResponse, BrokerError>;

    /// Drops the ephemeral `agro_<pod_hash>_<tenant>` role only if its `VALID UNTIL` is at or
    /// before `max_valid_until`, preventing a stale sweep or revoke from dropping a newer renewal.
    async fn drop_tenant_if_valid_until(
        &self,
        pod_hash: &str,
        tenant: &str,
        _max_valid_until: OffsetDateTime,
    ) -> Result<DropResponse, BrokerError> {
        self.drop_tenant(pod_hash, tenant).await
    }

    /// Sweeps expired or inactive ephemeral roles.
    async fn sweep(
        &self,
        active_pod_hashes: Option<BTreeSet<String>>,
    ) -> Result<SweepResponse, BrokerError>;

    /// Scrapes Prometheus text metrics from `keywarden-db-gate` (M3).
    async fn metrics(&self) -> Result<String, BrokerError> {
        Err(BrokerError::DbGateUnavailable(
            "db-gate metrics not supported by transport".to_owned(),
        ))
    }
}

/// Client that calls `keywarden-db-gate` over its private Unix domain socket.
///
/// Verifies `SO_PEERCRED` on every connection to ensure the peer runs under
/// the expected `db-gate` UID.
#[derive(Debug, Clone)]
pub struct DbGateClient {
    socket_path: PathBuf,
    expected_uid: u32,
    timeout: Duration,
}

impl DbGateClient {
    /// Creates a new `db-gate` client targeting `socket_path` and `expected_uid`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, expected_uid: u32) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_uid,
            timeout: DEFAULT_DB_GATE_TIMEOUT,
        }
    }

    /// Overrides the per-call RPC timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the configured `db-gate` socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the expected peer UID of the `db-gate` daemon.
    #[must_use]
    pub const fn expected_uid(&self) -> u32 {
        self.expected_uid
    }

    /// Calls `healthz` on `db-gate` and verifies its peer UID.
    pub async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        match self.call(&DbGateRequest::Healthz).await? {
            DbGateResponse::Healthz { ok: true, status } => Ok(HealthzResponse { status }),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate healthz response: {other:?}"
            ))),
        }
    }

    /// Mints or refreshes the ephemeral read-only role for `(pod_hash, tenant)`.
    pub async fn mint(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
    ) -> Result<MintResponse, BrokerError> {
        let req = DbGateRequest::Mint {
            pod_hash: pod_hash.to_owned(),
            tenant: tenant.to_owned(),
            not_after,
        };
        match self.call(&req).await? {
            DbGateResponse::Mint { ok: true, mint } => Ok(mint),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate mint response: {other:?}"
            ))),
        }
    }

    /// Runs a validated read-only SQL query through `db-gate`.
    pub async fn query(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
        sql: &str,
    ) -> Result<DbQueryResult, BrokerError> {
        let req = DbGateRequest::Query {
            pod_hash: pod_hash.to_owned(),
            tenant: tenant.to_owned(),
            not_after,
            sql: sql.to_owned(),
        };
        match self.call(&req).await? {
            DbGateResponse::Query { ok: true, query } => Ok(query),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate query response: {other:?}"
            ))),
        }
    }

    /// Drops all ephemeral roles for `pod_hash`.
    pub async fn drop_pod(&self, pod_hash: &str) -> Result<DropResponse, BrokerError> {
        let req = DbGateRequest::Drop {
            pod_hash: pod_hash.to_owned(),
            tenant: None,
            max_valid_until: None,
        };
        match self.call(&req).await? {
            DbGateResponse::Drop { ok: true, drop } => Ok(drop),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate drop response: {other:?}"
            ))),
        }
    }

    /// Drops the ephemeral role for `(pod_hash, tenant)`.
    pub async fn drop_tenant(
        &self,
        pod_hash: &str,
        tenant: &str,
    ) -> Result<DropResponse, BrokerError> {
        let req = DbGateRequest::Drop {
            pod_hash: pod_hash.to_owned(),
            tenant: Some(tenant.to_owned()),
            max_valid_until: None,
        };
        match self.call(&req).await? {
            DbGateResponse::Drop { ok: true, drop } => Ok(drop),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate drop_tenant response: {other:?}"
            ))),
        }
    }

    /// Drops the ephemeral role for `(pod_hash, tenant)` only if its `VALID UNTIL` is at or
    /// before `max_valid_until`.
    pub async fn drop_tenant_if_valid_until(
        &self,
        pod_hash: &str,
        tenant: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<DropResponse, BrokerError> {
        let req = DbGateRequest::Drop {
            pod_hash: pod_hash.to_owned(),
            tenant: Some(tenant.to_owned()),
            max_valid_until: Some(max_valid_until),
        };
        match self.call(&req).await? {
            DbGateResponse::Drop { ok: true, drop } => Ok(drop),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate drop_tenant_if_valid_until response: {other:?}"
            ))),
        }
    }

    /// Sweeps expired or inactive ephemeral roles.
    pub async fn sweep(
        &self,
        active_pod_hashes: Option<BTreeSet<String>>,
    ) -> Result<SweepResponse, BrokerError> {
        let req = DbGateRequest::Sweep { active_pod_hashes };
        match self.call(&req).await? {
            DbGateResponse::Sweep { ok: true, sweep } => Ok(sweep),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate sweep response: {other:?}"
            ))),
        }
    }

    /// Scrapes Prometheus text metrics from `keywarden-db-gate` (M3).
    pub async fn metrics(&self) -> Result<String, BrokerError> {
        match self.call(&DbGateRequest::Metrics).await? {
            DbGateResponse::Metrics {
                ok: true,
                prometheus,
                ..
            } => Ok(prometheus),
            DbGateResponse::Error {
                code,
                retryable,
                error,
                ..
            } => Err(BrokerError::DbGateFailed {
                code,
                message: error,
                retryable,
            }),
            other => Err(BrokerError::DbGateUnavailable(format!(
                "unexpected db-gate metrics response: {other:?}"
            ))),
        }
    }

    async fn call(&self, req: &DbGateRequest) -> Result<DbGateResponse, BrokerError> {
        tokio::time::timeout(self.timeout, self.call_inner(req))
            .await
            .map_err(|_| BrokerError::DbGateUnavailable("db-gate request timed out".to_owned()))?
    }

    async fn call_inner(&self, req: &DbGateRequest) -> Result<DbGateResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            BrokerError::DbGateUnavailable(format!(
                "failed to connect to db-gate '{}': {e}",
                self.socket_path.display()
            ))
        })?;

        let cred = stream.peer_cred().map_err(|e| {
            BrokerError::DbGateUnavailable(format!("db-gate SO_PEERCRED failed: {e}"))
        })?;
        let pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if pid == 0 {
            return Err(BrokerError::DbGateUnavailable(
                "db-gate peer PID is missing or zero".to_owned(),
            ));
        }
        if cred.uid() != self.expected_uid {
            return Err(BrokerError::DbGateUnavailable(format!(
                "db-gate UID mismatch: expected {}, got {}",
                self.expected_uid,
                cred.uid()
            )));
        }

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| BrokerError::InvalidRequest(format!("encode db-gate request: {e}")))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .await
            .map_err(|e| BrokerError::DbGateUnavailable(format!("write to db-gate failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| BrokerError::DbGateUnavailable(format!("flush to db-gate failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = (&mut reader)
            .take(MAX_DB_GATE_RESPONSE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|e| {
                BrokerError::DbGateUnavailable(format!("read from db-gate failed: {e}"))
            })?;
        if n == 0 {
            return Err(BrokerError::DbGateUnavailable(
                "db-gate closed connection without response".to_owned(),
            ));
        }
        if n as u64 > MAX_DB_GATE_RESPONSE_BYTES {
            return Err(BrokerError::DbGateUnavailable(
                "db-gate response exceeds maximum size".to_owned(),
            ));
        }

        serde_json::from_str(line.trim())
            .map_err(|e| BrokerError::DbGateUnavailable(format!("invalid JSON from db-gate: {e}")))
    }
}

#[async_trait]
impl DbGateTransport for DbGateClient {
    async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
        Self::healthz(self).await
    }

    async fn mint(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
    ) -> Result<MintResponse, BrokerError> {
        Self::mint(self, pod_hash, tenant, not_after).await
    }

    async fn query(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
        sql: &str,
    ) -> Result<DbQueryResult, BrokerError> {
        Self::query(self, pod_hash, tenant, not_after, sql).await
    }

    async fn drop_pod(&self, pod_hash: &str) -> Result<DropResponse, BrokerError> {
        Self::drop_pod(self, pod_hash).await
    }

    async fn drop_tenant(&self, pod_hash: &str, tenant: &str) -> Result<DropResponse, BrokerError> {
        Self::drop_tenant(self, pod_hash, tenant).await
    }

    async fn drop_tenant_if_valid_until(
        &self,
        pod_hash: &str,
        tenant: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<DropResponse, BrokerError> {
        Self::drop_tenant_if_valid_until(self, pod_hash, tenant, max_valid_until).await
    }

    async fn sweep(
        &self,
        active_pod_hashes: Option<BTreeSet<String>>,
    ) -> Result<SweepResponse, BrokerError> {
        Self::sweep(self, active_pod_hashes).await
    }

    async fn metrics(&self) -> Result<String, BrokerError> {
        Self::metrics(self).await
    }
}
