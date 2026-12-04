//! Error types and stable machine-readable error codes for `keywarden-db-gate`.

use thiserror::Error;

/// Errors returned by the database gate service, backends, and RPC server.
#[derive(Debug, Error)]
pub enum DbGateError {
    /// Invalid database gate configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Invalid request parameter or malformed payload.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Requested tenant is not in the configured allowlist.
    #[error("tenant not allowed: {0}")]
    TenantNotAllowed(String),
    /// SQL statement failed read-only validation.
    #[error("SQL rejected: {0}")]
    SqlRejected(String),
    /// Grant expiry timestamp is in the past.
    #[error("grant expired: {0}")]
    Expired(String),
    /// Caller failed Unix socket `SO_PEERCRED` verification.
    #[error("unauthorised peer: {0}")]
    UnauthorizedPeer(String),
    /// Backend database is temporarily unavailable or timed out.
    #[error("database backend unavailable: {0}")]
    BackendUnavailable(String),
    /// Non-transient backend database error.
    #[error("database backend error: {0}")]
    Backend(String),
    /// Socket or filesystem I/O error.
    #[error("io error: {0}")]
    Io(String),
}

impl DbGateError {
    /// Returns a stable machine-readable error code for RPC responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::TenantNotAllowed(_) => "tenant_not_allowed",
            Self::SqlRejected(_) => "sql_rejected",
            Self::Expired(_) => "expired",
            Self::UnauthorizedPeer(_) => "unauthorized_peer",
            Self::BackendUnavailable(_) => "backend_unavailable",
            Self::Backend(_) => "backend_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Returns `true` when the caller may retry the operation.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::BackendUnavailable(_))
    }
}
