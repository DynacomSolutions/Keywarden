//! Error types and stable machine-readable error codes for `keywarden-secrets-gate`.

use thiserror::Error;

/// Errors returned by the secrets gate service, backends, and RPC server.
///
/// Error messages never contain gate tokens, pod tokens, or secret values.
#[derive(Debug, Error)]
pub enum SecretsGateError {
    /// Invalid secrets gate configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Invalid request parameter or malformed payload.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Request exceeded the sliding-window rate limit.
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    /// Caller failed Unix socket `SO_PEERCRED` verification.
    #[error("unauthorised peer: {0}")]
    UnauthorizedPeer(String),
    /// Upstream secrets broker is temporarily unavailable or timed out.
    #[error("secrets backend unavailable: {0}")]
    BackendUnavailable(String),
    /// Non-transient upstream secrets broker error.
    #[error("secrets backend error: {0}")]
    Backend(String),
    /// Socket or filesystem I/O error.
    #[error("io error: {0}")]
    Io(String),
}

impl SecretsGateError {
    /// Returns a stable machine-readable error code for RPC responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::RateLimited(_) => "rate_limited",
            Self::UnauthorizedPeer(_) => "unauthorized_peer",
            Self::BackendUnavailable(_) => "backend_unavailable",
            Self::Backend(_) => "backend_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Returns `true` when the caller may retry the operation.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::BackendUnavailable(_) | Self::RateLimited(_))
    }
}
