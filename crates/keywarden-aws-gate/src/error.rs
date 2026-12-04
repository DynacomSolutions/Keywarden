//! Error types and stable machine-readable error codes for `keywarden-aws-gate`.

use thiserror::Error;

/// Errors returned by the AWS SSO gate service, credential backends, and RPC server.
///
/// Error messages never contain SSO access tokens, secret access keys, or session tokens.
#[derive(Debug, Error)]
pub enum AwsGateError {
    /// Invalid gate or profile configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Invalid request parameter or malformed payload.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Requested `(account_id, role_name)` is not in the allowlist.
    #[error("unknown profile: {0}")]
    UnknownProfile(String),
    /// Request exceeded the sliding-window rate limit.
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    /// Caller failed Unix socket `SO_PEERCRED` verification.
    #[error("unauthorised peer: {0}")]
    UnauthorizedPeer(String),
    /// Upstream AWS SSO portal is temporarily unavailable or timed out.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),
    /// Non-transient upstream AWS SSO portal error.
    #[error("backend error: {0}")]
    Backend(String),
    /// Socket or filesystem I/O error.
    #[error("io error: {0}")]
    Io(String),
}

impl AwsGateError {
    /// Returns a stable machine-readable error code for RPC responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::UnknownProfile(_) => "unknown_profile",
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
