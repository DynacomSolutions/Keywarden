//! Error types and stable machine-readable error codes for `keywarden-gws-gate`.

use thiserror::Error;

/// Errors returned by the Google Workspace gate service, token exchange backends, and RPC server.
///
/// Error messages never contain private key material, JWT assertions, or access tokens.
#[derive(Debug, Error)]
pub enum GwsGateError {
    /// Invalid gate or account configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Invalid request parameter or malformed payload.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Requested account is not configured.
    #[error("unknown account: {0}")]
    UnknownAccount(String),
    /// Requested access level has no permitted scopes for the account.
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    /// Request exceeded the sliding-window rate limit.
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    /// Caller failed Unix socket `SO_PEERCRED` verification.
    #[error("unauthorised peer: {0}")]
    UnauthorizedPeer(String),
    /// RS256 JWT assertion signing failed.
    #[error("JWT signing error: {0}")]
    Signing(String),
    /// Upstream OAuth2 token endpoint is temporarily unavailable or timed out.
    #[error("token exchange unavailable: {0}")]
    ExchangeUnavailable(String),
    /// Non-transient upstream OAuth2 token endpoint error.
    #[error("token exchange error: {0}")]
    Exchange(String),
    /// Socket or filesystem I/O error.
    #[error("io error: {0}")]
    Io(String),
}

impl GwsGateError {
    /// Returns a stable machine-readable error code for RPC responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::UnknownAccount(_) => "unknown_account",
            Self::ScopeDenied(_) => "scope_denied",
            Self::RateLimited(_) => "rate_limited",
            Self::UnauthorizedPeer(_) => "unauthorized_peer",
            Self::Signing(_) => "signing_error",
            Self::ExchangeUnavailable(_) => "exchange_unavailable",
            Self::Exchange(_) => "exchange_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Returns `true` when the caller may retry the operation.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::ExchangeUnavailable(_) | Self::RateLimited(_))
    }
}
