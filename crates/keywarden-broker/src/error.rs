//! Error types and stable error codes for the Keywarden broker role.

use keywarden_signer::SignerError;
use keywarden_token::TokenError;
use thiserror::Error;

/// Errors returned by the Keywarden broker, store drivers and RPC servers.
#[derive(Debug, Error)]
pub enum BrokerError {
    /// Invalid broker configuration.
    #[error("configuration error: {0}")]
    Config(String),
    /// Invalid client request payload or parameters.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// Caller exceeded a per-pod request rate limit.
    #[error("rate limited: {0}")]
    RateLimited(String),
    /// Caller failed Unix socket peer verification or pod mapping.
    #[error("unauthorised peer: {0}")]
    UnauthorizedPeer(String),
    /// Approval token failed offline verification.
    #[error("invalid approval token: {0}")]
    InvalidToken(#[from] TokenError),
    /// Approval token nonce was already spent.
    #[error("approval token already spent")]
    TokenSpent,
    /// Approval token nonce was cancelled before use.
    #[error("approval token cancelled")]
    TokenCancelled,
    /// The private T3 owner check failed or returned an invalid response.
    #[error("T3 SSH owner check unavailable: {0}")]
    T3SshCheckUnavailable(String),
    /// Token claims do not match the caller identity or request.
    #[error("claim mismatch: {0}")]
    ClaimMismatch(String),
    /// Requested node set violates grant rules or lacks fresh attestations.
    #[error("node set error: {0}")]
    NodeError(String),
    /// A static target rule refused the request (exclusive, life cap, extension, owner approval).
    #[error("target policy: {0}")]
    TargetPolicy(String),
    /// Grant not found, expired, or violates window limits.
    #[error("grant error: {0}")]
    GrantError(String),
    /// A grant write lost a race with a revoke: the stored grant is no longer active.
    #[error("grant conflict: {0}")]
    GrantConflict(String),
    /// Node attestation failed verification.
    #[error("invalid attestation: {0}")]
    InvalidAttestation(#[from] SignerError),
    /// Signer call failed or returned an error.
    #[error("signer error ({code}): {message}")]
    SignerFailed { code: String, message: String },
    /// Signer socket is unreachable or failed peer UID check.
    #[error("signer unavailable: {0}")]
    SignerUnavailable(String),
    /// Database gate call failed or returned an error.
    #[error("db-gate error ({code}): {message}")]
    DbGateFailed {
        code: String,
        message: String,
        retryable: bool,
    },
    /// Database gate socket is unreachable or failed peer UID check.
    #[error("db-gate unavailable: {0}")]
    DbGateUnavailable(String),
    /// Secrets gate call failed or returned an error.
    #[error("secrets-gate error ({code}): {message}")]
    SecretsGateFailed {
        code: String,
        message: String,
        retryable: bool,
    },
    /// Secrets gate socket is unreachable or failed peer UID check.
    #[error("secrets-gate unavailable: {0}")]
    SecretsGateUnavailable(String),
    /// Google Workspace gate call failed or returned an error.
    #[error("gws-gate error ({code}): {message}")]
    GwsGateFailed {
        code: String,
        message: String,
        retryable: bool,
    },
    /// Google Workspace gate socket is unreachable or failed peer UID check.
    #[error("gws-gate unavailable: {0}")]
    GwsGateUnavailable(String),
    /// AWS SSO gate call failed or returned an error.
    #[error("aws-gate error ({code}): {message}")]
    AwsGateFailed {
        code: String,
        message: String,
        retryable: bool,
    },
    /// AWS SSO gate socket is unreachable or failed peer UID check.
    #[error("aws-gate unavailable: {0}")]
    AwsGateUnavailable(String),
    /// Store is temporarily unavailable (transient or connection failure).
    #[error("store unavailable: {0}")]
    StoreUnavailable(String),
    /// Non-transient store query or operational error (not eligible for spool quarantine).
    #[error("store error: {0}")]
    Store(String),
    /// Permanent store data error (for example PostgreSQL SQLSTATE class `22`:
    /// invalid byte sequence / NUL / malformed data). Eligible for spool quarantine.
    #[error("store data error: {0}")]
    StoreData(String),
    /// Configured pod lineage resolver failed or timed out when lineage was required.
    #[error("lineage resolver unavailable: {0}")]
    LineageUnavailable(String),
    /// Local revoke spool I/O failure.
    #[error("spool error: {0}")]
    Spool(String),
    /// Socket or filesystem I/O error.
    #[error("io error: {0}")]
    Io(String),
}

impl BrokerError {
    /// Returns a stable machine-readable error code for RPC responses and metrics.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::Config(_) => "config_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::RateLimited(_) => "rate_limited",
            Self::UnauthorizedPeer(_) => "unauthorized_peer",
            Self::InvalidToken(_) => "invalid_token",
            Self::TokenSpent => "token_spent",
            Self::TokenCancelled => "token_cancelled",
            Self::T3SshCheckUnavailable(_) => "t3_ssh_check_unavailable",
            Self::ClaimMismatch(_) => "claim_mismatch",
            Self::NodeError(_) => "node_error",
            Self::TargetPolicy(_) => "target_policy",
            Self::GrantError(_) => "grant_error",
            Self::GrantConflict(_) => "grant_conflict",
            Self::InvalidAttestation(_) => "invalid_attestation",
            Self::SignerFailed { code, .. } => code.as_str(),
            Self::SignerUnavailable(_) => "signer_unavailable",
            Self::DbGateFailed { code, .. } => code.as_str(),
            Self::DbGateUnavailable(_) => "db_gate_unavailable",
            Self::SecretsGateFailed { code, .. } => code.as_str(),
            Self::SecretsGateUnavailable(_) => "secrets_gate_unavailable",
            Self::GwsGateFailed { code, .. } => code.as_str(),
            Self::GwsGateUnavailable(_) => "gws_gate_unavailable",
            Self::AwsGateFailed { code, .. } => code.as_str(),
            Self::AwsGateUnavailable(_) => "aws_gate_unavailable",
            Self::StoreUnavailable(_) => "store_unavailable",
            Self::Store(_) => "store_error",
            Self::StoreData(_) => "store_data_error",
            Self::LineageUnavailable(_) => "lineage_unavailable",
            Self::Spool(_) => "spool_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Returns `true` when the caller may retry the operation (HTTP 503 semantics).
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::RateLimited(_)
                | Self::StoreUnavailable(_)
                | Self::LineageUnavailable(_)
                | Self::SignerUnavailable(_)
                | Self::T3SshCheckUnavailable(_)
                | Self::DbGateUnavailable(_)
                | Self::DbGateFailed {
                    retryable: true,
                    ..
                }
                | Self::SecretsGateUnavailable(_)
                | Self::SecretsGateFailed {
                    retryable: true,
                    ..
                }
                | Self::GwsGateUnavailable(_)
                | Self::GwsGateFailed {
                    retryable: true,
                    ..
                }
                | Self::AwsGateUnavailable(_)
                | Self::AwsGateFailed {
                    retryable: true,
                    ..
                }
        )
    }

    /// Returns `true` only for genuine permanent data errors (such as PostgreSQL SQLSTATE
    /// class `22` data exceptions: invalid UTF-8 / NUL bytes / malformed payload) that can
    /// never succeed on retry and should be quarantined from the revocation spool.
    ///
    /// Operational errors (`53100` disk full, `53200` OOM, `42501` permission denied,
    /// transient connection/timeout failures, etc.) return `false` so revocations stay spooled.
    #[must_use]
    pub const fn is_quarantinable_data_error(&self) -> bool {
        matches!(self, Self::StoreData(_))
    }
}
