use keywarden_token::TokenError;
use thiserror::Error;

/// Errors returned by the Keywarden signer role.
#[derive(Debug, Error)]
pub enum SignerError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("permission check failed: {0}")]
    Permission(String),
    #[error("peer uid {actual} is not allowed (expected {expected})")]
    UnauthorizedPeer { expected: u32, actual: u32 },
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid approval token: {0}")]
    InvalidToken(#[from] TokenError),
    #[error("unsupported token kind for signer: {0}")]
    InvalidTokenKind(&'static str),
    #[error("token nonce already spent")]
    DuplicateJti,
    #[error("active grant already exists for pod and session")]
    GrantAlreadyExists,
    #[error("grant not found for pod and session")]
    GrantNotFound,
    #[error("grant window has expired")]
    GrantExpired,
    #[error("grant window exceeds maximum allowed duration")]
    WindowCapExceeded,
    #[error("public key fingerprint does not match grant state")]
    KeyFingerprintMismatch,
    #[error("node set mismatch: {0}")]
    NodeSetMismatch(String),
    #[error("target policy: {0}")]
    TargetPolicy(String),
    #[error("claim mismatch: {0}")]
    ClaimMismatch(String),
    #[error("attestation error for node {node}: {reason}")]
    Attestation { node: String, reason: String },
    #[error("certificate signing failed: {0}")]
    CertSign(String),
    #[error("state I/O error: {0}")]
    StateIo(String),
    #[error("seccomp error: {0}")]
    Seccomp(String),
}

impl SignerError {
    /// Stable snake_case error code for RPC replies and Prometheus metrics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::Permission(_) => "permission_error",
            Self::UnauthorizedPeer { .. } => "unauthorized_peer",
            Self::InvalidRequest(_) => "invalid_request",
            Self::InvalidPublicKey(_) => "invalid_public_key",
            Self::InvalidToken(err) => err.code(),
            Self::InvalidTokenKind(_) => "invalid_token_kind",
            Self::DuplicateJti => "duplicate_jti",
            Self::GrantAlreadyExists => "grant_already_exists",
            Self::GrantNotFound => "grant_not_found",
            Self::GrantExpired => "grant_expired",
            Self::WindowCapExceeded => "window_cap_exceeded",
            Self::KeyFingerprintMismatch => "key_fingerprint_mismatch",
            Self::NodeSetMismatch(_) => "node_set_mismatch",
            Self::TargetPolicy(_) => "target_policy",
            Self::ClaimMismatch(_) => "claim_mismatch",
            Self::Attestation { .. } => "attestation_failed",
            Self::CertSign(_) => "cert_sign_failed",
            Self::StateIo(_) => "state_io_error",
            Self::Seccomp(_) => "seccomp_error",
        }
    }
}

pub(crate) fn ensure(cond: bool, err: SignerError) -> Result<(), SignerError> {
    cond.then_some(()).ok_or(err)
}
