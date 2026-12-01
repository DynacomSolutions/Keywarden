use thiserror::Error;

/// Errors returned when parsing, signing, verifying or spending an approval token.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// The token does not follow the `v4.public.<payload>.<footer>` wire format.
    #[error("invalid token format: {0}")]
    InvalidFormat(&'static str),

    /// The token has no footer segment.
    #[error("missing token footer")]
    MissingFooter,

    /// The footer is not a strict JSON object containing only a non-empty `kid`.
    #[error("invalid token footer: {0}")]
    InvalidFooter(String),

    /// The `kid` in the footer is not present in the trusted key ring.
    #[error("unknown key id: {0}")]
    UnknownKid(String),

    /// The Ed25519 signature did not verify.
    #[error("invalid token signature")]
    InvalidSignature,

    /// The payload JSON is malformed, missing a required claim, or has an unknown claim.
    #[error("invalid token payload: {0}")]
    InvalidPayload(String),

    /// The `iss` claim does not match the issuer bound to the `kid`.
    #[error("issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch { expected: String, actual: String },

    /// The `aud` claim does not match `keywarden:<deployment_id>`.
    #[error("audience mismatch: expected {expected}, got {actual}")]
    AudienceMismatch { expected: String, actual: String },

    /// The `version` claim is not supported by this verifier.
    #[error("unsupported token version: {0}")]
    UnsupportedVersion(u32),

    /// The `iat` or `exp` claim is not a valid RFC 3339 UTC timestamp.
    #[error("invalid UTC RFC 3339 timestamp in {field}")]
    InvalidTimestamp { field: &'static str },

    /// The `exp` claim does not equal `iat` plus 10 minutes.
    #[error("invalid token expiry: exp must equal iat + 600s")]
    InvalidExpiry,

    /// The `iat` claim is too far in the future (beyond allowed clock skew).
    #[error("token issued in the future")]
    IssuedInFuture,

    /// The `exp` claim is in the past (beyond allowed clock skew).
    #[error("token has expired")]
    Expired,

    /// One of the token claims violates a semantic rule or limit.
    #[error("invalid claim: {0}")]
    InvalidClaim(&'static str),

    /// The optional `key` claim does not match the caller's public key fingerprint.
    #[error("agent public key fingerprint mismatch")]
    KeyMismatch,

    /// The token nonce (`jti`) was already spent.
    #[error("token nonce already spent")]
    AlreadySpent,

    /// The token nonce (`jti`) was cancelled before spend.
    #[error("token nonce was cancelled")]
    Cancelled,

    /// Key material could not be parsed as an Ed25519 key.
    #[error("invalid Ed25519 key material: {0}")]
    KeyFormat(&'static str),
}

impl TokenError {
    /// Stable snake_case error code used by shared test vectors and metrics.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidFormat(_) => "invalid_format",
            Self::MissingFooter => "missing_footer",
            Self::InvalidFooter(_) => "invalid_footer",
            Self::UnknownKid(_) => "unknown_kid",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidPayload(_) => "invalid_payload",
            Self::IssuerMismatch { .. } => "issuer_mismatch",
            Self::AudienceMismatch { .. } => "audience_mismatch",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::InvalidTimestamp { .. } => "invalid_timestamp",
            Self::InvalidExpiry => "invalid_expiry",
            Self::IssuedInFuture => "issued_in_future",
            Self::Expired => "expired",
            Self::InvalidClaim(_) => "invalid_claim",
            Self::KeyMismatch => "key_mismatch",
            Self::AlreadySpent => "already_spent",
            Self::Cancelled => "cancelled",
            Self::KeyFormat(_) => "key_format",
        }
    }
}
