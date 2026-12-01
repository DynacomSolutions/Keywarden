use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::error::TokenError;

/// Current approval token specification version.
pub const SUPPORTED_VERSION: u32 = 1;

/// Required token lifetime (`exp - iat`): 10 minutes.
pub const TOKEN_LIFETIME_SECONDS: i64 = 600;

/// Default allowed clock skew in seconds.
pub const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 30;

/// Default maximum certificate or grant duration in minutes for a single approval.
pub const DEFAULT_MAX_GRANT_MINUTES: u32 = 60;

/// Default maximum total grant window in minutes from first grant (including extensions).
pub const DEFAULT_MAX_WINDOW_MINUTES: u32 = 240;

/// Minimum length of `jti` in characters (128 bits in base64url is 22 characters).
pub const MIN_JTI_LEN: usize = 22;

/// Access kind authorised by an approval token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenKind {
    /// New SSH access grant for one or more nodes.
    #[serde(rename = "ssh")]
    Ssh,
    /// Extension of an existing SSH grant's lifetime.
    #[serde(rename = "ssh-extend")]
    SshExtend,
    /// Amendment adding one or more nodes to an existing SSH grant.
    #[serde(rename = "ssh-amend")]
    SshAmend,
    /// Short-lived read-only PostgreSQL access for one tenant database.
    #[serde(rename = "db-read")]
    DbRead,
    /// Short-lived secret delivery from Cloudwarden.
    #[serde(rename = "cloudwarden-secret")]
    CloudwardenSecret,
    /// Short-lived Google Workspace access token for one account and scope.
    #[serde(rename = "gws-token")]
    GwsToken,
}

impl TokenKind {
    /// Returns `true` for SSH access kinds (`ssh`, `ssh-extend`, `ssh-amend`).
    #[must_use]
    pub const fn is_ssh(self) -> bool {
        matches!(self, Self::Ssh | Self::SshExtend | Self::SshAmend)
    }

    /// Returns the wire string representation of the kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::SshExtend => "ssh-extend",
            Self::SshAmend => "ssh-amend",
            Self::DbRead => "db-read",
            Self::CloudwardenSecret => "cloudwarden-secret",
            Self::GwsToken => "gws-token",
        }
    }
}

/// Scope for a `gws-token` approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GwsScope {
    #[serde(rename = "readonly")]
    ReadOnly,
    #[serde(rename = "readwrite")]
    ReadWrite,
}

/// Strict token footer: only the `kid` field is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenFooter {
    pub kid: String,
}

impl TokenFooter {
    /// Parses and validates a strict JSON footer.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, TokenError> {
        let footer: Self =
            serde_json::from_slice(bytes).map_err(|e| TokenError::InvalidFooter(e.to_string()))?;
        if footer.kid.is_empty() || footer.kid.trim() != footer.kid {
            return Err(TokenError::InvalidFooter(
                "kid must be non-empty and trimmed".to_owned(),
            ));
        }
        Ok(footer)
    }
}

/// Approval token payload claims (version 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenClaims {
    /// Issuer ID (for example `approval-service` or `break-glass`).
    pub iss: String,
    /// Deployment audience (`keywarden:<deployment_id>`).
    pub aud: String,
    /// Access kind.
    pub kind: TokenKind,
    /// Unique ID of the agent pod that may use the token.
    pub pod: String,
    /// Agent session that requested access.
    pub session: String,
    /// Approved nodes (required for SSH kinds; omitted for non-SSH kinds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<String>>,
    /// Requested grant duration in minutes (`0` for `ssh-amend`).
    pub minutes: u32,
    /// Random single-use nonce (at least 128 bits of entropy).
    pub jti: String,
    /// Issued-at timestamp in RFC 3339 UTC format.
    pub iat: String,
    /// Expiry timestamp in RFC 3339 UTC format (`iat + 10 minutes`).
    pub exp: String,
    /// ID of the owner who approved the request.
    pub approver: String,
    /// Token specification version (`1`).
    pub version: u32,
    /// Optional SHA-256 fingerprint of the agent public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Target database tenant (required for `db-read` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Target secret reference (required for `cloudwarden-secret` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Target Google Workspace account (required for `gws-token` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Target Google Workspace scope (required for `gws-token` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<GwsScope>,
}

/// Verification options for [`crate::verify_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Local deployment ID; verifier accepts only `aud == "keywarden:<deployment_id>"`.
    pub deployment_id: String,
    /// Current UTC time used for `iat` and `exp` checks.
    pub now: OffsetDateTime,
    /// Allowed clock skew in seconds (default 30).
    pub clock_skew_seconds: i64,
    /// Maximum single-grant duration in minutes (default 60).
    pub max_grant_minutes: u32,
    /// Optional agent public key fingerprint presented on the request.
    pub expected_key_fingerprint: Option<String>,
    /// Skip `exp` check (used by the signer during re-sign of an active grant).
    pub ignore_expiry: bool,
}

impl VerifyOptions {
    /// Creates verification options with the specification defaults.
    #[must_use]
    pub fn new(deployment_id: impl Into<String>, now: OffsetDateTime) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            now,
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            max_grant_minutes: DEFAULT_MAX_GRANT_MINUTES,
            expected_key_fingerprint: None,
            ignore_expiry: false,
        }
    }

    /// Expected `aud` string (`keywarden:<deployment_id>`).
    #[must_use]
    pub fn expected_audience(&self) -> String {
        format!("keywarden:{}", self.deployment_id)
    }
}

/// Verified approval token along with its footer `kid` and parsed timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub kid: String,
    pub claims: TokenClaims,
    pub iat: OffsetDateTime,
    pub exp: OffsetDateTime,
}

/// Parses an RFC 3339 timestamp and enforces UTC offset (`Z` or `+00:00`).
pub fn parse_utc_rfc3339(value: &str, field: &'static str) -> Result<OffsetDateTime, TokenError> {
    let dt = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| TokenError::InvalidTimestamp { field })?;
    if dt.offset() != UtcOffset::UTC {
        return Err(TokenError::InvalidTimestamp { field });
    }
    Ok(dt)
}

/// Formats a UTC [`OffsetDateTime`] as an RFC 3339 string.
pub fn format_utc_rfc3339(dt: OffsetDateTime) -> Result<String, TokenError> {
    dt.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| TokenError::InvalidTimestamp { field: "timestamp" })
}

fn is_non_empty_trimmed(s: &str) -> bool {
    !s.is_empty() && s.trim() == s
}

fn validate_jti(jti: &str) -> Result<(), TokenError> {
    if jti.len() < MIN_JTI_LEN {
        return Err(TokenError::InvalidClaim(
            "jti must be at least 22 characters (128 bits)",
        ));
    }
    if !jti
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TokenError::InvalidClaim(
            "jti must contain only URL-safe ASCII characters",
        ));
    }
    Ok(())
}

/// Validates structural and semantic claim rules independent of `now` and `aud`.
pub(crate) fn validate_claims_structure(
    claims: &TokenClaims,
    max_grant_minutes: u32,
) -> Result<(OffsetDateTime, OffsetDateTime), TokenError> {
    if claims.version != SUPPORTED_VERSION {
        return Err(TokenError::UnsupportedVersion(claims.version));
    }
    if !is_non_empty_trimmed(&claims.iss) {
        return Err(TokenError::InvalidClaim("iss must be non-empty"));
    }
    if !claims.aud.starts_with("keywarden:") || claims.aud.len() <= "keywarden:".len() {
        return Err(TokenError::InvalidClaim(
            "aud must have format keywarden:<deployment_id>",
        ));
    }
    if !is_non_empty_trimmed(&claims.pod) {
        return Err(TokenError::InvalidClaim("pod must be non-empty"));
    }
    if !is_non_empty_trimmed(&claims.session) {
        return Err(TokenError::InvalidClaim("session must be non-empty"));
    }
    if !is_non_empty_trimmed(&claims.approver) {
        return Err(TokenError::InvalidClaim("approver must be non-empty"));
    }
    validate_jti(&claims.jti)?;

    if let Some(ref key) = claims.key {
        if !is_non_empty_trimmed(key) {
            return Err(TokenError::InvalidClaim("key must be non-empty when set"));
        }
    }

    let iat = parse_utc_rfc3339(&claims.iat, "iat")?;
    let exp = parse_utc_rfc3339(&claims.exp, "exp")?;
    if exp != iat + Duration::seconds(TOKEN_LIFETIME_SECONDS) {
        return Err(TokenError::InvalidExpiry);
    }

    match claims.kind {
        TokenKind::Ssh | TokenKind::SshExtend | TokenKind::SshAmend => {
            if claims.tenant.is_some()
                || claims.secret.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
            {
                return Err(TokenError::InvalidClaim(
                    "non-ssh target claim present on ssh token",
                ));
            }
            let nodes = claims
                .nodes
                .as_ref()
                .ok_or(TokenError::InvalidClaim("ssh token requires nodes"))?;
            if nodes.is_empty() {
                return Err(TokenError::InvalidClaim("nodes must not be empty"));
            }
            let mut seen = BTreeSet::new();
            for node in nodes {
                if !is_non_empty_trimmed(node) {
                    return Err(TokenError::InvalidClaim(
                        "each node name must be non-empty and trimmed",
                    ));
                }
                if !seen.insert(node.as_str()) {
                    return Err(TokenError::InvalidClaim("node names must be unique"));
                }
            }
            if claims.kind == TokenKind::SshAmend {
                if claims.minutes != 0 {
                    return Err(TokenError::InvalidClaim("ssh-amend must have minutes == 0"));
                }
            } else if claims.minutes == 0 || claims.minutes > max_grant_minutes {
                return Err(TokenError::InvalidClaim(
                    "minutes must be between 1 and max_grant_minutes",
                ));
            }
        }
        TokenKind::DbRead => {
            if claims.nodes.is_some()
                || claims.secret.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
            {
                return Err(TokenError::InvalidClaim(
                    "unexpected target claim present on db-read token",
                ));
            }
            let tenant = claims
                .tenant
                .as_deref()
                .ok_or(TokenError::InvalidClaim("db-read token requires tenant"))?;
            if !is_non_empty_trimmed(tenant) {
                return Err(TokenError::InvalidClaim("tenant must be non-empty"));
            }
            if claims.minutes == 0 || claims.minutes > max_grant_minutes {
                return Err(TokenError::InvalidClaim(
                    "minutes must be between 1 and max_grant_minutes",
                ));
            }
        }
        TokenKind::CloudwardenSecret => {
            if claims.nodes.is_some()
                || claims.tenant.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
            {
                return Err(TokenError::InvalidClaim(
                    "unexpected target claim present on cloudwarden-secret token",
                ));
            }
            let secret = claims.secret.as_deref().ok_or(TokenError::InvalidClaim(
                "cloudwarden-secret token requires secret",
            ))?;
            if !is_non_empty_trimmed(secret) {
                return Err(TokenError::InvalidClaim("secret must be non-empty"));
            }
            if claims.minutes == 0 || claims.minutes > max_grant_minutes {
                return Err(TokenError::InvalidClaim(
                    "minutes must be between 1 and max_grant_minutes",
                ));
            }
        }
        TokenKind::GwsToken => {
            if claims.nodes.is_some() || claims.tenant.is_some() || claims.secret.is_some() {
                return Err(TokenError::InvalidClaim(
                    "unexpected target claim present on gws-token",
                ));
            }
            let account = claims
                .account
                .as_deref()
                .ok_or(TokenError::InvalidClaim("gws-token requires account"))?;
            if !is_non_empty_trimmed(account) {
                return Err(TokenError::InvalidClaim("account must be non-empty"));
            }
            if claims.scope.is_none() {
                return Err(TokenError::InvalidClaim("gws-token requires scope"));
            }
            if claims.minutes == 0 || claims.minutes > max_grant_minutes {
                return Err(TokenError::InvalidClaim(
                    "minutes must be between 1 and max_grant_minutes",
                ));
            }
        }
    }

    Ok((iat, exp))
}
