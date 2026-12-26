use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::error::TokenError;

/// Legacy approval token specification version.
pub const SUPPORTED_VERSION: u32 = 1;
/// Request-bound T3 SSH approval token version.
pub const T3_SSH_VERSION: u32 = 2;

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

/// Maximum allowed character length for any value in a v1 certificate key ID field.
pub const MAX_KEY_ID_VALUE_LEN: usize = 128;

/// Maximum allowed character length for a thread identifier.
pub const MAX_THREAD_ID_LEN: usize = MAX_KEY_ID_VALUE_LEN;

/// Maximum number of explicit target thread IDs in a `thread_to_thread` grant.
pub const MAX_TARGET_THREADS: usize = 16;

/// Scope controlling which threads may reuse an approved grant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// Access stays bound to the owning thread only.
    #[default]
    Thread,
    /// Access covers the owning thread and its verified child/descendant threads.
    ThreadAndChildren,
    /// Access covers only the explicitly listed target thread IDs.
    ThreadToThread,
}

impl GrantScope {
    /// Returns the wire string representation of the grant scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Thread => "thread",
            Self::ThreadAndChildren => "thread_and_children",
            Self::ThreadToThread => "thread_to_thread",
        }
    }
}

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
    /// Short-lived read-only AWS SSO temporary credentials for one account and role.
    #[serde(rename = "aws-sso-read")]
    AwsSsoRead,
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
            Self::AwsSsoRead => "aws-sso-read",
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

/// Approval token payload claims.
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
    /// Single-use nonce. T3 SSH tokens derive it from the original decision.
    pub jti: String,
    /// Issued-at timestamp in RFC 3339 UTC format. For T3 SSH, this is the decision time.
    pub iat: String,
    /// Expiry timestamp in RFC 3339 UTC format. T3 SSH tokens can expire sooner than 10 minutes.
    pub exp: String,
    /// ID of the owner who approved the request.
    pub approver: String,
    /// Token specification version.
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
    /// Target 12-digit AWS account ID (required for `aws-sso-read` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_account_id: Option<String>,
    /// Target AWS SSO role or permission-set name (required for `aws-sso-read` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_role: Option<String>,
    /// Optional target AWS region (allowed for `aws-sso-read` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    /// Optional grant scope controlling thread reuse (defaults to `thread`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_scope: Option<GrantScope>,
    /// Owning thread ID (required for `thread_and_children` and `thread_to_thread`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    /// Explicit target thread IDs authorised by a `thread_to_thread` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_threads: Option<Vec<String>>,
    /// Exact SSH request ID when issued from T3 owner evidence.
    #[serde(
        default,
        deserialize_with = "deserialize_request_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_id: Option<String>,
}

fn deserialize_request_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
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

/// Checks whether a single certificate key ID segment (user, thread, pod, session,
/// approval, or individual node name) matches `^[A-Za-z0-9._:-]{1,128}$`.
///
/// Disallows delimiters (`,`, `=`, `+`), path/identity separators (`/`, `@`),
/// whitespace, and control characters so values accepted by the token layer and
/// signer are always accepted by `keywarden-node`.
#[must_use]
pub fn is_valid_key_id_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_ID_VALUE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Checks whether a raw v1 certificate key ID field value matches `^[A-Za-z0-9._:+-]{1,128}$`.
///
/// Permits `+` as the node-list delimiter in the `n=` field while enforcing the same
/// 128-byte cap and character allowlist as [`is_valid_key_id_segment`].
#[must_use]
pub fn is_valid_key_id_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_ID_VALUE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'-'))
}

/// Returns `true` when `value` is a valid thread identifier: matches the canonical
/// key ID segment grammar `^[A-Za-z0-9._:-]{1,128}$`.
#[must_use]
pub fn is_valid_thread_id(value: &str) -> bool {
    is_valid_key_id_segment(value)
}

fn validate_grant_scope(claims: &TokenClaims) -> Result<(), TokenError> {
    let scope = claims.grant_scope.unwrap_or_default();
    match scope {
        GrantScope::Thread => {
            if claims.target_threads.is_some() {
                return Err(TokenError::InvalidClaim(
                    "target_threads is only allowed with grant_scope thread_to_thread",
                ));
            }
            if let Some(ref tid) = claims.thread_id {
                if !is_valid_thread_id(tid) {
                    return Err(TokenError::InvalidClaim(
                        "thread_id must be 1..=128 characters matching [A-Za-z0-9._:-]",
                    ));
                }
            }
        }
        GrantScope::ThreadAndChildren => {
            let tid = claims.thread_id.as_deref().ok_or(TokenError::InvalidClaim(
                "thread_and_children grant_scope requires thread_id",
            ))?;
            if !is_valid_thread_id(tid) {
                return Err(TokenError::InvalidClaim(
                    "thread_id must be 1..=128 characters matching [A-Za-z0-9._:-]",
                ));
            }
            if claims.target_threads.is_some() {
                return Err(TokenError::InvalidClaim(
                    "target_threads is only allowed with grant_scope thread_to_thread",
                ));
            }
        }
        GrantScope::ThreadToThread => {
            let tid = claims.thread_id.as_deref().ok_or(TokenError::InvalidClaim(
                "thread_to_thread grant_scope requires thread_id",
            ))?;
            if !is_valid_thread_id(tid) {
                return Err(TokenError::InvalidClaim(
                    "thread_id must be 1..=128 characters matching [A-Za-z0-9._:-]",
                ));
            }
            let targets = claims
                .target_threads
                .as_ref()
                .ok_or(TokenError::InvalidClaim(
                    "thread_to_thread grant_scope requires target_threads",
                ))?;
            if targets.is_empty() || targets.len() > MAX_TARGET_THREADS {
                return Err(TokenError::InvalidClaim(
                    "target_threads must contain between 1 and 16 thread IDs",
                ));
            }
            let mut seen = BTreeSet::new();
            for target in targets {
                if target.contains('*') || target.contains('?') {
                    return Err(TokenError::InvalidClaim(
                        "target_threads must not contain wildcards (* or ?)",
                    ));
                }
                if !is_valid_thread_id(target) {
                    return Err(TokenError::InvalidClaim(
                        "each target thread ID must be 1..=128 characters matching [A-Za-z0-9._:-]",
                    ));
                }
                if !seen.insert(target.as_str()) {
                    return Err(TokenError::InvalidClaim(
                        "target_threads must contain unique thread IDs",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_jti(jti: &str) -> Result<(), TokenError> {
    if jti.len() < MIN_JTI_LEN || jti.len() > MAX_KEY_ID_VALUE_LEN {
        return Err(TokenError::InvalidClaim(
            "jti must be between 22 and 128 characters",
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

fn is_valid_aws_account_id(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_aws_role(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
    })
}

fn is_valid_aws_region(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() || !bytes[1].is_ascii_lowercase() || bytes[2] != b'-' {
        return false;
    }
    if bytes[bytes.len() - 2] != b'-' || !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes[3..bytes.len() - 2]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates structural and semantic claim rules independent of `now` and `aud`.
pub(crate) fn validate_claims_structure(
    claims: &TokenClaims,
    max_grant_minutes: u32,
) -> Result<(OffsetDateTime, OffsetDateTime), TokenError> {
    if !matches!(claims.version, SUPPORTED_VERSION | T3_SSH_VERSION) {
        return Err(TokenError::UnsupportedVersion(claims.version));
    }
    if (claims.version == T3_SSH_VERSION) != claims.request_id.is_some() {
        return Err(TokenError::InvalidClaim(
            "request_id requires a T3 SSH v2 token",
        ));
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
    validate_grant_scope(claims)?;

    let iat = parse_utc_rfc3339(&claims.iat, "iat")?;
    let exp = parse_utc_rfc3339(&claims.exp, "exp")?;
    if let Some(id) = &claims.request_id {
        if !matches!(claims.kind, TokenKind::Ssh | TokenKind::SshExtend)
            || !is_valid_thread_id(id)
            || claims.thread_id.is_none()
            || claims.key.is_none()
            || claims.grant_scope.unwrap_or_default() != GrantScope::Thread
        {
            return Err(TokenError::InvalidClaim("invalid T3 SSH request binding"));
        }
        if iat.nanosecond() != 0
            || exp.nanosecond() != 0
            || exp <= iat
            || exp - iat > Duration::seconds(TOKEN_LIFETIME_SECONDS)
        {
            return Err(TokenError::InvalidExpiry);
        }
    } else if exp - iat != Duration::seconds(TOKEN_LIFETIME_SECONDS) {
        return Err(TokenError::InvalidExpiry);
    }

    let has_aws_claims =
        claims.aws_account_id.is_some() || claims.aws_role.is_some() || claims.aws_region.is_some();

    match claims.kind {
        TokenKind::Ssh | TokenKind::SshExtend | TokenKind::SshAmend => {
            if !is_valid_key_id_segment(&claims.pod) {
                return Err(TokenError::InvalidClaim(
                    "ssh token pod must match key ID segment grammar",
                ));
            }
            if !is_valid_key_id_segment(&claims.session) {
                return Err(TokenError::InvalidClaim(
                    "ssh token session must match key ID segment grammar",
                ));
            }
            if claims.tenant.is_some()
                || claims.secret.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
                || has_aws_claims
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
                if !is_valid_key_id_segment(node) {
                    return Err(TokenError::InvalidClaim(
                        "each node name must match key ID segment grammar",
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
                || has_aws_claims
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
            if claims.minutes == 0 {
                return Err(TokenError::InvalidClaim("minutes must be at least 1"));
            }
            let expires_at = iat
                .checked_add(Duration::minutes(i64::from(claims.minutes)))
                .ok_or(TokenError::InvalidClaim(
                    "minutes overflows grant expiry timestamp",
                ))?;
            if format_utc_rfc3339(expires_at).is_err() {
                return Err(TokenError::InvalidClaim(
                    "minutes overflows RFC 3339 grant expiry timestamp",
                ));
            }
        }
        TokenKind::CloudwardenSecret => {
            if claims.nodes.is_some()
                || claims.tenant.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
                || has_aws_claims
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
            if claims.nodes.is_some()
                || claims.tenant.is_some()
                || claims.secret.is_some()
                || has_aws_claims
            {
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
        TokenKind::AwsSsoRead => {
            if claims.nodes.is_some()
                || claims.tenant.is_some()
                || claims.secret.is_some()
                || claims.account.is_some()
                || claims.scope.is_some()
            {
                return Err(TokenError::InvalidClaim(
                    "unexpected target claim present on aws-sso-read token",
                ));
            }
            let account_id = claims
                .aws_account_id
                .as_deref()
                .ok_or(TokenError::InvalidClaim(
                    "aws-sso-read token requires aws_account_id",
                ))?;
            if !is_valid_aws_account_id(account_id) {
                return Err(TokenError::InvalidClaim(
                    "aws_account_id must be exactly 12 ASCII digits",
                ));
            }
            let role = claims.aws_role.as_deref().ok_or(TokenError::InvalidClaim(
                "aws-sso-read token requires aws_role",
            ))?;
            if !is_valid_aws_role(role) {
                return Err(TokenError::InvalidClaim(
                    "aws_role must be 1..=64 characters matching [A-Za-z0-9_+=,.@-]",
                ));
            }
            if let Some(ref region) = claims.aws_region {
                if !is_valid_aws_region(region) {
                    return Err(TokenError::InvalidClaim(
                        "aws_region must match ^[a-z]{2}-[a-z0-9-]+-[0-9]$",
                    ));
                }
            }
            let aws_max_minutes = max_grant_minutes.min(DEFAULT_MAX_GRANT_MINUTES);
            if claims.minutes == 0 || claims.minutes > aws_max_minutes {
                return Err(TokenError::InvalidClaim(
                    "minutes must be between 1 and 60 for aws-sso-read",
                ));
            }
        }
    }

    Ok((iat, exp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_validators_enforce_charset_and_length() {
        assert!(is_valid_key_id_segment("agent-0123456789"));
        assert!(is_valid_key_id_segment("thr:a.b_c-1"));
        assert!(is_valid_key_id_segment(&"a".repeat(MAX_KEY_ID_VALUE_LEN)));

        // Disallowed characters in segments.
        for bad in [
            "",
            "a/b",
            "user@host",
            "a+b",
            "a,b",
            "a=b",
            "a b",
            "a\nb",
            "lead ",
            " trail",
        ] {
            assert!(
                !is_valid_key_id_segment(bad),
                "segment should be rejected: {bad:?}"
            );
            assert!(
                !is_valid_thread_id(bad),
                "thread_id should be rejected: {bad:?}"
            );
        }

        // Over-length (> 128 bytes) rejected.
        let too_long = "x".repeat(MAX_KEY_ID_VALUE_LEN + 1);
        assert!(!is_valid_key_id_segment(&too_long));
        assert!(!is_valid_key_id_value(&too_long));
        assert!(!is_valid_thread_id(&too_long));

        // Raw key ID field value allows '+' for node lists, still rejects '/' and '@'.
        assert!(is_valid_key_id_value("node-a+node-b"));
        assert!(is_valid_key_id_value(&"n".repeat(MAX_KEY_ID_VALUE_LEN)));
        assert!(!is_valid_key_id_value("node/a"));
        assert!(!is_valid_key_id_value("node@a"));
    }
}
