//! Core token minting, offline verification, and cancel-record helpers.

use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keywarden_token::{
    format_utc_rfc3339, verify_token, GrantScope, GwsScope, TokenClaims, TokenKind, TrustedKeyRing,
    VerifiedToken, VerifyOptions, DEFAULT_MAX_GRANT_MINUTES, MIN_JTI_LEN, SUPPORTED_VERSION,
    T3_SSH_VERSION, TOKEN_LIFETIME_SECONDS,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::audit::{append_next_event, AuditEvent};
use crate::backend::{fill_random, SigningKeyBackend};
use crate::error::IssuerError;

/// Entropy size in bytes for generated `jti` values (144 bits -> 24 base64url chars).
const JTI_RANDOM_BYTES: usize = 18;

/// Required prefix for the `aud` claim.
const AUD_PREFIX: &str = "keywarden:";

/// Parameters for minting a new signed approval token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    /// Deployment audience (`keywarden:<deployment>`).
    pub aud: String,
    /// Owner who approved the grant.
    pub approver: String,
    /// Unique agent pod ID.
    pub pod: String,
    /// Agent session ID.
    pub session: String,
    /// Access kind (`ssh`, `ssh-extend`, `ssh-amend`, `db-read`, `cloudwarden-secret`, `gws-token`, `aws-sso-read`).
    pub kind: TokenKind,
    /// Approved nodes (required for SSH kinds only).
    pub nodes: Option<Vec<String>>,
    /// Requested grant duration in minutes (`0` for `ssh-amend`).
    pub minutes: u32,
    /// Optional SHA-256 fingerprint of the agent public key.
    pub key_fp: Option<String>,
    /// Target database tenant (required for `db-read` only).
    pub tenant: Option<String>,
    /// Target secret reference (required for `cloudwarden-secret` only).
    pub secret: Option<String>,
    /// Target Google Workspace account (required for `gws-token` only).
    pub account: Option<String>,
    /// Target Google Workspace scope (required for `gws-token` only).
    pub scope: Option<GwsScope>,
    /// Target 12-digit AWS account ID (required for `aws-sso-read` only).
    pub aws_account_id: Option<String>,
    /// Target AWS SSO role or permission-set name (required for `aws-sso-read` only).
    pub aws_role: Option<String>,
    /// Optional target AWS region (allowed for `aws-sso-read` only).
    pub aws_region: Option<String>,
    /// Optional grant scope controlling thread reuse (defaults to `thread`).
    pub grant_scope: Option<GrantScope>,
    /// Optional owning thread ID (required for `thread_and_children` and `thread_to_thread`).
    pub thread_id: Option<String>,
    /// Optional explicit target thread IDs (required for `thread_to_thread` only).
    pub target_threads: Option<Vec<String>>,
    /// Optional explicit timestamp (defaults to current UTC time truncated to whole seconds).
    pub now: Option<OffsetDateTime>,
    /// Maximum single-grant duration in minutes (defaults to 60).
    pub max_grant_minutes: u32,
}

impl IssueRequest {
    /// Creates an [`IssueRequest`] with the default maximum grant duration.
    #[must_use]
    pub fn new(
        aud: String,
        approver: String,
        pod: String,
        session: String,
        kind: TokenKind,
        minutes: u32,
    ) -> Self {
        Self {
            aud,
            approver,
            pod,
            session,
            kind,
            nodes: None,
            minutes,
            key_fp: None,
            tenant: None,
            secret: None,
            account: None,
            scope: None,
            aws_account_id: None,
            aws_role: None,
            aws_region: None,
            grant_scope: None,
            thread_id: None,
            target_threads: None,
            now: None,
            max_grant_minutes: DEFAULT_MAX_GRANT_MINUTES,
        }
    }
}

/// Result of minting and self-verifying an approval token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// Signed PASETO v4.public token string.
    pub token: String,
    /// Verified claims carried inside the token.
    pub claims: TokenClaims,
    /// Structured audit event for this issuance.
    pub audit: AuditEvent,
}

/// JSON record ready for insertion into the `approval_cancel` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRecord {
    /// Token nonce (`jti`) to cancel.
    pub jti: String,
    /// RFC 3339 UTC timestamp when the cancel record was created.
    pub cancelled_at: String,
    /// Human-readable reason for the cancellation.
    pub reason: String,
}

/// Generates a cryptographically random URL-safe `jti` with at least 128 bits
/// of entropy (24 base64url characters = 144 bits).
pub fn generate_jti() -> Result<String, IssuerError> {
    let mut raw = [0u8; JTI_RANDOM_BYTES];
    fill_random(&mut raw)?;
    let jti = URL_SAFE_NO_PAD.encode(raw);
    debug_assert!(jti.len() >= MIN_JTI_LEN);
    Ok(jti)
}

/// Extracts the deployment ID from an `aud` value (`keywarden:<deployment>`).
pub fn parse_deployment_id(aud: &str) -> Result<&str, IssuerError> {
    let deployment_id = aud.strip_prefix(AUD_PREFIX).ok_or_else(|| {
        IssuerError::InvalidInput("aud must have format keywarden:<deployment>".to_owned())
    })?;
    if deployment_id.is_empty() || deployment_id.trim() != deployment_id {
        return Err(IssuerError::InvalidInput(
            "aud deployment ID must be non-empty and trimmed".to_owned(),
        ));
    }
    Ok(deployment_id)
}

/// Mints a signed approval token, self-verifies it with `keywarden-token`,
/// and records a monotonic audit event.
pub fn issue_token(
    backend: &dyn SigningKeyBackend,
    req: &IssueRequest,
    audit_path: Option<&Path>,
) -> Result<IssuedToken, IssuerError> {
    let now = truncate_to_seconds(req.now.unwrap_or_else(OffsetDateTime::now_utc));
    let window = IssueWindow {
        iat: now,
        exp: now + Duration::seconds(TOKEN_LIFETIME_SECONDS),
        jti: generate_jti()?,
        request_id: None,
    };
    issue_with_window(backend, req, audit_path, now, window)
}

pub(crate) struct IssueWindow {
    pub iat: OffsetDateTime,
    pub exp: OffsetDateTime,
    pub jti: String,
    pub request_id: Option<String>,
}

pub(crate) fn issue_with_window(
    backend: &dyn SigningKeyBackend,
    req: &IssueRequest,
    audit_path: Option<&Path>,
    now: OffsetDateTime,
    window: IssueWindow,
) -> Result<IssuedToken, IssuerError> {
    let deployment_id = parse_deployment_id(&req.aud)?;
    let claims = TokenClaims {
        iss: backend.iss().to_owned(),
        aud: req.aud.clone(),
        kind: req.kind,
        pod: req.pod.clone(),
        session: req.session.clone(),
        nodes: req.nodes.clone(),
        minutes: req.minutes,
        jti: window.jti,
        iat: format_utc_rfc3339(window.iat)?,
        exp: format_utc_rfc3339(window.exp)?,
        approver: req.approver.clone(),
        version: if window.request_id.is_some() {
            T3_SSH_VERSION
        } else {
            SUPPORTED_VERSION
        },
        key: req.key_fp.clone(),
        tenant: req.tenant.clone(),
        secret: req.secret.clone(),
        account: req.account.clone(),
        scope: req.scope,
        aws_account_id: req.aws_account_id.clone(),
        aws_role: req.aws_role.clone(),
        aws_region: req.aws_region.clone(),
        grant_scope: req.grant_scope,
        thread_id: req.thread_id.clone(),
        target_threads: req.target_threads.clone(),
        request_id: window.request_id,
    };

    let token = backend.sign_claims(&claims, req.max_grant_minutes)?;

    let mut ring = TrustedKeyRing::new();
    ring.insert(backend.trusted_key())?;
    let mut verify_opts = VerifyOptions::new(deployment_id, now);
    verify_opts.max_grant_minutes = req.max_grant_minutes;
    verify_opts.expected_key_fingerprint = req.key_fp.clone();

    let verified =
        verify_token(&token, &ring, &verify_opts).map_err(IssuerError::SelfVerifyFailed)?;

    let audit_timestamp = format_utc_rfc3339(truncate_to_seconds(now))?;
    let build_audit = |counter: u64| AuditEvent {
        timestamp: audit_timestamp,
        counter,
        kid: verified.kid,
        iss: verified.claims.iss.clone(),
        jti: verified.claims.jti.clone(),
        kind: verified.claims.kind,
        pod: verified.claims.pod.clone(),
        session: verified.claims.session.clone(),
        approver: verified.claims.approver.clone(),
        aud: verified.claims.aud.clone(),
    };

    let audit = match audit_path {
        Some(path) => append_next_event(path, build_audit)?,
        None => build_audit(1),
    };

    Ok(IssuedToken {
        token,
        claims: verified.claims,
        audit,
    })
}

/// Verifies a PASETO v4.public token offline against a [`TrustedKeyRing`].
pub fn verify_with_keyring(
    token: &str,
    keyring: &TrustedKeyRing,
    aud: &str,
    now: OffsetDateTime,
) -> Result<VerifiedToken, IssuerError> {
    let deployment_id = parse_deployment_id(aud)?;
    let opts = VerifyOptions::new(deployment_id, now);
    let verified = verify_token(token, keyring, &opts)?;
    Ok(verified)
}

/// Builds a validated cancel record for the `approval_cancel` table.
pub fn build_cancel_record(
    jti: &str,
    reason: &str,
    now: OffsetDateTime,
) -> Result<CancelRecord, IssuerError> {
    if jti.len() < MIN_JTI_LEN {
        return Err(IssuerError::InvalidInput(format!(
            "jti must be at least {MIN_JTI_LEN} characters"
        )));
    }
    if !jti
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IssuerError::InvalidInput(
            "jti must contain only URL-safe ASCII characters".to_owned(),
        ));
    }
    if reason.is_empty() || reason.trim() != reason {
        return Err(IssuerError::InvalidInput(
            "reason must be non-empty and trimmed".to_owned(),
        ));
    }

    let ts = format_utc_rfc3339(truncate_to_seconds(now))?;
    Ok(CancelRecord {
        jti: jti.to_owned(),
        cancelled_at: ts,
        reason: reason.to_owned(),
    })
}

fn truncate_to_seconds(dt: OffsetDateTime) -> OffsetDateTime {
    let utc = dt.to_offset(UtcOffset::UTC);
    utc.replace_nanosecond(0).unwrap_or(utc)
}
