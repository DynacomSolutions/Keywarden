//! Verification of SSH owner decisions attested by the trusted agent-resource broker.

use crate::{
    is_valid_thread_id, parse_utc_rfc3339, TokenClaims, TokenError, TokenKind,
    DEFAULT_MAX_GRANT_MINUTES, TOKEN_LIFETIME_SECONDS,
};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

const EVIDENCE_DOMAIN: &[u8] = b"keywarden:t3-ssh-decision:v1\0";
const SCOPE_DOMAIN: &[u8] = b"keywarden:t3-ssh-scope:v1\0";
const NONCE_DOMAIN: &[u8] = b"keywarden:t3-ssh-nonce:v1\0";

/// Maximum encoded evidence size on the issuer input.
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;

/// Encoded Ed25519 evidence from agent-resource.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedT3SshEvidence {
    payload: String,
    signature: String,
}

/// The selected option on the original owner prompt.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum T3SshDecision {
    Allow,
    Deny,
}

/// Authenticated fields from the signed T3 SSH decision.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct T3SshEvidence {
    pub aud: String,
    pub decision_id: String,
    pub command_id: String,
    pub decision: T3SshDecision,
    pub approver: String,
    pub pod: String,
    pub session: String,
    pub thread_id: String,
    pub request_id: String,
    pub kind: TokenKind,
    pub nodes: Vec<String>,
    pub minutes: u32,
    pub key_fp: String,
    pub decided_at: String,
    pub expires_at: String,
}

fn invalid(reason: &'static str) -> TokenError {
    TokenError::InvalidPayload(reason.to_owned())
}

fn owner_command_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// Loads a pinned 32-byte Ed25519 evidence public key from hex.
pub fn parse_evidence_key(value: &str) -> Result<VerifyingKey, TokenError> {
    let mut key = [0; 32];
    hex::decode_to_slice(value.trim(), &mut key)
        .map_err(|_| invalid("invalid evidence public key"))?;
    VerifyingKey::from_bytes(&key).map_err(|_| invalid("invalid evidence public key"))
}

/// Verifies the source, worker scope and time of an original T3 decision.
pub fn verify_evidence(
    evidence_key: &VerifyingKey,
    envelope: &SignedT3SshEvidence,
    aud: &str,
    now: OffsetDateTime,
) -> Result<(T3SshEvidence, OffsetDateTime, OffsetDateTime), TokenError> {
    if envelope.payload.len() + envelope.signature.len() > MAX_EVIDENCE_BYTES {
        return Err(invalid("agent-resource evidence exceeds size limit"));
    }
    let payload = URL_SAFE_NO_PAD
        .decode(&envelope.payload)
        .map_err(|_| invalid("invalid agent-resource evidence encoding"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .ok_or_else(|| invalid("invalid agent-resource evidence signature"))?;
    evidence_key
        .verify_strict(&[EVIDENCE_DOMAIN, &payload].concat(), &signature)
        .map_err(|_| invalid("invalid agent-resource evidence signature"))?;

    let evidence: T3SshEvidence = serde_json::from_slice(&payload)
        .map_err(|_| invalid("invalid agent-resource decision fields"))?;
    if evidence.aud != aud {
        return Err(invalid("agent-resource decision audience mismatch"));
    }
    if !owner_command_id(&evidence.command_id) {
        return Err(invalid("decision does not come from the T3 owner client"));
    }
    if evidence.decision_id.is_empty()
        || !evidence.decision_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid("invalid original T3 decision ID"));
    }
    if !is_valid_thread_id(&evidence.thread_id)
        || !is_valid_thread_id(&evidence.request_id)
        || [&evidence.pod, &evidence.session, &evidence.approver]
            .into_iter()
            .any(|s| s.is_empty() || s.trim() != s)
        || !matches!(evidence.kind, TokenKind::Ssh | TokenKind::SshExtend)
        || evidence.nodes.is_empty()
        || evidence.nodes.iter().any(|n| n.is_empty() || n.trim() != n)
        || evidence
            .nodes
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != evidence.nodes.len()
        || !(1..=DEFAULT_MAX_GRANT_MINUTES).contains(&evidence.minutes)
    {
        return Err(invalid("invalid T3 decision scope"));
    }
    if !evidence
        .key_fp
        .strip_prefix("SHA256:")
        .and_then(|value| STANDARD_NO_PAD.decode(value).ok())
        .is_some_and(|bytes| bytes.len() == 32)
    {
        return Err(invalid("invalid SSH key fingerprint"));
    }
    let iat = parse_utc_rfc3339(&evidence.decided_at, "decided_at")?;
    let exp = parse_utc_rfc3339(&evidence.expires_at, "expires_at")?;
    if iat.nanosecond() != 0
        || exp.nanosecond() != 0
        || iat > now
        || exp <= now
        || exp - iat > Duration::seconds(TOKEN_LIFETIME_SECONDS)
    {
        return Err(invalid("invalid or stale T3 decision window"));
    }

    Ok((evidence, iat, exp))
}

/// Derives the single-use nonce from the globally unique original T3 decision ID.
pub fn decision_nonce(decision_id: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(
        [NONCE_DOMAIN, decision_id.as_bytes()].concat(),
    ))
}

/// Derives the database key used to serialise redemption and denial for the signed scope.
pub fn approval_request_scope(claims: &TokenClaims) -> Option<String> {
    Some(request_scope(
        [
            &claims.aud,
            &claims.pod,
            &claims.session,
            claims.thread_id.as_deref()?,
            claims.request_id.as_deref()?,
            claims.kind.as_str(),
            claims.key.as_deref()?,
        ],
        claims.nodes.as_deref()?,
        claims.minutes,
    ))
}

impl T3SshEvidence {
    /// Returns the database key for this decision's exact request scope.
    #[must_use]
    pub fn request_scope(&self) -> String {
        request_scope(
            [
                &self.aud,
                &self.pod,
                &self.session,
                &self.thread_id,
                &self.request_id,
                self.kind.as_str(),
                &self.key_fp,
            ],
            &self.nodes,
            self.minutes,
        )
    }
}

fn request_scope(fields: [&str; 7], nodes: &[String], minutes: u32) -> String {
    let mut hash = Sha256::new();
    hash.update(SCOPE_DOMAIN);
    hash.update(minutes.to_be_bytes());
    let mut nodes: Vec<&str> = nodes.iter().map(String::as_str).collect();
    nodes.sort_unstable();
    for field in fields.into_iter().chain(nodes) {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hash.finalize())
}
