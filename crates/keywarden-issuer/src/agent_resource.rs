//! Verification of SSH owner decisions attested by the trusted agent-resource broker.

use std::path::Path;

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use keywarden_token::{parse_utc_rfc3339, TokenKind, TOKEN_LIFETIME_SECONDS};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::issuer::{issue_with_window, IssueWindow};
use crate::{IssueRequest, IssuedToken, IssuerError, SigningKeyBackend};

const EVIDENCE_DOMAIN: &[u8] = b"keywarden:t3-ssh-decision:v1\0";
const NONCE_DOMAIN: &[u8] = b"keywarden:t3-ssh-nonce:v1\0";

/// Maximum encoded evidence size on the issuer input.
pub const MAX_EVIDENCE_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    aud: String,
    decision_id: String,
    command_id: String,
    decision: Decision,
    approver: String,
    pod: String,
    session: String,
    thread_id: String,
    request_id: String,
    kind: TokenKind,
    nodes: Vec<String>,
    minutes: u32,
    key_fp: String,
    decided_at: String,
    expires_at: String,
}

fn invalid(reason: &'static str) -> IssuerError {
    IssuerError::InvalidInput(reason.to_owned())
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

/// Mints an ordinary signed approval from a verified agent-resource envelope.
///
/// Only the operator-configured evidence key can attest to an original T3 owner decision.
/// The original decision ID fixes the nonce across retries and issuer replicas.
pub fn issue_t3_ssh(
    backend: &dyn SigningKeyBackend,
    evidence_key: &VerifyingKey,
    envelope: &[u8],
    aud: &str,
    now: OffsetDateTime,
    audit_path: Option<&Path>,
) -> Result<IssuedToken, IssuerError> {
    if envelope.len() > MAX_EVIDENCE_BYTES {
        return Err(invalid("agent-resource evidence exceeds size limit"));
    }
    let envelope: Envelope = serde_json::from_slice(envelope)
        .map_err(|_| invalid("invalid agent-resource evidence envelope"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(envelope.payload)
        .map_err(|_| invalid("invalid agent-resource evidence encoding"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(envelope.signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .ok_or_else(|| invalid("invalid agent-resource evidence signature"))?;
    evidence_key
        .verify_strict(&[EVIDENCE_DOMAIN, &payload].concat(), &signature)
        .map_err(|_| invalid("invalid agent-resource evidence signature"))?;

    let evidence: Evidence = serde_json::from_slice(&payload)
        .map_err(|_| invalid("invalid agent-resource decision fields"))?;
    if evidence.aud != aud {
        return Err(invalid("agent-resource decision audience mismatch"));
    }
    if !owner_command_id(&evidence.command_id) {
        return Err(invalid("decision does not come from the T3 owner client"));
    }
    if evidence.decision != Decision::Allow {
        return Err(invalid("T3 owner denied the SSH request"));
    }
    if evidence.decision_id.is_empty()
        || !evidence.decision_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(invalid("invalid original T3 decision ID"));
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

    let mut req = IssueRequest::new(
        evidence.aud,
        evidence.approver,
        evidence.pod,
        evidence.session,
        evidence.kind,
        evidence.minutes,
    );
    req.nodes = Some(evidence.nodes);
    req.key_fp = Some(evidence.key_fp);
    req.thread_id = Some(evidence.thread_id);
    let jti = URL_SAFE_NO_PAD.encode(Sha256::digest(
        [NONCE_DOMAIN, evidence.decision_id.as_bytes()].concat(),
    ));
    let window = IssueWindow {
        iat,
        exp,
        jti,
        request_id: Some(evidence.request_id),
    };
    issue_with_window(backend, &req, audit_path, now, window)
}
