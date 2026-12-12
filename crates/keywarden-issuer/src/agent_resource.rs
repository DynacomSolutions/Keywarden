//! Issuance from verified agent-resource SSH owner decisions.

use std::path::Path;

use ed25519_dalek::VerifyingKey;
use keywarden_token::t3_ssh::{
    decision_nonce, verify_evidence, SignedT3SshEvidence, T3SshDecision,
};
use time::OffsetDateTime;

use crate::issuer::{issue_with_window, IssueWindow};
use crate::{IssueRequest, IssuedToken, IssuerError, SigningKeyBackend};

pub use keywarden_token::t3_ssh::MAX_EVIDENCE_BYTES;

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
        return Err(IssuerError::InvalidInput(
            "agent-resource evidence exceeds size limit".into(),
        ));
    }
    let envelope: SignedT3SshEvidence = serde_json::from_slice(envelope).map_err(|_| {
        IssuerError::InvalidInput("invalid agent-resource evidence envelope".into())
    })?;
    let (evidence, iat, exp) = verify_evidence(evidence_key, &envelope, aud, now)?;
    if evidence.decision != T3SshDecision::Allow {
        return Err(IssuerError::InvalidInput(
            "T3 owner denied the SSH request".into(),
        ));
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
    let window = IssueWindow {
        iat,
        exp,
        jti: decision_nonce(&evidence.decision_id),
        request_id: Some(evidence.request_id),
    };
    issue_with_window(backend, &req, audit_path, now, window)
}
