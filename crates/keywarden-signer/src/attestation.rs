//! Node-signed attestation signing and offline verification (PASETO v4.public).

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, SIGNATURE_LENGTH};
use keywarden_token::{parse_utc_rfc3339, TokenFooter, PASETO_V4_PUBLIC_HEADER};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::error::SignerError;

pub const DEFAULT_ATTESTATION_MAX_AGE_SECONDS: i64 = 120;
pub const DEFAULT_ATTESTATION_SKEW_SECONDS: i64 = 30;

/// Payload signed by the `node` role every minute to prove host readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAttestation {
    pub node: String,
    pub ca_fingerprint: String,
    pub timestamp: String,
    pub sshd_config_ok: bool,
    pub revoked_keys_readable: bool,
    pub loopback_test_ok: bool,
}

/// Verified node attestation along with its parsed UTC timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub payload: NodeAttestation,
    pub timestamp: OffsetDateTime,
}

/// Map of trusted per-node Ed25519 verifying keys indexed by node name.
#[derive(Debug, Default, Clone)]
pub struct NodeKeyRing {
    keys: BTreeMap<String, VerifyingKey>,
}

impl NodeKeyRing {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_bytes(
        &mut self,
        node: impl Into<String>,
        bytes: [u8; 32],
    ) -> Result<(), SignerError> {
        let node = node.into();
        if node.is_empty() || node.trim() != node {
            return Err(SignerError::Config("empty node name".into()));
        }
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| SignerError::Config(format!("invalid key for '{node}'")))?;
        self.keys.insert(node, key);
        Ok(())
    }

    pub fn insert_encoded(
        &mut self,
        node: impl Into<String>,
        enc: &str,
    ) -> Result<(), SignerError> {
        let raw = if enc.len() == 64 && enc.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(enc).map_err(|_| SignerError::Config("bad node key hex".into()))?
        } else {
            URL_SAFE_NO_PAD
                .decode(enc)
                .map_err(|_| SignerError::Config("bad node key base64url".into()))?
        };
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| SignerError::Config("node key must be 32 bytes".into()))?;
        self.insert_bytes(node, arr)
    }

    #[must_use]
    pub fn get(&self, node: &str) -> Option<&VerifyingKey> {
        self.keys.get(node)
    }
}

fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>());
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for p in pieces {
        out.extend_from_slice(&(p.len() as u64).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn att_err(node: &str, reason: impl Into<String>) -> SignerError {
    SignerError::Attestation {
        node: node.to_owned(),
        reason: reason.into(),
    }
}

/// Signs a [`NodeAttestation`] into a PASETO v4.public token with footer `{"kid":"<node>"}`.
pub fn sign_attestation(sk: &SigningKey, att: &NodeAttestation) -> Result<String, SignerError> {
    if att.node.is_empty() || att.node.trim() != att.node {
        return Err(SignerError::InvalidRequest("empty attestation node".into()));
    }
    let _ = parse_utc_rfc3339(&att.timestamp, "timestamp")?;
    let payload =
        serde_json::to_vec(att).map_err(|e| SignerError::InvalidRequest(e.to_string()))?;
    let footer = serde_json::to_vec(&TokenFooter {
        kid: att.node.clone(),
    })
    .map_err(|e| SignerError::InvalidRequest(e.to_string()))?;
    let sig = sk.sign(&pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        &payload,
        &footer,
        b"",
    ]));
    let mut body = Vec::with_capacity(payload.len() + SIGNATURE_LENGTH);
    body.extend_from_slice(&payload);
    body.extend_from_slice(&sig.to_bytes());
    Ok(format!(
        "{PASETO_V4_PUBLIC_HEADER}{}.{}",
        URL_SAFE_NO_PAD.encode(body),
        URL_SAFE_NO_PAD.encode(footer)
    ))
}

/// Verifies a node-signed PASETO v4.public attestation.
pub fn verify_attestation(
    token: &str,
    node_keys: &NodeKeyRing,
    expected_ca: &str,
    now: OffsetDateTime,
    max_age_secs: i64,
    skew_secs: i64,
) -> Result<VerifiedAttestation, SignerError> {
    let rest = token
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .ok_or_else(|| att_err("unknown", "must use v4.public."))?;
    let (b_str, f_str) = rest
        .split_once('.')
        .filter(|(b, f)| !b.is_empty() && !f.is_empty() && !f.contains('.'))
        .ok_or_else(|| att_err("unknown", "malformed v4.public segments"))?;
    let raw_body = URL_SAFE_NO_PAD
        .decode(b_str)
        .map_err(|_| att_err("unknown", "bad payload b64"))?;
    if raw_body.len() < SIGNATURE_LENGTH {
        return Err(att_err("unknown", "payload shorter than signature"));
    }
    let f_bytes = URL_SAFE_NO_PAD
        .decode(f_str)
        .map_err(|_| att_err("unknown", "bad footer b64"))?;
    let footer =
        TokenFooter::parse_json(&f_bytes).map_err(|e| att_err("unknown", format!("{e}")))?;
    let vk = node_keys
        .get(&footer.kid)
        .ok_or_else(|| att_err(&footer.kid, "untrusted node key"))?;
    let (p_bytes, s_bytes) = raw_body.split_at(raw_body.len() - SIGNATURE_LENGTH);
    let sig: [u8; SIGNATURE_LENGTH] = s_bytes
        .try_into()
        .map_err(|_| att_err(&footer.kid, "bad sig"))?;
    let m2 = pae(&[PASETO_V4_PUBLIC_HEADER.as_bytes(), p_bytes, &f_bytes, b""]);
    vk.verify_strict(&m2, &Signature::from_bytes(&sig))
        .map_err(|_| att_err(&footer.kid, "invalid signature"))?;
    let p: NodeAttestation =
        serde_json::from_slice(p_bytes).map_err(|e| att_err(&footer.kid, format!("{e}")))?;
    if p.node != footer.kid {
        return Err(att_err(&p.node, "node does not match footer kid"));
    }
    let ts = parse_utc_rfc3339(&p.timestamp, "timestamp")
        .map_err(|_| att_err(&p.node, "bad timestamp"))?;
    if ts > now + Duration::seconds(skew_secs) {
        return Err(att_err(&p.node, "timestamp in future"));
    }
    if now > ts + Duration::seconds(max_age_secs) {
        return Err(att_err(&p.node, "attestation expired"));
    }
    if p.ca_fingerprint != expected_ca {
        return Err(att_err(&p.node, "CA fingerprint mismatch"));
    }
    if !p.sshd_config_ok || !p.revoked_keys_readable || !p.loopback_test_ok {
        return Err(att_err(&p.node, "readiness check is false"));
    }
    Ok(VerifiedAttestation {
        payload: p,
        timestamp: ts,
    })
}
