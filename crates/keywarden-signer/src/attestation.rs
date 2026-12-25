//! Node-signed attestation signing and offline verification (PASETO v4.public).

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, SIGNATURE_LENGTH};
use keywarden_token::{parse_utc_rfc3339, TokenFooter, PASETO_V4_PUBLIC_HEADER};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

use crate::error::{ensure, SignerError};

pub const DEFAULT_ATTESTATION_MAX_AGE_SECONDS: i64 = 120;
pub const DEFAULT_ATTESTATION_SKEW_SECONDS: i64 = 30;
pub const PEER_RELAY_IMPLICIT_ASSERTION: &[u8] = b"keywarden-peer-relay-v1";
pub const DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS: i64 = 120;
pub const DEFAULT_PEER_REQUEST_SKEW_SECONDS: i64 = 30;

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
    let ie = |e: serde_json::Error| SignerError::InvalidRequest(e.to_string());
    let payload = serde_json::to_vec(att).map_err(ie)?;
    let footer = serde_json::to_vec(&TokenFooter {
        kid: att.node.clone(),
    })
    .map_err(ie)?;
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
    let u = |r: &str| att_err("unknown", r);
    let rest = token
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .ok_or_else(|| u("must use v4.public."))?;
    let (b_str, f_str) = rest
        .split_once('.')
        .filter(|(b, f)| !b.is_empty() && !f.is_empty() && !f.contains('.'))
        .ok_or_else(|| u("malformed v4.public segments"))?;
    let raw_body = URL_SAFE_NO_PAD
        .decode(b_str)
        .map_err(|_| u("bad payload b64"))?;
    if raw_body.len() < SIGNATURE_LENGTH {
        return Err(u("payload shorter than signature"));
    }
    let f_bytes = URL_SAFE_NO_PAD
        .decode(f_str)
        .map_err(|_| u("bad footer b64"))?;
    let footer =
        TokenFooter::parse_json(&f_bytes).map_err(|e| att_err("unknown", e.to_string()))?;
    let k = |r: &str| att_err(&footer.kid, r);
    let vk = node_keys
        .get(&footer.kid)
        .ok_or_else(|| k("untrusted node key"))?;
    let (p_bytes, s_bytes) = raw_body.split_at(raw_body.len() - SIGNATURE_LENGTH);
    let sig: [u8; SIGNATURE_LENGTH] = s_bytes.try_into().map_err(|_| k("bad sig"))?;
    let m2 = pae(&[PASETO_V4_PUBLIC_HEADER.as_bytes(), p_bytes, &f_bytes, b""]);
    vk.verify_strict(&m2, &Signature::from_bytes(&sig))
        .map_err(|_| k("invalid signature"))?;
    let p: NodeAttestation =
        serde_json::from_slice(p_bytes).map_err(|e| att_err(&footer.kid, e.to_string()))?;
    let pe = |r: &str| att_err(&p.node, r);
    ensure(p.node == footer.kid, pe("node != footer kid"))?;
    let ts = parse_utc_rfc3339(&p.timestamp, "timestamp").map_err(|_| pe("bad timestamp"))?;
    let (skew, age) = (
        Duration::seconds(skew_secs),
        Duration::seconds(max_age_secs),
    );
    ensure(ts <= now + skew, pe("timestamp in future"))?;
    ensure(now <= ts + age, pe("attestation expired"))?;
    ensure(p.ca_fingerprint == expected_ca, pe("CA mismatch"))?;
    let ok = p.sshd_config_ok && p.revoked_keys_readable && p.loopback_test_ok;
    ensure(ok, pe("readiness check is false"))?;
    Ok(VerifiedAttestation {
        payload: p,
        timestamp: ts,
    })
}

/// Reason a peer-relay request failed Ed25519 authentication.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeerAuthError {
    /// Malformed envelope, missing segments, invalid JSON, or invalid timestamp/nonce.
    #[error("invalid peer request ({node}): {reason}")]
    BadFormat { node: String, reason: String },
    /// Signature verification failed or token was not signed by the claimed node key.
    #[error("invalid peer signature ({node}): {reason}")]
    InvalidSignature { node: String, reason: String },
    /// Request timestamp is outside the accepted freshness window.
    #[error("expired peer request ({node}): {reason}")]
    Expired { node: String, reason: String },
    /// Signed envelope `op` did not match the endpoint's expected operation.
    #[error("peer op mismatch ({node}): {reason}")]
    OpMismatch { node: String, reason: String },
    /// Claimed node key is not present in `node-keys.json`.
    #[error("untrusted node '{node}'")]
    UntrustedNode { node: String },
    /// Claimed `node` inside the payload or footer did not match the authenticated node.
    #[error("node mismatch ({node}): {reason}")]
    NodeMismatch { node: String, reason: String },
}

impl PeerAuthError {
    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BadFormat { .. } => "invalid_peer_request",
            Self::InvalidSignature { .. } => "invalid_signature",
            Self::Expired { .. } => "expired_request",
            Self::OpMismatch { .. } => "op_mismatch",
            Self::UntrustedNode { .. } => "untrusted_node",
            Self::NodeMismatch { .. } => "node_mismatch",
        }
    }

    /// Returns the HTTP status code (`401` for auth/sig/freshness, `403` for untrusted/mismatched node).
    #[must_use]
    pub const fn http_status(&self) -> &'static str {
        match self {
            Self::UntrustedNode { .. } | Self::NodeMismatch { .. } => "403 Forbidden",
            Self::BadFormat { .. }
            | Self::InvalidSignature { .. }
            | Self::Expired { .. }
            | Self::OpMismatch { .. } => "401 Unauthorized",
        }
    }
}

/// Ed25519-signed envelope carried by remote `keywarden-node` peer-relay requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelayEnvelope<T> {
    pub node: String,
    pub timestamp: String,
    pub nonce: String,
    pub op: String,
    pub payload: T,
}

/// Authenticated peer-relay request after Ed25519 verification against `NodeKeyRing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeerRequest<T> {
    pub node: String,
    pub timestamp: OffsetDateTime,
    pub nonce: String,
    pub op: String,
    pub payload: T,
}

/// Signs a [`PeerRelayEnvelope`] into a PASETO v4.public token domain-separated with
/// [`PEER_RELAY_IMPLICIT_ASSERTION`] and footer `{"kid":"<node>"}`.
pub fn sign_peer_request<T: Serialize>(
    sk: &SigningKey,
    env: &PeerRelayEnvelope<T>,
) -> Result<String, SignerError> {
    if env.node.is_empty() || env.node.trim() != env.node {
        return Err(SignerError::InvalidRequest(
            "empty peer request node".into(),
        ));
    }
    if env.nonce.len() < 16 || env.nonce.len() > 128 {
        return Err(SignerError::InvalidRequest(
            "peer request nonce must be 16..=128 characters".into(),
        ));
    }
    if !env
        .nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SignerError::InvalidRequest(
            "peer request nonce contains invalid characters".into(),
        ));
    }
    if env.op.is_empty() || env.op.trim() != env.op {
        return Err(SignerError::InvalidRequest("empty peer request op".into()));
    }
    let _ = parse_utc_rfc3339(&env.timestamp, "timestamp")?;
    let ie = |e: serde_json::Error| SignerError::InvalidRequest(e.to_string());
    let payload = serde_json::to_vec(env).map_err(ie)?;
    let footer = serde_json::to_vec(&TokenFooter {
        kid: env.node.clone(),
    })
    .map_err(ie)?;
    let sig = sk.sign(&pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        &payload,
        &footer,
        PEER_RELAY_IMPLICIT_ASSERTION,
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

/// Verifies a domain-separated peer-relay request token against `node_keys` and `now`.
pub fn verify_peer_request<T: DeserializeOwned>(
    token: &str,
    expected_op: &str,
    node_keys: &NodeKeyRing,
    now: OffsetDateTime,
    max_age_secs: i64,
    skew_secs: i64,
) -> Result<VerifiedPeerRequest<T>, PeerAuthError> {
    let bad = |node: &str, r: &str| PeerAuthError::BadFormat {
        node: node.to_owned(),
        reason: r.to_owned(),
    };
    let rest = token
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .ok_or_else(|| bad("unknown", "must use v4.public."))?;
    let (b_str, f_str) = rest
        .split_once('.')
        .filter(|(b, f)| !b.is_empty() && !f.is_empty() && !f.contains('.'))
        .ok_or_else(|| bad("unknown", "malformed v4.public segments"))?;
    let raw_body = URL_SAFE_NO_PAD
        .decode(b_str)
        .map_err(|_| bad("unknown", "bad payload b64"))?;
    if raw_body.len() < SIGNATURE_LENGTH {
        return Err(bad("unknown", "payload shorter than signature"));
    }
    let f_bytes = URL_SAFE_NO_PAD
        .decode(f_str)
        .map_err(|_| bad("unknown", "bad footer b64"))?;
    let footer = TokenFooter::parse_json(&f_bytes).map_err(|e| bad("unknown", &e.to_string()))?;
    let vk = node_keys
        .get(&footer.kid)
        .ok_or_else(|| PeerAuthError::UntrustedNode {
            node: footer.kid.clone(),
        })?;
    let (p_bytes, s_bytes) = raw_body.split_at(raw_body.len() - SIGNATURE_LENGTH);
    let sig: [u8; SIGNATURE_LENGTH] =
        s_bytes
            .try_into()
            .map_err(|_| PeerAuthError::InvalidSignature {
                node: footer.kid.clone(),
                reason: "bad signature length".into(),
            })?;
    let m2 = pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        p_bytes,
        &f_bytes,
        PEER_RELAY_IMPLICIT_ASSERTION,
    ]);
    vk.verify_strict(&m2, &Signature::from_bytes(&sig))
        .map_err(|_| PeerAuthError::InvalidSignature {
            node: footer.kid.clone(),
            reason: "Ed25519 signature verification failed".into(),
        })?;
    let env: PeerRelayEnvelope<T> =
        serde_json::from_slice(p_bytes).map_err(|e| bad(&footer.kid, &e.to_string()))?;
    if env.node != footer.kid {
        return Err(PeerAuthError::NodeMismatch {
            node: footer.kid,
            reason: format!("envelope node '{}' != footer kid", env.node),
        });
    }
    if env.op != expected_op {
        return Err(PeerAuthError::OpMismatch {
            node: env.node,
            reason: format!("expected op '{expected_op}', got '{}'", env.op),
        });
    }
    if env.nonce.len() < 16
        || env.nonce.len() > 128
        || !env
            .nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(bad(&env.node, "invalid nonce format"));
    }
    let ts = parse_utc_rfc3339(&env.timestamp, "timestamp")
        .map_err(|_| bad(&env.node, "bad timestamp"))?;
    let (skew, age) = (
        Duration::seconds(skew_secs),
        Duration::seconds(max_age_secs),
    );
    if ts > now + skew {
        return Err(PeerAuthError::Expired {
            node: env.node,
            reason: "timestamp in future".into(),
        });
    }
    if now > ts + age {
        return Err(PeerAuthError::Expired {
            node: env.node,
            reason: "request timestamp expired".into(),
        });
    }
    Ok(VerifiedPeerRequest {
        node: env.node,
        timestamp: ts,
        nonce: env.nonce,
        op: env.op,
        payload: env.payload,
    })
}

/// Extracts the unverified `kid` (node name) from a PASETO v4.public token footer so a relay can
/// reject mismatched `node_name` values before dispatching downstream.
#[must_use]
pub fn extract_paseto_footer_kid(token: &str) -> Option<String> {
    let rest = token.strip_prefix(PASETO_V4_PUBLIC_HEADER)?;
    let (_, f_str) = rest.split_once('.')?;
    if f_str.is_empty() || f_str.contains('.') {
        return None;
    }
    let f_bytes = URL_SAFE_NO_PAD.decode(f_str).ok()?;
    TokenFooter::parse_json(&f_bytes).ok().map(|f| f.kid)
}
