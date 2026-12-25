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
pub const PEER_RELAY_RESPONSE_IMPLICIT_ASSERTION: &[u8] = b"keywarden-peer-relay-resp-v1";
pub const DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS: i64 = 120;
pub const DEFAULT_PEER_REQUEST_SKEW_SECONDS: i64 = 30;

/// Escapes and truncates an untrusted value so newlines or control characters cannot inject log lines.
#[must_use]
pub fn log_safe(value: &str) -> String {
    let short: String = value.chars().take(64).collect();
    format!("{short:?}")
}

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

/// Reason a peer-relay request or response failed Ed25519 authentication.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PeerAuthError {
    /// Malformed envelope, missing segments, invalid JSON, or invalid timestamp/nonce.
    #[error("invalid peer request ({}): {}", log_safe(node), log_safe(reason))]
    BadFormat { node: String, reason: String },
    /// Signature verification failed or token was not signed by the claimed node/CA key.
    #[error("invalid peer signature ({}): {}", log_safe(node), log_safe(reason))]
    InvalidSignature { node: String, reason: String },
    /// Request timestamp is outside the accepted freshness window.
    #[error("expired peer request ({}): {}", log_safe(node), log_safe(reason))]
    Expired { node: String, reason: String },
    /// Signed envelope `op` did not match the endpoint's expected operation.
    #[error("peer op mismatch ({}): {}", log_safe(node), log_safe(reason))]
    OpMismatch { node: String, reason: String },
    /// Signed envelope `aud` did not match the target broker's configured audience.
    #[error("peer audience mismatch ({}): {}", log_safe(node), log_safe(reason))]
    AudienceMismatch { node: String, reason: String },
    /// Claimed node key is not present in `node-keys.json`.
    #[error("untrusted node {}", log_safe(node))]
    UntrustedNode { node: String },
    /// Claimed `node` inside the payload or footer did not match the authenticated node.
    #[error("node mismatch ({}): {}", log_safe(node), log_safe(reason))]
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
            Self::AudienceMismatch { .. } => "audience_mismatch",
            Self::UntrustedNode { .. } => "untrusted_node",
            Self::NodeMismatch { .. } => "node_mismatch",
        }
    }

    /// Returns the HTTP status code (`401` for auth/sig/freshness, `403` for untrusted/mismatched node or audience).
    #[must_use]
    pub const fn http_status(&self) -> &'static str {
        match self {
            Self::UntrustedNode { .. }
            | Self::NodeMismatch { .. }
            | Self::AudienceMismatch { .. } => "403 Forbidden",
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
    /// Target broker/node audience binding this signed request to one broker.
    pub aud: String,
    pub payload: T,
}

/// Authenticated peer-relay request after Ed25519 verification against `NodeKeyRing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeerRequest<T> {
    pub node: String,
    pub timestamp: OffsetDateTime,
    pub nonce: String,
    pub op: String,
    pub aud: String,
    pub payload: T,
}

/// Domain-separated CA-signed envelope returned by peer-relay endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelayResponseEnvelope<T> {
    pub nonce: String,
    pub op: String,
    pub node: String,
    pub payload: T,
}

/// Wire JSON body returned on successful `POST /v1/peer/*` requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPeerResponse {
    pub token: String,
}

fn validate_peer_nonce(nonce: &str) -> bool {
    (16..=128).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
    if !validate_peer_nonce(&env.nonce) {
        return Err(SignerError::InvalidRequest(
            "peer request nonce must be 16..=128 [A-Za-z0-9_-] characters".into(),
        ));
    }
    if env.op.is_empty() || env.op.trim() != env.op {
        return Err(SignerError::InvalidRequest("empty peer request op".into()));
    }
    if env.aud.is_empty() || env.aud.trim() != env.aud {
        return Err(SignerError::InvalidRequest(
            "empty peer request audience".into(),
        ));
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

/// Verifies a domain-separated peer-relay request token against `node_keys`, `expected_audience`,
/// and `now`.
pub fn verify_peer_request<T: DeserializeOwned>(
    token: &str,
    expected_op: &str,
    expected_audience: &str,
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
            reason: format!("envelope node {} != footer kid", log_safe(&env.node)),
        });
    }
    if env.op != expected_op {
        return Err(PeerAuthError::OpMismatch {
            node: env.node,
            reason: format!("expected op '{expected_op}', got {}", log_safe(&env.op)),
        });
    }
    if env.aud.is_empty() || env.aud.trim() != env.aud {
        return Err(bad(&env.node, "empty or invalid audience"));
    }
    if env.aud != expected_audience {
        return Err(PeerAuthError::AudienceMismatch {
            node: env.node,
            reason: format!(
                "expected audience {}, got {}",
                log_safe(expected_audience),
                log_safe(&env.aud)
            ),
        });
    }
    if !validate_peer_nonce(&env.nonce) {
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
        aud: env.aud,
        payload: env.payload,
    })
}

/// Serialized payload, footer, and PAE signing input for a CA-signed peer-relay response.
pub type PeerResponseSigningInput = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Builds the serialized payload, footer, and PAE signing input for a domain-separated
/// peer-relay response signed by the CA key (`keywarden-peer-relay-resp-v1`).
pub fn build_peer_response_signing_input(
    nonce: &str,
    op: &str,
    node: &str,
    payload: &serde_json::Value,
) -> Result<PeerResponseSigningInput, SignerError> {
    if node.is_empty() || node.trim() != node {
        return Err(SignerError::InvalidRequest(
            "empty peer response node".into(),
        ));
    }
    if op.is_empty() || op.trim() != op {
        return Err(SignerError::InvalidRequest("empty peer response op".into()));
    }
    if !validate_peer_nonce(nonce) {
        return Err(SignerError::InvalidRequest(
            "peer response nonce must be 16..=128 [A-Za-z0-9_-] characters".into(),
        ));
    }
    let env = PeerRelayResponseEnvelope {
        nonce: nonce.to_owned(),
        op: op.to_owned(),
        node: node.to_owned(),
        payload,
    };
    let ie = |e: serde_json::Error| SignerError::InvalidRequest(e.to_string());
    let payload_bytes = serde_json::to_vec(&env).map_err(ie)?;
    let footer_bytes = serde_json::to_vec(&TokenFooter {
        kid: "ca".to_owned(),
    })
    .map_err(ie)?;
    let m2 = pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        &payload_bytes,
        &footer_bytes,
        PEER_RELAY_RESPONSE_IMPLICIT_ASSERTION,
    ]);
    Ok((payload_bytes, footer_bytes, m2))
}

/// Signs a [`PeerRelayResponseEnvelope`] using the CA key inside [`crate::cert::CaSigner`].
pub fn sign_peer_response_with_ca(
    ca: &crate::cert::CaSigner,
    nonce: &str,
    op: &str,
    node: &str,
    payload: &serde_json::Value,
) -> Result<SignedPeerResponse, SignerError> {
    let (payload_bytes, footer_bytes, m2) =
        build_peer_response_signing_input(nonce, op, node, payload)?;
    let sig = ca.sign_domain_bytes(&m2)?;
    let mut body = Vec::with_capacity(payload_bytes.len() + SIGNATURE_LENGTH);
    body.extend_from_slice(&payload_bytes);
    body.extend_from_slice(&sig);
    Ok(SignedPeerResponse {
        token: format!(
            "{PASETO_V4_PUBLIC_HEADER}{}.{}",
            URL_SAFE_NO_PAD.encode(body),
            URL_SAFE_NO_PAD.encode(footer_bytes)
        ),
    })
}

/// Parses an OpenSSH Ed25519 CA public key (`agent_ca.pub`) into an `ed25519_dalek::VerifyingKey`.
pub fn ed25519_verifying_key_from_openssh(raw: &str) -> Result<VerifyingKey, SignerError> {
    let (pk, _) = crate::cert::parse_ed25519_public_key(raw)?;
    let Some(ed) = pk.key_data().ed25519() else {
        return Err(SignerError::InvalidPublicKey(
            "only Ed25519 accepted".into(),
        ));
    };
    VerifyingKey::from_bytes(ed.as_ref())
        .map_err(|_| SignerError::InvalidPublicKey("invalid Ed25519 CA public key bytes".into()))
}

/// Verifies a domain-separated CA-signed peer-relay response token against `ca_key`,
/// `expected_nonce`, `expected_op`, and `expected_node`.
pub fn verify_peer_response<T: DeserializeOwned>(
    token: &str,
    ca_key: &VerifyingKey,
    expected_nonce: &str,
    expected_op: &str,
    expected_node: &str,
) -> Result<T, PeerAuthError> {
    let bad = |r: &str| PeerAuthError::BadFormat {
        node: expected_node.to_owned(),
        reason: r.to_owned(),
    };
    let rest = token
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .ok_or_else(|| bad("peer response must use v4.public."))?;
    let (b_str, f_str) = rest
        .split_once('.')
        .filter(|(b, f)| !b.is_empty() && !f.is_empty() && !f.contains('.'))
        .ok_or_else(|| bad("malformed v4.public peer response segments"))?;
    let raw_body = URL_SAFE_NO_PAD
        .decode(b_str)
        .map_err(|_| bad("bad peer response payload b64"))?;
    if raw_body.len() < SIGNATURE_LENGTH {
        return Err(bad("peer response payload shorter than signature"));
    }
    let f_bytes = URL_SAFE_NO_PAD
        .decode(f_str)
        .map_err(|_| bad("bad peer response footer b64"))?;
    let footer = TokenFooter::parse_json(&f_bytes).map_err(|e| bad(&e.to_string()))?;
    if footer.kid != "ca" {
        return Err(PeerAuthError::InvalidSignature {
            node: expected_node.to_owned(),
            reason: format!(
                "unexpected peer response footer kid {}",
                log_safe(&footer.kid)
            ),
        });
    }
    let (p_bytes, s_bytes) = raw_body.split_at(raw_body.len() - SIGNATURE_LENGTH);
    let sig: [u8; SIGNATURE_LENGTH] =
        s_bytes
            .try_into()
            .map_err(|_| PeerAuthError::InvalidSignature {
                node: expected_node.to_owned(),
                reason: "bad signature length".into(),
            })?;
    let m2 = pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        p_bytes,
        &f_bytes,
        PEER_RELAY_RESPONSE_IMPLICIT_ASSERTION,
    ]);
    ca_key
        .verify_strict(&m2, &Signature::from_bytes(&sig))
        .map_err(|_| PeerAuthError::InvalidSignature {
            node: expected_node.to_owned(),
            reason: "CA Ed25519 signature verification failed".into(),
        })?;
    let env: PeerRelayResponseEnvelope<T> =
        serde_json::from_slice(p_bytes).map_err(|e| bad(&e.to_string()))?;
    if env.nonce != expected_nonce {
        return Err(PeerAuthError::InvalidSignature {
            node: expected_node.to_owned(),
            reason: "peer response nonce mismatch".into(),
        });
    }
    if env.op != expected_op {
        return Err(PeerAuthError::OpMismatch {
            node: expected_node.to_owned(),
            reason: format!(
                "expected response op '{expected_op}', got {}",
                log_safe(&env.op)
            ),
        });
    }
    if env.node != expected_node {
        return Err(PeerAuthError::NodeMismatch {
            node: expected_node.to_owned(),
            reason: format!("response node {} != expected node", log_safe(&env.node)),
        });
    }
    Ok(env.payload)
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
