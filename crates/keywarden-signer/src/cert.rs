//! OpenSSH Ed25519 user certificate signing and field validation.

use std::fmt;
use std::path::Path;

use rand_core::{OsRng, RngCore};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};

use crate::error::SignerError;

/// Key ID fields formatted with the wire-compatible v1 grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertKeyId<'a> {
    pub user: &'a str,
    pub thread: &'a str,
    pub pod: &'a str,
    pub session: &'a str,
    pub approval: &'a str,
    pub expiry_epoch: u64,
    pub nodes: &'a [String],
}

/// Signed OpenSSH user certificate and its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCert {
    pub certificate: String,
    pub serial: u64,
    pub key_id: String,
    pub principal: String,
    pub valid_after: u64,
    pub valid_before: u64,
}

/// Loaded Ed25519 OpenSSH CA private key and its SHA-256 fingerprint.
pub struct CaSigner {
    ca_key: PrivateKey,
    ca_fingerprint: String,
}

impl fmt::Debug for CaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaSigner")
            .field("ca_fingerprint", &self.ca_fingerprint)
            .finish()
    }
}

impl CaSigner {
    pub fn from_file(path: &Path) -> Result<Self, SignerError> {
        let raw = std::fs::read_to_string(path).map_err(|e| SignerError::Config(e.to_string()))?;
        Self::from_openssh(&raw)
    }

    pub fn from_openssh(raw: &str) -> Result<Self, SignerError> {
        let key = PrivateKey::from_openssh(raw).map_err(|e| SignerError::Config(e.to_string()))?;
        Self::from_private_key(key)
    }

    pub fn from_private_key(ca_key: PrivateKey) -> Result<Self, SignerError> {
        if ca_key.algorithm() != Algorithm::Ed25519 {
            return Err(SignerError::Config("CA key must be Ed25519".into()));
        }
        let ca_fingerprint = ca_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        Ok(Self {
            ca_key,
            ca_fingerprint,
        })
    }

    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.ca_fingerprint
    }

    /// Signs an Ed25519 OpenSSH user certificate with `permit-pty` only.
    pub fn sign_user_cert(
        &self,
        user_key: &PublicKey,
        principal: &str,
        key_id: &CertKeyId<'_>,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<SignedCert, SignerError> {
        if user_key.algorithm() != Algorithm::Ed25519 {
            return Err(SignerError::InvalidPublicKey(
                "user key must be Ed25519".into(),
            ));
        }
        validate_principal(principal)?;
        if valid_before <= valid_after {
            return Err(SignerError::InvalidRequest(
                "valid_before <= valid_after".into(),
            ));
        }
        let formatted_key_id = format_key_id(key_id)?;
        let serial = loop {
            let s = OsRng.next_u64();
            if s != 0 {
                break s;
            }
        };
        let me = |e: ssh_key::Error| SignerError::CertSign(e.to_string());
        let mut b = Builder::new_with_random_nonce(
            &mut OsRng,
            user_key.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(me)?;
        b.serial(serial).map_err(me)?;
        b.key_id(&formatted_key_id).map_err(me)?;
        b.cert_type(CertType::User).map_err(me)?;
        b.valid_principal(principal).map_err(me)?;
        b.extension("permit-pty", "").map_err(me)?;
        let certificate = b.sign(&self.ca_key).map_err(me)?.to_openssh().map_err(me)?;
        Ok(SignedCert {
            certificate,
            serial,
            key_id: formatted_key_id,
            principal: principal.to_owned(),
            valid_after,
            valid_before,
        })
    }
}

/// Parses an OpenSSH Ed25519 user public key and returns it with its `SHA256:...` fingerprint.
pub fn parse_ed25519_public_key(raw: &str) -> Result<(PublicKey, String), SignerError> {
    let key = PublicKey::from_openssh(raw.trim())
        .map_err(|e| SignerError::InvalidPublicKey(e.to_string()))?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(SignerError::InvalidPublicKey(
            "only Ed25519 keys are accepted".into(),
        ));
    }
    let fp = key.fingerprint(HashAlg::Sha256).to_string();
    Ok((key, fp))
}

/// Validates that a certificate principal matches `^agent-[0-9a-f]{10}$`.
pub fn validate_principal(principal: &str) -> Result<(), SignerError> {
    let ok = principal.strip_prefix("agent-").is_some_and(|h| {
        h.len() == 10
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if !ok {
        return Err(SignerError::InvalidRequest("bad principal".into()));
    }
    Ok(())
}

fn validate_seg(value: &str) -> Result<(), SignerError> {
    let bad = value.is_empty()
        || value.trim() != value
        || value.bytes().any(|b| {
            matches!(b, b',' | b'=' | b'+') || b.is_ascii_whitespace() || b.is_ascii_control()
        });
    if bad {
        return Err(SignerError::InvalidRequest("invalid key_id field".into()));
    }
    Ok(())
}

/// Formats `v1,u=<user>,t=<thread>,p=<pod>,s=<session>,a=<approval>,e=<expiry_epoch>,n=<node1>+<node2>`.
pub fn format_key_id(id: &CertKeyId<'_>) -> Result<String, SignerError> {
    for v in [id.user, id.thread, id.pod, id.session, id.approval] {
        validate_seg(v)?;
    }
    if id.nodes.is_empty() {
        return Err(SignerError::InvalidRequest("empty nodes".into()));
    }
    let mut sorted = id.nodes.to_vec();
    sorted.sort();
    sorted.dedup();
    for node in &sorted {
        validate_seg(node)?;
    }
    Ok(format!(
        "v1,u={},t={},p={},s={},a={},e={},n={}",
        id.user,
        id.thread,
        id.pod,
        id.session,
        id.approval,
        id.expiry_epoch,
        sorted.join("+")
    ))
}
