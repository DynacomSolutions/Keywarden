//! OpenSSH Ed25519 user certificate signing and field validation.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use ed25519_dalek::{Signer as _, SigningKey, SIGNATURE_LENGTH};
use keywarden_token::{is_valid_key_id_segment, is_valid_key_id_value};
use rand_core::{OsRng, RngCore};
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::KeypairData;
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::error::{ensure, SignerError as E};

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
    /// All principals on the certificate: `principal` first, then the extra principals.
    pub principals: Vec<String>,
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
    /// Opens the CA key file, validates permissions on the opened descriptor, and wipes the buffer.
    /// Kubernetes Secret volumes mount keys via symlinks into `..data/`, so open follows symlinks
    /// while checking `is_file()` and `mode & 0o077 == 0` on the resolved file handle.
    pub fn from_file(path: &Path, strict_perms: bool) -> Result<Self, E> {
        let ce = |e: std::io::Error| E::Config(e.to_string());
        let mut f = File::open(path).map_err(ce)?;
        let meta = f.metadata().map_err(|e| E::Permission(e.to_string()))?;
        ensure(meta.is_file(), E::Permission("CA key is not a file".into()))?;
        let mode = meta.mode() & 0o7777;
        let ok = !strict_perms || (mode & 0o077) == 0;
        ensure(ok, E::Permission(format!("CA key mode {mode:04o}")))?;
        let mut raw = Zeroizing::new(String::new());
        f.read_to_string(&mut raw).map_err(ce)?;
        Self::from_openssh(&raw)
    }

    pub fn from_openssh(raw: &str) -> Result<Self, E> {
        let key = PrivateKey::from_openssh(raw).map_err(|e| E::Config(e.to_string()))?;
        Self::from_private_key(key)
    }

    pub fn from_private_key(ca_key: PrivateKey) -> Result<Self, E> {
        ensure(!ca_key.is_encrypted(), E::Config("encrypted CA key".into()))?;
        let is_ed = ca_key.algorithm() == Algorithm::Ed25519;
        ensure(is_ed, E::Config("CA key must be Ed25519".into()))?;
        let ca_fingerprint = ca_key.public_key().fingerprint(HashAlg::Sha256).to_string();
        Ok(Self {
            ca_key,
            ca_fingerprint,
        })
    }

    pub fn fingerprint(&self) -> &str {
        &self.ca_fingerprint
    }

    /// Signs a domain-separated raw message with the Ed25519 CA key without exposing key bytes.
    pub fn sign_domain_bytes(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], E> {
        let KeypairData::Ed25519(kp) = self.ca_key.key_data() else {
            return Err(E::Config("CA key must be Ed25519".into()));
        };
        let seed = Zeroizing::new(kp.private.to_bytes());
        let sk = SigningKey::from_bytes(&seed);
        Ok(sk.sign(message).to_bytes())
    }

    /// Signs an Ed25519 OpenSSH user certificate with `permit-pty` only.
    pub fn sign_user_cert(
        &self,
        user_key: &PublicKey,
        principal: &str,
        extra_principals: &[String],
        key_id: &CertKeyId<'_>,
        valid_after: u64,
        valid_before: u64,
    ) -> Result<SignedCert, E> {
        let is_ed = user_key.algorithm() == Algorithm::Ed25519;
        ensure(is_ed, E::InvalidPublicKey("must be Ed25519".into()))?;
        validate_principal(principal)?;
        extra_principals
            .iter()
            .try_for_each(|p| validate_extra_principal(p))?;
        let ok = valid_before > valid_after;
        ensure(ok, E::InvalidRequest("valid_before <= valid_after".into()))?;
        let kid = format_key_id(key_id)?;
        let mut serial = 0;
        while serial == 0 {
            serial = OsRng.next_u64();
        }
        let me = |e: ssh_key::Error| E::CertSign(e.to_string());
        let data = user_key.key_data().clone();
        let mut b = Builder::new_with_random_nonce(&mut OsRng, data, valid_after, valid_before)
            .map_err(me)?;
        b.serial(serial).map_err(me)?;
        b.key_id(&kid).map_err(me)?;
        b.cert_type(CertType::User).map_err(me)?;
        b.valid_principal(principal).map_err(me)?;
        for p in extra_principals {
            b.valid_principal(p).map_err(me)?;
        }
        b.extension("permit-pty", "").map_err(me)?;
        let certificate = b.sign(&self.ca_key).map_err(me)?.to_openssh().map_err(me)?;
        Ok(SignedCert {
            certificate,
            serial,
            key_id: kid,
            principal: principal.to_owned(),
            principals: std::iter::once(principal)
                .chain(extra_principals.iter().map(String::as_str))
                .map(str::to_owned)
                .collect(),
            valid_after,
            valid_before,
        })
    }
}

/// Parses an OpenSSH Ed25519 user public key and returns it with its `SHA256:...` fingerprint.
pub fn parse_ed25519_public_key(raw: &str) -> Result<(PublicKey, String), E> {
    let key =
        PublicKey::from_openssh(raw.trim()).map_err(|e| E::InvalidPublicKey(e.to_string()))?;
    let is_ed = key.algorithm() == Algorithm::Ed25519;
    ensure(is_ed, E::InvalidPublicKey("only Ed25519 accepted".into()))?;
    let fp = key.fingerprint(HashAlg::Sha256).to_string();
    Ok((key, fp))
}

/// Validates that a certificate principal matches `^agent-[0-9a-f]{10}$`.
pub fn validate_principal(principal: &str) -> Result<(), E> {
    let ok = principal.strip_prefix("agent-").is_some_and(|h| {
        h.len() == 10
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    ensure(ok, E::InvalidRequest("bad principal".into()))
}

/// Validates an extra principal from static target configuration: 1 to 64 characters of
/// lower-case letters, digits, `-`, `_` and `.`, and never an agent principal.
pub fn validate_extra_principal(p: &str) -> Result<(), E> {
    let ok = !p.is_empty()
        && p.len() <= 64
        && p.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && validate_principal(p).is_err();
    ensure(ok, E::Config("invalid extra principal".into()))
}

pub(crate) fn validate_key_id_segment(v: &str) -> Result<(), E> {
    ensure(
        is_valid_key_id_segment(v),
        E::InvalidRequest("invalid key_id field".into()),
    )
}

/// Validates the request-controlled key ID fields before any approval token nonce is spent.
pub fn validate_request_key_id_fields(
    user: &str,
    thread: &str,
    pod: &str,
    session: &str,
    nodes: &[String],
) -> Result<(), E> {
    for v in [user, thread, pod, session] {
        validate_key_id_segment(v)?;
    }
    ensure(!nodes.is_empty(), E::InvalidRequest("empty".into()))?;
    let mut sorted = nodes.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted.iter().try_for_each(|n| validate_key_id_segment(n))?;
    let joined = sorted.join("+");
    ensure(
        is_valid_key_id_value(&joined),
        E::InvalidRequest("invalid key_id field".into()),
    )
}

/// Formats `v1,u=<user>,t=<thread>,p=<pod>,s=<session>,a=<approval>,e=<expiry_epoch>,n=<node1>+<node2>`.
pub fn format_key_id(id: &CertKeyId<'_>) -> Result<String, E> {
    validate_request_key_id_fields(id.user, id.thread, id.pod, id.session, id.nodes)?;
    validate_key_id_segment(id.approval)?;
    let mut sorted = id.nodes.to_vec();
    sorted.sort();
    sorted.dedup();
    let nodes = sorted.join("+");
    let (u, t, p, s, a, e) = (
        id.user,
        id.thread,
        id.pod,
        id.session,
        id.approval,
        id.expiry_epoch,
    );
    Ok(format!("v1,u={u},t={t},p={p},s={s},a={a},e={e},n={nodes}"))
}

#[cfg(test)]
mod tests {
    use keywarden_token::MAX_KEY_ID_VALUE_LEN;

    use super::*;

    fn valid_nodes() -> Vec<String> {
        vec!["node-b".into(), "node-a".into()]
    }

    #[test]
    fn format_key_id_accepts_valid_segments_and_sorts_nodes() {
        let nodes = valid_nodes();
        let kid = CertKeyId {
            user: "agent-0123456789",
            thread: "thr-1.2_3:4",
            pod: "pod-123",
            session: "sess-abc",
            approval: "jti_01234567890123456789",
            expiry_epoch: 1_800_003_600,
            nodes: &nodes,
        };
        let formatted = format_key_id(&kid).expect("valid key_id");
        assert_eq!(
            formatted,
            "v1,u=agent-0123456789,t=thr-1.2_3:4,p=pod-123,s=sess-abc,a=jti_01234567890123456789,e=1800003600,n=node-a+node-b"
        );
    }

    #[test]
    fn format_key_id_rejects_disallowed_chars_and_overlength() {
        let nodes = valid_nodes();
        let overlong = "a".repeat(MAX_KEY_ID_VALUE_LEN + 1);
        for bad_thread in ["thr/slash", "thr@host", "thr+plus", overlong.as_str()] {
            let kid = CertKeyId {
                user: "agent-0123456789",
                thread: bad_thread,
                pod: "pod-123",
                session: "sess-abc",
                approval: "jti_01234567890123456789",
                expiry_epoch: 1_800_003_600,
                nodes: &nodes,
            };
            assert!(
                matches!(format_key_id(&kid), Err(E::InvalidRequest(_))),
                "thread {bad_thread:?} must be rejected"
            );
        }

        // Combined node list exceeding 128 chars must also be rejected.
        let many_nodes: Vec<String> = (0..20).map(|i| format!("node-long-{i:02}")).collect();
        let kid = CertKeyId {
            user: "agent-0123456789",
            thread: "thr-1",
            pod: "pod-123",
            session: "sess-abc",
            approval: "jti_01234567890123456789",
            expiry_epoch: 1_800_003_600,
            nodes: &many_nodes,
        };
        assert!(matches!(format_key_id(&kid), Err(E::InvalidRequest(_))));
    }
}
