//! Deterministic UID mapping and v1 certificate key ID grammar.

use sha2::{Digest, Sha256};

use crate::config::NodeConfig;
use crate::error::NodeError;

/// Maximum length of any value in a v1 key ID field.
pub const MAX_KEY_ID_VALUE_LEN: usize = 128;

/// Parsed fields of a v1 certificate key ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKeyId {
    pub user: String,
    pub thread: String,
    pub pod: String,
    pub session: String,
    pub approval: String,
    pub expiry_epoch: u64,
    pub nodes: Vec<String>,
}

/// Checks whether a username matches `^agent-[0-9a-f]{10}$`.
#[must_use]
pub fn is_valid_user(name: &str) -> bool {
    let Some(hex_part) = name.strip_prefix("agent-") else {
        return false;
    };
    hex_part.len() == 10
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Computes the deterministic UID for an agent username.
///
/// Matches Python:
/// `int(hashlib.sha256(name.encode()).hexdigest()[:8], 16) % uidRange + uidBase`
#[must_use]
pub fn uid_for(name: &str, cfg: &NodeConfig) -> u32 {
    let digest = Sha256::digest(name.as_bytes());
    let prefix = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    cfg.uid_base + (prefix % cfg.uid_range)
}

/// Checks whether a key ID field value matches `^[A-Za-z0-9._:+-]{1,128}$`.
#[must_use]
pub fn is_valid_key_id_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_ID_VALUE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'+' | b'-'))
}

/// Parses a v1 certificate key ID:
/// `v1,u=<user>,t=<thread>,p=<pod>,s=<session>,a=<approval>,e=<expiry_epoch>,n=<node1>+<node2>`.
pub fn parse_key_id(raw: &str) -> Result<ParsedKeyId, NodeError> {
    let mut parts = raw.split(',');
    let Some(version) = parts.next() else {
        return Err(NodeError::InvalidKeyId("empty key ID".into()));
    };
    if version != "v1" {
        return Err(NodeError::InvalidKeyId(format!(
            "unsupported key ID version '{version}'"
        )));
    }

    let mut user: Option<String> = None;
    let mut thread: Option<String> = None;
    let mut pod: Option<String> = None;
    let mut session: Option<String> = None;
    let mut approval: Option<String> = None;
    let mut expiry_raw: Option<String> = None;
    let mut nodes_raw: Option<String> = None;

    for token in parts {
        let Some((key, value)) = token.split_once('=') else {
            return Err(NodeError::InvalidKeyId(format!(
                "missing '=' in segment '{token}'"
            )));
        };
        if !is_valid_key_id_value(value) {
            return Err(NodeError::InvalidKeyId(format!(
                "invalid value for field '{key}'"
            )));
        }
        let slot = match key {
            "u" => &mut user,
            "t" => &mut thread,
            "p" => &mut pod,
            "s" => &mut session,
            "a" => &mut approval,
            "e" => &mut expiry_raw,
            "n" => &mut nodes_raw,
            other => return Err(NodeError::InvalidKeyId(format!("unknown field '{other}'"))),
        };
        if slot.is_some() {
            return Err(NodeError::InvalidKeyId(format!("duplicate field '{key}'")));
        }
        *slot = Some(value.to_owned());
    }

    let user = user.ok_or_else(|| NodeError::InvalidKeyId("missing field 'u'".into()))?;
    let thread = thread.ok_or_else(|| NodeError::InvalidKeyId("missing field 't'".into()))?;
    let pod = pod.ok_or_else(|| NodeError::InvalidKeyId("missing field 'p'".into()))?;
    let session = session.ok_or_else(|| NodeError::InvalidKeyId("missing field 's'".into()))?;
    let approval = approval.ok_or_else(|| NodeError::InvalidKeyId("missing field 'a'".into()))?;
    let expiry_raw =
        expiry_raw.ok_or_else(|| NodeError::InvalidKeyId("missing field 'e'".into()))?;
    let nodes_raw = nodes_raw.ok_or_else(|| NodeError::InvalidKeyId("missing field 'n'".into()))?;

    if !expiry_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NodeError::InvalidKeyId(
            "field 'e' must contain digits only".into(),
        ));
    }
    let expiry_epoch = expiry_raw
        .parse::<u64>()
        .map_err(|_| NodeError::InvalidKeyId("field 'e' overflows u64".into()))?;

    let nodes: Vec<String> = nodes_raw.split('+').map(str::to_owned).collect();
    if nodes.is_empty() || nodes.iter().any(String::is_empty) {
        return Err(NodeError::InvalidKeyId(
            "field 'n' must list non-empty node names".into(),
        ));
    }

    Ok(ParsedKeyId {
        user,
        thread,
        pod,
        session,
        approval,
        expiry_epoch,
        nodes,
    })
}
