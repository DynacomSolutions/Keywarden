//! Deterministic UID mapping and v1 certificate key ID grammar.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub use keywarden_token::{is_valid_key_id_segment, is_valid_key_id_value, MAX_KEY_ID_VALUE_LEN};
use sha2::{Digest, Sha256};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::state::UserRecord;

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

/// Reads all numeric UIDs present in a POSIX `/etc/passwd`-formatted file.
///
/// Parses raw bytes (so non-UTF-8 GECOS fields never drop entries) and fails closed on I/O errors
/// so UID collision checks are never silently disabled (M5).
pub fn read_passwd_uids(path: &Path) -> Result<BTreeSet<u32>, NodeError> {
    let raw = fs::read(path).map_err(|e| {
        NodeError::StateIo(format!(
            "failed to read passwd file {}: {e}",
            path.display()
        ))
    })?;
    let mut uids = BTreeSet::new();
    for line in raw.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_bytes(line);
        if trimmed.is_empty() || trimmed.starts_with(b"#") {
            continue;
        }
        if let Some(uid_field) = trimmed.split(|&b| b == b':').nth(2) {
            if let Ok(uid_str) = std::str::from_utf8(trim_ascii_bytes(uid_field)) {
                if let Ok(uid) = uid_str.parse::<u32>() {
                    uids.insert(uid);
                }
            }
        }
    }
    Ok(uids)
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Allocates a collision-free UID for `name` within `[cfg.uid_base, cfg.uid_base + cfg.uid_range)`.
///
/// - If `existing_records` already has a valid in-range record for `name`, returns its existing
///   UID without reassigning (migration-safe for existing users and home directories).
/// - Otherwise starts at `uid_for(name, cfg)` and linearly probes until finding a UID not present
///   in `host_uids` (e.g. `/etc/passwd`) and not assigned to any other record in `existing_records`.
pub fn allocate_uid_for(
    name: &str,
    cfg: &NodeConfig,
    existing_records: &[UserRecord],
    host_uids: &BTreeSet<u32>,
) -> Result<u32, NodeError> {
    let uid_end = cfg.uid_base.saturating_add(cfg.uid_range);
    if let Some(existing) = existing_records.iter().find(|r| r.user == name) {
        if existing.uid > 0 && existing.uid >= cfg.uid_base && existing.uid < uid_end {
            return Ok(existing.uid);
        }
    }

    let mut used = host_uids.clone();
    for rec in existing_records {
        if rec.user != name {
            used.insert(rec.uid);
        }
    }

    let base_offset = uid_for(name, cfg) - cfg.uid_base;
    for step in 0..cfg.uid_range {
        let candidate = cfg.uid_base + ((base_offset + step) % cfg.uid_range);
        if candidate > 0 && !used.contains(&candidate) {
            return Ok(candidate);
        }
    }

    Err(NodeError::Config(format!(
        "no available UID in configured range {}..{}",
        cfg.uid_base, uid_end
    )))
}

/// Validates that a stored user record's UID is in range, does not collide with host users, and
/// matches either its deterministic hash or a legitimate collision-probed allocation.
#[must_use]
pub fn is_valid_allocated_uid(
    rec: &UserRecord,
    cfg: &NodeConfig,
    all_records: &[UserRecord],
    host_uids: &BTreeSet<u32>,
) -> bool {
    let uid_end = cfg.uid_base.saturating_add(cfg.uid_range);
    if rec.uid == 0 || rec.uid < cfg.uid_base || rec.uid >= uid_end {
        return false;
    }
    if host_uids.contains(&rec.uid) {
        return false;
    }
    let expected = uid_for(&rec.user, cfg);
    if rec.uid == expected || rec.uid_probed {
        return true;
    }
    // Check whether every slot along the linear probe chain from `expected` to `rec.uid` is
    // occupied by a host user or another agent record.
    let mut occupied = host_uids.clone();
    for other in all_records {
        if other.user != rec.user {
            occupied.insert(other.uid);
        }
    }
    let start_offset = expected - cfg.uid_base;
    let target_offset = rec.uid - cfg.uid_base;
    let steps = (target_offset + cfg.uid_range - start_offset) % cfg.uid_range;
    for step in 0..steps {
        let slot = cfg.uid_base + ((start_offset + step) % cfg.uid_range);
        if !occupied.contains(&slot) {
            return false;
        }
    }
    true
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
