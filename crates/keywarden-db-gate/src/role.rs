//! Ephemeral role naming, validation, and deterministic HMAC password derivation.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::DbGateError;

type HmacSha256 = Hmac<Sha256>;

/// Prefix for all ephemeral per-pod read-only database roles.
pub const ROLE_PREFIX: &str = "agro_";
/// Prefix for per-tenant read-only database group roles.
pub const GROUP_PREFIX: &str = "agent_ro_";

/// Secret HMAC key used to derive ephemeral role passwords.
///
/// The key material is zeroised on drop and never appears in `Debug` output.
#[derive(Clone)]
pub struct GateKey(Zeroizing<Vec<u8>>);

impl GateKey {
    /// Creates a new gate key from raw secret bytes.
    ///
    /// Rejects empty keys.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, DbGateError> {
        let key = bytes.into();
        if key.is_empty() {
            return Err(DbGateError::Config("gate key must not be empty".to_owned()));
        }
        Ok(Self(Zeroizing::new(key)))
    }

    /// Derives a deterministic role password as `base64url_nopad(HMAC-SHA256(key, "{role}|{not_after_unix}"))`.
    #[must_use]
    pub fn derive_password(&self, role: &str, not_after: OffsetDateTime) -> DerivedPassword {
        let mut mac =
            HmacSha256::new_from_slice(self.0.as_slice()).expect("HMAC accepts keys of any size");
        let msg = format!("{role}|{}", not_after.unix_timestamp());
        mac.update(msg.as_bytes());
        let tag = mac.finalize().into_bytes();
        let encoded = URL_SAFE_NO_PAD.encode(tag);
        DerivedPassword(Zeroizing::new(encoded))
    }
}

impl fmt::Debug for GateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GateKey([REDACTED])")
    }
}

/// Redacted, zeroising wrapper around a derived ephemeral role password.
#[derive(Clone, PartialEq, Eq)]
pub struct DerivedPassword(Zeroizing<String>);

impl DerivedPassword {
    /// Returns the raw password string for passing directly to a database backend.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for DerivedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedPassword([REDACTED])")
    }
}

/// Validates that `pod_hash` matches `^[0-9a-f]{10}$`.
pub fn validate_pod_hash(pod_hash: &str) -> Result<(), DbGateError> {
    if pod_hash.len() != 10
        || !pod_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DbGateError::InvalidRequest(
            "pod_hash must match ^[0-9a-f]{10}$".to_owned(),
        ));
    }
    Ok(())
}

/// Validates that `tenant` matches `^[a-z][a-z0-9_]{0,30}$`.
pub fn validate_tenant(tenant: &str) -> Result<(), DbGateError> {
    let bytes = tenant.as_bytes();
    if bytes.is_empty() || bytes.len() > 31 {
        return Err(DbGateError::InvalidRequest(
            "tenant must match ^[a-z][a-z0-9_]{0,30}$".to_owned(),
        ));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(DbGateError::InvalidRequest(
            "tenant must match ^[a-z][a-z0-9_]{0,30}$".to_owned(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(DbGateError::InvalidRequest(
            "tenant must match ^[a-z][a-z0-9_]{0,30}$".to_owned(),
        ));
    }
    Ok(())
}

/// Builds and validates the ephemeral role name `agro_<pod_hash>_<tenant>`.
pub fn role_name(pod_hash: &str, tenant: &str) -> Result<String, DbGateError> {
    validate_pod_hash(pod_hash)?;
    validate_tenant(tenant)?;
    Ok(format!("{ROLE_PREFIX}{pod_hash}_{tenant}"))
}

/// Builds and validates the read-only group role name `agent_ro_<tenant>`.
pub fn group_name(tenant: &str) -> Result<String, DbGateError> {
    validate_tenant(tenant)?;
    Ok(format!("{GROUP_PREFIX}{tenant}"))
}

/// Parses a role name in `agro_<pod_hash>_<tenant>` format into `(pod_hash, tenant)`.
///
/// Returns `None` if the name does not match the strict ephemeral role syntax.
#[must_use]
pub fn parse_role_name(role: &str) -> Option<(&str, &str)> {
    let rest = role.strip_prefix(ROLE_PREFIX)?;
    if rest.len() < 12 {
        return None;
    }
    let (pod_hash, after_hash) = rest.split_at(10);
    let tenant = after_hash.strip_prefix('_')?;
    if validate_pod_hash(pod_hash).is_ok() && validate_tenant(tenant).is_ok() {
        Some((pod_hash, tenant))
    } else {
        None
    }
}

/// Validates that `group` matches `agent_ro_<tenant>`.
pub fn validate_group_name(group: &str) -> Result<(), DbGateError> {
    let Some(tenant) = group.strip_prefix(GROUP_PREFIX) else {
        return Err(DbGateError::InvalidRequest(
            "group must start with agent_ro_".to_owned(),
        ));
    };
    validate_tenant(tenant)
}
