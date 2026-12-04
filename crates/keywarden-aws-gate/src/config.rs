//! Profile allowlist configuration and validation for `keywarden-aws-gate`.

use serde::{Deserialize, Serialize};

use crate::error::AwsGateError;

/// Maximum byte length of a logical profile name.
pub const MAX_PROFILE_NAME_LEN: usize = 32;
/// Maximum byte length of an AWS SSO role or permission-set name.
pub const MAX_ROLE_NAME_LEN: usize = 64;

/// Allowlisted read-only AWS SSO profile configuration.
///
/// The gate enforces fail-closed read-only policy: startup rejects any profile
/// with `read_only != true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsProfileConfig {
    /// Logical profile name matching `^[a-z][a-z0-9_-]{0,31}$`.
    pub name: String,
    /// Target 12-digit AWS account ID.
    pub account_id: String,
    /// AWS SSO role or permission-set name matching `^[A-Za-z0-9_+=,.@-]{1,64}$`.
    pub role_name: String,
    /// Target AWS region matching `^[a-z]{2}-[a-z0-9-]+-[0-9]$`.
    pub region: String,
    /// Explicit read-only attestation; must be `true`.
    pub read_only: bool,
}

impl AwsProfileConfig {
    /// Validates all profile fields and enforces `read_only == true`.
    pub fn validate(&self) -> Result<(), AwsGateError> {
        validate_profile_name(&self.name).map_err(|e| AwsGateError::Config(e.to_string()))?;
        validate_account_id(&self.account_id).map_err(|e| AwsGateError::Config(e.to_string()))?;
        validate_role_name(&self.role_name).map_err(|e| AwsGateError::Config(e.to_string()))?;
        validate_region(&self.region).map_err(|e| AwsGateError::Config(e.to_string()))?;
        if !self.read_only {
            return Err(AwsGateError::Config(format!(
                "profile '{}' must set read_only = true",
                self.name
            )));
        }
        Ok(())
    }
}

/// Validates a logical profile name against `^[a-z][a-z0-9_-]{0,31}$`.
pub fn validate_profile_name(name: &str) -> Result<(), AwsGateError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_NAME_LEN {
        return Err(AwsGateError::InvalidRequest(format!(
            "profile name must be 1..={MAX_PROFILE_NAME_LEN} ASCII characters"
        )));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(AwsGateError::InvalidRequest(
            "profile name must start with a lowercase ASCII letter".to_owned(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(AwsGateError::InvalidRequest(
            "profile name may contain only lowercase ASCII letters, digits, '_' and '-'".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an AWS account ID as exactly 12 ASCII digits.
pub fn validate_account_id(account_id: &str) -> Result<(), AwsGateError> {
    if account_id.len() != 12 || !account_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AwsGateError::InvalidRequest(
            "account_id must be exactly 12 ASCII digits".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an AWS SSO role or permission-set name against `^[A-Za-z0-9_+=,.@-]{1,64}$`.
pub fn validate_role_name(role_name: &str) -> Result<(), AwsGateError> {
    let bytes = role_name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ROLE_NAME_LEN {
        return Err(AwsGateError::InvalidRequest(format!(
            "role_name must be 1..={MAX_ROLE_NAME_LEN} ASCII characters"
        )));
    }
    if !bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
    }) {
        return Err(AwsGateError::InvalidRequest(
            "role_name contains unsupported characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an AWS region against `^[a-z]{2}-[a-z0-9-]+-[0-9]$`.
pub fn validate_region(region: &str) -> Result<(), AwsGateError> {
    let bytes = region.as_bytes();
    let valid = bytes.len() >= 6
        && bytes[0].is_ascii_lowercase()
        && bytes[1].is_ascii_lowercase()
        && bytes[2] == b'-'
        && bytes[bytes.len() - 2] == b'-'
        && bytes[bytes.len() - 1].is_ascii_digit()
        && bytes[3..bytes.len() - 2]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !valid {
        return Err(AwsGateError::InvalidRequest(
            "region must match ^[a-z]{2}-[a-z0-9-]+-[0-9]$".to_owned(),
        ));
    }
    Ok(())
}
