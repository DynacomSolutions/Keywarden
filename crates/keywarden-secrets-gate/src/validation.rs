//! Fail-closed request validation for `keywarden-secrets-gate`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::SecretsGateError;
use crate::token::{PodToken, SecretValue};

/// Maximum permitted length of a project identifier.
pub const MAX_PROJECT_LEN: usize = 64;
/// Maximum permitted length of a secret key name.
pub const MAX_KEY_LEN: usize = 128;
/// Maximum number of secret keys allowed in a single request.
pub const MAX_KEYS: usize = 16;
/// Maximum total byte size of secret values in a single write request (64 KiB).
pub const MAX_WRITE_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum byte length of a caller pod token (16 KiB).
pub const MAX_POD_TOKEN_BYTES: usize = 16 * 1024;

/// Supported secret delivery actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretAction {
    /// Read one or more secret values. Accepts `"read"` and `"get"`.
    #[serde(alias = "get")]
    Read,
    /// Write one or more secret values. Accepts `"write"` and `"set"`.
    #[serde(alias = "set")]
    Write,
}

/// Unvalidated relay request submitted to [`crate::service::SecretsGateService`].
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretRelayRequest {
    pub action: SecretAction,
    pub project: String,
    pub keys: Vec<String>,
    pub pod_token: PodToken,
    #[serde(default)]
    pub values: BTreeMap<String, SecretValue>,
}

impl fmt::Debug for SecretRelayRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRelayRequest")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("keys", &self.keys)
            .field("pod_token", &"[REDACTED]")
            .field("value_count", &self.values.len())
            .finish()
    }
}

/// Validated secret relay request passed to [`crate::backend::SecretsBackend`].
#[derive(Clone)]
pub struct ValidatedSecretRequest {
    action: SecretAction,
    project: String,
    keys: Vec<String>,
    pod_token: PodToken,
    values: BTreeMap<String, SecretValue>,
}

impl fmt::Debug for ValidatedSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSecretRequest")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("keys", &self.keys)
            .field("pod_token", &"[REDACTED]")
            .field("value_count", &self.values.len())
            .finish()
    }
}

impl ValidatedSecretRequest {
    /// Returns the validated action.
    #[must_use]
    pub const fn action(&self) -> SecretAction {
        self.action
    }

    /// Returns the validated project name.
    #[must_use]
    pub fn project(&self) -> &str {
        &self.project
    }

    /// Returns the validated list of unique secret key names.
    #[must_use]
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Returns the validated caller pod token.
    #[must_use]
    pub fn pod_token(&self) -> &PodToken {
        &self.pod_token
    }

    /// Returns the validated map of key-value pairs for write operations.
    #[must_use]
    pub fn values(&self) -> &BTreeMap<String, SecretValue> {
        &self.values
    }
}

/// Validates a project name against `^[a-zA-Z0-9._-]{1,64}$` and rejects `.` and `..`.
pub fn validate_project(project: &str) -> Result<(), SecretsGateError> {
    if project.is_empty() || project.len() > MAX_PROJECT_LEN {
        return Err(SecretsGateError::InvalidRequest(
            "project must be between 1 and 64 ASCII characters".to_owned(),
        ));
    }
    if project == "." || project == ".." {
        return Err(SecretsGateError::InvalidRequest(
            "project must not be '.' or '..'".to_owned(),
        ));
    }
    if !project
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SecretsGateError::InvalidRequest(
            "project must match ^[a-zA-Z0-9._-]{1,64}$".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a single secret key name against `^[A-Z0-9_][A-Z0-9_.-]{0,127}$`.
pub fn validate_key(key: &str) -> Result<(), SecretsGateError> {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_KEY_LEN {
        return Err(SecretsGateError::InvalidRequest(
            "secret key must be between 1 and 128 ASCII characters".to_owned(),
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first.is_ascii_digit() || first == b'_') {
        return Err(SecretsGateError::InvalidRequest(
            "secret key must start with A-Z, 0-9, or '_'".to_owned(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(SecretsGateError::InvalidRequest(
            "secret key must match ^[A-Z0-9_][A-Z0-9_.-]{0,127}$".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a list of secret keys: non-empty, at most [`MAX_KEYS`], unique, and valid syntax.
pub fn validate_keys(keys: &[String]) -> Result<(), SecretsGateError> {
    if keys.is_empty() {
        return Err(SecretsGateError::InvalidRequest(
            "keys must not be empty".to_owned(),
        ));
    }
    if keys.len() > MAX_KEYS {
        return Err(SecretsGateError::InvalidRequest(format!(
            "keys must contain at most {MAX_KEYS} entries"
        )));
    }
    let mut seen = BTreeSet::new();
    for key in keys {
        validate_key(key)?;
        if !seen.insert(key.as_str()) {
            return Err(SecretsGateError::InvalidRequest(
                "keys must not contain duplicates".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates a caller pod token: non-empty, bounded length, and free of control characters.
pub fn validate_pod_token(token: &PodToken) -> Result<(), SecretsGateError> {
    let s = token.as_str();
    if s.is_empty() {
        return Err(SecretsGateError::InvalidRequest(
            "pod_token must not be empty".to_owned(),
        ));
    }
    if s.len() > MAX_POD_TOKEN_BYTES {
        return Err(SecretsGateError::InvalidRequest(
            "pod_token exceeds maximum length".to_owned(),
        ));
    }
    if s.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(SecretsGateError::InvalidRequest(
            "pod_token contains invalid whitespace or control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a complete [`SecretRelayRequest`] and returns a [`ValidatedSecretRequest`].
pub fn validate_request(
    req: SecretRelayRequest,
) -> Result<ValidatedSecretRequest, SecretsGateError> {
    validate_project(&req.project)?;
    validate_keys(&req.keys)?;
    validate_pod_token(&req.pod_token)?;

    match req.action {
        SecretAction::Read => {
            if !req.values.is_empty() {
                return Err(SecretsGateError::InvalidRequest(
                    "read requests must not include values".to_owned(),
                ));
            }
        }
        SecretAction::Write => {
            if req.values.is_empty() {
                return Err(SecretsGateError::InvalidRequest(
                    "write requests must include values".to_owned(),
                ));
            }
            if req.values.len() != req.keys.len() {
                return Err(SecretsGateError::InvalidRequest(
                    "write values must match requested keys".to_owned(),
                ));
            }
            let mut total_bytes = 0usize;
            for key in &req.keys {
                let value = req.values.get(key).ok_or_else(|| {
                    SecretsGateError::InvalidRequest(
                        "write values must provide a value for every requested key".to_owned(),
                    )
                })?;
                total_bytes = total_bytes.saturating_add(value.len());
                if total_bytes > MAX_WRITE_PAYLOAD_BYTES {
                    return Err(SecretsGateError::InvalidRequest(format!(
                        "write values exceed {MAX_WRITE_PAYLOAD_BYTES} byte limit"
                    )));
                }
            }
        }
    }

    Ok(ValidatedSecretRequest {
        action: req.action,
        project: req.project,
        keys: req.keys,
        pod_token: req.pod_token,
        values: req.values,
    })
}
