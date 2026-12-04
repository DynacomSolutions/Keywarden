//! Account configuration, service-account JSON loader, and validation for `keywarden-gws-gate`.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::GwsGateError;
use crate::secret::PrivateKeyPem;

/// Default Google OAuth2 token endpoint URI.
pub const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// Maximum byte length of an account name.
pub const MAX_ACCOUNT_NAME_LEN: usize = 32;
/// Maximum byte size of a Google service-account JSON key file (128 KiB).
pub const MAX_SERVICE_ACCOUNT_FILE_BYTES: u64 = 128 * 1024;
/// Maximum number of scopes allowed in a single scope list.
pub const MAX_SCOPES: usize = 64;

/// Access level for a Google Workspace token mint request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GwsAccessLevel {
    /// Read-only Workspace scopes.
    #[serde(rename = "readonly")]
    ReadOnly,
    /// Read-write Workspace scopes.
    #[serde(rename = "readwrite")]
    ReadWrite,
}

impl GwsAccessLevel {
    /// Returns the canonical wire label (`"readonly"` or `"readwrite"`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "readonly",
            Self::ReadWrite => "readwrite",
        }
    }
}

/// Subset of fields parsed from a standard Google Service Account JSON key file.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountKeyFile {
    /// Service account issuer email (`client_email`).
    pub client_email: String,
    /// PKCS#8 RSA private key in PEM format (`private_key`).
    pub private_key: PrivateKeyPem,
    /// Optional OAuth2 token endpoint URI (`token_uri`).
    #[serde(default)]
    pub token_uri: Option<String>,
}

impl ServiceAccountKeyFile {
    /// Parses a Google Service Account JSON key payload from a string.
    ///
    /// Error messages never echo the input JSON or private key material.
    pub fn from_json_str(raw: &str) -> Result<Self, GwsGateError> {
        let parsed: Self = serde_json::from_str(raw).map_err(|_| {
            GwsGateError::Config(
                "failed to parse service-account JSON key (expected client_email and private_key)"
                    .to_owned(),
            )
        })?;
        validate_email(&parsed.client_email, "client_email")?;
        if let Some(ref uri) = parsed.token_uri {
            if !uri.is_empty() {
                validate_token_uri(uri)?;
            }
        }
        Ok(parsed)
    }

    /// Reads and parses a Google Service Account JSON key file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GwsGateError> {
        let path = path.as_ref();
        let meta = fs::metadata(path).map_err(|e| {
            GwsGateError::Config(format!(
                "stat service-account key file '{}': {e}",
                path.display()
            ))
        })?;
        if meta.len() > MAX_SERVICE_ACCOUNT_FILE_BYTES {
            return Err(GwsGateError::Config(
                "service-account key file exceeds maximum size".to_owned(),
            ));
        }
        let raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
            GwsGateError::Config(format!(
                "read service-account key file '{}': {e}",
                path.display()
            ))
        })?);
        Self::from_json_str(&raw)
    }

    /// Returns the configured `token_uri`, falling back to [`DEFAULT_TOKEN_URI`].
    #[must_use]
    pub fn resolved_token_uri(&self) -> String {
        match self.token_uri.as_deref() {
            Some(uri) if !uri.trim().is_empty() => uri.trim().to_owned(),
            _ => DEFAULT_TOKEN_URI.to_owned(),
        }
    }
}

/// Configuration for one delegated Google Workspace account.
#[derive(Debug, Clone, Deserialize)]
pub struct GwsAccountConfig {
    /// Logical account name matching `^[a-z][a-z0-9_-]{0,31}$`.
    pub name: String,
    /// Delegated Workspace user email (`sub` claim).
    pub email: String,
    /// Service account email (`iss` claim).
    pub client_email: String,
    /// PKCS#8 RSA private key PEM wrapped in a zeroising/redacted type.
    pub private_key_pem: PrivateKeyPem,
    /// OAuth2 token endpoint URI (`aud` claim and HTTP POST target).
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
    /// Permitted OAuth2 scopes for [`GwsAccessLevel::ReadOnly`].
    #[serde(default)]
    pub readonly_scopes: Vec<String>,
    /// Permitted OAuth2 scopes for [`GwsAccessLevel::ReadWrite`].
    #[serde(default)]
    pub readwrite_scopes: Vec<String>,
}

fn default_token_uri() -> String {
    DEFAULT_TOKEN_URI.to_owned()
}

impl GwsAccountConfig {
    /// Builds a [`GwsAccountConfig`] from a parsed [`ServiceAccountKeyFile`].
    pub fn from_service_account_key(
        name: impl Into<String>,
        email: impl Into<String>,
        key_file: ServiceAccountKeyFile,
        readonly_scopes: Vec<String>,
        readwrite_scopes: Vec<String>,
    ) -> Result<Self, GwsGateError> {
        let token_uri = key_file.resolved_token_uri();
        let cfg = Self {
            name: name.into(),
            email: email.into(),
            client_email: key_file.client_email,
            private_key_pem: key_file.private_key,
            token_uri,
            readonly_scopes,
            readwrite_scopes,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Builds a [`GwsAccountConfig`] by parsing a Google Service Account JSON string.
    pub fn from_service_account_json(
        name: impl Into<String>,
        email: impl Into<String>,
        json: &str,
        readonly_scopes: Vec<String>,
        readwrite_scopes: Vec<String>,
    ) -> Result<Self, GwsGateError> {
        let key_file = ServiceAccountKeyFile::from_json_str(json)?;
        Self::from_service_account_key(name, email, key_file, readonly_scopes, readwrite_scopes)
    }

    /// Builds a [`GwsAccountConfig`] by loading a Google Service Account JSON file from disk.
    pub fn from_service_account_file(
        name: impl Into<String>,
        email: impl Into<String>,
        path: impl AsRef<Path>,
        readonly_scopes: Vec<String>,
        readwrite_scopes: Vec<String>,
    ) -> Result<Self, GwsGateError> {
        let key_file = ServiceAccountKeyFile::from_file(path)?;
        Self::from_service_account_key(name, email, key_file, readonly_scopes, readwrite_scopes)
    }

    /// Validates all account fields.
    pub fn validate(&self) -> Result<(), GwsGateError> {
        validate_account_name(&self.name)?;
        validate_email(&self.email, "email")?;
        validate_email(&self.client_email, "client_email")?;
        validate_token_uri(&self.token_uri)?;
        validate_scope_list(&self.readonly_scopes, "readonly_scopes")?;
        validate_scope_list(&self.readwrite_scopes, "readwrite_scopes")?;
        Ok(())
    }

    /// Returns the configured scopes for the requested access level.
    #[must_use]
    pub fn scopes_for(&self, access: GwsAccessLevel) -> &[String] {
        match access {
            GwsAccessLevel::ReadOnly => &self.readonly_scopes,
            GwsAccessLevel::ReadWrite => &self.readwrite_scopes,
        }
    }
}

/// Validates an account name against `^[a-z][a-z0-9_-]{0,31}$`.
pub fn validate_account_name(name: &str) -> Result<(), GwsGateError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ACCOUNT_NAME_LEN {
        return Err(GwsGateError::InvalidRequest(format!(
            "account name must be 1..={MAX_ACCOUNT_NAME_LEN} ASCII characters"
        )));
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err(GwsGateError::InvalidRequest(
            "account name must start with a lowercase ASCII letter".to_owned(),
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(GwsGateError::InvalidRequest(
            "account name may contain only lowercase ASCII letters, digits, '_' and '-'".to_owned(),
        ));
    }
    Ok(())
}

fn validate_email(value: &str, field: &str) -> Result<(), GwsGateError> {
    if value.is_empty() || value.len() > 254 {
        return Err(GwsGateError::Config(format!(
            "{field} must be 1..=254 characters"
        )));
    }
    if value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(GwsGateError::Config(format!(
            "{field} must not contain whitespace or control characters"
        )));
    }
    let Some((local, domain)) = value.split_once('@') else {
        return Err(GwsGateError::Config(format!("{field} must contain '@'")));
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(GwsGateError::Config(format!(
            "{field} must be a valid email address"
        )));
    }
    Ok(())
}

fn validate_token_uri(uri: &str) -> Result<(), GwsGateError> {
    if uri.is_empty() || uri.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(GwsGateError::Config(
            "token_uri must be non-empty and contain no whitespace or control characters"
                .to_owned(),
        ));
    }
    if !uri.starts_with("https://") && !uri.starts_with("http://") {
        return Err(GwsGateError::Config(
            "token_uri must start with 'https://' or 'http://'".to_owned(),
        ));
    }
    if uri.contains('?') || uri.contains('#') {
        return Err(GwsGateError::Config(
            "token_uri must not contain query or fragment components".to_owned(),
        ));
    }
    Ok(())
}

fn validate_scope_list(scopes: &[String], field: &str) -> Result<(), GwsGateError> {
    if scopes.len() > MAX_SCOPES {
        return Err(GwsGateError::Config(format!(
            "{field} exceeds maximum of {MAX_SCOPES} scopes"
        )));
    }
    for scope in scopes {
        if scope.is_empty() || scope.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(GwsGateError::Config(format!(
                "{field} entries must be non-empty and contain no whitespace or control characters"
            )));
        }
    }
    Ok(())
}
