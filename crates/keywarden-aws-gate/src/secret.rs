//! Redacted, zeroising credential types and file-backed SSO access token loader.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::AwsGateError;

/// Maximum byte length of an AWS SSO access token file (16 KiB).
pub const MAX_SSO_TOKEN_BYTES: usize = 16 * 1024;

/// Redacted, zeroising secret string for AWS temporary credential fields.
#[derive(Clone, PartialEq, Eq)]
pub struct AwsSecretValue {
    inner: Zeroizing<String>,
}

impl AwsSecretValue {
    /// Wraps a secret credential string.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(raw.into()),
        }
    }

    /// Returns the raw secret string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Returns `true` when the secret value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<String> for AwsSecretValue {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for AwsSecretValue {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for AwsSecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsSecretValue([REDACTED])")
    }
}

impl Serialize for AwsSecretValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.inner.as_str())
    }
}

impl<'de> Deserialize<'de> for AwsSecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

/// Short-lived temporary AWS credentials minted for a read-only SSO role.
///
/// `secret_access_key` and `session_token` are redacted in `Debug` output and
/// zeroised on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: AwsSecretValue,
    pub session_token: AwsSecretValue,
    #[serde(with = "crate::rfc3339_utc")]
    pub expires_at: OffsetDateTime,
    pub region: String,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("region", &self.region)
            .finish()
    }
}

/// Redacted, zeroising AWS SSO OIDC access token.
///
/// The token value never appears in `Debug` output or error messages and is
/// zeroised on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SsoAccessToken {
    inner: Zeroizing<String>,
}

impl SsoAccessToken {
    /// Validates and wraps an AWS SSO access token string.
    ///
    /// Rejects empty tokens, tokens exceeding [`MAX_SSO_TOKEN_BYTES`], and
    /// tokens containing whitespace or ASCII control characters to prevent
    /// HTTP header injection.
    pub fn new(raw: impl Into<String>) -> Result<Self, AwsGateError> {
        let mut s = Zeroizing::new(raw.into());
        let trimmed = s.trim_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            return Err(AwsGateError::Config(
                "SSO access token must not be empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_SSO_TOKEN_BYTES {
            return Err(AwsGateError::Config(
                "SSO access token exceeds maximum length".to_owned(),
            ));
        }
        if trimmed.bytes().any(|b| b < 0x21 || b == 0x7f) {
            return Err(AwsGateError::Config(
                "SSO access token contains invalid whitespace or control characters".to_owned(),
            ));
        }
        if trimmed.len() != s.len() {
            *s = trimmed.to_owned();
        }
        Ok(Self { inner: s })
    }

    /// Returns the raw SSO access token slice for HTTP header construction.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl fmt::Debug for SsoAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SsoAccessToken([REDACTED])")
    }
}

#[derive(Clone)]
struct CachedFileToken {
    mtime: Option<SystemTime>,
    len: u64,
    token: SsoAccessToken,
}

enum SsoTokenSourceInner {
    File {
        path: PathBuf,
        cache: Mutex<Option<CachedFileToken>>,
    },
    Static(SsoAccessToken),
}

/// Source for the AWS SSO OIDC access token.
///
/// File-backed sources cache the loaded token by `(mtime, len)` and reload
/// automatically when the token file is rotated on disk.
pub struct SsoTokenSource(SsoTokenSourceInner);

impl fmt::Debug for SsoTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            SsoTokenSourceInner::File { path, .. } => f
                .debug_struct("SsoTokenSource::File")
                .field("path", path)
                .field("token", &"[REDACTED]")
                .finish(),
            SsoTokenSourceInner::Static(_) => f.write_str("SsoTokenSource::Static([REDACTED])"),
        }
    }
}

impl SsoTokenSource {
    /// Creates a file-backed SSO access token source.
    #[must_use]
    pub fn from_file(path: impl Into<PathBuf>) -> Self {
        Self(SsoTokenSourceInner::File {
            path: path.into(),
            cache: Mutex::new(None),
        })
    }

    /// Creates a static in-memory SSO access token source.
    #[must_use]
    pub fn from_token(token: SsoAccessToken) -> Self {
        Self(SsoTokenSourceInner::Static(token))
    }

    /// Loads the current [`SsoAccessToken`], refreshing from disk when the file changes.
    pub fn load(&self) -> Result<SsoAccessToken, AwsGateError> {
        match &self.0 {
            SsoTokenSourceInner::Static(token) => Ok(token.clone()),
            SsoTokenSourceInner::File { path, cache } => load_cached_file_token(path, cache),
        }
    }
}

fn load_cached_file_token(
    path: &Path,
    cache: &Mutex<Option<CachedFileToken>>,
) -> Result<SsoAccessToken, AwsGateError> {
    let meta = fs::metadata(path).map_err(|_| {
        AwsGateError::BackendUnavailable("failed to stat SSO access token file".to_owned())
    })?;
    let mtime = meta.modified().ok();
    let len = meta.len();

    if len > MAX_SSO_TOKEN_BYTES as u64 {
        return Err(AwsGateError::Config(
            "SSO access token file exceeds maximum size".to_owned(),
        ));
    }

    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *guard {
            if cached.mtime.is_some() && cached.mtime == mtime && cached.len == len {
                return Ok(cached.token.clone());
            }
        }
    }

    let raw = fs::read_to_string(path).map_err(|_| {
        AwsGateError::BackendUnavailable("failed to read SSO access token file".to_owned())
    })?;
    let token = SsoAccessToken::new(raw)?;

    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(CachedFileToken {
        mtime,
        len,
        token: token.clone(),
    });
    Ok(token)
}
