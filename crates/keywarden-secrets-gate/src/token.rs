//! Redacted, zeroising credential types and file-backed gate token loader.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::SecretsGateError;

/// Maximum byte length of a gate bearer token file (16 KiB).
pub const MAX_GATE_TOKEN_BYTES: usize = 16 * 1024;

/// Redacted, zeroising upstream secrets-broker bearer token.
///
/// The token value never appears in `Debug` output and is zeroised on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct GateToken {
    inner: Zeroizing<String>,
}

impl GateToken {
    /// Validates and wraps a bearer token string.
    ///
    /// Rejects empty tokens, tokens exceeding [`MAX_GATE_TOKEN_BYTES`], and
    /// tokens containing ASCII control characters to prevent header injection.
    pub fn new(raw: impl Into<String>) -> Result<Self, SecretsGateError> {
        let mut s = Zeroizing::new(raw.into());
        let trimmed = s.trim_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            return Err(SecretsGateError::Config(
                "gate token must not be empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_GATE_TOKEN_BYTES {
            return Err(SecretsGateError::Config(
                "gate token exceeds maximum length".to_owned(),
            ));
        }
        if trimmed.bytes().any(|b| b < 0x21 || b == 0x7f) {
            return Err(SecretsGateError::Config(
                "gate token contains invalid whitespace or control characters".to_owned(),
            ));
        }
        if trimmed.len() != s.len() {
            *s = trimmed.to_owned();
        }
        Ok(Self { inner: s })
    }

    /// Returns the raw bearer token slice for HTTP authorisation header construction.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl fmt::Debug for GateToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GateToken([REDACTED])")
    }
}

/// Redacted, zeroising caller pod projected token forwarded in `X-Pod-Token`.
#[derive(Clone, PartialEq, Eq)]
pub struct PodToken {
    inner: Zeroizing<String>,
}

impl PodToken {
    /// Wraps a raw pod token string. Validation is performed by [`crate::validation::validate_pod_token`].
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(raw.into()),
        }
    }

    /// Returns the raw pod token slice for HTTP header forwarding.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Returns the byte length of the pod token.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the pod token is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for PodToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PodToken([REDACTED])")
    }
}

impl Serialize for PodToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.inner.as_str())
    }
}

impl<'de> Deserialize<'de> for PodToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

/// Redacted, zeroising secret value transported in write requests and read responses.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    inner: Zeroizing<String>,
}

impl SecretValue {
    /// Wraps a secret value string.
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

    /// Returns the byte length of the secret value.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the secret value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretValue {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

impl Serialize for SecretValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.inner.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

#[derive(Clone)]
struct CachedFileToken {
    mtime: Option<SystemTime>,
    len: u64,
    token: GateToken,
}

enum GateTokenSourceInner {
    File {
        path: PathBuf,
        cache: Mutex<Option<CachedFileToken>>,
    },
    Static(GateToken),
}

/// Source for the upstream secrets-broker bearer token.
///
/// File-backed sources cache the loaded token by `(mtime, len)` and reload
/// automatically when the token file is rotated on disk.
pub struct GateTokenSource(GateTokenSourceInner);

impl fmt::Debug for GateTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            GateTokenSourceInner::File { path, .. } => f
                .debug_struct("GateTokenSource::File")
                .field("path", path)
                .field("token", &"[REDACTED]")
                .finish(),
            GateTokenSourceInner::Static(_) => f.write_str("GateTokenSource::Static([REDACTED])"),
        }
    }
}

impl GateTokenSource {
    /// Creates a file-backed token source.
    #[must_use]
    pub fn from_file(path: impl Into<PathBuf>) -> Self {
        Self(GateTokenSourceInner::File {
            path: path.into(),
            cache: Mutex::new(None),
        })
    }

    /// Creates a static in-memory token source.
    #[must_use]
    pub fn from_token(token: GateToken) -> Self {
        Self(GateTokenSourceInner::Static(token))
    }

    /// Loads the current [`GateToken`], refreshing from disk when the file changes.
    pub fn load(&self) -> Result<GateToken, SecretsGateError> {
        match &self.0 {
            GateTokenSourceInner::Static(token) => Ok(token.clone()),
            GateTokenSourceInner::File { path, cache } => load_cached_file_token(path, cache),
        }
    }
}

fn load_cached_file_token(
    path: &Path,
    cache: &Mutex<Option<CachedFileToken>>,
) -> Result<GateToken, SecretsGateError> {
    let meta = fs::metadata(path).map_err(|_| {
        SecretsGateError::BackendUnavailable("failed to stat gate token file".to_owned())
    })?;
    let mtime = meta.modified().ok();
    let len = meta.len();

    if len > MAX_GATE_TOKEN_BYTES as u64 {
        return Err(SecretsGateError::Config(
            "gate token file exceeds maximum size".to_owned(),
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
        SecretsGateError::BackendUnavailable("failed to read gate token file".to_owned())
    })?;
    let token = GateToken::new(raw)?;

    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(CachedFileToken {
        mtime,
        len,
        token: token.clone(),
    });
    Ok(token)
}
