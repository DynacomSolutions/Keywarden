//! Redacted, zeroising credential types for `keywarden-gws-gate`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::GwsGateError;

/// Maximum byte length of a PKCS#8 RSA private key PEM (64 KiB).
pub const MAX_PRIVATE_KEY_PEM_BYTES: usize = 64 * 1024;

/// Redacted, zeroising PKCS#8 RSA private key PEM string.
///
/// The key material never appears in `Debug` output and is zeroised on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKeyPem {
    inner: Zeroizing<String>,
}

impl PrivateKeyPem {
    /// Validates and wraps a PEM-encoded PKCS#8 private key string.
    pub fn new(raw: impl Into<String>) -> Result<Self, GwsGateError> {
        let s = Zeroizing::new(raw.into());
        if s.trim().is_empty() {
            return Err(GwsGateError::Config(
                "private_key_pem must not be empty".to_owned(),
            ));
        }
        if s.len() > MAX_PRIVATE_KEY_PEM_BYTES {
            return Err(GwsGateError::Config(
                "private_key_pem exceeds maximum size".to_owned(),
            ));
        }
        Ok(Self { inner: s })
    }

    /// Returns the raw PEM string slice for PKCS#8 key parsing.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl fmt::Debug for PrivateKeyPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKeyPem([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for PrivateKeyPem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::new(s).map_err(|_| serde::de::Error::custom("invalid private_key_pem"))
    }
}

/// Redacted, zeroising OAuth2 access token returned by the token endpoint.
///
/// The token value never appears in `Debug` output and is zeroised on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken {
    inner: Zeroizing<String>,
}

impl AccessToken {
    /// Wraps a raw access token string.
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(raw.into()),
        }
    }

    /// Returns the raw access token slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }

    /// Returns the byte length of the access token.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the access token is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl From<String> for AccessToken {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for AccessToken {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken([REDACTED])")
    }
}

impl Serialize for AccessToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.inner.as_str())
    }
}

impl<'de> Deserialize<'de> for AccessToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}
