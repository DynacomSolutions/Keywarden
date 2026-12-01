use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::error::TokenError;

/// A single trusted issuer public key bound to a `kid` and an expected `iss`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// Key identifier carried in the token footer (`{"kid":"..."}`).
    pub kid: String,
    /// Issuer identifier that this key is authorised to sign for.
    pub iss: String,
    /// Ed25519 verifying key.
    pub verifying_key: VerifyingKey,
}

impl TrustedKey {
    /// Creates a trusted key entry from a raw 32-byte Ed25519 public key.
    pub fn from_bytes(
        kid: impl Into<String>,
        iss: impl Into<String>,
        public_key_bytes: [u8; 32],
    ) -> Result<Self, TokenError> {
        let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
            .map_err(|_| TokenError::KeyFormat("invalid Ed25519 public key bytes"))?;
        Ok(Self {
            kid: kid.into(),
            iss: iss.into(),
            verifying_key,
        })
    }

    /// Creates a trusted key entry from a hex-encoded 32-byte Ed25519 public key.
    pub fn from_hex(
        kid: impl Into<String>,
        iss: impl Into<String>,
        public_key_hex: &str,
    ) -> Result<Self, TokenError> {
        let bytes = hex::decode(public_key_hex)
            .map_err(|_| TokenError::KeyFormat("invalid hex in public key"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| TokenError::KeyFormat("public key must be 32 bytes"))?;
        Self::from_bytes(kid, iss, arr)
    }

    /// Creates a trusted key entry from a base64url-no-pad 32-byte Ed25519 public key.
    pub fn from_base64url(
        kid: impl Into<String>,
        iss: impl Into<String>,
        public_key_b64: &str,
    ) -> Result<Self, TokenError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(public_key_b64)
            .map_err(|_| TokenError::KeyFormat("invalid base64url in public key"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| TokenError::KeyFormat("public key must be 32 bytes"))?;
        Self::from_bytes(kid, iss, arr)
    }
}

/// Parses a hex-encoded 32-byte Ed25519 seed into a [`SigningKey`].
pub fn signing_key_from_hex(seed_hex: &str) -> Result<SigningKey, TokenError> {
    let bytes =
        hex::decode(seed_hex).map_err(|_| TokenError::KeyFormat("invalid hex in signing seed"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TokenError::KeyFormat("signing seed must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Set of trusted issuer public keys indexed by `kid` for zero-downtime key rotation.
#[derive(Debug, Default, Clone)]
pub struct TrustedKeyRing {
    keys: BTreeMap<String, TrustedKey>,
}

impl TrustedKeyRing {
    /// Creates an empty key ring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a trusted key by its `kid`.
    pub fn insert(&mut self, key: TrustedKey) -> Result<(), TokenError> {
        if key.kid.is_empty() || key.kid.trim() != key.kid {
            return Err(TokenError::InvalidClaim(
                "kid must be non-empty and trimmed",
            ));
        }
        if key.iss.is_empty() || key.iss.trim() != key.iss {
            return Err(TokenError::InvalidClaim(
                "iss must be non-empty and trimmed",
            ));
        }
        self.keys.insert(key.kid.clone(), key);
        Ok(())
    }

    /// Removes a retired key by `kid`.
    pub fn remove(&mut self, kid: &str) -> Option<TrustedKey> {
        self.keys.remove(kid)
    }

    /// Looks up a trusted key by `kid`.
    #[must_use]
    pub fn get(&self, kid: &str) -> Option<&TrustedKey> {
        self.keys.get(kid)
    }

    /// Returns the number of trusted keys in the ring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` when the key ring has no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
