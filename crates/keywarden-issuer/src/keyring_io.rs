//! JSON loading and formatting for [`TrustedKeyRing`].

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use keywarden_token::{TrustedKey, TrustedKeyRing};
use serde::{Deserialize, Serialize};

use crate::backend::PublicKeyMetadata;
use crate::error::IssuerError;

/// Single trusted key entry in a JSON keyring file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRingEntry {
    /// Key identifier carried in token footers.
    pub kid: String,
    /// Issuer identifier authorised for this key.
    pub iss: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    /// Base64url-encoded 32-byte Ed25519 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_base64url: Option<String>,
}

/// Wrapper object format matching `v1-approval-tokens.json` (`{"keys": [...]}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRingDocument {
    /// List of trusted keys.
    pub keys: Vec<KeyRingEntry>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeyRingFileFormat {
    Document(KeyRingDocument),
    List(Vec<KeyRingEntry>),
}

/// Loads a [`TrustedKeyRing`] from a JSON file.
///
/// Accepts either `{"keys": [...]}` (the format used in the shared test
/// vectors) or a bare JSON array `[...]`.
pub fn load_keyring(path: &Path) -> Result<TrustedKeyRing, IssuerError> {
    let raw = fs::read_to_string(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_keyring_json(&raw)
}

/// Parses a [`TrustedKeyRing`] from a JSON string.
pub fn parse_keyring_json(raw: &str) -> Result<TrustedKeyRing, IssuerError> {
    let parsed: KeyRingFileFormat =
        serde_json::from_str(raw).map_err(|e| IssuerError::InvalidKeyRing(e.to_string()))?;
    let entries = match parsed {
        KeyRingFileFormat::Document(doc) => doc.keys,
        KeyRingFileFormat::List(list) => list,
    };

    let mut ring = TrustedKeyRing::new();
    let mut seen_kids = HashSet::new();
    for entry in entries {
        let key = match (
            entry.public_key_hex.as_deref(),
            entry.public_key_base64url.as_deref(),
        ) {
            (Some(hex_key), Some(b64_key)) => {
                let from_hex = TrustedKey::from_hex(&entry.kid, &entry.iss, hex_key)?;
                let from_b64 = TrustedKey::from_base64url(&entry.kid, &entry.iss, b64_key)?;
                if from_hex.verifying_key != from_b64.verifying_key {
                    return Err(IssuerError::InvalidKeyRing(format!(
                        "key {} has conflicting public_key_hex and public_key_base64url",
                        entry.kid
                    )));
                }
                from_hex
            }
            (Some(hex_key), None) => TrustedKey::from_hex(&entry.kid, &entry.iss, hex_key)?,
            (None, Some(b64_key)) => TrustedKey::from_base64url(&entry.kid, &entry.iss, b64_key)?,
            (None, None) => {
                return Err(IssuerError::InvalidKeyRing(format!(
                    "key {} must set public_key_hex or public_key_base64url",
                    entry.kid
                )));
            }
        };
        if !seen_kids.insert(key.kid.clone()) {
            return Err(IssuerError::InvalidKeyRing(format!(
                "duplicate kid in keyring: {}",
                key.kid
            )));
        }
        ring.insert(key)?;
    }

    if ring.is_empty() {
        return Err(IssuerError::InvalidKeyRing(
            "keyring must contain at least one trusted key".to_owned(),
        ));
    }

    Ok(ring)
}

/// Formats a [`PublicKeyMetadata`] as a `TrustedKeyRing` JSON snippet.
pub fn format_keyring_snippet(meta: &PublicKeyMetadata) -> Result<String, IssuerError> {
    let doc = KeyRingDocument {
        keys: vec![KeyRingEntry {
            kid: meta.kid.clone(),
            iss: meta.iss.clone(),
            public_key_hex: Some(meta.public_key_hex.clone()),
            public_key_base64url: None,
        }],
    };
    serde_json::to_string_pretty(&doc).map_err(|e| IssuerError::InvalidKeyRing(e.to_string()))
}
