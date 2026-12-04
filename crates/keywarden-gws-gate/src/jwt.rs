//! RS256 JWT assertion signing for Google OAuth2 domain-wide delegation.

use std::fmt;
use std::io::Cursor;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::GwsGateError;
use crate::secret::PrivateKeyPem;

/// Default lifetime of a signed JWT bearer assertion (3600 seconds / 1 hour).
pub const DEFAULT_JWT_TTL_SECS: i64 = 3600;

/// JWT header for RS256 service-account assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
}

/// JWT claims for Google OAuth2 domain-wide delegation bearer assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    /// Service account issuer email (`client_email`).
    pub iss: String,
    /// Delegated Workspace user email.
    pub sub: String,
    /// Space-delimited OAuth2 scope list.
    pub scope: String,
    /// OAuth2 token endpoint URI.
    pub aud: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: i64,
    /// Expiry Unix timestamp in seconds (`iat + 3600`).
    pub exp: i64,
}

/// Parsed PKCS#8 RSA key pair for signing RS256 JWT assertions.
///
/// Private key material never appears in `Debug` output.
pub struct RsaSigner {
    key_pair: RsaKeyPair,
    rng: SystemRandom,
}

impl fmt::Debug for RsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RsaSigner([REDACTED])")
    }
}

impl RsaSigner {
    /// Parses a PKCS#8 RSA private key from a [`PrivateKeyPem`].
    ///
    /// Error messages never expose PEM or DER key material.
    pub fn from_pkcs8_pem(pem: &PrivateKeyPem) -> Result<Self, GwsGateError> {
        let mut cursor = Cursor::new(pem.as_str().as_bytes());
        let mut iter = rustls_pemfile::pkcs8_private_keys(&mut cursor);

        let first = match iter.next() {
            Some(Ok(der)) => der,
            Some(Err(_)) | None => {
                return Err(GwsGateError::Config(
                    "failed to decode PKCS#8 RSA private key PEM".to_owned(),
                ));
            }
        };

        if iter.next().is_some() {
            return Err(GwsGateError::Config(
                "private_key_pem must contain exactly one PKCS#8 private key".to_owned(),
            ));
        }

        let key_pair = RsaKeyPair::from_pkcs8(first.secret_pkcs8_der()).map_err(|_| {
            GwsGateError::Config(
                "invalid PKCS#8 RSA private key (must be >= 2048-bit RSA)".to_owned(),
            )
        })?;

        Ok(Self {
            key_pair,
            rng: SystemRandom::new(),
        })
    }

    /// Returns the raw RSA public key DER bytes (`RSAPublicKey`) for signature verification.
    #[must_use]
    pub fn public_key_der(&self) -> &[u8] {
        self.key_pair.public().as_ref()
    }

    /// Signs `claims` into a compact RS256 JWT (`header.payload.signature`).
    pub fn sign_assertion(&self, claims: &JwtClaims) -> Result<Zeroizing<String>, GwsGateError> {
        let header = JwtHeader {
            alg: "RS256".to_owned(),
            typ: "JWT".to_owned(),
        };
        let header_json = serde_json::to_vec(&header)
            .map_err(|_| GwsGateError::Signing("failed to serialise JWT header".to_owned()))?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(|_| GwsGateError::Signing("failed to serialise JWT claims".to_owned()))?;

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_json);

        let mut signing_input = Zeroizing::new(format!("{header_b64}.{claims_b64}"));
        let mut sig = vec![0u8; self.key_pair.public().modulus_len()];
        self.key_pair
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_input.as_bytes(),
                &mut sig,
            )
            .map_err(|_| GwsGateError::Signing("RSA PKCS#1 SHA-256 signing failed".to_owned()))?;

        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
        signing_input.push('.');
        signing_input.push_str(&sig_b64);
        Ok(signing_input)
    }
}
