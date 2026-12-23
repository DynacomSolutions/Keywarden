//! Keywarden approval token signing, offline verification and shared test vectors.
//!
//! Tokens use PASETO v4.public (Ed25519) with a strict `{"kid":"<id>"}` footer
//! and an empty implicit assertion. See `docs/approval-token.md` for the full
//! specification.

pub mod accept;
pub mod claims;
pub mod error;
pub mod keyring;
mod paseto;
pub mod principal;
pub mod spend;
pub mod t3_ssh;

pub use claims::{
    format_utc_rfc3339, is_valid_key_id_segment, is_valid_key_id_value, is_valid_thread_id,
    parse_utc_rfc3339, GrantScope, GwsScope, TokenClaims, TokenFooter, TokenKind, VerifiedToken,
    VerifyOptions, DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_MAX_GRANT_MINUTES,
    DEFAULT_MAX_WINDOW_MINUTES, MAX_KEY_ID_VALUE_LEN, MAX_TARGET_THREADS, MAX_THREAD_ID_LEN,
    MIN_JTI_LEN, SUPPORTED_VERSION, T3_SSH_VERSION, TOKEN_LIFETIME_SECONDS,
};
pub use error::TokenError;
pub use keyring::{signing_key_from_hex, TrustedKey, TrustedKeyRing};
pub use paseto::PASETO_V4_PUBLIC_HEADER;
pub use principal::{derive_principal, AGENT_PRINCIPAL_PREFIX};
pub use spend::{spend_or_err, InMemoryNonceStore, NonceStore, SpendOutcome};

use ed25519_dalek::SigningKey;
use time::Duration;

/// Signs a validated [`TokenClaims`] payload into a PASETO v4.public token.
pub fn sign_token(
    signing_key: &SigningKey,
    kid: &str,
    claims: &TokenClaims,
) -> Result<String, TokenError> {
    sign_token_with_max_minutes(signing_key, kid, claims, DEFAULT_MAX_GRANT_MINUTES)
}

/// Signs a validated [`TokenClaims`] payload with a custom `max_grant_minutes` limit.
pub fn sign_token_with_max_minutes(
    signing_key: &SigningKey,
    kid: &str,
    claims: &TokenClaims,
    max_grant_minutes: u32,
) -> Result<String, TokenError> {
    if kid.is_empty() || kid.trim() != kid {
        return Err(TokenError::InvalidFooter(
            "kid must be non-empty and trimmed".to_owned(),
        ));
    }
    claims::validate_claims_structure(claims, max_grant_minutes)?;

    let footer = TokenFooter {
        kid: kid.to_owned(),
    };
    let footer_bytes =
        serde_json::to_vec(&footer).map_err(|e| TokenError::InvalidFooter(e.to_string()))?;
    let payload_bytes =
        serde_json::to_vec(claims).map_err(|e| TokenError::InvalidPayload(e.to_string()))?;

    Ok(paseto::sign_v4_public(
        signing_key,
        &payload_bytes,
        &footer_bytes,
    ))
}

/// Verifies a PASETO v4.public approval token offline against a [`TrustedKeyRing`].
pub fn verify_token(
    token: &str,
    keyring: &TrustedKeyRing,
    opts: &VerifyOptions,
) -> Result<VerifiedToken, TokenError> {
    let parsed = paseto::parse_v4_public(token)?;
    let footer = TokenFooter::parse_json(&parsed.footer)?;

    let trusted_key = keyring
        .get(&footer.kid)
        .ok_or_else(|| TokenError::UnknownKid(footer.kid.clone()))?;

    paseto::verify_v4_public(&parsed, &trusted_key.verifying_key)?;

    let claims: TokenClaims = serde_json::from_slice(&parsed.payload)
        .map_err(|e| TokenError::InvalidPayload(e.to_string()))?;

    let (iat, exp) = claims::validate_claims_structure(&claims, opts.max_grant_minutes)?;

    if claims.iss != trusted_key.iss {
        return Err(TokenError::IssuerMismatch {
            expected: trusted_key.iss.clone(),
            actual: claims.iss,
        });
    }

    let expected_aud = opts.expected_audience();
    if claims.aud != expected_aud {
        return Err(TokenError::AudienceMismatch {
            expected: expected_aud,
            actual: claims.aud,
        });
    }

    let request_bound = claims.version == T3_SSH_VERSION;
    let skew = Duration::seconds(if request_bound {
        0
    } else {
        opts.clock_skew_seconds
    });
    if iat > opts.now + skew {
        return Err(TokenError::IssuedInFuture);
    }
    let expired = if request_bound {
        opts.now >= exp
    } else {
        opts.now > exp + skew
    };
    if !opts.ignore_expiry && expired {
        return Err(TokenError::Expired);
    }

    if let Some(ref bound_key) = claims.key {
        if let Some(ref actual_key) = opts.expected_key_fingerprint {
            if bound_key != actual_key {
                return Err(TokenError::KeyMismatch);
            }
        }
    }

    Ok(VerifiedToken {
        kid: footer.kid,
        claims,
        iat,
        exp,
    })
}

/// Signs arbitrary raw JSON payload and footer bytes for negative test vector generation.
#[doc(hidden)]
pub fn sign_raw_for_vectors(signing_key: &SigningKey, payload: &[u8], footer: &[u8]) -> String {
    paseto::sign_v4_public(signing_key, payload, footer)
}
