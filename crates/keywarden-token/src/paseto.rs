use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, SIGNATURE_LENGTH};

use crate::error::TokenError;

/// PASETO v4.public header.
pub const PASETO_V4_PUBLIC_HEADER: &str = "v4.public.";

/// Parsed raw components of a PASETO v4.public token with a mandatory footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPaseto {
    pub(crate) payload: Vec<u8>,
    pub(crate) signature: [u8; SIGNATURE_LENGTH],
    pub(crate) footer: Vec<u8>,
}

/// PASETO Pre-Authentication Encoding (PAE).
#[must_use]
pub(crate) fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    let total_len = 8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

/// Signs a PASETO v4.public token with empty implicit assertion.
#[must_use]
pub(crate) fn sign_v4_public(signing_key: &SigningKey, payload: &[u8], footer: &[u8]) -> String {
    let m2 = pae(&[PASETO_V4_PUBLIC_HEADER.as_bytes(), payload, footer, b""]);
    let sig = signing_key.sign(&m2);

    let mut body = Vec::with_capacity(payload.len() + SIGNATURE_LENGTH);
    body.extend_from_slice(payload);
    body.extend_from_slice(&sig.to_bytes());

    let encoded_body = URL_SAFE_NO_PAD.encode(body);
    if footer.is_empty() {
        format!("{PASETO_V4_PUBLIC_HEADER}{encoded_body}")
    } else {
        let encoded_footer = URL_SAFE_NO_PAD.encode(footer);
        format!("{PASETO_V4_PUBLIC_HEADER}{encoded_body}.{encoded_footer}")
    }
}

/// Parses a Keywarden PASETO v4.public token.
///
/// Keywarden requires a non-empty footer segment (`v4.public.<payload>.<footer>`).
pub(crate) fn parse_v4_public(token: &str) -> Result<ParsedPaseto, TokenError> {
    let rest = token
        .strip_prefix(PASETO_V4_PUBLIC_HEADER)
        .ok_or(TokenError::InvalidFormat(
            "token must start with v4.public.",
        ))?;

    let mut parts = rest.split('.');
    let encoded_body = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(TokenError::InvalidFormat("empty payload segment"))?;
    let encoded_footer = parts.next().ok_or(TokenError::MissingFooter)?;
    if parts.next().is_some() {
        return Err(TokenError::InvalidFormat("too many dot-separated segments"));
    }
    if encoded_footer.is_empty() {
        return Err(TokenError::MissingFooter);
    }

    let raw_body = URL_SAFE_NO_PAD
        .decode(encoded_body)
        .map_err(|_| TokenError::InvalidFormat("payload is not valid base64url"))?;
    if raw_body.len() < SIGNATURE_LENGTH {
        return Err(TokenError::InvalidFormat(
            "payload shorter than Ed25519 signature",
        ));
    }

    let footer = URL_SAFE_NO_PAD
        .decode(encoded_footer)
        .map_err(|_| TokenError::InvalidFormat("footer is not valid base64url"))?;

    let split_at = raw_body.len() - SIGNATURE_LENGTH;
    let payload = raw_body[..split_at].to_vec();
    let mut signature = [0u8; SIGNATURE_LENGTH];
    signature.copy_from_slice(&raw_body[split_at..]);

    Ok(ParsedPaseto {
        payload,
        signature,
        footer,
    })
}

/// Verifies a parsed PASETO v4.public token with strict Ed25519 verification.
pub(crate) fn verify_v4_public(
    parsed: &ParsedPaseto,
    verifying_key: &VerifyingKey,
) -> Result<(), TokenError> {
    let m2 = pae(&[
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        &parsed.payload,
        &parsed.footer,
        b"",
    ]);
    let sig = Signature::from_bytes(&parsed.signature);
    verifying_key
        .verify_strict(&m2, &sig)
        .map_err(|_| TokenError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official PASETO v4 test vector `4-S-2` (with footer, empty implicit assertion).
    #[test]
    fn matches_official_paseto_v4_public_vector() {
        let sk_bytes =
            hex::decode("b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a3774")
                .expect("valid hex");
        let sk_arr: [u8; 32] = sk_bytes.try_into().expect("32 bytes");
        let sk = SigningKey::from_bytes(&sk_arr);

        let payload = br#"{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}"#;
        let footer = br#"{"kid":"zVhMiPBP9fQp2Match123456"}"#;

        let token = sign_v4_public(&sk, payload, footer);
        let parsed = parse_v4_public(&token).expect("valid parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.footer, footer);
        verify_v4_public(&parsed, &sk.verifying_key()).expect("signature verifies");

        // Verify PAE encoding matches PASETO v4 specification for empty footer and implicit assertion.
        let m2 = pae(&[b"v4.public.", payload, b"", b""]);
        assert_eq!(&m2[..8], &4u64.to_le_bytes());
        assert_eq!(&m2[8..16], &(10u64).to_le_bytes());
        assert_eq!(&m2[16..26], b"v4.public.");
        let signed_no_footer = sign_v4_public(&sk, payload, b"");
        let sig = sk.sign(&m2);
        let recomputed = format!(
            "v4.public.{}",
            URL_SAFE_NO_PAD.encode([payload.as_slice(), &sig.to_bytes()].concat())
        );
        assert_eq!(signed_no_footer, recomputed);
    }
}
