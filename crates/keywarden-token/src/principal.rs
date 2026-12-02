//! Deterministic SSH principal derivation bound to a pod UID.
//!
//! The broker and the signer both recompute the principal from the pod UID
//! that the broker resolved from the socket peer. A pod can never request
//! the principal of another pod.

use sha2::{Digest, Sha256};

/// Prefix of every agent principal.
pub const AGENT_PRINCIPAL_PREFIX: &str = "agent-";

/// Derives the SSH principal for a pod UID: `agent-` plus the first 10 lower-case
/// hex characters (5 bytes) of the SHA-256 hash of the pod UID.
#[must_use]
pub fn derive_principal(pod_uid: &str) -> String {
    let digest = Sha256::digest(pod_uid.as_bytes());
    format!("{AGENT_PRINCIPAL_PREFIX}{}", hex::encode(&digest[..5]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_has_expected_shape() {
        let p = derive_principal("12345678-90ab-cdef-1234-567890abcdef");
        assert_eq!(p.len(), 16);
        assert!(p.starts_with("agent-"));
        assert!(p[6..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    #[test]
    fn principal_is_deterministic_and_pod_specific() {
        assert_eq!(derive_principal("pod-a"), derive_principal("pod-a"));
        assert_ne!(derive_principal("pod-a"), derive_principal("pod-b"));
    }

    #[test]
    fn principal_matches_known_sha256_prefix() {
        // sha256("abc") = ba7816bf8f01cfea...
        assert_eq!(derive_principal("abc"), "agent-ba7816bf8f");
    }
}
