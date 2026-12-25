//! Keywarden `signer` role: isolated OpenSSH Ed25519 certificate signer over
//! a local Unix domain socket.

pub mod attestation;
pub mod cert;
pub mod error;
pub mod metrics;
pub mod rpc;
pub mod seccomp;
pub mod service;
pub mod state;
pub mod targets;

pub use attestation::{
    build_peer_response_signing_input, ed25519_verifying_key_from_openssh,
    extract_paseto_footer_kid, log_safe, sign_attestation, sign_peer_request,
    sign_peer_response_with_ca, verify_attestation, verify_peer_request, verify_peer_response,
    NodeAttestation, NodeKeyRing, PeerAuthError, PeerRelayEnvelope, PeerRelayResponseEnvelope,
    SignedPeerResponse, VerifiedAttestation, VerifiedPeerRequest,
    DEFAULT_ATTESTATION_MAX_AGE_SECONDS, DEFAULT_ATTESTATION_SKEW_SECONDS,
    DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS, DEFAULT_PEER_REQUEST_SKEW_SECONDS,
    PEER_RELAY_IMPLICIT_ASSERTION, PEER_RELAY_RESPONSE_IMPLICIT_ASSERTION,
};
pub use cert::{
    format_key_id, parse_ed25519_public_key, validate_extra_principal, validate_principal,
    validate_request_key_id_fields, CaSigner, CertKeyId, SignedCert,
};
pub use error::SignerError;
pub use metrics::SignerMetrics;
pub use rpc::{HealthzResponse, RpcRequest, RpcResponse, ServerConfig, SignerServer};
pub use seccomp::apply_af_unix_only_filter;
pub use service::{
    RevokeGrantRequest, RevokeGrantResponse, SignPeerResponseRequest, SignRequest, SignResponse,
    SignerConfig, SignerService,
};
pub use state::{
    grant_map_key, CachedSignResult, GrantRecord, PruneStats, SignerState, StateStore,
    DEFAULT_PRUNE_MARGIN_SECONDS, STATE_SCHEMA_VERSION,
};
pub use targets::{StaticTarget, StaticTargets};
