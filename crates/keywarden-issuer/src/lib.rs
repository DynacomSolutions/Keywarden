//! Owner break-glass CLI issuer and encrypted signing key storage for Keywarden.
//!
//! This crate provides:
//! - A [`SigningKeyBackend`] trait for pluggable signing backends (encrypted
//!   files now; hardware keys or SSH-agent later).
//! - [`EncryptedFileKey`], which encrypts an Ed25519 signing seed at rest with
//!   Argon2id and ChaCha20-Poly1305 AEAD, enforces mode `0600` on Unix, and
//!   zeroizes key material on drop.
//! - Token minting with self-verification through `keywarden-token`, monotonic
//!   JSONL audit logging, offline verification, and cancel-record generation.

pub mod agent_resource;
pub mod audit;
pub mod backend;
pub mod error;
pub mod issuer;
pub mod keyring_io;

pub use audit::{append_event, append_next_event, next_counter, AuditEvent};
pub use backend::{
    EncryptedFileKey, KdfParams, PublicKeyMetadata, SigningKeyBackend, DEFAULT_BREAK_GLASS_ISS,
    KEY_ENVELOPE_VERSION,
};
pub use error::IssuerError;
pub use issuer::{
    build_cancel_record, generate_jti, issue_token, parse_deployment_id, verify_with_keyring,
    CancelRecord, IssueRequest, IssuedToken,
};
pub use keyring_io::{
    format_keyring_snippet, load_keyring, parse_keyring_json, KeyRingDocument, KeyRingEntry,
};
