//! Error types for the owner break-glass issuer.

use std::path::PathBuf;

use keywarden_token::TokenError;
use thiserror::Error;

/// Errors returned by `keywarden-issuer` operations.
#[derive(Debug, Error)]
pub enum IssuerError {
    /// An underlying approval token error occurred.
    #[error("token error: {0}")]
    Token(#[from] TokenError),

    /// A filesystem I/O error occurred.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The output key file already exists and will not be overwritten.
    #[error("key file already exists: {0}")]
    KeyFileExists(PathBuf),

    /// The encrypted key file has group or other permissions on Unix.
    #[error("key file {path} has insecure mode {mode:#05o}; set mode 0600")]
    InsecureKeyFilePermissions { path: PathBuf, mode: u32 },

    /// The encrypted key file format is invalid or unsupported.
    #[error("invalid key file format: {0}")]
    InvalidKeyFile(String),

    /// The passphrase is empty or invalid.
    #[error("invalid passphrase: {0}")]
    InvalidPassphrase(&'static str),

    /// Decryption failed because the passphrase is wrong or the file was modified.
    #[error("cannot decrypt key file: wrong passphrase or tampered envelope")]
    DecryptionFailed,

    /// Key derivation parameters or operation failed.
    #[error("key derivation failed: {0}")]
    Kdf(String),

    /// Operating system random number generation failed.
    #[error("random generation failed: {0}")]
    Random(String),

    /// The keyring JSON file is invalid.
    #[error("invalid keyring file: {0}")]
    InvalidKeyRing(String),

    /// The audit log file is corrupt or cannot be updated.
    #[error("audit log error: {0}")]
    AuditLog(String),

    /// Caller input failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Self-verification of a newly minted token failed.
    #[error("self-verification failed: {0}")]
    SelfVerifyFailed(#[source] TokenError),
}
