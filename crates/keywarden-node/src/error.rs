//! Error types for the Keywarden `node` role.

use thiserror::Error;

/// Errors returned by `keywarden-node` operations.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid key ID: {0}")]
    InvalidKeyId(String),

    #[error("permission error: {0}")]
    Permission(String),

    #[error("state I/O error: {0}")]
    StateIo(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("broker error: {0}")]
    Broker(String),

    #[error("broker refused request: {0}")]
    BrokerRefused(String),

    #[error("KRL error: {0}")]
    Krl(String),

    #[error("attestation error: {0}")]
    Attestation(String),

    #[error("command error: {0}")]
    Command(String),
}
