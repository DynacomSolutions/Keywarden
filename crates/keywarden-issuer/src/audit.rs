//! Structured JSONL audit logging with a monotonic counter.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use keywarden_token::TokenKind;
use serde::{Deserialize, Serialize};

use crate::error::IssuerError;

/// Structured audit event emitted whenever a break-glass token is issued.
///
/// This record never contains secret keys or passphrases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// RFC 3339 UTC timestamp when the token was minted.
    pub timestamp: String,
    /// Monotonic counter incremented for each issued token.
    pub counter: u64,
    /// Signing key identifier (`kid`).
    pub kid: String,
    /// Issuer identifier (`iss`).
    pub iss: String,
    /// Single-use token nonce (`jti`).
    pub jti: String,
    /// Authorised access kind.
    pub kind: TokenKind,
    /// Target agent pod ID.
    pub pod: String,
    /// Target agent session ID.
    pub session: String,
    /// Owner who approved the grant.
    pub approver: String,
    /// Target audience (`keywarden:<deployment>`).
    pub aud: String,
}

/// Reads the next monotonic counter value from a JSONL audit log file.
///
/// Returns `1` when the file does not exist or is empty. Fails if the last
/// non-empty line cannot be parsed, so counter corruption is never hidden.
pub fn next_counter(path: &Path) -> Result<u64, IssuerError> {
    if !path.exists() {
        return Ok(1);
    }
    let content = fs::read_to_string(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let Some(last_line) = content.lines().rev().find(|line| !line.trim().is_empty()) else {
        return Ok(1);
    };
    let last_event: AuditEvent = serde_json::from_str(last_line)
        .map_err(|e| IssuerError::AuditLog(format!("corrupt last audit line: {e}")))?;
    last_event
        .counter
        .checked_add(1)
        .ok_or_else(|| IssuerError::AuditLog("audit counter overflow".to_owned()))
}

/// Appends one [`AuditEvent`] as a JSON line to `path` and flushes it to disk.
pub fn append_event(path: &Path, event: &AuditEvent) -> Result<(), IssuerError> {
    let line = serde_json::to_string(event).map_err(|e| IssuerError::AuditLog(e.to_string()))?;

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    writeln!(file, "{line}").map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.sync_all().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}
