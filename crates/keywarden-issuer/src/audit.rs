//! Structured JSONL audit logging with a monotonic counter.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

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
/// Returns `1` when the file does not exist or is empty. Validates every
/// non-empty line for valid JSON and strictly increasing counters so
/// corruption is never hidden.
pub fn next_counter(path: &Path) -> Result<u64, IssuerError> {
    let _lock = acquire_audit_lock(path)?;
    match fs::symlink_metadata(path) {
        Ok(link_meta) => {
            let mut file = open_existing_audit_file(path, &link_meta, false)?;
            let mut content = String::new();
            file.read_to_string(&mut content)
                .map_err(|source| IssuerError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            parse_next_counter(&content)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(1),
        Err(source) => Err(IssuerError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Atomically computes the next monotonic counter, builds an [`AuditEvent`],
/// appends it as a single JSON line, and syncs to disk under an exclusive lock.
pub fn append_next_event<F>(path: &Path, build_event: F) -> Result<AuditEvent, IssuerError>
where
    F: FnOnce(u64) -> AuditEvent,
{
    let _lock = acquire_audit_lock(path)?;
    let mut file = open_or_create_audit_file(path)?;

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let counter = parse_next_counter(&content)?;
    let event = build_event(counter);

    write_and_sync_event(path, &mut file, &event)?;
    Ok(event)
}

/// Appends one [`AuditEvent`] as a JSON line to `path` and flushes it to disk
/// under an exclusive lock.
pub fn append_event(path: &Path, event: &AuditEvent) -> Result<(), IssuerError> {
    let _lock = acquire_audit_lock(path)?;
    let mut file = open_or_create_audit_file(path)?;

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let expected_min = parse_next_counter(&content)?;
    if event.counter < expected_min {
        return Err(IssuerError::AuditLog(format!(
            "non-monotonic audit counter {} (expected at least {expected_min})",
            event.counter
        )));
    }

    write_and_sync_event(path, &mut file, event)
}

fn write_and_sync_event(
    path: &Path,
    file: &mut File,
    event: &AuditEvent,
) -> Result<(), IssuerError> {
    let line = serde_json::to_string(event).map_err(|e| IssuerError::AuditLog(e.to_string()))?;
    let record = format!("{line}\n");
    file.write_all(record.as_bytes())
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn parse_next_counter(content: &str) -> Result<u64, IssuerError> {
    let mut last_counter: Option<u64> = None;
    for (idx, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let event: AuditEvent = serde_json::from_str(line)
            .map_err(|e| IssuerError::AuditLog(format!("corrupt audit line {}: {e}", idx + 1)))?;
        if event.counter == 0 {
            return Err(IssuerError::AuditLog(format!(
                "invalid audit counter 0 on line {}",
                idx + 1
            )));
        }
        if let Some(prev) = last_counter {
            if event.counter <= prev {
                return Err(IssuerError::AuditLog(format!(
                    "non-monotonic audit counter {} after {} on line {}",
                    event.counter,
                    prev,
                    idx + 1
                )));
            }
        }
        last_counter = Some(event.counter);
    }
    match last_counter {
        None => Ok(1),
        Some(prev) => prev
            .checked_add(1)
            .ok_or_else(|| IssuerError::AuditLog("audit counter overflow".to_owned())),
    }
}

fn lock_file_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

struct AuditLockGuard {
    _file: File,
}

fn acquire_audit_lock(audit_path: &Path) -> Result<AuditLockGuard, IssuerError> {
    let lock_path = lock_file_path(audit_path);
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IssuerError::AuditLog(format!(
                    "audit lock file {} must not be a symlink",
                    lock_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(IssuerError::AuditLog(format!(
                    "audit lock file {} must be a regular file",
                    lock_path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(IssuerError::Io {
                path: lock_path,
                source,
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).map_err(|source| IssuerError::Io {
        path: lock_path.clone(),
        source,
    })?;

    let meta = file.metadata().map_err(|source| IssuerError::Io {
        path: lock_path.clone(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit lock file {} must be a regular file",
            lock_path.display()
        )));
    }

    #[cfg(unix)]
    {
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).map_err(|err| {
            IssuerError::Io {
                path: lock_path,
                source: std::io::Error::from(err),
            }
        })?;
    }

    Ok(AuditLockGuard { _file: file })
}

fn open_or_create_audit_file(path: &Path) -> Result<File, IssuerError> {
    match fs::symlink_metadata(path) {
        Ok(link_meta) => open_existing_audit_file(path, &link_meta, true),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.read(true).append(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(path).map_err(|source| IssuerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let file_meta = file.metadata().map_err(|source| IssuerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            validate_audit_file_metadata(path, None, &file_meta)?;
            Ok(file)
        }
        Err(source) => Err(IssuerError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn open_existing_audit_file(
    path: &Path,
    link_meta: &fs::Metadata,
    append: bool,
) -> Result<File, IssuerError> {
    if link_meta.file_type().is_symlink() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must not be a symlink",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must be a regular file",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    if append {
        opts.append(true);
    }
    let file = opts.open(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_meta = file.metadata().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    validate_audit_file_metadata(path, Some(link_meta), &file_meta)?;
    Ok(file)
}

fn validate_audit_file_metadata(
    path: &Path,
    link_meta: Option<&fs::Metadata>,
    file_meta: &fs::Metadata,
) -> Result<(), IssuerError> {
    if !file_meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if let Some(lm) = link_meta {
            if lm.dev() != file_meta.dev() || lm.ino() != file_meta.ino() {
                return Err(IssuerError::AuditLog(format!(
                    "audit log {} changed while opening",
                    path.display()
                )));
            }
        }
        let mode = file_meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(IssuerError::AuditLog(format!(
                "audit log {} has insecure mode {mode:#05o}; set mode 0600",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    Ok(())
}
