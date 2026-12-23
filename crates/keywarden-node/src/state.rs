//! Persistent node state files with `flock` locking and atomic rename.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rand_core::{OsRng, RngCore};
use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags, CWD};
use serde::{Deserialize, Serialize};

use crate::config::NodeConfig;
use crate::error::NodeError;

/// Monotonic counters stored in `<stateDir>/counters.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Counters {
    #[serde(default)]
    pub accepted: u64,
    #[serde(default)]
    pub rejected: u64,
    #[serde(default)]
    pub ended: u64,
}

/// Which counter in [`Counters`] to increment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterKind {
    Accepted,
    Rejected,
    Ended,
}

/// Individual SSH login session tracked by certificate serial for a user (F-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginSessionRecord {
    pub serial: u64,
    pub session: String,
    pub approval: String,
    pub key_id: String,
    pub login_at: u64,
    pub expires: u64,
    /// OS login session ID (e.g. systemd-logind session ID) bound to this certificate serial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_session_id: Option<String>,
}

/// Per-user state record stored in `<stateDir>/users/<user>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserRecord {
    pub user: String,
    pub uid: u32,
    pub thread: String,
    pub pod: String,
    pub session: String,
    pub approval: String,
    pub serial: String,
    pub key_id: String,
    pub node: String,
    pub first_seen: u64,
    pub last_login: u64,
    pub expires: u64,
    /// Per-login certificate serial history for serial-scoped revocation targeting (F-08).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_sessions: Vec<LoginSessionRecord>,
    /// True when `uid` was allocated via collision probing rather than the direct hash (F-12).
    #[serde(default)]
    pub uid_probed: bool,
}

/// Durable pending session termination entry persisted until verified gone (F-05, F-08).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingTermination {
    pub user: String,
    /// When `Some(serial)`, terminate sessions linked to this serial (sparing sessions bound to a
    /// different valid serial). When `None`, terminate all sessions of `user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// Broker revocation cursor ID that introduced this termination (`0` for spooled entries).
    #[serde(default)]
    pub revocation_id: u64,
}

/// Applied revocation state stored in `<stateDir>/revocations.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationState {
    #[serde(default)]
    pub last_revocation_id: u64,
    #[serde(default)]
    pub revoked_serials: BTreeSet<u64>,
    /// Revocations whose active sessions have not yet been verified terminated (F-05).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending_terminations: BTreeSet<PendingTermination>,
    /// Unix timestamp of the last complete, healthy revocation sync (F-11).
    #[serde(default)]
    pub last_sync_ok_timestamp: u64,
    /// Whether the most recent revocation sync was incomplete or failed (F-11).
    #[serde(default)]
    pub last_sync_incomplete: bool,
}

/// Last attestation status and revocation sync health stored in `<stateDir>/attestation.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationState {
    #[serde(default)]
    pub last_ok_timestamp: u64,
    #[serde(default)]
    pub revocation_cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_sync_age_seconds: Option<u64>,
    #[serde(default)]
    pub revocation_sync_healthy: bool,
    #[serde(default)]
    pub revocation_sync_incomplete: bool,
    #[serde(default)]
    pub pending_terminations: usize,
}

fn sio(e: impl std::fmt::Display) -> NodeError {
    NodeError::StateIo(e.to_string())
}

/// Runs a closure while holding an exclusive `flock` on `lock_path`.
pub fn with_lock<T, F>(lock_path: &Path, f: F) -> Result<T, NodeError>
where
    F: FnOnce() -> Result<T, NodeError>,
{
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(sio)?;
    }
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW;
    let fd = openat(CWD, lock_path, flags, Mode::from_raw_mode(0o600)).map_err(sio)?;
    let lock_file = File::from(fd);
    flock(&lock_file, FlockOperation::LockExclusive).map_err(sio)?;
    let result = f();
    let _ = flock(&lock_file, FlockOperation::Unlock);
    result
}

/// Writes `bytes` to `path` via a unique temporary file in the same directory and atomic rename.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<(), NodeError> {
    let parent = path
        .parent()
        .ok_or_else(|| sio(format!("path {} has no parent", path.display())))?;
    fs::create_dir_all(parent).map_err(sio)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| sio(format!("invalid file name in {}", path.display())))?;
    let mut suffix = [0u8; 16];
    OsRng.fill_bytes(&mut suffix);
    let tmp = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(suffix)
    ));

    let write_res = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(sio(e));
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Removes stale orphaned `.tmp.*` regular files left behind in `dir` after a crash (F-22).
///
/// Never follows symlinks and ignores subdirectories or non-temp files.
pub fn cleanup_stale_tmp_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with('.') || !name_str.contains(".tmp.") {
            continue;
        }
        if entry.file_type().is_ok_and(|ft| ft.is_file()) && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Cleans up stale orphaned temporary files across all node state, textfile, and KRL directories.
pub fn cleanup_stale_state_tmp_files(cfg: &NodeConfig) -> usize {
    let mut removed = 0usize;
    removed += cleanup_stale_tmp_files(&cfg.state_dir);
    removed += cleanup_stale_tmp_files(&cfg.users_dir());
    removed += cleanup_stale_tmp_files(&cfg.textfile_dir);
    if let Some(krl_dir) = cfg.revoked_keys_file.parent() {
        removed += cleanup_stale_tmp_files(krl_dir);
    }
    removed
}

/// Binds an OS login session ID (e.g. systemd-logind session ID) to a certificate serial recorded
/// on `user` so serial-scoped revocations can terminate only that specific session (F-08).
pub fn bind_os_session_serial(
    cfg: &NodeConfig,
    user: &str,
    serial: u64,
    os_session_id: &str,
) -> Result<bool, NodeError> {
    if os_session_id.trim().is_empty() {
        return Ok(false);
    }
    let lock_path = cfg.state_dir.join(".lock");
    with_lock(&lock_path, || {
        let Some(mut rec) = read_user_record(cfg, user)? else {
            return Ok(false);
        };
        if let Some(slot) = rec
            .login_sessions
            .iter_mut()
            .rev()
            .find(|ls| ls.serial == serial && ls.os_session_id.is_none())
        {
            slot.os_session_id = Some(os_session_id.to_owned());
        } else if let Some(slot) =
            rec.login_sessions.iter_mut().rev().find(|ls| {
                ls.serial == serial && ls.os_session_id.as_deref() == Some(os_session_id)
            })
        {
            slot.os_session_id = Some(os_session_id.to_owned());
        } else {
            rec.login_sessions.push(LoginSessionRecord {
                serial,
                session: rec.session.clone(),
                approval: rec.approval.clone(),
                key_id: rec.key_id.clone(),
                login_at: rec.last_login,
                expires: rec.expires,
                os_session_id: Some(os_session_id.to_owned()),
            });
        }
        write_user_record(cfg, &rec)?;
        Ok(true)
    })
}

/// Removes `<stateDir>/users/<user>.json` under `<stateDir>/.lock` if the record is still expired
/// past `retention_seconds`, preventing races with concurrent logins (F-12).
pub fn remove_user_record_if_expired(
    cfg: &NodeConfig,
    user: &str,
    now: u64,
    retention_seconds: u64,
) -> Result<bool, NodeError> {
    let lock_path = cfg.state_dir.join(".lock");
    with_lock(&lock_path, || {
        let Some(rec) = read_user_record(cfg, user)? else {
            return Ok(false);
        };
        if rec.expires > now || now.saturating_sub(rec.expires) < retention_seconds {
            return Ok(false);
        }
        let path = cfg.user_record_path(user);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(sio(e)),
        }
    })
}

/// Reads `<stateDir>/counters.json`, returning defaults when absent.
pub fn read_counters(state_dir: &Path) -> Result<Counters, NodeError> {
    let path = state_dir.join("counters.json");
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(sio),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Counters::default()),
        Err(e) => Err(sio(e)),
    }
}

/// Increments a counter in `<stateDir>/counters.json` under `<stateDir>/.lock`.
pub fn bump_counter(
    state_dir: &Path,
    kind: CounterKind,
    delta: u64,
) -> Result<Counters, NodeError> {
    if delta == 0 {
        return read_counters(state_dir);
    }
    let lock_path = state_dir.join(".lock");
    let counters_path = state_dir.join("counters.json");
    with_lock(&lock_path, || {
        let mut counters = read_counters(state_dir)?;
        match kind {
            CounterKind::Accepted => counters.accepted = counters.accepted.saturating_add(delta),
            CounterKind::Rejected => counters.rejected = counters.rejected.saturating_add(delta),
            CounterKind::Ended => counters.ended = counters.ended.saturating_add(delta),
        }
        let bytes = serde_json::to_vec_pretty(&counters).map_err(sio)?;
        atomic_write(&counters_path, &bytes, 0o644)?;
        Ok(counters)
    })
}

/// Reads a single user record from `<stateDir>/users/<user>.json`.
pub fn read_user_record(cfg: &NodeConfig, user: &str) -> Result<Option<UserRecord>, NodeError> {
    let path = cfg.user_record_path(user);
    match fs::read(&path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(sio)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(sio(e)),
    }
}

/// Atomically writes a user record to `<stateDir>/users/<user>.json`.
pub fn write_user_record(cfg: &NodeConfig, record: &UserRecord) -> Result<(), NodeError> {
    let path = cfg.user_record_path(&record.user);
    let bytes = serde_json::to_vec_pretty(record).map_err(sio)?;
    atomic_write(&path, &bytes, 0o644)
}

/// Lists all valid user records in `<stateDir>/users/*.json`.
pub fn list_user_records(cfg: &NodeConfig) -> Result<Vec<UserRecord>, NodeError> {
    let dir = cfg.users_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(sio(e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(sio)?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            if let Ok(record) = serde_json::from_slice::<UserRecord>(&bytes) {
                out.push(record);
            }
        }
    }
    out.sort_by(|a, b| a.user.cmp(&b.user));
    Ok(out)
}

/// Reads `<stateDir>/revocations.json`, returning defaults when absent.
pub fn read_revocation_state(state_dir: &Path) -> Result<RevocationState, NodeError> {
    let path = state_dir.join("revocations.json");
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(sio),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(RevocationState::default()),
        Err(e) => Err(sio(e)),
    }
}

/// Atomically writes `<stateDir>/revocations.json`.
pub fn write_revocation_state(state_dir: &Path, state: &RevocationState) -> Result<(), NodeError> {
    let path = state_dir.join("revocations.json");
    let bytes = serde_json::to_vec_pretty(state).map_err(sio)?;
    atomic_write(&path, &bytes, 0o644)
}

/// Reads `<stateDir>/attestation.json`, returning defaults when absent.
pub fn read_attestation_state(state_dir: &Path) -> Result<AttestationState, NodeError> {
    let path = state_dir.join("attestation.json");
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(sio),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(AttestationState::default()),
        Err(e) => Err(sio(e)),
    }
}

/// Atomically writes `<stateDir>/attestation.json`.
pub fn write_attestation_state(
    state_dir: &Path,
    state: &AttestationState,
) -> Result<(), NodeError> {
    let path = state_dir.join("attestation.json");
    let bytes = serde_json::to_vec_pretty(state).map_err(sio)?;
    atomic_write(&path, &bytes, 0o644)
}
