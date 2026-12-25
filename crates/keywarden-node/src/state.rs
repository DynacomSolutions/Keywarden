//! Persistent node state files with `flock` locking and atomic rename.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use rand_core::{OsRng, RngCore};
use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags, CWD};
use serde::{Deserialize, Serialize};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::uid_for;

/// Filename prefix applied to every temporary file created by Keywarden (L1).
pub const KEYWARDEN_TMP_PREFIX: &str = ".keywarden-";

/// Minimum age before an orphaned Keywarden temporary file is removed on startup (L1).
pub const STALE_TMP_MIN_AGE: Duration = Duration::from_secs(60);

/// Reservation TTL for UIDs allocated via `userdb` before `principals` writes a `UserRecord` (M4).
pub const UID_RESERVATION_TTL_SECONDS: u64 = 300;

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
    /// DB revocation IDs above `last_revocation_id` already applied and confirmed terminated
    /// while an earlier failed revocation holds the cursor (M1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub applied_revocation_ids: BTreeSet<u64>,
    /// Latest `login_at` timestamp already verified terminated per `user -> serial` so
    /// already-handled serial revocations are not replayed against newer valid sessions (B1/M1).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cleared_user_serials: BTreeMap<String, BTreeMap<u64, u64>>,
    /// Unix timestamp of the last complete, healthy revocation sync (F-11).
    #[serde(default)]
    pub last_sync_ok_timestamp: u64,
    /// Whether the most recent revocation sync was incomplete or failed (F-11).
    #[serde(default)]
    pub last_sync_incomplete: bool,
    /// True when `revoked_serials` has changes not yet installed into the node KRL (N1).
    #[serde(default)]
    pub krl_dirty: bool,
}

/// Persistent UID reservation entry stored in `<stateDir>/uid_map.json` (B5, M4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UidReservation {
    pub uid: u32,
    #[serde(default)]
    pub reserved_at: u64,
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
    /// Active broker transport used for the latest attestation (`"local"` or `"peer"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_transport: Option<String>,
    /// Peer broker URL used when `broker_transport` is `"peer"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_peer_url: Option<String>,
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
        "{KEYWARDEN_TMP_PREFIX}{file_name}.tmp.{}.{}",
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

/// Removes stale orphaned Keywarden temporary files in `dir` older than [`STALE_TMP_MIN_AGE`] (F-22, L1).
///
/// Only removes regular files starting with [`KEYWARDEN_TMP_PREFIX`] and containing `.tmp.`.
/// Never follows symlinks and ignores subdirectories or other programs' temp files.
pub fn cleanup_stale_tmp_files(dir: &Path) -> usize {
    cleanup_stale_tmp_files_older_than(dir, STALE_TMP_MIN_AGE)
}

/// Removes orphaned Keywarden temporary files in `dir` whose modification time is at least `min_age` old.
pub fn cleanup_stale_tmp_files_older_than(dir: &Path, min_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(KEYWARDEN_TMP_PREFIX) || !name_str.contains(".tmp.") {
            continue;
        }
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        if !min_age.is_zero() {
            let is_old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|mtime| now.duration_since(mtime).ok())
                .is_some_and(|age| age >= min_age);
            if !is_old {
                continue;
            }
        }
        if fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Cleans up stale orphaned Keywarden temporary files across all node state, textfile, and KRL directories.
pub fn cleanup_stale_state_tmp_files(cfg: &NodeConfig) -> usize {
    cleanup_stale_state_tmp_files_older_than(cfg, STALE_TMP_MIN_AGE)
}

/// Cleans up orphaned Keywarden temporary files across node directories older than `min_age`.
pub fn cleanup_stale_state_tmp_files_older_than(cfg: &NodeConfig, min_age: Duration) -> usize {
    let mut removed = 0usize;
    if cfg.state_dir.exists() {
        let lock_path = cfg.state_dir.join(".lock");
        if let Ok(state_removed) = with_lock(&lock_path, || {
            Ok(cleanup_stale_tmp_files_older_than(&cfg.state_dir, min_age)
                + cleanup_stale_tmp_files_older_than(&cfg.users_dir(), min_age))
        }) {
            removed += state_removed;
        }
    }
    removed += cleanup_stale_tmp_files_older_than(&cfg.textfile_dir, min_age);
    if let Some(krl_dir) = cfg.revoked_keys_file.parent() {
        removed += cleanup_stale_tmp_files_older_than(krl_dir, min_age);
    }
    removed
}

/// Reads `<stateDir>/uid_map.json`, returning an empty map when absent.
pub fn read_uid_map(state_dir: &Path) -> Result<BTreeMap<String, UidReservation>, NodeError> {
    let path = state_dir.join("uid_map.json");
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(sio),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(sio(e)),
    }
}

/// Atomically writes `<stateDir>/uid_map.json`.
pub fn write_uid_map(
    state_dir: &Path,
    map: &BTreeMap<String, UidReservation>,
) -> Result<(), NodeError> {
    let path = state_dir.join("uid_map.json");
    let bytes = serde_json::to_vec_pretty(map).map_err(sio)?;
    atomic_write(&path, &bytes, 0o644)
}

/// Scans `cfg.home_root` for existing home directories whose on-disk owner UID lies within the
/// configured agent UID range, returning `(all_other_uids, owner_uid_for_target_user)`.
///
/// Fails closed on any I/O error other than `NotFound` so an unreadable home root never causes
/// UID collisions (F4).
pub fn scan_home_dir_uids(
    cfg: &NodeConfig,
    target_user: &str,
) -> Result<(BTreeSet<u32>, Option<u32>), NodeError> {
    let uid_end = cfg.uid_base.saturating_add(cfg.uid_range);
    let mut other_uids = BTreeSet::new();
    let mut target_uid = None;
    let entries = match fs::read_dir(&cfg.home_root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((other_uids, target_uid)),
        Err(e) => {
            return Err(sio(format!(
                "failed to read home root {}: {e}",
                cfg.home_root.display()
            )));
        }
    };
    for entry in entries {
        let entry = entry.map_err(sio)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(sio(e)),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let owner = meta.uid();
        if owner > 0 && owner >= cfg.uid_base && owner < uid_end {
            if name_str == target_user {
                target_uid = Some(owner);
            } else {
                other_uids.insert(owner);
            }
        }
    }
    Ok((other_uids, target_uid))
}

/// Allocates and durably reserves a collision-free UID for `user` under `<stateDir>/.lock`
/// (caller MUST hold `<stateDir>/.lock`).
///
/// Considers:
/// - Existing `UserRecord`s in `existing_records`
/// - Host UIDs in `host_uids` (`/etc/passwd`)
/// - Existing home directory owners under `cfg.home_root` (B5)
/// - Active reservations in `<stateDir>/uid_map.json` (B5, M4)
pub fn allocate_and_reserve_uid_locked(
    cfg: &NodeConfig,
    user: &str,
    now: u64,
    existing_records: &[UserRecord],
    host_uids: &BTreeSet<u32>,
) -> Result<u32, NodeError> {
    let uid_end = cfg.uid_base.saturating_add(cfg.uid_range);
    let mut uid_map = read_uid_map(&cfg.state_dir)?;
    let mut map_dirty = false;

    let active_record_users: BTreeSet<&str> =
        existing_records.iter().map(|r| r.user.as_str()).collect();

    // Only prune stale reservations when `home_root` is actually present and readable, and
    // confirm `NotFound` specifically before dropping a reservation (B5, F4).
    if cfg.home_root.is_dir() {
        let stale_users: Vec<String> = uid_map
            .iter()
            .filter(|(u, res)| {
                u.as_str() != user
                    && !active_record_users.contains(u.as_str())
                    && matches!(
                        fs::symlink_metadata(cfg.home_dir_for(u)),
                        Err(e) if e.kind() == ErrorKind::NotFound
                    )
                    && now.saturating_sub(res.reserved_at) >= UID_RESERVATION_TTL_SECONDS
            })
            .map(|(u, _)| u.clone())
            .collect();
        for stale in stale_users {
            uid_map.remove(&stale);
            map_dirty = true;
        }
    }

    // 1. Existing UserRecord always keeps its in-range UID (migration-safe).
    if let Some(existing) = existing_records.iter().find(|r| r.user == user) {
        if existing.uid > 0 && existing.uid >= cfg.uid_base && existing.uid < uid_end {
            if uid_map.get(user).map(|r| r.uid) != Some(existing.uid) {
                uid_map.insert(
                    user.to_owned(),
                    UidReservation {
                        uid: existing.uid,
                        reserved_at: now,
                    },
                );
                map_dirty = true;
            }
            if map_dirty {
                write_uid_map(&cfg.state_dir, &uid_map)?;
            }
            return Ok(existing.uid);
        }
    }

    let (home_other_uids, home_target_uid) = scan_home_dir_uids(cfg, user)?;

    let mut used = host_uids.clone();
    used.extend(home_other_uids);
    for rec in existing_records {
        if rec.user != user {
            used.insert(rec.uid);
        }
    }
    for (other_user, res) in &uid_map {
        if other_user != user {
            used.insert(res.uid);
        }
    }

    // 2. Existing reservation in uid_map (from userdb or retained home dir after pruning).
    if let Some(res) = uid_map.get(user).cloned() {
        if res.uid > 0 && res.uid >= cfg.uid_base && res.uid < uid_end && !used.contains(&res.uid) {
            if map_dirty {
                write_uid_map(&cfg.state_dir, &uid_map)?;
            }
            return Ok(res.uid);
        }
    }

    // 3. Returning user whose home directory still exists on disk with an in-range owner UID.
    if let Some(owner_uid) = home_target_uid {
        if !used.contains(&owner_uid) {
            uid_map.insert(
                user.to_owned(),
                UidReservation {
                    uid: owner_uid,
                    reserved_at: now,
                },
            );
            write_uid_map(&cfg.state_dir, &uid_map)?;
            return Ok(owner_uid);
        }
    }

    // 4. Linear probe from deterministic hash UID.
    let base_offset = uid_for(user, cfg) - cfg.uid_base;
    for step in 0..cfg.uid_range {
        let candidate = cfg.uid_base + ((base_offset + step) % cfg.uid_range);
        if candidate > 0 && !used.contains(&candidate) {
            uid_map.insert(
                user.to_owned(),
                UidReservation {
                    uid: candidate,
                    reserved_at: now,
                },
            );
            write_uid_map(&cfg.state_dir, &uid_map)?;
            return Ok(candidate);
        }
    }

    if map_dirty {
        let _ = write_uid_map(&cfg.state_dir, &uid_map);
    }
    Err(NodeError::Config(format!(
        "no available UID in configured range {}..{}",
        cfg.uid_base, uid_end
    )))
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

/// Lists all user records in `<stateDir>/users/*.json`.
///
/// Fails closed (returns an error) if any user record file cannot be read or parsed so
/// revocation sync never advances its cursor past an unreadable user state file (B1).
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
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| {
            sio(format!(
                "failed to read user record {}: {e}",
                path.display()
            ))
        })?;
        let record = serde_json::from_slice::<UserRecord>(&bytes).map_err(|e| {
            sio(format!(
                "failed to parse user record {}: {e}",
                path.display()
            ))
        })?;
        out.push(record);
    }
    out.sort_by(|a, b| a.user.cmp(&b.user));
    Ok(out)
}

/// Lists all readable user records in `<stateDir>/users/*.json`, collecting per-file read/parse
/// errors instead of aborting so one corrupt record cannot block unrelated logins or reaping (N3).
pub fn list_user_records_lenient(
    cfg: &NodeConfig,
) -> Result<(Vec<UserRecord>, Vec<String>), NodeError> {
    let dir = cfg.users_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(sio(e)),
    };
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("failed to read users dir entry: {e}"));
                continue;
            }
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                errors.push(format!(
                    "failed to read user record {}: {e}",
                    path.display()
                ));
                continue;
            }
        };
        match serde_json::from_slice::<UserRecord>(&bytes) {
            Ok(record) => out.push(record),
            Err(e) => {
                errors.push(format!(
                    "failed to parse user record {}: {e}",
                    path.display()
                ));
            }
        }
    }
    out.sort_by(|a, b| a.user.cmp(&b.user));
    Ok((out, errors))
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
