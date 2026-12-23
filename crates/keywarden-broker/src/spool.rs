//! Durable local spool for DB-free revocations (ADR 0001 Section 6).
//!
//! When a caller revokes access and PostgreSQL is unreachable, the broker
//! writes the tombstone into a local spool directory under an exclusive `flock`
//! using temp-file + `fsync` + atomic rename. A background worker flushes
//! spooled tombstones to PostgreSQL once the database returns.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rand_core::{OsRng, RngCore};
use rustix::fs::{flock, FlockOperation, OFlags};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::BrokerError;
use crate::store::{GrantState, NewRevocation, RevocationRecord, Store};

/// `O_NOFOLLOW` as a raw `open(2)` flag for `OpenOptionsExt::custom_flags`.
fn nofollow_flag() -> i32 {
    i32::try_from(OFlags::NOFOLLOW.bits()).unwrap_or(0)
}

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(1);

/// A durable local revocation tombstone waiting to flush to PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpooledRevocation {
    pub tombstone_id: String,
    pub serial: Option<u64>,
    pub grant_id: String,
    pub pod: String,
    pub session: Option<String>,
    pub nodes: Vec<String>,
    pub reason: String,
    #[serde(with = "rfc3339_utc")]
    pub created_at: OffsetDateTime,
    /// When `true`, flushing writes only the revocation tombstone without revoking
    /// active grants owned directly by `pod` (used for child-pod tombstones of a
    /// revoked parent grant).
    #[serde(default)]
    pub record_only: bool,
    /// Specific grant IDs to mark revoked on flush. When empty, flushing falls back
    /// to revoking active grants matching `(pod, session)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_ids: Vec<String>,
    /// Verified caller thread ID captured during an outage fallback so flushing can
    /// revoke same-thread grants for a resumed pod while limiting child pods to their
    /// own delegated certificate serials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
}

impl SpooledRevocation {
    /// Returns `true` if any text field contains an embedded NUL byte (`\0`),
    /// which PostgreSQL UTF-8 text columns reject permanently.
    #[must_use]
    pub fn has_nul_bytes(&self) -> bool {
        self.tombstone_id.contains('\0')
            || self.grant_id.contains('\0')
            || self.pod.contains('\0')
            || self.session.as_deref().is_some_and(|s| s.contains('\0'))
            || self.reason.contains('\0')
            || self.nodes.iter().any(|n| n.contains('\0'))
            || self.grant_ids.iter().any(|g| g.contains('\0'))
            || self.thread_id.as_deref().is_some_and(|t| t.contains('\0'))
    }
}

mod rfc3339_utc {
    use keywarden_token::{format_utc_rfc3339, parse_utc_rfc3339};
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S>(dt: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let s = format_utc_rfc3339(*dt).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_utc_rfc3339(&s, "created_at").map_err(serde::de::Error::custom)
    }
}

/// Exclusive-locked, crash-safe local revocation spool directory.
#[derive(Debug, Clone)]
pub struct RevokeSpool {
    dir: PathBuf,
    lock_path: PathBuf,
    /// Spool files moved aside because they could not be read or parsed.
    quarantined: Arc<AtomicU64>,
}

impl RevokeSpool {
    /// Opens or creates the spool directory with `0700` permissions.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, BrokerError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| {
            BrokerError::Spool(format!("create spool dir '{}': {e}", dir.display()))
        })?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| BrokerError::Spool(format!("chmod spool dir '{}': {e}", dir.display())))?;
        let lock_path = dir.join("spool.lock");
        let mut existing_quarantined: u64 = 0;
        for entry in fs::read_dir(&dir)
            .map_err(|e| BrokerError::Spool(format!("read spool dir '{}': {e}", dir.display())))?
        {
            let entry = entry.map_err(|e| {
                BrokerError::Spool(format!("read spool entry '{}': {e}", dir.display()))
            })?;
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".corrupt"))
            {
                existing_quarantined = existing_quarantined.saturating_add(1);
            }
        }
        let this = Self {
            dir,
            lock_path,
            quarantined: Arc::new(AtomicU64::new(existing_quarantined)),
        };
        drop(this.open_lock_file()?);
        Ok(this)
    }

    /// Returns how many unreadable spool files this handle moved to a `.corrupt` name.
    #[must_use]
    pub fn quarantined_total(&self) -> u64 {
        self.quarantined.load(Ordering::Relaxed)
    }

    /// Moves a corrupt spool file aside so it cannot block signing or the flush.
    ///
    /// Fails closed: when the rename fails, the file stays in place and the caller
    /// must stop, because a valid revoke could otherwise stay hidden.
    fn quarantine(&self, path: &Path, reason: &str) -> Result<(), BrokerError> {
        let mut target = path.as_os_str().to_owned();
        target.push(".corrupt");
        match fs::rename(path, PathBuf::from(&target)) {
            Ok(()) => {
                self.quarantined.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "keywarden-broker: quarantined spool file '{}': {reason}",
                    path.display()
                );
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BrokerError::Spool(format!(
                "cannot quarantine spool file '{}' ({reason}): {e}",
                path.display()
            ))),
        }
    }

    /// Acquires the exclusive spool lock and quarantines `path`.
    pub fn quarantine_file(&self, path: &Path, reason: &str) -> Result<(), BrokerError> {
        let _lock = self.acquire_lock()?;
        self.quarantine(path, reason)
    }

    /// Returns the spool directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn open_lock_file(&self) -> Result<File, BrokerError> {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(nofollow_flag())
            .open(&self.lock_path)
            .map_err(|e| BrokerError::Spool(format!("open spool lock: {e}")))
    }

    fn acquire_lock(&self) -> Result<File, BrokerError> {
        let lock_file = self.open_lock_file()?;
        flock(&lock_file, FlockOperation::LockExclusive)
            .map_err(|e| BrokerError::Spool(format!("flock spool lock: {e}")))?;
        Ok(lock_file)
    }

    /// Generates a unique tombstone identifier.
    #[must_use]
    pub fn new_tombstone_id() -> String {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        format!("rev-{}", hex::encode(bytes))
    }

    /// Persists a revocation tombstone atomically into the spool directory.
    ///
    /// Deduplicates by `tombstone_id` against existing pending entries under the exclusive
    /// spool lock so repeated outage revokes with a deterministic `tombstone_id` cannot flood
    /// the spool directory. If an existing entry lacks `thread_id` and the new item supplies
    /// one, the existing file is atomically replaced in place.
    pub fn enqueue(&self, item: &SpooledRevocation) -> Result<PathBuf, BrokerError> {
        let _lock = self.acquire_lock()?;
        let dedup_suffix = format!("-{}.json", item.tombstone_id);
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') || !name.ends_with(&dedup_suffix) {
                    continue;
                }
                let mut raw = String::new();
                let Ok(existing) = OpenOptions::new()
                    .read(true)
                    .custom_flags(nofollow_flag())
                    .open(&path)
                    .and_then(|mut f| f.read_to_string(&mut raw))
                    .map_err(|_| ())
                    .and_then(|_| serde_json::from_str::<SpooledRevocation>(&raw).map_err(|_| ()))
                else {
                    continue;
                };
                if existing.tombstone_id != item.tombstone_id {
                    continue;
                }
                if existing.thread_id.is_none() && item.thread_id.is_some() {
                    let bytes = serde_json::to_vec(item)
                        .map_err(|e| BrokerError::Spool(format!("serialise tombstone: {e}")))?;
                    let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_path = self.dir.join(format!(".tmp-upd-{seq:06}-{name}"));
                    let mut tmp = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .custom_flags(nofollow_flag())
                        .open(&tmp_path)
                        .map_err(|e| BrokerError::Spool(format!("create temp tombstone: {e}")))?;
                    tmp.write_all(&bytes)
                        .map_err(|e| BrokerError::Spool(format!("write temp tombstone: {e}")))?;
                    tmp.sync_all()
                        .map_err(|e| BrokerError::Spool(format!("fsync temp tombstone: {e}")))?;
                    drop(tmp);
                    fs::rename(&tmp_path, &path)
                        .map_err(|e| BrokerError::Spool(format!("rename tombstone: {e}")))?;
                    if let Ok(dir_file) = File::open(&self.dir) {
                        let _ = dir_file.sync_all();
                    }
                }
                return Ok(path);
            }
        }

        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = item.created_at.unix_timestamp_nanos();
        let file_name = format!("{ts:022}-{seq:06}-{}.json", item.tombstone_id);
        let final_path = self.dir.join(&file_name);
        let tmp_path = self.dir.join(format!(".tmp-{file_name}"));

        let bytes = serde_json::to_vec(item)
            .map_err(|e| BrokerError::Spool(format!("serialise tombstone: {e}")))?;

        let mut tmp = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(nofollow_flag())
            .open(&tmp_path)
            .map_err(|e| BrokerError::Spool(format!("create temp tombstone: {e}")))?;
        tmp.write_all(&bytes)
            .map_err(|e| BrokerError::Spool(format!("write temp tombstone: {e}")))?;
        tmp.sync_all()
            .map_err(|e| BrokerError::Spool(format!("fsync temp tombstone: {e}")))?;
        drop(tmp);

        fs::rename(&tmp_path, &final_path)
            .map_err(|e| BrokerError::Spool(format!("rename tombstone: {e}")))?;
        if let Ok(dir_file) = File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        Ok(final_path)
    }

    /// Lists all pending spooled tombstones in deterministic creation order.
    pub fn list(&self) -> Result<Vec<(PathBuf, SpooledRevocation)>, BrokerError> {
        let _lock = self.acquire_lock()?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.dir)
            .map_err(|e| BrokerError::Spool(format!("read spool dir: {e}")))?
        {
            let entry = entry.map_err(|e| BrokerError::Spool(format!("read spool entry: {e}")))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            paths.push(path);
        }
        paths.sort();

        let mut items = Vec::with_capacity(paths.len());
        for path in paths {
            let mut raw = String::new();
            let read = OpenOptions::new()
                .read(true)
                .custom_flags(nofollow_flag())
                .open(&path)
                .and_then(|mut f| f.read_to_string(&mut raw));
            if let Err(e) = read {
                // Only invalid content (for example non-UTF-8 bytes) is corrupt.
                // Any other error may hide a valid revoke, so signing must stop.
                if e.kind() == std::io::ErrorKind::InvalidData {
                    self.quarantine(&path, &format!("read failed: {e}"))?;
                    continue;
                }
                return Err(BrokerError::Spool(format!(
                    "read spool file '{}': {e}",
                    path.display()
                )));
            }
            let item: SpooledRevocation = match serde_json::from_str(&raw) {
                Ok(item) => item,
                Err(e) => {
                    self.quarantine(&path, &format!("parse failed: {e}"))?;
                    continue;
                }
            };
            if item.has_nul_bytes() {
                self.quarantine(&path, "contains NUL byte")?;
                continue;
            }
            items.push((path, item));
        }
        Ok(items)
    }

    /// Returns the number of pending spooled tombstones.
    pub fn depth(&self) -> Result<usize, BrokerError> {
        Ok(self.list()?.len())
    }

    /// Removes one flushed tombstone file under the exclusive spool lock.
    pub fn remove(&self, path: &Path) -> Result<(), BrokerError> {
        let _lock = self.acquire_lock()?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(BrokerError::Spool(format!(
                "remove flushed tombstone '{}': {e}",
                path.display()
            ))),
        }
    }

    /// Removes one flushed tombstone file under the exclusive spool lock ONLY if its
    /// on-disk content still equals `expected`.
    ///
    /// Returns `Ok(true)` if the file was removed (or already absent), or `Ok(false)` if
    /// another caller upgraded the file in place (for example adding `thread_id`) while
    /// `flush_to_store` was running so the upgraded entry is retained for the next pass.
    pub fn remove_if_unchanged(
        &self,
        path: &Path,
        expected: &SpooledRevocation,
    ) -> Result<bool, BrokerError> {
        let _lock = self.acquire_lock()?;
        let mut raw = String::new();
        match OpenOptions::new()
            .read(true)
            .custom_flags(nofollow_flag())
            .open(path)
            .and_then(|mut f| f.read_to_string(&mut raw))
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(e) => {
                return Err(BrokerError::Spool(format!(
                    "read spool file '{}' before remove: {e}",
                    path.display()
                )));
            }
        }
        let current: SpooledRevocation = match serde_json::from_str(&raw) {
            Ok(item) => item,
            Err(_) => return Ok(false),
        };
        if current != *expected {
            return Ok(false);
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(BrokerError::Spool(format!(
                "remove flushed tombstone '{}': {e}",
                path.display()
            ))),
        }
    }

    /// Runs [`Self::enqueue`] on Tokio's blocking thread pool so file locking and
    /// `fsync` never stall async worker threads.
    pub async fn enqueue_async(&self, item: SpooledRevocation) -> Result<PathBuf, BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.enqueue(&item))
            .await
            .map_err(|e| BrokerError::Spool(format!("spool enqueue task failed: {e}")))?
    }

    /// Runs [`Self::list`] on Tokio's blocking thread pool.
    pub async fn list_async(&self) -> Result<Vec<(PathBuf, SpooledRevocation)>, BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.list())
            .await
            .map_err(|e| BrokerError::Spool(format!("spool list task failed: {e}")))?
    }

    /// Runs [`Self::depth`] on Tokio's blocking thread pool.
    pub async fn depth_async(&self) -> Result<usize, BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.depth())
            .await
            .map_err(|e| BrokerError::Spool(format!("spool depth task failed: {e}")))?
    }

    /// Runs [`Self::remove`] on Tokio's blocking thread pool.
    pub async fn remove_async(&self, path: PathBuf) -> Result<(), BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.remove(&path))
            .await
            .map_err(|e| BrokerError::Spool(format!("spool remove task failed: {e}")))?
    }

    /// Runs [`Self::remove_if_unchanged`] on Tokio's blocking thread pool.
    pub async fn remove_if_unchanged_async(
        &self,
        path: PathBuf,
        expected: SpooledRevocation,
    ) -> Result<bool, BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.remove_if_unchanged(&path, &expected))
            .await
            .map_err(|e| {
                BrokerError::Spool(format!("spool remove_if_unchanged task failed: {e}"))
            })?
    }

    /// Runs [`Self::quarantine_file`] on Tokio's blocking thread pool.
    pub async fn quarantine_async(&self, path: PathBuf, reason: String) -> Result<(), BrokerError> {
        let spool = self.clone();
        tokio::task::spawn_blocking(move || spool.quarantine_file(&path, &reason))
            .await
            .map_err(|e| BrokerError::Spool(format!("spool quarantine task failed: {e}")))?
    }

    /// Flushes all pending tombstones to `store`, returning `(flushed_count, remaining_depth)`.
    ///
    /// Only genuine permanent data errors (PostgreSQL SQLSTATE class `22`, invalid UTF-8 / NUL
    /// bytes, malformed data) quarantine the offending spool item. All other store errors
    /// (`53100` disk full, `53200` OOM, `42501` permission denied, transient/network/timeout)
    /// keep the item safely spooled, continue attempting subsequent items, and return the first
    /// error once the pass finishes so callers can report remaining depth accurately.
    pub async fn flush_to_store(&self, store: &dyn Store) -> Result<(usize, usize), BrokerError> {
        let pending = self.list_async().await?;
        let total = pending.len();
        let mut flushed = 0usize;
        let mut quarantined_here = 0usize;
        let mut first_err: Option<BrokerError> = None;

        for (path, item) in pending {
            let rev = NewRevocation {
                tombstone_id: Some(item.tombstone_id.clone()),
                serial: item.serial,
                grant_id: item.grant_id.clone(),
                pod: item.pod.clone(),
                nodes: item.nodes.clone(),
                reason: item.reason.clone(),
                created_at: item.created_at,
            };
            let result = if item.record_only {
                store.record_revocation(&rev).await
            } else if !item.grant_ids.is_empty() {
                // One store call revokes only the selected grant IDs and records the tombstone.
                store
                    .apply_revocation_for_grants(
                        &item.pod,
                        item.session.as_deref(),
                        Some(&item.grant_ids),
                        &rev,
                    )
                    .await
            } else {
                // Pod-scoped / outage-fallback revoke: resolve same-thread grants (for resumed
                // pods) and delegated child serials (for child pods) before applying the pod's
                // own direct grant revocation so no revoke is lost across a store outage (B4).
                self.flush_pod_fallback_item(store, &item, &rev).await
            };
            match result {
                Ok(_) => {
                    if self.remove_if_unchanged_async(path, item).await? {
                        flushed += 1;
                    }
                }
                Err(err) if err.is_quarantinable_data_error() => {
                    self.quarantine_async(path, format!("permanent data error: {err}"))
                        .await?;
                    quarantined_here += 1;
                }
                Err(err) => {
                    eprintln!(
                        "keywarden-broker: spool flush retained '{}' after store error: {err}",
                        path.display()
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        Ok((flushed, total.saturating_sub(flushed + quarantined_here)))
    }

    async fn flush_pod_fallback_item(
        &self,
        store: &dyn Store,
        item: &SpooledRevocation,
        rev: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        let active_grants = store.list_active_grants(item.created_at).await?;
        for g in active_grants {
            if g.state != GrantState::Active || g.pod == item.pod {
                continue;
            }
            let owner_tid = crate::service::grant_owner_thread_for_spool(&g);
            let child_serials = crate::service::extract_child_serials_for_spool(&g.metadata);
            let same_owner_thread = item
                .thread_id
                .as_deref()
                .is_some_and(|tid| owner_tid.as_deref() == Some(tid));

            if same_owner_thread {
                let session_matches = item.session.as_deref().is_none_or(|s| {
                    g.session == s
                        || child_serials
                            .iter()
                            .any(|cs| cs.pod == item.pod && cs.session == s)
                });
                if !session_matches {
                    continue;
                }
                let (tombstone_id, serial) = match g.serials.first().copied() {
                    Some(first_serial) => (
                        Some(format!("grant:{}:{first_serial}", g.id)),
                        Some(first_serial),
                    ),
                    None => (Some(format!("grant:{}:revoke", g.id)), None),
                };
                let grant_rev = NewRevocation {
                    tombstone_id,
                    serial,
                    grant_id: g.id.clone(),
                    pod: g.pod.clone(),
                    nodes: item.nodes.clone(),
                    reason: item.reason.clone(),
                    created_at: item.created_at,
                };
                store
                    .apply_revocation_for_grants(
                        &g.pod,
                        Some(&g.session),
                        Some(std::slice::from_ref(&g.id)),
                        &grant_rev,
                    )
                    .await?;
            } else {
                // Child pod or cross-thread grantee (or unverified thread during double outage):
                // tombstone ONLY the caller pod's own delegated serials without revoking `g`.
                for cs in child_serials {
                    if cs.pod != item.pod {
                        continue;
                    }
                    if item
                        .session
                        .as_deref()
                        .is_some_and(|s| cs.session.as_str() != s)
                    {
                        continue;
                    }
                    let child_rev = NewRevocation {
                        tombstone_id: Some(format!("grant:{}:{}", g.id, cs.serial)),
                        serial: Some(cs.serial),
                        grant_id: g.id.clone(),
                        pod: item.pod.clone(),
                        nodes: item.nodes.clone(),
                        reason: item.reason.clone(),
                        created_at: item.created_at,
                    };
                    store.record_revocation(&child_rev).await?;
                }
            }
        }

        store
            .apply_revocation(&item.pod, item.session.as_deref(), rev)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::InMemoryStore;
    use crate::store::{GrantKind, GrantRecord};

    fn item(id: &str) -> SpooledRevocation {
        SpooledRevocation {
            tombstone_id: id.to_owned(),
            serial: Some(7),
            grant_id: "g1".to_owned(),
            pod: "pod-1".to_owned(),
            session: Some("sess-1".to_owned()),
            nodes: vec!["node-a".to_owned()],
            reason: "test".to_owned(),
            created_at: OffsetDateTime::now_utc(),
            record_only: false,
            grant_ids: Vec::new(),
            thread_id: None,
        }
    }

    #[tokio::test]
    async fn record_only_spooled_revocation_does_not_revoke_unrelated_pod_grants() {
        use crate::store::{GrantKind, GrantRecord, GrantState};
        use time::Duration;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        let store = InMemoryStore::new();
        let now = OffsetDateTime::now_utc();

        // Child pod holds its own independent active SSH grant.
        let own_grant = GrantRecord {
            id: "grant-child-own".to_owned(),
            kind: GrantKind::Ssh,
            pod: "pod-child".to_owned(),
            session: "sess-child-own".to_owned(),
            principal: Some("agent-child".to_owned()),
            key_fingerprint: Some("SHA256:child".to_owned()),
            nodes: vec!["node-b".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(30),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: vec![99],
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
        };
        store
            .insert_grant(&own_grant)
            .await
            .expect("insert child own grant");

        let child_tombstone = SpooledRevocation {
            tombstone_id: "grant:grant-parent:child-pod:pod-child".to_owned(),
            serial: None,
            grant_id: "grant-parent".to_owned(),
            pod: "pod-child".to_owned(),
            session: None,
            nodes: vec!["node-a".to_owned()],
            reason: "parent revoked".to_owned(),
            created_at: now,
            record_only: true,
            grant_ids: Vec::new(),
            thread_id: None,
        };
        spool.enqueue(&child_tombstone).expect("enqueue child tomb");

        let (flushed, remaining) = spool.flush_to_store(&store).await.expect("flush");
        assert_eq!((flushed, remaining), (1, 0));

        // Tombstone was recorded.
        let revs = store.list_revocations_after(0).await.expect("list revs");
        assert!(revs
            .iter()
            .any(|r| r.tombstone_id.as_deref() == Some("grant:grant-parent:child-pod:pod-child")));

        // Child pod's own unrelated active grant remains active!
        let still_active = store
            .get_active_grant(
                "pod-child",
                "sess-child-own",
                GrantKind::Ssh,
                now + Duration::seconds(1),
            )
            .await
            .expect("get active grant");
        assert!(
            still_active.is_some(),
            "record_only child tombstone must not revoke unrelated active grants owned by child_pod"
        );
    }

    #[tokio::test]
    async fn corrupt_spool_file_is_quarantined_and_does_not_block_list_or_flush() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        let good = spool.enqueue(&item("rev-good")).expect("enqueue");
        let bad = spool.dir().join("00000000000000000000000-000000-bad.json");
        fs::write(&bad, b"{not json").expect("write corrupt file");

        let listed = spool.list().expect("list survives a corrupt file");
        assert_eq!(listed.len(), 1, "the good tombstone is still listed");
        assert_eq!(listed[0].0, good);
        assert_eq!(spool.quarantined_total(), 1);
        assert!(!bad.exists(), "corrupt file is moved away");
        assert!(
            spool
                .dir()
                .join("00000000000000000000000-000000-bad.json.corrupt")
                .exists(),
            "corrupt file keeps a quarantine name"
        );

        let store = InMemoryStore::new();
        let (flushed, remaining) = spool.flush_to_store(&store).await.expect("flush");
        assert_eq!((flushed, remaining), (1, 0));
        assert_eq!(spool.list().expect("list again").len(), 0);
        assert_eq!(spool.quarantined_total(), 1, "no repeat quarantine");
    }

    /// Returns true when the process ignores file permissions (for example root).
    fn ignores_permissions(probe: &Path) -> bool {
        fs::write(probe, b"x").expect("write probe");
        fs::set_permissions(probe, fs::Permissions::from_mode(0o000)).expect("chmod probe");
        let open = File::open(probe).is_ok();
        fs::set_permissions(probe, fs::Permissions::from_mode(0o600)).expect("restore probe");
        open
    }

    #[test]
    fn non_parse_read_error_fails_closed_and_leaves_the_file() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        if ignores_permissions(&dir.path().join("probe")) {
            return;
        }
        let good = spool.enqueue(&item("rev-good")).expect("enqueue");
        fs::set_permissions(&good, fs::Permissions::from_mode(0o000)).expect("chmod");

        let err = spool
            .list()
            .expect_err("unreadable file must fail the list");
        assert!(err.to_string().contains("read spool file"), "{err}");
        assert!(good.exists(), "valid revoke stays in place");
        assert_eq!(spool.quarantined_total(), 0);
        assert!(!spool
            .dir()
            .join(format!(
                "{}.corrupt",
                good.file_name().and_then(|n| n.to_str()).expect("name")
            ))
            .exists());
        assert!(spool.depth().is_err(), "depth also fails closed");

        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).expect("restore");
        assert_eq!(spool.list().expect("list after recovery").len(), 1);
    }

    #[test]
    fn invalid_utf8_file_is_quarantined() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        let bad = spool.dir().join("00000000000000000000000-000000-bin.json");
        fs::write(&bad, [0xff, 0xfe, 0x00]).expect("write bad bytes");
        assert!(spool.list().expect("list").is_empty());
        assert_eq!(spool.quarantined_total(), 1);
        assert!(!bad.exists());
    }

    #[test]
    fn failed_quarantine_rename_fails_closed() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        if ignores_permissions(&dir.path().join("probe")) {
            return;
        }
        let bad = spool.dir().join("00000000000000000000000-000000-bad.json");
        fs::write(&bad, b"{not json").expect("write corrupt file");
        // A read-only directory lets the rename fail while the file stays readable.
        fs::set_permissions(spool.dir(), fs::Permissions::from_mode(0o500)).expect("chmod dir");

        let result = spool.list();
        fs::set_permissions(spool.dir(), fs::Permissions::from_mode(0o700)).expect("restore dir");
        let err = result.expect_err("failed rename must fail the list");
        assert!(err.to_string().contains("cannot quarantine"), "{err}");
        assert!(bad.exists(), "file stays in place");
        assert_eq!(spool.quarantined_total(), 0);
    }

    #[tokio::test]
    async fn nul_byte_in_spooled_json_is_quarantined_on_list() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");
        let mut poison = item("rev-poison");
        poison.reason = "bad\0reason".to_owned();
        let poison_path = spool.enqueue(&poison).expect("enqueue poison");
        let good_path = spool.enqueue(&item("rev-good")).expect("enqueue good");

        let listed = spool.list_async().await.expect("list_async");
        assert_eq!(listed.len(), 1, "only the valid item should remain listed");
        assert_eq!(listed[0].0, good_path);
        assert_eq!(spool.quarantined_total(), 1);
        assert!(!poison_path.exists());

        let store = InMemoryStore::new();
        let (flushed, remaining) = spool.flush_to_store(&store).await.expect("flush");
        assert_eq!((flushed, remaining), (1, 0));
    }

    #[derive(Debug)]
    struct PoisonAwareStore {
        inner: InMemoryStore,
        permanent_tombstone_id: String,
        disk_full_tombstone_id: Option<String>,
        transient_tombstone_id: String,
    }

    #[async_trait::async_trait]
    impl Store for PoisonAwareStore {
        async fn ping(&self) -> Result<(), BrokerError> {
            self.inner.ping().await
        }
        async fn spend_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
            self.inner.spend_nonce(jti, grant_id, at).await
        }
        async fn spend_shadow_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
            self.inner.spend_shadow_nonce(jti, grant_id, at).await
        }
        async fn cancel_nonce(
            &self,
            jti: &str,
            reason: &str,
            at: OffsetDateTime,
        ) -> Result<(), BrokerError> {
            self.inner.cancel_nonce(jti, reason, at).await
        }
        async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
            self.inner.insert_grant(grant).await
        }
        async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
            self.inner.update_grant(grant).await
        }
        async fn get_active_grant(
            &self,
            pod: &str,
            session: &str,
            kind: GrantKind,
            now: OffsetDateTime,
        ) -> Result<Option<GrantRecord>, BrokerError> {
            self.inner.get_active_grant(pod, session, kind, now).await
        }
        async fn list_active_grants_for_pod(
            &self,
            pod: &str,
            now: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.list_active_grants_for_pod(pod, now).await
        }
        async fn count_active_grants_by_kind(
            &self,
            now: OffsetDateTime,
        ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
            self.inner.count_active_grants_by_kind(now).await
        }
        async fn mark_grants_revoked(
            &self,
            pod: &str,
            session: Option<&str>,
            at: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.mark_grants_revoked(pod, session, at).await
        }
        async fn append_grant_event(
            &self,
            event: &crate::store::NewGrantEvent,
        ) -> Result<crate::store::GrantEvent, BrokerError> {
            self.inner.append_grant_event(event).await
        }
        async fn list_grant_events(
            &self,
            grant_id: &str,
        ) -> Result<Vec<crate::store::GrantEvent>, BrokerError> {
            self.inner.list_grant_events(grant_id).await
        }
        async fn record_revocation(
            &self,
            rev: &NewRevocation,
        ) -> Result<crate::store::RevocationRecord, BrokerError> {
            if rev.tombstone_id.as_deref() == Some(self.permanent_tombstone_id.as_str()) {
                return Err(BrokerError::StoreData(
                    "postgres data error (22021): invalid byte sequence for encoding UTF8"
                        .to_owned(),
                ));
            }
            if self
                .disk_full_tombstone_id
                .as_deref()
                .is_some_and(|id| rev.tombstone_id.as_deref() == Some(id))
            {
                return Err(BrokerError::Store(
                    "postgres error (53100): could not extend file: No space left on device"
                        .to_owned(),
                ));
            }
            if rev.tombstone_id.as_deref() == Some(self.transient_tombstone_id.as_str()) {
                return Err(BrokerError::StoreUnavailable(
                    "connection reset by peer".to_owned(),
                ));
            }
            self.inner.record_revocation(rev).await
        }
        async fn list_revocations_after(
            &self,
            last_id: i64,
        ) -> Result<Vec<crate::store::RevocationRecord>, BrokerError> {
            self.inner.list_revocations_after(last_id).await
        }
        async fn upsert_node_attestation(
            &self,
            attestation: &crate::store::NodeAttestationRecord,
        ) -> Result<(), BrokerError> {
            self.inner.upsert_node_attestation(attestation).await
        }
        async fn get_node_attestation(
            &self,
            node: &str,
        ) -> Result<Option<crate::store::NodeAttestationRecord>, BrokerError> {
            self.inner.get_node_attestation(node).await
        }
        async fn revoke_grant(
            &self,
            grant_id: &str,
            pod: &str,
            at: OffsetDateTime,
            reason: &str,
            event: Option<&crate::store::NewGrantEvent>,
            audit: Option<&crate::store::NewAuditRecord>,
        ) -> Result<Option<GrantRecord>, BrokerError> {
            self.inner
                .revoke_grant(grant_id, pod, at, reason, event, audit)
                .await
        }
        async fn apply_revocation(
            &self,
            pod: &str,
            session: Option<&str>,
            rev: &NewRevocation,
        ) -> Result<crate::store::RevocationRecord, BrokerError> {
            self.apply_revocation_for_grants(pod, session, None, rev)
                .await
        }
        async fn apply_revocation_for_grants(
            &self,
            pod: &str,
            session: Option<&str>,
            grant_ids: Option<&[String]>,
            rev: &NewRevocation,
        ) -> Result<crate::store::RevocationRecord, BrokerError> {
            if rev.tombstone_id.as_deref() == Some(self.permanent_tombstone_id.as_str()) {
                return Err(BrokerError::StoreData(
                    "postgres data error (22021): invalid byte sequence for encoding UTF8"
                        .to_owned(),
                ));
            }
            if self
                .disk_full_tombstone_id
                .as_deref()
                .is_some_and(|id| rev.tombstone_id.as_deref() == Some(id))
            {
                return Err(BrokerError::Store(
                    "postgres error (53100): could not extend file: No space left on device"
                        .to_owned(),
                ));
            }
            if rev.tombstone_id.as_deref() == Some(self.transient_tombstone_id.as_str()) {
                return Err(BrokerError::StoreUnavailable(
                    "connection reset by peer".to_owned(),
                ));
            }
            self.inner
                .apply_revocation_for_grants(pod, session, grant_ids, rev)
                .await
        }
        async fn list_node_attestations(
            &self,
        ) -> Result<Vec<crate::store::NodeAttestationRecord>, BrokerError> {
            self.inner.list_node_attestations().await
        }
        async fn append_audit(
            &self,
            audit: &crate::store::NewAuditRecord,
        ) -> Result<crate::store::AuditRecord, BrokerError> {
            self.inner.append_audit(audit).await
        }
        async fn list_audits(&self) -> Result<Vec<crate::store::AuditRecord>, BrokerError> {
            self.inner.list_audits().await
        }
    }

    #[tokio::test]
    async fn permanent_store_error_quarantines_poison_item_and_flushes_subsequent_items() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");

        let poison_path = spool.enqueue(&item("rev-perm-fail")).expect("enqueue perm");
        let good_path = spool.enqueue(&item("rev-good-1")).expect("enqueue good 1");
        let disk_full_path = spool
            .enqueue(&item("rev-disk-full"))
            .expect("enqueue disk full");
        let transient_path = spool
            .enqueue(&item("rev-transient"))
            .expect("enqueue transient");
        let after_transient_path = spool.enqueue(&item("rev-good-2")).expect("enqueue good 2");

        let store = PoisonAwareStore {
            inner: InMemoryStore::new(),
            permanent_tombstone_id: "rev-perm-fail".to_owned(),
            disk_full_tombstone_id: Some("rev-disk-full".to_owned()),
            transient_tombstone_id: "rev-transient".to_owned(),
        };

        let err = spool.flush_to_store(&store).await.expect_err(
            "non-data operational/transient errors must fail flush and keep items spooled",
        );
        assert!(
            !err.is_quarantinable_data_error(),
            "operational error must not be quarantinable: {err:?}"
        );
        assert_eq!(
            spool.quarantined_total(),
            1,
            "only SQLSTATE class 22 data error may be quarantined"
        );
        assert!(
            !poison_path.exists(),
            "class 22 data failure moved to quarantine"
        );
        assert!(!good_path.exists(), "good-1 flushed and removed");
        assert!(
            disk_full_path.exists(),
            "SQLSTATE 53100 disk full must stay in spool for retry, never quarantined"
        );
        assert!(
            transient_path.exists(),
            "transient error must stay in spool for retry"
        );
        assert!(
            !after_transient_path.exists(),
            "later healthy items must continue flushing past non-data errors"
        );
        assert_eq!(
            spool.depth().expect("depth"),
            2,
            "remaining depth accurately reflects retained items"
        );

        let stored = store.inner.list_revocations_after(0).await.expect("list");
        assert_eq!(stored.len(), 2);
        assert!(stored
            .iter()
            .any(|r| r.tombstone_id.as_deref() == Some("rev-good-1")));
        assert!(stored
            .iter()
            .any(|r| r.tombstone_id.as_deref() == Some("rev-good-2")));

        // Once the store recovers, both retained items (53100 and transient) flush cleanly.
        let (flushed, remaining) = spool
            .flush_to_store(&store.inner)
            .await
            .expect("flush after store recovery");
        assert_eq!((flushed, remaining), (2, 0));
        assert_eq!(spool.quarantined_total(), 1);
        let stored_after = store.inner.list_revocations_after(0).await.expect("list");
        assert_eq!(stored_after.len(), 4);
        assert!(stored_after
            .iter()
            .any(|r| r.tombstone_id.as_deref() == Some("rev-disk-full")));
        assert!(stored_after
            .iter()
            .any(|r| r.tombstone_id.as_deref() == Some("rev-transient")));
    }

    #[test]
    fn reopening_spool_initializes_quarantined_counter_from_existing_corrupt_files() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool_dir = dir.path().join("sp");
        {
            let spool = RevokeSpool::open(&spool_dir).expect("open spool");
            let bad1 = spool.dir().join("00000000000000000000001-000000-bad1.json");
            let bad2 = spool.dir().join("00000000000000000000002-000000-bad2.json");
            fs::write(&bad1, b"{not json").expect("write bad1");
            fs::write(&bad2, b"{still not json").expect("write bad2");
            assert!(spool.list().expect("list quarantines both").is_empty());
            assert_eq!(spool.quarantined_total(), 2);
        }

        // Reopening after a restart must preserve the persisted `.corrupt` file count.
        let reopened = RevokeSpool::open(&spool_dir).expect("reopen spool");
        assert_eq!(reopened.quarantined_total(), 2);
    }

    #[test]
    fn enqueue_deduplicates_deterministic_tombstone_id_and_upgrades_thread_id() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("sp")).expect("open spool");

        let mut first = item("pod:pod-nobody");
        first.thread_id = None;
        let p1 = spool.enqueue(&first).expect("first enqueue");
        let p2 = spool.enqueue(&first).expect("duplicate enqueue");
        assert_eq!(p1, p2, "duplicate tombstone_id must reuse existing path");
        assert_eq!(spool.depth().expect("depth"), 1);

        // If a subsequent call resolves `thread_id`, enqueue updates the pending entry in place.
        let mut upgraded = first.clone();
        upgraded.thread_id = Some("thr-p".to_owned());
        let p3 = spool.enqueue(&upgraded).expect("upgrade enqueue");
        assert_eq!(p3, p1);
        assert_eq!(spool.depth().expect("depth after upgrade"), 1);
        let listed = spool.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1.thread_id.as_deref(), Some("thr-p"));
    }

    #[tokio::test]
    async fn r2_thread_upgrade_during_flush() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Debug)]
        struct UpgradeDuringFlushStore {
            inner: InMemoryStore,
            spool: Arc<RevokeSpool>,
            upgraded: AtomicBool,
            seen_revocations: Mutex<Vec<NewRevocation>>,
        }

        #[async_trait::async_trait]
        impl Store for UpgradeDuringFlushStore {
            async fn ping(&self) -> Result<(), BrokerError> {
                self.inner.ping().await
            }
            async fn spend_nonce(
                &self,
                jti: &str,
                grant_id: &str,
                at: OffsetDateTime,
            ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
                self.inner.spend_nonce(jti, grant_id, at).await
            }
            async fn spend_shadow_nonce(
                &self,
                jti: &str,
                grant_id: &str,
                at: OffsetDateTime,
            ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
                self.inner.spend_shadow_nonce(jti, grant_id, at).await
            }
            async fn cancel_nonce(
                &self,
                jti: &str,
                reason: &str,
                at: OffsetDateTime,
            ) -> Result<(), BrokerError> {
                self.inner.cancel_nonce(jti, reason, at).await
            }
            async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
                self.inner.insert_grant(grant).await
            }
            async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
                self.inner.update_grant(grant).await
            }
            async fn get_active_grant(
                &self,
                pod: &str,
                session: &str,
                kind: GrantKind,
                now: OffsetDateTime,
            ) -> Result<Option<GrantRecord>, BrokerError> {
                self.inner.get_active_grant(pod, session, kind, now).await
            }
            async fn list_active_grants_for_pod(
                &self,
                pod: &str,
                now: OffsetDateTime,
            ) -> Result<Vec<GrantRecord>, BrokerError> {
                self.inner.list_active_grants_for_pod(pod, now).await
            }
            async fn list_active_grants(
                &self,
                now: OffsetDateTime,
            ) -> Result<Vec<GrantRecord>, BrokerError> {
                // Simulate a concurrent retry upgrading `thread_id` while the first flush
                // is in flight.
                if !self.upgraded.swap(true, Ordering::AcqRel) {
                    let mut upgraded_item = item("pod:pod-race");
                    upgraded_item.pod = "pod-race".to_owned();
                    upgraded_item.grant_id = String::new();
                    upgraded_item.thread_id = Some("thr-upgraded".to_owned());
                    self.spool
                        .enqueue(&upgraded_item)
                        .expect("mid-flush upgrade");
                }
                self.inner.list_active_grants(now).await
            }
            async fn count_active_grants_by_kind(
                &self,
                now: OffsetDateTime,
            ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
                self.inner.count_active_grants_by_kind(now).await
            }
            async fn mark_grants_revoked(
                &self,
                pod: &str,
                session: Option<&str>,
                at: OffsetDateTime,
            ) -> Result<Vec<GrantRecord>, BrokerError> {
                self.inner.mark_grants_revoked(pod, session, at).await
            }
            async fn append_grant_event(
                &self,
                event: &crate::store::NewGrantEvent,
            ) -> Result<crate::store::GrantEvent, BrokerError> {
                self.inner.append_grant_event(event).await
            }
            async fn list_grant_events(
                &self,
                grant_id: &str,
            ) -> Result<Vec<crate::store::GrantEvent>, BrokerError> {
                self.inner.list_grant_events(grant_id).await
            }
            async fn append_audit(
                &self,
                record: &crate::store::NewAuditRecord,
            ) -> Result<crate::store::AuditRecord, BrokerError> {
                self.inner.append_audit(record).await
            }
            async fn record_revocation(
                &self,
                rev: &NewRevocation,
            ) -> Result<crate::store::RevocationRecord, BrokerError> {
                self.seen_revocations.lock().unwrap().push(rev.clone());
                self.inner.record_revocation(rev).await
            }
            async fn list_revocations_after(
                &self,
                after_id: i64,
            ) -> Result<Vec<crate::store::RevocationRecord>, BrokerError> {
                self.inner.list_revocations_after(after_id).await
            }
            async fn upsert_node_attestation(
                &self,
                record: &crate::store::NodeAttestationRecord,
            ) -> Result<(), BrokerError> {
                self.inner.upsert_node_attestation(record).await
            }
            async fn get_node_attestation(
                &self,
                node: &str,
            ) -> Result<Option<crate::store::NodeAttestationRecord>, BrokerError> {
                self.inner.get_node_attestation(node).await
            }
            async fn list_node_attestations(
                &self,
            ) -> Result<Vec<crate::store::NodeAttestationRecord>, BrokerError> {
                self.inner.list_node_attestations().await
            }
            async fn list_audits(&self) -> Result<Vec<crate::store::AuditRecord>, BrokerError> {
                self.inner.list_audits().await
            }
            async fn revoke_grant(
                &self,
                grant_id: &str,
                pod: &str,
                at: OffsetDateTime,
                reason: &str,
                event: Option<&crate::store::NewGrantEvent>,
                audit: Option<&crate::store::NewAuditRecord>,
            ) -> Result<Option<GrantRecord>, BrokerError> {
                self.inner
                    .revoke_grant(grant_id, pod, at, reason, event, audit)
                    .await
            }
        }

        let dir = tempfile::TempDir::new().expect("tempdir");
        let spool = Arc::new(RevokeSpool::open(dir.path().join("sp")).expect("open spool"));
        let mut initial = item("pod:pod-race");
        initial.pod = "pod-race".to_owned();
        initial.grant_id = String::new();
        initial.thread_id = None;
        spool.enqueue(&initial).expect("initial enqueue");

        let store = UpgradeDuringFlushStore {
            inner: InMemoryStore::new(),
            spool: Arc::clone(&spool),
            upgraded: AtomicBool::new(false),
            seen_revocations: Mutex::new(Vec::new()),
        };

        // First flush sees the mid-flush file upgrade and MUST NOT delete the upgraded file.
        let (_flushed1, remaining1) = spool.flush_to_store(&store).await.expect("first flush");
        assert_eq!(
            remaining1, 1,
            "upgraded spool entry must be retained for the next flush pass"
        );
        let pending = spool.list().expect("list after first flush");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.thread_id.as_deref(), Some("thr-upgraded"));

        // Second flush delivers the upgraded entry cleanly and removes the file.
        let (flushed2, remaining2) = spool.flush_to_store(&store).await.expect("second flush");
        assert_eq!((flushed2, remaining2), (1, 0));
    }
}
