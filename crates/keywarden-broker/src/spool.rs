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
use crate::store::{NewRevocation, Store};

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
        let this = Self {
            dir,
            lock_path,
            quarantined: Arc::new(AtomicU64::new(0)),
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
        fs::rename(path, PathBuf::from(&target)).map_err(|e| {
            BrokerError::Spool(format!(
                "cannot quarantine spool file '{}' ({reason}): {e}",
                path.display()
            ))
        })?;
        self.quarantined.fetch_add(1, Ordering::Relaxed);
        eprintln!(
            "keywarden-broker: quarantined spool file '{}': {reason}",
            path.display()
        );
        Ok(())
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
    pub fn enqueue(&self, item: &SpooledRevocation) -> Result<PathBuf, BrokerError> {
        let _lock = self.acquire_lock()?;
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

    /// Flushes all pending tombstones to `store`, returning `(flushed_count, remaining_depth)`.
    ///
    /// Stops on the first store error so failed tombstones remain safely spooled
    /// for the next retry cycle.
    pub async fn flush_to_store(&self, store: &dyn Store) -> Result<(usize, usize), BrokerError> {
        let pending = self.list()?;
        let total = pending.len();
        let mut flushed = 0usize;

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
            if item.record_only {
                store.record_revocation(&rev).await?;
            } else {
                // One store call revokes the pod's grants and records the tombstone together.
                store
                    .apply_revocation(&item.pod, item.session.as_deref(), &rev)
                    .await?;
            }
            self.remove(&path)?;
            flushed += 1;
        }

        Ok((flushed, total.saturating_sub(flushed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::InMemoryStore;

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
}
