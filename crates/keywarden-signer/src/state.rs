//! Persistent signer state with exclusive `flock` locking and atomic rename.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use keywarden_token::{parse_utc_rfc3339, TOKEN_LIFETIME_SECONDS};
use rand_core::{OsRng, RngCore};
use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags, CWD};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::error::SignerError;
use crate::service::SignResponse;

pub const STATE_SCHEMA_VERSION: u32 = 1;
/// Extra safety margin added after expiry before pruning grants or spent nonces.
pub const DEFAULT_PRUNE_MARGIN_SECONDS: i64 = 300;
const STATE_TMP_PREFIX: &str = "state.json.tmp.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub grants_removed: usize,
    pub spent_jti_removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedSignResult {
    pub pod: String,
    pub session: String,
    pub user: String,
    pub thread: String,
    pub principal: String,
    pub key_fingerprint: String,
    pub nodes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub response: SignResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerState {
    pub version: u32,
    #[serde(default)]
    pub spent_jti: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signed_by_jti: BTreeMap<String, CachedSignResult>,
    #[serde(default)]
    pub grants: BTreeMap<String, GrantRecord>,
}

impl Default for SignerState {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            spent_jti: BTreeMap::new(),
            signed_by_jti: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }
}

impl SignerState {
    /// Prunes expired grants (together with their stored tokens and serials) and spent nonces
    /// once they are safely past the point where they can ever be used or replayed.
    ///
    /// A spent nonce recorded at `spent_at` came from a token with `iat <= spent_at + skew`
    /// and `exp - iat <= TOKEN_LIFETIME_SECONDS`, so the token cannot verify after
    /// `spent_at + TOKEN_LIFETIME_SECONDS + 2 * skew`. Adding `margin_seconds` ensures spent
    /// nonces are never pruned while their token could still verify.
    ///
    /// Similarly, `resign_delegated` falls back to offline cross-node verification when a grant
    /// is absent from local state, trusting `parent_first_grant_at` up to `exp + skew` and
    /// `win_end` up to `parent_first_grant_at + max_window_minutes`. Keeping each grant until
    /// `max(window_end, first_grant_at + TOKEN_LIFETIME_SECONDS + 2 * skew + max_window_minutes) + margin`
    /// guarantees expired local grants are never reopened via the cross-node fallback.
    pub fn prune(
        &mut self,
        now: OffsetDateTime,
        token_clock_skew_seconds: i64,
        max_window_minutes: u32,
        margin_seconds: i64,
    ) -> PruneStats {
        let margin = Duration::seconds(margin_seconds.max(0));
        let skew = Duration::seconds(token_clock_skew_seconds.max(0));
        let jti_retention = Duration::seconds(TOKEN_LIFETIME_SECONDS) + skew + skew + margin;
        let fallback_span = Duration::seconds(TOKEN_LIFETIME_SECONDS)
            + skew
            + skew
            + Duration::minutes(i64::from(max_window_minutes));

        let grants_before = self.grants.len();
        self.grants.retain(|_, grant| {
            let Ok(window_end) = parse_utc_rfc3339(&grant.window_end, "window_end") else {
                // Fail safe: keep entries with unparseable timestamps rather than dropping them.
                return true;
            };
            let Ok(first_grant_at) = parse_utc_rfc3339(&grant.first_grant_at, "first_grant_at")
            else {
                return true;
            };
            let keep_until = window_end.max(first_grant_at + fallback_span) + margin;
            now <= keep_until
        });
        let grants_removed = grants_before - self.grants.len();

        let jti_before = self.spent_jti.len();
        self.spent_jti.retain(|_, spent_at_raw| {
            match parse_utc_rfc3339(spent_at_raw, "spent_at") {
                Ok(spent_at) => now <= spent_at + jti_retention,
                // Fail safe: keep unparseable nonces so they cannot be replayed.
                Err(_) => true,
            }
        });
        let spent_jti_removed = jti_before - self.spent_jti.len();
        self.signed_by_jti
            .retain(|jti, _| self.spent_jti.contains_key(jti));

        PruneStats {
            grants_removed,
            spent_jti_removed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub pod: String,
    pub session: String,
    pub key_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_version: Option<u32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_jti: String,
    #[serde(default)]
    pub revoked: bool,
    pub approved_nodes: BTreeSet<String>,
    pub first_grant_at: String,
    pub window_end: String,
    pub tokens: Vec<String>,
    pub serials: Vec<u64>,
}

#[must_use]
pub fn grant_map_key(pod: &str, session: &str) -> String {
    serde_json::to_string(&(pod, session)).unwrap_or_else(|_| format!("{pod}\0{session}"))
}

pub(crate) fn check_dir_perms(
    dir: &Path,
    expected_mode: u32,
    strict: bool,
) -> Result<(), SignerError> {
    let meta = fs::symlink_metadata(dir).map_err(|e| SignerError::Permission(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SignerError::Permission("not a real directory".into()));
    }
    if strict {
        let (uid, mode) = (getuid().as_raw(), meta.mode() & 0o7777);
        if meta.uid() != uid || mode != expected_mode {
            let msg = format!(
                "uid {} mode {mode:04o} != uid {uid} mode {expected_mode:04o}",
                meta.uid()
            );
            return Err(SignerError::Permission(msg));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
    lock_path: PathBuf,
    state_path: PathBuf,
}

impl StateStore {
    pub fn open(dir: impl Into<PathBuf>, strict_perms: bool) -> Result<Self, SignerError> {
        let dir = dir.into();
        check_dir_perms(&dir, 0o700, strict_perms)?;
        let (lock_path, state_path) = (dir.join("state.lock"), dir.join("state.json"));
        let lock = open_lock(&lock_path)?;
        flock(&lock, FlockOperation::LockExclusive).map_err(sio)?;
        cleanup_stale_tmp_files(&dir);
        let _ = flock(&lock, FlockOperation::Unlock);
        Ok(Self {
            dir,
            lock_path,
            state_path,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn transact<T, F: FnOnce(&mut SignerState) -> Result<T, SignerError>>(
        &self,
        f: F,
    ) -> Result<T, SignerError> {
        let lock = open_lock(&self.lock_path)?;
        flock(&lock, FlockOperation::LockExclusive).map_err(sio)?;
        let res = (|| {
            let mut state = self.read_state()?;
            let out = f(&mut state)?;
            self.write_atomic(&state)?;
            Ok(out)
        })();
        let _ = flock(&lock, FlockOperation::Unlock);
        res
    }

    fn read_state(&self) -> Result<SignerState, SignerError> {
        match fs::read(&self.state_path) {
            Ok(bytes) => {
                let s: SignerState = serde_json::from_slice(&bytes).map_err(sio)?;
                if s.version != STATE_SCHEMA_VERSION {
                    return Err(sio("bad state version"));
                }
                Ok(s)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SignerState::default()),
            Err(e) => Err(sio(e)),
        }
    }

    fn write_atomic(&self, state: &SignerState) -> Result<(), SignerError> {
        let bytes = serde_json::to_vec_pretty(state).map_err(sio)?;
        let mut suffix = [0u8; 16];
        OsRng.fill_bytes(&mut suffix);
        let tmp = self.dir.join(format!(
            "{STATE_TMP_PREFIX}{}.{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let res = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.state_path)
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(sio(e));
        }
        if let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}

fn sio(e: impl std::fmt::Display) -> SignerError {
    SignerError::StateIo(e.to_string())
}

fn open_lock(path: &Path) -> Result<File, SignerError> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW;
    let fd = openat(CWD, path, flags, Mode::from_raw_mode(0o600)).map_err(sio)?;
    Ok(File::from(fd))
}

fn cleanup_stale_tmp_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(STATE_TMP_PREFIX) {
            continue;
        }
        if entry.file_type().is_ok_and(|ft| ft.is_file()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use keywarden_token::{
        format_utc_rfc3339, DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_MAX_WINDOW_MINUTES,
    };

    use super::*;

    fn sample_grant(
        pod: &str,
        first_grant_at: OffsetDateTime,
        window_end: OffsetDateTime,
    ) -> GrantRecord {
        GrantRecord {
            pod: pod.into(),
            session: "sess-1".into(),
            key_fingerprint: "SHA256:test".into(),
            approval_version: Some(1),
            origin_jti: "jti-origin".into(),
            revoked: false,
            approved_nodes: BTreeSet::from(["node-a".into()]),
            first_grant_at: format_utc_rfc3339(first_grant_at).unwrap(),
            window_end: format_utc_rfc3339(window_end).unwrap(),
            tokens: vec!["tok-1".into(), "tok-2".into()],
            serials: vec![100, 101],
        }
    }

    #[test]
    fn prune_keeps_grants_and_nonces_through_exact_safety_boundary() {
        let base = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let skew = DEFAULT_CLOCK_SKEW_SECONDS;
        let max_window = DEFAULT_MAX_WINDOW_MINUTES;
        let margin = DEFAULT_PRUNE_MARGIN_SECONDS;

        let mut state = SignerState::default();
        // Grant starts at base and expires at base + 60m.
        let grant_end = base + Duration::minutes(60);
        state.grants.insert(
            grant_map_key("pod-1", "sess-1"),
            sample_grant("pod-1", base, grant_end),
        );
        // Corrupt grant with unparseable first_grant_at must be kept fail-safe.
        let mut corrupt_grant = sample_grant("pod-bad", base, grant_end);
        corrupt_grant.first_grant_at = "not-a-timestamp".into();
        state
            .grants
            .insert(grant_map_key("pod-bad", "sess-1"), corrupt_grant);
        // Nonce spent at base.
        state
            .spent_jti
            .insert("jti-1".into(), format_utc_rfc3339(base).unwrap());
        // Corrupt nonce must be kept fail-safe.
        state
            .spent_jti
            .insert("jti-bad".into(), "not-a-timestamp".into());

        // Right at the nonce retention boundary: still retained.
        let jti_boundary = base + Duration::seconds(TOKEN_LIFETIME_SECONDS + 2 * skew + margin);
        let stats = state.prune(jti_boundary, skew, max_window, margin);
        assert_eq!(stats, PruneStats::default());
        assert!(state.spent_jti.contains_key("jti-1"));
        assert!(state.grants.contains_key(&grant_map_key("pod-1", "sess-1")));

        // 1 second past nonce retention boundary: nonce is pruned, grant stays.
        let stats = state.prune(
            jti_boundary + Duration::seconds(1),
            skew,
            max_window,
            margin,
        );
        assert_eq!(
            stats,
            PruneStats {
                grants_removed: 0,
                spent_jti_removed: 1,
            }
        );
        assert!(!state.spent_jti.contains_key("jti-1"));
        assert!(state.spent_jti.contains_key("jti-bad"));
        assert!(state.grants.contains_key(&grant_map_key("pod-1", "sess-1")));

        // Past window_end + margin, the grant MUST still remain until cross-node fallback
        // can no longer accept its tokens.
        let stats = state.prune(
            grant_end + Duration::seconds(margin + 1),
            skew,
            max_window,
            margin,
        );
        assert_eq!(stats, PruneStats::default());
        assert!(state.grants.contains_key(&grant_map_key("pod-1", "sess-1")));

        // Right at the full grant retention boundary (first_grant_at + TOKEN_LIFETIME + 2*skew + max_window + margin):
        // still retained.
        let grant_boundary = base
            + Duration::seconds(TOKEN_LIFETIME_SECONDS + 2 * skew + margin)
            + Duration::minutes(i64::from(max_window));
        let stats = state.prune(grant_boundary, skew, max_window, margin);
        assert_eq!(stats, PruneStats::default());
        assert!(state.grants.contains_key(&grant_map_key("pod-1", "sess-1")));

        // 1 second past grant retention boundary: grant (with tokens & serials) is pruned;
        // corrupt grant remains fail-safe.
        let stats = state.prune(
            grant_boundary + Duration::seconds(1),
            skew,
            max_window,
            margin,
        );
        assert_eq!(
            stats,
            PruneStats {
                grants_removed: 1,
                spent_jti_removed: 0,
            }
        );
        assert!(!state.grants.contains_key(&grant_map_key("pod-1", "sess-1")));
        assert!(state
            .grants
            .contains_key(&grant_map_key("pod-bad", "sess-1")));
        assert!(state.spent_jti.contains_key("jti-bad"));
    }

    #[test]
    fn prune_protects_early_spent_nonce_past_token_expiry_plus_skew() {
        // Token issued with iat = t0, exp = t0 + TOKEN_LIFETIME_SECONDS.
        // Earliest valid spend time under clock skew is t0 - skew.
        let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let skew = DEFAULT_CLOCK_SKEW_SECONDS;
        let max_window = DEFAULT_MAX_WINDOW_MINUTES;
        let margin = DEFAULT_PRUNE_MARGIN_SECONDS;
        let earliest_spend = t0 - Duration::seconds(skew);
        let token_exp = t0 + Duration::seconds(TOKEN_LIFETIME_SECONDS);
        let last_verifiable_moment = token_exp + Duration::seconds(skew);

        let mut state = SignerState::default();
        state.spent_jti.insert(
            "early-jti".into(),
            format_utc_rfc3339(earliest_spend).unwrap(),
        );

        // Even at the exact last second the token could verify (exp + skew),
        // the nonce MUST remain in state.
        let stats = state.prune(last_verifiable_moment, skew, max_window, margin);
        assert_eq!(stats.spent_jti_removed, 0);
        assert!(state.spent_jti.contains_key("early-jti"));

        // Even with margin = 0, the nonce is still retained at exp + skew.
        let stats = state.prune(last_verifiable_moment, skew, max_window, 0);
        assert_eq!(stats.spent_jti_removed, 0);
        assert!(state.spent_jti.contains_key("early-jti"));
    }

    #[test]
    fn open_cleans_up_stale_temp_files_and_writes_succeed() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Simulate leftover temp files from a crashed container (including same PID + counter 1).
        let stale_same_pid = dir.join(format!("{STATE_TMP_PREFIX}{}.1", std::process::id()));
        let stale_other_pid = dir.join(format!("{STATE_TMP_PREFIX}99999.deadbeef"));
        let keep_unrelated = dir.join("keep.txt");
        fs::write(&stale_same_pid, b"partial").unwrap();
        fs::write(&stale_other_pid, b"partial").unwrap();
        fs::write(&keep_unrelated, b"keep").unwrap();

        let store = StateStore::open(&dir, true).expect("open cleans stale tmp files");
        assert!(!stale_same_pid.exists());
        assert!(!stale_other_pid.exists());
        assert!(keep_unrelated.exists());

        store
            .transact(|state| {
                state
                    .spent_jti
                    .insert("jti-after-crash".into(), "2026-12-23T00:00:00Z".into());
                Ok(())
            })
            .expect("first write after crash succeeds");

        let persisted: SignerState =
            serde_json::from_slice(&fs::read(dir.join("state.json")).unwrap()).unwrap();
        assert!(persisted.spent_jti.contains_key("jti-after-crash"));
    }

    #[test]
    fn concurrent_and_restarted_writes_never_collide() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Barrier};
        use std::thread;

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let workers = 8;
        let barrier = Arc::new(Barrier::new(workers));
        let mut handles = Vec::new();
        for idx in 0..workers {
            let dir_c = dir.clone();
            let bar_c = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                bar_c.wait();
                let store = StateStore::open(&dir_c, true).expect("concurrent open");
                store
                    .transact(|state| {
                        state
                            .spent_jti
                            .insert(format!("jti-{idx}"), "2026-12-23T00:00:00Z".into());
                        Ok(())
                    })
                    .expect("concurrent transact");
            }));
        }
        for h in handles {
            h.join().expect("worker join");
        }

        let persisted: SignerState =
            serde_json::from_slice(&fs::read(dir.join("state.json")).unwrap()).unwrap();
        assert_eq!(persisted.spent_jti.len(), workers);
        // No leftover temp files after concurrent writes.
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let name = entry.file_name();
            assert!(
                !name.to_string_lossy().starts_with(STATE_TMP_PREFIX),
                "unexpected leftover temp file: {name:?}"
            );
        }
    }
}
