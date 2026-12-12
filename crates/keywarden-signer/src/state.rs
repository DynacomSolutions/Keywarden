//! Persistent signer state with exclusive `flock` locking and atomic rename.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags, CWD};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};

use crate::error::SignerError;

pub const STATE_SCHEMA_VERSION: u32 = 1;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerState {
    pub version: u32,
    #[serde(default)]
    pub spent_jti: BTreeMap<String, String>,
    #[serde(default)]
    pub grants: BTreeMap<String, GrantRecord>,
}

impl Default for SignerState {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            spent_jti: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub pod: String,
    pub session: String,
    pub key_fingerprint: String,
    #[serde(default = "legacy_approval_version")]
    pub approval_version: u32,
    pub approved_nodes: BTreeSet<String>,
    pub first_grant_at: String,
    pub window_end: String,
    pub tokens: Vec<String>,
    pub serials: Vec<u64>,
}

fn legacy_approval_version() -> u32 {
    keywarden_token::SUPPORTED_VERSION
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
        let _ = open_lock(&lock_path)?;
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
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!("state.json.tmp.{}.{seq}", std::process::id()));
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
