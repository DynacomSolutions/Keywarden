//! `sshd` `AuthorizedPrincipalsCommand` implementation (`keywarden node principals`).

use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{is_valid_user, parse_key_id, uid_for};
use crate::state::{
    bump_counter, read_user_record, with_lock, write_user_record, CounterKind, UserRecord,
};

/// Grace window in seconds added to `maxMinutes * 60` when checking expiry upper bound.
pub const MAX_EXPIRY_SLACK_SECONDS: u64 = 120;

/// Abstraction for creating and verifying an agent home directory.
pub trait HomeProvisioner {
    /// Ensures `path` exists as a plain directory (not a symlink) with mode `0700` and owner `uid:gid`.
    fn ensure_home(&self, path: &Path, uid: u32, gid: u32) -> Result<(), NodeError>;
}

/// Production home directory provisioner that sets mode `0700` and `uid:gid` ownership.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealHomeProvisioner;

impl HomeProvisioner for RealHomeProvisioner {
    fn ensure_home(&self, path: &Path, uid: u32, gid: u32) -> Result<(), NodeError> {
        ensure_home_dir(path, uid, gid, true)
    }
}

/// Verifies or creates a home directory. When `enforce_chown` is false, UID ownership is not
/// changed or checked so unprivileged unit tests can exercise symlink rejection and permissions.
pub fn ensure_home_dir(
    path: &Path,
    uid: u32,
    gid: u32,
    enforce_chown: bool,
) -> Result<(), NodeError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| NodeError::StateIo(e.to_string()))?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NodeError::Permission(format!(
                    "home directory {} is a symlink",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(NodeError::Permission(format!(
                    "home path {} is not a directory",
                    path.display()
                )));
            }
            if enforce_chown && meta.uid() != uid {
                return Err(NodeError::Permission(format!(
                    "home directory {} is owned by uid {}, expected {uid}",
                    path.display(),
                    meta.uid()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|err| NodeError::StateIo(err.to_string()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|err| NodeError::StateIo(err.to_string()))?;
            if enforce_chown {
                chown(path, Some(uid), Some(gid))
                    .map_err(|err| NodeError::Permission(err.to_string()))?;
            }
            Ok(())
        }
        Err(e) => Err(NodeError::StateIo(e.to_string())),
    }
}

/// Executes `keywarden node principals <user> <key_id> <serial>` using the system clock and
/// [`RealHomeProvisioner`].
pub fn run_principals_live(
    cfg: &NodeConfig,
    user: &str,
    key_id: &str,
    serial: &str,
) -> Result<Option<String>, NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    run_principals(cfg, user, key_id, serial, now, &RealHomeProvisioner)
}

/// Evaluates an `AuthorizedPrincipalsCommand` invocation.
///
/// Returns `Ok(Some(user))` when access is accepted (caller prints `<user>` to stdout),
/// or `Ok(None)` on silent ignore or refusal (caller prints nothing and exits 0).
pub fn run_principals(
    cfg: &NodeConfig,
    user: &str,
    key_id: &str,
    serial: &str,
    now: u64,
    provisioner: &dyn HomeProvisioner,
) -> Result<Option<String>, NodeError> {
    if !is_valid_user(user) {
        return Ok(None);
    }

    let parsed = match parse_key_id(key_id) {
        Ok(p) => p,
        Err(err) => {
            reject(cfg, user, &err.to_string());
            return Ok(None);
        }
    };

    if parsed.user != user {
        reject(cfg, user, "key ID user does not match requested user");
        return Ok(None);
    }

    if !parsed.nodes.iter().any(|n| n == &cfg.node) {
        reject(cfg, user, "node is not in key ID node list");
        return Ok(None);
    }

    if parsed.expiry_epoch <= now {
        reject(cfg, user, "certificate key ID has expired");
        return Ok(None);
    }

    let max_expiry = now
        .saturating_add(cfg.max_minutes.saturating_mul(60))
        .saturating_add(MAX_EXPIRY_SLACK_SECONDS);
    if parsed.expiry_epoch > max_expiry {
        reject(cfg, user, "certificate expiry exceeds maxMinutes limit");
        return Ok(None);
    }

    let uid = uid_for(user, cfg);
    let home = cfg.home_dir_for(user);
    if let Err(err) = provisioner.ensure_home(&home, uid, cfg.gid) {
        reject(cfg, user, &err.to_string());
        return Ok(None);
    }

    let lock_path = cfg.state_dir.join(".lock");
    with_lock(&lock_path, || {
        let existing = read_user_record(cfg, user)?;
        let (first_seen, expires) = match existing {
            Some(old) => (old.first_seen, old.expires.max(parsed.expiry_epoch)),
            None => (now, parsed.expiry_epoch),
        };
        let record = UserRecord {
            user: user.to_owned(),
            uid,
            thread: parsed.thread,
            pod: parsed.pod,
            session: parsed.session,
            approval: parsed.approval,
            serial: serial.to_owned(),
            key_id: key_id.to_owned(),
            node: cfg.node.clone(),
            first_seen,
            last_login: now,
            expires,
        };
        write_user_record(cfg, &record)
    })?;

    Ok(Some(user.to_owned()))
}

fn reject(cfg: &NodeConfig, user: &str, reason: &str) {
    if let Err(err) = bump_counter(&cfg.state_dir, CounterKind::Rejected, 1) {
        eprintln!("keywarden-node: failed to update rejected counter: {err}");
    }
    eprintln!("keywarden-node: principals rejected user={user}: {reason}");
}
