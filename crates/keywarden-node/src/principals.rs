//! `sshd` `AuthorizedPrincipalsCommand` implementation (`keywarden node principals`).

use std::env;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{is_valid_user, parse_key_id, read_passwd_uids, uid_for};
use crate::state::{
    allocate_and_reserve_uid_locked, bump_counter, list_user_records_lenient, read_user_record,
    with_lock, write_user_record, CounterKind, LoginSessionRecord, UserRecord,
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

fn verify_existing_home_dir(path: &Path, uid: u32, enforce_chown: bool) -> Result<(), NodeError> {
    let meta = fs::symlink_metadata(path).map_err(|e| NodeError::StateIo(e.to_string()))?;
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

    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .map_err(|err| NodeError::StateIo(err.to_string()))?;
            if enforce_chown {
                chown(path, Some(uid), Some(gid))
                    .map_err(|err| NodeError::Permission(err.to_string()))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            verify_existing_home_dir(path, uid, enforce_chown)
        }
        Err(err) => Err(NodeError::StateIo(err.to_string())),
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
    run_principals_live_with_expected_uid(cfg, user, key_id, serial, None)
}

/// Executes `keywarden node principals [--uid <uid>] <user> <key_id> <serial>` using the system
/// clock and [`RealHomeProvisioner`], rejecting the login if `expected_uid` (`%U`) disagrees with
/// the allocated UID (R2).
pub fn run_principals_live_with_expected_uid(
    cfg: &NodeConfig,
    user: &str,
    key_id: &str,
    serial: &str,
    expected_uid: Option<u32>,
) -> Result<Option<String>, NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    run_principals_with_expected_uid(
        cfg,
        user,
        key_id,
        serial,
        expected_uid,
        now,
        &RealHomeProvisioner,
    )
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
    run_principals_with_expected_uid(cfg, user, key_id, serial, None, now, provisioner)
}

/// Evaluates an `AuthorizedPrincipalsCommand` invocation with an optional `expected_uid` supplied
/// by `sshd` (`%U`). Rejects the login if `expected_uid` does not match the allocated UID (R2).
pub fn run_principals_with_expected_uid(
    cfg: &NodeConfig,
    user: &str,
    key_id: &str,
    serial: &str,
    expected_uid: Option<u32>,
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

    let home = cfg.home_dir_for(user);
    let env_os_session_id = env::var("XDG_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let lock_path = cfg.state_dir.join(".lock");
    let provision_err: Option<String> = with_lock(&lock_path, || {
        // Fail closed if the logging-in user's own record is corrupt, while tolerating corrupt
        // records belonging to unrelated users (N3).
        let existing = read_user_record(cfg, user)?;
        let (existing_records, record_errors) = list_user_records_lenient(cfg)?;
        for err in &record_errors {
            eprintln!("keywarden-node: principals skipping unreadable user record: {err}");
        }
        let host_uids = match read_passwd_uids(&cfg.passwd_file) {
            Ok(uids) => uids,
            Err(err) => return Ok(Some(err.to_string())),
        };
        let uid =
            match allocate_and_reserve_uid_locked(cfg, user, now, &existing_records, &host_uids) {
                Ok(uid) => uid,
                Err(err) => return Ok(Some(err.to_string())),
            };
        if let Some(expected) = expected_uid {
            if uid != expected {
                return Ok(Some(format!(
                    "expected sshd UID {expected} does not match allocated UID {uid}"
                )));
            }
        }
        if let Err(err) = provisioner.ensure_home(&home, uid, cfg.gid) {
            return Ok(Some(err.to_string()));
        }

        let uid_probed = existing.as_ref().map_or(uid != uid_for(user, cfg), |old| {
            old.uid_probed || old.uid != uid_for(user, cfg)
        });
        let (first_seen, expires, mut login_sessions) = match existing {
            Some(old) => {
                // Keep ALL login sessions while the user record is alive (do NOT drop at first
                // cert expiry because an extended grant can keep the shell open) and seed legacy
                // records from `old.serial` on upgrade (B1, F-08).
                let mut retained = old.login_sessions;
                if retained.is_empty() {
                    if let Ok(old_serial) = old.serial.parse::<u64>() {
                        retained.push(LoginSessionRecord {
                            serial: old_serial,
                            session: old.session.clone(),
                            approval: old.approval.clone(),
                            key_id: old.key_id.clone(),
                            login_at: old.last_login,
                            expires: old.expires,
                            os_session_id: None,
                        });
                    }
                }
                (
                    old.first_seen,
                    old.expires.max(parsed.expiry_epoch),
                    retained,
                )
            }
            None => (now, parsed.expiry_epoch, Vec::new()),
        };
        if let Ok(serial_num) = serial.parse::<u64>() {
            // Deduplicate by serial so repeated `AuthorizedPrincipalsCommand` calls for the same
            // certificate serial update the existing entry in place instead of growing unboundedly (F3).
            if let Some(slot) = login_sessions.iter_mut().find(|ls| ls.serial == serial_num) {
                slot.session.clone_from(&parsed.session);
                slot.approval.clone_from(&parsed.approval);
                slot.key_id = key_id.to_owned();
                slot.login_at = now;
                slot.expires = slot.expires.max(parsed.expiry_epoch);
                if slot.os_session_id.is_none() {
                    slot.os_session_id.clone_from(&env_os_session_id);
                }
            } else {
                login_sessions.push(LoginSessionRecord {
                    serial: serial_num,
                    session: parsed.session.clone(),
                    approval: parsed.approval.clone(),
                    key_id: key_id.to_owned(),
                    login_at: now,
                    expires: parsed.expiry_epoch,
                    os_session_id: env_os_session_id.clone(),
                });
            }
        }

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
            login_sessions,
            uid_probed,
        };
        write_user_record(cfg, &record)?;
        Ok(None)
    })?;

    if let Some(reason) = provision_err {
        reject(cfg, user, &reason);
        return Ok(None);
    }

    Ok(Some(user.to_owned()))
}

fn reject(cfg: &NodeConfig, user: &str, reason: &str) {
    if let Err(err) = bump_counter(&cfg.state_dir, CounterKind::Rejected, 1) {
        eprintln!("keywarden-node: failed to update rejected counter: {err}");
    }
    eprintln!("keywarden-node: principals rejected user={user}: {reason}");
}
