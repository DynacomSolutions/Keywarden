//! Expired session reaper and Prometheus textfile metrics (`keywarden node reap`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::process::{
    getuid, kill_process, pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal,
};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{is_valid_allocated_uid, is_valid_user, read_passwd_uids};
use crate::state::{
    atomic_write, bump_counter, list_user_records_lenient, read_attestation_state, read_counters,
    read_revocation_state, remove_user_record_if_expired, CounterKind, Counters,
};

/// Grace period in seconds after expiry before killing leftover processes by PID.
pub const LEFTOVER_KILL_GRACE_SECONDS: u64 = 60;

/// Default bounded poll window after `loginctl terminate-session`/`terminate-user` to allow
/// systemd-logind's asynchronous scope stop job to finish (M2).
pub const DEFAULT_TERMINATION_VERIFY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Poll interval while waiting for systemd-logind to clear a terminating session (M2).
pub const DEFAULT_TERMINATION_VERIFY_POLL_INTERVAL: Duration = Duration::from_millis(75);

/// Summary returned by a single `reap` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapSummary {
    pub active_sessions: u64,
    pub oldest_session_seconds: u64,
    pub ended_sessions: u64,
    pub accepted_logins_delta: u64,
    pub leftovers_killed: u64,
    pub pruned_records: u64,
    pub counters: Counters,
}

/// Active login session metadata returned by the session runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    pub session_id: String,
    pub user: String,
    pub uid: u32,
    /// Certificate serial linked to this OS session when known (e.g. from leader env or state).
    pub serial: Option<u64>,
}

/// Abstraction over `loginctl`, `/proc` PID termination, and `journalctl` for testability.
pub trait SessionRuntime {
    /// Lists active sessions keyed by username.
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError>;

    /// Terminates a single active OS session `session_id` belonging to `user`.
    fn terminate_session(&self, user: &str, session_id: &str) -> Result<(), NodeError>;

    /// Terminates active sessions for `user` and returns the number of sessions ended.
    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError>;

    /// Kills leftover processes owned by `uid` by exact PID and returns how many PIDs were signalled.
    fn kill_leftover_pids(&self, cfg: &NodeConfig, uid: u32) -> Result<u64, NodeError>;

    /// Reads new accepted agent logins from the `sshd` journal since the saved cursor.
    fn count_accepted_logins(&self, cfg: &NodeConfig) -> Result<u64, NodeError>;
}

/// Resolves the SSH certificate serial linked to an active OS login session (B2, F-08).
///
/// Implementations MUST NOT trust unprivileged user process environment variables (M3).
pub trait SessionSerialResolver: std::fmt::Debug + Send + Sync {
    /// Resolves the certificate serial for `session_id` of `user`, given its optional
    /// systemd-logind `Leader` PID.
    fn resolve_serial(&self, user: &str, session_id: &str, leader_pid: Option<u32>) -> Option<u64>;
}

/// Production [`SessionSerialResolver`] that walks the logind `Leader` process ancestry in
/// `/proc` and queries `journalctl -u <sshd_unit> _PID=<pid>` for OpenSSH's kernel-authenticated
/// `"Accepted publickey for <user> ... (serial <N>)"` log lines (B2, F-08, M3).
#[derive(Debug, Clone)]
pub struct JournalSessionSerialResolver {
    journalctl_bin: PathBuf,
    sshd_unit: String,
    proc_root: PathBuf,
}

impl JournalSessionSerialResolver {
    /// Creates a resolver using the given `journalctl` executable and `sshd` systemd unit.
    #[must_use]
    pub fn new(journalctl_bin: impl Into<PathBuf>, sshd_unit: impl Into<String>) -> Self {
        Self {
            journalctl_bin: journalctl_bin.into(),
            sshd_unit: sshd_unit.into(),
            proc_root: PathBuf::from("/proc"),
        }
    }

    /// Creates a resolver backed by the system `journalctl` in `PATH` and `sshd.service`.
    #[must_use]
    pub fn system() -> Self {
        Self::new("journalctl", "sshd.service")
    }

    /// Overrides the `/proc` root directory (useful for deterministic tests).
    #[must_use]
    pub fn with_proc_root(mut self, proc_root: impl Into<PathBuf>) -> Self {
        self.proc_root = proc_root.into();
        self
    }

    fn collect_candidate_pids(&self, leader_pid: u32) -> Vec<u32> {
        let mut pids = Vec::with_capacity(4);
        let mut current = leader_pid;
        for _ in 0..4 {
            if current <= 1 || pids.contains(&current) {
                break;
            }
            pids.push(current);
            match read_proc_ppid(&self.proc_root, current) {
                Some(ppid) if ppid > 1 => current = ppid,
                _ => break,
            }
        }
        pids
    }
}

impl SessionSerialResolver for JournalSessionSerialResolver {
    fn resolve_serial(
        &self,
        user: &str,
        _session_id: &str,
        leader_pid: Option<u32>,
    ) -> Option<u64> {
        if !is_valid_user(user) {
            return None;
        }
        let leader = leader_pid.filter(|&p| p > 1)?;
        for pid in self.collect_candidate_pids(leader) {
            let output = Command::new(&self.journalctl_bin)
                .arg("-u")
                .arg(&self.sshd_unit)
                .arg(format!("_PID={pid}"))
                .args(["--no-pager", "-o", "cat", "-n", "50"])
                .output()
                .ok()?;
            if !output.status.success() {
                continue;
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().rev() {
                if let Some(serial) = parse_sshd_accepted_cert_serial(line, user) {
                    return Some(serial);
                }
            }
        }
        None
    }
}

/// Parses an OpenSSH `sshd` `"Accepted publickey for <user> ... (serial <N>)"` journal line and
/// returns the certificate serial when the line matches `expected_user` (B2, F-08).
#[must_use]
pub fn parse_sshd_accepted_cert_serial(line: &str, expected_user: &str) -> Option<u64> {
    if !is_valid_user(expected_user) || !line.contains("Accepted ") {
        return None;
    }
    let (_, after_for) = line.split_once(" for ")?;
    let user = after_for.split_whitespace().next()?;
    if user != expected_user {
        return None;
    }
    let (_, after_serial) = after_for.split_once("(serial ")?;
    let (digits, _) = after_serial.split_once(')')?;
    digits.trim().parse::<u64>().ok()
}

fn read_proc_ppid(proc_root: &Path, raw_pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(proc_root.join(raw_pid.to_string()).join("stat")).ok()?;
    let after_comm = stat.rfind(')')?;
    let rest = stat.get(after_comm + 1..)?;
    // Fields after `)` in `/proc/<pid>/stat`: state (0), ppid (1).
    rest.split_whitespace().nth(1)?.parse::<u32>().ok()
}

/// Configurable subprocess-backed session runtime using `loginctl`, `/proc`, and `journalctl`.
#[derive(Debug, Clone)]
pub struct CommandSessionRuntime {
    loginctl_bin: PathBuf,
    serial_resolver: Arc<dyn SessionSerialResolver>,
    verify_timeout: Duration,
    verify_poll_interval: Duration,
}

impl CommandSessionRuntime {
    /// Creates a runtime backed by a custom `loginctl` executable path (useful for deterministic tests).
    #[must_use]
    pub fn new(loginctl_bin: impl Into<PathBuf>) -> Self {
        Self::with_serial_resolver(
            loginctl_bin,
            Arc::new(JournalSessionSerialResolver::system()),
        )
    }

    /// Creates a runtime with a custom `loginctl` executable and [`SessionSerialResolver`] (B2).
    #[must_use]
    pub fn with_serial_resolver(
        loginctl_bin: impl Into<PathBuf>,
        serial_resolver: Arc<dyn SessionSerialResolver>,
    ) -> Self {
        Self {
            loginctl_bin: loginctl_bin.into(),
            serial_resolver,
            verify_timeout: DEFAULT_TERMINATION_VERIFY_TIMEOUT,
            verify_poll_interval: DEFAULT_TERMINATION_VERIFY_POLL_INTERVAL,
        }
    }

    /// Creates a runtime backed by the system `loginctl` in `PATH`.
    #[must_use]
    pub fn system() -> Self {
        Self::new("loginctl")
    }

    /// Creates a runtime backed by the system `loginctl` and the configured `sshd` systemd unit.
    #[must_use]
    pub fn system_for_unit(sshd_unit: impl Into<String>) -> Self {
        Self::with_serial_resolver(
            "loginctl",
            Arc::new(JournalSessionSerialResolver::new("journalctl", sshd_unit)),
        )
    }

    fn read_session_leader_pid(&self, session_id: &str) -> Option<u32> {
        let output = Command::new(&self.loginctl_bin)
            .args(["show-session", session_id, "-p", "Leader", "--value"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&pid| pid > 1)
    }

    fn read_session_class(&self, session_id: &str) -> Option<String> {
        let output = Command::new(&self.loginctl_bin)
            .args(["show-session", session_id, "-p", "Class", "--value"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let class = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!class.is_empty()).then_some(class)
    }
}

/// Returns true for systemd 256+ user-manager sessions (`manager`, `manager-early`) that are not
/// interactive SSH login sessions and must be ignored when choosing termination targets or
/// verifying session exit (N4).
fn is_ignored_session_class(class: &str) -> bool {
    matches!(class, "manager" | "manager-early")
}

/// Production runtime using `loginctl`, `/proc` + `kill_process`, and `journalctl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSessionRuntime;

impl SessionRuntime for CommandSessionRuntime {
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
        let output = Command::new(&self.loginctl_bin)
            .args(["list-sessions", "--no-legend"])
            .output()
            .map_err(|e| NodeError::Command(format!("loginctl list-sessions failed: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(NodeError::Command(format!(
                "loginctl list-sessions exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut by_user: BTreeMap<String, Vec<ActiveSession>> = BTreeMap::new();
        for line in stdout.lines() {
            let mut cols = line.split_whitespace();
            let Some(session_id) = cols.next() else {
                continue;
            };
            let Some(uid_str) = cols.next() else {
                continue;
            };
            let Some(user) = cols.next() else {
                continue;
            };
            let Ok(uid) = uid_str.parse::<u32>() else {
                continue;
            };
            let _seat = cols.next();
            let leader_col = cols.next();
            let class_col = cols.next();
            if is_valid_user(user) {
                if let Some(cls) = class_col {
                    if is_ignored_session_class(cls) {
                        continue;
                    }
                } else if let Some(cls) = self.read_session_class(session_id) {
                    if is_ignored_session_class(&cls) {
                        continue;
                    }
                }
                let leader_pid = self.read_session_leader_pid(session_id).or_else(|| {
                    leader_col
                        .and_then(|s| s.parse::<u32>().ok())
                        .filter(|&p| p > 1)
                });
                let serial = self
                    .serial_resolver
                    .resolve_serial(user, session_id, leader_pid);
                by_user
                    .entry(user.to_owned())
                    .or_default()
                    .push(ActiveSession {
                        session_id: session_id.to_owned(),
                        user: user.to_owned(),
                        uid,
                        serial,
                    });
            }
        }
        Ok(by_user)
    }

    fn terminate_session(&self, user: &str, session_id: &str) -> Result<(), NodeError> {
        if !is_valid_user(user) {
            return Err(NodeError::Permission(format!(
                "refusing to terminate session for non-agent user '{user}'"
            )));
        }
        if session_id.trim().is_empty() {
            return Err(NodeError::Command("empty session_id".into()));
        }
        let output = Command::new(&self.loginctl_bin)
            .args(["terminate-session", session_id])
            .output()
            .map_err(|e| {
                NodeError::Command(format!(
                    "loginctl terminate-session {session_id} failed: {e}"
                ))
            })?;
        if !output.status.success() {
            // If the session already exited naturally between `list-sessions` and
            // `terminate-session`, treat it as terminated instead of failing the tick (F2).
            if let Ok(active) = self.list_active_sessions() {
                let still_present = active
                    .get(user)
                    .is_some_and(|list| list.iter().any(|s| s.session_id == session_id));
                if !still_present {
                    return Ok(());
                }
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(NodeError::Command(format!(
                "loginctl terminate-session {session_id} exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError> {
        if !is_valid_user(user) {
            return Err(NodeError::Permission(format!(
                "refusing to terminate sessions for non-agent user '{user}'"
            )));
        }
        let active = self.list_active_sessions()?;
        let sessions = active.get(user).cloned().unwrap_or_default();
        if sessions.is_empty() {
            return Ok(0);
        }
        let mut ended = 0u64;
        let mut errors = Vec::new();
        for session in &sessions {
            match self.terminate_session(user, &session.session_id) {
                Ok(()) => ended = ended.saturating_add(1),
                Err(err) => errors.push(err.to_string()),
            }
        }
        if !errors.is_empty() {
            let fallback = Command::new(&self.loginctl_bin)
                .args(["terminate-user", user])
                .output();
            match fallback {
                Ok(out) if out.status.success() => {
                    let deadline = Instant::now() + self.verify_timeout;
                    loop {
                        let remaining = self.list_active_sessions()?;
                        if remaining.get(user).is_none_or(Vec::is_empty) {
                            break;
                        }
                        if Instant::now() >= deadline {
                            return Err(NodeError::Command(format!(
                                "sessions for {user} still active after terminate-user fallback (initial errors: {})",
                                errors.join("; ")
                            )));
                        }
                        std::thread::sleep(self.verify_poll_interval);
                    }
                    ended = sessions.len() as u64;
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(NodeError::Command(format!(
                        "loginctl terminate-user {user} exited with {}: {} (session errors: {})",
                        out.status,
                        stderr.trim(),
                        errors.join("; ")
                    )));
                }
                Err(e) => {
                    return Err(NodeError::Command(format!(
                        "loginctl terminate-user {user} failed: {e} (session errors: {})",
                        errors.join("; ")
                    )));
                }
            }
        }
        Ok(ended)
    }

    fn kill_leftover_pids(&self, cfg: &NodeConfig, uid: u32) -> Result<u64, NodeError> {
        SystemSessionRuntime.kill_leftover_pids(cfg, uid)
    }

    fn count_accepted_logins(&self, cfg: &NodeConfig) -> Result<u64, NodeError> {
        SystemSessionRuntime.count_accepted_logins(cfg)
    }
}

impl SessionRuntime for SystemSessionRuntime {
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
        CommandSessionRuntime::system().list_active_sessions()
    }

    fn terminate_session(&self, user: &str, session_id: &str) -> Result<(), NodeError> {
        CommandSessionRuntime::system().terminate_session(user, session_id)
    }

    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError> {
        CommandSessionRuntime::system().terminate_user_sessions(user)
    }

    fn kill_leftover_pids(&self, cfg: &NodeConfig, uid: u32) -> Result<u64, NodeError> {
        let current_uid = getuid().as_raw();
        let uid_end = cfg.uid_base.saturating_add(cfg.uid_range);
        if uid == 0 || uid == current_uid || uid < cfg.uid_base || uid >= uid_end {
            return Err(NodeError::Permission(format!(
                "refusing to kill processes for out-of-range or protected uid {uid}"
            )));
        }

        let current_pid = std::process::id();
        enum KillTarget {
            PidFd(OwnedFd),
            Fallback { pid: Pid, starttime: String },
        }

        let mut targets: Vec<KillTarget> = Vec::new();
        let entries = fs::read_dir("/proc").map_err(|e| NodeError::StateIo(e.to_string()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(raw_pid) = name_str.parse::<u32>() else {
                continue;
            };
            if raw_pid <= 1 || raw_pid == current_pid {
                continue;
            }
            let proc_path = entry.path();
            let Ok(meta) = fs::metadata(&proc_path) else {
                continue;
            };
            if meta.uid() != uid {
                continue;
            }
            let Some(pid) = i32::try_from(raw_pid).ok().and_then(Pid::from_raw) else {
                continue;
            };
            match pidfd_open(pid, PidfdFlags::NONBLOCK) {
                Ok(fd) => {
                    // Re-verify process UID after pinning the PID with pidfd_open.
                    let Ok(verified_meta) = fs::metadata(&proc_path) else {
                        continue;
                    };
                    if verified_meta.uid() != uid {
                        continue;
                    }
                    targets.push(KillTarget::PidFd(fd));
                }
                Err(rustix::io::Errno::NOSYS) => {
                    if let Some(starttime) = read_proc_starttime(raw_pid) {
                        let Ok(verified_meta) = fs::metadata(&proc_path) else {
                            continue;
                        };
                        if verified_meta.uid() == uid {
                            targets.push(KillTarget::Fallback { pid, starttime });
                        }
                    }
                }
                Err(_) => continue,
            }
        }

        let mut killed = 0u64;
        for target in &targets {
            let signalled = match target {
                KillTarget::PidFd(fd) => pidfd_send_signal(fd, Signal::Term).is_ok(),
                KillTarget::Fallback { pid, starttime } => {
                    if proc_matches_uid_and_starttime(*pid, uid, starttime) {
                        kill_process(*pid, Signal::Term).is_ok()
                    } else {
                        false
                    }
                }
            };
            if signalled {
                killed = killed.saturating_add(1);
            }
        }
        if !targets.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(200));
            for target in &targets {
                match target {
                    KillTarget::PidFd(fd) => {
                        let _ = pidfd_send_signal(fd, Signal::Kill);
                    }
                    KillTarget::Fallback { pid, starttime } => {
                        if proc_matches_uid_and_starttime(*pid, uid, starttime) {
                            let _ = kill_process(*pid, Signal::Kill);
                        }
                    }
                }
            }
        }
        Ok(killed)
    }

    fn count_accepted_logins(&self, cfg: &NodeConfig) -> Result<u64, NodeError> {
        count_accepted_logins_with_bin(cfg, Path::new("journalctl"))
    }
}

fn read_proc_starttime(raw_pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{raw_pid}/stat")).ok()?;
    let after_comm = stat.rfind(')')?;
    let rest = stat.get(after_comm + 1..)?;
    rest.split_whitespace().nth(19).map(str::to_owned)
}

fn proc_matches_uid_and_starttime(pid: Pid, expected_uid: u32, expected_starttime: &str) -> bool {
    let Ok(raw_pid) = u32::try_from(pid.as_raw_nonzero().get()) else {
        return false;
    };
    let Ok(meta) = fs::metadata(format!("/proc/{raw_pid}")) else {
        return false;
    };
    if meta.uid() != expected_uid {
        return false;
    }
    read_proc_starttime(raw_pid).as_deref() == Some(expected_starttime)
}

fn parse_journal_cursor(stdout: &str) -> Option<&str> {
    for line in stdout.lines().rev() {
        if let Some(cursor) = line.strip_prefix("-- cursor: ") {
            let trimmed = cursor.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Counts accepted agent logins using the given `journalctl` binary.
///
/// On first run (when `journal.cursor` does not exist), initialises the cursor at the latest
/// entry (`0600`) and returns `0` without replaying historical logins.
pub fn count_accepted_logins_with_bin(
    cfg: &NodeConfig,
    journalctl_bin: &Path,
) -> Result<u64, NodeError> {
    fs::create_dir_all(&cfg.state_dir).map_err(|e| NodeError::StateIo(e.to_string()))?;
    let cursor_file = cfg.state_dir.join("journal.cursor");
    if !cursor_file.exists() {
        let output = Command::new(journalctl_bin)
            .arg("-u")
            .arg(&cfg.sshd_unit)
            .args(["-n", "1", "--show-cursor", "-o", "cat", "--no-pager"])
            .output();
        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Some(cursor) = parse_journal_cursor(&stdout) {
                    atomic_write(&cursor_file, format!("{cursor}\n").as_bytes(), 0o600)?;
                }
            }
        }
        return Ok(0);
    }

    let output = Command::new(journalctl_bin)
        .arg("-u")
        .arg(&cfg.sshd_unit)
        .arg("--cursor-file")
        .arg(&cursor_file)
        .args(["--no-pager", "--output=cat"])
        .output();
    let Ok(output) = output else {
        return Ok(0);
    };
    if !output.status.success() {
        return Ok(0);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let count = stdout
        .lines()
        .filter(|line| is_accepted_agent_login_line(line))
        .count() as u64;
    Ok(count)
}

/// Checks whether a single `sshd` journal line records an accepted login for an `agent-` user.
#[must_use]
pub fn is_accepted_agent_login_line(line: &str) -> bool {
    if !line.contains("Accepted ") {
        return false;
    }
    let Some((_, after)) = line.split_once(" for ") else {
        return false;
    };
    let Some(user) = after.split_whitespace().next() else {
        return false;
    };
    is_valid_user(user)
}

/// Executes `keywarden node reap` using the system clock and [`CommandSessionRuntime`].
pub fn run_reap_live(cfg: &NodeConfig) -> Result<ReapSummary, NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let runtime = CommandSessionRuntime::system_for_unit(&cfg.sshd_unit);
    run_reap(cfg, now, &runtime)
}

/// Executes one reap and metrics collection pass.
pub fn run_reap(
    cfg: &NodeConfig,
    now: u64,
    runtime: &dyn SessionRuntime,
) -> Result<ReapSummary, NodeError> {
    let (records, record_errors) = list_user_records_lenient(cfg)?;
    let active_by_user = runtime.list_active_sessions()?;
    let rev_state = read_revocation_state(&cfg.state_dir)?;
    let host_uids = read_passwd_uids(&cfg.passwd_file)?;
    let my_uid = getuid().as_raw();

    // Collect UIDs belonging to unexpired user records so expired records that somehow share a
    // UID (e.g. legacy pre-F-12 state) never kill a live agent's processes (F-12).
    let active_uids: BTreeSet<u32> = records
        .iter()
        .filter(|r| is_valid_user(&r.user) && r.expires > now)
        .map(|r| r.uid)
        .collect();
    let pending_users: BTreeSet<&str> = rev_state
        .pending_terminations
        .iter()
        .map(|p| p.user.as_str())
        .collect();

    let mut active_sessions = 0u64;
    let mut oldest_session_seconds = 0u64;
    let mut ended_sessions = 0u64;
    let mut leftovers_killed = 0u64;
    let mut pruned_records = 0u64;
    let mut reap_errors: Vec<String> = Vec::new();
    for err in record_errors {
        eprintln!("keywarden-node: reap skipping unreadable user record: {err}");
        reap_errors.push(err);
    }

    let empty_host_uids = BTreeSet::new();
    for rec in &records {
        if !is_valid_user(&rec.user) {
            continue;
        }
        // Reject tampered records whose UID does not match the user's hash or probed allocation.
        if !is_valid_allocated_uid(rec, cfg, &records, &empty_host_uids) {
            eprintln!(
                "keywarden-node: skipping tampered user record {} with mismatched uid {}",
                rec.user, rec.uid
            );
            continue;
        }
        // Apply the `/etc/passwd` UID collision guard ONLY to `kill_leftover_pids` (B6).
        // Expired sessions are ALWAYS terminated by validated username via `loginctl`.
        let uid_safe_for_kill = !host_uids.contains(&rec.uid);
        let user_sessions = active_by_user
            .get(&rec.user)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if rec.expires <= now {
            let mut session_clear = user_sessions.is_empty();
            if !user_sessions.is_empty() {
                // Isolate per-user termination failures so remaining expired users are still
                // reaped and Prometheus metrics are still written (B3).
                match runtime.terminate_user_sessions(&rec.user) {
                    Ok(ended) => {
                        ended_sessions = ended_sessions.saturating_add(ended);
                        session_clear = ended >= user_sessions.len() as u64;
                    }
                    Err(err) => {
                        eprintln!(
                            "keywarden-node: failed to terminate expired user {}: {err}",
                            rec.user
                        );
                        reap_errors.push(format!("{}: {err}", rec.user));
                        session_clear = false;
                    }
                }
            }
            if cfg.kill_leftovers
                && !active_uids.contains(&rec.uid)
                && now.saturating_sub(rec.expires) >= LEFTOVER_KILL_GRACE_SECONDS
                && rec.uid >= cfg.uid_base
                && rec.uid < cfg.uid_base.saturating_add(cfg.uid_range)
                && rec.uid > 0
                && rec.uid != my_uid
            {
                if uid_safe_for_kill {
                    match runtime.kill_leftover_pids(cfg, rec.uid) {
                        Ok(killed) => leftovers_killed = leftovers_killed.saturating_add(killed),
                        Err(err) => {
                            eprintln!(
                                "keywarden-node: failed to kill leftover pids for {} (uid {}): {err}",
                                rec.user, rec.uid
                            );
                            reap_errors.push(format!("{} (uid {}): {err}", rec.user, rec.uid));
                        }
                    }
                } else {
                    eprintln!(
                        "keywarden-node: skipping kill_leftover_pids for {} due to invalid or colliding uid {}",
                        rec.user, rec.uid
                    );
                }
            }
            if session_clear
                && !pending_users.contains(rec.user.as_str())
                && now.saturating_sub(rec.expires) >= cfg.user_record_retention_seconds
            {
                match remove_user_record_if_expired(
                    cfg,
                    &rec.user,
                    now,
                    cfg.user_record_retention_seconds,
                ) {
                    Ok(true) => pruned_records = pruned_records.saturating_add(1),
                    Ok(false) => {}
                    Err(err) => {
                        reap_errors.push(format!("prune {}: {err}", rec.user));
                    }
                }
            }
        } else if !user_sessions.is_empty() {
            active_sessions = active_sessions.saturating_add(user_sessions.len() as u64);
            let age = now.saturating_sub(rec.last_login);
            if age > oldest_session_seconds {
                oldest_session_seconds = age;
            }
        }
    }

    let accepted_logins_delta = runtime.count_accepted_logins(cfg)?;
    if accepted_logins_delta > 0 {
        bump_counter(&cfg.state_dir, CounterKind::Accepted, accepted_logins_delta)?;
    }
    if ended_sessions > 0 {
        bump_counter(&cfg.state_dir, CounterKind::Ended, ended_sessions)?;
    }

    let counters = read_counters(&cfg.state_dir)?;
    let att_state = read_attestation_state(&cfg.state_dir)?;

    let ca_installed = match fs::read(&cfg.ca_public_key_file) {
        Ok(bytes) if !bytes.is_empty() => 1u64,
        _ => 0u64,
    };

    let sync_age_seconds: i64 = if rev_state.last_sync_ok_timestamp > 0 {
        i64::try_from(now.saturating_sub(rev_state.last_sync_ok_timestamp)).unwrap_or(i64::MAX)
    } else {
        -1
    };
    let sync_healthy = u64::from(
        !rev_state.last_sync_incomplete
            && !rev_state.krl_dirty
            && rev_state.pending_terminations.is_empty()
            && rev_state.last_sync_ok_timestamp > 0
            && now.saturating_sub(rev_state.last_sync_ok_timestamp)
                <= cfg.max_revocation_sync_age_seconds,
    );

    let prom = render_prometheus_metrics_with_health(
        &cfg.node,
        ca_installed,
        active_sessions,
        oldest_session_seconds,
        &counters,
        rev_state.last_revocation_id,
        att_state.last_ok_timestamp,
        rev_state.revoked_serials.len() as u64,
        sync_age_seconds,
        sync_healthy,
        rev_state.pending_terminations.len() as u64,
    );
    let prom_path = cfg.textfile_dir.join("agent_ssh.prom");
    atomic_write(&prom_path, prom.as_bytes(), 0o644)?;

    if !reap_errors.is_empty() {
        return Err(NodeError::Command(format!(
            "reap completed with errors: {}",
            reap_errors.join("; ")
        )));
    }

    Ok(ReapSummary {
        active_sessions,
        oldest_session_seconds,
        ended_sessions,
        accepted_logins_delta,
        leftovers_killed,
        pruned_records,
        counters,
    })
}

#[allow(clippy::too_many_arguments)]
/// Renders Prometheus textfile metrics with all wire-compatible and new Keywarden node series.
#[must_use]
pub fn render_prometheus_metrics(
    node: &str,
    ca_installed: u64,
    sessions_active: u64,
    session_oldest_seconds: u64,
    counters: &Counters,
    revocation_last_id: u64,
    attestation_last_ok_timestamp: u64,
    krl_serials: u64,
) -> String {
    render_prometheus_metrics_with_health(
        node,
        ca_installed,
        sessions_active,
        session_oldest_seconds,
        counters,
        revocation_last_id,
        attestation_last_ok_timestamp,
        krl_serials,
        -1,
        0,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
/// Renders Prometheus textfile metrics including revocation sync age, health, and pending terminations.
#[must_use]
pub fn render_prometheus_metrics_with_health(
    node: &str,
    ca_installed: u64,
    sessions_active: u64,
    session_oldest_seconds: u64,
    counters: &Counters,
    revocation_last_id: u64,
    attestation_last_ok_timestamp: u64,
    krl_serials: u64,
    revocation_sync_age_seconds: i64,
    revocation_sync_healthy: u64,
    pending_terminations: u64,
) -> String {
    let n = escape_prom_label(node);
    format!(
        "# HELP agent_ssh_ca_installed Whether the agent SSH CA public key is installed (1 or 0).\n\
         # TYPE agent_ssh_ca_installed gauge\n\
         agent_ssh_ca_installed{{node=\"{n}\"}} {ca_installed}\n\
         # HELP agent_ssh_sessions_active Number of active agent SSH sessions.\n\
         # TYPE agent_ssh_sessions_active gauge\n\
         agent_ssh_sessions_active{{node=\"{n}\"}} {sessions_active}\n\
         # HELP agent_ssh_session_oldest_seconds Age in seconds of the oldest active agent SSH session.\n\
         # TYPE agent_ssh_session_oldest_seconds gauge\n\
         agent_ssh_session_oldest_seconds{{node=\"{n}\"}} {session_oldest_seconds}\n\
         # HELP agent_ssh_logins_total Total agent SSH login attempts by result.\n\
         # TYPE agent_ssh_logins_total counter\n\
         agent_ssh_logins_total{{node=\"{n}\",result=\"accepted\"}} {}\n\
         agent_ssh_logins_total{{node=\"{n}\",result=\"rejected\"}} {}\n\
         # HELP agent_ssh_sessions_ended_total Total expired agent SSH sessions ended by the reaper.\n\
         # TYPE agent_ssh_sessions_ended_total counter\n\
         agent_ssh_sessions_ended_total{{node=\"{n}\"}} {}\n\
         # HELP keywarden_node_revocation_last_id Last revocation tombstone ID applied by the node daemon.\n\
         # TYPE keywarden_node_revocation_last_id gauge\n\
         keywarden_node_revocation_last_id{{node=\"{n}\"}} {revocation_last_id}\n\
         # HELP keywarden_node_attestation_last_ok_timestamp_seconds Unix timestamp of the last successful signed node attestation.\n\
         # TYPE keywarden_node_attestation_last_ok_timestamp_seconds gauge\n\
         keywarden_node_attestation_last_ok_timestamp_seconds{{node=\"{n}\"}} {attestation_last_ok_timestamp}\n\
         # HELP keywarden_node_krl_serials Number of certificate serials present in the node KRL.\n\
         # TYPE keywarden_node_krl_serials gauge\n\
         keywarden_node_krl_serials{{node=\"{n}\"}} {krl_serials}\n\
         # HELP keywarden_node_revocation_sync_age_seconds Age in seconds since the last complete revocation sync (-1 if never synced).\n\
         # TYPE keywarden_node_revocation_sync_age_seconds gauge\n\
         keywarden_node_revocation_sync_age_seconds{{node=\"{n}\"}} {revocation_sync_age_seconds}\n\
         # HELP keywarden_node_revocation_sync_healthy Whether revocation sync is healthy and up to date (1 or 0).\n\
         # TYPE keywarden_node_revocation_sync_healthy gauge\n\
         keywarden_node_revocation_sync_healthy{{node=\"{n}\"}} {revocation_sync_healthy}\n\
         # HELP keywarden_node_revocation_pending_terminations Number of revoked sessions awaiting confirmed termination.\n\
         # TYPE keywarden_node_revocation_pending_terminations gauge\n\
         keywarden_node_revocation_pending_terminations{{node=\"{n}\"}} {pending_terminations}\n",
        counters.accepted, counters.rejected, counters.ended
    )
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}
