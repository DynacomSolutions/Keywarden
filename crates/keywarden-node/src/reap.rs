//! Expired session reaper and Prometheus textfile metrics (`keywarden node reap`).

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::process::{
    getuid, kill_process, pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal,
};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{is_valid_user, uid_for};
use crate::state::{
    atomic_write, bump_counter, list_user_records, read_attestation_state, read_counters,
    read_revocation_state, CounterKind, Counters,
};

/// Grace period in seconds after expiry before killing leftover processes by PID.
pub const LEFTOVER_KILL_GRACE_SECONDS: u64 = 60;

/// Summary returned by a single `reap` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapSummary {
    pub active_sessions: u64,
    pub oldest_session_seconds: u64,
    pub ended_sessions: u64,
    pub accepted_logins_delta: u64,
    pub leftovers_killed: u64,
    pub counters: Counters,
}

/// Active login session metadata returned by the session runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSession {
    pub session_id: String,
    pub user: String,
    pub uid: u32,
}

/// Abstraction over `loginctl`, `/proc` PID termination, and `journalctl` for testability.
pub trait SessionRuntime {
    /// Lists active sessions keyed by username.
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError>;

    /// Terminates active sessions for `user` and returns the number of sessions ended.
    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError>;

    /// Kills leftover processes owned by `uid` by exact PID and returns how many PIDs were signalled.
    fn kill_leftover_pids(&self, cfg: &NodeConfig, uid: u32) -> Result<u64, NodeError>;

    /// Reads new accepted agent logins from the `sshd` journal since the saved cursor.
    fn count_accepted_logins(&self, cfg: &NodeConfig) -> Result<u64, NodeError>;
}

/// Production runtime using `loginctl`, `/proc` + `kill_process`, and `journalctl`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSessionRuntime;

impl SessionRuntime for SystemSessionRuntime {
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
        let output = Command::new("loginctl")
            .args(["list-sessions", "--no-legend"])
            .output()
            .map_err(|e| NodeError::Command(format!("loginctl list-sessions failed: {e}")))?;
        if !output.status.success() {
            return Ok(BTreeMap::new());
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
            if is_valid_user(user) {
                by_user
                    .entry(user.to_owned())
                    .or_default()
                    .push(ActiveSession {
                        session_id: session_id.to_owned(),
                        user: user.to_owned(),
                        uid,
                    });
            }
        }
        Ok(by_user)
    }

    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError> {
        if !is_valid_user(user) {
            return Err(NodeError::Permission(format!(
                "refusing to terminate sessions for non-agent user '{user}'"
            )));
        }
        let active = self.list_active_sessions().unwrap_or_default();
        let sessions = active.get(user).cloned().unwrap_or_default();
        let mut ended = 0u64;
        for session in &sessions {
            let status = Command::new("loginctl")
                .args(["terminate-session", &session.session_id])
                .status();
            if let Ok(st) = status {
                if st.success() {
                    ended = ended.saturating_add(1);
                }
            }
        }
        if ended == 0 {
            let status = Command::new("loginctl")
                .args(["terminate-user", user])
                .status();
            if let Ok(st) = status {
                if st.success() && !sessions.is_empty() {
                    ended = sessions.len() as u64;
                }
            }
        }
        Ok(ended)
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

/// Executes `keywarden node reap` using the system clock and [`SystemSessionRuntime`].
pub fn run_reap_live(cfg: &NodeConfig) -> Result<ReapSummary, NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    run_reap(cfg, now, &SystemSessionRuntime)
}

/// Executes one reap and metrics collection pass.
pub fn run_reap(
    cfg: &NodeConfig,
    now: u64,
    runtime: &dyn SessionRuntime,
) -> Result<ReapSummary, NodeError> {
    let records = list_user_records(cfg)?;
    let active_by_user = runtime.list_active_sessions()?;
    let my_uid = getuid().as_raw();

    let mut active_sessions = 0u64;
    let mut oldest_session_seconds = 0u64;
    let mut ended_sessions = 0u64;
    let mut leftovers_killed = 0u64;

    for rec in &records {
        if !is_valid_user(&rec.user) {
            continue;
        }
        let expected_uid = uid_for(&rec.user, cfg);
        if rec.uid != expected_uid {
            eprintln!(
                "keywarden-node: skipping user record {} with mismatched uid {} (expected {})",
                rec.user, rec.uid, expected_uid
            );
            continue;
        }
        let user_sessions = active_by_user
            .get(&rec.user)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        if rec.expires <= now {
            if !user_sessions.is_empty() {
                let ended = runtime.terminate_user_sessions(&rec.user)?;
                ended_sessions = ended_sessions.saturating_add(ended);
            }
            if cfg.kill_leftovers
                && now.saturating_sub(rec.expires) >= LEFTOVER_KILL_GRACE_SECONDS
                && rec.uid >= cfg.uid_base
                && rec.uid < cfg.uid_base.saturating_add(cfg.uid_range)
                && rec.uid > 0
                && rec.uid != my_uid
            {
                let killed = runtime.kill_leftover_pids(cfg, rec.uid)?;
                leftovers_killed = leftovers_killed.saturating_add(killed);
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
    let rev_state = read_revocation_state(&cfg.state_dir)?;
    let att_state = read_attestation_state(&cfg.state_dir)?;

    let ca_installed = match fs::read(&cfg.ca_public_key_file) {
        Ok(bytes) if !bytes.is_empty() => 1u64,
        _ => 0u64,
    };

    let prom = render_prometheus_metrics(
        &cfg.node,
        ca_installed,
        active_sessions,
        oldest_session_seconds,
        &counters,
        rev_state.last_revocation_id,
        att_state.last_ok_timestamp,
        rev_state.revoked_serials.len() as u64,
    );
    let prom_path = cfg.textfile_dir.join("agent_ssh.prom");
    atomic_write(&prom_path, prom.as_bytes(), 0o644)?;

    Ok(ReapSummary {
        active_sessions,
        oldest_session_seconds,
        ended_sessions,
        accepted_logins_delta,
        leftovers_killed,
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
         keywarden_node_krl_serials{{node=\"{n}\"}} {krl_serials}\n",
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
