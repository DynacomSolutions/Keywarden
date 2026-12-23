//! Systemd Varlink `io.systemd.UserDatabase` server (`keywarden node userdb`).

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keywarden_token::accept::{
    classify_unix_accept_error, sleep_interruptible, AcceptBackoff, AcceptErrorClass,
};
use listenfd::ListenFd;
use rustix::event::{poll, PollFd, PollFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::{is_valid_user, uid_for};
use crate::state::{list_user_records, read_user_record, UserRecord};

/// Maximum Varlink message size in bytes (64 KiB).
pub const MAX_VARLINK_MESSAGE_BYTES: usize = 64 * 1024;

/// Per-connection read and write timeout (10 seconds).
pub const VARLINK_CONN_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum total lifetime for a single Varlink connection (30 seconds).
pub const VARLINK_CONN_LIFETIME: Duration = Duration::from_secs(30);

/// Maximum number of concurrent Varlink client connections.
pub const MAX_CONNS: usize = 32;

const POLL_TIMEOUT_MS: i32 = 250;

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Deserialize)]
struct VarlinkRequest {
    method: String,
    #[serde(default)]
    parameters: Value,
    #[serde(default)]
    oneway: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VarlinkUserRecord {
    user_name: String,
    uid: u32,
    gid: u32,
    real_name: String,
    home_directory: String,
    shell: String,
    disposition: &'static str,
    service: String,
}

/// Systemd Varlink user database server.
#[derive(Debug)]
pub struct UserDbServer {
    listener: UnixListener,
    cfg: NodeConfig,
    shutdown: Arc<AtomicBool>,
}

impl UserDbServer {
    /// Creates a server from systemd socket activation (`LISTEN_PID` + `LISTEN_FDS=1`).
    pub fn from_systemd_activation(cfg: NodeConfig) -> Result<Self, NodeError> {
        let listen_pid = env::var("LISTEN_PID")
            .map_err(|_| NodeError::Config("LISTEN_PID is not set".into()))?;
        let pid: u32 = listen_pid
            .parse()
            .map_err(|_| NodeError::Config(format!("invalid LISTEN_PID '{listen_pid}'")))?;
        if pid != std::process::id() {
            return Err(NodeError::Config(format!(
                "LISTEN_PID {pid} does not match current PID {}",
                std::process::id()
            )));
        }

        let listen_fds = env::var("LISTEN_FDS")
            .map_err(|_| NodeError::Config("LISTEN_FDS is not set".into()))?;
        if listen_fds != "1" {
            return Err(NodeError::Config(format!(
                "expected LISTEN_FDS=1, got '{listen_fds}'"
            )));
        }

        let mut lfd = ListenFd::from_env();
        let listener = lfd
            .take_unix_listener(0)
            .map_err(|e| NodeError::Protocol(format!("failed to take activated socket: {e}")))?
            .ok_or_else(|| NodeError::Config("no systemd Unix listener on fd 3".into()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| NodeError::Protocol(e.to_string()))?;
        Ok(Self {
            listener,
            cfg,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Binds a new Unix domain socket at `socket_path` (used for testing or standalone runs).
    pub fn bind(cfg: NodeConfig, socket_path: &Path) -> Result<Self, NodeError> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).map_err(|e| NodeError::StateIo(e.to_string()))?;
        }
        match fs::symlink_metadata(socket_path) {
            Ok(meta) if meta.file_type().is_socket() => {
                let _ = fs::remove_file(socket_path);
            }
            Ok(_) => {
                return Err(NodeError::Permission(format!(
                    "{} exists and is not a socket",
                    socket_path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(NodeError::StateIo(e.to_string())),
        }
        let listener =
            UnixListener::bind(socket_path).map_err(|e| NodeError::Protocol(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| NodeError::Protocol(e.to_string()))?;
        Ok(Self {
            listener,
            cfg,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a handle that stops the accept loop when set to `true`.
    #[must_use]
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Serves Varlink requests concurrently with bounded worker threads until shutdown is set.
    pub fn serve(&self) -> Result<(), NodeError> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let cfg = Arc::new(self.cfg.clone());
        let mut backoff = AcceptBackoff::new();
        while !self.shutdown.load(Ordering::Acquire) {
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match poll(&mut fds, POLL_TIMEOUT_MS) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    let io_err = std::io::Error::from_raw_os_error(e.raw_os_error());
                    match classify_unix_accept_error(&io_err) {
                        AcceptErrorClass::Transient => {
                            let delay = backoff.next_delay();
                            eprintln!(
                                "keywarden-node: warning: userdb transient poll error ({io_err}); backing off {}ms",
                                delay.as_millis()
                            );
                            sleep_interruptible(&self.shutdown, delay);
                            continue;
                        }
                        AcceptErrorClass::Fatal => {
                            eprintln!("keywarden-node: error: userdb fatal poll error: {io_err}");
                            self.shutdown.store(true, Ordering::Release);
                            return Err(NodeError::Protocol(io_err.to_string()));
                        }
                    }
                }
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    backoff.reset();
                    let Some(guard) = ActiveConnGuard::try_acquire(&active_conns, MAX_CONNS) else {
                        drop(stream);
                        continue;
                    };
                    let cfg_clone = Arc::clone(&cfg);
                    let spawn_res = std::thread::Builder::new()
                        .name("keywarden-userdb-conn".to_owned())
                        .spawn(move || {
                            let _guard = guard;
                            let _ = handle_connection(stream, &cfg_clone);
                        });
                    if let Err(err) = spawn_res {
                        eprintln!("keywarden-node: failed to spawn userdb worker: {err}");
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => match classify_unix_accept_error(&e) {
                    AcceptErrorClass::Transient => {
                        let delay = backoff.next_delay();
                        eprintln!(
                            "keywarden-node: warning: userdb transient accept error ({e}); backing off {}ms",
                            delay.as_millis()
                        );
                        sleep_interruptible(&self.shutdown, delay);
                    }
                    AcceptErrorClass::Fatal => {
                        eprintln!("keywarden-node: error: userdb fatal accept error: {e}");
                        self.shutdown.store(true, Ordering::Release);
                        return Err(NodeError::Protocol(e.to_string()));
                    }
                },
            }
        }
        Ok(())
    }
}

/// Handles a single Varlink Unix stream connection using NUL-delimited JSON frames.
pub fn handle_connection(stream: UnixStream, cfg: &NodeConfig) -> Result<(), NodeError> {
    let deadline = Instant::now() + VARLINK_CONN_LIFETIME;
    stream
        .set_nonblocking(false)
        .map_err(|e| NodeError::Protocol(e.to_string()))?;

    let mut writer = stream
        .try_clone()
        .map_err(|e| NodeError::Protocol(e.to_string()))?;
    let mut reader = BufReader::new(stream);

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let io_timeout = remaining.min(VARLINK_CONN_TIMEOUT);
        reader
            .get_ref()
            .set_read_timeout(Some(io_timeout))
            .map_err(|e| NodeError::Protocol(e.to_string()))?;

        let Some(frame) = read_varlink_frame(&mut reader)? else {
            break;
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        writer
            .set_write_timeout(Some(remaining.min(VARLINK_CONN_TIMEOUT)))
            .map_err(|e| NodeError::Protocol(e.to_string()))?;

        let req: VarlinkRequest = match serde_json::from_slice(&frame) {
            Ok(r) => r,
            Err(_) => {
                let err_resp = varlink_error("org.varlink.service.InvalidParameter", json!({}));
                write_varlink_frame(&mut writer, &err_resp)?;
                break;
            }
        };
        let resp = dispatch_request(&req, cfg);
        if !req.oneway {
            write_varlink_frame(&mut writer, &resp)?;
        }
    }
    Ok(())
}

fn read_varlink_frame<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, NodeError> {
    let mut buf = Vec::new();
    let limit = (MAX_VARLINK_MESSAGE_BYTES + 1) as u64;
    let n = reader
        .take(limit)
        .read_until(0, &mut buf)
        .map_err(|e| NodeError::Protocol(e.to_string()))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_VARLINK_MESSAGE_BYTES || !buf.ends_with(&[0]) {
        return Err(NodeError::Protocol(
            "Varlink message exceeds 64 KiB or lacks NUL terminator".into(),
        ));
    }
    buf.pop();
    Ok(Some(buf))
}

fn write_varlink_frame<W: Write>(writer: &mut W, value: &Value) -> Result<(), NodeError> {
    let mut encoded = serde_json::to_vec(value).map_err(|e| NodeError::Protocol(e.to_string()))?;
    encoded.push(0);
    writer
        .write_all(&encoded)
        .map_err(|e| NodeError::Protocol(e.to_string()))?;
    writer
        .flush()
        .map_err(|e| NodeError::Protocol(e.to_string()))?;
    Ok(())
}

fn dispatch_request(req: &VarlinkRequest, cfg: &NodeConfig) -> Value {
    match req.method.as_str() {
        "io.systemd.UserDatabase.GetUserRecord" => handle_get_user_record(&req.parameters, cfg),
        "io.systemd.UserDatabase.GetGroupRecord" | "io.systemd.UserDatabase.GetMemberships" => {
            if let Err(resp) = check_service(&req.parameters, cfg) {
                return resp;
            }
            varlink_error("io.systemd.UserDatabase.NoRecordFound", json!({}))
        }
        other => varlink_error(
            "org.varlink.service.MethodNotFound",
            json!({ "method": other }),
        ),
    }
}

fn check_service(params: &Value, cfg: &NodeConfig) -> Result<(), Value> {
    if let Some(svc) = params.get("service").and_then(Value::as_str) {
        if svc != cfg.service_name {
            return Err(varlink_error(
                "io.systemd.UserDatabase.BadService",
                json!({}),
            ));
        }
    }
    Ok(())
}

fn handle_get_user_record(params: &Value, cfg: &NodeConfig) -> Value {
    if let Err(resp) = check_service(params, cfg) {
        return resp;
    }

    let req_name = params.get("userName").and_then(Value::as_str);
    let req_uid = params
        .get("uid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    if let Some(name) = req_name {
        if !is_valid_user(name) {
            return varlink_error("io.systemd.UserDatabase.NoRecordFound", json!({}));
        }
        let uid = uid_for(name, cfg);
        if let Some(expected_uid) = req_uid {
            if expected_uid != uid {
                return varlink_error("io.systemd.UserDatabase.NoRecordFound", json!({}));
            }
        }
        let stored = read_user_record(cfg, name).ok().flatten();
        return user_record_reply(name, uid, stored.as_ref(), cfg);
    }

    if let Some(uid) = req_uid {
        if let Ok(records) = list_user_records(cfg) {
            for rec in records {
                if is_valid_user(&rec.user) && rec.uid == uid {
                    return user_record_reply(&rec.user, uid, Some(&rec), cfg);
                }
            }
        }
    }

    varlink_error("io.systemd.UserDatabase.NoRecordFound", json!({}))
}

fn user_record_reply(user: &str, uid: u32, stored: Option<&UserRecord>, cfg: &NodeConfig) -> Value {
    let real_name = match stored {
        Some(rec) => format!("agent pod={} session={}", rec.pod, rec.session),
        None => format!("Agent {user}"),
    };
    let record = VarlinkUserRecord {
        user_name: user.to_owned(),
        uid,
        gid: cfg.gid,
        real_name,
        home_directory: cfg.home_dir_for(user).to_string_lossy().into_owned(),
        shell: cfg.shell.clone(),
        disposition: "regular",
        service: cfg.service_name.clone(),
    };
    json!({
        "parameters": {
            "record": record,
            "incomplete": false
        }
    })
}

fn varlink_error(name: &str, parameters: Value) -> Value {
    json!({
        "error": name,
        "parameters": parameters
    })
}
