//! Unix domain socket line-delimited JSON RPC server with `SO_PEERCRED` enforcement.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::net::sockopt::get_socket_peercred;
use serde::{Deserialize, Serialize};

use crate::error::SignerError;
use crate::seccomp::apply_af_unix_only_filter;
use crate::service::{SignRequest, SignResponse, SignerService};
use crate::state::check_dir_perms;

const MAX_REQ_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Healthz,
    Metrics,
    Sign(Box<SignRequest>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
    pub ca_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcResponse {
    Healthz {
        ok: bool,
        healthz: HealthzResponse,
    },
    Metrics {
        ok: bool,
        metrics: String,
    },
    Sign {
        ok: bool,
        sign: SignResponse,
    },
    Error {
        ok: bool,
        code: String,
        error: String,
    },
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub socket_path: PathBuf,
    pub allowed_broker_uid: u32,
    pub strict_perms: bool,
    pub enable_seccomp: bool,
}

#[derive(Debug)]
pub struct SignerServer {
    listener: UnixListener,
    socket_path: PathBuf,
    allowed_broker_uid: u32,
    service: Arc<SignerService>,
    shutdown: Arc<AtomicBool>,
}

impl SignerServer {
    /// Validates socket folder (`0750` when strict), binds the Unix socket (`0660`),
    /// and optionally installs the Linux `AF_UNIX`-only seccomp filter.
    pub fn bind(cfg: ServerConfig, service: Arc<SignerService>) -> Result<Self, SignerError> {
        let parent = cfg
            .socket_path
            .parent()
            .ok_or_else(|| SignerError::Config("no parent".into()))?;
        check_dir_perms(parent, 0o750, cfg.strict_perms)?;
        if cfg.socket_path.exists() {
            fs::remove_file(&cfg.socket_path).map_err(|e| SignerError::StateIo(e.to_string()))?;
        }
        let listener = UnixListener::bind(&cfg.socket_path)
            .map_err(|e| SignerError::StateIo(e.to_string()))?;
        fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o660))
            .map_err(|e| SignerError::Permission(e.to_string()))?;
        if cfg.enable_seccomp {
            apply_af_unix_only_filter()?;
        }
        listener
            .set_nonblocking(true)
            .map_err(|e| SignerError::StateIo(e.to_string()))?;
        Ok(Self {
            listener,
            socket_path: cfg.socket_path,
            allowed_broker_uid: cfg.allowed_broker_uid,
            service,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    #[must_use]
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn serve(&self) -> Result<(), SignerError> {
        while !self.shutdown.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let (svc, uid) = (Arc::clone(&self.service), self.allowed_broker_uid);
                    std::thread::spawn(move || handle_conn(stream, uid, &svc));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(SignerError::StateIo(e.to_string())),
            }
        }
        Ok(())
    }
}

impl Drop for SignerServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn handle_conn(mut stream: UnixStream, allowed_uid: u32, svc: &SignerService) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer_uid = match get_socket_peercred(&stream) {
        Ok(c) => c.uid.as_raw(),
        Err(e) => {
            svc.metrics().record_refused("unauthorized_peer");
            let _ = write_line(&mut stream, &err_resp("unauthorized_peer", e.to_string()));
            return;
        }
    };
    if peer_uid != allowed_uid {
        let err = SignerError::UnauthorizedPeer {
            expected: allowed_uid,
            actual: peer_uid,
        };
        svc.metrics().record_refused(err.code());
        let _ = write_line(&mut stream, &err_resp(err.code(), err.to_string()));
        return;
    }
    let Ok(rs) = stream.try_clone() else { return };
    let mut reader = BufReader::new(rs);
    loop {
        let mut line = String::new();
        match reader.by_ref().take(MAX_REQ_BYTES + 1).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) if (n as u64) > MAX_REQ_BYTES => {
                svc.metrics().record_refused("invalid_request");
                let _ = write_line(
                    &mut stream,
                    &err_resp("invalid_request", "request too large"),
                );
                break;
            }
            Ok(_) if write_line(&mut stream, &dispatch(line.trim(), svc)).is_err() => break,
            Ok(_) => {}
        }
    }
}

fn dispatch(line: &str, svc: &SignerService) -> RpcResponse {
    let req: RpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            svc.metrics().record_refused("invalid_request");
            return err_resp("invalid_request", e.to_string());
        }
    };
    match req {
        RpcRequest::Healthz => {
            let t = Instant::now();
            let healthz = HealthzResponse {
                status: "ok".into(),
                ca_fingerprint: svc.ca_fingerprint().into(),
            };
            svc.metrics()
                .observe_request("healthz", true, t.elapsed().as_secs_f64());
            RpcResponse::Healthz { ok: true, healthz }
        }
        RpcRequest::Metrics => {
            let t = Instant::now();
            let metrics = svc.render_metrics();
            svc.metrics()
                .observe_request("metrics", true, t.elapsed().as_secs_f64());
            RpcResponse::Metrics { ok: true, metrics }
        }
        RpcRequest::Sign(req) => match svc.sign(&req) {
            Ok(sign) => RpcResponse::Sign { ok: true, sign },
            Err(e) => err_resp(e.code(), e.to_string()),
        },
    }
}

fn err_resp(code: &str, error: impl Into<String>) -> RpcResponse {
    RpcResponse::Error {
        ok: false,
        code: code.into(),
        error: error.into(),
    }
}

fn write_line(stream: &mut UnixStream, resp: &RpcResponse) -> std::io::Result<()> {
    let mut buf = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    buf.push(b'\n');
    stream.write_all(&buf)?;
    stream.flush()
}
