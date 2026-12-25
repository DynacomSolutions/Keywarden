//! Unix domain socket line-delimited JSON RPC server with `SO_PEERCRED` enforcement.

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keywarden_token::accept::{
    classify_unix_accept_error, sleep_interruptible, AcceptBackoff, AcceptErrorClass,
};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::sockopt::get_socket_peercred;
use serde::{Deserialize, Serialize};

use crate::attestation::SignedPeerResponse;
use crate::error::SignerError as E;
use crate::seccomp::apply_af_unix_only_filter;
use crate::service::{
    RevokeGrantRequest, RevokeGrantResponse, SignPeerResponseRequest, SignRequest, SignResponse,
    SignerService,
};
use crate::state::check_dir_perms;

const MAX_REQ_BYTES: u64 = 256 * 1024;
const MAX_CONNS: usize = 64;
const POLL_TIMEOUT_MS: i32 = 250;
static SOCK_COUNTER: AtomicU64 = AtomicU64::new(1);

fn sio(e: impl std::fmt::Display) -> E {
    E::StateIo(e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RpcRequest {
    Healthz,
    Metrics,
    Sign(Box<SignRequest>),
    Revoke(RevokeGrantRequest),
    SignPeerResponse(Box<SignPeerResponseRequest>),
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
    Revoke {
        ok: bool,
        revoke: RevokeGrantResponse,
    },
    SignPeerResponse {
        ok: bool,
        peer_response: SignedPeerResponse,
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
    /// Validates socket folder (`0750` when strict), binds via temp socket (`0660`) and atomic
    /// rename, and optionally installs the Linux `AF_UNIX`-only seccomp filter.
    pub fn bind(cfg: ServerConfig, service: Arc<SignerService>) -> Result<Self, E> {
        let p = cfg
            .socket_path
            .parent()
            .ok_or_else(|| E::Config("no parent".into()))?;
        check_dir_perms(p, 0o750, cfg.strict_perms)?;
        match fs::symlink_metadata(&cfg.socket_path) {
            Ok(m) if !m.file_type().is_socket() => {
                return Err(E::Permission("not a socket".into()))
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(E::Permission(e.to_string())),
        }
        let seq = SOCK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = p.join(format!(".signer-{}-{seq}.sock", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let listener = UnixListener::bind(&tmp).map_err(sio)?;
        let res = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o660))
            .map_err(|e| E::Permission(e.to_string()))
            .and_then(|()| listener.set_nonblocking(true).map_err(sio))
            .and_then(|()| fs::rename(&tmp, &cfg.socket_path).map_err(sio));
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if cfg.enable_seccomp {
            if let Err(e) = apply_af_unix_only_filter() {
                let _ = fs::remove_file(&cfg.socket_path);
                return Err(e);
            }
        }
        Ok(Self {
            listener,
            socket_path: cfg.socket_path,
            allowed_broker_uid: cfg.allowed_broker_uid,
            service,
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn serve(&self) -> Result<(), E> {
        let active = Arc::new(AtomicUsize::new(0));
        let mut backoff = AcceptBackoff::new();
        while !self.shutdown.load(Ordering::Acquire) {
            let mut fds = [PollFd::new(&self.listener, PollFlags::IN)];
            match poll(&mut fds, POLL_TIMEOUT_MS) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => {
                    let io_err = std::io::Error::from_raw_os_error(e.raw_os_error());
                    match classify_unix_accept_error(&io_err) {
                        AcceptErrorClass::Transient => {
                            let delay = backoff.next_delay();
                            eprintln!(
                                "keywarden-signer: warning: transient poll error ({io_err}); backing off {}ms",
                                delay.as_millis()
                            );
                            sleep_interruptible(&self.shutdown, delay);
                            continue;
                        }
                        AcceptErrorClass::Fatal => {
                            eprintln!("keywarden-signer: error: fatal poll error: {io_err}");
                            self.shutdown.store(true, Ordering::Release);
                            return Err(sio(io_err));
                        }
                    }
                }
            }
            while !self.shutdown.load(Ordering::Acquire) {
                match self.listener.accept() {
                    Ok((stream, _)) => {
                        backoff.reset();
                        self.spawn_conn(&active, stream);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => match classify_unix_accept_error(&e) {
                        AcceptErrorClass::Transient => {
                            let delay = backoff.next_delay();
                            eprintln!(
                                "keywarden-signer: warning: transient accept error ({e}); backing off {}ms",
                                delay.as_millis()
                            );
                            sleep_interruptible(&self.shutdown, delay);
                            break;
                        }
                        AcceptErrorClass::Fatal => {
                            eprintln!("keywarden-signer: error: fatal accept error: {e}");
                            self.shutdown.store(true, Ordering::Release);
                            return Err(sio(e));
                        }
                    },
                }
            }
        }
        Ok(())
    }

    fn spawn_conn(&self, active: &Arc<AtomicUsize>, mut stream: UnixStream) {
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            refuse(
                &mut stream,
                &self.service,
                "too_many_connections",
                "connection limit",
            );
            return;
        }
        let guard = ConnGuard(Arc::clone(active));
        let (svc, uid) = (Arc::clone(&self.service), self.allowed_broker_uid);
        let res = std::thread::Builder::new()
            .name("signer-rpc".into())
            .spawn(move || {
                let _g = guard;
                handle_conn(stream, uid, &svc);
            });
        if res.is_err() {
            self.service.metrics().record_refused("server_busy");
        }
    }
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for SignerServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
    }
}

fn refuse(stream: &mut UnixStream, svc: &SignerService, code: &str, msg: impl Into<String>) {
    svc.metrics().record_refused(code);
    let _ = write_line(stream, &err_resp(code, msg));
}

fn handle_conn(mut stream: UnixStream, allowed_uid: u32, svc: &SignerService) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer_uid = match get_socket_peercred(&stream) {
        Ok(c) => c.uid.as_raw(),
        Err(e) => return refuse(&mut stream, svc, "unauthorized_peer", e.to_string()),
    };
    if peer_uid != allowed_uid {
        let err = E::UnauthorizedPeer {
            expected: allowed_uid,
            actual: peer_uid,
        };
        return refuse(&mut stream, svc, err.code(), err.to_string());
    }
    let Ok(rs) = stream.try_clone() else { return };
    let mut reader = BufReader::new(rs);
    loop {
        let mut line = String::new();
        match reader.by_ref().take(MAX_REQ_BYTES + 1).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) if (n as u64) > MAX_REQ_BYTES => {
                refuse(&mut stream, svc, "invalid_request", "request too large");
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
    let t = Instant::now();
    match req {
        RpcRequest::Healthz => {
            let healthz = HealthzResponse {
                status: "ok".into(),
                ca_fingerprint: svc.ca_fingerprint().into(),
            };
            svc.metrics()
                .observe_request("healthz", true, t.elapsed().as_secs_f64());
            RpcResponse::Healthz { ok: true, healthz }
        }
        RpcRequest::Metrics => {
            let metrics = svc.render_metrics();
            svc.metrics()
                .observe_request("metrics", true, t.elapsed().as_secs_f64());
            RpcResponse::Metrics { ok: true, metrics }
        }
        RpcRequest::Sign(req) => match svc.sign(&req) {
            Ok(sign) => RpcResponse::Sign { ok: true, sign },
            Err(e) => err_resp(e.code(), e.to_string()),
        },
        RpcRequest::Revoke(req) => match svc.revoke_grant(&req) {
            Ok(revoke) => {
                svc.metrics()
                    .observe_request("revoke", true, t.elapsed().as_secs_f64());
                RpcResponse::Revoke { ok: true, revoke }
            }
            Err(e) => {
                svc.metrics()
                    .observe_request("revoke", false, t.elapsed().as_secs_f64());
                err_resp(e.code(), e.to_string())
            }
        },
        RpcRequest::SignPeerResponse(req) => match svc.sign_peer_response(&req) {
            Ok(peer_response) => RpcResponse::SignPeerResponse {
                ok: true,
                peer_response,
            },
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
