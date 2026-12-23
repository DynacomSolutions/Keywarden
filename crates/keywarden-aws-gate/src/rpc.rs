//! Unix domain socket line-delimited JSON RPC server for `keywarden-aws-gate`.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keywarden_token::accept::{
    classify_unix_accept_error, AcceptBackoff, AcceptErrorClass, FATAL_DRAIN_GRACE,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::error::AwsGateError;
use crate::secret::AwsCredentials;
use crate::service::{AwsGateService, GetCredentialsRequest};

/// Maximum size of a single newline-delimited JSON RPC request (8 KiB).
pub const MAX_REQ_BYTES: u64 = 8 * 1024;
/// Per-line read timeout on client connections (25 seconds).
pub const READ_TIMEOUT: Duration = Duration::from_secs(25);
/// Maximum concurrent active connections.
pub const MAX_CONNS: usize = 32;
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

static SOCK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Request envelope for the `keywarden-aws-gate` Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AwsGateRequest {
    Healthz,
    GetCredentials(GetCredentialsRequest),
}

/// Response envelope for the `keywarden-aws-gate` Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AwsGateResponse {
    Healthz {
        ok: bool,
        status: String,
    },
    GetCredentials {
        ok: bool,
        credentials: AwsCredentials,
    },
    Error {
        ok: bool,
        code: String,
        retryable: bool,
        error: String,
    },
}

/// Unix domain socket RPC server for [`AwsGateService`].
///
/// Enforces `0660` socket permissions, `SO_PEERCRED` UID verification, bounded
/// 8 KiB line reads with a 25 s timeout, a 32-connection concurrency cap,
/// graceful shutdown via [`watch::Receiver<bool>`], and inode-checked unlink on drop.
pub struct AwsGateServer {
    listener: Option<UnixListener>,
    socket_path: PathBuf,
    socket_id: (u64, u64),
    allowed_uid: u32,
    service: Arc<AwsGateService>,
}

impl fmt::Debug for AwsGateServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsGateServer")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .finish()
    }
}

impl AwsGateServer {
    /// Binds `socket_path` via a temporary `0660` socket and atomic rename.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_uid: u32,
        service: Arc<AwsGateService>,
    ) -> Result<Self, AwsGateError> {
        let socket_path = socket_path.into();
        let parent = socket_path.parent().ok_or_else(|| {
            AwsGateError::Config("socket path has no parent directory".to_owned())
        })?;
        fs::create_dir_all(parent).map_err(|e| {
            AwsGateError::Io(format!("create socket dir '{}': {e}", parent.display()))
        })?;

        match fs::symlink_metadata(&socket_path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                return Err(AwsGateError::Io(format!(
                    "existing path '{}' is not a Unix socket",
                    socket_path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(AwsGateError::Io(format!(
                    "stat socket '{}': {e}",
                    socket_path.display()
                )));
            }
        }

        let seq = SOCK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".aws-gate-{}-{seq}.sock", std::process::id()));
        let _ = fs::remove_file(&tmp_path);

        let listener = UnixListener::bind(&tmp_path).map_err(|e| {
            AwsGateError::Io(format!("bind temp socket '{}': {e}", tmp_path.display()))
        })?;

        let publish_res = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o660))
            .map_err(|e| AwsGateError::Io(format!("chmod socket: {e}")))
            .and_then(|()| {
                fs::rename(&tmp_path, &socket_path).map_err(|e| {
                    AwsGateError::Io(format!(
                        "rename socket '{}' -> '{}': {e}",
                        tmp_path.display(),
                        socket_path.display()
                    ))
                })
            });

        if let Err(err) = publish_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        let meta = fs::symlink_metadata(&socket_path)
            .map_err(|e| AwsGateError::Io(format!("stat bound socket: {e}")))?;

        Ok(Self {
            listener: Some(listener),
            socket_path,
            socket_id: (meta.dev(), meta.ino()),
            allowed_uid,
            service,
        })
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accepts connections until `shutdown` becomes `true`, then drains in-flight RPCs.
    pub async fn serve(mut self, mut shutdown: watch::Receiver<bool>) -> Result<(), AwsGateError> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| AwsGateError::Io("server listener already consumed".to_owned()))?;
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_CONNS));
        let mut backoff = AcceptBackoff::new();

        let result = loop {
            if *shutdown.borrow_and_update() {
                break Ok(());
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break Ok(());
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            backoff.reset();
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                tasks.spawn(async move {
                                    let mut s = stream;
                                    let _ = tokio::time::timeout(
                                        BUSY_WRITE_TIMEOUT,
                                        write_json_line(
                                            &mut s,
                                            &err_resp("too_many_connections", true, "connection limit reached"),
                                        ),
                                    )
                                    .await;
                                });
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let allowed_uid = self.allowed_uid;
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_conn(stream, allowed_uid, svc).await;
                            });
                        }
                        Err(e) => match classify_unix_accept_error(&e) {
                            AcceptErrorClass::Transient => {
                                let delay = backoff.next_delay();
                                eprintln!(
                                    "keywarden-aws-gate: warning: transient accept error ({e}); backing off {}ms",
                                    delay.as_millis()
                                );
                                tokio::select! {
                                    changed = shutdown.changed() => {
                                        if changed.is_err() || *shutdown.borrow() {
                                            break Ok(());
                                        }
                                    }
                                    _ = tokio::time::sleep(delay) => {}
                                }
                            }
                            AcceptErrorClass::Fatal => {
                                eprintln!("keywarden-aws-gate: error: fatal accept error: {e}");
                                break Err(AwsGateError::Io(format!("accept error: {e}")));
                            }
                        }
                    }
                }
            }
        };

        drop(listener);
        if result.is_err() {
            let _ = tokio::time::timeout(FATAL_DRAIN_GRACE, async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
            if !tasks.is_empty() {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }
        } else {
            while tasks.join_next().await.is_some() {}
        }
        result
    }
}

impl Drop for AwsGateServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if (meta.dev(), meta.ino()) == self.socket_id {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
    }
}

fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> Result<(), AwsGateError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| AwsGateError::UnauthorizedPeer(format!("SO_PEERCRED failed: {e}")))?;
    let pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| AwsGateError::UnauthorizedPeer("missing peer PID".to_owned()))?;
    if pid == 0 {
        return Err(AwsGateError::UnauthorizedPeer(
            "peer PID 0 is not valid".to_owned(),
        ));
    }
    let actual_uid = cred.uid();
    if actual_uid != allowed_uid {
        return Err(AwsGateError::UnauthorizedPeer(format!(
            "socket requires UID {allowed_uid}, got UID {actual_uid}"
        )));
    }
    Ok(())
}

async fn handle_conn(mut stream: UnixStream, allowed_uid: u32, service: Arc<AwsGateService>) {
    if let Err(err) = verify_peer_uid(&stream, allowed_uid) {
        let _ = write_json_line(
            &mut stream,
            &err_resp(err.code(), err.is_retryable(), err.to_string()),
        )
        .await;
        return;
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        let mut line = Zeroizing::new(String::new());
        let read_res = tokio::time::timeout(
            READ_TIMEOUT,
            (&mut reader).take(MAX_REQ_BYTES + 1).read_line(&mut line),
        )
        .await;

        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) if (n as u64) > MAX_REQ_BYTES => {
                let _ = write_json_line(
                    &mut write_half,
                    &err_resp("invalid_request", false, "request exceeds 8 KiB limit"),
                )
                .await;
                break;
            }
            Ok(Ok(_)) => {
                let resp = dispatch(line.trim(), &service).await;
                if write_json_line(&mut write_half, &resp).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn dispatch(line: &str, service: &AwsGateService) -> AwsGateResponse {
    let req: AwsGateRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(_) => return err_resp("invalid_request", false, "malformed JSON request"),
    };

    match req {
        AwsGateRequest::Healthz => match service.healthz().await {
            Ok(h) => AwsGateResponse::Healthz {
                ok: true,
                status: h.status,
            },
            Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
        },
        AwsGateRequest::GetCredentials(cred_req) => match service.get_credentials(cred_req).await {
            Ok(credentials) => AwsGateResponse::GetCredentials {
                ok: true,
                credentials,
            },
            Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
        },
    }
}

fn err_resp(code: &str, retryable: bool, error: impl Into<String>) -> AwsGateResponse {
    AwsGateResponse::Error {
        ok: false,
        code: code.to_owned(),
        retryable,
        error: error.into(),
    }
}

async fn write_json_line<W, T>(writer: &mut W, value: &T) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let mut buf = Zeroizing::new(serde_json::to_vec(value).map_err(std::io::Error::other)?);
    buf.push(b'\n');
    writer.write_all(&buf).await?;
    writer.flush().await
}
