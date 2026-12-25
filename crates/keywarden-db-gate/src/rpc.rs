//! Unix domain socket line-delimited JSON RPC server for `keywarden-db-gate`.

use std::collections::BTreeSet;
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
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::backend::DbQueryResult;
use crate::error::DbGateError;
use crate::service::{
    DbGateMetricsSnapshot, DbGateService, DropResponse, MintResponse, SweepResponse,
};
use crate::{option_rfc3339_utc, rfc3339_utc};

/// Maximum size of a single newline-delimited JSON RPC request (64 KiB).
pub const MAX_REQ_BYTES: u64 = 64 * 1024;
/// Per-line read timeout on client connections (30 seconds).
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum concurrent active connections.
pub const MAX_CONNS: usize = 32;
/// Default interval between automatic expired-role sweeps inside [`DbGateServer::serve`].
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_secs(1);

static SOCK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Request envelope for the `keywarden-db-gate` Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DbGateRequest {
    Healthz,
    Mint {
        pod_hash: String,
        tenant: String,
        #[serde(with = "rfc3339_utc")]
        not_after: OffsetDateTime,
    },
    Query {
        pod_hash: String,
        tenant: String,
        #[serde(with = "rfc3339_utc")]
        not_after: OffsetDateTime,
        sql: String,
    },
    Drop {
        pod_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tenant: Option<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "option_rfc3339_utc"
        )]
        max_valid_until: Option<OffsetDateTime>,
    },
    Sweep {
        #[serde(default)]
        active_pod_hashes: Option<BTreeSet<String>>,
    },
    Metrics,
}

/// Response envelope for the `keywarden-db-gate` Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DbGateResponse {
    Healthz {
        ok: bool,
        status: String,
    },
    Mint {
        ok: bool,
        mint: MintResponse,
    },
    Query {
        ok: bool,
        query: DbQueryResult,
    },
    Drop {
        ok: bool,
        drop: DropResponse,
    },
    Sweep {
        ok: bool,
        sweep: SweepResponse,
    },
    Metrics {
        ok: bool,
        metrics: DbGateMetricsSnapshot,
        prometheus: String,
    },
    Error {
        ok: bool,
        code: String,
        retryable: bool,
        error: String,
    },
}

/// Unix domain socket RPC server for [`DbGateService`].
///
/// Enforces `0660` socket permissions, `SO_PEERCRED` UID verification, bounded
/// 64 KiB line reads with a 30 s timeout, a 32-connection concurrency cap,
/// graceful shutdown via [`watch::Receiver<bool>`], and inode-checked unlink on drop.
pub struct DbGateServer {
    listener: Option<UnixListener>,
    socket_path: PathBuf,
    socket_id: (u64, u64),
    allowed_uid: u32,
    service: Arc<DbGateService>,
    sweep_interval: Duration,
    fatal_shutdown: Option<watch::Sender<bool>>,
}

impl fmt::Debug for DbGateServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbGateServer")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .finish()
    }
}

impl DbGateServer {
    /// Binds `socket_path` via a temporary `0660` socket and atomic rename.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_uid: u32,
        service: Arc<DbGateService>,
    ) -> Result<Self, DbGateError> {
        let socket_path = socket_path.into();
        let parent = socket_path
            .parent()
            .ok_or_else(|| DbGateError::Config("socket path has no parent directory".to_owned()))?;
        fs::create_dir_all(parent).map_err(|e| {
            DbGateError::Io(format!("create socket dir '{}': {e}", parent.display()))
        })?;

        match fs::symlink_metadata(&socket_path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                return Err(DbGateError::Io(format!(
                    "existing path '{}' is not a Unix socket",
                    socket_path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(DbGateError::Io(format!(
                    "stat socket '{}': {e}",
                    socket_path.display()
                )));
            }
        }

        let seq = SOCK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".db-gate-{}-{seq}.sock", std::process::id()));
        let _ = fs::remove_file(&tmp_path);

        let listener = UnixListener::bind(&tmp_path).map_err(|e| {
            DbGateError::Io(format!("bind temp socket '{}': {e}", tmp_path.display()))
        })?;

        let publish_res = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o660))
            .map_err(|e| DbGateError::Io(format!("chmod socket: {e}")))
            .and_then(|()| {
                fs::rename(&tmp_path, &socket_path).map_err(|e| {
                    DbGateError::Io(format!(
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
            .map_err(|e| DbGateError::Io(format!("stat bound socket: {e}")))?;

        Ok(Self {
            listener: Some(listener),
            socket_path,
            socket_id: (meta.dev(), meta.ino()),
            allowed_uid,
            service,
            sweep_interval: DEFAULT_SWEEP_INTERVAL,
            fatal_shutdown: None,
        })
    }

    /// Configures a shutdown sender notified immediately upon a fatal listener
    /// `accept()` error (before draining open connections or sweep tasks).
    #[must_use]
    pub fn with_fatal_shutdown(mut self, shutdown_tx: watch::Sender<bool>) -> Self {
        self.fatal_shutdown = Some(shutdown_tx);
        self
    }

    /// Overrides the automatic periodic sweep interval (defaults to [`DEFAULT_SWEEP_INTERVAL`]).
    #[must_use]
    pub fn with_sweep_interval(mut self, interval: Duration) -> Self {
        self.sweep_interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Returns the bound Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accepts connections until `shutdown` becomes `true`, runs periodic expired-role
    /// sweeps on `sweep_interval`, and drains in-flight RPCs on shutdown.
    pub async fn serve(mut self, mut shutdown: watch::Receiver<bool>) -> Result<(), DbGateError> {
        let listener = self
            .listener
            .take()
            .ok_or_else(|| DbGateError::Io("server listener already consumed".to_owned()))?;
        let mut tasks = JoinSet::new();
        let mut sweep_tasks = JoinSet::new();
        let mut sweep_in_flight = false;
        let mut sweep_ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + self.sweep_interval,
            self.sweep_interval,
        );
        sweep_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                Some(_) = sweep_tasks.join_next(), if sweep_in_flight => {
                    sweep_in_flight = false;
                }
                _ = sweep_ticker.tick(), if !sweep_in_flight => {
                    sweep_in_flight = true;
                    let svc = Arc::clone(&self.service);
                    let sweep_shutdown = shutdown.clone();
                    sweep_tasks.spawn(async move {
                        if let Err(err) = svc.sweep_with_cancel(None, Some(&sweep_shutdown)).await {
                            eprintln!(
                                "keywarden-db-gate: warning: periodic role sweep failed: {err}"
                            );
                        }
                    });
                }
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
                                    "keywarden-db-gate: warning: transient accept error ({e}); backing off {}ms",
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
                                if let Some(tx) = &self.fatal_shutdown {
                                    let _ = tx.send(true);
                                }
                                eprintln!("keywarden-db-gate: error: fatal accept error: {e}");
                                break Err(DbGateError::Io(format!("accept error: {e}")));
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
                while sweep_tasks.join_next().await.is_some() {}
            })
            .await;
            if !tasks.is_empty() {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }
            if !sweep_tasks.is_empty() {
                sweep_tasks.abort_all();
                while sweep_tasks.join_next().await.is_some() {}
            }
        } else {
            while tasks.join_next().await.is_some() {}
            while sweep_tasks.join_next().await.is_some() {}
        }
        result
    }
}

impl Drop for DbGateServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if (meta.dev(), meta.ino()) == self.socket_id {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
    }
}

fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> Result<(), DbGateError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| DbGateError::UnauthorizedPeer(format!("SO_PEERCRED failed: {e}")))?;
    let pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| DbGateError::UnauthorizedPeer("missing peer PID".to_owned()))?;
    if pid == 0 {
        return Err(DbGateError::UnauthorizedPeer(
            "peer PID 0 is not valid".to_owned(),
        ));
    }
    let actual_uid = cred.uid();
    if actual_uid != allowed_uid {
        return Err(DbGateError::UnauthorizedPeer(format!(
            "socket requires UID {allowed_uid}, got UID {actual_uid}"
        )));
    }
    Ok(())
}

async fn handle_conn(mut stream: UnixStream, allowed_uid: u32, service: Arc<DbGateService>) {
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
        let mut line = String::new();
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
                    &err_resp("invalid_request", false, "request exceeds 64 KiB limit"),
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

async fn dispatch(line: &str, service: &DbGateService) -> DbGateResponse {
    let req: DbGateRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => return err_resp("invalid_request", false, e.to_string()),
    };

    match req {
        DbGateRequest::Healthz => match service.healthz().await {
            Ok(h) => DbGateResponse::Healthz {
                ok: true,
                status: h.status,
            },
            Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
        },
        DbGateRequest::Mint {
            pod_hash,
            tenant,
            not_after,
        } => match service.mint(&pod_hash, &tenant, not_after).await {
            Ok(mint) => DbGateResponse::Mint { ok: true, mint },
            Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
        },
        DbGateRequest::Query {
            pod_hash,
            tenant,
            not_after,
            sql,
        } => match service.query(&pod_hash, &tenant, not_after, &sql).await {
            Ok(query) => DbGateResponse::Query { ok: true, query },
            Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
        },
        DbGateRequest::Drop {
            pod_hash,
            tenant,
            max_valid_until,
        } => {
            let res = match (tenant.as_deref(), max_valid_until) {
                (Some(t), Some(max_exp)) => {
                    service
                        .drop_tenant_if_valid_until(&pod_hash, t, max_exp)
                        .await
                }
                (Some(t), None) => service.drop_tenant(&pod_hash, t).await,
                (None, _) => service.drop(&pod_hash).await,
            };
            match res {
                Ok(drop) => DbGateResponse::Drop { ok: true, drop },
                Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        DbGateRequest::Sweep { active_pod_hashes } => {
            match service.sweep(active_pod_hashes.as_ref()).await {
                Ok(sweep) => DbGateResponse::Sweep { ok: true, sweep },
                Err(e) => err_resp(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        DbGateRequest::Metrics => DbGateResponse::Metrics {
            ok: true,
            metrics: service.metrics_snapshot(),
            prometheus: service.render_prometheus_metrics(),
        },
    }
}

fn err_resp(code: &str, retryable: bool, error: impl Into<String>) -> DbGateResponse {
    DbGateResponse::Error {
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
    let mut buf = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    buf.push(b'\n');
    writer.write_all(&buf).await?;
    writer.flush().await
}
