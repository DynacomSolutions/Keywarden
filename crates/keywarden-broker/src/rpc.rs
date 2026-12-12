//! Line-delimited JSON RPC servers for the agent socket and root-only node socket.
//!
//! The agent server binds `keywarden-<pod-uid>.sock` inside the socket folder,
//! runs a warm readiness check against both the store and the signer, and only
//! then atomically renames a temporary symlink over `keywarden.sock` (ADR 0001
//! Section 10). On shutdown (`SIGTERM`), both servers stop accepting new
//! connections, drain in-flight RPCs, and exit cleanly.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keywarden_token::t3_ssh::{SignedT3SshEvidence, MAX_EVIDENCE_BYTES};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::error::BrokerError;
use crate::identity::{peer_credentials, PeerIdentity, PeerIdentityResolver};
use crate::service::{
    AwsSsoReadRequest, AwsSsoReadResponse, BrokerService, CloudwardenSecretRequest,
    CloudwardenSecretResponse, DbReadQueryRequest, DbReadQueryResponse, DbReadRequest,
    DbReadResponse, GwsTokenRequest, GwsTokenResponse, MetricsScrapeRequest, MetricsScrapeResponse,
    RevokeAccessRequest, RevokeAccessResponse, RevokeRequest, RevokeResponse, ShadowCompareRequest,
    ShadowCompareResponse, SshAccessRequest, SshAccessResponse, StatusResponse,
    SubmitAttestationResponse,
};
use crate::store::RevocationRecord;

const MAX_REQ_BYTES: u64 = 256 * 1024;
const MAX_CONNS: usize = 128;
/// Maximum concurrent agent connections per pod UID, inside the global limit.
pub const MAX_CONNS_PER_POD: usize = 8;
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// Time without a new connection before a shut down agent server drops its listener.
const SHUTDOWN_QUIET_PERIOD: Duration = Duration::from_millis(100);
/// Upper bound for the accept window after shutdown, whatever the connection rate.
const SHUTDOWN_ACCEPT_MAX: Duration = Duration::from_secs(2);
static LINK_SEQ: AtomicU64 = AtomicU64::new(1);

/// Counts active agent connections per pod UID.
#[derive(Debug, Default)]
pub struct PodConnLimiter {
    max: usize,
    active: Mutex<HashMap<String, usize>>,
}

/// Releases one per-pod connection slot on drop.
#[derive(Debug)]
pub struct PodConnGuard {
    limiter: Arc<PodConnLimiter>,
    pod_uid: String,
}

impl PodConnLimiter {
    /// Creates a limiter that allows `max` concurrent connections per pod UID.
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            active: Mutex::new(HashMap::new()),
        })
    }

    /// Takes one slot for `pod_uid`, or returns `None` when the pod is at its cap.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, pod_uid: &str) -> Option<PodConnGuard> {
        let mut map = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(pod_uid.to_owned()).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(PodConnGuard {
            limiter: Arc::clone(self),
            pod_uid: pod_uid.to_owned(),
        })
    }

    /// Returns the number of active connections of `pod_uid`.
    #[must_use]
    pub fn active(&self, pod_uid: &str) -> usize {
        let map = self.active.lock().unwrap_or_else(|e| e.into_inner());
        map.get(pod_uid).copied().unwrap_or(0)
    }
}

impl Drop for PodConnGuard {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&self.pod_uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.pod_uid);
            }
        }
    }
}

/// Request envelope on the agent-facing Unix socket (`keywarden.sock`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequest {
    Healthz,
    Status {
        #[serde(default)]
        sa_token: Option<String>,
    },
    RequestSsh(Box<SshAccessRequest>),
    RequestMetricsScrape(MetricsScrapeRequest),
    RequestDbRead(DbReadRequest),
    QueryDbRead(DbReadQueryRequest),
    RequestCloudwardenSecret(Box<CloudwardenSecretRequest>),
    RequestGwsToken(GwsTokenRequest),
    RequestAwsSsoRead(AwsSsoReadRequest),
    Revoke(RevokeRequest),
    RevokeAccess(RevokeAccessRequest),
    ShadowCompare(Box<ShadowCompareRequest>),
}

/// Response envelope on the agent-facing Unix socket (`keywarden.sock`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentResponse {
    Healthz {
        ok: bool,
        status: String,
        pod_uid: String,
    },
    Status {
        ok: bool,
        status: StatusResponse,
    },
    RequestSsh {
        ok: bool,
        ssh: SshAccessResponse,
    },
    RequestMetricsScrape {
        ok: bool,
        metrics_scrape: MetricsScrapeResponse,
    },
    RequestDbRead {
        ok: bool,
        db_read: DbReadResponse,
    },
    QueryDbRead {
        ok: bool,
        query: DbReadQueryResponse,
    },
    RequestCloudwardenSecret {
        ok: bool,
        cloudwarden_secret: CloudwardenSecretResponse,
    },
    RequestGwsToken {
        ok: bool,
        gws_token: GwsTokenResponse,
    },
    AwsSsoRead {
        ok: bool,
        aws_sso_read: AwsSsoReadResponse,
    },
    Revoke {
        ok: bool,
        revoke: RevokeResponse,
    },
    RevokeAccess {
        ok: bool,
        revoke_access: RevokeAccessResponse,
    },
    ShadowCompare {
        ok: bool,
        shadow: ShadowCompareResponse,
    },
    Error {
        ok: bool,
        code: String,
        retryable: bool,
        error: String,
    },
}

/// Request envelope on the root-only node Unix socket (`keywarden-node.sock`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NodeRequest {
    SubmitAttestation {
        /// The node binary sends this field as `attestation`.
        #[serde(alias = "attestation")]
        token: String,
    },
    ListRevocations {
        #[serde(default)]
        after_id: i64,
        #[serde(default)]
        node: Option<String>,
    },
}

/// Response envelope on the root-only node Unix socket (`keywarden-node.sock`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NodeResponse {
    SubmitAttestation {
        ok: bool,
        attestation: SubmitAttestationResponse,
    },
    ListRevocations {
        ok: bool,
        revocations: Vec<RevocationRecord>,
    },
    Error {
        ok: bool,
        code: String,
        retryable: bool,
        error: String,
    },
}

/// Request on the private T3 SSH cancellation socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum CancellationRequest {
    CancelT3Ssh { evidence: SignedT3SshEvidence },
}

/// Response on the private T3 SSH cancellation socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CancellationResponse {
    Cancelled {
        ok: bool,
        cancelled: bool,
    },
    Error {
        ok: bool,
        code: String,
        retryable: bool,
        error: String,
    },
}

/// Configuration for [`AgentServer`].
#[derive(Debug, Clone)]
pub struct AgentServerConfig {
    /// Directory holding `keywarden-<pod-uid>.sock` and the `keywarden.sock` symlink.
    pub socket_dir: PathBuf,
    /// Stable symlink filename inside `socket_dir` (default `keywarden.sock`).
    pub stable_link_name: String,
    /// Unique pod UID of this broker instance (`keywarden-<pod-uid>.sock`).
    pub broker_pod_uid: String,
}

impl AgentServerConfig {
    /// Creates an agent server configuration with the standard `keywarden.sock` symlink.
    #[must_use]
    pub fn new(socket_dir: impl Into<PathBuf>, broker_pod_uid: impl Into<String>) -> Self {
        Self {
            socket_dir: socket_dir.into(),
            stable_link_name: "keywarden.sock".to_owned(),
            broker_pod_uid: broker_pod_uid.into(),
        }
    }
}

/// Agent-facing Unix domain socket server with zero-downtime symlink handover.
pub struct AgentServer {
    listener: UnixListener,
    pod_socket_path: PathBuf,
    stable_link_path: PathBuf,
    service: Arc<BrokerService>,
    resolver: Arc<dyn PeerIdentityResolver>,
    ready: Arc<AtomicBool>,
}

impl std::fmt::Debug for AgentServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentServer")
            .field("pod_socket_path", &self.pod_socket_path)
            .field("stable_link_path", &self.stable_link_path)
            .finish()
    }
}

impl AgentServer {
    /// Binds `keywarden-<pod-uid>.sock` inside `cfg.socket_dir` without publishing
    /// the stable `keywarden.sock` symlink yet.
    pub fn bind(
        cfg: &AgentServerConfig,
        service: Arc<BrokerService>,
        resolver: Arc<dyn PeerIdentityResolver>,
        ready: Arc<AtomicBool>,
    ) -> Result<Self, BrokerError> {
        fs::create_dir_all(&cfg.socket_dir).map_err(|e| {
            BrokerError::Io(format!(
                "create socket dir '{}': {e}",
                cfg.socket_dir.display()
            ))
        })?;
        let sock_name = format!("keywarden-{}.sock", cfg.broker_pod_uid);
        let pod_socket_path = cfg.socket_dir.join(&sock_name);
        let stable_link_path = cfg.socket_dir.join(&cfg.stable_link_name);
        let _ = fs::remove_file(&pod_socket_path);
        let listener = UnixListener::bind(&pod_socket_path).map_err(|e| {
            BrokerError::Io(format!(
                "bind agent socket '{}': {e}",
                pod_socket_path.display()
            ))
        })?;
        fs::set_permissions(&pod_socket_path, fs::Permissions::from_mode(0o666))
            .map_err(|e| BrokerError::Io(format!("chmod agent socket: {e}")))?;

        Ok(Self {
            listener,
            pod_socket_path,
            stable_link_path,
            service,
            resolver,
            ready,
        })
    }

    /// Returns the per-pod socket path (`keywarden-<pod-uid>.sock`).
    #[must_use]
    pub fn pod_socket_path(&self) -> &Path {
        &self.pod_socket_path
    }

    /// Returns the stable symlink path (`keywarden.sock`).
    #[must_use]
    pub fn stable_link_path(&self) -> &Path {
        &self.stable_link_path
    }

    /// Runs a warm readiness check against both the store and the signer, and
    /// atomically publishes `keywarden.sock` -> `keywarden-<pod-uid>.sock` only
    /// when warm readiness passes.
    pub async fn publish_after_warm_readiness(&self) -> Result<(), BrokerError> {
        self.service.warm_readiness_check().await?;
        publish_symlink_atomically(&self.pod_socket_path, &self.stable_link_path)?;
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Accepts connections until `shutdown` fires, then finishes in-flight RPCs.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
        let pod_limiter = PodConnLimiter::new(MAX_CONNS_PER_POD);

        // After shutdown fires the server keeps accepting until no connection arrives for
        // `SHUTDOWN_QUIET_PERIOD`, but never longer than `SHUTDOWN_ACCEPT_MAX` in total. A
        // client can resolve the stable symlink to this socket just before the rollout
        // renames it. Its `connect(2)` then waits in the kernel accept queue. Dropping the
        // listener with that connection queued resets it. The hard cap stops a client that
        // connects without pause from holding the server in this window.
        let mut quiet_deadline: Option<tokio::time::Instant> = None;
        let mut hard_deadline = tokio::time::Instant::now();

        loop {
            tokio::select! {
                _ = shutdown.changed(), if quiet_deadline.is_none() => {
                    if *shutdown.borrow() {
                        self.ready.store(false, Ordering::Release);
                        let now = tokio::time::Instant::now();
                        hard_deadline = now + SHUTDOWN_ACCEPT_MAX;
                        quiet_deadline = Some(now + SHUTDOWN_QUIET_PERIOD);
                    }
                }
                _ = tokio::time::sleep_until(quiet_deadline.unwrap_or_else(tokio::time::Instant::now)),
                    if quiet_deadline.is_some() => {
                    break;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            if quiet_deadline.is_some() {
                                let next = tokio::time::Instant::now() + SHUTDOWN_QUIET_PERIOD;
                                quiet_deadline = Some(next.min(hard_deadline));
                            }
                            self.dispatch(stream, &sem, &pod_limiter, &mut tasks);
                        }
                        // In the shutdown window, drain in-flight RPCs instead of aborting them.
                        Err(_) if quiet_deadline.is_some() => break,
                        Err(e) => return Err(BrokerError::Io(format!("agent accept error: {e}"))),
                    }
                }
            }
        }

        // The quiet timer can win while connections wait in the accept queue (for example
        // after a long task stall). Accept what is already queued, without waiting, so
        // that dropping the listener does not reset it. The hard cap bounds this loop.
        while tokio::time::Instant::now() < hard_deadline {
            let queued = std::future::poll_fn(|cx| match self.listener.poll_accept(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match queued {
                Some(Ok((stream, _))) => self.dispatch(stream, &sem, &pod_limiter, &mut tasks),
                Some(Err(_)) | None => break,
            }
        }

        // Stop accepting new connections and drain in-flight RPCs cleanly.
        drop(self.listener);
        while tasks.join_next().await.is_some() {}
        let _ = fs::remove_file(&self.pod_socket_path);
        Ok(())
    }

    /// Starts the handler task for one accepted connection, or answers `too_many_connections`.
    fn dispatch(
        &self,
        stream: UnixStream,
        sem: &Arc<tokio::sync::Semaphore>,
        pod_limiter: &Arc<PodConnLimiter>,
        tasks: &mut JoinSet<()>,
    ) {
        let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
            // Bounded write in its own task so a slow peer cannot stall accept.
            tasks.spawn(async move {
                let mut s = stream;
                let _ = tokio::time::timeout(
                    BUSY_WRITE_TIMEOUT,
                    write_json_line(
                        &mut s,
                        &agent_err("too_many_connections", true, "connection limit reached"),
                    ),
                )
                .await;
            });
            return;
        };
        let svc = Arc::clone(&self.service);
        let resolver = Arc::clone(&self.resolver);
        let limiter = Arc::clone(pod_limiter);
        tasks.spawn(async move {
            let _permit = permit;
            handle_agent_conn(stream, svc, resolver, limiter).await;
        });
    }
}

/// Atomically updates `stable_link_path` to point to `target_socket_path` via
/// temp symlink + `rename(2)`.
pub fn publish_symlink_atomically(
    target_socket_path: &Path,
    stable_link_path: &Path,
) -> Result<(), BrokerError> {
    let dir = stable_link_path
        .parent()
        .ok_or_else(|| BrokerError::Config("stable link has no parent directory".to_owned()))?;
    let target_name = target_socket_path
        .file_name()
        .ok_or_else(|| BrokerError::Config("target socket has no filename".to_owned()))?;
    let seq = LINK_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = dir.join(format!(
        ".{}-link-{}-{seq}",
        target_name.to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_link);
    symlink(target_name, &tmp_link)
        .map_err(|e| BrokerError::Io(format!("create temp symlink: {e}")))?;
    if let Err(e) = fs::rename(&tmp_link, stable_link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(BrokerError::Io(format!("atomic symlink rename: {e}")));
    }
    Ok(())
}

/// Root-only Unix domain socket server (`keywarden-node.sock`) for `keywarden node`.
pub struct NodeServer {
    listener: UnixListener,
    socket_path: PathBuf,
    /// `(dev, ino)` of the socket file that this server created.
    socket_id: (u64, u64),
    allowed_uid: u32,
    service: Arc<BrokerService>,
    cancellation_only: bool,
}

impl std::fmt::Debug for NodeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeServer")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .finish()
    }
}

impl NodeServer {
    /// Binds `socket_path` with `0600` permissions and enforces `SO_PEERCRED` UID == `allowed_uid`.
    ///
    /// Production deployments pass `allowed_uid = 0` (root only).
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_uid: u32,
        service: Arc<BrokerService>,
    ) -> Result<Self, BrokerError> {
        Self::bind_private(socket_path.into(), allowed_uid, service, false)
    }

    /// Binds a separate cancellation-only socket, with mode 0660 and an exact peer UID.
    /// The caller must provision a private parent directory outside agent mounts.
    pub fn bind_t3_ssh_cancellation(
        socket_path: impl Into<PathBuf>,
        allowed_uid: u32,
        service: Arc<BrokerService>,
    ) -> Result<Self, BrokerError> {
        Self::bind_private(socket_path.into(), allowed_uid, service, true)
    }

    /// Derives the short per-pod endpoint for a stable cancellation socket path.
    pub fn t3_ssh_pod_socket_path(stable: &Path, pod_uid: &str) -> Result<PathBuf, BrokerError> {
        if pod_uid.is_empty()
            || pod_uid.len() > 40
            || !pod_uid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(BrokerError::Config(
                "invalid broker pod UID for cancellation socket".into(),
            ));
        }
        Ok(stable.with_file_name(format!("c-{pod_uid}.sock")))
    }

    /// Publishes the stable cancellation link. Call after broker warm readiness.
    pub fn publish_t3_ssh_cancellation(&self, stable: &Path) -> Result<(), BrokerError> {
        if !self.cancellation_only
            || self.socket_path.parent() != stable.parent()
            || self.socket_path == stable
        {
            return Err(BrokerError::Config(
                "invalid stable cancellation socket path".into(),
            ));
        }
        match fs::symlink_metadata(stable) {
            Ok(meta) if meta.is_symlink() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(BrokerError::Config(
                    "stable cancellation path must be a symlink".into(),
                ))
            }
        }
        publish_symlink_atomically(&self.socket_path, stable)
    }

    fn bind_private(
        socket_path: PathBuf,
        allowed_uid: u32,
        service: Arc<BrokerService>,
        cancellation_only: bool,
    ) -> Result<Self, BrokerError> {
        if let Some(parent) = socket_path.parent() {
            if cancellation_only {
                let info = fs::symlink_metadata(parent).map_err(|e| {
                    BrokerError::Io(format!("stat cancellation socket directory: {e}"))
                })?;
                if !info.is_dir()
                    || info.mode() & 0o027 != 0
                    || info.uid() != rustix::process::geteuid().as_raw()
                {
                    return Err(BrokerError::Config(
                        "cancellation socket directory must be private and owner-writable only"
                            .into(),
                    ));
                }
            } else {
                fs::create_dir_all(parent)
                    .map_err(|e| BrokerError::Io(format!("create node socket dir: {e}")))?;
            }
        }
        if cancellation_only {
            match fs::symlink_metadata(&socket_path) {
                Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&socket_path)
                    .map_err(|e| BrokerError::Io(format!("replace cancellation socket: {e}")))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(BrokerError::Config(
                        "cancellation socket path is not a socket".into(),
                    ))
                }
            }
        } else {
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            BrokerError::Io(format!("bind node socket '{}': {e}", socket_path.display()))
        })?;
        let mode = if cancellation_only { 0o660 } else { 0o600 };
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(mode))
            .map_err(|e| BrokerError::Io(format!("chmod node socket: {e}")))?;
        let meta = fs::symlink_metadata(&socket_path)
            .map_err(|e| BrokerError::Io(format!("stat node socket: {e}")))?;
        Ok(Self {
            listener,
            socket_path,
            socket_id: (meta.dev(), meta.ino()),
            allowed_uid,
            service,
            cancellation_only,
        })
    }

    /// Returns the bound node socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accepts connections until `shutdown` fires, then finishes in-flight RPCs.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                // Bounded write in its own task so a slow peer cannot stall accept.
                                tasks.spawn(async move {
                                    let mut s = stream;
                                    let _ = tokio::time::timeout(
                                        BUSY_WRITE_TIMEOUT,
                                        write_json_line(&mut s, &node_err("too_many_connections", true, "connection limit reached")),
                                    )
                                    .await;
                                });
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let allowed_uid = self.allowed_uid;
                            let cancellation_only = self.cancellation_only;
                            tasks.spawn(async move {
                                let _permit = permit;
                                if cancellation_only {
                                    handle_cancellation_conn(stream, allowed_uid, svc).await;
                                } else {
                                    handle_node_conn(stream, allowed_uid, svc).await;
                                }
                            });
                        }
                        Err(e) => return Err(BrokerError::Io(format!("node accept error: {e}"))),
                    }
                }
            }
        }

        drop(self.listener);
        while tasks.join_next().await.is_some() {}
        // During a rolling update the new pod may already have replaced this path
        // with its own socket. Remove the path only when it is still our inode.
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if (meta.dev(), meta.ino()) == self.socket_id {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
        Ok(())
    }
}

async fn handle_agent_conn(
    mut stream: UnixStream,
    service: Arc<BrokerService>,
    resolver: Arc<dyn PeerIdentityResolver>,
    limiter: Arc<PodConnLimiter>,
) {
    let peer = match resolver.resolve(&stream) {
        Ok(p) => p,
        Err(err) => {
            let _ = write_json_line(
                &mut stream,
                &agent_err(err.code(), err.is_retryable(), err.to_string()),
            )
            .await;
            return;
        }
    };
    let Some(_pod_slot) = limiter.try_acquire(&peer.pod_uid) else {
        let _ = tokio::time::timeout(
            BUSY_WRITE_TIMEOUT,
            write_json_line(
                &mut stream,
                &agent_err(
                    "too_many_connections",
                    true,
                    "per-pod connection limit reached",
                ),
            ),
        )
        .await;
        return;
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // One request per connection: the broker closes the socket after the reply, so a
    // connection (and any descriptor passed over it) is never reused.
    {
        let mut line = Zeroizing::new(String::new());
        let read_res = tokio::time::timeout(
            Duration::from_secs(15),
            (&mut reader).take(MAX_REQ_BYTES + 1).read_line(&mut line),
        )
        .await;
        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
            Ok(Ok(n)) if (n as u64) > MAX_REQ_BYTES => {
                let _ = write_json_line(
                    &mut write_half,
                    &agent_err("invalid_request", false, "request exceeds maximum size"),
                )
                .await;
            }
            Ok(Ok(_)) => {
                let resp = dispatch_agent(line.trim(), peer.clone(), &service).await;
                let _ = write_json_line(&mut write_half, &resp).await;
            }
        }
    }
}

async fn dispatch_agent(line: &str, peer: PeerIdentity, service: &BrokerService) -> AgentResponse {
    let req: AgentRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => return agent_err("invalid_request", false, e.to_string()),
    };
    match req {
        AgentRequest::Healthz => AgentResponse::Healthz {
            ok: true,
            status: "ok".to_owned(),
            pod_uid: peer.pod_uid,
        },
        AgentRequest::Status { sa_token } => {
            match service.status(peer, sa_token.as_deref()).await {
                Ok(status) => AgentResponse::Status { ok: true, status },
                Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        AgentRequest::RequestSsh(req) => match service.request_ssh(peer, *req).await {
            Ok(ssh) => AgentResponse::RequestSsh { ok: true, ssh },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::RequestMetricsScrape(req) => {
            match service.request_metrics_scrape(peer, req).await {
                Ok(metrics_scrape) => AgentResponse::RequestMetricsScrape {
                    ok: true,
                    metrics_scrape,
                },
                Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        AgentRequest::RequestDbRead(req) => match service.request_db_read(peer, req).await {
            Ok(db_read) => AgentResponse::RequestDbRead { ok: true, db_read },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::QueryDbRead(req) => match service.query_db_read(peer, req).await {
            Ok(query) => AgentResponse::QueryDbRead { ok: true, query },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::RequestCloudwardenSecret(req) => {
            match service.request_cloudwarden_secret(peer, *req).await {
                Ok(cloudwarden_secret) => AgentResponse::RequestCloudwardenSecret {
                    ok: true,
                    cloudwarden_secret,
                },
                Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        AgentRequest::RequestGwsToken(req) => match service.request_gws_token(peer, req).await {
            Ok(gws_token) => AgentResponse::RequestGwsToken {
                ok: true,
                gws_token,
            },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::RequestAwsSsoRead(req) => match service.request_aws_sso_read(peer, req).await
        {
            Ok(aws_sso_read) => AgentResponse::AwsSsoRead {
                ok: true,
                aws_sso_read,
            },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::Revoke(req) => match service.revoke(peer, req).await {
            Ok(revoke) => AgentResponse::Revoke { ok: true, revoke },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::RevokeAccess(req) => match service.revoke_access(peer, req).await {
            Ok(revoke_access) => AgentResponse::RevokeAccess {
                ok: true,
                revoke_access,
            },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
        AgentRequest::ShadowCompare(req) => match service.shadow_compare(peer, *req).await {
            Ok(shadow) => AgentResponse::ShadowCompare { ok: true, shadow },
            Err(e) => agent_err(e.code(), e.is_retryable(), e.to_string()),
        },
    }
}

async fn handle_node_conn(mut stream: UnixStream, allowed_uid: u32, service: Arc<BrokerService>) {
    let cred = match peer_credentials(&stream) {
        Ok(c) => c,
        Err(err) => {
            let _ = write_json_line(
                &mut stream,
                &node_err(err.code(), err.is_retryable(), err.to_string()),
            )
            .await;
            return;
        }
    };
    if cred.uid != allowed_uid {
        let _ = write_json_line(
            &mut stream,
            &node_err(
                "unauthorized_peer",
                false,
                format!(
                    "node socket requires UID {allowed_uid}, got UID {}",
                    cred.uid
                ),
            ),
        )
        .await;
        return;
    }

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        let mut line = String::new();
        let read_res = tokio::time::timeout(
            Duration::from_secs(15),
            (&mut reader).take(MAX_REQ_BYTES + 1).read_line(&mut line),
        )
        .await;
        match read_res {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) if (n as u64) > MAX_REQ_BYTES => {
                let _ = write_json_line(
                    &mut write_half,
                    &node_err("invalid_request", false, "request exceeds maximum size"),
                )
                .await;
                break;
            }
            Ok(Ok(_)) => {
                let resp = dispatch_node(line.trim(), &service).await;
                if write_json_line(&mut write_half, &resp).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn handle_cancellation_conn(
    mut stream: UnixStream,
    allowed_uid: u32,
    service: Arc<BrokerService>,
) {
    let response = match peer_credentials(&stream) {
        Ok(peer) if peer.uid == allowed_uid => {
            let mut line = String::new();
            let mut reader = BufReader::new(&mut stream).take((MAX_EVIDENCE_BYTES + 128) as u64);
            match tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line)).await {
                Ok(Ok(_)) if line.ends_with('\n') => {
                    match serde_json::from_str::<CancellationRequest>(&line) {
                        Ok(CancellationRequest::CancelT3Ssh { evidence }) => {
                            service.cancel_t3_ssh(&evidence).await
                        }
                        Err(_) => Err(BrokerError::InvalidRequest(
                            "invalid T3 SSH cancellation request".into(),
                        )),
                    }
                }
                _ => Err(BrokerError::InvalidRequest(
                    "missing or oversized T3 SSH cancellation request".into(),
                )),
            }
        }
        _ => Err(BrokerError::UnauthorizedPeer(
            "T3 SSH cancellation requires the configured peer UID".into(),
        )),
    };
    let response = match response {
        Ok(()) => CancellationResponse::Cancelled {
            ok: true,
            cancelled: true,
        },
        Err(e) => CancellationResponse::Error {
            ok: false,
            code: e.code().to_owned(),
            retryable: e.is_retryable(),
            error: e.to_string(),
        },
    };
    let _ = tokio::time::timeout(BUSY_WRITE_TIMEOUT, write_json_line(&mut stream, &response)).await;
}

async fn dispatch_node(line: &str, service: &BrokerService) -> NodeResponse {
    let req: NodeRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => return node_err("invalid_request", false, e.to_string()),
    };
    match req {
        NodeRequest::SubmitAttestation { token } => {
            match service.submit_attestation(&token).await {
                Ok(attestation) => NodeResponse::SubmitAttestation {
                    ok: true,
                    attestation,
                },
                Err(e) => node_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        NodeRequest::ListRevocations { after_id, node } => {
            match service.list_revocations(after_id, node.as_deref()).await {
                Ok(revocations) => NodeResponse::ListRevocations {
                    ok: true,
                    revocations,
                },
                Err(e) => node_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
    }
}

fn agent_err(code: &str, retryable: bool, error: impl Into<String>) -> AgentResponse {
    AgentResponse::Error {
        ok: false,
        code: code.to_owned(),
        retryable,
        error: error.into(),
    }
}

fn node_err(code: &str, retryable: bool, error: impl Into<String>) -> NodeResponse {
    NodeResponse::Error {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_pod_cap_is_enforced_per_uid_and_released_on_drop() {
        let limiter = PodConnLimiter::new(MAX_CONNS_PER_POD);
        let guards: Vec<_> = (0..MAX_CONNS_PER_POD)
            .map(|_| limiter.try_acquire("pod-a").expect("within cap"))
            .collect();
        assert_eq!(limiter.active("pod-a"), MAX_CONNS_PER_POD);
        assert!(limiter.try_acquire("pod-a").is_none(), "cap reached");
        // Another pod keeps its own budget.
        let other = limiter.try_acquire("pod-b").expect("other pod unaffected");
        assert_eq!(limiter.active("pod-b"), 1);
        drop(other);
        assert_eq!(limiter.active("pod-b"), 0);
        drop(guards);
        assert_eq!(limiter.active("pod-a"), 0);
        assert!(limiter.try_acquire("pod-a").is_some(), "slot released");
    }

    #[test]
    fn global_limit_holds_more_than_one_pod_cap() {
        const { assert!(MAX_CONNS_PER_POD < MAX_CONNS) };
    }
}
