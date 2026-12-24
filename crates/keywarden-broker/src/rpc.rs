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

use keywarden_token::accept::{
    classify_unix_accept_error, AcceptBackoff, AcceptErrorClass, FATAL_DRAIN_GRACE,
};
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
    NodeGrantExpiry, OwnerRevokeRequest, OwnerRevokeResponse, RevokeAccessRequest,
    RevokeAccessResponse, RevokeRequest, RevokeResponse, ShadowCompareRequest,
    ShadowCompareResponse, SshAccessRequest, SshAccessResponse, StatusResponse,
    SubmitAttestationResponse,
};
use crate::store::RevocationRecord;

const MAX_REQ_BYTES: u64 = 256 * 1024;
/// Maximum response line size accepted by the broker self-canary probe.
const MAX_CANARY_RESPONSE_BYTES: u64 = 64 * 1024;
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
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        max_bytes: Option<usize>,
        #[serde(default)]
        spool_cursor: Option<String>,
    },
    OwnerRevoke(OwnerRevokeRequest),
    /// Lists active SSH grant expiry renewals for `node` so the node daemon can extend
    /// live session expiry records without forcing a new SSH login (F-07 Option a).
    ListGrantExpiries {
        node: String,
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
        #[serde(default)]
        has_more: bool,
        #[serde(default)]
        next_cursor: i64,
        #[serde(default)]
        incomplete: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_spool_cursor: Option<String>,
    },
    OwnerRevoke {
        ok: bool,
        owner_revoke: OwnerRevokeResponse,
    },
    GrantExpiries {
        ok: bool,
        expiries: Vec<NodeGrantExpiry>,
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
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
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
            fatal_shutdown: None,
            fatal_drain_grace: FATAL_DRAIN_GRACE,
        })
    }

    /// Configures a shared shutdown sender and fatal-shutdown flag notified
    /// immediately upon a fatal listener `accept()` error (before draining open
    /// connections) so sibling listeners also apply a bounded drain grace.
    #[must_use]
    pub fn with_fatal_shutdown(
        mut self,
        shutdown_tx: watch::Sender<bool>,
        fatal_flag: Arc<AtomicBool>,
    ) -> Self {
        self.fatal_shutdown = Some((shutdown_tx, fatal_flag));
        self
    }

    /// Overrides the bounded drain grace period used after a fatal `accept()` error.
    #[must_use]
    pub fn with_fatal_drain_grace(mut self, grace: Duration) -> Self {
        self.fatal_drain_grace = grace;
        self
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

    /// Warms the store and signer, publishes the agent endpoint, and marks the broker ready.
    pub async fn publish_after_warm_readiness(&self) -> Result<(), BrokerError> {
        self.publish_endpoints_after_warm_readiness(None).await
    }

    /// Publishes both stable endpoints before marking the broker ready.
    pub async fn publish_endpoints_after_warm_readiness(
        &self,
        cancellation: Option<(&Path, &NodeServer)>,
    ) -> Result<(), BrokerError> {
        self.publish_endpoints(cancellation, |link| link.publish())
            .await
    }

    /// Starts both endpoints, or drains the candidate listeners before returning a startup error.
    pub async fn publish_or_drain(
        self,
        cancellation: Option<(PathBuf, NodeServer)>,
    ) -> Result<(Self, Option<NodeServer>), BrokerError> {
        self.publish_or_drain_with(cancellation, |link| link.publish())
            .await
    }

    async fn publish_or_drain_with(
        self,
        cancellation: Option<(PathBuf, NodeServer)>,
        publish: impl FnMut(&StagedLink<'_>) -> Result<(), BrokerError>,
    ) -> Result<(Self, Option<NodeServer>), BrokerError> {
        let endpoints = cancellation
            .as_ref()
            .map(|(stable, server)| (stable.as_path(), server));
        let result = self.publish_endpoints(endpoints, publish).await;
        let cancellation = cancellation.map(|(_, server)| server);
        if let Err(error) = result {
            let (_shutdown, rx) = watch::channel(true);
            let drain_cancel = async {
                if let Some(server) = cancellation {
                    let _ = server.serve(rx.clone()).await;
                }
            };
            let _ = tokio::join!(self.serve(rx.clone()), drain_cancel);
            return Err(error);
        }
        Ok((self, cancellation))
    }

    async fn publish_endpoints(
        &self,
        cancellation: Option<(&Path, &NodeServer)>,
        mut publish: impl FnMut(&StagedLink<'_>) -> Result<(), BrokerError>,
    ) -> Result<(), BrokerError> {
        self.service.warm_readiness_check().await?;
        if let Some((stable, server)) = cancellation {
            server.validate_cancellation_link(stable)?;
            publish_paired_links(
                (&self.pod_socket_path, &self.stable_link_path),
                (server.socket_path(), stable),
                publish,
            )?;
        } else {
            let _publication_lock = lock_endpoint_directory(&self.stable_link_path)?;
            let link =
                StagedLink::new(socket_name(&self.pod_socket_path)?, &self.stable_link_path)?;
            publish(&link)?;
        }
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Accepts connections until shutdown, then drains queued and in-flight RPCs.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
        let pod_limiter = PodConnLimiter::new(MAX_CONNS_PER_POD);
        let ready_for_shutdown = Arc::clone(&self.ready);
        let ready_for_fatal = Arc::clone(&self.ready);
        let fatal_flag = self
            .fatal_shutdown
            .as_ref()
            .map(|(_, flag)| Arc::clone(flag));
        let fatal_shutdown = self.fatal_shutdown;
        let result = serve_connections(
            self.listener,
            shutdown,
            true,
            "agent",
            fatal_flag,
            self.fatal_drain_grace,
            || ready_for_shutdown.store(false, Ordering::Release),
            move || {
                if let Some((tx, flag)) = fatal_shutdown {
                    flag.store(true, Ordering::Release);
                    ready_for_fatal.store(false, Ordering::Release);
                    let _ = tx.send(true);
                } else {
                    ready_for_fatal.store(false, Ordering::Release);
                }
            },
            |stream, tasks| {
                Self::dispatch(
                    stream,
                    &sem,
                    &pod_limiter,
                    tasks,
                    &self.service,
                    &self.resolver,
                );
            },
        )
        .await;
        let _ = fs::remove_file(&self.pod_socket_path);
        result
    }

    /// Starts the handler task for one accepted connection, or answers `too_many_connections`.
    fn dispatch(
        stream: UnixStream,
        sem: &Arc<tokio::sync::Semaphore>,
        pod_limiter: &Arc<PodConnLimiter>,
        tasks: &mut JoinSet<()>,
        service: &Arc<BrokerService>,
        resolver: &Arc<dyn PeerIdentityResolver>,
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
        let svc = Arc::clone(service);
        let resolver = Arc::clone(resolver);
        let limiter = Arc::clone(pod_limiter);
        tasks.spawn(async move {
            let _permit = permit;
            handle_agent_conn(stream, svc, resolver, limiter).await;
        });
    }
}

async fn send_canary_request(socket_path: &Path, payload: &[u8]) -> Option<AgentResponse> {
    let stream = UnixStream::connect(socket_path).await.ok()?;
    let (read_half, mut write_half) = stream.into_split();
    write_half.write_all(payload).await.ok()?;
    write_half.flush().await.ok()?;
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = (&mut reader)
        .take(MAX_CANARY_RESPONSE_BYTES + 1)
        .read_line(&mut line)
        .await
        .ok()?;
    if n == 0 || (n as u64) > MAX_CANARY_RESPONSE_BYTES {
        return None;
    }
    serde_json::from_str::<AgentResponse>(line.trim()).ok()
}

/// Probes the broker's real agent Unix socket with `{"op":"status"}\n`.
///
/// Verifies the broker accept loop, PostgreSQL `ping`, and signer `healthz`.
/// Does not cover TokenReview or Kubernetes pod lineage.
///
/// Returns `true` only if the broker responds within `timeout` with a bounded JSON
/// line that parses as `AgentResponse::Status { ok: true, .. }`.
pub async fn probe_agent_status_canary(socket_path: &Path, timeout: Duration) -> bool {
    tokio::time::timeout(
        timeout,
        send_canary_request(socket_path, b"{\"op\":\"status\"}\n"),
    )
    .await
    .ok()
    .flatten()
    .is_some_and(|resp| matches!(resp, AgentResponse::Status { ok: true, .. }))
}

/// Probes both this broker's own socket (`pod_socket_path`) and the shared stable
/// symlink (`stable_link_path`) under a single shared `timeout`.
///
/// Checks `{"op":"status"}\n` on `pod_socket_path` (strictly
/// `AgentResponse::Status { ok: true, .. }`) and `{"op":"healthz"}\n` on
/// `stable_link_path` (strictly `AgentResponse::Healthz { ok: true, .. }`).
///
/// This verifies the stable socket link, broker accept loop, PostgreSQL `ping`,
/// and signer `healthz`. It does not cover TokenReview or Kubernetes pod lineage.
pub async fn probe_agent_canary(
    pod_socket_path: &Path,
    stable_link_path: &Path,
    timeout: Duration,
) -> bool {
    let probe = async {
        let status_ok = send_canary_request(pod_socket_path, b"{\"op\":\"status\"}\n")
            .await
            .is_some_and(|resp| matches!(resp, AgentResponse::Status { ok: true, .. }));
        if !status_ok {
            return false;
        }
        send_canary_request(stable_link_path, b"{\"op\":\"healthz\"}\n")
            .await
            .is_some_and(|resp| matches!(resp, AgentResponse::Healthz { ok: true, .. }))
    };
    tokio::time::timeout(timeout, probe).await.unwrap_or(false)
}

/// Atomically updates `stable_link_path` to point to `target_socket_path` via
/// temp symlink + `rename(2)`.
pub fn publish_symlink_atomically(
    target_socket_path: &Path,
    stable_link_path: &Path,
) -> Result<(), BrokerError> {
    StagedLink::new(socket_name(target_socket_path)?, stable_link_path)?.publish()
}

fn socket_name(path: &Path) -> Result<&Path, BrokerError> {
    path.file_name()
        .map(Path::new)
        .ok_or_else(|| BrokerError::Config("target socket has no filename".into()))
}

struct StagedLink<'a> {
    path: PathBuf,
    destination: &'a Path,
}

impl<'a> StagedLink<'a> {
    fn new(target: &Path, destination: &'a Path) -> Result<Self, BrokerError> {
        let dir = destination
            .parent()
            .ok_or_else(|| BrokerError::Config("stable link has no parent directory".into()))?;
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        loop {
            let seq = LINK_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".{name}-link-{}-{seq}", std::process::id()));
            match symlink(target, &path) {
                Ok(()) => return Ok(Self { path, destination }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(BrokerError::Io(format!("create temp symlink: {e}"))),
            }
        }
    }

    fn publish(&self) -> Result<(), BrokerError> {
        fs::rename(&self.path, self.destination)
            .map_err(|e| BrokerError::Io(format!("publish '{}': {e}", self.destination.display())))
    }
}

impl Drop for StagedLink<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn lock_endpoint_directory(stable: &Path) -> Result<std::os::fd::OwnedFd, BrokerError> {
    use rustix::fs::{flock, open, FlockOperation, Mode, OFlags};

    let directory = stable
        .parent()
        .ok_or_else(|| BrokerError::Config("stable agent link has no parent".into()))?;
    // The agent directory can be mounted read-only into workers. Use a broker-owned
    // file so workers cannot acquire the same lock through their directory handles.
    let lock = open(
        directory.join(".keywarden-publish.lock"),
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| BrokerError::Io(format!("open endpoint publication lock: {e}")))?;
    flock(&lock, FlockOperation::LockExclusive)
        .map_err(|e| BrokerError::Io(format!("lock endpoint publication: {e}")))?;
    Ok(lock)
}

fn publish_paired_links(
    agent: (&Path, &Path),
    cancellation: (&Path, &Path),
    mut publish: impl FnMut(&StagedLink<'_>) -> Result<(), BrokerError>,
) -> Result<(), BrokerError> {
    let _publication_lock = lock_endpoint_directory(agent.1)?;

    let rollback = match fs::read_link(agent.1) {
        Ok(previous) => Some(StagedLink::new(&previous, agent.1)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(BrokerError::Io(format!(
                "read previous agent endpoint: {e}"
            )))
        }
    };
    let next_agent = StagedLink::new(socket_name(agent.0)?, agent.1)?;
    let next_cancel = StagedLink::new(socket_name(cancellation.0)?, cancellation.1)?;

    publish(&next_agent)?;
    if let Err(failure) = publish(&next_cancel) {
        let restored = match rollback {
            Some(previous) => previous.publish(),
            None => fs::remove_file(agent.1)
                .map_err(|e| BrokerError::Io(format!("remove new agent endpoint: {e}"))),
        };
        return match restored {
            Ok(()) => Err(failure),
            Err(rollback) => Err(BrokerError::Io(format!(
                "{failure}. Agent endpoint rollback failed: {rollback}"
            ))),
        };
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
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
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

    fn validate_cancellation_link(&self, stable: &Path) -> Result<(), BrokerError> {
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
        Ok(())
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
            fatal_shutdown: None,
            fatal_drain_grace: FATAL_DRAIN_GRACE,
        })
    }

    /// Configures a shared shutdown sender, readiness flag, and fatal-shutdown
    /// flag updated immediately upon a fatal listener `accept()` error (before
    /// draining open connections) so sibling listeners also apply a bounded drain.
    #[must_use]
    pub fn with_fatal_shutdown(
        mut self,
        shutdown_tx: watch::Sender<bool>,
        ready: Arc<AtomicBool>,
        fatal_flag: Arc<AtomicBool>,
    ) -> Self {
        self.fatal_shutdown = Some((shutdown_tx, ready, fatal_flag));
        self
    }

    /// Overrides the bounded drain grace period used after a fatal `accept()` error.
    #[must_use]
    pub fn with_fatal_drain_grace(mut self, grace: Duration) -> Self {
        self.fatal_drain_grace = grace;
        self
    }

    /// Returns the bound node socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Serves RPCs through shutdown. The cancellation endpoint also drains its accept queue.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
        let fatal_flag = self
            .fatal_shutdown
            .as_ref()
            .map(|(_, _, flag)| Arc::clone(flag));
        let fatal_shutdown = self.fatal_shutdown;
        let result = serve_connections(
            self.listener,
            shutdown,
            self.cancellation_only,
            if self.cancellation_only {
                "cancellation"
            } else {
                "node"
            },
            fatal_flag,
            self.fatal_drain_grace,
            || {},
            move || {
                if let Some((tx, ready, flag)) = fatal_shutdown {
                    flag.store(true, Ordering::Release);
                    ready.store(false, Ordering::Release);
                    let _ = tx.send(true);
                }
            },
            |stream, tasks| {
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tasks.spawn(async move {
                        let mut stream = stream;
                        let _ = tokio::time::timeout(
                            BUSY_WRITE_TIMEOUT,
                            write_json_line(
                                &mut stream,
                                &node_err("too_many_connections", true, "connection limit reached"),
                            ),
                        )
                        .await;
                    });
                    return;
                };
                let service = Arc::clone(&self.service);
                let allowed_uid = self.allowed_uid;
                let cancellation_only = self.cancellation_only;
                tasks.spawn(async move {
                    let _permit = permit;
                    if cancellation_only {
                        handle_cancellation_conn(stream, allowed_uid, service).await;
                    } else {
                        handle_node_conn(stream, allowed_uid, service).await;
                    }
                });
            },
        )
        .await;

        // A rolling update can replace the node path with another server's socket.
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if (meta.dev(), meta.ino()) == self.socket_id {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
        result
    }
}

async fn drain_tasks_bounded(tasks: &mut JoinSet<()>, grace: Option<Duration>) {
    match grace {
        None => while tasks.join_next().await.is_some() {},
        Some(deadline) => {
            let _ = tokio::time::timeout(deadline, async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
            if !tasks.is_empty() {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }
        }
    }
}

async fn run_accept_loop<S, F, Fut>(
    mut accept: F,
    shutdown: &mut watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
    backoff: &mut AcceptBackoff,
    name: &str,
    on_fatal: impl FnOnce(),
    mut dispatch: impl FnMut(S, &mut JoinSet<()>),
) -> Result<(), BrokerError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<S>>,
{
    let mut on_fatal = Some(on_fatal);
    loop {
        if *shutdown.borrow_and_update() {
            return Ok(());
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = accept() => match accepted {
                Ok(stream) => {
                    backoff.reset();
                    dispatch(stream, tasks);
                }
                Err(e) => match classify_unix_accept_error(&e) {
                    AcceptErrorClass::Transient => {
                        let delay = backoff.next_delay();
                        eprintln!(
                            "keywarden-broker: warning: {name} transient accept error ({e}); backing off {}ms",
                            delay.as_millis()
                        );
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return Ok(());
                                }
                            }
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                    AcceptErrorClass::Fatal => {
                        eprintln!("keywarden-broker: error: {name} fatal accept error: {e}");
                        if let Some(notify) = on_fatal.take() {
                            notify();
                        }
                        return Err(BrokerError::Io(format!("{name} accept error: {e}")));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_connections(
    listener: UnixListener,
    mut shutdown: watch::Receiver<bool>,
    drain_queue: bool,
    name: &str,
    fatal_flag: Option<Arc<AtomicBool>>,
    fatal_drain_grace: Duration,
    on_shutdown: impl FnOnce(),
    on_fatal: impl FnOnce(),
    mut dispatch: impl FnMut(UnixStream, &mut JoinSet<()>),
) -> Result<(), BrokerError> {
    let mut tasks = JoinSet::new();
    let mut backoff = AcceptBackoff::new();
    let result = run_accept_loop(
        || async { listener.accept().await.map(|(stream, _)| stream) },
        &mut shutdown,
        &mut tasks,
        &mut backoff,
        name,
        on_fatal,
        &mut dispatch,
    )
    .await;
    on_shutdown();
    let is_fatal_shutdown = result.is_err()
        || fatal_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
    if drain_queue && !is_fatal_shutdown {
        // A client can resolve the old stable link just before handover. Let that
        // connection reach accept, with a quiet period and a hard shutdown cap.
        let hard_deadline = tokio::time::Instant::now() + SHUTDOWN_ACCEPT_MAX;
        let mut quiet_deadline = tokio::time::Instant::now() + SHUTDOWN_QUIET_PERIOD;
        backoff.reset();
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(quiet_deadline) => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        backoff.reset();
                        dispatch(stream, &mut tasks);
                        quiet_deadline = (tokio::time::Instant::now() + SHUTDOWN_QUIET_PERIOD)
                            .min(hard_deadline);
                    }
                    Err(e) => match classify_unix_accept_error(&e) {
                        AcceptErrorClass::Transient => {
                            let delay = backoff.next_delay();
                            let wake = (tokio::time::Instant::now() + delay).min(quiet_deadline);
                            tokio::time::sleep_until(wake).await;
                        }
                        AcceptErrorClass::Fatal => break,
                    }
                }
            }
        }
        // The quiet timer can win while connections wait in the accept queue.
        backoff.reset();
        while tokio::time::Instant::now() < hard_deadline {
            let queued = std::future::poll_fn(|cx| match listener.poll_accept(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                std::task::Poll::Pending => std::task::Poll::Ready(None),
            })
            .await;
            match queued {
                Some(Ok((stream, _))) => {
                    backoff.reset();
                    dispatch(stream, &mut tasks);
                }
                Some(Err(e)) => match classify_unix_accept_error(&e) {
                    AcceptErrorClass::Transient => {
                        let delay = backoff.next_delay();
                        let wake = (tokio::time::Instant::now() + delay).min(hard_deadline);
                        tokio::time::sleep_until(wake).await;
                    }
                    AcceptErrorClass::Fatal => break,
                },
                None => break,
            }
        }
    }

    drop(listener);
    let drain_deadline = if is_fatal_shutdown {
        Some(fatal_drain_grace)
    } else {
        None
    };
    drain_tasks_bounded(&mut tasks, drain_deadline).await;
    result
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
        NodeRequest::ListRevocations {
            after_id,
            node,
            limit,
            max_bytes,
            spool_cursor,
        } => {
            match service
                .list_revocations_page_with_spool(
                    after_id,
                    node.as_deref(),
                    limit,
                    max_bytes,
                    spool_cursor.as_deref(),
                )
                .await
            {
                Ok(page) => NodeResponse::ListRevocations {
                    ok: true,
                    revocations: page.revocations,
                    has_more: page.has_more,
                    next_cursor: page.next_cursor,
                    incomplete: page.incomplete,
                    next_spool_cursor: page.next_spool_cursor,
                },
                Err(e) => node_err(e.code(), e.is_retryable(), e.to_string()),
            }
        }
        NodeRequest::OwnerRevoke(req) => match service.owner_revoke(req).await {
            Ok(owner_revoke) => NodeResponse::OwnerRevoke {
                ok: true,
                owner_revoke,
            },
            Err(e) => node_err(e.code(), e.is_retryable(), e.to_string()),
        },
        NodeRequest::ListGrantExpiries { node } => match service.list_grant_expiries(&node).await {
            Ok(expiries) => NodeResponse::GrantExpiries { ok: true, expiries },
            Err(e) => node_err(e.code(), e.is_retryable(), e.to_string()),
        },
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
    use std::io::{BufRead, Write};
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};

    #[tokio::test]
    async fn startup_rename_failures_drain_candidates_and_keep_previous_endpoints() {
        use crate::{
            BrokerConfig, InMemoryStore, RevokeSpool, SignerClient, StaticPeerIdentityResolver,
        };
        use keywarden_signer::{HealthzResponse, NodeKeyRing, RpcResponse};
        use keywarden_token::TrustedKeyRing;

        for fail_cancellation in [false, true] {
            let agent_dir = tempfile::TempDir::new().unwrap();
            let private_dir = tempfile::TempDir::new().unwrap();
            fs::set_permissions(private_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let uid = rustix::process::geteuid().as_raw();
            let signer_path = private_dir.path().join("signer.sock");
            let signer = UnixListener::bind(&signer_path).unwrap();
            let signer_task = tokio::spawn(async move {
                let (mut stream, _) = signer.accept().await.unwrap();
                let mut line = String::new();
                BufReader::new(&mut stream)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                assert!(matches!(
                    serde_json::from_str(&line).unwrap(),
                    keywarden_signer::RpcRequest::Healthz
                ));
                let response = RpcResponse::Healthz {
                    ok: true,
                    healthz: HealthzResponse {
                        status: "ok".into(),
                        ca_fingerprint: "fixture".into(),
                    },
                };
                write_json_line(&mut stream, &response).await.unwrap();
            });
            let service = Arc::new(
                BrokerService::new(
                    BrokerConfig::new("fixture", TrustedKeyRing::new(), NodeKeyRing::new()),
                    Arc::new(InMemoryStore::new()),
                    SignerClient::new(signer_path, uid),
                    RevokeSpool::open(private_dir.path().join("spool")).unwrap(),
                )
                .unwrap(),
            );
            let ready = Arc::new(AtomicBool::new(false));
            let agent = AgentServer::bind(
                &AgentServerConfig::new(agent_dir.path(), "candidate"),
                service.clone(),
                StaticPeerIdentityResolver::new("fixture-pod").into_arc(),
                ready.clone(),
            )
            .unwrap();
            let stable_agent = agent.stable_link_path().to_path_buf();
            let next_agent = agent.pod_socket_path().to_path_buf();
            let stable_cancel = private_dir.path().join("cancel.sock");
            let next_cancel = private_dir.path().join("c-candidate.sock");
            let cancel = NodeServer::bind_t3_ssh_cancellation(&next_cancel, uid, service).unwrap();
            let old_agent = agent_dir.path().join("old.sock");
            let old_cancel = private_dir.path().join("old.sock");
            let old_agent_listener = StdUnixListener::bind(&old_agent).unwrap();
            let old_cancel_listener = StdUnixListener::bind(&old_cancel).unwrap();
            publish_symlink_atomically(&old_agent, &stable_agent).unwrap();
            publish_symlink_atomically(&old_cancel, &stable_cancel).unwrap();

            let queue = |path: &Path, request: &[u8]| {
                let mut client = StdUnixStream::connect(path).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                client.write_all(request).unwrap();
                client.shutdown(std::net::Shutdown::Write).unwrap();
                std::io::BufReader::new(client)
            };
            let mut agent_client = None;
            let mut cancel_client = queue(&next_cancel, b"{}\n");
            let result = agent
                .publish_or_drain_with(Some((stable_cancel.clone(), cancel)), |link| {
                    assert!(!ready.load(Ordering::Acquire));
                    if fail_cancellation && link.destination == stable_agent {
                        return link.publish();
                    }
                    // Queue on the stable link after the first rename. On an agent
                    // rename failure, clients can only have reached the per-pod path.
                    let path = if fail_cancellation {
                        &stable_agent
                    } else {
                        &next_agent
                    };
                    agent_client = Some(queue(path, b"{\"op\":\"healthz\"}\n"));
                    fs::remove_file(&link.path).unwrap();
                    link.publish()
                })
                .await;
            signer_task.await.unwrap();
            let failed_path = if fail_cancellation {
                &stable_cancel
            } else {
                &stable_agent
            };
            assert!(result
                .unwrap_err()
                .to_string()
                .contains(&format!("publish '{}'", failed_path.display())));
            assert!(!ready.load(Ordering::Acquire));

            let mut line = String::new();
            agent_client.unwrap().read_line(&mut line).unwrap();
            assert!(matches!(serde_json::from_str(&line).unwrap(),
                AgentResponse::Healthz { ok: true, pod_uid, .. } if pod_uid == "fixture-pod"));
            line.clear();
            cancel_client.read_line(&mut line).unwrap();
            assert!(matches!(serde_json::from_str(&line).unwrap(),
                CancellationResponse::Error { ok: false, code, .. } if code == "invalid_request"));
            assert!(!next_agent.exists());
            assert!(!next_cancel.exists());

            for (stable, old, listener) in [
                (stable_agent, old_agent, old_agent_listener),
                (stable_cancel, old_cancel, old_cancel_listener),
            ] {
                assert_eq!(
                    fs::read_link(&stable).unwrap(),
                    Path::new(old.file_name().unwrap())
                );
                let _client = StdUnixStream::connect(&stable).unwrap();
                listener.set_nonblocking(true).unwrap();
                listener.accept().unwrap();
            }
        }
    }

    #[test]
    fn cancellation_rename_failure_restores_previous_agent_endpoint() {
        let work = tempfile::TempDir::new().unwrap();
        let old_agent = work.path().join("old.sock");
        let listener = std::os::unix::net::UnixListener::bind(&old_agent).unwrap();
        let stable_agent = work.path().join("agent.sock");
        publish_symlink_atomically(&old_agent, &stable_agent).unwrap();
        let next_agent = work.path().join("next.sock");
        let next_cancel = work.path().join("next-cancel.sock");
        let blocked_cancel = work.path().join("cancel.sock");
        fs::create_dir(&blocked_cancel).unwrap();

        let error = publish_paired_links(
            (&next_agent, &stable_agent),
            (&next_cancel, &blocked_cancel),
            |link| link.publish(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("publish"));
        assert!(!error.to_string().contains("rollback failed"));
        assert_eq!(fs::read_link(&stable_agent).unwrap(), Path::new("old.sock"));
        assert!(blocked_cancel.is_dir());
        let client = std::os::unix::net::UnixStream::connect(&stable_agent).unwrap();
        let _accepted = listener.accept().unwrap();
        drop(client);

        fs::remove_file(&stable_agent).unwrap();
        assert!(publish_paired_links(
            (&next_agent, &stable_agent),
            (&next_cancel, &blocked_cancel),
            |link| link.publish(),
        )
        .is_err());
        assert!(
            !stable_agent.exists(),
            "failed first startup must remove the published link"
        );
    }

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

    #[tokio::test]
    async fn accept_loop_retries_transient_errors_resets_backoff_and_shuts_down_on_fatal() {
        use std::collections::VecDeque;
        use std::io::{self, ErrorKind};

        // Sequence: EMFILE (10ms) -> ECONNABORTED (50ms) -> EMFILE (200ms) -> Ok(1) (resets to 10ms)
        // -> EMFILE (10ms) -> Ok(2) (resets to 10ms) -> EBADF (fatal).
        let mut events: VecDeque<io::Result<u32>> = VecDeque::from([
            Err(io::Error::from_raw_os_error(24)), // EMFILE -> sleeps 10ms
            Err(io::Error::new(ErrorKind::ConnectionAborted, "aborted")), // -> sleeps 50ms
            Err(io::Error::from_raw_os_error(24)), // EMFILE -> sleeps 200ms
            Ok(1),                                 // -> resets backoff to 10ms
            Err(io::Error::from_raw_os_error(24)), // EMFILE -> sleeps 10ms (proves reset)
            Ok(2),                                 // -> resets backoff to 10ms
            Err(io::Error::from_raw_os_error(9)),  // EBADF -> fatal
        ]);

        let (_tx, mut rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let mut backoff = AcceptBackoff::new();
        let mut dispatched = Vec::new();
        let start = tokio::time::Instant::now();
        let mut timestamps = Vec::new();

        let res = run_accept_loop(
            || {
                let next = events
                    .pop_front()
                    .expect("loop must stop on fatal error before exhausting events");
                timestamps.push(tokio::time::Instant::now().duration_since(start));
                async move { next }
            },
            &mut rx,
            &mut tasks,
            &mut backoff,
            "test-listener",
            || {},
            |conn, _| dispatched.push(conn),
        )
        .await;

        assert_eq!(
            dispatched,
            vec![1, 2],
            "transient errors must not exit loop"
        );
        assert!(
            events.is_empty(),
            "loop must consume up to and including fatal error"
        );
        // Backoff was reset by Ok(2) and must not advance on fatal EBADF.
        assert_eq!(backoff.peek(), Duration::from_millis(10));

        let deltas: Vec<Duration> = timestamps.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(deltas.len(), 6);
        assert!(
            deltas[0] >= Duration::from_millis(8),
            "first backoff ~10ms: {:?}",
            deltas[0]
        );
        assert!(
            deltas[1] >= Duration::from_millis(45),
            "second backoff ~50ms: {:?}",
            deltas[1]
        );
        assert!(
            deltas[2] >= Duration::from_millis(180),
            "third backoff ~200ms: {:?}",
            deltas[2]
        );
        assert!(
            deltas[4] >= Duration::from_millis(8) && deltas[4] < Duration::from_millis(150),
            "post-reset backoff must be ~10ms (well below 200ms cap): {:?}",
            deltas[4]
        );

        let err = res.expect_err("fatal EBADF must return Err");
        assert!(
            err.to_string().contains("test-listener accept error"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn accept_loop_cancels_backoff_promptly_on_shutdown() {
        use std::io;

        let (tx, mut rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let mut backoff =
            AcceptBackoff::with_bounds(Duration::from_secs(10), Duration::from_secs(10), 2);

        let shutdown_trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = tx.send(true);
        });

        let start = tokio::time::Instant::now();
        let res = run_accept_loop(
            || async { Err::<(), _>(io::Error::from_raw_os_error(24)) },
            &mut rx,
            &mut tasks,
            &mut backoff,
            "test-shutdown",
            || {},
            |_, _| {},
        )
        .await;
        shutdown_trigger.await.unwrap();

        assert!(
            res.is_ok(),
            "graceful shutdown during backoff must return Ok"
        );
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "shutdown must interrupt long backoff wait"
        );
    }

    #[tokio::test]
    async fn fatal_accept_error_signals_shutdown_immediately_and_bounds_open_connection_drain() {
        use std::io;
        use tokio::io::AsyncReadExt;

        // Real Unix socket pair simulating a client holding an open connection indefinitely.
        let (server_stream, _client_stream) = UnixStream::pair().expect("unix stream pair");

        let ready = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut sibling_rx = shutdown_rx.clone();
        let ready_for_fatal = Arc::clone(&ready);
        let tx_for_fatal = shutdown_tx.clone();

        // Sibling listener must wake up immediately when fatal accept fires, even while
        // the stalled client connection is still open during the bounded drain grace.
        let sibling = tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            while !*sibling_rx.borrow_and_update() {
                if sibling_rx.changed().await.is_err() {
                    break;
                }
            }
            start.elapsed()
        });

        let mut events = std::collections::VecDeque::from([
            Ok(server_stream),
            Err(io::Error::from_raw_os_error(9)), // EBADF (fatal)
        ]);
        let mut tasks = JoinSet::new();
        let mut backoff = AcceptBackoff::new();
        let fatal_grace = Duration::from_millis(80);
        let start = tokio::time::Instant::now();

        let res = run_accept_loop(
            || {
                let next = events.pop_front().expect("event available");
                async move { next }
            },
            &mut shutdown_rx,
            &mut tasks,
            &mut backoff,
            "agent-test",
            move || {
                ready_for_fatal.store(false, Ordering::Release);
                let _ = tx_for_fatal.send(true);
            },
            |mut stream, task_set| {
                // Connection task blocks reading from the real UnixStream while _client_stream stays open.
                task_set.spawn(async move {
                    let mut buf = [0u8; 16];
                    let _ = stream.read(&mut buf).await;
                });
            },
        )
        .await;

        // Fatal error must have cleared ready and signalled sibling BEFORE draining tasks.
        assert!(res.is_err(), "fatal EBADF must return Err");
        assert!(
            !ready.load(Ordering::Acquire),
            "ready must be cleared immediately on fatal accept error"
        );
        assert!(
            *shutdown_rx.borrow(),
            "shutdown must be broadcast immediately on fatal accept error"
        );
        let sibling_wake = tokio::time::timeout(Duration::from_millis(50), sibling)
            .await
            .expect("sibling must wake before drain grace elapses")
            .expect("sibling join");
        assert!(
            sibling_wake < fatal_grace,
            "sibling woke too late ({sibling_wake:?} >= {fatal_grace:?})"
        );
        assert!(
            !tasks.is_empty(),
            "stalled client task should still be open before bounded drain"
        );

        // Bounded drain aborts the stalled real-socket handler promptly instead of hanging forever.
        drain_tasks_bounded(&mut tasks, Some(fatal_grace)).await;
        let total = start.elapsed();
        assert!(
            total < Duration::from_secs(1),
            "bounded drain must exit promptly even with open client connection (took {total:?})"
        );
    }

    #[tokio::test]
    async fn sibling_listeners_bound_keepalive_drain_when_another_listener_fails_fatally() {
        use crate::{
            BrokerConfig, InMemoryStore, RevokeSpool, SignerClient, StaticPeerIdentityResolver,
        };
        use keywarden_signer::NodeKeyRing;
        use keywarden_token::TrustedKeyRing;
        use std::io;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let work = tempfile::TempDir::new().unwrap();
        let private_dir = work.path().join("private");
        fs::create_dir(&private_dir).unwrap();
        fs::set_permissions(&private_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let agent_dir = work.path().join("agent");
        fs::create_dir(&agent_dir).unwrap();

        let uid = rustix::process::geteuid().as_raw();
        let service = Arc::new(
            BrokerService::new(
                BrokerConfig::new("fixture", TrustedKeyRing::new(), NodeKeyRing::new()),
                Arc::new(InMemoryStore::new()),
                SignerClient::new(private_dir.join("signer.sock"), uid),
                RevokeSpool::open(private_dir.join("spool")).unwrap(),
            )
            .unwrap(),
        );

        let ready = Arc::new(AtomicBool::new(true));
        let fatal_shutdown = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let grace = Duration::from_millis(120);

        let node_path = private_dir.join("node.sock");
        let node_server = NodeServer::bind(&node_path, uid, Arc::clone(&service))
            .unwrap()
            .with_fatal_shutdown(
                shutdown_tx.clone(),
                Arc::clone(&ready),
                Arc::clone(&fatal_shutdown),
            )
            .with_fatal_drain_grace(grace);

        let agent_server = AgentServer::bind(
            &AgentServerConfig::new(&agent_dir, "test-pod"),
            Arc::clone(&service),
            StaticPeerIdentityResolver::new("fixture-pod").into_arc(),
            Arc::clone(&ready),
        )
        .unwrap()
        .with_fatal_shutdown(shutdown_tx.clone(), Arc::clone(&fatal_shutdown))
        .with_fatal_drain_grace(grace);
        let agent_socket_path = agent_server.pod_socket_path().to_path_buf();

        let node_task = tokio::spawn(node_server.serve(shutdown_rx.clone()));
        let agent_task = tokio::spawn(agent_server.serve(shutdown_rx.clone()));

        // Open a real keep-alive client on NodeServer and complete one request/response
        // round-trip so handle_node_conn is deterministically waiting in its 15 s read loop.
        let keepalive_client = UnixStream::connect(&node_path).await.unwrap();
        let (client_read, mut client_write) = keepalive_client.into_split();
        let mut client_reader = BufReader::new(client_read);
        client_write.write_all(b"{}\n").await.unwrap();
        client_write.flush().await.unwrap();
        let mut resp_line = String::new();
        client_reader.read_line(&mut resp_line).await.unwrap();
        assert!(
            !resp_line.is_empty(),
            "expected response from NodeServer keep-alive connection"
        );

        // Also hold an open idle connection on AgentServer so both real sibling servers
        // have live client tasks when a third listener suffers a fatal accept error.
        let _agent_keepalive = UnixStream::connect(&agent_socket_path).await.unwrap();

        // Inject a fatal EBADF accept error on a sibling listener sharing the exact same
        // fatal_shutdown flag, ready flag, and shutdown channel.
        let mut failing_rx = shutdown_rx.clone();
        let mut failing_tasks = JoinSet::new();
        let mut failing_backoff = AcceptBackoff::new();
        let flag_for_fatal = Arc::clone(&fatal_shutdown);
        let ready_for_fatal = Arc::clone(&ready);
        let tx_for_fatal = shutdown_tx.clone();

        let start = tokio::time::Instant::now();
        let fatal_res = run_accept_loop(
            || async { Err::<(), _>(io::Error::from_raw_os_error(9)) }, // EBADF
            &mut failing_rx,
            &mut failing_tasks,
            &mut failing_backoff,
            "shadow-injected-fatal",
            move || {
                flag_for_fatal.store(true, Ordering::Release);
                ready_for_fatal.store(false, Ordering::Release);
                let _ = tx_for_fatal.send(true);
            },
            |_, _| {},
        )
        .await;
        assert!(fatal_res.is_err(), "injected EBADF must return Err");
        assert!(fatal_shutdown.load(Ordering::Acquire));
        assert!(!ready.load(Ordering::Acquire));
        assert!(*shutdown_rx.borrow());

        // Both real sibling servers must exit within the bounded fatal_drain_grace
        // (far below handle_node_conn's 15 s read timeout) even while clients stay open.
        let (node_res, agent_res) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(node_task, agent_task)
        })
        .await
        .expect("sibling servers must exit within bounded fatal drain grace");
        let elapsed = start.elapsed();

        node_res
            .expect("node task join")
            .expect("sibling node server returns Ok on shutdown");
        agent_res
            .expect("agent task join")
            .expect("sibling agent server returns Ok on shutdown");
        assert!(
            elapsed < Duration::from_secs(2),
            "sibling drain took too long ({elapsed:?})"
        );
        assert!(
            !node_path.exists(),
            "node socket must still be cleaned up after bounded fatal drain"
        );
        assert!(
            !agent_socket_path.exists(),
            "agent socket must still be cleaned up after bounded fatal drain"
        );

        // Keep clients alive until after both servers have exited.
        drop((client_reader, client_write, _agent_keepalive));
    }
}
