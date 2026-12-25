//! Node daemon for revocation KRL sync and signed node attestation (`keywarden node daemon`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use keywarden_signer::attestation::{
    ed25519_verifying_key_from_openssh, log_safe, sign_attestation, sign_peer_request,
    verify_peer_response, NodeAttestation, PeerRelayEnvelope, SignedPeerResponse,
};
use keywarden_token::format_utc_rfc3339;
use rand_core::{OsRng, RngCore};
use rustix::fs::{openat, Mode, OFlags, CWD};
use serde::{Deserialize, Serialize};
use ssh_key::{Algorithm, HashAlg, PrivateKey, PublicKey};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::identity::is_valid_user;
use crate::krl::{rebuild_and_install_krl, KrlRunner, SystemKrlRunner};
use crate::principals::MAX_EXPIRY_SLACK_SECONDS;
use crate::reap::{
    ActiveSession, CommandSessionRuntime, SessionRuntime, DEFAULT_TERMINATION_VERIFY_POLL_INTERVAL,
    DEFAULT_TERMINATION_VERIFY_TIMEOUT,
};
use crate::state::{
    bump_counter, cleanup_stale_state_tmp_files, list_user_records, read_attestation_state,
    read_revocation_state, read_user_record, with_lock, write_attestation_state,
    write_revocation_state, write_user_record, AttestationState, CounterKind, PendingTermination,
    RevocationState, UserRecord,
};

/// Default daemon tick interval (60 seconds).
pub const DEFAULT_DAEMON_INTERVAL: Duration = Duration::from_secs(60);

const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PEER_CALL_DEADLINE: Duration = Duration::from_secs(5);
const PEER_ATTEMPT_SHARE_CAP: Duration = Duration::from_secs(3);
const PEER_FAILOVER_BUDGET: Duration = Duration::from_secs(15);
const DAEMON_TICK_DEADLINE_CAP: Duration = Duration::from_secs(45);
const DAEMON_SYNC_REVOCATIONS_BUDGET: Duration = Duration::from_secs(15);
const DAEMON_SYNC_EXPIRIES_BUDGET: Duration = Duration::from_secs(10);
const DAEMON_ATTEST_BUDGET: Duration = Duration::from_secs(15);
const PEER_BACKOFF_BASE: Duration = Duration::from_secs(5);
const PEER_BACKOFF_MAX: Duration = Duration::from_secs(60);
const MAX_BROKER_RESPONSE_BYTES: u64 = 1024 * 1024;
/// Upper bound on revocation feed pages fetched in a single poll tick so a misbehaving
/// broker cannot hang the node daemon indefinitely.
const MAX_REVOCATION_PAGES_PER_POLL: usize = 64;

/// A single revocation tombstone returned by the local broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub id: u64,
    /// Certificate serial. The broker may send `null` or omit it (`RevocationRecord.serial` is
    /// optional). Such a tombstone cannot enter the KRL, so the node logs and skips it.
    #[serde(default)]
    pub serial: Option<u64>,
    #[serde(default)]
    pub user: Option<String>,
    /// Tombstone id. Only used to log once for each spooled tombstone.
    #[serde(default)]
    pub tombstone_id: Option<String>,
}

/// Logs one line once for each distinct key. The set is bounded: at the cap it restarts, so
/// memory stays small and a very large flood of distinct keys may log again.
fn log_once(key: String, line: impl FnOnce() -> String) {
    static SEEN: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());
    let Ok(mut seen) = SEEN.lock() else { return };
    if seen.len() >= 4096 {
        seen.clear();
    }
    if seen.insert(key) {
        eprintln!("{}", line());
    }
}

/// Logs a spooled tombstone with no usable target once for each tombstone id.
fn log_spooled_unusable_once(tombstone_id: Option<&str>) {
    log_once(
        format!("nouser:{}", tombstone_id.unwrap_or_default()),
        || "keywarden-node: spooled revocation has no serial, skipping".to_owned(),
    );
}

/// Logs an invalid user name in a spooled tombstone once for each distinct (truncated) value.
fn log_spooled_bad_user_once(user: &str) {
    let shown = log_safe(user);
    log_once(format!("baduser:{shown}"), || {
        format!("keywarden-node: ignoring non-agent username {shown} in spooled revocation")
    });
}

/// Paged revocation feed returned by the local broker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationFeed {
    pub entries: Vec<RevocationEntry>,
    /// True when the broker reported a degraded/incomplete feed (e.g. store read failure) or
    /// pagination could not drain all pages. Callers must NOT advance the DB cursor past an
    /// incomplete feed (F-11).
    pub incomplete: bool,
}

/// Summary of one revocation sync pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationSyncResult {
    pub applied_count: usize,
    pub last_revocation_id: u64,
    pub total_serials: usize,
    pub terminated_users: Vec<String>,
    pub pending_terminations: usize,
    pub incomplete: bool,
}

/// Summary of one attestation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestResult {
    pub token: String,
    pub attestation: NodeAttestation,
    pub revocation_cursor: u64,
    pub revocation_sync_age_seconds: Option<u64>,
    pub revocation_sync_healthy: bool,
}

/// Results of local node readiness probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub ca_fingerprint: String,
    pub sshd_config_ok: bool,
    pub revoked_keys_readable: bool,
    pub loopback_test_ok: bool,
}

/// An active SSH grant expiry renewal returned by the local broker for this node (F-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantExpiryRenewal {
    pub user: String,
    pub pod: String,
    pub session: String,
    pub expires_at: u64,
    #[serde(default)]
    pub serial: Option<u64>,
}

/// Client interface to the local broker root-only Unix socket.
pub trait BrokerClient {
    /// Lists revocation tombstones with `id > after_id`, reporting `node` for broker lag metrics.
    fn list_revocations(
        &self,
        after_id: u64,
        node: Option<&str>,
    ) -> Result<RevocationFeed, NodeError>;

    /// Submits a signed PASETO v4.public node attestation token.
    fn submit_attestation(&self, attestation: &str) -> Result<(), NodeError>;

    /// Lists active SSH grant expiry renewals for `node` so live sessions can be renewed
    /// when a certificate is re-signed under an extended grant window (F-07 Option a).
    fn list_grant_expiries(&self, _node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        Ok(Vec::new())
    }

    /// Lists revocation tombstones with an end-to-end wall-clock `deadline`.
    fn list_revocations_until(
        &self,
        after_id: u64,
        node: Option<&str>,
        _deadline: Instant,
    ) -> Result<RevocationFeed, NodeError> {
        self.list_revocations(after_id, node)
    }

    /// Submits a signed PASETO v4.public node attestation token before `deadline`.
    fn submit_attestation_until(
        &self,
        attestation: &str,
        _deadline: Instant,
    ) -> Result<(), NodeError> {
        self.submit_attestation(attestation)
    }

    /// Lists active SSH grant expiry renewals for `node` before `deadline`.
    fn list_grant_expiries_until(
        &self,
        node: &str,
        _deadline: Instant,
    ) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.list_grant_expiries(node)
    }

    /// Returns the active broker transport label (`"local"` or `"peer"`) and optional peer URL.
    fn active_transport(&self) -> (&'static str, Option<String>) {
        ("local", None)
    }
}

/// Pluggable node readiness prober for deterministic unit testing.
pub trait NodeProber {
    /// Checks `sshd -T`, live `TrustedUserCAKeys`, `revokedKeysFile` readability, and loopback reachability.
    fn probe(&self, cfg: &NodeConfig) -> Result<ProbeResult, NodeError>;
}

/// Unix socket client for the local Keywarden broker root socket.
#[derive(Debug, Clone)]
pub struct UnixBrokerClient {
    socket_path: std::path::PathBuf,
}

impl UnixBrokerClient {
    /// Creates a client targeting `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    fn send_request<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        req: &Req,
    ) -> Result<Resp, NodeError> {
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            NodeError::Broker(format!(
                "failed to connect to {}: {e}",
                self.socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(BROKER_IO_TIMEOUT))
            .map_err(|e| NodeError::Broker(e.to_string()))?;
        stream
            .set_write_timeout(Some(BROKER_IO_TIMEOUT))
            .map_err(|e| NodeError::Broker(e.to_string()))?;

        let mut payload = serde_json::to_vec(req).map_err(|e| NodeError::Broker(e.to_string()))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .map_err(|e| NodeError::Broker(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| NodeError::Broker(e.to_string()))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .by_ref()
            .take(MAX_BROKER_RESPONSE_BYTES)
            .read_line(&mut line)
            .map_err(|e| NodeError::Broker(e.to_string()))?;
        if line.is_empty() {
            return Err(NodeError::Broker("empty response from broker".into()));
        }
        serde_json::from_str(&line).map_err(|e| NodeError::Broker(format!("invalid JSON: {e}")))
    }
}

#[derive(Serialize)]
struct ListRevocationsReq<'a> {
    op: &'static str,
    after_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spool_cursor: Option<&'a str>,
}

#[derive(Deserialize)]
struct ListRevocationsResp {
    ok: bool,
    #[serde(default)]
    revocations: Vec<RevocationEntry>,
    #[serde(default)]
    has_more: bool,
    #[serde(default)]
    next_cursor: Option<u64>,
    #[serde(default)]
    incomplete: bool,
    #[serde(default)]
    next_spool_cursor: Option<String>,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Serialize)]
struct SubmitAttestationReq<'a> {
    op: &'static str,
    attestation: &'a str,
}

#[derive(Deserialize)]
struct SubmitAttestationResp {
    ok: bool,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Serialize)]
struct ListGrantExpiriesReq<'a> {
    op: &'static str,
    node: &'a str,
}

#[derive(Deserialize)]
struct ListGrantExpiriesResp {
    ok: bool,
    #[serde(default)]
    expiries: Vec<GrantExpiryRenewal>,
    #[serde(default)]
    retryable: bool,
    #[serde(default)]
    error: Option<String>,
}

fn broker_policy_or_retryable_err(retryable: bool, msg: String) -> NodeError {
    if retryable {
        NodeError::Broker(msg)
    } else {
        NodeError::BrokerRefused(msg)
    }
}

impl BrokerClient for UnixBrokerClient {
    fn list_revocations(
        &self,
        after_id: u64,
        node: Option<&str>,
    ) -> Result<RevocationFeed, NodeError> {
        let mut all = Vec::new();
        let mut cursor = after_id;
        let mut spool_cursor: Option<String> = None;
        let mut incomplete = false;
        let mut drained = false;

        for _ in 0..MAX_REVOCATION_PAGES_PER_POLL {
            let req = ListRevocationsReq {
                op: "list_revocations",
                after_id: cursor,
                node,
                spool_cursor: spool_cursor.as_deref(),
            };
            let resp: ListRevocationsResp = self.send_request(&req)?;
            if !resp.ok {
                return Err(broker_policy_or_retryable_err(
                    resp.retryable,
                    resp.error
                        .unwrap_or_else(|| "list_revocations failed".into()),
                ));
            }
            incomplete |= resp.incomplete;
            let page_max_id = resp
                .revocations
                .iter()
                .map(|r| r.id)
                .max()
                .unwrap_or(cursor);
            all.extend(resp.revocations);
            if !resp.has_more {
                drained = true;
                break;
            }
            let next_cur = resp.next_cursor.unwrap_or(page_max_id).max(cursor);
            let next_spool = resp.next_spool_cursor;
            if next_cur == cursor && next_spool == spool_cursor {
                incomplete = true;
                break;
            }
            cursor = next_cur;
            spool_cursor = next_spool;
        }
        if !drained {
            incomplete = true;
        }
        Ok(RevocationFeed {
            entries: all,
            incomplete,
        })
    }

    fn submit_attestation(&self, attestation: &str) -> Result<(), NodeError> {
        let req = SubmitAttestationReq {
            op: "submit_attestation",
            attestation,
        };
        let resp: SubmitAttestationResp = self.send_request(&req)?;
        if !resp.ok {
            return Err(broker_policy_or_retryable_err(
                resp.retryable,
                resp.error
                    .unwrap_or_else(|| "submit_attestation failed".into()),
            ));
        }
        Ok(())
    }

    fn list_grant_expiries(&self, node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        let req = ListGrantExpiriesReq {
            op: "list_grant_expiries",
            node,
        };
        let resp: ListGrantExpiriesResp = self.send_request(&req)?;
        if !resp.ok {
            return Err(broker_policy_or_retryable_err(
                resp.retryable,
                resp.error
                    .unwrap_or_else(|| "list_grant_expiries failed".into()),
            ));
        }
        Ok(resp.expiries)
    }
}

/// Ed25519-authenticated HTTP/1.1 client for remote peer broker relay endpoints.
///
/// Every request is signed with the host's `/etc/keywarden-node/node.key` (bound to `aud`, `op`,
/// `node`, `timestamp`, and `nonce`). Every `200 OK` response MUST carry a domain-separated
/// (`keywarden-peer-relay-resp-v1`) CA-signed token verified against `agent_ca.pub` before its
/// payload is returned or applied.
#[derive(Debug, Clone)]
pub struct PeerHttpBrokerClient {
    base_url: String,
    host_header: String,
    connect_target: String,
    audience: String,
    node: String,
    signing_key: SigningKey,
    ca_verifying_key: VerifyingKey,
    connect_timeout: Duration,
    call_deadline: Duration,
}

impl PeerHttpBrokerClient {
    /// Creates a peer HTTP client targeting `base_url` (e.g. `http://100.64.0.10:9120`),
    /// authenticating responses against `ca_verifying_key` (`agent_ca.pub`).
    pub fn new(
        base_url: impl Into<String>,
        node: impl Into<String>,
        signing_key: SigningKey,
        ca_verifying_key: VerifyingKey,
    ) -> Result<Self, NodeError> {
        let raw = base_url.into();
        let trimmed = raw.trim().trim_end_matches('/').to_owned();
        let Some(rest) = trimmed.strip_prefix("http://") else {
            return Err(NodeError::Config(format!(
                "peer broker URL '{raw}' must start with http://"
            )));
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.is_empty() || authority.contains(char::is_whitespace) {
            return Err(NodeError::Config(format!(
                "peer broker URL '{raw}' has invalid authority"
            )));
        }
        let host_header = authority.to_owned();
        let explicit_port = has_explicit_port(&host_header)?;
        let connect_target = if explicit_port {
            host_header.clone()
        } else {
            format!("{host_header}:80")
        };
        Ok(Self {
            base_url: trimmed,
            audience: host_header.clone(),
            host_header,
            connect_target,
            node: node.into(),
            signing_key,
            ca_verifying_key,
            connect_timeout: PEER_CONNECT_TIMEOUT,
            call_deadline: PEER_CALL_DEADLINE,
        })
    }

    /// Sets the signed `aud` field sent to this peer broker (defaults to the URL authority).
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        let aud = audience.into();
        if !aud.trim().is_empty() {
            self.audience = aud.trim().to_owned();
        }
        self
    }

    /// Overrides the TCP connect timeout for this peer broker.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Overrides the overall wall-clock deadline for each HTTP call to this peer broker.
    #[must_use]
    pub fn with_call_deadline(mut self, deadline: Duration) -> Self {
        self.call_deadline = deadline.max(Duration::from_millis(50));
        self
    }

    /// Returns the configured peer broker base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn post_signed<Payload: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        op: &str,
        payload: Payload,
        deadline: Instant,
    ) -> Result<Resp, NodeError> {
        let remaining = |stage: &str| -> Result<Duration, NodeError> {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(NodeError::Broker(format!(
                    "peer '{}' timed out during {stage} (deadline exceeded)",
                    log_safe(&self.base_url),
                )));
            }
            Ok(left)
        };
        let _ = remaining("start")?;

        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let timestamp = format_utc_rfc3339(OffsetDateTime::now_utc())
            .map_err(|e| NodeError::Attestation(e.to_string()))?;

        let env = PeerRelayEnvelope {
            node: self.node.clone(),
            timestamp,
            nonce: nonce.clone(),
            op: op.to_owned(),
            aud: self.audience.clone(),
            payload,
        };
        let token = sign_peer_request(&self.signing_key, &env)
            .map_err(|e| NodeError::Attestation(e.to_string()))?;
        let body = serde_json::to_vec(&serde_json::json!({ "token": token }))
            .map_err(|e| NodeError::Broker(e.to_string()))?;

        let addrs: Vec<SocketAddr> = self
            .connect_target
            .to_socket_addrs()
            .map_err(|e| {
                NodeError::Broker(format!("resolve peer {}: {e}", log_safe(&self.base_url)))
            })?
            .collect();
        let Some(first_addr) = addrs.first().copied() else {
            return Err(NodeError::Broker(format!(
                "no addresses resolved for peer {}",
                log_safe(&self.base_url)
            )));
        };

        let mut last_err = None;
        let mut connected = None;
        for addr in addrs.iter().copied().take(4) {
            let left = remaining("connect")?;
            match TcpStream::connect_timeout(&addr, left.min(self.connect_timeout)) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = connected.ok_or_else(|| {
            NodeError::Broker(format!(
                "failed to connect to peer {} ({first_addr}): {}",
                log_safe(&self.base_url),
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "unknown error".into())
            ))
        })?;
        let write_timeout = remaining("write")?;
        stream
            .set_write_timeout(Some(write_timeout))
            .map_err(|e| NodeError::Broker(e.to_string()))?;

        let req_head = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n",
            self.host_header,
            body.len()
        );
        stream
            .write_all(req_head.as_bytes())
            .map_err(|e| NodeError::Broker(format!("peer write head failed: {e}")))?;
        stream
            .write_all(&body)
            .map_err(|e| NodeError::Broker(format!("peer write body failed: {e}")))?;
        stream
            .flush()
            .map_err(|e| NodeError::Broker(format!("peer flush failed: {e}")))?;

        let raw_resp =
            read_bounded_until_deadline(&mut stream, deadline, MAX_BROKER_RESPONSE_BYTES).map_err(
                |e| {
                    NodeError::Broker(format!(
                        "peer {} read failed: {}",
                        log_safe(&self.base_url),
                        log_safe(&e.to_string())
                    ))
                },
            )?;
        if raw_resp.is_empty() {
            return Err(NodeError::Broker(format!(
                "empty HTTP response from peer {}",
                log_safe(&self.base_url)
            )));
        }

        let resp_str = String::from_utf8_lossy(&raw_resp);
        let (head, body_str) = resp_str
            .split_once("\r\n\r\n")
            .or_else(|| resp_str.split_once("\n\n"))
            .ok_or_else(|| NodeError::Broker("malformed HTTP response from peer".into()))?;
        let status_line = head.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status_code != 200 {
            return Err(NodeError::Broker(format!(
                "peer {} returned HTTP {status_code}: {}",
                log_safe(&self.base_url),
                log_safe(body_str.trim())
            )));
        }

        let signed: SignedPeerResponse = serde_json::from_str(body_str.trim()).map_err(|e| {
            NodeError::Broker(format!(
                "invalid signed peer response envelope from {}: {e}",
                log_safe(&self.base_url)
            ))
        })?;
        verify_peer_response::<Resp>(
            &signed.token,
            &self.ca_verifying_key,
            &nonce,
            op,
            &self.node,
        )
        .map_err(|e| {
            NodeError::Broker(format!(
                "rejected unauthenticated peer response from {}: {e}",
                log_safe(&self.base_url)
            ))
        })
    }
}

fn read_bounded_until_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
    max_bytes: u64,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let max_len = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "overall wall-clock deadline exceeded",
            ));
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining_cap = max_len.saturating_sub(out.len());
                if remaining_cap == 0 {
                    break;
                }
                let take = n.min(remaining_cap);
                out.extend_from_slice(&buf[..take]);
                if out.len() >= max_len {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) && Instant::now() >= deadline =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "overall wall-clock deadline exceeded",
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn has_explicit_port(authority: &str) -> Result<bool, NodeError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, tail)) = after_bracket.split_once(']') else {
            return Err(NodeError::Config(format!(
                "invalid IPv6 authority '{authority}': missing closing ']'"
            )));
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(NodeError::Config(format!(
                "invalid IPv6 authority '{authority}': host is not a valid IPv6 address"
            )));
        }
        if tail.is_empty() {
            return Ok(false);
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(NodeError::Config(format!(
                "invalid IPv6 authority '{authority}': unexpected trailing characters"
            )));
        };
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(NodeError::Config(format!(
                "invalid IPv6 authority '{authority}': invalid port"
            )));
        }
        Ok(true)
    } else if authority.bytes().filter(|&b| b == b':').count() > 1 {
        Err(NodeError::Config(format!(
            "unbracketed IPv6 authority '{authority}': wrap IPv6 literals in brackets"
        )))
    } else if let Some((_host, port_str)) = authority.split_once(':') {
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(NodeError::Config(format!(
                "invalid authority '{authority}': invalid port"
            )));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Loads the CA Ed25519 verifying key from `agent_ca.pub` for peer-relay response verification.
pub fn load_ca_verifying_key(path: &Path) -> Result<VerifyingKey, NodeError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        NodeError::Config(format!(
            "failed to read CA public key '{}': {e}",
            path.display()
        ))
    })?;
    ed25519_verifying_key_from_openssh(&raw)
        .map_err(|e| NodeError::Config(format!("invalid CA public key '{}': {e}", path.display())))
}

#[derive(Serialize)]
struct PeerAttestationReq<'a> {
    attestation: &'a str,
}

#[derive(Serialize)]
struct PeerRevocationsReq<'a> {
    after_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spool_cursor: Option<&'a str>,
}

#[derive(Serialize)]
struct PeerGrantExpiriesReq<'a> {
    node: &'a str,
}

impl BrokerClient for PeerHttpBrokerClient {
    fn list_revocations(
        &self,
        after_id: u64,
        node: Option<&str>,
    ) -> Result<RevocationFeed, NodeError> {
        self.list_revocations_until(after_id, node, Instant::now() + self.call_deadline)
    }

    fn submit_attestation(&self, attestation: &str) -> Result<(), NodeError> {
        self.submit_attestation_until(attestation, Instant::now() + self.call_deadline)
    }

    fn list_grant_expiries(&self, node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.list_grant_expiries_until(node, Instant::now() + self.call_deadline)
    }

    fn list_revocations_until(
        &self,
        after_id: u64,
        node: Option<&str>,
        deadline: Instant,
    ) -> Result<RevocationFeed, NodeError> {
        let mut all = Vec::new();
        let mut cursor = after_id;
        let mut spool_cursor: Option<String> = None;
        let mut incomplete = false;
        let mut drained = false;

        for _ in 0..MAX_REVOCATION_PAGES_PER_POLL {
            if Instant::now() >= deadline {
                return Err(NodeError::Broker(format!(
                    "peer '{}' timed out during list_revocations (deadline exceeded)",
                    log_safe(&self.base_url)
                )));
            }
            let req = PeerRevocationsReq {
                after_id: cursor,
                node: node.or(Some(&self.node)),
                spool_cursor: spool_cursor.as_deref(),
            };
            let resp: ListRevocationsResp =
                self.post_signed("/v1/peer/revocations", "list_revocations", req, deadline)?;
            if !resp.ok {
                return Err(broker_policy_or_retryable_err(
                    resp.retryable,
                    resp.error
                        .unwrap_or_else(|| "peer list_revocations failed".into()),
                ));
            }
            incomplete |= resp.incomplete;
            let page_max_id = resp
                .revocations
                .iter()
                .map(|r| r.id)
                .max()
                .unwrap_or(cursor);
            all.extend(resp.revocations);
            if !resp.has_more {
                drained = true;
                break;
            }
            let next_cur = resp.next_cursor.unwrap_or(page_max_id).max(cursor);
            let next_spool = resp.next_spool_cursor;
            if next_cur == cursor && next_spool == spool_cursor {
                incomplete = true;
                break;
            }
            cursor = next_cur;
            spool_cursor = next_spool;
        }
        if !drained {
            incomplete = true;
        }
        Ok(RevocationFeed {
            entries: all,
            incomplete,
        })
    }

    fn submit_attestation_until(
        &self,
        attestation: &str,
        deadline: Instant,
    ) -> Result<(), NodeError> {
        let req = PeerAttestationReq { attestation };
        let resp: SubmitAttestationResp =
            self.post_signed("/v1/peer/attestation", "submit_attestation", req, deadline)?;
        if !resp.ok {
            return Err(broker_policy_or_retryable_err(
                resp.retryable,
                resp.error
                    .unwrap_or_else(|| "peer submit_attestation failed".into()),
            ));
        }
        Ok(())
    }

    fn list_grant_expiries_until(
        &self,
        node: &str,
        deadline: Instant,
    ) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        let req = PeerGrantExpiriesReq { node };
        let resp: ListGrantExpiriesResp = self.post_signed(
            "/v1/peer/grant-expiries",
            "list_grant_expiries",
            req,
            deadline,
        )?;
        if !resp.ok {
            return Err(broker_policy_or_retryable_err(
                resp.retryable,
                resp.error
                    .unwrap_or_else(|| "peer list_grant_expiries failed".into()),
            ));
        }
        Ok(resp.expiries)
    }

    fn active_transport(&self) -> (&'static str, Option<String>) {
        ("peer", Some(self.base_url.clone()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransportMode {
    Local,
    Peer(String),
}

#[derive(Debug, Default, Clone)]
struct PeerHealth {
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
}

#[derive(Debug)]
struct FailoverState {
    active: TransportMode,
    last_good_peer: Option<usize>,
    peer_health: Vec<PeerHealth>,
}

/// Broker client that keeps the local Unix socket as primary and fails over to configured
/// Ed25519-authenticated peer broker HTTP relays when the local socket is unavailable.
///
/// Deterministic local policy refusals (`NodeError::BrokerRefused`) are NEVER retried on peers.
#[derive(Debug)]
pub struct FailoverBrokerClient {
    primary: UnixBrokerClient,
    peers: Vec<PeerHttpBrokerClient>,
    state: Mutex<FailoverState>,
    peer_budget: Duration,
    peer_attempt_cap: Duration,
}

impl FailoverBrokerClient {
    /// Creates a failover client trying `primary` first, then each peer in `peers` order.
    #[must_use]
    pub fn new(primary: UnixBrokerClient, peers: Vec<PeerHttpBrokerClient>) -> Self {
        let len = peers.len();
        Self {
            primary,
            peers,
            state: Mutex::new(FailoverState {
                active: TransportMode::Local,
                last_good_peer: None,
                peer_health: vec![PeerHealth::default(); len],
            }),
            peer_budget: PEER_FAILOVER_BUDGET,
            peer_attempt_cap: PEER_ATTEMPT_SHARE_CAP,
        }
    }

    /// Overrides the overall wall-clock budget spent trying peers during a single failover call.
    #[must_use]
    pub fn with_peer_budget(mut self, budget: Duration) -> Self {
        self.peer_budget = budget.max(Duration::from_millis(50));
        self
    }

    /// Overrides the per-peer wall-clock attempt cap so early hung peers cannot exhaust the
    /// shared failover budget before later healthy peers are tried.
    #[must_use]
    pub fn with_peer_attempt_cap(mut self, cap: Duration) -> Self {
        self.peer_attempt_cap = cap.max(Duration::from_millis(50));
        self
    }

    fn record_transport(&self, next: TransportMode, op: &str) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if st.active != next {
            match (&st.active, &next) {
                (TransportMode::Local, TransportMode::Peer(url)) => {
                    eprintln!(
                        "keywarden-node: broker transport failover local -> peer ({}) for {op}",
                        log_safe(url)
                    );
                }
                (TransportMode::Peer(old), TransportMode::Local) => {
                    eprintln!(
                        "keywarden-node: broker transport recovered peer ({}) -> local for {op}",
                        log_safe(old)
                    );
                }
                (TransportMode::Peer(old), TransportMode::Peer(new)) => {
                    eprintln!(
                        "keywarden-node: broker transport switched peer ({}) -> peer ({}) for {op}",
                        log_safe(old),
                        log_safe(new)
                    );
                }
                _ => {}
            }
            st.active = next;
        }
    }

    fn candidate_peer_order(&self, now: Instant) -> Vec<usize> {
        let Ok(st) = self.state.lock() else {
            return (0..self.peers.len()).collect();
        };
        let mut ready = Vec::with_capacity(self.peers.len());
        let mut backed_off: Vec<(usize, Instant)> = Vec::new();
        for (idx, h) in st.peer_health.iter().enumerate() {
            match h.backoff_until {
                Some(until) if until > now => backed_off.push((idx, until)),
                _ => ready.push(idx),
            }
        }
        // Prefer the last good peer first when it is healthy/ready.
        if let Some(last) = st.last_good_peer {
            if let Some(pos) = ready.iter().position(|&i| i == last) {
                ready.swap(0, pos);
            }
        }
        if ready.is_empty() && !backed_off.is_empty() {
            // If all peers are backed off, try the one whose backoff expires earliest so we never
            // permanently stall recovery.
            backed_off.sort_by_key(|&(_, until)| until);
            return vec![backed_off[0].0];
        }
        ready
    }

    fn record_peer_success(&self, idx: usize) {
        if let Ok(mut st) = self.state.lock() {
            st.last_good_peer = Some(idx);
            if let Some(h) = st.peer_health.get_mut(idx) {
                h.consecutive_failures = 0;
                h.backoff_until = None;
            }
        }
    }

    fn record_peer_failure(&self, idx: usize, now: Instant) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(h) = st.peer_health.get_mut(idx) {
                h.consecutive_failures = h.consecutive_failures.saturating_add(1);
                let exp = h.consecutive_failures.saturating_sub(1).min(4);
                let delay = PEER_BACKOFF_BASE
                    .saturating_mul(1u32 << exp)
                    .min(PEER_BACKOFF_MAX);
                h.backoff_until = Some(now + delay);
            }
        }
    }

    fn call_with_failover<T>(
        &self,
        op: &str,
        overall_deadline: Instant,
        primary_fn: impl FnOnce(&UnixBrokerClient) -> Result<T, NodeError>,
        peer_fn: impl Fn(&PeerHttpBrokerClient, Instant) -> Result<T, NodeError>,
    ) -> Result<T, NodeError> {
        let primary_err = match primary_fn(&self.primary) {
            Ok(val) => {
                self.record_transport(TransportMode::Local, op);
                return Ok(val);
            }
            // Do NOT fail over deterministic local policy refusals to peer brokers.
            Err(err @ NodeError::BrokerRefused(_)) => return Err(err),
            Err(err) => err,
        };

        if self.peers.is_empty() {
            return Err(primary_err);
        }

        let budget_deadline = overall_deadline.min(Instant::now() + self.peer_budget);
        let order = self.candidate_peer_order(Instant::now());
        let total_peers = order.len();
        let mut peer_errs = Vec::new();
        for (pos, idx) in order.into_iter().enumerate() {
            let now = Instant::now();
            let remaining = budget_deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                peer_errs.push("peer failover budget exceeded".to_owned());
                break;
            }
            let peer = &self.peers[idx];
            let remaining_peers = u32::try_from(total_peers - pos).unwrap_or(1).max(1);
            let fair_share = remaining / remaining_peers;
            let attempt_budget = if remaining_peers > 1 {
                fair_share
                    .min(self.peer_attempt_cap)
                    .min(peer.call_deadline)
            } else {
                remaining.min(peer.call_deadline)
            };
            let attempt_deadline = now + attempt_budget;
            match peer_fn(peer, attempt_deadline) {
                Ok(val) => {
                    self.record_peer_success(idx);
                    self.record_transport(TransportMode::Peer(peer.base_url().to_owned()), op);
                    return Ok(val);
                }
                // Do NOT penalise or bypass deterministic peer policy refusals.
                Err(err @ NodeError::BrokerRefused(_)) => return Err(err),
                Err(err) => {
                    self.record_peer_failure(idx, Instant::now());
                    eprintln!(
                        "keywarden-node: peer broker {} failed for {op}: {}",
                        log_safe(peer.base_url()),
                        log_safe(&err.to_string())
                    );
                    peer_errs.push(format!(
                        "{}: {}",
                        peer.base_url(),
                        log_safe(&err.to_string())
                    ));
                }
            }
        }

        Err(NodeError::Broker(format!(
            "local broker failed ({primary_err}); all attempted peer broker(s) failed ({})",
            peer_errs.join("; ")
        )))
    }
}

impl BrokerClient for FailoverBrokerClient {
    fn list_revocations(
        &self,
        after_id: u64,
        node: Option<&str>,
    ) -> Result<RevocationFeed, NodeError> {
        self.list_revocations_until(after_id, node, Instant::now() + self.peer_budget)
    }

    fn submit_attestation(&self, attestation: &str) -> Result<(), NodeError> {
        self.submit_attestation_until(attestation, Instant::now() + self.peer_budget)
    }

    fn list_grant_expiries(&self, node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.list_grant_expiries_until(node, Instant::now() + self.peer_budget)
    }

    fn list_revocations_until(
        &self,
        after_id: u64,
        node: Option<&str>,
        deadline: Instant,
    ) -> Result<RevocationFeed, NodeError> {
        self.call_with_failover(
            "list_revocations",
            deadline,
            |c| c.list_revocations(after_id, node),
            |p, d| p.list_revocations_until(after_id, node, d),
        )
    }

    fn submit_attestation_until(
        &self,
        attestation: &str,
        deadline: Instant,
    ) -> Result<(), NodeError> {
        self.call_with_failover(
            "submit_attestation",
            deadline,
            |c| c.submit_attestation(attestation),
            |p, d| p.submit_attestation_until(attestation, d),
        )
    }

    fn list_grant_expiries_until(
        &self,
        node: &str,
        deadline: Instant,
    ) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.call_with_failover(
            "list_grant_expiries",
            deadline,
            |c| c.list_grant_expiries(node),
            |p, d| p.list_grant_expiries_until(node, d),
        )
    }

    fn active_transport(&self) -> (&'static str, Option<String>) {
        match self.state.lock().ok().map(|s| s.active.clone()) {
            Some(TransportMode::Peer(url)) => ("peer", Some(url)),
            _ => ("local", None),
        }
    }
}

/// Production node readiness prober backed by `sshd -T`, CA fingerprint checks, and loopback probe.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemNodeProber;

impl NodeProber for SystemNodeProber {
    fn probe(&self, cfg: &NodeConfig) -> Result<ProbeResult, NodeError> {
        let expected_fp = read_openssh_pubkey_fingerprint(&cfg.ca_public_key_file)?;
        let revoked_keys_readable = File::open(&cfg.revoked_keys_file)
            .and_then(|mut f| {
                let mut buf = [0u8; 8];
                let n = f.read(&mut buf)?;
                Ok(n > 0)
            })
            .unwrap_or(false);

        let output = Command::new(&cfg.sshd_bin).arg("-T").output();
        let (sshd_config_ok, sshd_port) = match output {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let live_ca = parse_sshd_t_value(&text, "trustedusercakeys");
                let ca_matches = live_ca
                    .and_then(|p| read_openssh_pubkey_fingerprint(Path::new(&p)).ok())
                    .is_some_and(|fp| fp == expected_fp);
                let port = parse_sshd_t_value(&text, "port")
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(22);
                (ca_matches, port)
            }
            _ => (false, 22),
        };

        let loopback_test_ok = sshd_config_ok && check_sshd_loopback_banner(sshd_port);

        Ok(ProbeResult {
            ca_fingerprint: expected_fp,
            sshd_config_ok,
            revoked_keys_readable,
            loopback_test_ok,
        })
    }
}

/// Parses a single key from `sshd -T` output.
#[must_use]
pub fn parse_sshd_t_value(sshd_t_stdout: &str, key: &str) -> Option<String> {
    for line in sshd_t_stdout.lines() {
        let trimmed = line.trim();
        let Some((k, v)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        if k.eq_ignore_ascii_case(key) {
            let val = v.trim();
            if !val.is_empty() && !val.eq_ignore_ascii_case("none") {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn check_sshd_loopback_banner(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 32];
    match stream.read(&mut buf) {
        Ok(n) if n >= 4 => buf[..n].starts_with(b"SSH-"),
        _ => false,
    }
}

/// Reads an OpenSSH public key file and returns its `SHA256:...` fingerprint.
pub fn read_openssh_pubkey_fingerprint(path: &Path) -> Result<String, NodeError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        NodeError::Attestation(format!(
            "failed to read CA public key {}: {e}",
            path.display()
        ))
    })?;
    let pk = PublicKey::from_openssh(raw.trim())
        .map_err(|e| NodeError::Attestation(format!("invalid CA public key: {e}")))?;
    Ok(pk.fingerprint(HashAlg::Sha256).to_string())
}

/// Loads the node's Ed25519 signing key from disk with symlink rejection, strict `0600`/`0400`
/// permission check, and zeroizing buffers.
///
/// Accepts 64-character hex, 43-character URL-safe base64 (no padding), or OpenSSH Ed25519
/// private key format.
pub fn load_node_signing_key(path: &Path, strict_perms: bool) -> Result<SigningKey, NodeError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        NodeError::Permission(format!(
            "failed to open node signing key {}: {e}",
            path.display()
        ))
    })?;
    let mut f = File::from(fd);
    let meta = f
        .metadata()
        .map_err(|e| NodeError::Permission(e.to_string()))?;
    if !meta.is_file() {
        return Err(NodeError::Permission(
            "node signing key path is not a regular file".into(),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if strict_perms && mode != 0o600 && mode != 0o400 {
        return Err(NodeError::Permission(format!(
            "node signing key mode {mode:04o} is not allowed; expected 0600 or 0400"
        )));
    }

    let mut raw = Zeroizing::new(String::new());
    f.read_to_string(&mut raw)
        .map_err(|e| NodeError::Permission(e.to_string()))?;
    let trimmed = raw.trim();

    if trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let pk = PrivateKey::from_openssh(trimmed)
            .map_err(|e| NodeError::Config(format!("invalid OpenSSH node signing key: {e}")))?;
        if pk.is_encrypted() {
            return Err(NodeError::Config(
                "node signing key must not be encrypted".into(),
            ));
        }
        if pk.algorithm() != Algorithm::Ed25519 {
            return Err(NodeError::Config("node signing key must be Ed25519".into()));
        }
        let ed = pk
            .key_data()
            .ed25519()
            .ok_or_else(|| NodeError::Config("missing Ed25519 key data".into()))?;
        let seed = Zeroizing::new(ed.private.to_bytes());
        return Ok(SigningKey::from_bytes(&seed));
    }

    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Zeroizing::new(
            hex::decode(trimmed)
                .map_err(|_| NodeError::Config("invalid hex node signing key".into()))?,
        )
    } else {
        Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(trimmed)
                .map_err(|_| NodeError::Config("invalid base64url node signing key".into()))?,
        )
    };

    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        decoded
            .as_slice()
            .try_into()
            .map_err(|_| NodeError::Config("node signing key seed must be 32 bytes".into()))?,
    );
    Ok(SigningKey::from_bytes(&seed))
}

/// Resolves the certificate serial linked to an active OS session, checking the runtime's
/// direct session metadata first and falling back to `UserRecord.login_sessions` bindings.
fn effective_session_serial(session: &ActiveSession, user_rec: Option<&UserRecord>) -> Option<u64> {
    if let Some(serial) = session.serial {
        return Some(serial);
    }
    user_rec.and_then(|rec| {
        rec.login_sessions
            .iter()
            .rev()
            .find(|ls| ls.os_session_id.as_deref() == Some(session.session_id.as_str()))
            .map(|ls| ls.serial)
    })
}

/// Returns the active OS session IDs of `pending.user` that must be terminated for `pending`.
fn targeted_session_ids(
    pending: &PendingTermination,
    active_by_user: &BTreeMap<String, Vec<ActiveSession>>,
    user_records_by_name: &BTreeMap<String, UserRecord>,
) -> Vec<String> {
    let Some(sessions) = active_by_user.get(&pending.user) else {
        return Vec::new();
    };
    match pending.serial {
        None => sessions.iter().map(|s| s.session_id.clone()).collect(),
        Some(target_serial) => {
            let rec = user_records_by_name.get(&pending.user);
            sessions
                .iter()
                .filter(|s| match effective_session_serial(s, rec) {
                    Some(serial) => serial == target_serial,
                    // Fail safe for unlinked sessions: terminate them so no revoked shell survives,
                    // while sparing any session explicitly bound to a different valid serial.
                    None => true,
                })
                .map(|s| s.session_id.clone())
                .collect()
        }
    }
}

/// Outcome of [`drain_pending_terminations`].
struct DrainResult {
    remaining_pending: BTreeSet<PendingTermination>,
    /// Each entry is `(item, actually_terminated)` (`true` if at least one active OS session was
    /// found and terminated on this tick, `false` if zero sessions were active).
    cleared_items: Vec<(PendingTermination, bool)>,
    terminated_users: Vec<String>,
    total_ended: u64,
    errors: Vec<String>,
}

/// Scans currently active OS sessions and inserts a serial-scoped [`PendingTermination`] for any
/// active session whose resolved certificate serial is in `state.revoked_serials`, regardless of
/// `cleared_user_serials` (R1, F-08).
fn enqueue_active_revoked_serial_sessions(
    state: &mut RevocationState,
    user_records_by_name: &BTreeMap<String, UserRecord>,
    session_runtime: &dyn SessionRuntime,
) -> Result<(), String> {
    if state.revoked_serials.is_empty() {
        return Ok(());
    }
    let active_by_user = session_runtime
        .list_active_sessions()
        .map_err(|err| format!("list_active_sessions failed: {err}"))?;
    for (user, sessions) in active_by_user {
        if !is_valid_user(&user) {
            continue;
        }
        let rec = user_records_by_name.get(&user);
        for session in &sessions {
            if let Some(serial) = effective_session_serial(session, rec) {
                if state.revoked_serials.contains(&serial) {
                    let already_pending = state.pending_terminations.iter().any(|p| {
                        p.user == user && (p.serial.is_none() || p.serial == Some(serial))
                    });
                    if !already_pending {
                        state.pending_terminations.insert(PendingTermination {
                            user: user.clone(),
                            serial: Some(serial),
                            revocation_id: 0,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Attempts to terminate every pending revocation target and verifies via `list_active_sessions`
/// (with a short bounded poll window for async systemd-logind scope stops, M2) that no targeted
/// sessions remain.
fn drain_pending_terminations(
    pending: &BTreeSet<PendingTermination>,
    user_records_by_name: &BTreeMap<String, UserRecord>,
    session_runtime: &dyn SessionRuntime,
) -> DrainResult {
    if pending.is_empty() {
        return DrainResult {
            remaining_pending: BTreeSet::new(),
            cleared_items: Vec::new(),
            terminated_users: Vec::new(),
            total_ended: 0,
            errors: Vec::new(),
        };
    }

    let active_by_user = match session_runtime.list_active_sessions() {
        Ok(map) => map,
        Err(err) => {
            return DrainResult {
                remaining_pending: pending.clone(),
                cleared_items: Vec::new(),
                terminated_users: Vec::new(),
                total_ended: 0,
                errors: vec![format!("list_active_sessions failed: {err}")],
            };
        }
    };

    let mut attempted_ok: Vec<(PendingTermination, bool)> = Vec::new();
    let mut still_pending: BTreeSet<PendingTermination> = BTreeSet::new();
    let mut total_ended = 0u64;
    let mut errors: Vec<String> = Vec::new();

    for item in pending {
        if !is_valid_user(&item.user) {
            continue;
        }
        let targets = targeted_session_ids(item, &active_by_user, user_records_by_name);
        if targets.is_empty() {
            attempted_ok.push((item.clone(), false));
            continue;
        }

        let term_res: Result<u64, NodeError> = match item.serial {
            None => session_runtime.terminate_user_sessions(&item.user),
            Some(_) => {
                let mut ended_here = 0u64;
                let mut item_errs = Vec::new();
                for sid in &targets {
                    match session_runtime.terminate_session(&item.user, sid) {
                        Ok(()) => ended_here = ended_here.saturating_add(1),
                        Err(err) => item_errs.push(err.to_string()),
                    }
                }
                if item_errs.is_empty() {
                    Ok(ended_here)
                } else {
                    Err(NodeError::Command(item_errs.join("; ")))
                }
            }
        };

        match term_res {
            Ok(ended) => {
                total_ended = total_ended.saturating_add(ended);
                attempted_ok.push((item.clone(), true));
            }
            Err(err) => {
                eprintln!(
                    "keywarden-node: failed to terminate revoked user {} (serial={:?}): {err}",
                    item.user, item.serial
                );
                errors.push(format!("{}: {err}", item.user));
                still_pending.insert(item.clone());
            }
        }
    }

    // Re-check active sessions (with bounded polling for async logind stops, M2) to verify every
    // targeted session actually ended before clearing its pending entry or advancing cursor (F-05).
    let mut cleared_items: Vec<(PendingTermination, bool)> = Vec::new();
    let mut terminated_users = Vec::new();
    if !attempted_ok.is_empty() {
        let deadline = Instant::now() + DEFAULT_TERMINATION_VERIFY_TIMEOUT;
        let mut remaining_to_verify = attempted_ok;
        loop {
            match session_runtime.list_active_sessions() {
                Ok(after_active) => {
                    let mut next_remaining = Vec::new();
                    for (item, actually_terminated) in remaining_to_verify {
                        let remaining_targets =
                            targeted_session_ids(&item, &after_active, user_records_by_name);
                        if remaining_targets.is_empty() {
                            if !terminated_users.contains(&item.user) {
                                terminated_users.push(item.user.clone());
                            }
                            cleared_items.push((item, actually_terminated));
                        } else {
                            next_remaining.push((item, actually_terminated, remaining_targets));
                        }
                    }
                    if next_remaining.is_empty() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        for (item, _, remaining_targets) in next_remaining {
                            errors.push(format!(
                                "{}: sessions still active after termination ({})",
                                item.user,
                                remaining_targets.join(",")
                            ));
                            still_pending.insert(item);
                        }
                        break;
                    }
                    remaining_to_verify = next_remaining
                        .into_iter()
                        .map(|(i, term, _)| (i, term))
                        .collect();
                    std::thread::sleep(DEFAULT_TERMINATION_VERIFY_POLL_INTERVAL);
                }
                Err(err) => {
                    errors.push(format!("post-termination verification failed: {err}"));
                    for (item, _) in remaining_to_verify {
                        still_pending.insert(item);
                    }
                    break;
                }
            }
        }
    }

    DrainResult {
        remaining_pending: still_pending,
        cleared_items,
        terminated_users,
        total_ended,
        errors,
    }
}

/// Runs one revocation sync cycle using the system clock: fetches tombstones after
/// `last_revocation_id`, updates the KRL atomically after `sshd -t`, durably persists pending
/// terminations, verifies session termination, and advances the cursor only when confirmed.
pub fn sync_revocations_once(
    cfg: &NodeConfig,
    broker: &dyn BrokerClient,
    krl_runner: &dyn KrlRunner,
    session_runtime: &dyn SessionRuntime,
) -> Result<RevocationSyncResult, NodeError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    sync_revocations_once_at(cfg, broker, krl_runner, session_runtime, now)
}

/// Runs one revocation sync cycle at the given Unix timestamp `now` (seconds).
pub fn sync_revocations_once_at(
    cfg: &NodeConfig,
    broker: &dyn BrokerClient,
    krl_runner: &dyn KrlRunner,
    session_runtime: &dyn SessionRuntime,
    now: u64,
) -> Result<RevocationSyncResult, NodeError> {
    let lock_path = cfg.state_dir.join("revocations.lock");
    with_lock(&lock_path, || {
        let mut state = read_revocation_state(&cfg.state_dir)?;
        let feed = match broker.list_revocations(state.last_revocation_id, Some(&cfg.node)) {
            Ok(feed) => feed,
            Err(err) => {
                state.last_sync_incomplete = true;
                // Retry any persisted dirty KRL rebuild even while the broker is unreachable (R3).
                if state.krl_dirty
                    && rebuild_and_install_krl(cfg, &state.revoked_serials, krl_runner).is_ok()
                {
                    state.krl_dirty = false;
                }
                // Still scan active sessions on already-revoked serials (R1) and retry any
                // already-known pending terminations even if the broker is down, persisting
                // cleared revocation IDs / serials so they are not replayed when the broker
                // returns (F-05, F1).
                if !state.pending_terminations.is_empty() || !state.revoked_serials.is_empty() {
                    let mut user_records_by_name: BTreeMap<String, UserRecord> = BTreeMap::new();
                    let mut user_serial_login_at: BTreeMap<(String, u64), u64> = BTreeMap::new();
                    for rec in list_user_records(cfg).unwrap_or_default() {
                        if let Ok(serial) = rec.serial.parse::<u64>() {
                            user_serial_login_at
                                .entry((rec.user.clone(), serial))
                                .and_modify(|ts| *ts = (*ts).max(rec.last_login))
                                .or_insert(rec.last_login);
                        }
                        for ls in &rec.login_sessions {
                            user_serial_login_at
                                .entry((rec.user.clone(), ls.serial))
                                .and_modify(|ts| *ts = (*ts).max(ls.login_at))
                                .or_insert(ls.login_at);
                        }
                        user_records_by_name.insert(rec.user.clone(), rec);
                    }
                    let _ = enqueue_active_revoked_serial_sessions(
                        &mut state,
                        &user_records_by_name,
                        session_runtime,
                    );
                    if !state.pending_terminations.is_empty() {
                        let drained = drain_pending_terminations(
                            &state.pending_terminations,
                            &user_records_by_name,
                            session_runtime,
                        );
                        state.pending_terminations = drained.remaining_pending;
                        let remaining_db_ids: BTreeSet<u64> = state
                            .pending_terminations
                            .iter()
                            .filter(|p| p.revocation_id > 0)
                            .map(|p| p.revocation_id)
                            .collect();
                        for (item, actually_terminated) in &drained.cleared_items {
                            if item.revocation_id > state.last_revocation_id
                                && !remaining_db_ids.contains(&item.revocation_id)
                            {
                                state.applied_revocation_ids.insert(item.revocation_id);
                            }
                            if let Some(serial) = item.serial {
                                let login_at = user_serial_login_at
                                    .get(&(item.user.clone(), serial))
                                    .copied();
                                if *actually_terminated
                                    || login_at.is_none_or(|ts| {
                                        now.saturating_sub(ts) > cfg.login_grace_seconds
                                    })
                                {
                                    let cleared_at = login_at.unwrap_or(now);
                                    state
                                        .cleared_user_serials
                                        .entry(item.user.clone())
                                        .or_default()
                                        .entry(serial)
                                        .and_modify(|ts| *ts = (*ts).max(cleared_at))
                                        .or_insert(cleared_at);
                                }
                            }
                        }
                        if drained.total_ended > 0 {
                            let _ = bump_counter(
                                &cfg.state_dir,
                                CounterKind::Ended,
                                drained.total_ended,
                            );
                        }
                    }
                }
                let _ = write_revocation_state(&cfg.state_dir, &state);
                return Err(err);
            }
        };

        let mut entries = feed.entries;
        entries.sort_by_key(|e| e.id);

        let mut applied_count = 0usize;
        let mut newly_revoked_serials: BTreeMap<u64, u64> = BTreeMap::new();
        let mut processed_db_ids: BTreeSet<u64> = BTreeSet::new();
        let mut spooled_user_only: BTreeSet<String> = BTreeSet::new();
        let mut candidate_cursor = state.last_revocation_id;

        for entry in entries {
            if entry.id == 0 {
                // The broker sends a spooled revoke that has no store id yet with id 0.
                // Apply it by serial. Do not move the cursor. Skip a serial that is
                // already revoked, so each poll does not repeat the work.
                let user = match entry.user.as_deref() {
                    Some(u) if is_valid_user(u) => Some(u.to_owned()),
                    Some(u) if !u.is_empty() => {
                        log_spooled_bad_user_once(u);
                        None
                    }
                    _ => None,
                };
                match entry.serial {
                    Some(serial) => {
                        if state.revoked_serials.insert(serial) {
                            newly_revoked_serials.entry(serial).or_insert(0);
                            applied_count += 1;
                            if let Some(u) = user {
                                state.pending_terminations.insert(PendingTermination {
                                    user: u,
                                    serial: Some(serial),
                                    revocation_id: 0,
                                });
                            }
                        }
                    }
                    None => match user {
                        Some(u) => {
                            spooled_user_only.insert(u);
                        }
                        None => log_spooled_unusable_once(entry.tombstone_id.as_deref()),
                    },
                }
                continue;
            }
            // Skip DB revocations already covered by `last_revocation_id` or already applied and
            // verified terminated while an earlier revocation holds the cursor (M1).
            if entry.id <= state.last_revocation_id
                || state.applied_revocation_ids.contains(&entry.id)
            {
                if !feed.incomplete {
                    candidate_cursor = candidate_cursor.max(entry.id);
                }
                continue;
            }
            processed_db_ids.insert(entry.id);
            if !feed.incomplete {
                candidate_cursor = candidate_cursor.max(entry.id);
            }
            match entry.serial {
                Some(serial) => {
                    state.revoked_serials.insert(serial);
                    newly_revoked_serials
                        .entry(serial)
                        .and_modify(|id| *id = (*id).min(entry.id))
                        .or_insert(entry.id);
                    if let Some(user) = entry.user {
                        if is_valid_user(&user) {
                            state.pending_terminations.insert(PendingTermination {
                                user,
                                serial: Some(serial),
                                revocation_id: entry.id,
                            });
                        } else if !user.is_empty() {
                            eprintln!(
                                "keywarden-node: ignoring non-agent username '{user}' in revocation {}",
                                entry.id
                            );
                        }
                    }
                }
                None => {
                    eprintln!(
                        "keywarden-node: revocation {} has no serial, skipping KRL entry",
                        entry.id
                    );
                    if let Some(user) = entry.user {
                        if is_valid_user(&user) {
                            state.pending_terminations.insert(PendingTermination {
                                user,
                                serial: None,
                                revocation_id: entry.id,
                            });
                        } else if !user.is_empty() {
                            eprintln!(
                                "keywarden-node: ignoring non-agent username '{user}' in revocation {}",
                                entry.id
                            );
                        }
                    }
                }
            }
            applied_count += 1;
        }

        // Resolve spooled pod-wide user revocations into KRL serials before KRL build.
        let mut user_records_error: Option<NodeError> = None;
        if !spooled_user_only.is_empty() {
            match list_user_records(cfg) {
                Ok(records) => {
                    for u in &spooled_user_only {
                        let before = applied_count;
                        for rec in records.iter().filter(|r| &r.user == u) {
                            if let Ok(serial) = rec.serial.parse::<u64>() {
                                if state.revoked_serials.insert(serial) {
                                    newly_revoked_serials.entry(serial).or_insert(0);
                                    applied_count += 1;
                                }
                            }
                            for ls in &rec.login_sessions {
                                if state.revoked_serials.insert(ls.serial) {
                                    newly_revoked_serials.entry(ls.serial).or_insert(0);
                                    applied_count += 1;
                                }
                            }
                        }
                        if applied_count > before {
                            state.pending_terminations.insert(PendingTermination {
                                user: u.clone(),
                                serial: None,
                                revocation_id: 0,
                            });
                        }
                    }
                }
                Err(err) => {
                    for u in &spooled_user_only {
                        state.pending_terminations.insert(PendingTermination {
                            user: u.clone(),
                            serial: None,
                            revocation_id: 0,
                        });
                    }
                    user_records_error = Some(err);
                }
            }
        }

        // Install the KRL FIRST so no new login with a revoked serial can race past it (B1).
        // Mark `krl_dirty = true` whenever new revocations arrived or the KRL file is missing,
        // and clear it ONLY after `ssh-keygen` + `sshd -t` + atomic install succeeds so a failed
        // KRL build is always retried on subsequent ticks even for spooled `id = 0` entries (N1).
        // If KRL build/validation fails, record the error and mark sync unhealthy, but DO NOT
        // skip persisting and draining pending terminations on this tick (B4).
        if applied_count > 0 || !cfg.revoked_keys_file.exists() {
            state.krl_dirty = true;
        }
        let mut krl_error: Option<NodeError> = None;
        if state.krl_dirty {
            match rebuild_and_install_krl(cfg, &state.revoked_serials, krl_runner) {
                Ok(()) => state.krl_dirty = false,
                Err(err) => krl_error = Some(err),
            }
        }

        // AFTER KRL install, read all user records (failing closed on unreadable files, B1) and
        // compare ALL revoked serials against every user record & login_sessions entry so logins
        // that raced during KRL build are never missed (B1).
        let mut user_records_by_name: BTreeMap<String, UserRecord> = BTreeMap::new();
        let mut user_serial_login_at: BTreeMap<(String, u64), u64> = BTreeMap::new();
        match list_user_records(cfg) {
            Ok(records) => {
                for rec in records {
                    if !is_valid_user(&rec.user) {
                        continue;
                    }
                    let mut serial_latest_login: BTreeMap<u64, u64> = BTreeMap::new();
                    if let Ok(serial) = rec.serial.parse::<u64>() {
                        serial_latest_login
                            .entry(serial)
                            .and_modify(|ts| *ts = (*ts).max(rec.last_login))
                            .or_insert(rec.last_login);
                    }
                    for ls in &rec.login_sessions {
                        serial_latest_login
                            .entry(ls.serial)
                            .and_modify(|ts| *ts = (*ts).max(ls.login_at))
                            .or_insert(ls.login_at);
                    }
                    for (serial, latest_login_at) in serial_latest_login {
                        if !state.revoked_serials.contains(&serial) {
                            continue;
                        }
                        user_serial_login_at.insert((rec.user.clone(), serial), latest_login_at);
                        let already_cleared = state
                            .cleared_user_serials
                            .get(&rec.user)
                            .and_then(|m| m.get(&serial))
                            .copied()
                            .is_some_and(|cleared_at| cleared_at >= latest_login_at);
                        if !already_cleared {
                            let rev_id = newly_revoked_serials.get(&serial).copied().unwrap_or(0);
                            state.pending_terminations.insert(PendingTermination {
                                user: rec.user.clone(),
                                serial: Some(serial),
                                revocation_id: rev_id,
                            });
                        }
                    }
                    user_records_by_name.insert(rec.user.clone(), rec);
                }
            }
            Err(err) => {
                if user_records_error.is_none() {
                    user_records_error = Some(err);
                }
            }
        }

        // Directly scan active OS sessions and enqueue any live session whose resolved serial is
        // in `state.revoked_serials`, regardless of `cleared_user_serials`, so sibling or
        // staggered sessions sharing a revoked certificate can never survive (R1).
        let active_scan_error = enqueue_active_revoked_serial_sessions(
            &mut state,
            &user_records_by_name,
            session_runtime,
        )
        .err();

        // Persist revoked serials and pending terminations BEFORE attempting session termination
        // so a crash or termination failure never loses pending revocations (F-05, B4, N1).
        let sync_degraded = feed.incomplete
            || krl_error.is_some()
            || state.krl_dirty
            || user_records_error.is_some()
            || active_scan_error.is_some();
        state.last_sync_incomplete = sync_degraded;
        write_revocation_state(&cfg.state_dir, &state)?;

        let drained = drain_pending_terminations(
            &state.pending_terminations,
            &user_records_by_name,
            session_runtime,
        );
        let cleared_items = drained.cleared_items;
        let terminated_users = drained.terminated_users;
        let total_ended = drained.total_ended;
        let mut termination_errors = drained.errors;
        if let Some(err) = active_scan_error {
            if !termination_errors.contains(&err) {
                termination_errors.push(err);
            }
        }
        state.pending_terminations = drained.remaining_pending;

        // Record cleared `(user, serial)` login timestamps only after an active session was
        // actually terminated OR the login is older than `cfg.login_grace_seconds` (N2).
        // Keeping recent logins (`now - login_at <= login_grace_seconds`) un-cleared when zero
        // sessions existed yet ensures a login that finishes PAM registration moments after
        // `principals` ran is still terminated on the next tick without holding `last_revocation_id`.
        for (item, actually_terminated) in &cleared_items {
            if let Some(serial) = item.serial {
                let login_at = user_serial_login_at
                    .get(&(item.user.clone(), serial))
                    .copied();
                if *actually_terminated
                    || login_at.is_none_or(|ts| now.saturating_sub(ts) > cfg.login_grace_seconds)
                {
                    let cleared_at = login_at.unwrap_or(now);
                    state
                        .cleared_user_serials
                        .entry(item.user.clone())
                        .or_default()
                        .entry(serial)
                        .and_modify(|ts| *ts = (*ts).max(cleared_at))
                        .or_insert(cleared_at);
                }
            }
        }

        if total_ended > 0 {
            let _ = bump_counter(&cfg.state_dir, CounterKind::Ended, total_ended);
        }

        let pending_db_ids: BTreeSet<u64> = state
            .pending_terminations
            .iter()
            .filter(|p| p.revocation_id > 0)
            .map(|p| p.revocation_id)
            .collect();

        // Record DB revocation IDs above `last_revocation_id` that have been applied and confirmed
        // terminated so they are not replayed while an earlier failed user holds the cursor (M1).
        if krl_error.is_none() && !state.krl_dirty && user_records_error.is_none() {
            for id in processed_db_ids {
                if id > state.last_revocation_id && !pending_db_ids.contains(&id) {
                    state.applied_revocation_ids.insert(id);
                }
            }
            for (item, _) in &cleared_items {
                if item.revocation_id > state.last_revocation_id
                    && !pending_db_ids.contains(&item.revocation_id)
                {
                    state.applied_revocation_ids.insert(item.revocation_id);
                }
            }
        }

        // Advance the DB cursor ONLY when the feed was complete (F-11), KRL succeeded (B4), all
        // user records were readable (B1), and NEVER past any unconfirmed pending termination (F-05).
        if !sync_degraded {
            let min_pending_db_id = pending_db_ids.iter().next().copied();
            state.last_revocation_id = match min_pending_db_id {
                None => candidate_cursor,
                Some(min_id) => candidate_cursor
                    .min(min_id.saturating_sub(1))
                    .max(state.last_revocation_id),
            };
            state
                .applied_revocation_ids
                .retain(|&id| id > state.last_revocation_id);
            if state.pending_terminations.is_empty() {
                state.last_sync_ok_timestamp = now;
            }
        }

        write_revocation_state(&cfg.state_dir, &state)?;

        if let Some(err) = krl_error {
            return Err(err);
        }
        if let Some(err) = user_records_error {
            return Err(err);
        }
        if !termination_errors.is_empty() {
            return Err(NodeError::Command(format!(
                "revocation session termination incomplete: {}",
                termination_errors.join("; ")
            )));
        }

        Ok(RevocationSyncResult {
            applied_count,
            last_revocation_id: state.last_revocation_id,
            total_serials: state.revoked_serials.len(),
            terminated_users,
            pending_terminations: state.pending_terminations.len(),
            incomplete: feed.incomplete,
        })
    })
}

/// Renews on-disk expiry timestamps for active agent user records whose underlying
/// SSH grant has been extended/re-signed on the broker, without forcing a new SSH login (F-07).
///
/// Only updates existing `UserRecord` entries matching `(user, pod, session)` whose serial is
/// not in `revoked_serials`, and always clamps the renewed expiry to
/// `now + cfg.max_minutes * 60 + MAX_EXPIRY_SLACK_SECONDS`.
pub fn sync_grant_expiries_once(
    cfg: &NodeConfig,
    broker: &dyn BrokerClient,
    now: OffsetDateTime,
) -> Result<usize, NodeError> {
    let renewals = broker.list_grant_expiries(&cfg.node)?;
    if renewals.is_empty() {
        return Ok(0);
    }
    let now_secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let max_allowed = now_secs
        .saturating_add(cfg.max_minutes.saturating_mul(60))
        .saturating_add(MAX_EXPIRY_SLACK_SECONDS);

    let lock_path = cfg.state_dir.join(".lock");
    with_lock(&lock_path, || {
        let rev_state = read_revocation_state(&cfg.state_dir)?;
        let mut renewed = 0usize;
        for item in &renewals {
            if !is_valid_user(&item.user) || item.expires_at <= now_secs {
                continue;
            }
            if let Some(serial) = item.serial {
                if rev_state.revoked_serials.contains(&serial) {
                    continue;
                }
            }
            let capped_expiry = item.expires_at.min(max_allowed);
            let Some(mut rec) = read_user_record(cfg, &item.user)? else {
                continue;
            };
            if rec.pod != item.pod || rec.session != item.session {
                continue;
            }
            if let Ok(rec_serial) = rec.serial.parse::<u64>() {
                if rev_state.revoked_serials.contains(&rec_serial) {
                    continue;
                }
            }
            if rec.expires <= now_secs {
                continue;
            }
            if capped_expiry > rec.expires {
                rec.expires = capped_expiry;
                write_user_record(cfg, &rec)?;
                renewed += 1;
            }
        }
        Ok(renewed)
    })
}

/// Runs one signed node attestation pass and submits it to the local broker.
///
/// Evaluates revocation sync health (staleness, `incomplete` broker feed, and pending
/// terminations) and fails eligibility (`revoked_keys_readable = false`) when unhealthy (F-11).
///
/// `NodeAttestation` keeps its exact wire schema (`#[serde(deny_unknown_fields)]` in
/// `keywarden-signer`) for rolling-upgrade compatibility with existing verifiers (L2); sync
/// cursor, age, and health details are recorded in `attestation.json`, [`AttestResult`], and
/// Prometheus textfile metrics.
pub fn attest_once(
    cfg: &NodeConfig,
    signing_key: &SigningKey,
    prober: &dyn NodeProber,
    broker: &dyn BrokerClient,
    now: OffsetDateTime,
) -> Result<AttestResult, NodeError> {
    let probe = prober.probe(cfg)?;
    let rev_state = read_revocation_state(&cfg.state_dir)?;
    let now_ts = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let revocation_sync_age_seconds = (rev_state.last_sync_ok_timestamp > 0)
        .then(|| now_ts.saturating_sub(rev_state.last_sync_ok_timestamp));
    let revocation_sync_healthy = !rev_state.last_sync_incomplete
        && !rev_state.krl_dirty
        && rev_state.pending_terminations.is_empty()
        && revocation_sync_age_seconds
            .is_some_and(|age| age <= cfg.max_revocation_sync_age_seconds);

    let timestamp = format_utc_rfc3339(now).map_err(|e| NodeError::Attestation(e.to_string()))?;
    let attestation = NodeAttestation {
        node: cfg.node.clone(),
        ca_fingerprint: probe.ca_fingerprint,
        timestamp,
        sshd_config_ok: probe.sshd_config_ok,
        revoked_keys_readable: probe.revoked_keys_readable && revocation_sync_healthy,
        loopback_test_ok: probe.loopback_test_ok,
    };
    let token = sign_attestation(signing_key, &attestation)
        .map_err(|e| NodeError::Attestation(e.to_string()))?;
    broker.submit_attestation(&token)?;

    let prev_att = read_attestation_state(&cfg.state_dir).unwrap_or_default();
    let all_ok = attestation.sshd_config_ok
        && attestation.revoked_keys_readable
        && attestation.loopback_test_ok;
    let (broker_transport, broker_peer_url) = broker.active_transport();
    write_attestation_state(
        &cfg.state_dir,
        &AttestationState {
            last_ok_timestamp: if all_ok {
                now_ts
            } else {
                prev_att.last_ok_timestamp
            },
            revocation_cursor: rev_state.last_revocation_id,
            revocation_sync_age_seconds,
            revocation_sync_healthy,
            revocation_sync_incomplete: rev_state.last_sync_incomplete,
            pending_terminations: rev_state.pending_terminations.len(),
            broker_transport: Some(broker_transport.to_owned()),
            broker_peer_url,
        },
    )?;

    Ok(AttestResult {
        token,
        attestation,
        revocation_cursor: rev_state.last_revocation_id,
        revocation_sync_age_seconds,
        revocation_sync_healthy,
    })
}

/// Runs the production daemon loop (`keywarden node daemon`).
pub fn run_daemon_live(cfg: &NodeConfig, strict_perms: bool) -> Result<(), NodeError> {
    cleanup_stale_state_tmp_files(cfg);
    let signing_key = load_node_signing_key(&cfg.node_signing_key_file, strict_perms)?;
    let primary = UnixBrokerClient::new(&cfg.broker_node_socket);
    let session_runtime = CommandSessionRuntime::system_for_unit(&cfg.sshd_unit);
    let shutdown = Arc::new(AtomicBool::new(false));
    if cfg.peer_broker_urls.is_empty() {
        run_daemon_loop(
            cfg,
            &signing_key,
            &SystemNodeProber,
            &primary,
            &SystemKrlRunner,
            &session_runtime,
            DEFAULT_DAEMON_INTERVAL,
            &shutdown,
        );
    } else {
        let ca_verifying_key = load_ca_verifying_key(&cfg.ca_public_key_file)?;
        let mut peers = Vec::with_capacity(cfg.peer_broker_urls.len());
        for url in &cfg.peer_broker_urls {
            peers.push(PeerHttpBrokerClient::new(
                url.clone(),
                cfg.node.clone(),
                signing_key.clone(),
                ca_verifying_key,
            )?);
        }
        let broker = FailoverBrokerClient::new(primary, peers);
        eprintln!(
            "keywarden-node: configured {} peer broker relay fallback URL(s): {}",
            cfg.peer_broker_urls.len(),
            cfg.peer_broker_urls.join(", ")
        );
        run_daemon_loop(
            cfg,
            &signing_key,
            &SystemNodeProber,
            &broker,
            &SystemKrlRunner,
            &session_runtime,
            DEFAULT_DAEMON_INTERVAL,
            &shutdown,
        );
    }
    Ok(())
}

struct DeadlineBroker<'a> {
    inner: &'a dyn BrokerClient,
    deadline: Instant,
}

impl BrokerClient for DeadlineBroker<'_> {
    fn list_revocations(
        &self,
        after_id: u64,
        node: Option<&str>,
    ) -> Result<RevocationFeed, NodeError> {
        self.inner
            .list_revocations_until(after_id, node, self.deadline)
    }

    fn submit_attestation(&self, attestation: &str) -> Result<(), NodeError> {
        self.inner
            .submit_attestation_until(attestation, self.deadline)
    }

    fn list_grant_expiries(&self, node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.inner.list_grant_expiries_until(node, self.deadline)
    }

    fn list_revocations_until(
        &self,
        after_id: u64,
        node: Option<&str>,
        deadline: Instant,
    ) -> Result<RevocationFeed, NodeError> {
        self.inner
            .list_revocations_until(after_id, node, deadline.min(self.deadline))
    }

    fn submit_attestation_until(
        &self,
        attestation: &str,
        deadline: Instant,
    ) -> Result<(), NodeError> {
        self.inner
            .submit_attestation_until(attestation, deadline.min(self.deadline))
    }

    fn list_grant_expiries_until(
        &self,
        node: &str,
        deadline: Instant,
    ) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
        self.inner
            .list_grant_expiries_until(node, deadline.min(self.deadline))
    }

    fn active_transport(&self) -> (&'static str, Option<String>) {
        self.inner.active_transport()
    }
}

/// Runs the periodic revocation sync and attestation loop until `shutdown` is set.
#[allow(clippy::too_many_arguments)]
pub fn run_daemon_loop(
    cfg: &NodeConfig,
    signing_key: &SigningKey,
    prober: &dyn NodeProber,
    broker: &dyn BrokerClient,
    krl_runner: &dyn KrlRunner,
    session_runtime: &dyn SessionRuntime,
    interval: Duration,
    shutdown: &AtomicBool,
) {
    cleanup_stale_state_tmp_files(cfg);
    while !shutdown.load(Ordering::Relaxed) {
        let tick_start = Instant::now();
        let tick_budget = interval.min(DAEMON_TICK_DEADLINE_CAP);
        let tick_deadline = tick_start + tick_budget;
        // Always reserve time for attestation so revocation/expiry sync cannot starve it past
        // the 120s attestation expiry window.
        let attest_reserve = DAEMON_ATTEST_BUDGET.min(tick_budget / 2);
        let sync_deadline = tick_deadline
            .checked_sub(attest_reserve)
            .unwrap_or(tick_start);

        let rev_broker = DeadlineBroker {
            inner: broker,
            deadline: sync_deadline.min(tick_start + DAEMON_SYNC_REVOCATIONS_BUDGET),
        };
        if let Err(err) = sync_revocations_once(cfg, &rev_broker, krl_runner, session_runtime) {
            eprintln!("keywarden-node: revocation sync failed: {err}");
        }

        let exp_broker = DeadlineBroker {
            inner: broker,
            deadline: sync_deadline.min(Instant::now() + DAEMON_SYNC_EXPIRIES_BUDGET),
        };
        if let Err(err) = sync_grant_expiries_once(cfg, &exp_broker, OffsetDateTime::now_utc()) {
            eprintln!("keywarden-node: grant expiry sync failed: {err}");
        }

        let attest_broker = DeadlineBroker {
            inner: broker,
            deadline: tick_deadline,
        };
        if let Err(err) = attest_once(
            cfg,
            signing_key,
            prober,
            &attest_broker,
            OffsetDateTime::now_utc(),
        ) {
            eprintln!("keywarden-node: attestation failed: {err}");
        }

        let mut remaining = interval.saturating_sub(tick_start.elapsed());
        let step = Duration::from_millis(250);
        while !remaining.is_zero() && !shutdown.load(Ordering::Relaxed) {
            let sleep_for = remaining.min(step);
            std::thread::sleep(sleep_for);
            remaining = remaining.saturating_sub(sleep_for);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        read_user_record, write_revocation_state, write_user_record, RevocationState,
    };

    #[test]
    fn log_safe_escapes_newlines_and_truncates() {
        let shown = log_safe("a\nkeywarden-node: forged line");
        assert!(!shown.contains('\n'));
        assert!(shown.contains("\\n"));
        let long = "x".repeat(200_000);
        assert!(log_safe(&long).len() <= 64 + 2);
    }

    struct StubExpiryBroker(Vec<GrantExpiryRenewal>);

    impl BrokerClient for StubExpiryBroker {
        fn submit_attestation(&self, _attestation: &str) -> Result<(), NodeError> {
            Ok(())
        }
        fn list_revocations(
            &self,
            _after_id: u64,
            _node: Option<&str>,
        ) -> Result<RevocationFeed, NodeError> {
            Ok(RevocationFeed::default())
        }
        fn list_grant_expiries(&self, _node: &str) -> Result<Vec<GrantExpiryRenewal>, NodeError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn f07_sync_grant_expiries_renews_active_session_and_skips_revoked() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg = NodeConfig {
            node: "node-a".to_owned(),
            state_dir: dir.path().to_path_buf(),
            max_minutes: 60,
            ..NodeConfig::default()
        };
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let now_u64 = 1_800_000_000_u64;

        write_user_record(
            &cfg,
            &UserRecord {
                user: "agent-0123456789".to_owned(),
                uid: 61001,
                thread: "thr-1".to_owned(),
                pod: "pod-active".to_owned(),
                session: "sess-1".to_owned(),
                approval: "jti-1".to_owned(),
                serial: "10".to_owned(),
                key_id: "v1".to_owned(),
                node: "node-a".to_owned(),
                first_seen: now_u64,
                last_login: now_u64,
                expires: now_u64 + 300,
                login_sessions: Vec::new(),
                uid_probed: false,
            },
        )
        .expect("write active record");
        write_user_record(
            &cfg,
            &UserRecord {
                user: "agent-abcdef0123".to_owned(),
                uid: 61002,
                thread: "thr-2".to_owned(),
                pod: "pod-revoked".to_owned(),
                session: "sess-2".to_owned(),
                approval: "jti-2".to_owned(),
                serial: "20".to_owned(),
                key_id: "v1".to_owned(),
                node: "node-a".to_owned(),
                first_seen: now_u64,
                last_login: now_u64,
                expires: now_u64 + 300,
                login_sessions: Vec::new(),
                uid_probed: false,
            },
        )
        .expect("write revoked record");
        write_revocation_state(
            &cfg.state_dir,
            &RevocationState {
                last_revocation_id: 1,
                revoked_serials: BTreeSet::from([20]),
                ..RevocationState::default()
            },
        )
        .expect("write revocation state");

        let broker = StubExpiryBroker(vec![
            GrantExpiryRenewal {
                user: "agent-0123456789".to_owned(),
                pod: "pod-active".to_owned(),
                session: "sess-1".to_owned(),
                expires_at: now_u64 + 3000,
                serial: Some(11),
            },
            GrantExpiryRenewal {
                user: "agent-abcdef0123".to_owned(),
                pod: "pod-revoked".to_owned(),
                session: "sess-2".to_owned(),
                expires_at: now_u64 + 3000,
                serial: Some(20),
            },
        ]);

        let renewed = sync_grant_expiries_once(&cfg, &broker, now).expect("sync expiries");
        assert_eq!(
            renewed, 1,
            "only the non-revoked active session must be renewed"
        );

        let active_after = read_user_record(&cfg, "agent-0123456789")
            .expect("read active")
            .expect("active present");
        assert_eq!(active_after.expires, now_u64 + 3000);
        // Preserves original login serial so revoking the login cert still kills the session.
        assert_eq!(active_after.serial, "10");

        let revoked_after = read_user_record(&cfg, "agent-abcdef0123")
            .expect("read revoked")
            .expect("revoked present");
        assert_eq!(revoked_after.expires, now_u64 + 300);
    }

    #[test]
    fn rv_p5_expired_record_is_not_resurrected() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let cfg = NodeConfig {
            node: "node-a".to_owned(),
            state_dir: dir.path().to_path_buf(),
            max_minutes: 60,
            ..NodeConfig::default()
        };
        let n = 1_800_000_000_u64;
        write_user_record(
            &cfg,
            &UserRecord {
                user: "agent-0123456789".to_owned(),
                uid: 61001,
                thread: "t".to_owned(),
                pod: "p".to_owned(),
                session: "s".to_owned(),
                approval: "j".to_owned(),
                serial: "10".to_owned(),
                key_id: "v1".to_owned(),
                node: "node-a".to_owned(),
                first_seen: n - 9000,
                last_login: n - 9000,
                expires: n - 1800,
                login_sessions: Vec::new(),
                uid_probed: false,
            },
        )
        .expect("write expired record");

        let broker = StubExpiryBroker(vec![GrantExpiryRenewal {
            user: "agent-0123456789".to_owned(),
            pod: "p".to_owned(),
            session: "s".to_owned(),
            expires_at: n + 3000,
            serial: Some(11),
        }]);
        let renewed = sync_grant_expiries_once(
            &cfg,
            &broker,
            OffsetDateTime::from_unix_timestamp(n as i64).expect("ts"),
        )
        .expect("sync expiries");
        assert_eq!(renewed, 0, "expired record must never be renewed");
        let e = read_user_record(&cfg, "agent-0123456789")
            .expect("read record")
            .expect("record present")
            .expires;
        assert_eq!(
            e,
            n - 1800,
            "record that expired 30 min ago was renewed to now+{}s",
            e as i64 - n as i64
        );
    }
}
