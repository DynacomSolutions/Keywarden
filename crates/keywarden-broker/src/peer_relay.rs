//! Ed25519-authenticated HTTP/1.1 peer-relay server for remote `keywarden-node` daemons.
//!
//! When `k3s.service` is stopped on a node, its local `/run/keywarden-node/node.sock` goes away.
//! The node daemon fails over to peer brokers listening on this cluster-private/Tailscale-private
//! HTTP endpoint, signing every request with its existing `/etc/keywarden-node/node.key` Ed25519
//! key. Every request is verified against `node-keys.json`, bound to the claimed node name, and
//! protected against replay via a bounded timestamp window and `(node, nonce)` cache.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use keywarden_signer::{
    extract_paseto_footer_kid, log_safe, verify_peer_request, DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
    DEFAULT_PEER_REQUEST_SKEW_SECONDS,
};
use keywarden_token::accept::{
    classify_tcp_accept_error, AcceptBackoff, AcceptErrorClass, FATAL_DRAIN_GRACE,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::error::BrokerError;
use crate::service::BrokerService;

/// Maximum concurrent peer-relay HTTP connections.
const MAX_PEER_CONNS: usize = 64;
/// Maximum concurrent peer-relay HTTP connections per source IP (slowloris protection).
const MAX_PEER_CONNS_PER_IP: usize = 8;
/// Maximum bytes in the request line or in any single header line.
const MAX_LINE_BYTES: u64 = 8 * 1024;
/// Maximum number of header lines.
const MAX_HEADERS: usize = 64;
/// Maximum allowed JSON body size for peer-relay POST requests (64 KiB).
const MAX_PEER_BODY_BYTES: usize = 64 * 1024;
/// Deadline for reading request head and body.
const READ_DEADLINE: Duration = Duration::from_secs(5);
/// Deadline for writing an HTTP response.
const WRITE_DEADLINE: Duration = Duration::from_secs(5);
/// Bounded grace period for draining in-flight peer-relay connections on normal shutdown.
const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(5);
/// Hard cap on cached replay nonces so memory stays bounded under flood traffic.
const MAX_REPLAY_NONCES: usize = 65_536;
/// Default per-node quota in `PeerNonceCache` so one node cannot starve others.
const DEFAULT_MAX_NONCES_PER_NODE: usize = 256;

/// JSON wrapper sent to all `POST /v1/peer/*` endpoints.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEnvelopeBody {
    token: String,
}

/// Inner payload for `POST /v1/peer/attestation`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerAttestationPayload {
    attestation: String,
}

/// Inner payload for `POST /v1/peer/revocations`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRevocationsPayload {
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
}

/// Inner payload for `POST /v1/peer/grant-expiries`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerGrantExpiriesPayload {
    node: String,
}

#[derive(Debug, Serialize)]
struct PeerErrorBody<'a> {
    ok: bool,
    code: &'a str,
    retryable: bool,
    error: String,
}

/// Outcome of checking and recording a `(node, nonce)` pair in [`PeerNonceCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceCheck {
    /// Nonce is fresh and has been recorded.
    Accepted,
    /// Nonce was already seen for this node within its live TTL window.
    Replay,
    /// This node has already filled its per-node quota of live nonces.
    QuotaExceeded,
    /// The global nonce cache is full of unexpired entries.
    CacheFull,
}

#[derive(Debug, Default)]
struct NonceCacheState {
    entries: HashMap<(String, String), i64>,
    per_node_counts: HashMap<String, usize>,
}

/// Bounded in-memory replay cache keyed by `(node, nonce)` with per-node quotas and Unix-timestamp expiry.
#[derive(Debug, Default)]
pub struct PeerNonceCache {
    state: Mutex<NonceCacheState>,
    max_entries: usize,
    max_per_node: usize,
}

impl PeerNonceCache {
    /// Creates a replay cache holding at most `max_entries` live nonces globally, with a default
    /// per-node quota of [`DEFAULT_MAX_NONCES_PER_NODE`] (clamped to `max_entries`).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        let max_entries = max_entries.max(1);
        Self::with_per_node_quota(max_entries, DEFAULT_MAX_NONCES_PER_NODE.min(max_entries))
    }

    /// Creates a replay cache with explicit global and per-node live nonce quotas.
    #[must_use]
    pub fn with_per_node_quota(max_entries: usize, max_per_node: usize) -> Self {
        let max_entries = max_entries.max(1);
        let max_per_node = max_per_node.clamp(1, max_entries);
        Self {
            state: Mutex::new(NonceCacheState::default()),
            max_entries,
            max_per_node,
        }
    }

    /// Records `(node, nonce)` expiring at `now_unix + ttl_secs`.
    pub fn check_and_insert(
        &self,
        node: &str,
        nonce: &str,
        now_unix: i64,
        ttl_secs: i64,
    ) -> NonceCheck {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let key = (node.to_owned(), nonce.to_owned());
        if let Some(&seen_until) = st.entries.get(&key) {
            if seen_until >= now_unix {
                return NonceCheck::Replay;
            }
            // Expired entry for this exact key: remove and decrement count before re-inserting.
            st.entries.remove(&key);
            if let Some(c) = st.per_node_counts.get_mut(node) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    st.per_node_counts.remove(node);
                }
            }
        }

        let node_count = st.per_node_counts.get(node).copied().unwrap_or(0);
        if node_count >= self.max_per_node {
            prune_expired_for_node(&mut st, node, now_unix);
            let after_prune = st.per_node_counts.get(node).copied().unwrap_or(0);
            if after_prune >= self.max_per_node {
                return NonceCheck::QuotaExceeded;
            }
        }

        if st.entries.len() >= self.max_entries {
            prune_all_expired(&mut st, now_unix);
            if st.entries.len() >= self.max_entries {
                return NonceCheck::CacheFull;
            }
        }

        st.entries
            .insert(key, now_unix.saturating_add(ttl_secs.max(1)));
        *st.per_node_counts.entry(node.to_owned()).or_insert(0) += 1;
        NonceCheck::Accepted
    }
}

fn prune_expired_for_node(st: &mut NonceCacheState, node: &str, now_unix: i64) {
    let mut removed = 0usize;
    st.entries.retain(|(n, _), exp| {
        if n == node && *exp < now_unix {
            removed += 1;
            false
        } else {
            true
        }
    });
    if removed > 0 {
        if let Some(c) = st.per_node_counts.get_mut(node) {
            *c = c.saturating_sub(removed);
            if *c == 0 {
                st.per_node_counts.remove(node);
            }
        }
    }
}

fn prune_all_expired(st: &mut NonceCacheState, now_unix: i64) {
    let mut removed_by_node: HashMap<String, usize> = HashMap::new();
    st.entries.retain(|(n, _), exp| {
        if *exp < now_unix {
            *removed_by_node.entry(n.clone()).or_insert(0) += 1;
            false
        } else {
            true
        }
    });
    for (node, count) in removed_by_node {
        if let Some(c) = st.per_node_counts.get_mut(&node) {
            *c = c.saturating_sub(count);
            if *c == 0 {
                st.per_node_counts.remove(&node);
            }
        }
    }
}

/// Per-source-IP concurrent connection limiter guarding against unauthenticated slowloris floods.
#[derive(Debug)]
struct PeerIpLimiter {
    counts: Mutex<HashMap<IpAddr, usize>>,
    max_per_ip: usize,
}

impl PeerIpLimiter {
    fn new(max_per_ip: usize) -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            max_per_ip: max_per_ip.max(1),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(IpConnGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

struct IpConnGuard {
    limiter: Arc<PeerIpLimiter>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = counts.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Optional TCP/HTTP peer-relay listener for remote `keywarden-node` daemons.
#[derive(Debug)]
pub struct PeerRelayHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<BrokerService>,
    nonces: Arc<PeerNonceCache>,
    audience: String,
    max_age_secs: i64,
    skew_secs: i64,
    max_conns_per_ip: usize,
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
    shutdown_drain_grace: Duration,
}

impl PeerRelayHttpServer {
    /// Binds the peer-relay HTTP listener on `addr` (use `127.0.0.1:0` in tests).
    pub async fn bind(addr: SocketAddr, service: Arc<BrokerService>) -> Result<Self, BrokerError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| BrokerError::Io(format!("bind peer-relay listener '{addr}': {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| BrokerError::Io(format!("peer-relay listener local_addr: {e}")))?;
        let max_age_secs = service
            .attestation_max_age_seconds()
            .clamp(1, DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS);
        let skew_secs = service
            .attestation_clock_skew_seconds()
            .clamp(0, DEFAULT_PEER_REQUEST_SKEW_SECONDS);
        Ok(Self {
            listener,
            local_addr,
            service,
            nonces: Arc::new(PeerNonceCache::new(MAX_REPLAY_NONCES)),
            audience: local_addr.to_string(),
            max_age_secs,
            skew_secs,
            max_conns_per_ip: MAX_PEER_CONNS_PER_IP,
            fatal_shutdown: None,
            fatal_drain_grace: FATAL_DRAIN_GRACE,
            shutdown_drain_grace: SHUTDOWN_DRAIN_GRACE,
        })
    }

    /// Sets the expected signed `aud` claim binding peer requests to this broker.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        let aud = audience.into();
        if !aud.trim().is_empty() {
            self.audience = aud.trim().to_owned();
        }
        self
    }

    /// Overrides the per-node nonce cache (useful for tests exercising quota exhaustion).
    #[must_use]
    pub fn with_nonce_cache(mut self, nonces: Arc<PeerNonceCache>) -> Self {
        self.nonces = nonces;
        self
    }

    /// Overrides the maximum concurrent connections allowed from a single source IP.
    #[must_use]
    pub fn with_max_conns_per_ip(mut self, max_conns_per_ip: usize) -> Self {
        self.max_conns_per_ip = max_conns_per_ip.max(1);
        self
    }

    /// Configures a shared shutdown sender and fatal-shutdown flag updated on fatal accept error.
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

    /// Overrides the bounded drain grace period used on normal shutdown.
    #[must_use]
    pub fn with_shutdown_drain_grace(mut self, grace: Duration) -> Self {
        self.shutdown_drain_grace = grace;
        self
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the configured audience checked on incoming peer-relay requests.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Serves peer-relay requests until `shutdown` fires, then drains in-flight requests.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_PEER_CONNS));
        let ip_limiter = Arc::new(PeerIpLimiter::new(self.max_conns_per_ip));
        let audience = Arc::new(self.audience);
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
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            backoff.reset();
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                self.service.metrics().record_peer_relay_request("accept", "conn_limit");
                                continue;
                            };
                            let Some(ip_guard) = ip_limiter.try_acquire(peer_addr.ip()) else {
                                self.service.metrics().record_peer_relay_request("accept", "ip_conn_limit");
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let nonces = Arc::clone(&self.nonces);
                            let aud = Arc::clone(&audience);
                            let max_age = self.max_age_secs;
                            let skew = self.skew_secs;
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_guard = ip_guard;
                                handle_peer_conn(stream, peer_addr, svc, nonces, &aud, max_age, skew).await;
                            });
                        }
                        Err(e) => match classify_tcp_accept_error(&e) {
                            AcceptErrorClass::Transient => {
                                let delay = backoff.next_delay();
                                eprintln!(
                                    "keywarden-broker: warning: peer-relay transient accept error ({e}); backing off {}ms",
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
                                if let Some((tx, flag)) = &self.fatal_shutdown {
                                    flag.store(true, Ordering::Release);
                                    let _ = tx.send(true);
                                }
                                eprintln!("keywarden-broker: error: peer-relay fatal accept error: {e}");
                                break Err(BrokerError::Io(format!("peer-relay accept error: {e}")));
                            }
                        }
                    }
                }
            }
        };

        drop(self.listener);
        let is_fatal_shutdown = result.is_err()
            || self
                .fatal_shutdown
                .as_ref()
                .is_some_and(|(_, flag)| flag.load(Ordering::Acquire));
        let drain_grace = if is_fatal_shutdown {
            self.fatal_drain_grace
        } else {
            self.shutdown_drain_grace
        };
        let _ = tokio::time::timeout(drain_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if !tasks.is_empty() {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        result
    }
}

enum ReadError {
    TooLarge,
    LengthRequired,
    BadRequest(&'static str),
    Closed,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_bounded_line<R>(reader: &mut BufReader<R>) -> Result<String, ReadError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut line = String::new();
    let n = (&mut *reader)
        .take(MAX_LINE_BYTES + 1)
        .read_line(&mut line)
        .await
        .map_err(|_| ReadError::Closed)?;
    if n == 0 {
        return Err(ReadError::Closed);
    }
    if n as u64 > MAX_LINE_BYTES {
        return Err(ReadError::TooLarge);
    }
    if !line.ends_with('\n') {
        return Err(ReadError::Closed);
    }
    Ok(line)
}

async fn read_http_request<R>(reader: &mut BufReader<R>) -> Result<ParsedHttpRequest, ReadError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let request_line = read_bounded_line(reader).await?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    loop {
        if header_count > MAX_HEADERS {
            return Err(ReadError::TooLarge);
        }
        let hdr = read_bounded_line(reader).await?;
        if hdr == "\r\n" || hdr == "\n" {
            break;
        }
        header_count += 1;
        if let Some((k, v)) = hdr.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(ReadError::BadRequest("duplicate Content-Length header"));
                }
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| ReadError::BadRequest("invalid Content-Length"))?;
                if parsed > MAX_PEER_BODY_BYTES {
                    return Err(ReadError::TooLarge);
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if chunked {
        return Err(ReadError::BadRequest("chunked encoding not supported"));
    }

    let body = if method == "POST" {
        let len = content_length.ok_or(ReadError::LengthRequired)?;
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|_| ReadError::Closed)?;
        }
        buf
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest { method, path, body })
}

async fn handle_peer_conn(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    service: Arc<BrokerService>,
    nonces: Arc<PeerNonceCache>,
    audience: &str,
    max_age_secs: i64,
    skew_secs: i64,
) {
    let req = {
        let mut reader = BufReader::new(&mut stream);
        match tokio::time::timeout(READ_DEADLINE, read_http_request(&mut reader)).await {
            Ok(Ok(req)) => req,
            Ok(Err(ReadError::TooLarge)) => {
                let _ = write_json_error(
                    &mut stream,
                    "413 Payload Too Large",
                    "payload_too_large",
                    false,
                    "request too large",
                )
                .await;
                return;
            }
            Ok(Err(ReadError::LengthRequired)) => {
                let _ = write_json_error(
                    &mut stream,
                    "411 Length Required",
                    "length_required",
                    false,
                    "Content-Length header required",
                )
                .await;
                return;
            }
            Ok(Err(ReadError::BadRequest(msg))) => {
                let _ = write_json_error(
                    &mut stream,
                    "400 Bad Request",
                    "invalid_request",
                    false,
                    msg,
                )
                .await;
                return;
            }
            Ok(Err(ReadError::Closed)) | Err(_) => return,
        }
    };

    if req.path == "/healthz" {
        if req.method == "GET" || req.method == "HEAD" {
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                req.method == "HEAD",
            )
            .await;
        } else {
            let _ = write_json_error(
                &mut stream,
                "405 Method Not Allowed",
                "method_not_allowed",
                false,
                "method not allowed",
            )
            .await;
        }
        return;
    }

    let op = match req.path.as_str() {
        "/v1/peer/attestation" => "submit_attestation",
        "/v1/peer/revocations" => "list_revocations",
        "/v1/peer/grant-expiries" => "list_grant_expiries",
        _ => {
            let _ = write_json_error(
                &mut stream,
                "404 Not Found",
                "not_found",
                false,
                "not found",
            )
            .await;
            return;
        }
    };

    if req.method != "POST" {
        let _ = write_json_error(
            &mut stream,
            "405 Method Not Allowed",
            "method_not_allowed",
            false,
            "POST required",
        )
        .await;
        return;
    }

    let t0 = Instant::now();
    let wrap: PeerEnvelopeBody = match serde_json::from_slice(&req.body) {
        Ok(w) => w,
        Err(e) => {
            service
                .metrics()
                .record_peer_relay_request(op, "bad_request");
            let _ = write_json_error(
                &mut stream,
                "400 Bad Request",
                "invalid_request",
                false,
                &format!("invalid JSON body: {e}"),
            )
            .await;
            return;
        }
    };

    let now = service.current_time();
    let now_unix = now.unix_timestamp();
    let replay_ttl = max_age_secs.saturating_add(skew_secs).max(1);

    match op {
        "submit_attestation" => {
            let verified = match verify_peer_request::<PeerAttestationPayload>(
                &wrap.token,
                "submit_attestation",
                audience,
                service.node_keys(),
                now,
                max_age_secs,
                skew_secs,
            ) {
                Ok(v) => v,
                Err(e) => {
                    service
                        .metrics()
                        .record_peer_relay_request(op, "auth_failed");
                    eprintln!(
                        "keywarden-broker: peer-relay rejected {op} from {peer_addr}: {}",
                        log_safe(&e.to_string())
                    );
                    let _ = write_json_error(
                        &mut stream,
                        e.http_status(),
                        e.code(),
                        false,
                        &e.to_string(),
                    )
                    .await;
                    return;
                }
            };

            if !check_nonce_or_reply(
                &mut stream,
                &service,
                &nonces,
                op,
                &verified.node,
                &verified.nonce,
                peer_addr,
                now_unix,
                replay_ttl,
            )
            .await
            {
                return;
            }

            // Ensure the inner attestation token belongs to the same authenticated node.
            if let Some(att_node) = extract_paseto_footer_kid(&verified.payload.attestation) {
                if att_node != verified.node {
                    service
                        .metrics()
                        .record_peer_relay_request(op, "node_mismatch");
                    let _ = write_json_error(
                        &mut stream,
                        "403 Forbidden",
                        "node_mismatch",
                        false,
                        "attestation node does not match authenticated peer node",
                    )
                    .await;
                    return;
                }
            }

            match service
                .submit_attestation(&verified.payload.attestation)
                .await
            {
                Ok(attestation) => {
                    let body = serde_json::json!({
                        "ok": true,
                        "attestation": attestation,
                    });
                    write_signed_json_ok(
                        &mut stream,
                        &service,
                        op,
                        &verified.node,
                        &verified.nonce,
                        body,
                        t0,
                    )
                    .await;
                }
                Err(e) => {
                    service.metrics().record_peer_relay_request(op, "error");
                    let status = broker_error_http_status(&e);
                    let _ = write_json_error(
                        &mut stream,
                        status,
                        e.code(),
                        e.is_retryable(),
                        &e.to_string(),
                    )
                    .await;
                }
            }
        }
        "list_revocations" => {
            let verified = match verify_peer_request::<PeerRevocationsPayload>(
                &wrap.token,
                "list_revocations",
                audience,
                service.node_keys(),
                now,
                max_age_secs,
                skew_secs,
            ) {
                Ok(v) => v,
                Err(e) => {
                    service
                        .metrics()
                        .record_peer_relay_request(op, "auth_failed");
                    eprintln!(
                        "keywarden-broker: peer-relay rejected {op} from {peer_addr}: {}",
                        log_safe(&e.to_string())
                    );
                    let _ = write_json_error(
                        &mut stream,
                        e.http_status(),
                        e.code(),
                        false,
                        &e.to_string(),
                    )
                    .await;
                    return;
                }
            };

            if !check_nonce_or_reply(
                &mut stream,
                &service,
                &nonces,
                op,
                &verified.node,
                &verified.nonce,
                peer_addr,
                now_unix,
                replay_ttl,
            )
            .await
            {
                return;
            }

            if let Some(claimed) = verified.payload.node.as_deref() {
                if claimed != verified.node {
                    service
                        .metrics()
                        .record_peer_relay_request(op, "node_mismatch");
                    let _ = write_json_error(
                        &mut stream,
                        "403 Forbidden",
                        "node_mismatch",
                        false,
                        "requested node does not match authenticated peer node",
                    )
                    .await;
                    return;
                }
            }

            match service
                .list_revocations_page_with_spool(
                    verified.payload.after_id,
                    Some(&verified.node),
                    verified.payload.limit,
                    verified.payload.max_bytes,
                    verified.payload.spool_cursor.as_deref(),
                )
                .await
            {
                Ok(page) => {
                    let body = serde_json::json!({
                        "ok": true,
                        "revocations": page.revocations,
                        "has_more": page.has_more,
                        "next_cursor": page.next_cursor,
                        "incomplete": page.incomplete,
                        "next_spool_cursor": page.next_spool_cursor,
                    });
                    write_signed_json_ok(
                        &mut stream,
                        &service,
                        op,
                        &verified.node,
                        &verified.nonce,
                        body,
                        t0,
                    )
                    .await;
                }
                Err(e) => {
                    service.metrics().record_peer_relay_request(op, "error");
                    let status = broker_error_http_status(&e);
                    let _ = write_json_error(
                        &mut stream,
                        status,
                        e.code(),
                        e.is_retryable(),
                        &e.to_string(),
                    )
                    .await;
                }
            }
        }
        "list_grant_expiries" => {
            let verified = match verify_peer_request::<PeerGrantExpiriesPayload>(
                &wrap.token,
                "list_grant_expiries",
                audience,
                service.node_keys(),
                now,
                max_age_secs,
                skew_secs,
            ) {
                Ok(v) => v,
                Err(e) => {
                    service
                        .metrics()
                        .record_peer_relay_request(op, "auth_failed");
                    eprintln!(
                        "keywarden-broker: peer-relay rejected {op} from {peer_addr}: {}",
                        log_safe(&e.to_string())
                    );
                    let _ = write_json_error(
                        &mut stream,
                        e.http_status(),
                        e.code(),
                        false,
                        &e.to_string(),
                    )
                    .await;
                    return;
                }
            };

            if !check_nonce_or_reply(
                &mut stream,
                &service,
                &nonces,
                op,
                &verified.node,
                &verified.nonce,
                peer_addr,
                now_unix,
                replay_ttl,
            )
            .await
            {
                return;
            }

            if verified.payload.node != verified.node {
                service
                    .metrics()
                    .record_peer_relay_request(op, "node_mismatch");
                let _ = write_json_error(
                    &mut stream,
                    "403 Forbidden",
                    "node_mismatch",
                    false,
                    "requested node does not match authenticated peer node",
                )
                .await;
                return;
            }

            match service.list_grant_expiries(&verified.node).await {
                Ok(expiries) => {
                    let body = serde_json::json!({
                        "ok": true,
                        "expiries": expiries,
                    });
                    write_signed_json_ok(
                        &mut stream,
                        &service,
                        op,
                        &verified.node,
                        &verified.nonce,
                        body,
                        t0,
                    )
                    .await;
                }
                Err(e) => {
                    service.metrics().record_peer_relay_request(op, "error");
                    let status = broker_error_http_status(&e);
                    let _ = write_json_error(
                        &mut stream,
                        status,
                        e.code(),
                        e.is_retryable(),
                        &e.to_string(),
                    )
                    .await;
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn check_nonce_or_reply(
    stream: &mut TcpStream,
    service: &BrokerService,
    nonces: &PeerNonceCache,
    op: &str,
    node: &str,
    nonce: &str,
    peer_addr: SocketAddr,
    now_unix: i64,
    replay_ttl: i64,
) -> bool {
    match nonces.check_and_insert(node, nonce, now_unix, replay_ttl) {
        NonceCheck::Accepted => true,
        NonceCheck::Replay => {
            service.metrics().record_peer_relay_request(op, "replay");
            eprintln!(
                "keywarden-broker: peer-relay rejected replayed nonce for node {} from {peer_addr}",
                log_safe(node)
            );
            let _ = write_json_error(
                stream,
                "401 Unauthorized",
                "replayed_nonce",
                false,
                "replayed request nonce",
            )
            .await;
            false
        }
        NonceCheck::QuotaExceeded | NonceCheck::CacheFull => {
            service
                .metrics()
                .record_peer_relay_request(op, "nonce_cache_full");
            eprintln!(
                "keywarden-broker: peer-relay nonce cache full for node {} from {peer_addr}",
                log_safe(node)
            );
            let _ = write_json_error(
                stream,
                "503 Service Unavailable",
                "nonce_cache_full",
                true,
                "peer replay nonce cache capacity exceeded; retry later",
            )
            .await;
            false
        }
    }
}

async fn write_signed_json_ok(
    stream: &mut TcpStream,
    service: &BrokerService,
    op: &str,
    node: &str,
    nonce: &str,
    payload: serde_json::Value,
    t0: Instant,
) {
    match service.sign_peer_response(nonce, op, node, payload).await {
        Ok(signed) => {
            service.metrics().record_peer_relay_request(op, "ok");
            service
                .metrics()
                .observe_request("peer", op, t0.elapsed().as_secs_f64());
            let _ = write_json_ok(stream, &signed).await;
        }
        Err(e) => {
            service.metrics().record_peer_relay_request(op, "error");
            eprintln!(
                "keywarden-broker: peer-relay failed to sign {op} response for node {}: {}",
                log_safe(node),
                log_safe(&e.to_string())
            );
            let _ = write_json_error(
                stream,
                "503 Service Unavailable",
                "signer_unavailable",
                true,
                "failed to sign peer response",
            )
            .await;
        }
    }
}

fn broker_error_http_status(err: &BrokerError) -> &'static str {
    if err.is_retryable() {
        "503 Service Unavailable"
    } else if matches!(err, BrokerError::InvalidAttestation(_)) {
        "401 Unauthorized"
    } else if matches!(
        err,
        BrokerError::UnauthorizedPeer(_) | BrokerError::NodeError(_)
    ) {
        "403 Forbidden"
    } else {
        "400 Bad Request"
    }
}

async fn write_json_ok<T: Serialize>(stream: &mut TcpStream, body: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{\"ok\":true}".to_vec());
    write_response(stream, "200 OK", "application/json", &bytes, false).await
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: &str,
    code: &str,
    retryable: bool,
    error: &str,
) -> std::io::Result<()> {
    let body = PeerErrorBody {
        ok: false,
        code,
        retryable,
        error: error.to_owned(),
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    write_response(stream, status, "application/json", &bytes, false).await
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(WRITE_DEADLINE, async {
        stream.write_all(header.as_bytes()).await?;
        if !head_only {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "peer-relay write timed out"))?
}
