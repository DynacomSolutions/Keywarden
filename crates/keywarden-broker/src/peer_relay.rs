//! Ed25519-authenticated HTTP/1.1 peer-relay server for remote `keywarden-node` daemons.
//!
//! When `k3s.service` is stopped on a node, its local `/run/keywarden-node/node.sock` goes away.
//! The node daemon fails over to peer brokers listening on this cluster-private/Tailscale-private
//! HTTP endpoint, signing every request with its existing `/etc/keywarden-node/node.key` Ed25519
//! key. Every request is verified against `node-keys.json`, bound to the claimed node name, and
//! protected against replay via a bounded timestamp window and `(node, nonce)` cache.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use keywarden_signer::{
    extract_paseto_footer_kid, verify_peer_request, DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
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
/// Maximum bytes in the request line or in any single header line.
const MAX_LINE_BYTES: u64 = 8 * 1024;
/// Maximum number of header lines.
const MAX_HEADERS: usize = 64;
/// Maximum allowed JSON body size for peer-relay POST requests (64 KiB).
const MAX_PEER_BODY_BYTES: usize = 64 * 1024;
/// Deadline for reading request head and body.
const READ_DEADLINE: Duration = Duration::from_secs(5);
/// Hard cap on cached replay nonces so memory stays bounded under flood traffic.
const MAX_REPLAY_NONCES: usize = 65_536;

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

/// Bounded in-memory replay cache keyed by `(node, nonce)` with Unix-timestamp expiry.
#[derive(Debug, Default)]
pub struct PeerNonceCache {
    entries: Mutex<HashMap<(String, String), i64>>,
    max_entries: usize,
}

impl PeerNonceCache {
    /// Creates a replay cache holding at most `max_entries` live nonces.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Records `(node, nonce)` expiring at `now_unix + ttl_secs`.
    ///
    /// Returns `false` if this `(node, nonce)` was already seen within its live window, or if the
    /// cache is completely saturated with unexpired entries.
    pub fn check_and_insert(&self, node: &str, nonce: &str, now_unix: i64, ttl_secs: i64) -> bool {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let key = (node.to_owned(), nonce.to_owned());
        if let Some(&seen_until) = map.get(&key) {
            if seen_until >= now_unix {
                return false;
            }
        }
        if map.len() >= self.max_entries {
            map.retain(|_, exp| *exp >= now_unix);
            if map.len() >= self.max_entries {
                return false;
            }
        }
        map.insert(key, now_unix.saturating_add(ttl_secs.max(1)));
        true
    }
}

/// Optional TCP/HTTP peer-relay listener for remote `keywarden-node` daemons.
#[derive(Debug)]
pub struct PeerRelayHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<BrokerService>,
    nonces: Arc<PeerNonceCache>,
    max_age_secs: i64,
    skew_secs: i64,
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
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
            max_age_secs,
            skew_secs,
            fatal_shutdown: None,
            fatal_drain_grace: FATAL_DRAIN_GRACE,
        })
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

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves peer-relay requests until `shutdown` fires, then drains in-flight requests.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_PEER_CONNS));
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
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let nonces = Arc::clone(&self.nonces);
                            let max_age = self.max_age_secs;
                            let skew = self.skew_secs;
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_peer_conn(stream, peer_addr, svc, nonces, max_age, skew).await;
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
        if is_fatal_shutdown {
            let _ = tokio::time::timeout(self.fatal_drain_grace, async {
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
                    eprintln!("keywarden-broker: peer-relay rejected {op} from {peer_addr}: {e}");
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

            if !nonces.check_and_insert(&verified.node, &verified.nonce, now_unix, replay_ttl) {
                service.metrics().record_peer_relay_request(op, "replay");
                eprintln!(
                    "keywarden-broker: peer-relay rejected replayed nonce for node '{}' from {peer_addr}",
                    verified.node
                );
                let _ = write_json_error(
                    &mut stream,
                    "401 Unauthorized",
                    "replayed_nonce",
                    false,
                    "replayed request nonce",
                )
                .await;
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
                    service.metrics().record_peer_relay_request(op, "ok");
                    service
                        .metrics()
                        .observe_request("peer", op, t0.elapsed().as_secs_f64());
                    let body = serde_json::json!({
                        "ok": true,
                        "attestation": attestation,
                    });
                    let _ = write_json_ok(&mut stream, &body).await;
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
                    eprintln!("keywarden-broker: peer-relay rejected {op} from {peer_addr}: {e}");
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

            if !nonces.check_and_insert(&verified.node, &verified.nonce, now_unix, replay_ttl) {
                service.metrics().record_peer_relay_request(op, "replay");
                let _ = write_json_error(
                    &mut stream,
                    "401 Unauthorized",
                    "replayed_nonce",
                    false,
                    "replayed request nonce",
                )
                .await;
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
                    service.metrics().record_peer_relay_request(op, "ok");
                    service
                        .metrics()
                        .observe_request("peer", op, t0.elapsed().as_secs_f64());
                    let body = serde_json::json!({
                        "ok": true,
                        "revocations": page.revocations,
                        "has_more": page.has_more,
                        "next_cursor": page.next_cursor,
                        "incomplete": page.incomplete,
                        "next_spool_cursor": page.next_spool_cursor,
                    });
                    let _ = write_json_ok(&mut stream, &body).await;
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
                    eprintln!("keywarden-broker: peer-relay rejected {op} from {peer_addr}: {e}");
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

            if !nonces.check_and_insert(&verified.node, &verified.nonce, now_unix, replay_ttl) {
                service.metrics().record_peer_relay_request(op, "replay");
                let _ = write_json_error(
                    &mut stream,
                    "401 Unauthorized",
                    "replayed_nonce",
                    false,
                    "replayed request nonce",
                )
                .await;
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
                    service.metrics().record_peer_relay_request(op, "ok");
                    service
                        .metrics()
                        .observe_request("peer", op, t0.elapsed().as_secs_f64());
                    let body = serde_json::json!({
                        "ok": true,
                        "expiries": expiries,
                    });
                    let _ = write_json_ok(&mut stream, &body).await;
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
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await
}
