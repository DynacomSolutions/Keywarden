//! Built-in private HTTP server for Keywarden approval, status and revoke cards.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::broker::{
    validate_grant_scope, ApprovePendingRequest, BrokerClient, BrokerError, DenyPendingRequest,
    GrantScope, RevokeRequest,
};
use crate::cards::{ApprovalCard, RequestCard, RevokeCard, StatusCard, CARD_VERSION};
use crate::metrics::Metrics;

/// Default listen address for `keywarden-mcp web`.
pub const DEFAULT_WEB_LISTEN: &str = "127.0.0.1:8080";

const INDEX_HTML: &str = include_str!("assets/index.html");
const STYLE_CSS: &str = include_str!("assets/style.css");
const APP_JS: &str = include_str!("assets/app.js");

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONNS: usize = 64;
const MAX_ID_LEN: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// Configuration for [`WebServer`].
#[derive(Debug, Clone)]
pub struct WebConfig {
    /// Listen address, for example `127.0.0.1:8080` or `127.0.0.1:0`.
    pub listen_addr: String,
    /// Optional external base URL used for deep links inside cards.
    pub base_url: Option<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_WEB_LISTEN.to_owned(),
            base_url: None,
        }
    }
}

/// Lightweight HTTP/1.1 server for the built-in Keywarden card UI.
#[derive(Debug)]
pub struct WebServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    broker: Arc<dyn BrokerClient>,
    metrics: Arc<Metrics>,
    base_url: Option<String>,
}

/// Handle to a [`WebServer`] running on a background thread.
#[derive(Debug)]
pub struct WebServerHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl WebServerHandle {
    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals the server thread to stop and waits for it to exit.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WebServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
    #[serde(default)]
    approver: Option<String>,
    #[serde(default)]
    minutes: Option<u32>,
    #[serde(default)]
    grant_scope: GrantScope,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    target_threads: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyBody {
    #[serde(default)]
    approver: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

impl WebServer {
    /// Binds the TCP listener for the built-in web UI.
    pub fn bind(
        config: WebConfig,
        broker: Arc<dyn BrokerClient>,
        metrics: Arc<Metrics>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(&config.listen_addr)?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            broker,
            metrics,
            base_url: config.base_url,
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the HTTP server in the foreground until an unrecoverable accept error occurs.
    pub fn serve(self) -> std::io::Result<()> {
        let stop = Arc::new(AtomicBool::new(false));
        self.serve_until(stop);
        Ok(())
    }

    /// Spawns the HTTP server on a background thread and returns a shutdown handle.
    #[must_use]
    pub fn spawn(self) -> WebServerHandle {
        let local_addr = self.local_addr;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let join = thread::spawn(move || {
            self.serve_until(stop_clone);
        });
        WebServerHandle {
            local_addr,
            stop,
            join: Some(join),
        }
    }

    fn serve_until(self, stop: Arc<AtomicBool>) {
        let active_conns = Arc::new(AtomicUsize::new(0));
        for incoming in self.listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else {
                continue;
            };
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Some(guard) = ConnectionGuard::try_acquire(&active_conns, MAX_CONNS) else {
                let resp = json_response(
                    503,
                    "Service Unavailable",
                    &json!({ "error": "too many concurrent connections" }),
                );
                self.metrics.record_web_request("overloaded", resp.status);
                let _ = write_http_response(&mut stream, &resp);
                continue;
            };
            let broker = Arc::clone(&self.broker);
            let metrics = Arc::clone(&self.metrics);
            let base_url = self.base_url.clone();
            let spawn_res = thread::Builder::new()
                .name("keywarden-web-conn".to_owned())
                .spawn(move || {
                    let _guard = guard;
                    handle_connection(stream, &broker, &metrics, base_url.as_deref());
                });
            if spawn_res.is_err() {
                self.metrics.record_web_request("overloaded", 503);
            }
        }
    }
}

struct ConnectionGuard {
    active: Arc<AtomicUsize>,
}

impl ConnectionGuard {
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

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_connection(
    mut stream: TcpStream,
    broker: &Arc<dyn BrokerClient>,
    metrics: &Arc<Metrics>,
    base_url: Option<&str>,
) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = match read_http_request(&stream) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err((status, reason, msg)) => {
            let resp = json_response(status, reason, &json!({ "error": msg }));
            metrics.record_web_request("invalid", resp.status);
            let _ = write_http_response(&mut stream, &resp);
            return;
        }
    };

    let (route_label, resp) = route_request(&req, broker, metrics, base_url);
    metrics.record_web_request(route_label, resp.status);
    let _ = write_http_response(&mut stream, &resp);
}

fn route_request(
    req: &HttpRequest,
    broker: &Arc<dyn BrokerClient>,
    metrics: &Arc<Metrics>,
    base_url: Option<&str>,
) -> (&'static str, HttpResponse) {
    let path = req.path.split('?').next().unwrap_or(req.path.as_str());

    match (req.method.as_str(), path) {
        ("GET", "/") => (
            "/",
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/html; charset=utf-8",
                body: INDEX_HTML.as_bytes().to_vec(),
            },
        ),
        ("GET", "/style.css") => (
            "/style.css",
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/css; charset=utf-8",
                body: STYLE_CSS.as_bytes().to_vec(),
            },
        ),
        ("GET", "/app.js") => (
            "/app.js",
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "application/javascript; charset=utf-8",
                body: APP_JS.as_bytes().to_vec(),
            },
        ),
        ("GET", "/healthz") => (
            "/healthz",
            json_response(200, "OK", &json!({ "status": "ok" })),
        ),
        ("GET", "/metrics") => (
            "/metrics",
            HttpResponse {
                status: 200,
                reason: "OK",
                content_type: "text/plain; version=0.0.4; charset=utf-8",
                body: metrics.render_prometheus().into_bytes(),
            },
        ),
        ("GET", "/api/cards") => {
            let status_res = broker.status(None);
            let pending_res = broker.list_pending();
            match (status_res, pending_res) {
                (Ok(status), Ok(pending)) => {
                    let status_card = StatusCard::from_broker_status(&status);
                    let approvals: Vec<ApprovalCard> = pending
                        .iter()
                        .map(|p| ApprovalCard::from_pending(p, base_url))
                        .collect();
                    let requests: Vec<RequestCard> = pending
                        .iter()
                        .map(|p| RequestCard::from_pending(p, base_url))
                        .collect();
                    (
                        "/api/cards",
                        json_response(
                            200,
                            "OK",
                            &json!({
                                "card_version": CARD_VERSION,
                                "status": status_card,
                                "approvals": approvals,
                                "requests": requests
                            }),
                        ),
                    )
                }
                (Err(e), _) | (_, Err(e)) => ("/api/cards", broker_error_response(&e)),
            }
        }
        ("POST", p) => handle_post_action(req, p, broker, metrics, base_url),
        _ => (
            "not_found",
            json_response(404, "Not Found", &json!({ "error": "route not found" })),
        ),
    }
}

fn handle_post_action(
    req: &HttpRequest,
    path: &str,
    broker: &Arc<dyn BrokerClient>,
    metrics: &Arc<Metrics>,
    base_url: Option<&str>,
) -> (&'static str, HttpResponse) {
    let approve_match = strip_prefix_and_suffix(path, "/api/requests/", "/approve")
        .map(|id| ("/api/requests/:id/approve", id))
        .or_else(|| {
            strip_prefix_and_suffix(path, "/api/approvals/", "/approve")
                .map(|id| ("/api/approvals/:id/approve", id))
        });
    if let Some((route_label, raw_id)) = approve_match {
        if let Err(msg) = check_same_origin(req, base_url) {
            metrics.record_web_card_action("approve", "forbidden");
            return (
                route_label,
                json_response(403, "Forbidden", &json!({ "error": msg })),
            );
        }
        if let Err(msg) = check_json_content_type(req) {
            metrics.record_web_card_action("approve", "unsupported_media_type");
            return (
                route_label,
                json_response(415, "Unsupported Media Type", &json!({ "error": msg })),
            );
        }
        let id = match decode_and_validate_id(raw_id) {
            Ok(valid) => valid,
            Err(msg) => {
                metrics.record_web_card_action("approve", "error");
                return (
                    route_label,
                    json_response(400, "Bad Request", &json!({ "error": msg })),
                );
            }
        };
        let body: ApproveBody = match parse_optional_json(&req.body) {
            Ok(b) => b,
            Err(msg) => {
                metrics.record_web_card_action("approve", "error");
                return (
                    route_label,
                    json_response(400, "Bad Request", &json!({ "error": msg })),
                );
            }
        };
        let pending = match broker.get_pending(&id) {
            Ok(Some(pending)) => pending,
            Ok(None) => {
                metrics.record_web_card_action("approve", "error");
                return (
                    route_label,
                    broker_error_response(&BrokerError::NotFound(format!(
                        "request '{id}' not found"
                    ))),
                );
            }
            Err(err) => {
                metrics.record_web_card_action("approve", "error");
                return (route_label, broker_error_response(&err));
            }
        };
        if let (Some(existing), Some(supplied)) =
            (pending.thread_id.as_deref(), body.thread_id.as_deref())
        {
            if existing != supplied {
                metrics.record_web_card_action("approve", "error");
                return (
                    route_label,
                    broker_error_response(&BrokerError::InvalidRequest(
                        "approval thread_id does not match pending request thread_id".to_owned(),
                    )),
                );
            }
        }
        let effective_thread_id = body.thread_id.or(pending.thread_id);
        if let Err(err) = validate_grant_scope(
            body.grant_scope,
            effective_thread_id.as_deref(),
            &body.target_threads,
        ) {
            metrics.record_web_card_action("approve", "error");
            return (route_label, broker_error_response(&err));
        }
        let approve_req = ApprovePendingRequest {
            request_id: id,
            approver: body.approver.unwrap_or_else(|| "owner".to_owned()),
            minutes: body.minutes,
            grant_scope: body.grant_scope,
            thread_id: effective_thread_id,
            target_threads: body.target_threads,
        };
        return match broker.approve_pending(&approve_req) {
            Ok(decision) => {
                metrics.record_web_card_action("approve", "ok");
                let card = ApprovalCard::from_pending(&decision.request, base_url);
                (
                    route_label,
                    json_response(
                        200,
                        "OK",
                        &json!({
                            "card": card,
                            "grant": decision.grant
                        }),
                    ),
                )
            }
            Err(e) => {
                metrics.record_web_card_action("approve", "error");
                (route_label, broker_error_response(&e))
            }
        };
    }

    if let Some(raw_id) = strip_prefix_and_suffix(path, "/api/requests/", "/deny") {
        if let Err(msg) = check_same_origin(req, base_url) {
            metrics.record_web_card_action("deny", "forbidden");
            return (
                "/api/requests/:id/deny",
                json_response(403, "Forbidden", &json!({ "error": msg })),
            );
        }
        if let Err(msg) = check_json_content_type(req) {
            metrics.record_web_card_action("deny", "unsupported_media_type");
            return (
                "/api/requests/:id/deny",
                json_response(415, "Unsupported Media Type", &json!({ "error": msg })),
            );
        }
        let id = match decode_and_validate_id(raw_id) {
            Ok(valid) => valid,
            Err(msg) => {
                metrics.record_web_card_action("deny", "error");
                return (
                    "/api/requests/:id/deny",
                    json_response(400, "Bad Request", &json!({ "error": msg })),
                );
            }
        };
        let body: DenyBody = match parse_optional_json(&req.body) {
            Ok(b) => b,
            Err(msg) => {
                metrics.record_web_card_action("deny", "error");
                return (
                    "/api/requests/:id/deny",
                    json_response(400, "Bad Request", &json!({ "error": msg })),
                );
            }
        };
        let deny_req = DenyPendingRequest {
            request_id: id,
            approver: body.approver.unwrap_or_else(|| "owner".to_owned()),
            reason: body.reason,
        };
        return match broker.deny_pending(&deny_req) {
            Ok(decision) => {
                metrics.record_web_card_action("deny", "ok");
                let card = ApprovalCard::from_pending(&decision.request, base_url);
                (
                    "/api/requests/:id/deny",
                    json_response(200, "OK", &json!({ "card": card })),
                )
            }
            Err(e) => {
                metrics.record_web_card_action("deny", "error");
                ("/api/requests/:id/deny", broker_error_response(&e))
            }
        };
    }

    if let Some(raw_id) = strip_prefix_and_suffix(path, "/api/grants/", "/revoke") {
        if let Err(msg) = check_same_origin(req, base_url) {
            metrics.record_web_card_action("revoke", "forbidden");
            return (
                "/api/grants/:id/revoke",
                json_response(403, "Forbidden", &json!({ "error": msg })),
            );
        }
        if let Err(msg) = check_json_content_type(req) {
            metrics.record_web_card_action("revoke", "unsupported_media_type");
            return (
                "/api/grants/:id/revoke",
                json_response(415, "Unsupported Media Type", &json!({ "error": msg })),
            );
        }
        let id = match decode_and_validate_id(raw_id) {
            Ok(valid) => valid,
            Err(msg) => {
                metrics.record_web_card_action("revoke", "error");
                return (
                    "/api/grants/:id/revoke",
                    json_response(400, "Bad Request", &json!({ "error": msg })),
                );
            }
        };
        let grant_id = if id == "all" { None } else { Some(id) };
        let revoke_req = RevokeRequest {
            grant_id,
            session: None,
            reason: Some("web-ui-revoke".to_owned()),
        };
        return match broker.revoke(&revoke_req) {
            Ok(result) => {
                metrics.record_web_card_action("revoke", "ok");
                let card = RevokeCard::from_revoke_result(&result);
                (
                    "/api/grants/:id/revoke",
                    json_response(200, "OK", &json!({ "card": card })),
                )
            }
            Err(e) => {
                metrics.record_web_card_action("revoke", "error");
                ("/api/grants/:id/revoke", broker_error_response(&e))
            }
        };
    }

    (
        "not_found",
        json_response(404, "Not Found", &json!({ "error": "route not found" })),
    )
}

/// Validates that a mutating `POST` request sends `Content-Type: application/json`.
fn check_json_content_type(req: &HttpRequest) -> Result<(), &'static str> {
    let Some(raw) = req.headers.get("content-type") else {
        return Err("Content-Type header must be application/json");
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err("Content-Type media type must be application/json");
    }
    Ok(())
}

/// Validates that a mutating `POST` request comes from the same origin (fail-closed).
fn check_same_origin(req: &HttpRequest, base_url: Option<&str>) -> Result<(), &'static str> {
    if let Some(sec_fetch_site) = req.headers.get("sec-fetch-site") {
        let lower = sec_fetch_site.trim().to_ascii_lowercase();
        if lower != "same-origin" {
            return Err("cross-site POST rejected by Sec-Fetch-Site check");
        }
    }

    let expected_host = req
        .headers
        .get("host")
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let base_host = base_url.and_then(extract_authority);

    if let Some(origin) = req.headers.get("origin") {
        let Some(origin_host) = extract_authority(origin) else {
            return Err("invalid Origin header");
        };
        if !authority_matches(&origin_host, expected_host.as_deref(), base_host.as_deref()) {
            return Err("cross-origin POST rejected by Origin check");
        }
        return Ok(());
    }

    if let Some(referer) = req.headers.get("referer") {
        let Some(referer_host) = extract_authority(referer) else {
            return Err("invalid Referer header");
        };
        if !authority_matches(
            &referer_host,
            expected_host.as_deref(),
            base_host.as_deref(),
        ) {
            return Err("cross-origin POST rejected by Referer check");
        }
        return Ok(());
    }

    Err("missing Origin or Referer header")
}

fn authority_matches(candidate: &str, host: Option<&str>, base_host: Option<&str>) -> bool {
    if let Some(h) = host {
        if candidate == h {
            return true;
        }
    }
    if let Some(b) = base_host {
        if candidate == b {
            return true;
        }
    }
    false
}

fn extract_authority(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

fn decode_and_validate_id(raw: &str) -> Result<String, &'static str> {
    let decoded = percent_decode(raw)?;
    if !is_safe_id(&decoded) {
        return Err("invalid identifier in request path");
    }
    Ok(decoded)
}

fn percent_decode(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("invalid percent-encoding in path");
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or("invalid percent-encoding in path")?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or("invalid percent-encoding in path")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in path identifier")
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn strip_prefix_and_suffix<'a>(path: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    let mid = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if mid.is_empty() || mid.contains('/') {
        return None;
    }
    Some(mid)
}

fn parse_optional_json<T: Default + for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, String> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| format!("invalid JSON body: {e}"))
}

fn broker_error_response(err: &BrokerError) -> HttpResponse {
    match err {
        BrokerError::InvalidRequest(msg) => {
            json_response(400, "Bad Request", &json!({ "error": msg }))
        }
        BrokerError::NotFound(msg) => json_response(404, "Not Found", &json!({ "error": msg })),
        BrokerError::Conflict(msg) => json_response(409, "Conflict", &json!({ "error": msg })),
        BrokerError::Transport(msg)
        | BrokerError::Protocol(msg)
        | BrokerError::Remote { message: msg, .. } => {
            json_response(503, "Service Unavailable", &json!({ "error": msg }))
        }
    }
}

fn json_response(status: u16, reason: &'static str, value: &serde_json::Value) -> HttpResponse {
    let body = serde_json::to_vec(value).expect("JSON response serializes");
    HttpResponse {
        status,
        reason,
        content_type: "application/json; charset=utf-8",
        body,
    }
}

enum BoundedLineError {
    Io,
    TooLarge,
}

fn read_bounded_http_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, BoundedLineError> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().map_err(|_| BoundedLineError::Io)?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |idx| idx + 1);
        if total + take > max_bytes {
            return Err(BoundedLineError::TooLarge);
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn read_http_request(
    stream: &TcpStream,
) -> Result<Option<HttpRequest>, (u16, &'static str, &'static str)> {
    let mut reader = BufReader::new(stream);
    let mut line_buf = Vec::new();
    let n = match read_bounded_http_line(&mut reader, &mut line_buf, MAX_HEADER_BYTES) {
        Ok(n) => n,
        Err(BoundedLineError::TooLarge) => {
            return Err((414, "URI Too Long", "request line too large"));
        }
        Err(BoundedLineError::Io) => {
            return Err((400, "Bad Request", "failed to read request line"));
        }
    };
    if n == 0 {
        return Ok(None);
    }
    let request_line = std::str::from_utf8(&line_buf)
        .map_err(|_| (400, "Bad Request", "invalid UTF-8 in request line"))?;

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP method"))?
        .to_owned();
    let path = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP path"))?
        .to_owned();
    let version = parts
        .next()
        .ok_or((400, "Bad Request", "missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err((
            505,
            "HTTP Version Not Supported",
            "unsupported HTTP version",
        ));
    }

    let mut headers = BTreeMap::new();
    let mut total_header_bytes = n;
    loop {
        let remaining = MAX_HEADER_BYTES.saturating_sub(total_header_bytes);
        let read = match read_bounded_http_line(&mut reader, &mut line_buf, remaining) {
            Ok(read) => read,
            Err(BoundedLineError::TooLarge) => {
                return Err((431, "Request Header Fields Too Large", "headers too large"));
            }
            Err(BoundedLineError::Io) => {
                return Err((400, "Bad Request", "failed to read HTTP header"));
            }
        };
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        let line = std::str::from_utf8(&line_buf)
            .map_err(|_| (400, "Bad Request", "invalid UTF-8 in HTTP header"))?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    let content_length = match headers.get("content-length") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| (400, "Bad Request", "invalid Content-Length"))?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err((
            413,
            "Payload Too Large",
            "request body exceeds 64 KiB limit",
        ));
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|_| (400, "Bad Request", "truncated request body"))?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: {}\r\n\
         X-Frame-Options: DENY\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        CSP_HEADER
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}
