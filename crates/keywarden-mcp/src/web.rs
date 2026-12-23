//! Built-in private HTTP server for Keywarden approval, status and revoke cards.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use keywarden_token::accept::{
    classify_tcp_accept_error, sleep_interruptible, AcceptBackoff, AcceptErrorClass,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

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

const WWW_AUTHENTICATE_BEARER: &str = "Bearer realm=\"keywarden\"";

/// Owner authentication configuration for [`WebServer`].
///
/// The web UI fails closed at bind time unless a non-empty bearer token and
/// owner principal are configured.
#[derive(Clone)]
pub struct WebAuthConfig {
    bearer_token: Zeroizing<String>,
    owner_principal: String,
}

impl WebAuthConfig {
    /// Creates a web authentication configuration with a bearer token and owner principal.
    #[must_use]
    pub fn new(bearer_token: impl Into<String>, owner_principal: impl Into<String>) -> Self {
        Self {
            bearer_token: Zeroizing::new(bearer_token.into()),
            owner_principal: owner_principal.into(),
        }
    }

    /// Returns the configured authenticated owner principal recorded on approvals and denials.
    #[must_use]
    pub fn owner_principal(&self) -> &str {
        &self.owner_principal
    }
}

impl fmt::Debug for WebAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthConfig")
            .field("bearer_token", &"[REDACTED]")
            .field("owner_principal", &self.owner_principal)
            .finish()
    }
}

/// Configuration for [`WebServer`].
#[derive(Debug, Clone)]
pub struct WebConfig {
    /// Listen address, for example `127.0.0.1:8080` or `127.0.0.1:0`.
    pub listen_addr: String,
    /// Optional external base URL used for deep links inside cards and added to Host/Origin allowlists.
    pub base_url: Option<String>,
    /// Required owner authentication configuration. [`WebServer::bind`] fails closed when `None`.
    pub auth: Option<WebAuthConfig>,
    /// Explicit allowlist of permitted HTTP `Host` header values (`host` or `host:port`).
    pub allowed_hosts: Vec<String>,
    /// Explicit allowlist of permitted HTTP `Origin` values (`http://...` or `https://...`).
    pub allowed_origins: Vec<String>,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            listen_addr: DEFAULT_WEB_LISTEN.to_owned(),
            base_url: None,
            auth: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
        }
    }
}

struct WebSecurityPolicy {
    token_sha256: Zeroizing<[u8; 32]>,
    owner_principal: String,
    allowed_hosts: BTreeSet<String>,
    allowed_origins: BTreeSet<String>,
}

impl fmt::Debug for WebSecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSecurityPolicy")
            .field("token_sha256", &"[REDACTED]")
            .field("owner_principal", &self.owner_principal)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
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
    security: Arc<WebSecurityPolicy>,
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
    www_authenticate: Option<&'static str>,
    body: Vec<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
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
    reason: Option<String>,
}

impl WebServer {
    /// Binds the TCP listener for the built-in web UI.
    ///
    /// Fails closed if owner authentication or Host/Origin allowlists are missing or invalid.
    pub fn bind(
        config: WebConfig,
        broker: Arc<dyn BrokerClient>,
        metrics: Arc<Metrics>,
    ) -> std::io::Result<Self> {
        let auth = config.auth.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "web UI authentication must be configured (fail closed)",
            )
        })?;
        validate_bearer_token(&auth.bearer_token)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        validate_owner_principal(&auth.owner_principal)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let base_origin_and_host = match config.base_url.as_deref() {
            Some(raw) => Some(
                extract_origin_from_url(raw)
                    .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?,
            ),
            None => None,
        };

        let mut allowed_hosts = BTreeSet::new();
        for host in &config.allowed_hosts {
            let normalized = normalize_host(host)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
            allowed_hosts.insert(normalized);
        }

        let mut allowed_origins = BTreeSet::new();
        for origin in &config.allowed_origins {
            let (normalized_origin, normalized_host) = normalize_strict_origin(origin)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
            allowed_origins.insert(normalized_origin);
            if config.allowed_hosts.is_empty() {
                allowed_hosts.insert(normalized_host);
            }
        }

        if let Some((ref base_origin, ref base_host)) = base_origin_and_host {
            allowed_hosts.insert(base_host.clone());
            allowed_origins.insert(base_origin.clone());
        }

        let listener = TcpListener::bind(&config.listen_addr)?;
        let local_addr = listener.local_addr()?;

        if local_addr.ip().is_loopback()
            && config.allowed_hosts.is_empty()
            && config.allowed_origins.is_empty()
        {
            let local_host = local_addr.to_string().to_ascii_lowercase();
            let localhost_host = format!("localhost:{}", local_addr.port());
            allowed_hosts.insert(local_host.clone());
            allowed_hosts.insert(localhost_host.clone());
            allowed_origins.insert(format!("http://{local_host}"));
            allowed_origins.insert(format!("http://{localhost_host}"));
        }

        if allowed_hosts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "web UI requires explicit allowed_hosts, allowed_origins, or base_url for non-loopback listeners",
            ));
        }
        if allowed_origins.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "web UI requires explicit allowed_origins or base_url when allowed_hosts is configured",
            ));
        }

        let token_sha256: [u8; 32] = Sha256::digest(auth.bearer_token.as_bytes()).into();
        let security = Arc::new(WebSecurityPolicy {
            token_sha256: Zeroizing::new(token_sha256),
            owner_principal: auth.owner_principal,
            allowed_hosts,
            allowed_origins,
        });

        Ok(Self {
            listener,
            local_addr,
            broker,
            metrics,
            base_url: config.base_url,
            security,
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
        self.serve_until(stop)
    }

    /// Spawns the HTTP server on a background thread and returns a shutdown handle.
    #[must_use]
    pub fn spawn(self) -> WebServerHandle {
        let local_addr = self.local_addr;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let join = thread::spawn(move || {
            if let Err(err) = self.serve_until(stop_clone) {
                eprintln!("keywarden-mcp: error: web server exited on fatal accept error: {err}");
            }
        });
        WebServerHandle {
            local_addr,
            stop,
            join: Some(join),
        }
    }

    fn serve_until(self, stop: Arc<AtomicBool>) -> io::Result<()> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let mut backoff = AcceptBackoff::new();
        loop {
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let mut stream = match self.listener.accept() {
                Ok((stream, _)) => {
                    backoff.reset();
                    stream
                }
                Err(err) => {
                    if stop.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    match classify_tcp_accept_error(&err) {
                        AcceptErrorClass::Transient => {
                            let delay = backoff.next_delay();
                            eprintln!(
                                "keywarden-mcp: warning: web transient accept error ({err}); backing off {}ms",
                                delay.as_millis()
                            );
                            sleep_interruptible(&stop, delay);
                            continue;
                        }
                        AcceptErrorClass::Fatal => {
                            eprintln!("keywarden-mcp: error: web fatal accept error: {err}");
                            stop.store(true, Ordering::SeqCst);
                            return Err(err);
                        }
                    }
                }
            };
            if stop.load(Ordering::SeqCst) {
                return Ok(());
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
            let security = Arc::clone(&self.security);
            let spawn_res = thread::Builder::new()
                .name("keywarden-web-conn".to_owned())
                .spawn(move || {
                    let _guard = guard;
                    handle_connection(stream, &broker, &metrics, base_url.as_deref(), &security);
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
    security: &WebSecurityPolicy,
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

    let (route_label, resp) = route_request(&req, broker, metrics, base_url, security);
    metrics.record_web_request(route_label, resp.status);
    let _ = write_http_response(&mut stream, &resp);
}

fn route_request(
    req: &HttpRequest,
    broker: &Arc<dyn BrokerClient>,
    metrics: &Arc<Metrics>,
    base_url: Option<&str>,
    security: &WebSecurityPolicy,
) -> (&'static str, HttpResponse) {
    let path = req.path.split('?').next().unwrap_or(req.path.as_str());

    match (req.method.as_str(), path) {
        ("GET", "/healthz") => (
            "/healthz",
            json_response(200, "OK", &json!({ "status": "ok" })),
        ),
        _ => {
            let validated_host = match check_allowed_host(req, security) {
                Ok(host) => host,
                Err(msg) => {
                    return (
                        "forbidden_host",
                        json_response(403, "Forbidden", &json!({ "error": msg })),
                    );
                }
            };

            match (req.method.as_str(), path) {
                ("GET", "/metrics") => (
                    "/metrics",
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "text/plain; version=0.0.4; charset=utf-8",
                        www_authenticate: None,
                        body: metrics.render_prometheus().into_bytes(),
                    },
                ),
                ("GET", "/") => (
                    "/",
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "text/html; charset=utf-8",
                        www_authenticate: None,
                        body: INDEX_HTML.as_bytes().to_vec(),
                    },
                ),
                ("GET", "/style.css") => (
                    "/style.css",
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "text/css; charset=utf-8",
                        www_authenticate: None,
                        body: STYLE_CSS.as_bytes().to_vec(),
                    },
                ),
                ("GET", "/app.js") => (
                    "/app.js",
                    HttpResponse {
                        status: 200,
                        reason: "OK",
                        content_type: "application/javascript; charset=utf-8",
                        www_authenticate: None,
                        body: APP_JS.as_bytes().to_vec(),
                    },
                ),
                ("GET", "/api/cards") => {
                    if let Err(msg) = check_bearer_auth(req, security) {
                        return ("/api/cards", unauthorized_response(msg));
                    }
                    let status = match broker.status(None) {
                        Ok(s) => s,
                        Err(e) => return ("/api/cards", broker_error_response(&e)),
                    };
                    let (pending, approval_queue_supported) = match broker.list_pending() {
                        Ok(list) => (list, true),
                        Err(BrokerError::Unsupported(_)) => (Vec::new(), false),
                        Err(e) => return ("/api/cards", broker_error_response(&e)),
                    };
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
                                "requests": requests,
                                "approval_queue_supported": approval_queue_supported
                            }),
                        ),
                    )
                }
                ("POST", p) => {
                    handle_post_action(req, p, &validated_host, broker, metrics, base_url, security)
                }
                _ => {
                    if path.starts_with("/api/") {
                        if let Err(msg) = check_bearer_auth(req, security) {
                            return ("not_found", unauthorized_response(msg));
                        }
                    }
                    (
                        "not_found",
                        json_response(404, "Not Found", &json!({ "error": "route not found" })),
                    )
                }
            }
        }
    }
}

fn handle_post_action(
    req: &HttpRequest,
    path: &str,
    validated_host: &str,
    broker: &Arc<dyn BrokerClient>,
    metrics: &Arc<Metrics>,
    base_url: Option<&str>,
    security: &WebSecurityPolicy,
) -> (&'static str, HttpResponse) {
    let approve_match = strip_prefix_and_suffix(path, "/api/requests/", "/approve")
        .map(|id| ("/api/requests/:id/approve", id))
        .or_else(|| {
            strip_prefix_and_suffix(path, "/api/approvals/", "/approve")
                .map(|id| ("/api/approvals/:id/approve", id))
        });
    if let Some((route_label, raw_id)) = approve_match {
        if let Err(msg) = check_bearer_auth(req, security) {
            metrics.record_web_card_action("approve", "unauthorized");
            return (route_label, unauthorized_response(msg));
        }
        if let Err(msg) = check_allowed_origin(req, validated_host, security) {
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
            approver: security.owner_principal.clone(),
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
        if let Err(msg) = check_bearer_auth(req, security) {
            metrics.record_web_card_action("deny", "unauthorized");
            return ("/api/requests/:id/deny", unauthorized_response(msg));
        }
        if let Err(msg) = check_allowed_origin(req, validated_host, security) {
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
            approver: security.owner_principal.clone(),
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
        if let Err(msg) = check_bearer_auth(req, security) {
            metrics.record_web_card_action("revoke", "unauthorized");
            return ("/api/grants/:id/revoke", unauthorized_response(msg));
        }
        if let Err(msg) = check_allowed_origin(req, validated_host, security) {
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
            ..RevokeRequest::default()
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

    if path.starts_with("/api/") {
        if let Err(msg) = check_bearer_auth(req, security) {
            return ("not_found", unauthorized_response(msg));
        }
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

/// Minimum required length (in Unicode scalar values) for the web UI bearer token.
pub const MIN_WEB_BEARER_TOKEN_LEN: usize = 32;

fn validate_bearer_token(token: &str) -> Result<(), &'static str> {
    if token.chars().count() < MIN_WEB_BEARER_TOKEN_LEN
        || token.trim() != token
        || token
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return Err(
            "web UI bearer token must be at least 32 characters without whitespace or control characters",
        );
    }
    Ok(())
}

fn validate_owner_principal(principal: &str) -> Result<(), &'static str> {
    if principal.is_empty()
        || principal.trim() != principal
        || principal.chars().any(char::is_control)
    {
        return Err(
            "web UI owner principal must be non-empty, trimmed and without control characters",
        );
    }
    Ok(())
}

fn normalize_host(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.contains("://")
        || trimmed.contains(['/', '?', '#', '@', '*'])
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err("invalid allowed host entry");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn normalize_strict_origin(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err("invalid allowed origin entry");
    }
    let (scheme, rest) = split_http_scheme(trimmed).ok_or("origin must use http:// or https://")?;
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '*'])
        || rest
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err("origin must be scheme://host[:port] with no path, query, or userinfo");
    }
    let authority = rest.to_ascii_lowercase();
    Ok((format!("{scheme}://{authority}"), authority))
}

fn extract_origin_from_url(raw_url: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw_url.trim();
    let (scheme, rest) = split_http_scheme(trimmed).ok_or("URL must use http:// or https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty()
        || authority.contains(['@', '*'])
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err("URL has invalid authority");
    }
    let authority_lower = authority.to_ascii_lowercase();
    Ok((format!("{scheme}://{authority_lower}"), authority_lower))
}

fn split_http_scheme(raw: &str) -> Option<(&'static str, &str)> {
    let (scheme_raw, rest) = raw.split_once("://")?;
    if scheme_raw.eq_ignore_ascii_case("https") {
        Some(("https", rest))
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        Some(("http", rest))
    } else {
        None
    }
}

/// Validates that the request `Host` header is explicitly allowlisted (blocks DNS rebinding).
fn check_allowed_host(
    req: &HttpRequest,
    security: &WebSecurityPolicy,
) -> Result<String, &'static str> {
    let Some(raw_host) = req.headers.get("host") else {
        return Err("missing Host header");
    };
    let host = normalize_host(raw_host.trim()).map_err(|_| "invalid Host header")?;
    if !security.allowed_hosts.contains(&host) {
        return Err("Host header is not in configured allowlist");
    }
    Ok(host)
}

/// Verifies the owner bearer token using constant-time SHA-256 digest comparison.
fn check_bearer_auth(req: &HttpRequest, security: &WebSecurityPolicy) -> Result<(), &'static str> {
    let Some(raw_auth) = req.headers.get("authorization") else {
        return Err("missing Authorization Bearer token");
    };
    let mut parts = raw_auth.split_whitespace();
    let Some(scheme) = parts.next() else {
        return Err("missing Authorization Bearer token");
    };
    let Some(token) = parts.next() else {
        return Err("invalid Authorization header format");
    };
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() || token.is_empty() {
        return Err("Authorization header must be 'Bearer <token>'");
    }
    let candidate_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    if bool::from(candidate_sha256.ct_eq(&*security.token_sha256)) {
        Ok(())
    } else {
        Err("invalid bearer token")
    }
}

/// Validates that a mutating `POST` request comes from an explicitly allowlisted origin matching
/// the already-allowlisted `Host` header (fail-closed against DNS rebinding and CSRF).
fn check_allowed_origin(
    req: &HttpRequest,
    validated_host: &str,
    security: &WebSecurityPolicy,
) -> Result<(), &'static str> {
    if let Some(sec_fetch_site) = req.headers.get("sec-fetch-site") {
        let lower = sec_fetch_site.trim().to_ascii_lowercase();
        if lower != "same-origin" {
            return Err("cross-site POST rejected by Sec-Fetch-Site check");
        }
    }

    if let Some(origin) = req.headers.get("origin") {
        let Ok((normalized_origin, origin_host)) = normalize_strict_origin(origin.trim()) else {
            return Err("invalid Origin header");
        };
        if !security.allowed_origins.contains(&normalized_origin) || origin_host != validated_host {
            return Err("cross-origin POST rejected by Origin allowlist check");
        }
        return Ok(());
    }

    if let Some(referer) = req.headers.get("referer") {
        let Ok((normalized_origin, referer_host)) = extract_origin_from_url(referer) else {
            return Err("invalid Referer header");
        };
        if !security.allowed_origins.contains(&normalized_origin) || referer_host != validated_host
        {
            return Err("cross-origin POST rejected by Referer allowlist check");
        }
        return Ok(());
    }

    Err("missing Origin or Referer header")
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
        BrokerError::Unsupported(msg) => {
            json_response(501, "Not Implemented", &json!({ "error": msg }))
        }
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
        www_authenticate: None,
        body,
    }
}

fn unauthorized_response(msg: &'static str) -> HttpResponse {
    let body = serde_json::to_vec(&json!({ "error": msg })).expect("JSON response serializes");
    HttpResponse {
        status: 401,
        reason: "Unauthorized",
        content_type: "application/json; charset=utf-8",
        www_authenticate: Some(WWW_AUTHENTICATE_BEARER),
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
            let key = name.trim().to_ascii_lowercase();
            if key == "transfer-encoding" {
                return Err((400, "Bad Request", "Transfer-Encoding is not supported"));
            }
            if is_single_value_security_header(&key) && headers.contains_key(&key) {
                return Err((
                    400,
                    "Bad Request",
                    "duplicate security-critical HTTP header",
                ));
            }
            headers.insert(key, value.trim().to_owned());
        } else {
            return Err((400, "Bad Request", "malformed HTTP header line"));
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

fn is_single_value_security_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "authorization"
            | "origin"
            | "referer"
            | "content-length"
            | "content-type"
            | "sec-fetch-site"
    )
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let www_auth_line = resp
        .www_authenticate
        .map_or_else(String::new, |v| format!("WWW-Authenticate: {v}\r\n"));
    let head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         {}\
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
        www_auth_line,
        CSP_HEADER
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}
