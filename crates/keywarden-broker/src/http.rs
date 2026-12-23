//! Lightweight HTTP/1.1 server for `/metrics`, `/readyz`, `/healthz` and `/signer-healthz`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keywarden_token::accept::{
    classify_tcp_accept_error, AcceptBackoff, AcceptErrorClass, FATAL_DRAIN_GRACE,
};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::error::BrokerError;
use crate::service::BrokerService;

/// Maximum concurrent HTTP connections.
const MAX_HTTP_CONNS: usize = 64;
/// Maximum bytes in the request line or in any single header line.
const MAX_LINE_BYTES: u64 = 8 * 1024;
/// Maximum number of header lines.
const MAX_HEADERS: usize = 64;
/// Overall deadline for reading the request line and all headers.
const HEAD_DEADLINE: Duration = Duration::from_secs(5);

/// Minimal HTTP/1.1 observability and probe server for the broker.
#[derive(Debug)]
pub struct MetricsHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<BrokerService>,
    ready: Arc<AtomicBool>,
    liveness_sockets: Arc<Vec<PathBuf>>,
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
}

/// Deadline for one local listener round trip (connect, write, read).
const LIVENESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum bytes read from a listener while it answers a liveness probe.
const LIVENESS_MAX_RESPONSE: u64 = 4096;

/// Sends one `healthz` line and returns true when the listener answers with one JSON line.
///
/// A connect alone proves nothing: the kernel completes it from the listen backlog even
/// when the accept loop is hung. Any JSON reply, including an error reply, proves that the
/// accept loop and the handler served the connection.
async fn probe_socket(path: &PathBuf) -> bool {
    let round_trip = async {
        let mut stream = UnixStream::connect(path).await.ok()?;
        // A listener can answer and close before a peer with the wrong UID writes.
        let _ = stream.write_all(b"{\"op\":\"healthz\"}\n").await;
        let mut reader = BufReader::new(stream.take(LIVENESS_MAX_RESPONSE));
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.ok()?;
            if n == 0 {
                return None;
            }
            if !line.trim().is_empty() {
                return serde_json::from_str::<serde_json::Value>(line.trim())
                    .ok()
                    .map(|_| ());
            }
        }
    };
    matches!(
        tokio::time::timeout(LIVENESS_CONNECT_TIMEOUT, round_trip).await,
        Ok(Some(()))
    )
}

/// Returns true when every socket answers a `healthz` line with a JSON reply.
async fn listeners_alive(paths: &[PathBuf]) -> bool {
    for path in paths {
        if !probe_socket(path).await {
            return false;
        }
    }
    true
}

impl MetricsHttpServer {
    /// Binds the HTTP server on `addr` (use `127.0.0.1:0` in tests).
    pub async fn bind(
        addr: SocketAddr,
        service: Arc<BrokerService>,
        ready: Arc<AtomicBool>,
    ) -> Result<Self, BrokerError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| BrokerError::Io(format!("bind HTTP metrics listener '{addr}': {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| BrokerError::Io(format!("HTTP listener local_addr: {e}")))?;
        Ok(Self {
            listener,
            local_addr,
            service,
            ready,
            liveness_sockets: Arc::new(Vec::new()),
            fatal_shutdown: None,
            fatal_drain_grace: FATAL_DRAIN_GRACE,
        })
    }

    /// Configures a shared shutdown sender and fatal-shutdown flag updated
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

    /// Sets the local Unix sockets (agent and node listeners) that `/healthz`
    /// must connect to. Liveness never depends on PostgreSQL.
    #[must_use]
    pub fn with_liveness_sockets(mut self, paths: Vec<PathBuf>) -> Self {
        self.liveness_sockets = Arc::new(paths);
        self
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves `/metrics`, `/readyz`, `/healthz` and `/signer-healthz` until `shutdown` fires.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_HTTP_CONNS));
        let mut backoff = AcceptBackoff::new();

        let result = loop {
            if *shutdown.borrow_and_update() {
                self.ready.store(false, Ordering::Release);
                break Ok(());
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        self.ready.store(false, Ordering::Release);
                        break Ok(());
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            backoff.reset();
                            // Over the connection cap: drop the socket immediately.
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let ready = Arc::clone(&self.ready);
                            let socks = Arc::clone(&self.liveness_sockets);
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_http_conn(stream, svc, ready, socks).await;
                            });
                        }
                        Err(e) => match classify_tcp_accept_error(&e) {
                            AcceptErrorClass::Transient => {
                                let delay = backoff.next_delay();
                                eprintln!(
                                    "keywarden-broker: warning: HTTP transient accept error ({e}); backing off {}ms",
                                    delay.as_millis()
                                );
                                tokio::select! {
                                    changed = shutdown.changed() => {
                                        if changed.is_err() || *shutdown.borrow() {
                                            self.ready.store(false, Ordering::Release);
                                            break Ok(());
                                        }
                                    }
                                    _ = tokio::time::sleep(delay) => {}
                                }
                            }
                            AcceptErrorClass::Fatal => {
                                if let Some((tx, flag)) = &self.fatal_shutdown {
                                    flag.store(true, Ordering::Release);
                                    self.ready.store(false, Ordering::Release);
                                    let _ = tx.send(true);
                                } else {
                                    self.ready.store(false, Ordering::Release);
                                }
                                eprintln!("keywarden-broker: error: HTTP fatal accept error: {e}");
                                break Err(BrokerError::Io(format!("HTTP accept error: {e}")));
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

enum HeadError {
    TooLarge,
    Closed,
}

/// Reads the request line and drains headers with hard size and count caps.
async fn read_request_head<R>(reader: &mut BufReader<R>) -> Result<String, HeadError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    async fn bounded_line<R2>(reader: &mut BufReader<R2>) -> Result<String, HeadError>
    where
        R2: tokio::io::AsyncRead + Unpin,
    {
        let mut line = String::new();
        let n = (&mut *reader)
            .take(MAX_LINE_BYTES + 1)
            .read_line(&mut line)
            .await
            .map_err(|_| HeadError::Closed)?;
        if n == 0 {
            return Err(HeadError::Closed);
        }
        if n as u64 > MAX_LINE_BYTES {
            return Err(HeadError::TooLarge);
        }
        if !line.ends_with('\n') {
            return Err(HeadError::Closed);
        }
        Ok(line)
    }

    let request_line = bounded_line(reader).await?;
    for _ in 0..=MAX_HEADERS {
        let hdr = bounded_line(reader).await?;
        if hdr == "\r\n" || hdr == "\n" {
            return Ok(request_line);
        }
    }
    Err(HeadError::TooLarge)
}

async fn handle_http_conn(
    mut stream: TcpStream,
    service: Arc<BrokerService>,
    ready: Arc<AtomicBool>,
    liveness_sockets: Arc<Vec<PathBuf>>,
) {
    let request_line = {
        let mut reader = BufReader::new(&mut stream);
        match tokio::time::timeout(HEAD_DEADLINE, read_request_head(&mut reader)).await {
            Ok(Ok(line)) => line,
            Ok(Err(HeadError::TooLarge)) => {
                let _ = write_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    "request header too large\n",
                    false,
                )
                .await;
                return;
            }
            Ok(Err(HeadError::Closed)) | Err(_) => return,
        }
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if method != "GET" && method != "HEAD" {
        let _ = write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n",
            method == "HEAD",
        )
        .await;
        return;
    }

    match path {
        "/healthz" => {
            // Client-path liveness: the agent and node listeners must accept a
            // local connection. No PostgreSQL or signer dependency.
            let (status, body) = if listeners_alive(&liveness_sockets).await {
                ("200 OK", "ok\n")
            } else {
                ("503 Service Unavailable", "listener not accepting\n")
            };
            let _ = write_response(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                body,
                method == "HEAD",
            )
            .await;
        }
        "/signer-healthz" => {
            // Signer healthz only. Never pings PostgreSQL.
            let (status, body) = match service.signer_health_check().await {
                Ok(_) => ("200 OK", "ok\n".to_owned()),
                Err(err) => (
                    "503 Service Unavailable",
                    format!("signer unhealthy: {err}\n"),
                ),
            };
            let _ = write_response(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                &body,
                method == "HEAD",
            )
            .await;
        }
        "/readyz" => {
            if !ready.load(Ordering::Acquire) {
                let _ = write_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    "not ready\n",
                    method == "HEAD",
                )
                .await;
                return;
            }
            match service.warm_readiness_check().await {
                Ok(_) => {
                    let _ = write_response(
                        &mut stream,
                        "200 OK",
                        "text/plain; charset=utf-8",
                        "ready\n",
                        method == "HEAD",
                    )
                    .await;
                }
                Err(err) => {
                    let body = format!("not ready: {err}\n");
                    let _ = write_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        &body,
                        method == "HEAD",
                    )
                    .await;
                }
            }
        }
        "/metrics" => {
            let body = service.render_metrics().await;
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
                method == "HEAD",
            )
            .await;
        }
        _ => {
            let _ = write_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "not found\n",
                method == "HEAD",
            )
            .await;
        }
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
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
        stream.write_all(body.as_bytes()).await?;
    }
    stream.flush().await
}
