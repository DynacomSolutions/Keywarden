//! Dedicated HTTP/1.1-over-Unix-socket server for Phase A shadow tee payloads.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keywarden_token::accept::{
    classify_unix_accept_error, AcceptBackoff, AcceptErrorClass, FATAL_DRAIN_GRACE,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;

use crate::error::BrokerError;
use crate::service::{BrokerService, TeeShadowPayload};

/// Maximum concurrent shadow HTTP connections.
const MAX_SHADOW_CONNS: usize = 32;
/// Maximum accepted JSON body size (64 KiB).
const MAX_SHADOW_BODY_BYTES: usize = 64 * 1024;
/// Maximum bytes in the request line or in any single header line.
const MAX_LINE_BYTES: u64 = 8 * 1024;
/// Maximum number of HTTP header lines.
const MAX_HEADERS: usize = 64;
/// Overall deadline for reading the request head and body.
const SHADOW_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for one compare, so a hung store cannot hold a connection permit.
const DEFAULT_COMPARE_TIMEOUT: Duration = Duration::from_secs(5);

/// HTTP/1.1-over-Unix-socket server receiving Phase A shadow tee payloads.
pub struct ShadowServer {
    listener: UnixListener,
    socket_path: PathBuf,
    /// `(dev, ino)` of the socket file that this server created.
    socket_id: (u64, u64),
    allowed_uid: u32,
    service: Arc<BrokerService>,
    compare_timeout: Duration,
    fatal_shutdown: Option<(watch::Sender<bool>, Arc<AtomicBool>, Arc<AtomicBool>)>,
    fatal_drain_grace: Duration,
}

impl std::fmt::Debug for ShadowServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowServer")
            .field("socket_path", &self.socket_path)
            .field("allowed_uid", &self.allowed_uid)
            .finish()
    }
}

impl ShadowServer {
    /// Binds `socket_path` with `0666` permissions and enforces `SO_PEERCRED` UID == `allowed_uid`.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_uid: u32,
        service: Arc<BrokerService>,
    ) -> Result<Self, BrokerError> {
        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| BrokerError::Io(format!("create shadow socket dir: {e}")))?;
        }
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).map_err(|e| {
            BrokerError::Io(format!(
                "bind shadow socket '{}': {e}",
                socket_path.display()
            ))
        })?;
        // The broker runs as root without CAP_CHOWN, so it cannot give the socket to `allowed_uid` or to a group.
        // A 0660 root:root socket made every connect from the Go broker (uid 10902) fail with EACCES.
        // `SO_PEERCRED` is the access check, as on the agent socket.
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666))
            .map_err(|e| BrokerError::Io(format!("chmod shadow socket: {e}")))?;
        let meta = fs::symlink_metadata(&socket_path)
            .map_err(|e| BrokerError::Io(format!("stat shadow socket: {e}")))?;
        Ok(Self {
            listener,
            socket_path,
            socket_id: (meta.dev(), meta.ino()),
            allowed_uid,
            service,
            compare_timeout: DEFAULT_COMPARE_TIMEOUT,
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

    /// Overrides the per-compare timeout (default 5 s).
    #[must_use]
    pub fn with_compare_timeout(mut self, timeout: Duration) -> Self {
        self.compare_timeout = timeout;
        self
    }

    /// Returns the bound shadow socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accepts connections until `shutdown` fires, then finishes in-flight requests.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();
        let sem = Arc::new(Semaphore::new(MAX_SHADOW_CONNS));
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
                        Ok((stream, _)) => {
                            backoff.reset();
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                self.service.metrics().record_shadow_dropped();
                                continue;
                            };
                            let svc = Arc::clone(&self.service);
                            let allowed_uid = self.allowed_uid;
                            let compare_timeout = self.compare_timeout;
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_shadow_conn(stream, allowed_uid, svc, compare_timeout).await;
                            });
                        }
                        Err(e) => match classify_unix_accept_error(&e) {
                            AcceptErrorClass::Transient => {
                                let delay = backoff.next_delay();
                                eprintln!(
                                    "keywarden-broker: warning: shadow transient accept error ({e}); backing off {}ms",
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
                                if let Some((tx, ready, flag)) = &self.fatal_shutdown {
                                    flag.store(true, Ordering::Release);
                                    ready.store(false, Ordering::Release);
                                    let _ = tx.send(true);
                                }
                                eprintln!("keywarden-broker: error: shadow fatal accept error: {e}");
                                break Err(BrokerError::Io(format!("shadow accept error: {e}")));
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
                .is_some_and(|(_, _, flag)| flag.load(Ordering::Acquire));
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
        // Remove the path only when it still matches the inode this server created.
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if (meta.dev(), meta.ino()) == self.socket_id {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
        result
    }
}

enum ReadReqError {
    Closed,
    BadRequest,
    NotFound,
    MethodNotAllowed,
    PayloadTooLarge,
    HeaderTooLarge,
}

async fn bounded_line<R>(reader: &mut BufReader<R>) -> Result<String, ReadReqError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut line = String::new();
    let n = (&mut *reader)
        .take(MAX_LINE_BYTES + 1)
        .read_line(&mut line)
        .await
        .map_err(|_| ReadReqError::Closed)?;
    if n == 0 {
        return Err(ReadReqError::Closed);
    }
    if n as u64 > MAX_LINE_BYTES {
        return Err(ReadReqError::HeaderTooLarge);
    }
    if !line.ends_with('\n') {
        return Err(ReadReqError::Closed);
    }
    Ok(line)
}

async fn read_chunked_body<R>(reader: &mut BufReader<R>) -> Result<Vec<u8>, ReadReqError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let size_line = bounded_line(reader).await?;
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(size_hex, 16).map_err(|_| ReadReqError::BadRequest)?;
        if chunk_size == 0 {
            for _ in 0..=MAX_HEADERS {
                let trailer = bounded_line(reader).await?;
                if trailer == "\r\n" || trailer == "\n" {
                    return Ok(body);
                }
            }
            return Err(ReadReqError::HeaderTooLarge);
        }
        if body
            .len()
            .checked_add(chunk_size)
            .is_none_or(|n| n > MAX_SHADOW_BODY_BYTES)
        {
            return Err(ReadReqError::PayloadTooLarge);
        }
        let start = body.len();
        body.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut body[start..])
            .await
            .map_err(|_| ReadReqError::Closed)?;
        let crlf = bounded_line(reader).await?;
        if crlf != "\r\n" && crlf != "\n" {
            return Err(ReadReqError::BadRequest);
        }
    }
}

async fn read_shadow_request<R>(reader: &mut BufReader<R>) -> Result<Vec<u8>, ReadReqError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let request_line = bounded_line(reader).await?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ReadReqError::BadRequest)?;
    let raw_path = parts.next().ok_or(ReadReqError::BadRequest)?;
    let _version = parts.next().ok_or(ReadReqError::BadRequest)?;
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut saw_end = false;

    for _ in 0..=MAX_HEADERS {
        let hdr = bounded_line(reader).await?;
        if hdr == "\r\n" || hdr == "\n" {
            saw_end = true;
            break;
        }
        if let Some((name, value)) = hdr.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name_lower == "content-length" {
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| ReadReqError::BadRequest)?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(ReadReqError::BadRequest);
                    }
                }
                content_length = Some(parsed);
            } else if name_lower == "transfer-encoding"
                && value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        }
    }
    if !saw_end {
        return Err(ReadReqError::HeaderTooLarge);
    }

    if path != "/shadow" {
        return Err(ReadReqError::NotFound);
    }
    if method != "POST" {
        return Err(ReadReqError::MethodNotAllowed);
    }

    if chunked {
        return read_chunked_body(reader).await;
    }

    let Some(len) = content_length else {
        return Ok(Vec::new());
    };
    if len > MAX_SHADOW_BODY_BYTES {
        return Err(ReadReqError::PayloadTooLarge);
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| ReadReqError::Closed)?;
    Ok(body)
}

async fn handle_shadow_conn(
    mut stream: UnixStream,
    allowed_uid: u32,
    service: Arc<BrokerService>,
    compare_timeout: Duration,
) {
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if cred.uid() != allowed_uid {
        return;
    }

    let body = {
        let mut reader = BufReader::new(&mut stream);
        match tokio::time::timeout(SHADOW_READ_TIMEOUT, read_shadow_request(&mut reader)).await {
            Ok(Ok(body)) => body,
            Ok(Err(ReadReqError::NotFound)) => {
                let _ = write_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    b"not found\n",
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::MethodNotAllowed)) => {
                let _ = write_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "text/plain; charset=utf-8",
                    b"method not allowed\n",
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::PayloadTooLarge)) => {
                let _ = write_response(
                    &mut stream,
                    "413 Payload Too Large",
                    "text/plain; charset=utf-8",
                    b"payload too large\n",
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::HeaderTooLarge)) => {
                let _ = write_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    b"request header too large\n",
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::BadRequest)) => {
                let _ = write_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    b"bad request\n",
                )
                .await;
                return;
            }
            Ok(Err(ReadReqError::Closed)) | Err(_) => return,
        }
    };

    let payload: TeeShadowPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            let _ = write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"invalid JSON payload\n",
            )
            .await;
            return;
        }
    };

    // Reply first: the Go tee client never reads the body and times out after
    // 500 ms. The compare runs after the reply, still inside this connection
    // task, so it stays bounded by the connection semaphore and is drained on
    // shutdown. The compare never signs and never writes labels.
    let _ = write_response(
        &mut stream,
        "202 Accepted",
        "text/plain; charset=utf-8",
        b"accepted\n",
    )
    .await;
    let _ = stream.shutdown().await;
    drop(stream);
    match tokio::time::timeout(compare_timeout, service.shadow_compare_tee(payload)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            service.metrics().record_shadow_compare_error();
            eprintln!("warning: shadow compare failed: {e}");
        }
        Err(_) => {
            service.metrics().record_shadow_compare_timeout();
            eprintln!("warning: shadow compare timed out after {compare_timeout:?}");
        }
    }
}

async fn write_response(
    stream: &mut UnixStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
