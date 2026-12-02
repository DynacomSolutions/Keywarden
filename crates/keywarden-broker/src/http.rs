//! Lightweight HTTP/1.1 server for `/metrics`, `/readyz` and `/healthz`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::error::BrokerError;
use crate::service::BrokerService;

/// Minimal HTTP/1.1 observability and probe server for the broker.
#[derive(Debug)]
pub struct MetricsHttpServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    service: Arc<BrokerService>,
    ready: Arc<AtomicBool>,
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
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves `/metrics`, `/readyz` and `/healthz` until `shutdown` fires.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> Result<(), BrokerError> {
        let mut tasks = JoinSet::new();

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.ready.store(false, Ordering::Release);
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let svc = Arc::clone(&self.service);
                            let ready = Arc::clone(&self.ready);
                            tasks.spawn(async move {
                                handle_http_conn(stream, svc, ready).await;
                            });
                        }
                        Err(e) => return Err(BrokerError::Io(format!("HTTP accept error: {e}"))),
                    }
                }
            }
        }

        drop(self.listener);
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

async fn handle_http_conn(
    mut stream: TcpStream,
    service: Arc<BrokerService>,
    ready: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut request_line)).await
    else {
        return;
    };
    if n == 0 {
        return;
    }

    // Drain request headers until blank line.
    loop {
        let mut hdr = String::new();
        match tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut hdr)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(_)) if hdr == "\r\n" || hdr == "\n" => break,
            Ok(Ok(_)) => {}
        }
    }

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
            let _ = write_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                "ok\n",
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
