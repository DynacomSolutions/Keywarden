//! Lightweight HTTP/HTTPS [`SecretsBackend`] built on `tokio` and `tokio-rustls`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::BufReader as StdBufReader;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::backend::{SecretRelayResponse, SecretsBackend};
use crate::error::SecretsGateError;
use crate::token::{GateTokenSource, SecretValue};
use crate::validation::{SecretAction, ValidatedSecretRequest};

/// Default per-request HTTP timeout (40 seconds).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(40);
/// Default maximum HTTP response body size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum HTTP response header block size (16 KiB).
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Default upstream healthz path.
pub const DEFAULT_HEALTHZ_PATH: &str = "/healthz";
/// Default upstream secret relay path.
pub const DEFAULT_RELAY_PATH: &str = "/v1/secrets/relay";

/// TLS verification mode for [`HttpSecretsConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTlsMode {
    /// Enforce HTTPS with full certificate chain and hostname verification.
    VerifyFull {
        /// Path to the PEM-encoded CA certificate bundle.
        ca_cert_path: PathBuf,
    },
    /// Plain HTTP (for local loopback tests only).
    Disable,
}

/// Configuration for [`HttpSecretsBackend`].
pub struct HttpSecretsConfig {
    /// Upstream secrets-broker base URL (`https://host[:port][/prefix]` or `http://...`).
    pub base_url: String,
    /// Source for the upstream bearer token sent in `Authorization: Bearer <token>`.
    pub token_source: GateTokenSource,
    /// TLS verification mode.
    pub tls: HttpTlsMode,
    /// Per-request timeout (default 40 s).
    pub timeout: Duration,
    /// Maximum response body size in bytes (default 1 MiB).
    pub max_response_bytes: usize,
    /// Upstream healthz endpoint path (default `/healthz`).
    pub healthz_path: String,
    /// Upstream secret relay endpoint path (default `/v1/secrets/relay`).
    pub relay_path: String,
}

impl fmt::Debug for HttpSecretsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSecretsConfig")
            .field("base_url", &self.base_url)
            .field("token_source", &self.token_source)
            .field("tls", &self.tls)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("healthz_path", &self.healthz_path)
            .field("relay_path", &self.relay_path)
            .finish()
    }
}

impl HttpSecretsConfig {
    /// Creates an HTTPS `VerifyFull` configuration with default paths and limits.
    #[must_use]
    pub fn verify_full(
        base_url: impl Into<String>,
        token_source: GateTokenSource,
        ca_cert_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            token_source,
            tls: HttpTlsMode::VerifyFull {
                ca_cert_path: ca_cert_path.into(),
            },
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            healthz_path: DEFAULT_HEALTHZ_PATH.to_owned(),
            relay_path: DEFAULT_RELAY_PATH.to_owned(),
        }
    }

    /// Creates a plain HTTP configuration for local loopback testing.
    #[must_use]
    pub fn without_tls(base_url: impl Into<String>, token_source: GateTokenSource) -> Self {
        Self {
            base_url: base_url.into(),
            token_source,
            tls: HttpTlsMode::Disable,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            healthz_path: DEFAULT_HEALTHZ_PATH.to_owned(),
            relay_path: DEFAULT_RELAY_PATH.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

/// Real HTTP/HTTPS [`SecretsBackend`] using `tokio` and `tokio-rustls`.
pub struct HttpSecretsBackend {
    endpoint: ParsedEndpoint,
    token_source: GateTokenSource,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    max_response_bytes: usize,
    healthz_path: String,
    relay_path: String,
}

impl fmt::Debug for HttpSecretsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpSecretsBackend")
            .field("endpoint", &self.endpoint)
            .field("token_source", &self.token_source)
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("healthz_path", &self.healthz_path)
            .field("relay_path", &self.relay_path)
            .finish()
    }
}

impl HttpSecretsBackend {
    /// Creates and validates an [`HttpSecretsBackend`].
    pub fn new(cfg: HttpSecretsConfig) -> Result<Self, SecretsGateError> {
        if cfg.timeout.is_zero() {
            return Err(SecretsGateError::Config(
                "HTTP timeout must be positive".to_owned(),
            ));
        }
        if cfg.max_response_bytes == 0 {
            return Err(SecretsGateError::Config(
                "max_response_bytes must be positive".to_owned(),
            ));
        }

        let endpoint = parse_base_url(&cfg.base_url)?;
        validate_path(&cfg.healthz_path, "healthz_path")?;
        validate_path(&cfg.relay_path, "relay_path")?;

        let tls_connector = match (endpoint.use_tls, &cfg.tls) {
            (true, HttpTlsMode::VerifyFull { ca_cert_path }) => {
                let _ = ServerName::try_from(endpoint.host.clone()).map_err(|_| {
                    SecretsGateError::Config(
                        "upstream host is not a valid TLS server name".to_owned(),
                    )
                })?;
                Some(build_tls_connector(ca_cert_path)?)
            }
            (true, HttpTlsMode::Disable) => {
                return Err(SecretsGateError::Config(
                    "https base_url requires HttpTlsMode::VerifyFull".to_owned(),
                ));
            }
            (false, HttpTlsMode::VerifyFull { .. }) => {
                return Err(SecretsGateError::Config(
                    "http base_url cannot be used with HttpTlsMode::VerifyFull".to_owned(),
                ));
            }
            (false, HttpTlsMode::Disable) => None,
        };

        Ok(Self {
            endpoint,
            token_source: cfg.token_source,
            tls_connector,
            timeout: cfg.timeout,
            max_response_bytes: cfg.max_response_bytes,
            healthz_path: cfg.healthz_path,
            relay_path: cfg.relay_path,
        })
    }

    fn full_path(&self, suffix: &str) -> String {
        if self.endpoint.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.endpoint.base_path)
        }
    }

    async fn send_request(
        &self,
        method: &str,
        path: &str,
        pod_token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), SecretsGateError> {
        let gate_token = self.token_source.load()?;
        let mut raw_req = Zeroizing::new(Vec::with_capacity(256 + body.map_or(0, <[u8]>::len)));
        raw_req.extend_from_slice(method.as_bytes());
        raw_req.extend_from_slice(b" ");
        raw_req.extend_from_slice(path.as_bytes());
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        raw_req.extend_from_slice(self.endpoint.host_header.as_bytes());
        raw_req.extend_from_slice(b"\r\nAuthorization: Bearer ");
        raw_req.extend_from_slice(gate_token.as_str().as_bytes());
        if let Some(pt) = pod_token {
            raw_req.extend_from_slice(b"\r\nX-Pod-Token: ");
            raw_req.extend_from_slice(pt.as_bytes());
        }
        raw_req.extend_from_slice(b"\r\nAccept: application/json\r\nConnection: close");
        if let Some(payload) = body {
            raw_req.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: ");
            raw_req.extend_from_slice(payload.len().to_string().as_bytes());
            raw_req.extend_from_slice(b"\r\n\r\n");
            raw_req.extend_from_slice(payload);
        } else {
            raw_req.extend_from_slice(b"\r\n\r\n");
        }

        let max_body = self.max_response_bytes;
        let fut = async {
            let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .map_err(|_| {
                    SecretsGateError::BackendUnavailable(
                        "failed to connect to upstream secrets broker".to_owned(),
                    )
                })?;

            if let Some(ref connector) = self.tls_connector {
                let server_name =
                    ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
                        SecretsGateError::Config(
                            "upstream host is not a valid TLS server name".to_owned(),
                        )
                    })?;
                let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|_| {
                    SecretsGateError::BackendUnavailable(
                        "TLS handshake with upstream secrets broker failed".to_owned(),
                    )
                })?;
                exchange_http(&mut tls_stream, &raw_req, max_body).await
            } else {
                let mut stream = tcp;
                exchange_http(&mut stream, &raw_req, max_body).await
            }
        };

        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            SecretsGateError::BackendUnavailable(
                "upstream secrets broker request timed out".to_owned(),
            )
        })?
    }
}

#[derive(Serialize)]
struct UpstreamRelayBody<'a> {
    action: SecretAction,
    project: &'a str,
    keys: &'a [String],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    values: &'a BTreeMap<String, SecretValue>,
}

#[async_trait]
impl SecretsBackend for HttpSecretsBackend {
    async fn healthz(&self) -> Result<(), SecretsGateError> {
        let path = self.full_path(&self.healthz_path);
        let (status, _body) = self.send_request("GET", &path, None, None).await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(map_http_status(status))
    }

    async fn execute(
        &self,
        req: &ValidatedSecretRequest,
    ) -> Result<SecretRelayResponse, SecretsGateError> {
        let path = self.full_path(&self.relay_path);
        let payload = Zeroizing::new(
            serde_json::to_vec(&UpstreamRelayBody {
                action: req.action(),
                project: req.project(),
                keys: req.keys(),
                values: req.values(),
            })
            .map_err(|_| {
                SecretsGateError::Backend("failed to serialise upstream relay request".to_owned())
            })?,
        );

        let (status, body) = self
            .send_request(
                "POST",
                &path,
                Some(req.pod_token().as_str()),
                Some(payload.as_slice()),
            )
            .await?;

        if !(200..300).contains(&status) {
            return Err(map_http_status(status));
        }

        serde_json::from_slice::<SecretRelayResponse>(&body).map_err(|_| {
            SecretsGateError::Backend(
                "invalid JSON payload from upstream secrets broker".to_owned(),
            )
        })
    }
}

fn map_http_status(status: u16) -> SecretsGateError {
    match status {
        429 => {
            SecretsGateError::RateLimited("upstream secrets broker returned HTTP 429".to_owned())
        }
        500..=599 => SecretsGateError::BackendUnavailable(format!(
            "upstream secrets broker returned HTTP {status}"
        )),
        _ => SecretsGateError::Backend(format!("upstream secrets broker returned HTTP {status}")),
    }
}

async fn exchange_http<S>(
    stream: &mut S,
    raw_req: &[u8],
    max_body: usize,
) -> Result<(u16, Zeroizing<Vec<u8>>), SecretsGateError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(raw_req).await.map_err(|_| {
        SecretsGateError::BackendUnavailable(
            "failed to send request to upstream secrets broker".to_owned(),
        )
    })?;
    stream.flush().await.map_err(|_| {
        SecretsGateError::BackendUnavailable(
            "failed to flush request to upstream secrets broker".to_owned(),
        )
    })?;

    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, MAX_HEADER_BYTES).await?;
    if n == 0 {
        return Err(SecretsGateError::BackendUnavailable(
            "upstream secrets broker closed connection without response".to_owned(),
        ));
    }
    header_bytes = header_bytes.saturating_add(n);
    let status = parse_status_code(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let mut line = String::new();
        let remaining = MAX_HEADER_BYTES.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(SecretsGateError::Backend(
                "upstream HTTP response headers exceed limit".to_owned(),
            ));
        }
        let read_n = read_bounded_line(&mut reader, &mut line, remaining).await?;
        if read_n == 0 {
            return Err(SecretsGateError::BackendUnavailable(
                "unexpected EOF while reading upstream HTTP headers".to_owned(),
            ));
        }
        header_bytes = header_bytes.saturating_add(read_n);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = val.parse::<usize>().map_err(|_| {
                    SecretsGateError::Backend(
                        "invalid Content-Length header from upstream".to_owned(),
                    )
                })?;
                if parsed > max_body {
                    return Err(SecretsGateError::Backend(
                        "upstream HTTP response exceeds size limit".to_owned(),
                    ));
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        read_chunked_body(&mut reader, max_body).await?
    } else if let Some(len) = content_length {
        let mut buf = Zeroizing::new(vec![0u8; len]);
        reader.read_exact(&mut buf).await.map_err(|_| {
            SecretsGateError::BackendUnavailable(
                "unexpected EOF while reading upstream HTTP body".to_owned(),
            )
        })?;
        buf
    } else {
        read_eof_body(&mut reader, max_body).await?
    };

    Ok((status, body))
}

async fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    out: &mut String,
    max_bytes: usize,
) -> Result<usize, SecretsGateError>
where
    R: AsyncRead + Unpin,
{
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_line(out)
        .await
        .map_err(|_| {
            SecretsGateError::BackendUnavailable("failed to read upstream HTTP response".to_owned())
        })?;
    if n > max_bytes {
        return Err(SecretsGateError::Backend(
            "upstream HTTP header line exceeds limit".to_owned(),
        ));
    }
    Ok(n)
}

fn parse_status_code(status_line: &str) -> Result<u16, SecretsGateError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(SecretsGateError::Backend(
            "upstream returned unsupported HTTP version".to_owned(),
        ));
    }
    let code_str = parts.next().ok_or_else(|| {
        SecretsGateError::Backend("upstream returned malformed HTTP status line".to_owned())
    })?;
    code_str.parse::<u16>().map_err(|_| {
        SecretsGateError::Backend("upstream returned non-numeric HTTP status code".to_owned())
    })
}

async fn read_eof_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, SecretsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = reader.take((max_body as u64).saturating_add(1));
    limited.read_to_end(&mut buf).await.map_err(|_| {
        SecretsGateError::BackendUnavailable("failed to read upstream HTTP body".to_owned())
    })?;
    if buf.len() > max_body {
        return Err(SecretsGateError::Backend(
            "upstream HTTP response exceeds size limit".to_owned(),
        ));
    }
    Ok(buf)
}

async fn read_chunked_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, SecretsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Zeroizing::new(Vec::new());
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(reader, &mut size_line, 1024).await?;
        if n == 0 {
            return Err(SecretsGateError::BackendUnavailable(
                "unexpected EOF in chunked upstream HTTP body".to_owned(),
            ));
        }
        let hex_size = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
            SecretsGateError::Backend("malformed chunk size in upstream HTTP body".to_owned())
        })?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(SecretsGateError::Backend(
                "upstream HTTP response exceeds size limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await.map_err(|_| {
            SecretsGateError::BackendUnavailable(
                "unexpected EOF while reading upstream HTTP chunk".to_owned(),
            )
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(|_| {
            SecretsGateError::BackendUnavailable(
                "unexpected EOF after upstream HTTP chunk".to_owned(),
            )
        })?;
        if crlf != *b"\r\n" {
            return Err(SecretsGateError::Backend(
                "malformed chunk framing in upstream HTTP body".to_owned(),
            ));
        }
    }
    Ok(out)
}

fn validate_path(path: &str, field: &str) -> Result<(), SecretsGateError> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SecretsGateError::Config(format!(
            "{field} must start with '/' and contain no whitespace or control characters"
        )));
    }
    Ok(())
}

fn parse_base_url(url: &str) -> Result<ParsedEndpoint, SecretsGateError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SecretsGateError::Config(
            "base_url must be non-empty and contain no whitespace or control characters".to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(SecretsGateError::Config(
            "base_url must not contain query or fragment components".to_owned(),
        ));
    }

    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(SecretsGateError::Config(
            "base_url must start with 'https://' or 'http://'".to_owned(),
        ));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(SecretsGateError::Config(
            "base_url authority is empty or contains unsupported userinfo".to_owned(),
        ));
    }

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            SecretsGateError::Config("unclosed IPv6 bracket in base_url".to_owned())
        })?;
        let host = &after_open[..close];
        if host.is_empty() {
            return Err(SecretsGateError::Config(
                "empty IPv6 host in base_url".to_owned(),
            ));
        }
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(SecretsGateError::Config(
                "invalid port syntax after IPv6 host in base_url".to_owned(),
            ));
        };
        let header = if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        };
        (host.to_owned(), port, header)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(SecretsGateError::Config(
                "invalid host:port in base_url".to_owned(),
            ));
        }
        let port = parse_port(port_str)?;
        let header = if port == default_port {
            h.to_owned()
        } else {
            format!("{h}:{port}")
        };
        (h.to_owned(), port, header)
    } else {
        (authority.to_owned(), default_port, authority.to_owned())
    };

    let base_path = raw_path.trim_end_matches('/').to_owned();
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        host_header,
        base_path,
    })
}

fn parse_port(port_str: &str) -> Result<u16, SecretsGateError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| SecretsGateError::Config("invalid port number in base_url".to_owned()))?;
    if port == 0 {
        return Err(SecretsGateError::Config(
            "port number in base_url must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn build_tls_connector(ca_cert_path: &PathBuf) -> Result<TlsConnector, SecretsGateError> {
    let file = File::open(ca_cert_path).map_err(|e| {
        SecretsGateError::Config(format!(
            "open TLS CA bundle '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut reader = StdBufReader::new(file);
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        let der = cert.map_err(|e| {
            SecretsGateError::Config(format!(
                "parse TLS CA bundle '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        roots.add(der).map_err(|e| {
            SecretsGateError::Config(format!(
                "add CA certificate from '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(SecretsGateError::Config(format!(
            "TLS CA bundle '{}' contains no certificates",
            ca_cert_path.display()
        )));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SecretsGateError::Config(format!("configure TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}
