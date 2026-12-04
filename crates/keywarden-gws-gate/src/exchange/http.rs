//! Lightweight HTTP/HTTPS [`GwsTokenExchange`] built on `tokio` and `tokio-rustls`.

use std::fmt;
use std::fs::File;
use std::io::BufReader as StdBufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::GwsGateError;
use crate::exchange::{ExchangedToken, GwsTokenExchange};
use crate::secret::AccessToken;

/// Default per-request HTTP timeout (20 seconds).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// Default maximum HTTP response body size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum HTTP response header block size (16 KiB).
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Percent-encoded RFC 7523 JWT bearer grant type.
const JWT_BEARER_GRANT_TYPE_ENCODED: &str = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer";

const SYSTEM_CA_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// TLS verification mode for [`HttpGwsConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpTlsMode {
    /// Enforce HTTPS using the system CA certificate bundle.
    VerifySystem,
    /// Enforce HTTPS using an explicit PEM-encoded CA certificate bundle.
    VerifyFull {
        /// Path to the PEM-encoded CA certificate bundle.
        ca_cert_path: PathBuf,
    },
    /// Plain HTTP (for local loopback tests only).
    Disable,
}

/// Configuration for [`HttpGwsTokenExchange`].
#[derive(Debug, Clone)]
pub struct HttpGwsConfig {
    /// TLS verification mode (default [`HttpTlsMode::VerifySystem`]).
    pub tls: HttpTlsMode,
    /// Per-request timeout (default 20 s).
    pub timeout: Duration,
    /// Maximum response body size in bytes (default 1 MiB).
    pub max_response_bytes: usize,
}

impl Default for HttpGwsConfig {
    fn default() -> Self {
        Self {
            tls: HttpTlsMode::VerifySystem,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl HttpGwsConfig {
    /// Creates an HTTPS configuration backed by an explicit PEM CA bundle.
    #[must_use]
    pub fn verify_full(ca_cert_path: impl Into<PathBuf>) -> Self {
        Self {
            tls: HttpTlsMode::VerifyFull {
                ca_cert_path: ca_cert_path.into(),
            },
            ..Self::default()
        }
    }

    /// Creates a plain HTTP configuration for local loopback tests.
    #[must_use]
    pub fn without_tls() -> Self {
        Self {
            tls: HttpTlsMode::Disable,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedTokenEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

/// Real HTTP/HTTPS [`GwsTokenExchange`] using `tokio` and `tokio-rustls`.
pub struct HttpGwsTokenExchange {
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for HttpGwsTokenExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpGwsTokenExchange")
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HttpGwsTokenExchange {
    /// Creates and validates an [`HttpGwsTokenExchange`].
    pub fn new(cfg: HttpGwsConfig) -> Result<Self, GwsGateError> {
        if cfg.timeout.is_zero() {
            return Err(GwsGateError::Config(
                "HTTP timeout must be positive".to_owned(),
            ));
        }
        if cfg.max_response_bytes == 0 {
            return Err(GwsGateError::Config(
                "max_response_bytes must be positive".to_owned(),
            ));
        }

        let tls_connector = match &cfg.tls {
            HttpTlsMode::VerifySystem => {
                let ca_path = find_system_ca_bundle()?;
                Some(build_tls_connector(&ca_path)?)
            }
            HttpTlsMode::VerifyFull { ca_cert_path } => Some(build_tls_connector(ca_cert_path)?),
            HttpTlsMode::Disable => None,
        };

        Ok(Self {
            tls_connector,
            timeout: cfg.timeout,
            max_response_bytes: cfg.max_response_bytes,
        })
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: AccessToken,
    expires_in: u64,
    #[serde(default)]
    token_type: Option<String>,
}

#[async_trait]
impl GwsTokenExchange for HttpGwsTokenExchange {
    async fn exchange_jwt(
        &self,
        token_uri: &str,
        assertion: &str,
    ) -> Result<ExchangedToken, GwsGateError> {
        validate_assertion_chars(assertion)?;
        let endpoint = parse_token_uri(token_uri)?;

        match (endpoint.use_tls, self.tls_connector.is_some()) {
            (true, false) => {
                return Err(GwsGateError::Config(
                    "https token_uri requires TLS verification to be enabled".to_owned(),
                ));
            }
            (false, true) => {
                return Err(GwsGateError::Config(
                    "http token_uri cannot be used when TLS verification is enabled".to_owned(),
                ));
            }
            _ => {}
        }

        let form_body = Zeroizing::new(format!(
            "grant_type={JWT_BEARER_GRANT_TYPE_ENCODED}&assertion={assertion}"
        ));

        let mut raw_req = Zeroizing::new(Vec::with_capacity(256 + form_body.len()));
        raw_req.extend_from_slice(b"POST ");
        raw_req.extend_from_slice(endpoint.path.as_bytes());
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        raw_req.extend_from_slice(endpoint.host_header.as_bytes());
        raw_req.extend_from_slice(
            b"\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: ",
        );
        raw_req.extend_from_slice(form_body.len().to_string().as_bytes());
        raw_req.extend_from_slice(b"\r\n\r\n");
        raw_req.extend_from_slice(form_body.as_bytes());

        let max_body = self.max_response_bytes;
        let fut = async {
            let tcp = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
                .await
                .map_err(|_| {
                    GwsGateError::ExchangeUnavailable(
                        "failed to connect to OAuth2 token endpoint".to_owned(),
                    )
                })?;

            if let Some(ref connector) = self.tls_connector {
                let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|_| {
                    GwsGateError::Config("token_uri host is not a valid TLS server name".to_owned())
                })?;
                let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|_| {
                    GwsGateError::ExchangeUnavailable(
                        "TLS handshake with OAuth2 token endpoint failed".to_owned(),
                    )
                })?;
                exchange_http(&mut tls_stream, &raw_req, max_body).await
            } else {
                let mut stream = tcp;
                exchange_http(&mut stream, &raw_req, max_body).await
            }
        };

        let (status, body) = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| {
                GwsGateError::ExchangeUnavailable(
                    "OAuth2 token endpoint request timed out".to_owned(),
                )
            })??;

        if !(200..300).contains(&status) {
            return Err(map_http_status(status));
        }

        let parsed: OAuthTokenResponse = serde_json::from_slice(&body).map_err(|_| {
            GwsGateError::Exchange("invalid JSON payload from OAuth2 token endpoint".to_owned())
        })?;

        if parsed.access_token.is_empty() {
            return Err(GwsGateError::Exchange(
                "OAuth2 token endpoint returned empty access_token".to_owned(),
            ));
        }
        if parsed.expires_in == 0 {
            return Err(GwsGateError::Exchange(
                "OAuth2 token endpoint returned zero expires_in".to_owned(),
            ));
        }

        Ok(ExchangedToken {
            access_token: parsed.access_token,
            expires_in: parsed.expires_in,
            token_type: parsed.token_type,
        })
    }
}

fn validate_assertion_chars(assertion: &str) -> Result<(), GwsGateError> {
    if assertion.is_empty()
        || !assertion
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(GwsGateError::Signing(
            "JWT assertion contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn map_http_status(status: u16) -> GwsGateError {
    match status {
        429 => GwsGateError::RateLimited("OAuth2 token endpoint returned HTTP 429".to_owned()),
        500..=599 => GwsGateError::ExchangeUnavailable(format!(
            "OAuth2 token endpoint returned HTTP {status}"
        )),
        _ => GwsGateError::Exchange(format!("OAuth2 token endpoint returned HTTP {status}")),
    }
}

async fn exchange_http<S>(
    stream: &mut S,
    raw_req: &[u8],
    max_body: usize,
) -> Result<(u16, Zeroizing<Vec<u8>>), GwsGateError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(raw_req).await.map_err(|_| {
        GwsGateError::ExchangeUnavailable(
            "failed to send request to OAuth2 token endpoint".to_owned(),
        )
    })?;
    stream.flush().await.map_err(|_| {
        GwsGateError::ExchangeUnavailable(
            "failed to flush request to OAuth2 token endpoint".to_owned(),
        )
    })?;

    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, MAX_HEADER_BYTES).await?;
    if n == 0 {
        return Err(GwsGateError::ExchangeUnavailable(
            "OAuth2 token endpoint closed connection without response".to_owned(),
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
            return Err(GwsGateError::Exchange(
                "OAuth2 token endpoint HTTP response headers exceed limit".to_owned(),
            ));
        }
        let read_n = read_bounded_line(&mut reader, &mut line, remaining).await?;
        if read_n == 0 {
            return Err(GwsGateError::ExchangeUnavailable(
                "unexpected EOF while reading OAuth2 HTTP headers".to_owned(),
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
                    GwsGateError::Exchange("invalid Content-Length header from upstream".to_owned())
                })?;
                if parsed > max_body {
                    return Err(GwsGateError::Exchange(
                        "OAuth2 HTTP response exceeds size limit".to_owned(),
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
            GwsGateError::ExchangeUnavailable(
                "unexpected EOF while reading OAuth2 HTTP body".to_owned(),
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
) -> Result<usize, GwsGateError>
where
    R: AsyncRead + Unpin,
{
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_line(out)
        .await
        .map_err(|_| {
            GwsGateError::ExchangeUnavailable("failed to read OAuth2 HTTP response".to_owned())
        })?;
    if n > max_bytes {
        return Err(GwsGateError::Exchange(
            "OAuth2 HTTP header line exceeds limit".to_owned(),
        ));
    }
    Ok(n)
}

fn parse_status_code(status_line: &str) -> Result<u16, GwsGateError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(GwsGateError::Exchange(
            "OAuth2 token endpoint returned unsupported HTTP version".to_owned(),
        ));
    }
    let code_str = parts.next().ok_or_else(|| {
        GwsGateError::Exchange(
            "OAuth2 token endpoint returned malformed HTTP status line".to_owned(),
        )
    })?;
    code_str.parse::<u16>().map_err(|_| {
        GwsGateError::Exchange(
            "OAuth2 token endpoint returned non-numeric HTTP status code".to_owned(),
        )
    })
}

async fn read_eof_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, GwsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = reader.take((max_body as u64).saturating_add(1));
    limited.read_to_end(&mut buf).await.map_err(|_| {
        GwsGateError::ExchangeUnavailable("failed to read OAuth2 HTTP body".to_owned())
    })?;
    if buf.len() > max_body {
        return Err(GwsGateError::Exchange(
            "OAuth2 HTTP response exceeds size limit".to_owned(),
        ));
    }
    Ok(buf)
}

async fn read_chunked_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, GwsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Zeroizing::new(Vec::new());
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(reader, &mut size_line, 1024).await?;
        if n == 0 {
            return Err(GwsGateError::ExchangeUnavailable(
                "unexpected EOF in chunked OAuth2 HTTP body".to_owned(),
            ));
        }
        let hex_size = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
            GwsGateError::Exchange("malformed chunk size in OAuth2 HTTP body".to_owned())
        })?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(GwsGateError::Exchange(
                "OAuth2 HTTP response exceeds size limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await.map_err(|_| {
            GwsGateError::ExchangeUnavailable(
                "unexpected EOF while reading OAuth2 HTTP chunk".to_owned(),
            )
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(|_| {
            GwsGateError::ExchangeUnavailable("unexpected EOF after OAuth2 HTTP chunk".to_owned())
        })?;
        if crlf != *b"\r\n" {
            return Err(GwsGateError::Exchange(
                "malformed chunk framing in OAuth2 HTTP body".to_owned(),
            ));
        }
    }
    Ok(out)
}

fn parse_token_uri(uri: &str) -> Result<ParsedTokenEndpoint, GwsGateError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(GwsGateError::Config(
            "token_uri must be non-empty and contain no whitespace or control characters"
                .to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(GwsGateError::Config(
            "token_uri must not contain query or fragment components".to_owned(),
        ));
    }

    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(GwsGateError::Config(
            "token_uri must start with 'https://' or 'http://'".to_owned(),
        ));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(GwsGateError::Config(
            "token_uri authority is empty or contains unsupported userinfo".to_owned(),
        ));
    }

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| GwsGateError::Config("unclosed IPv6 bracket in token_uri".to_owned()))?;
        let host = &after_open[..close];
        if host.is_empty() {
            return Err(GwsGateError::Config(
                "empty IPv6 host in token_uri".to_owned(),
            ));
        }
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(GwsGateError::Config(
                "invalid port syntax after IPv6 host in token_uri".to_owned(),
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
            return Err(GwsGateError::Config(
                "invalid host:port in token_uri".to_owned(),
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

    Ok(ParsedTokenEndpoint {
        use_tls,
        host,
        port,
        host_header,
        path: raw_path.to_owned(),
    })
}

fn parse_port(port_str: &str) -> Result<u16, GwsGateError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| GwsGateError::Config("invalid port number in token_uri".to_owned()))?;
    if port == 0 {
        return Err(GwsGateError::Config(
            "port number in token_uri must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn find_system_ca_bundle() -> Result<PathBuf, GwsGateError> {
    if let Ok(env_path) = std::env::var("SSL_CERT_FILE") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Ok(p);
        }
    }
    for candidate in SYSTEM_CA_CANDIDATES {
        let p = Path::new(candidate);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(GwsGateError::Config(
        "no system CA certificate bundle found; set SSL_CERT_FILE or use HttpTlsMode::VerifyFull"
            .to_owned(),
    ))
}

fn build_tls_connector(ca_cert_path: &Path) -> Result<TlsConnector, GwsGateError> {
    let file = File::open(ca_cert_path).map_err(|e| {
        GwsGateError::Config(format!(
            "open TLS CA bundle '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut reader = StdBufReader::new(file);
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        let der = cert.map_err(|e| {
            GwsGateError::Config(format!(
                "parse TLS CA bundle '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        roots.add(der).map_err(|e| {
            GwsGateError::Config(format!(
                "add CA certificate from '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(GwsGateError::Config(format!(
            "TLS CA bundle '{}' contains no certificates",
            ca_cert_path.display()
        )));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| GwsGateError::Config(format!("configure TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}
