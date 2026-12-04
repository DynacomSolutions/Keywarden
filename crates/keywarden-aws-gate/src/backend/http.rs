//! Lightweight HTTP/HTTPS [`AwsCredentialsBackend`] built on `tokio` and `tokio-rustls`.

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
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::backend::AwsCredentialsBackend;
use crate::config::AwsProfileConfig;
use crate::error::AwsGateError;
use crate::secret::{AwsCredentials, AwsSecretValue, SsoTokenSource};

/// Default per-request HTTP timeout (20 seconds).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// Default maximum HTTP response body size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum HTTP response header block size (16 KiB).
const MAX_HEADER_BYTES: usize = 16 * 1024;

const SYSTEM_CA_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// TLS verification mode for [`HttpAwsSsoConfig`].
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

/// Configuration for [`HttpAwsSsoBackend`].
#[derive(Debug, Clone)]
pub struct HttpAwsSsoConfig {
    /// Base AWS SSO portal endpoint URI (for example `https://portal.sso.us-east-1.amazonaws.com`).
    pub portal_uri: String,
    /// TLS verification mode (default [`HttpTlsMode::VerifySystem`]).
    pub tls: HttpTlsMode,
    /// Per-request timeout (default 20 s).
    pub timeout: Duration,
    /// Maximum response body size in bytes (default 1 MiB).
    pub max_response_bytes: usize,
}

impl HttpAwsSsoConfig {
    /// Creates an HTTPS configuration targeting the AWS SSO portal for `sso_region`.
    #[must_use]
    pub fn for_region(sso_region: &str) -> Self {
        Self {
            portal_uri: format!("https://portal.sso.{sso_region}.amazonaws.com"),
            tls: HttpTlsMode::VerifySystem,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Creates an HTTPS configuration backed by an explicit PEM CA bundle.
    #[must_use]
    pub fn verify_full(portal_uri: impl Into<String>, ca_cert_path: impl Into<PathBuf>) -> Self {
        Self {
            portal_uri: portal_uri.into(),
            tls: HttpTlsMode::VerifyFull {
                ca_cert_path: ca_cert_path.into(),
            },
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Creates a plain HTTP configuration for local loopback tests.
    #[must_use]
    pub fn without_tls(portal_uri: impl Into<String>) -> Self {
        Self {
            portal_uri: portal_uri.into(),
            tls: HttpTlsMode::Disable,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedPortalEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

/// Real HTTP/HTTPS [`AwsCredentialsBackend`] calling the AWS SSO Portal
/// `GET /federation/credentials` API using `tokio` and `tokio-rustls`.
pub struct HttpAwsSsoBackend {
    endpoint: ParsedPortalEndpoint,
    token_source: SsoTokenSource,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for HttpAwsSsoBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAwsSsoBackend")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("token_source", &self.token_source)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HttpAwsSsoBackend {
    /// Creates and validates an [`HttpAwsSsoBackend`].
    pub fn new(cfg: HttpAwsSsoConfig, token_source: SsoTokenSource) -> Result<Self, AwsGateError> {
        if cfg.timeout.is_zero() {
            return Err(AwsGateError::Config(
                "HTTP timeout must be positive".to_owned(),
            ));
        }
        if cfg.max_response_bytes == 0 {
            return Err(AwsGateError::Config(
                "max_response_bytes must be positive".to_owned(),
            ));
        }

        let endpoint = parse_portal_uri(&cfg.portal_uri)?;

        let tls_connector = match &cfg.tls {
            HttpTlsMode::VerifySystem => {
                let ca_path = find_system_ca_bundle()?;
                Some(build_tls_connector(&ca_path)?)
            }
            HttpTlsMode::VerifyFull { ca_cert_path } => Some(build_tls_connector(ca_cert_path)?),
            HttpTlsMode::Disable => None,
        };

        match (endpoint.use_tls, tls_connector.is_some()) {
            (true, false) => {
                return Err(AwsGateError::Config(
                    "https portal_uri requires TLS verification to be enabled".to_owned(),
                ));
            }
            (false, true) => {
                return Err(AwsGateError::Config(
                    "http portal_uri cannot be used when TLS verification is enabled".to_owned(),
                ));
            }
            _ => {}
        }

        Ok(Self {
            endpoint,
            token_source,
            tls_connector,
            timeout: cfg.timeout,
            max_response_bytes: cfg.max_response_bytes,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetRoleCredentialsResponse {
    role_credentials: RoleCredentialsPayload,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleCredentialsPayload {
    access_key_id: String,
    secret_access_key: AwsSecretValue,
    session_token: AwsSecretValue,
    expiration: i64,
}

#[async_trait]
impl AwsCredentialsBackend for HttpAwsSsoBackend {
    async fn healthz(&self) -> Result<(), AwsGateError> {
        let _ = self.token_source.load()?;
        Ok(())
    }

    async fn get_role_credentials(
        &self,
        profile: &AwsProfileConfig,
    ) -> Result<AwsCredentials, AwsGateError> {
        let sso_token = self.token_source.load()?;
        let encoded_role = percent_encode_query_value(&profile.role_name);
        let request_target = format!(
            "{}/federation/credentials?role_name={encoded_role}&account_id={}",
            self.endpoint.base_path, profile.account_id
        );

        let mut raw_req = Zeroizing::new(Vec::with_capacity(
            192 + request_target.len() + sso_token.as_str().len(),
        ));
        raw_req.extend_from_slice(b"GET ");
        raw_req.extend_from_slice(request_target.as_bytes());
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        raw_req.extend_from_slice(self.endpoint.host_header.as_bytes());
        raw_req.extend_from_slice(b"\r\nAccept: application/json\r\nx-amz-sso_bearer_token: ");
        raw_req.extend_from_slice(sso_token.as_str().as_bytes());
        raw_req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");

        let max_body = self.max_response_bytes;
        let fut = async {
            let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .map_err(|_| {
                    AwsGateError::BackendUnavailable(
                        "failed to connect to AWS SSO portal endpoint".to_owned(),
                    )
                })?;

            if let Some(ref connector) = self.tls_connector {
                let server_name =
                    ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
                        AwsGateError::Config(
                            "portal_uri host is not a valid TLS server name".to_owned(),
                        )
                    })?;
                let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|_| {
                    AwsGateError::BackendUnavailable(
                        "TLS handshake with AWS SSO portal endpoint failed".to_owned(),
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
                AwsGateError::BackendUnavailable("AWS SSO portal request timed out".to_owned())
            })??;

        if !(200..300).contains(&status) {
            return Err(map_http_status(status));
        }

        let parsed: GetRoleCredentialsResponse = serde_json::from_slice(&body).map_err(|_| {
            AwsGateError::Backend("invalid JSON payload from AWS SSO portal".to_owned())
        })?;

        let creds = parsed.role_credentials;
        if creds.access_key_id.is_empty()
            || creds.secret_access_key.is_empty()
            || creds.session_token.is_empty()
        {
            return Err(AwsGateError::Backend(
                "AWS SSO portal returned incomplete role credentials".to_owned(),
            ));
        }
        let nanos = i128::from(creds.expiration)
            .checked_mul(1_000_000)
            .ok_or_else(|| {
                AwsGateError::Backend("AWS SSO portal returned out-of-range expiration".to_owned())
            })?;
        let expires_at = OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| {
            AwsGateError::Backend("AWS SSO portal returned invalid expiration timestamp".to_owned())
        })?;

        Ok(AwsCredentials {
            access_key_id: creds.access_key_id,
            secret_access_key: creds.secret_access_key,
            session_token: creds.session_token,
            expires_at,
            region: profile.region.clone(),
        })
    }
}

fn percent_encode_query_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

fn map_http_status(status: u16) -> AwsGateError {
    match status {
        429 => AwsGateError::RateLimited("AWS SSO portal returned HTTP 429".to_owned()),
        500..=599 => {
            AwsGateError::BackendUnavailable(format!("AWS SSO portal returned HTTP {status}"))
        }
        _ => AwsGateError::Backend(format!("AWS SSO portal returned HTTP {status}")),
    }
}

async fn exchange_http<S>(
    stream: &mut S,
    raw_req: &[u8],
    max_body: usize,
) -> Result<(u16, Zeroizing<Vec<u8>>), AwsGateError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(raw_req).await.map_err(|_| {
        AwsGateError::BackendUnavailable("failed to send request to AWS SSO portal".to_owned())
    })?;
    stream.flush().await.map_err(|_| {
        AwsGateError::BackendUnavailable("failed to flush request to AWS SSO portal".to_owned())
    })?;

    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, MAX_HEADER_BYTES).await?;
    if n == 0 {
        return Err(AwsGateError::BackendUnavailable(
            "AWS SSO portal closed connection without response".to_owned(),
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
            return Err(AwsGateError::Backend(
                "AWS SSO portal HTTP response headers exceed limit".to_owned(),
            ));
        }
        let read_n = read_bounded_line(&mut reader, &mut line, remaining).await?;
        if read_n == 0 {
            return Err(AwsGateError::BackendUnavailable(
                "unexpected EOF while reading AWS SSO HTTP headers".to_owned(),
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
                    AwsGateError::Backend("invalid Content-Length header from upstream".to_owned())
                })?;
                if parsed > max_body {
                    return Err(AwsGateError::Backend(
                        "AWS SSO HTTP response exceeds size limit".to_owned(),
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
            AwsGateError::BackendUnavailable(
                "unexpected EOF while reading AWS SSO HTTP body".to_owned(),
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
) -> Result<usize, AwsGateError>
where
    R: AsyncRead + Unpin,
{
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_line(out)
        .await
        .map_err(|_| {
            AwsGateError::BackendUnavailable("failed to read AWS SSO HTTP response".to_owned())
        })?;
    if n > max_bytes {
        return Err(AwsGateError::Backend(
            "AWS SSO HTTP header line exceeds limit".to_owned(),
        ));
    }
    Ok(n)
}

fn parse_status_code(status_line: &str) -> Result<u16, AwsGateError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(AwsGateError::Backend(
            "AWS SSO portal returned unsupported HTTP version".to_owned(),
        ));
    }
    let code_str = parts.next().ok_or_else(|| {
        AwsGateError::Backend("AWS SSO portal returned malformed HTTP status line".to_owned())
    })?;
    code_str.parse::<u16>().map_err(|_| {
        AwsGateError::Backend("AWS SSO portal returned non-numeric HTTP status code".to_owned())
    })
}

async fn read_eof_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, AwsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Zeroizing::new(Vec::new());
    let mut limited = reader.take((max_body as u64).saturating_add(1));
    limited.read_to_end(&mut buf).await.map_err(|_| {
        AwsGateError::BackendUnavailable("failed to read AWS SSO HTTP body".to_owned())
    })?;
    if buf.len() > max_body {
        return Err(AwsGateError::Backend(
            "AWS SSO HTTP response exceeds size limit".to_owned(),
        ));
    }
    Ok(buf)
}

async fn read_chunked_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Zeroizing<Vec<u8>>, AwsGateError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Zeroizing::new(Vec::new());
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(reader, &mut size_line, 1024).await?;
        if n == 0 {
            return Err(AwsGateError::BackendUnavailable(
                "unexpected EOF in chunked AWS SSO HTTP body".to_owned(),
            ));
        }
        let hex_size = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
            AwsGateError::Backend("malformed chunk size in AWS SSO HTTP body".to_owned())
        })?;
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(AwsGateError::Backend(
                "AWS SSO HTTP response exceeds size limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await.map_err(|_| {
            AwsGateError::BackendUnavailable(
                "unexpected EOF while reading AWS SSO HTTP chunk".to_owned(),
            )
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(|_| {
            AwsGateError::BackendUnavailable("unexpected EOF after AWS SSO HTTP chunk".to_owned())
        })?;
        if crlf != *b"\r\n" {
            return Err(AwsGateError::Backend(
                "malformed chunk framing in AWS SSO HTTP body".to_owned(),
            ));
        }
    }
    Ok(out)
}

fn parse_portal_uri(uri: &str) -> Result<ParsedPortalEndpoint, AwsGateError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(AwsGateError::Config(
            "portal_uri must be non-empty and contain no whitespace or control characters"
                .to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(AwsGateError::Config(
            "portal_uri must not contain query or fragment components".to_owned(),
        ));
    }

    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(AwsGateError::Config(
            "portal_uri must start with 'https://' or 'http://'".to_owned(),
        ));
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(AwsGateError::Config(
            "portal_uri authority is empty or contains unsupported userinfo".to_owned(),
        ));
    }

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            AwsGateError::Config("unclosed IPv6 bracket in portal_uri".to_owned())
        })?;
        let host = &after_open[..close];
        if host.is_empty() {
            return Err(AwsGateError::Config(
                "empty IPv6 host in portal_uri".to_owned(),
            ));
        }
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(AwsGateError::Config(
                "invalid port syntax after IPv6 host in portal_uri".to_owned(),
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
            return Err(AwsGateError::Config(
                "invalid host:port in portal_uri".to_owned(),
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

    Ok(ParsedPortalEndpoint {
        use_tls,
        host,
        port,
        host_header,
        base_path,
    })
}

fn parse_port(port_str: &str) -> Result<u16, AwsGateError> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| AwsGateError::Config("invalid port number in portal_uri".to_owned()))?;
    if port == 0 {
        return Err(AwsGateError::Config(
            "port number in portal_uri must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn find_system_ca_bundle() -> Result<PathBuf, AwsGateError> {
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
    Err(AwsGateError::Config(
        "no system CA certificate bundle found; set SSL_CERT_FILE or use HttpTlsMode::VerifyFull"
            .to_owned(),
    ))
}

fn build_tls_connector(ca_cert_path: &Path) -> Result<TlsConnector, AwsGateError> {
    let file = File::open(ca_cert_path).map_err(|e| {
        AwsGateError::Config(format!(
            "open TLS CA bundle '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut reader = StdBufReader::new(file);
    let mut roots = RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut reader) {
        let der = cert.map_err(|e| {
            AwsGateError::Config(format!(
                "parse TLS CA bundle '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        roots.add(der).map_err(|e| {
            AwsGateError::Config(format!(
                "add CA certificate from '{}': {e}",
                ca_cert_path.display()
            ))
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(AwsGateError::Config(format!(
            "TLS CA bundle '{}' contains no certificates",
            ca_cert_path.display()
        )));
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AwsGateError::Config(format!("configure TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}
