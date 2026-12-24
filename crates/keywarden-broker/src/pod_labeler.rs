//! Pluggable Kubernetes pod labeler for per-access-grant network policy labels.
//!
//! Each grant kind and target owns a distinct label key so removing one access
//! label never removes unrelated labels on the same pod.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::BrokerError;
use crate::sa_verifier::DEFAULT_SA_DIR;

/// Default per-request timeout for [`KubePodLabeler`] calls (10 seconds).
pub const DEFAULT_KUBE_LABELER_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum HTTP response header block size accepted from the Kubernetes API (16 KiB).
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP response body size accepted from the Kubernetes API (1 MiB).
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Asynchronous hook that applies and removes per-grant labels on caller pods.
#[async_trait]
pub trait PodLabeler: Send + Sync + fmt::Debug {
    /// Applies `label_key = label_value` to the pod identified by `(namespace, pod_uid, pod_name)`.
    ///
    /// Fails with [`BrokerError::ClaimMismatch`] when that pod ended.
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError>;

    /// Applies every label of `labels` to the pod identified by `(namespace, pod_uid, pod_name)`.
    ///
    /// The default sets one label after the other. [`KubePodLabeler`] sets all of them in one
    /// patch, so no reader sees only a part of them.
    async fn apply_access_labels(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), BrokerError> {
        for (key, value) in labels {
            self.apply_access_label(namespace, pod_uid, pod_name, key, value)
                .await?;
        }
        Ok(())
    }

    /// Removes only `label_key` from the pod identified by `(namespace, pod_uid, pod_name)`.
    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
    ) -> Result<(), BrokerError>;
}

/// No-op [`PodLabeler`] used by default in unit tests or when pod labelling is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPodLabeler;

#[async_trait]
impl PodLabeler for NoopPodLabeler {
    async fn apply_access_label(
        &self,
        _namespace: &str,
        _pod_uid: &str,
        _pod_name: Option<&str>,
        _label_key: &str,
        _label_value: &str,
    ) -> Result<(), BrokerError> {
        Ok(())
    }

    async fn remove_access_label(
        &self,
        _namespace: &str,
        _pod_uid: &str,
        _pod_name: Option<&str>,
        _label_key: &str,
    ) -> Result<(), BrokerError> {
        Ok(())
    }
}

/// Recorded label operation captured by [`RecordingPodLabeler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOp {
    Apply {
        namespace: String,
        pod_uid: String,
        label_key: String,
        label_value: String,
    },
    Remove {
        namespace: String,
        pod_uid: String,
        label_key: String,
    },
}

#[derive(Debug, Default)]
struct RecordingInner {
    /// Active labels keyed by `(namespace, pod_uid)` -> `(label_key -> label_value)`.
    labels: BTreeMap<(String, String), BTreeMap<String, String>>,
    ops: Vec<LabelOp>,
}

/// Deterministic in-memory [`PodLabeler`] for tests verifying exact label keys
/// and per-label coexistence.
#[derive(Debug, Default)]
pub struct RecordingPodLabeler {
    inner: Mutex<RecordingInner>,
}

impl RecordingPodLabeler {
    /// Creates an empty recording pod labeler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populates a label on a pod so tests can verify that unrelated labels
    /// remain intact when an access label is applied or removed.
    pub fn seed_label(&self, namespace: &str, pod_uid: &str, label_key: &str, label_value: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .entry((namespace.to_owned(), pod_uid.to_owned()))
            .or_default()
            .insert(label_key.to_owned(), label_value.to_owned());
    }

    /// Returns the current map of active labels on `(namespace, pod_uid)`.
    #[must_use]
    pub fn labels_for_pod(&self, namespace: &str, pod_uid: &str) -> BTreeMap<String, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .get(&(namespace.to_owned(), pod_uid.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    /// Returns all recorded [`LabelOp`] calls in chronological order.
    #[must_use]
    pub fn ops(&self) -> Vec<LabelOp> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ops.clone()
    }
}

#[async_trait]
impl PodLabeler for RecordingPodLabeler {
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        _pod_name: Option<&str>,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .entry((namespace.to_owned(), pod_uid.to_owned()))
            .or_default()
            .insert(label_key.to_owned(), label_value.to_owned());
        guard.ops.push(LabelOp::Apply {
            namespace: namespace.to_owned(),
            pod_uid: pod_uid.to_owned(),
            label_key: label_key.to_owned(),
            label_value: label_value.to_owned(),
        });
        Ok(())
    }

    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        _pod_name: Option<&str>,
        label_key: &str,
    ) -> Result<(), BrokerError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pod_labels) = guard
            .labels
            .get_mut(&(namespace.to_owned(), pod_uid.to_owned()))
        {
            pod_labels.remove(label_key);
        }
        guard.ops.push(LabelOp::Remove {
            namespace: namespace.to_owned(),
            pod_uid: pod_uid.to_owned(),
            label_key: label_key.to_owned(),
        });
        Ok(())
    }
}

/// Configuration for [`KubePodLabeler`].
#[derive(Debug, Clone)]
pub struct KubePodLabelerConfig {
    /// Kubernetes API base URL (`https://host[:port]` or `http://host[:port]` for tests).
    pub api_base_url: String,
    /// Path to the service-account bearer token file, re-read on every request.
    pub token_path: PathBuf,
    /// Optional path to the PEM-encoded Kubernetes CA bundle. Required for `https://`.
    pub ca_cert_path: Option<PathBuf>,
    /// Per-request timeout for connect, handshake, write and response read.
    pub timeout: Duration,
}

impl KubePodLabelerConfig {
    /// Creates an in-cluster configuration from `api_base_url` and `sa_dir`.
    #[must_use]
    pub fn from_sa_dir(api_base_url: impl Into<String>, sa_dir: &Path) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            token_path: sa_dir.join("token"),
            ca_cert_path: Some(sa_dir.join("ca.crt")),
            timeout: DEFAULT_KUBE_LABELER_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedEndpoint {
    pub(crate) use_tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) host_header: String,
    pub(crate) base_path: String,
}

/// Real Kubernetes [`PodLabeler`] that patches individual pod labels with
/// `application/merge-patch+json` over `tokio` and `tokio-rustls`.
pub struct KubePodLabeler {
    endpoint: ParsedEndpoint,
    token_path: PathBuf,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
}

impl fmt::Debug for KubePodLabeler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubePodLabeler")
            .field("endpoint", &self.endpoint)
            .field("token_path", &self.token_path)
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl KubePodLabeler {
    /// Creates and validates a [`KubePodLabeler`].
    pub fn new(cfg: KubePodLabelerConfig) -> Result<Self, BrokerError> {
        if cfg.timeout.is_zero() {
            return Err(BrokerError::Config(
                "Kubernetes pod labeler timeout must be positive".to_owned(),
            ));
        }
        if cfg.token_path.as_os_str().is_empty() {
            return Err(BrokerError::Config(
                "Kubernetes pod labeler token_path must not be empty".to_owned(),
            ));
        }

        let endpoint = parse_api_base_url(&cfg.api_base_url)?;
        let tls_connector = match (endpoint.use_tls, &cfg.ca_cert_path) {
            (true, Some(ca_path)) => {
                let _ = ServerName::try_from(endpoint.host.clone()).map_err(|_| {
                    BrokerError::Config(
                        "Kubernetes API host is not a valid TLS server name".to_owned(),
                    )
                })?;
                Some(build_tls_connector(ca_path)?)
            }
            (true, None) => {
                return Err(BrokerError::Config(
                    "https api_base_url requires ca_cert_path".to_owned(),
                ));
            }
            (false, Some(_)) => {
                return Err(BrokerError::Config(
                    "http api_base_url cannot be used with ca_cert_path".to_owned(),
                ));
            }
            (false, None) => None,
        };

        Ok(Self {
            endpoint,
            token_path: cfg.token_path,
            tls_connector,
            timeout: cfg.timeout,
        })
    }

    /// Builds a [`KubePodLabeler`] from the standard in-cluster environment
    /// (`KUBERNETES_SERVICE_HOST`, `KUBERNETES_SERVICE_PORT`) and
    /// `/var/run/secrets/kubernetes.io/serviceaccount`.
    pub fn in_cluster() -> Result<Self, BrokerError> {
        Self::from_in_cluster(Path::new(DEFAULT_SA_DIR))
    }

    /// Builds a [`KubePodLabeler`] from the in-cluster environment and a custom
    /// service-account directory.
    pub fn from_in_cluster(sa_dir: &Path) -> Result<Self, BrokerError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").ok();
        let port = std::env::var("KUBERNETES_SERVICE_PORT").ok();
        Self::from_cluster_env(host.as_deref(), port.as_deref(), sa_dir)
    }

    fn from_cluster_env(
        host: Option<&str>,
        port: Option<&str>,
        sa_dir: &Path,
    ) -> Result<Self, BrokerError> {
        let host = host
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                BrokerError::Config(
                    "KUBERNETES_SERVICE_HOST is not set (not in a cluster)".to_owned(),
                )
            })?;
        let port = match port.map(str::trim).filter(|p| !p.is_empty()) {
            Some(raw) => {
                let parsed = raw.parse::<u16>().map_err(|_| {
                    BrokerError::Config(format!("invalid KUBERNETES_SERVICE_PORT '{raw}'"))
                })?;
                if parsed == 0 {
                    return Err(BrokerError::Config(
                        "KUBERNETES_SERVICE_PORT must be non-zero".to_owned(),
                    ));
                }
                parsed
            }
            None => 443,
        };

        let api_base_url = if host.contains(':') && !host.starts_with('[') {
            format!("https://[{host}]:{port}")
        } else {
            format!("https://{host}:{port}")
        };

        let cfg = KubePodLabelerConfig::from_sa_dir(api_base_url, sa_dir);
        fs::metadata(&cfg.token_path)
            .map_err(|e| BrokerError::Config(format!("broker service-account token: {e}")))?;
        Self::new(cfg)
    }

    fn read_token(&self) -> Result<Zeroizing<String>, BrokerError> {
        let raw = Zeroizing::new(fs::read_to_string(&self.token_path).map_err(|e| {
            BrokerError::Io(format!(
                "failed to read Kubernetes service-account token: {e}"
            ))
        })?);
        let trimmed = Zeroizing::new(raw.trim().to_owned());
        if trimmed.is_empty() {
            return Err(BrokerError::Io(
                "Kubernetes service-account token file is empty".to_owned(),
            ));
        }
        if trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(BrokerError::Io(
                "Kubernetes service-account token contains invalid control characters".to_owned(),
            ));
        }
        Ok(trimmed)
    }

    fn pod_patch_path(&self, namespace: &str, pod_name: &str) -> String {
        if self.endpoint.base_path.is_empty() {
            format!("/api/v1/namespaces/{namespace}/pods/{pod_name}")
        } else {
            format!(
                "{}/api/v1/namespaces/{namespace}/pods/{pod_name}",
                self.endpoint.base_path
            )
        }
    }

    /// Patches `labels` in one request. A label without a value is removed.
    async fn patch_pod_labels(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        labels: &[(&str, Option<&str>)],
    ) -> Result<(), BrokerError> {
        validate_dns1123_label(namespace, "namespace")?;
        let pod_name = pod_name.filter(|name| !name.is_empty()).ok_or_else(|| {
            BrokerError::InvalidRequest(
                "pod_name is required for Kubernetes pod labelling".to_owned(),
            )
        })?;
        validate_dns1123_subdomain(pod_name, "pod_name")?;
        if pod_uid.is_empty() || pod_uid.trim() != pod_uid {
            return Err(BrokerError::InvalidRequest(
                "pod_uid must be non-empty and trimmed".to_owned(),
            ));
        }
        let mut labels_map = serde_json::Map::with_capacity(labels.len());
        for (key, value) in labels {
            validate_label_key(key)?;
            if let Some(val) = value {
                validate_label_value(val)?;
            }
            labels_map.insert((*key).to_owned(), json!(value));
        }
        let body = serde_json::to_vec(&json!({
            "metadata": {
                "uid": pod_uid,
                "labels": Value::Object(labels_map)
            }
        }))
        .map_err(|e| BrokerError::Io(format!("failed to serialise pod label patch: {e}")))?;

        let path = self.pod_patch_path(namespace, pod_name);
        let token = self.read_token()?;

        let mut raw_req = Zeroizing::new(Vec::with_capacity(256 + body.len()));
        raw_req.extend_from_slice(b"PATCH ");
        raw_req.extend_from_slice(path.as_bytes());
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        raw_req.extend_from_slice(self.endpoint.host_header.as_bytes());
        raw_req.extend_from_slice(b"\r\nAuthorization: Bearer ");
        raw_req.extend_from_slice(token.as_bytes());
        raw_req.extend_from_slice(
            b"\r\nContent-Type: application/merge-patch+json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: ",
        );
        raw_req.extend_from_slice(body.len().to_string().as_bytes());
        raw_req.extend_from_slice(b"\r\n\r\n");
        raw_req.extend_from_slice(&body);
        drop(token);

        let fut = async {
            let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .map_err(|e| {
                    BrokerError::Io(format!("failed to connect to Kubernetes API server: {e}"))
                })?;

            if let Some(ref connector) = self.tls_connector {
                let server_name =
                    ServerName::try_from(self.endpoint.host.clone()).map_err(|_| {
                        BrokerError::Config(
                            "Kubernetes API host is not a valid TLS server name".to_owned(),
                        )
                    })?;
                let mut tls_stream = connector.connect(server_name, tcp).await.map_err(|e| {
                    BrokerError::Io(format!("Kubernetes API TLS handshake failed: {e}"))
                })?;
                exchange_http(&mut tls_stream, &raw_req, MAX_RESPONSE_BYTES).await
            } else {
                let mut stream = tcp;
                exchange_http(&mut stream, &raw_req, MAX_RESPONSE_BYTES).await
            }
        };

        let (status, resp_body) =
            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| {
                    BrokerError::Io("Kubernetes API pod label patch timed out".to_owned())
                })??;

        if status == 404 {
            // Removing a label from a pod that no longer exists is a no-op.
            if labels.iter().all(|(_, value)| value.is_none()) {
                return Ok(());
            }
            return Err(BrokerError::ClaimMismatch(format!(
                "Kubernetes pod '{namespace}/{pod_name}' does not exist (HTTP 404)"
            )));
        }

        // Kubernetes rejects a merge patch whose immutable metadata.uid disagrees with the
        // stored pod with HTTP 422 before writing, protecting a replacement pod with the same name.
        if status == 422 && is_uid_mismatch_status(&resp_body) {
            return Err(BrokerError::ClaimMismatch(format!(
                "Kubernetes pod UID mismatch for '{namespace}/{pod_name}': expected '{pod_uid}'"
            )));
        }

        if !(200..300).contains(&status) {
            return Err(BrokerError::Io(format!(
                "Kubernetes API pod label patch returned HTTP {status}"
            )));
        }

        if !resp_body.is_empty() {
            let parsed: Value = serde_json::from_slice(&resp_body).map_err(|e| {
                BrokerError::Io(format!(
                    "Kubernetes API pod label patch returned invalid JSON: {e}"
                ))
            })?;
            if let Some(returned_uid) = parsed
                .get("metadata")
                .and_then(|m| m.get("uid"))
                .and_then(Value::as_str)
            {
                if returned_uid != pod_uid {
                    return Err(BrokerError::ClaimMismatch(format!(
                        "Kubernetes pod UID mismatch for '{namespace}/{pod_name}': expected '{pod_uid}', got '{returned_uid}'"
                    )));
                }
            }
        }

        Ok(())
    }
}

#[async_trait]
impl PodLabeler for KubePodLabeler {
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError> {
        self.patch_pod_labels(
            namespace,
            pod_uid,
            pod_name,
            &[(label_key, Some(label_value))],
        )
        .await
    }

    async fn apply_access_labels(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        labels: &BTreeMap<String, String>,
    ) -> Result<(), BrokerError> {
        let labels: Vec<(&str, Option<&str>)> = labels
            .iter()
            .map(|(key, value)| (key.as_str(), Some(value.as_str())))
            .collect();
        self.patch_pod_labels(namespace, pod_uid, pod_name, &labels)
            .await
    }

    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
    ) -> Result<(), BrokerError> {
        self.patch_pod_labels(namespace, pod_uid, pod_name, &[(label_key, None)])
            .await
    }
}

/// Returns `true` when a Kubernetes HTTP 422 Status body rejects an immutable `metadata.uid`
/// change. Other validation errors stay I/O errors so callers do not ignore them.
fn is_uid_mismatch_status(resp_body: &[u8]) -> bool {
    let Ok(parsed) = serde_json::from_slice::<Value>(resp_body) else {
        return false;
    };
    if let Some(causes) = parsed
        .get("details")
        .and_then(|d| d.get("causes"))
        .and_then(Value::as_array)
    {
        if causes.iter().any(|cause| {
            cause
                .get("field")
                .and_then(Value::as_str)
                .is_some_and(|field| field == "metadata.uid")
        }) {
            return true;
        }
    }
    parsed
        .get("message")
        .and_then(Value::as_str)
        .is_some_and(|msg| msg.contains("metadata.uid"))
}

pub(crate) fn build_tls_connector(ca_cert_path: &Path) -> Result<TlsConnector, BrokerError> {
    let ca_pem = fs::read(ca_cert_path)
        .map_err(|e| BrokerError::Config(format!("read Kubernetes CA: {e}")))?;
    let mut roots = RootCertStore::empty();
    let certs: Vec<_> = rustls_pemfile::certs(&mut &*ca_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| BrokerError::Config(format!("parse Kubernetes CA: {e}")))?;
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(BrokerError::Config(
            "Kubernetes CA file contains no valid certificates".to_owned(),
        ));
    }
    let provider = rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Config(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub(crate) fn parse_api_base_url(raw: &str) -> Result<ParsedEndpoint, BrokerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BrokerError::Config(
            "Kubernetes api_base_url must not be empty".to_owned(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(BrokerError::Config(
            "Kubernetes api_base_url contains whitespace or control characters".to_owned(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(BrokerError::Config(
            "Kubernetes api_base_url must start with https:// or http://".to_owned(),
        ));
    };

    if rest.contains('?') || rest.contains('#') {
        return Err(BrokerError::Config(
            "Kubernetes api_base_url must not contain query or fragment".to_owned(),
        ));
    }

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(BrokerError::Config(
            "Kubernetes api_base_url authority is empty or contains credentials".to_owned(),
        ));
    }

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            BrokerError::Config("unterminated IPv6 host in Kubernetes api_base_url".to_owned())
        })?;
        let host = &after_open[..close];
        if host.is_empty() {
            return Err(BrokerError::Config(
                "empty IPv6 host in Kubernetes api_base_url".to_owned(),
            ));
        }
        let remainder = &after_open[close + 1..];
        let (port, host_header) = if remainder.is_empty() {
            (default_port, format!("[{host}]"))
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            let p = parse_nonzero_port(port_str)?;
            (p, format!("[{host}]:{p}"))
        } else {
            return Err(BrokerError::Config(
                "invalid IPv6 authority in Kubernetes api_base_url".to_owned(),
            ));
        };
        (host.to_owned(), port, host_header)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(BrokerError::Config(
                "invalid host in Kubernetes api_base_url".to_owned(),
            ));
        }
        let p = parse_nonzero_port(port_str)?;
        (h.to_owned(), p, format!("{h}:{p}"))
    } else {
        (authority.to_owned(), default_port, authority.to_owned())
    };

    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        host_header,
        base_path,
    })
}

fn parse_nonzero_port(raw: &str) -> Result<u16, BrokerError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| BrokerError::Config(format!("invalid port '{raw}' in api_base_url")))?;
    if port == 0 {
        return Err(BrokerError::Config(
            "port in api_base_url must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

/// Validates a Kubernetes DNS-1123 label (`1..=63` lowercase alphanumeric or `-`,
/// starting and ending with an alphanumeric character).
pub(crate) fn validate_dns1123_label(value: &str, field: &str) -> Result<(), BrokerError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: length must be 1..=63"
        )));
    }
    let is_lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_lower_alnum(bytes[0]) || !is_lower_alnum(bytes[bytes.len() - 1]) {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: must start and end with lowercase alphanumeric character"
        )));
    }
    if !bytes.iter().all(|&b| is_lower_alnum(b) || b == b'-') {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validates a Kubernetes DNS-1123 subdomain (`1..=253` chars, dot-separated DNS-1123 labels).
pub(crate) fn validate_dns1123_subdomain(value: &str, field: &str) -> Result<(), BrokerError> {
    if value.is_empty() || value.len() > 253 {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: length must be 1..=253"
        )));
    }
    for segment in value.split('.') {
        validate_dns1123_label(segment, field)?;
    }
    Ok(())
}

/// Validates a Kubernetes label key (`[prefix/]name`).
pub(crate) fn validate_label_key(key: &str) -> Result<(), BrokerError> {
    let name = if let Some((prefix, rest)) = key.split_once('/') {
        if rest.contains('/') {
            return Err(BrokerError::InvalidRequest(
                "invalid Kubernetes label key: multiple '/' separators".to_owned(),
            ));
        }
        validate_dns1123_subdomain(prefix, "label prefix")?;
        rest
    } else {
        key
    };
    validate_label_segment(name, "label key name", false)
}

/// Validates a Kubernetes label value (`0..=63` chars).
pub(crate) fn validate_label_value(value: &str) -> Result<(), BrokerError> {
    validate_label_segment(value, "label value", true)
}

fn validate_label_segment(value: &str, field: &str, allow_empty: bool) -> Result<(), BrokerError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: must not be empty"
        )));
    }
    if bytes.len() > 63 {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: length must be <= 63"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: must start and end with alphanumeric character"
        )));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(BrokerError::InvalidRequest(format!(
            "invalid Kubernetes {field}: contains disallowed characters"
        )));
    }
    Ok(())
}

pub(crate) async fn exchange_http<S>(
    stream: &mut S,
    raw_req: &[u8],
    max_body: usize,
) -> Result<(u16, Vec<u8>), BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(raw_req)
        .await
        .map_err(|e| BrokerError::Io(format!("failed to send Kubernetes API request: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| BrokerError::Io(format!("failed to flush Kubernetes API request: {e}")))?;

    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;

    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, MAX_HEADER_BYTES).await?;
    if n == 0 {
        return Err(BrokerError::Io(
            "Kubernetes API server closed connection without response".to_owned(),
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
            return Err(BrokerError::Io(
                "Kubernetes API HTTP response headers exceed limit".to_owned(),
            ));
        }
        let read_n = read_bounded_line(&mut reader, &mut line, remaining).await?;
        if read_n == 0 {
            return Err(BrokerError::Io(
                "unexpected EOF while reading Kubernetes API HTTP headers".to_owned(),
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
                    BrokerError::Io("invalid Content-Length header from Kubernetes API".to_owned())
                })?;
                if parsed > max_body {
                    return Err(BrokerError::Io(
                        "Kubernetes API HTTP response exceeds size limit".to_owned(),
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
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.map_err(|e| {
            BrokerError::Io(format!(
                "unexpected EOF while reading Kubernetes API HTTP body: {e}"
            ))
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
) -> Result<usize, BrokerError>
where
    R: AsyncRead + Unpin,
{
    let n = reader
        .take((max_bytes as u64).saturating_add(1))
        .read_line(out)
        .await
        .map_err(|e| {
            BrokerError::Io(format!("failed to read Kubernetes API HTTP response: {e}"))
        })?;
    if n > max_bytes {
        return Err(BrokerError::Io(
            "Kubernetes API HTTP header line exceeds limit".to_owned(),
        ));
    }
    Ok(n)
}

fn parse_status_code(status_line: &str) -> Result<u16, BrokerError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(BrokerError::Io(
            "Kubernetes API returned unsupported HTTP version".to_owned(),
        ));
    }
    let code_str = parts.next().unwrap_or("");
    code_str
        .parse::<u16>()
        .map_err(|_| BrokerError::Io(format!("invalid HTTP status code '{code_str}'")))
}

async fn read_chunked_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Vec<u8>, BrokerError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = read_bounded_line(reader, &mut size_line, 1024).await?;
        if n == 0 {
            return Err(BrokerError::Io(
                "unexpected EOF in chunked Kubernetes API response".to_owned(),
            ));
        }
        let size_hex = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            BrokerError::Io("invalid chunk size in Kubernetes API response".to_owned())
        })?;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > max_body {
            return Err(BrokerError::Io(
                "chunked Kubernetes API response exceeds size limit".to_owned(),
            ));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader.read_exact(&mut out[start..]).await.map_err(|e| {
            BrokerError::Io(format!(
                "unexpected EOF reading chunk from Kubernetes API: {e}"
            ))
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.map_err(|e| {
            BrokerError::Io(format!(
                "unexpected EOF reading chunk delimiter from Kubernetes API: {e}"
            ))
        })?;
        if &crlf != b"\r\n" {
            return Err(BrokerError::Io(
                "invalid chunk terminator in Kubernetes API response".to_owned(),
            ));
        }
    }
    Ok(out)
}

async fn read_eof_body<R>(
    reader: &mut BufReader<R>,
    max_body: usize,
) -> Result<Vec<u8>, BrokerError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    // Read up to max_body + 1 so we detect oversized responses.
    let mut limited = reader.take((max_body as u64).saturating_add(1));
    // A peer that closes without TLS close_notify may yield UnexpectedEof after data.
    match limited.read_to_end(&mut out).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => {
            return Err(BrokerError::Io(format!(
                "failed to read Kubernetes API HTTP body: {e}"
            )));
        }
    }
    if out.len() > max_body {
        return Err(BrokerError::Io(
            "Kubernetes API HTTP response exceeds size limit".to_owned(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn spawn_mock_kube_api(
        status_line: &'static str,
        response_body: String,
    ) -> (
        String,
        Arc<Mutex<Vec<CapturedRequest>>>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock kube api");
        let addr = listener.local_addr().expect("mock addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let captured_bg = Arc::clone(&captured);
        let hits_bg = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();

                let mut headers = BTreeMap::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_owned();
                        if key == "content-length" {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.insert(key, val);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                captured_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(CapturedRequest {
                        method,
                        path,
                        headers,
                        body,
                    });

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        (format!("http://{addr}"), captured, hits, handle)
    }

    fn write_token(dir: &TempDir, value: &str) -> PathBuf {
        let path = dir.path().join("token");
        fs::write(&path, value).expect("write token");
        path
    }

    #[tokio::test]
    async fn recording_labeler_preserves_unrelated_labels_on_remove() {
        let labeler = RecordingPodLabeler::new();
        labeler.seed_label("agents", "pod-1", "app", "worker");
        labeler
            .apply_access_label(
                "agents",
                "pod-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
                "granted",
            )
            .await
            .expect("apply app label");
        labeler
            .apply_access_label(
                "agents",
                "pod-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-db",
                "granted",
            )
            .await
            .expect("apply db label");

        labeler
            .remove_access_label(
                "agents",
                "pod-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect("remove app label");

        let remaining = labeler.labels_for_pod("agents", "pod-1");
        assert_eq!(remaining.get("app").map(String::as_str), Some("worker"));
        assert_eq!(
            remaining
                .get("keywarden.io/access-metrics-db")
                .map(String::as_str),
            Some("granted")
        );
        assert!(!remaining.contains_key("keywarden.io/access-metrics-app"));
        assert_eq!(labeler.ops().len(), 3);
    }

    #[tokio::test]
    async fn kube_labeler_applies_and_removes_single_label_with_merge_patch() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "sa-token-v1\n");
        let (base_url, captured, _hits, handle) = spawn_mock_kube_api(
            "200 OK",
            json!({
                "metadata": {
                    "name": "worker-0",
                    "namespace": "agents",
                    "uid": "12345678-90ab-cdef-1234-567890abcdef"
                }
            })
            .to_string(),
        )
        .await;

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: base_url,
            token_path: token_path.clone(),
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        // Debug must never leak the token.
        let dbg = format!("{labeler:?}");
        assert!(!dbg.contains("sa-token-v1"));

        labeler
            .apply_access_label(
                "agents",
                "12345678-90ab-cdef-1234-567890abcdef",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
                "granted",
            )
            .await
            .expect("apply label succeeds");

        // Rotate the projected token on disk and confirm the next call picks it up.
        fs::write(&token_path, "sa-token-v2").expect("rotate token");

        labeler
            .remove_access_label(
                "agents",
                "12345678-90ab-cdef-1234-567890abcdef",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect("remove label succeeds");

        handle.abort();

        let reqs = captured.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(reqs.len(), 2);

        // Apply request checks.
        assert_eq!(reqs[0].method, "PATCH");
        assert_eq!(reqs[0].path, "/api/v1/namespaces/agents/pods/worker-0");
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer sa-token-v1")
        );
        assert_eq!(
            reqs[0].headers.get("content-type").map(String::as_str),
            Some("application/merge-patch+json")
        );
        let apply_json: Value = serde_json::from_slice(&reqs[0].body).expect("apply json");
        assert_eq!(
            apply_json,
            json!({
                "metadata": {
                    "uid": "12345678-90ab-cdef-1234-567890abcdef",
                    "labels": {"keywarden.io/access-metrics-app": "granted"}
                }
            })
        );

        // Remove request checks (per-label coexistence via null value).
        assert_eq!(reqs[1].method, "PATCH");
        assert_eq!(reqs[1].path, "/api/v1/namespaces/agents/pods/worker-0");
        assert_eq!(
            reqs[1].headers.get("authorization").map(String::as_str),
            Some("Bearer sa-token-v2")
        );
        assert_eq!(
            reqs[1].headers.get("content-type").map(String::as_str),
            Some("application/merge-patch+json")
        );
        let remove_json: Value = serde_json::from_slice(&reqs[1].body).expect("remove json");
        assert_eq!(
            remove_json,
            json!({
                "metadata": {
                    "uid": "12345678-90ab-cdef-1234-567890abcdef",
                    "labels": {"keywarden.io/access-metrics-app": null}
                }
            })
        );
    }

    #[tokio::test]
    async fn kube_labeler_sets_several_labels_in_one_patch() {
        let dir = TempDir::new().expect("tempdir");
        let uid = "12345678-90ab-cdef-1234-567890abcdef";
        let (api_base_url, captured, hits, handle) =
            spawn_mock_kube_api("200 OK", json!({"metadata": {"uid": uid}}).to_string()).await;
        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url,
            token_path: write_token(&dir, "sa-token"),
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        let labels = BTreeMap::from([
            ("example.io/ssh-node-a".to_owned(), "granted".to_owned()),
            ("example.io/ssh-owner".to_owned(), "keywarden".to_owned()),
        ]);
        labeler
            .apply_access_labels("agents", uid, Some("worker-0"), &labels)
            .await
            .expect("apply labels");
        let mut bad = labels.clone();
        bad.insert("not a label".to_owned(), "granted".to_owned());
        labeler
            .apply_access_labels("agents", uid, Some("worker-0"), &bad)
            .await
            .expect_err("one bad label stops the whole write");
        handle.abort();

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let requests = captured.lock().unwrap_or_else(|e| e.into_inner());
        let body: Value = serde_json::from_slice(&requests[0].body).expect("json");
        assert_eq!(body, json!({"metadata": {"uid": uid, "labels": labels}}));
    }

    #[tokio::test]
    async fn kube_labeler_fails_closed_on_uid_mismatch() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token");
        let (base_url, _captured, _hits, handle) = spawn_mock_kube_api(
            "200 OK",
            json!({
                "metadata": {
                    "name": "worker-0",
                    "namespace": "agents",
                    "uid": "ffffffff-ffff-ffff-ffff-ffffffffffff"
                }
            })
            .to_string(),
        )
        .await;

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: base_url,
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        let err = labeler
            .apply_access_label(
                "agents",
                "12345678-90ab-cdef-1234-567890abcdef",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
                "granted",
            )
            .await
            .expect_err("UID mismatch must fail closed");
        handle.abort();

        assert_eq!(err.code(), "claim_mismatch");
        assert!(!err.to_string().contains("secret-token"));
    }

    #[tokio::test]
    async fn kube_labeler_rejects_invalid_inputs_before_any_http_call() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token");
        let (base_url, _captured, hits, handle) =
            spawn_mock_kube_api("200 OK", "{}".to_owned()).await;

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: base_url,
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        // Missing or empty pod_name.
        for bad_pod in [
            None,
            Some(""),
            Some("../other"),
            Some("Pod_Upper"),
            Some("a/b"),
            Some("a?x=1"),
        ] {
            let err = labeler
                .apply_access_label("agents", "uid-1", bad_pod, "keywarden.io/access", "granted")
                .await
                .expect_err("invalid pod_name must fail");
            assert_eq!(err.code(), "invalid_request");
        }

        // Invalid namespace.
        for bad_ns in ["", "Agents", "ns/sub", "ns..1", "-leading", "trailing-"] {
            let err = labeler
                .apply_access_label(
                    bad_ns,
                    "uid-1",
                    Some("worker-0"),
                    "keywarden.io/access",
                    "granted",
                )
                .await
                .expect_err("invalid namespace must fail");
            assert_eq!(err.code(), "invalid_request");
        }

        // Invalid label key.
        for bad_key in ["", "a/b/c", "UPPER/name", "keywarden.io/-bad", "bad key"] {
            let err = labeler
                .remove_access_label("agents", "uid-1", Some("worker-0"), bad_key)
                .await
                .expect_err("invalid label key must fail");
            assert_eq!(err.code(), "invalid_request");
        }

        handle.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "invalid inputs must never send HTTP requests"
        );
    }

    #[tokio::test]
    async fn kube_labeler_maps_http_403_404_500_to_broker_error() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token-never-leak");

        for (status, code) in [
            ("403 Forbidden", "io_error"),
            ("404 Not Found", "claim_mismatch"),
            ("500 Internal Server Error", "io_error"),
        ] {
            let (base_url, _captured, _hits, handle) =
                spawn_mock_kube_api(status, r#"{"kind":"Status","status":"Failure"}"#.to_owned())
                    .await;
            let labeler = KubePodLabeler::new(KubePodLabelerConfig {
                api_base_url: base_url,
                token_path: token_path.clone(),
                ca_cert_path: None,
                timeout: Duration::from_secs(5),
            })
            .expect("construct KubePodLabeler");

            let err = labeler
                .apply_access_label(
                    "agents",
                    "uid-1",
                    Some("worker-0"),
                    "keywarden.io/access-metrics-app",
                    "granted",
                )
                .await
                .expect_err("non-2xx must return BrokerError");
            handle.abort();

            assert_eq!(err.code(), code);
            let code_prefix = &status[..3];
            assert!(
                err.to_string().contains(code_prefix),
                "expected status {code_prefix} in error: {err}"
            );
            assert!(!err.to_string().contains("secret-token-never-leak"));
        }
    }

    #[test]
    fn in_cluster_env_fails_closed_when_host_missing() {
        let dir = TempDir::new().expect("tempdir");
        let err = KubePodLabeler::from_cluster_env(None, Some("443"), dir.path())
            .expect_err("missing host must fail closed");
        assert_eq!(err.code(), "config_error");
        assert!(err.to_string().contains("KUBERNETES_SERVICE_HOST"));
    }

    #[test]
    fn kube_labeler_rejects_mismatched_tls_config() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "tok");
        let ca_path = dir.path().join("ca.crt");
        fs::write(&ca_path, "dummy").expect("write dummy ca");

        // https without ca_cert_path must fail closed.
        let err = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: "https://127.0.0.1:6443".to_owned(),
            token_path: token_path.clone(),
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect_err("https without CA must fail");
        assert_eq!(err.code(), "config_error");

        // http with ca_cert_path must fail closed.
        let err = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: "http://127.0.0.1:6443".to_owned(),
            token_path,
            ca_cert_path: Some(ca_path),
            timeout: Duration::from_secs(5),
        })
        .expect_err("http with CA must fail");
        assert_eq!(err.code(), "config_error");
    }

    #[tokio::test]
    async fn kube_labeler_rejects_mismatched_uid_before_mutating_pod() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token");
        let pod_uid = "22222222-2222-2222-2222-222222222222".to_owned();
        let labels = Arc::new(Mutex::new(BTreeMap::from([(
            "keywarden.io/access-metrics-app".to_owned(),
            "granted".to_owned(),
        )])));
        let labels_bg = Arc::clone(&labels);
        let stored_uid = pod_uid.clone();

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stateful mock kube api");
        let addr = listener.local_addr().expect("mock addr");
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body).await;
                }
                let patch: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let req_uid = patch
                    .get("metadata")
                    .and_then(|m| m.get("uid"))
                    .and_then(Value::as_str);

                let (status_line, resp_body) = if req_uid != Some(stored_uid.as_str()) {
                    // Reject immutable metadata.uid change before mutating labels.
                    (
                        "422 Unprocessable Entity",
                        json!({
                            "kind": "Status",
                            "status": "Failure",
                            "reason": "Invalid",
                            "code": 422,
                            "message": format!(
                                "Pod \"worker-0\" is invalid: metadata.uid: Invalid value: \"{}\": field is immutable",
                                req_uid.unwrap_or("")
                            ),
                            "details": {
                                "causes": [{
                                    "reason": "FieldValueInvalid",
                                    "message": "field is immutable",
                                    "field": "metadata.uid"
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else {
                    let mut map = labels_bg.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(patch_labels) = patch
                        .get("metadata")
                        .and_then(|m| m.get("labels"))
                        .and_then(Value::as_object)
                    {
                        for (k, v) in patch_labels {
                            match v {
                                Value::Null => {
                                    map.remove(k);
                                }
                                Value::String(s) => {
                                    map.insert(k.clone(), s.clone());
                                }
                                _ => {}
                            }
                        }
                    }
                    (
                        "200 OK",
                        json!({
                            "metadata": {
                                "name": "worker-0",
                                "namespace": "agents",
                                "uid": stored_uid,
                                "labels": *map,
                            }
                        })
                        .to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: format!("http://{addr}"),
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        let stale_uid = "11111111-1111-1111-1111-111111111111";
        let err = labeler
            .remove_access_label(
                "agents",
                stale_uid,
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect_err("stale UID remove must return ClaimMismatch");
        assert_eq!(err.code(), "claim_mismatch");
        // Replacement pod keeps its active label untouched.
        assert_eq!(
            labels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get("keywarden.io/access-metrics-app")
                .map(String::as_str),
            Some("granted")
        );

        let err = labeler
            .apply_access_label(
                "agents",
                stale_uid,
                Some("worker-0"),
                "keywarden.io/access-metrics-db",
                "granted",
            )
            .await
            .expect_err("stale UID apply must return ClaimMismatch");
        assert_eq!(err.code(), "claim_mismatch");
        assert!(!labels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key("keywarden.io/access-metrics-db"));

        // A call with the replacement pod's real UID succeeds.
        labeler
            .remove_access_label(
                "agents",
                &pod_uid,
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect("matching UID remove succeeds");
        assert!(labels.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

        handle.abort();
    }

    #[tokio::test]
    async fn kube_labeler_maps_non_uid_422_to_io_error() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token");
        let (base_url, _captured, _hits, handle) = spawn_mock_kube_api(
            "422 Unprocessable Entity",
            json!({
                "kind": "Status",
                "status": "Failure",
                "reason": "Invalid",
                "code": 422,
                "message": "Pod \"worker-0\" is invalid: metadata.labels: Invalid value",
                "details": {
                    "causes": [{
                        "field": "metadata.labels",
                        "message": "Invalid value"
                    }]
                }
            })
            .to_string(),
        )
        .await;

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: base_url,
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        let err = labeler
            .remove_access_label(
                "agents",
                "uid-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect_err("non-UID 422 must fail as io_error");
        handle.abort();
        assert_eq!(err.code(), "io_error");
        assert!(err.to_string().contains("422"));
    }

    #[tokio::test]
    async fn kube_labeler_treats_404_as_noop_on_remove_but_fails_on_apply() {
        let dir = TempDir::new().expect("tempdir");
        let token_path = write_token(&dir, "secret-token");
        let (base_url, _captured, _hits, handle) = spawn_mock_kube_api(
            "404 Not Found",
            r#"{"kind":"Status","status":"Failure","code":404}"#.to_owned(),
        )
        .await;

        let labeler = KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: base_url,
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
        })
        .expect("construct KubePodLabeler");

        // Removing a label from a deleted pod succeeds as a no-op.
        labeler
            .remove_access_label(
                "agents",
                "uid-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
            )
            .await
            .expect("404 on remove must be a no-op");

        // Applying a label to a missing pod must still fail.
        let err = labeler
            .apply_access_label(
                "agents",
                "uid-1",
                Some("worker-0"),
                "keywarden.io/access-metrics-app",
                "granted",
            )
            .await
            .expect_err("404 on apply must fail");
        handle.abort();
        assert_eq!(err.code(), "claim_mismatch");
        assert!(err.to_string().contains("404"));
    }
}
