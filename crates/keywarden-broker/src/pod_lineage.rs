//! Kubernetes pod annotation reader for verified thread lineage resolution.
//!
//! Fetches `GET /api/v1/namespaces/{ns}/pods/{name}`, enforces that
//! `metadata.uid` matches the peer's cgroup-verified `pod_uid` (failing closed
//! on mismatch or missing UID), and extracts trusted thread lineage annotations.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use keywarden_token::is_valid_thread_id;
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::BrokerError;
use crate::identity::{PeerIdentity, ThreadLineage, ThreadLineageResolver};
use crate::pod_labeler::{
    build_tls_connector, exchange_http, parse_api_base_url, validate_dns1123_label,
    validate_dns1123_subdomain, ParsedEndpoint, DEFAULT_KUBE_LABELER_TIMEOUT, MAX_RESPONSE_BYTES,
};
use crate::sa_verifier::DEFAULT_SA_DIR;

/// Default Kubernetes annotation prefix for trusted thread lineage annotations.
pub const DEFAULT_LINEAGE_ANNOTATION_PREFIX: &str = "keywarden.io";
/// Default trusted pod annotation carrying the thread identifier.
pub const ANNOTATION_THREAD_ID: &str = "keywarden.io/thread-id";
/// Default trusted pod annotation carrying the immediate parent thread identifier.
pub const ANNOTATION_PARENT_THREAD_ID: &str = "keywarden.io/parent-thread-id";
/// Default trusted pod annotation carrying the root thread identifier.
pub const ANNOTATION_ROOT_THREAD_ID: &str = "keywarden.io/root-thread-id";
/// Default trusted pod annotation carrying comma-separated ancestor thread identifiers.
pub const ANNOTATION_ANCESTOR_THREAD_IDS: &str = "keywarden.io/ancestor-thread-ids";

/// Configuration for [`KubePodLineageResolver`].
#[derive(Debug, Clone)]
pub struct KubePodLineageConfig {
    /// Kubernetes API base URL (`https://host[:port]` or `http://host[:port]` for tests).
    pub api_base_url: String,
    /// Path to the service-account bearer token file, re-read on every request.
    pub token_path: PathBuf,
    /// Optional path to the PEM-encoded Kubernetes CA bundle. Required for `https://`.
    pub ca_cert_path: Option<PathBuf>,
    /// Per-request timeout for connect, handshake, write and response read.
    pub timeout: Duration,
    /// Annotation prefix used to read thread lineage keys (default `keywarden.io`).
    pub annotation_prefix: String,
}

impl KubePodLineageConfig {
    /// Creates an in-cluster configuration from `api_base_url` and `sa_dir`.
    #[must_use]
    pub fn from_sa_dir(api_base_url: impl Into<String>, sa_dir: &Path) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            token_path: sa_dir.join("token"),
            ca_cert_path: Some(sa_dir.join("ca.crt")),
            timeout: DEFAULT_KUBE_LABELER_TIMEOUT,
            annotation_prefix: DEFAULT_LINEAGE_ANNOTATION_PREFIX.to_owned(),
        }
    }

    /// Sets a custom Kubernetes annotation prefix for thread lineage keys.
    #[must_use]
    pub fn with_annotation_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.annotation_prefix = prefix.into();
        self
    }
}

/// Real Kubernetes [`ThreadLineageResolver`] reading trusted pod annotations over
/// `tokio` and `tokio-rustls`.
pub struct KubePodLineageResolver {
    endpoint: ParsedEndpoint,
    token_path: PathBuf,
    tls_connector: Option<TlsConnector>,
    timeout: Duration,
    annotation_prefix: String,
    thread_id_key: String,
    parent_thread_id_key: String,
    root_thread_id_key: String,
    ancestor_thread_ids_key: String,
}

impl fmt::Debug for KubePodLineageResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubePodLineageResolver")
            .field("endpoint", &self.endpoint)
            .field("token_path", &self.token_path)
            .field("tls_enabled", &self.tls_connector.is_some())
            .field("timeout", &self.timeout)
            .field("annotation_prefix", &self.annotation_prefix)
            .finish()
    }
}

impl KubePodLineageResolver {
    /// Creates and validates a [`KubePodLineageResolver`].
    pub fn new(cfg: KubePodLineageConfig) -> Result<Self, BrokerError> {
        if cfg.timeout.is_zero() {
            return Err(BrokerError::Config(
                "Kubernetes pod lineage resolver timeout must be positive".to_owned(),
            ));
        }
        if cfg.token_path.as_os_str().is_empty() {
            return Err(BrokerError::Config(
                "Kubernetes pod lineage resolver token_path must not be empty".to_owned(),
            ));
        }
        if cfg.annotation_prefix.is_empty() || cfg.annotation_prefix.trim() != cfg.annotation_prefix
        {
            return Err(BrokerError::Config(
                "Kubernetes pod lineage annotation_prefix must be non-empty and trimmed".to_owned(),
            ));
        }
        validate_dns1123_subdomain(&cfg.annotation_prefix, "annotation_prefix").map_err(|e| {
            BrokerError::Config(format!("invalid pod lineage annotation_prefix: {e}"))
        })?;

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

        let prefix = cfg.annotation_prefix;
        let thread_id_key = format!("{prefix}/thread-id");
        let parent_thread_id_key = format!("{prefix}/parent-thread-id");
        let root_thread_id_key = format!("{prefix}/root-thread-id");
        let ancestor_thread_ids_key = format!("{prefix}/ancestor-thread-ids");

        Ok(Self {
            endpoint,
            token_path: cfg.token_path,
            tls_connector,
            timeout: cfg.timeout,
            annotation_prefix: prefix,
            thread_id_key,
            parent_thread_id_key,
            root_thread_id_key,
            ancestor_thread_ids_key,
        })
    }

    /// Builds a [`KubePodLineageResolver`] from the standard in-cluster environment
    /// and `/var/run/secrets/kubernetes.io/serviceaccount` using [`DEFAULT_LINEAGE_ANNOTATION_PREFIX`].
    pub fn in_cluster() -> Result<Self, BrokerError> {
        Self::in_cluster_with_prefix(DEFAULT_LINEAGE_ANNOTATION_PREFIX)
    }

    /// Builds a [`KubePodLineageResolver`] from the standard in-cluster environment
    /// with a custom `annotation_prefix`.
    pub fn in_cluster_with_prefix(
        annotation_prefix: impl Into<String>,
    ) -> Result<Self, BrokerError> {
        Self::from_in_cluster_with_prefix(Path::new(DEFAULT_SA_DIR), annotation_prefix)
    }

    /// Builds a [`KubePodLineageResolver`] from the in-cluster environment and a
    /// custom service-account directory.
    pub fn from_in_cluster(sa_dir: &Path) -> Result<Self, BrokerError> {
        Self::from_in_cluster_with_prefix(sa_dir, DEFAULT_LINEAGE_ANNOTATION_PREFIX)
    }

    /// Builds a [`KubePodLineageResolver`] from the in-cluster environment, a custom
    /// service-account directory, and a custom `annotation_prefix`.
    pub fn from_in_cluster_with_prefix(
        sa_dir: &Path,
        annotation_prefix: impl Into<String>,
    ) -> Result<Self, BrokerError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").ok();
        let port = std::env::var("KUBERNETES_SERVICE_PORT").ok();
        Self::from_cluster_env(host.as_deref(), port.as_deref(), sa_dir, annotation_prefix)
    }

    fn from_cluster_env(
        host: Option<&str>,
        port: Option<&str>,
        sa_dir: &Path,
        annotation_prefix: impl Into<String>,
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

        let cfg = KubePodLineageConfig::from_sa_dir(api_base_url, sa_dir)
            .with_annotation_prefix(annotation_prefix);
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

    fn pod_get_path(&self, namespace: &str, pod_name: &str) -> String {
        if self.endpoint.base_path.is_empty() {
            format!("/api/v1/namespaces/{namespace}/pods/{pod_name}")
        } else {
            format!(
                "{}/api/v1/namespaces/{namespace}/pods/{pod_name}",
                self.endpoint.base_path
            )
        }
    }
}

#[async_trait]
impl ThreadLineageResolver for KubePodLineageResolver {
    async fn resolve_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        let Some(namespace) = peer.namespace.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let Some(pod_name) = peer.pod_name.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        validate_dns1123_label(namespace, "namespace")?;
        validate_dns1123_subdomain(pod_name, "pod_name")?;
        if peer.pod_uid.is_empty() || peer.pod_uid.trim() != peer.pod_uid {
            return Err(BrokerError::InvalidRequest(
                "pod_uid must be non-empty and trimmed".to_owned(),
            ));
        }

        let path = self.pod_get_path(namespace, pod_name);
        let token = self.read_token()?;

        let mut raw_req = Zeroizing::new(Vec::with_capacity(256));
        raw_req.extend_from_slice(b"GET ");
        raw_req.extend_from_slice(path.as_bytes());
        raw_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        raw_req.extend_from_slice(self.endpoint.host_header.as_bytes());
        raw_req.extend_from_slice(b"\r\nAuthorization: Bearer ");
        raw_req.extend_from_slice(token.as_bytes());
        raw_req.extend_from_slice(b"\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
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

        let (status, resp_body) = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| BrokerError::Io("Kubernetes API pod get timed out".to_owned()))??;

        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(BrokerError::Io(format!(
                "Kubernetes API pod get returned HTTP {status}"
            )));
        }

        let parsed: Value = serde_json::from_slice(&resp_body).map_err(|e| {
            BrokerError::Io(format!("Kubernetes API pod get returned invalid JSON: {e}"))
        })?;

        let metadata = parsed.get("metadata").ok_or_else(|| {
            BrokerError::ClaimMismatch(format!(
                "Kubernetes pod '{namespace}/{pod_name}' response missing metadata"
            ))
        })?;

        let returned_uid = metadata
            .get("uid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::ClaimMismatch(format!(
                    "Kubernetes pod '{namespace}/{pod_name}' response missing metadata.uid"
                ))
            })?;

        if returned_uid != peer.pod_uid {
            return Err(BrokerError::ClaimMismatch(format!(
                "Kubernetes pod UID mismatch for '{namespace}/{pod_name}': expected '{}', got '{returned_uid}'",
                peer.pod_uid
            )));
        }

        let Some(annotations) = metadata.get("annotations").and_then(Value::as_object) else {
            return Ok(None);
        };

        let Some(thread_id) = annotations
            .get(&self.thread_id_key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        if !is_valid_thread_id(thread_id) {
            return Err(BrokerError::ClaimMismatch(format!(
                "invalid thread-id annotation on pod '{namespace}/{pod_name}'"
            )));
        }

        let parent_thread_id = parse_optional_thread_annotation(
            annotations.get(&self.parent_thread_id_key),
            &self.parent_thread_id_key,
            namespace,
            pod_name,
        )?;
        let root_thread_id = parse_optional_thread_annotation(
            annotations.get(&self.root_thread_id_key),
            &self.root_thread_id_key,
            namespace,
            pod_name,
        )?;

        let mut ancestor_thread_ids = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(raw_ancestors) = annotations
            .get(&self.ancestor_thread_ids_key)
            .and_then(Value::as_str)
        {
            for part in raw_ancestors.split(',') {
                let candidate = part.trim();
                if candidate.is_empty() {
                    continue;
                }
                if !is_valid_thread_id(candidate) {
                    return Err(BrokerError::ClaimMismatch(format!(
                        "invalid ancestor thread ID in annotation '{}' on pod '{namespace}/{pod_name}'",
                        self.ancestor_thread_ids_key
                    )));
                }
                if seen.insert(candidate.to_owned()) {
                    ancestor_thread_ids.push(candidate.to_owned());
                }
            }
        }

        Ok(Some(ThreadLineage {
            thread_id: thread_id.to_owned(),
            parent_thread_id,
            root_thread_id,
            ancestor_thread_ids,
        }))
    }
}

fn parse_optional_thread_annotation(
    value: Option<&Value>,
    key: &str,
    namespace: &str,
    pod_name: &str,
) -> Result<Option<String>, BrokerError> {
    let Some(raw) = value.and_then(Value::as_str) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !is_valid_thread_id(trimmed) {
        return Err(BrokerError::ClaimMismatch(format!(
            "invalid thread ID in annotation '{key}' on pod '{namespace}/{pod_name}'"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
    }

    async fn spawn_mock_kube_pod_api(
        status_line: &'static str,
        response_body: String,
    ) -> (
        String,
        Arc<Mutex<Vec<CapturedRequest>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock kube api");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    continue;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let mut headers = BTreeMap::new();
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
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                captured_bg
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(CapturedRequest {
                        method,
                        path,
                        headers,
                    });

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{addr}"), captured, handle)
    }

    fn peer(pod_uid: &str, ns: &str, name: &str) -> PeerIdentity {
        PeerIdentity {
            pid: 100,
            uid: 1000,
            gid: 1000,
            pod_uid: pod_uid.to_owned(),
            namespace: Some(ns.to_owned()),
            pod_name: Some(name.to_owned()),
            lineage: None,
        }
    }

    fn resolver_for(dir: &TempDir, base_url: String) -> KubePodLineageResolver {
        resolver_for_prefix(dir, base_url, DEFAULT_LINEAGE_ANNOTATION_PREFIX)
    }

    fn resolver_for_prefix(
        dir: &TempDir,
        base_url: String,
        prefix: &str,
    ) -> KubePodLineageResolver {
        let token_path = dir.path().join("token");
        fs::write(&token_path, "test-sa-token\n").expect("write token");
        KubePodLineageResolver::new(KubePodLineageConfig {
            api_base_url: base_url,
            token_path,
            ca_cert_path: None,
            timeout: Duration::from_secs(5),
            annotation_prefix: prefix.to_owned(),
        })
        .expect("build resolver")
    }

    #[tokio::test]
    async fn resolves_valid_thread_lineage_annotations_when_uid_matches() {
        let dir = TempDir::new().expect("tempdir");
        let pod_uid = "12345678-90ab-cdef-1234-567890abcdef";
        let body = json!({
            "metadata": {
                "name": "worker-1",
                "namespace": "agents",
                "uid": pod_uid,
                "annotations": {
                    ANNOTATION_THREAD_ID: "thread-grandchild",
                    ANNOTATION_PARENT_THREAD_ID: "thread-child",
                    ANNOTATION_ROOT_THREAD_ID: "thread-root",
                    ANNOTATION_ANCESTOR_THREAD_IDS: "thread-child, thread-root, thread-child"
                }
            }
        })
        .to_string();
        let (url, captured, handle) = spawn_mock_kube_pod_api("200 OK", body).await;
        let resolver = resolver_for(&dir, url);

        let lineage = resolver
            .resolve_lineage(&peer(pod_uid, "agents", "worker-1"))
            .await
            .expect("resolve lineage")
            .expect("lineage present");
        assert_eq!(lineage.thread_id, "thread-grandchild");
        assert_eq!(lineage.parent_thread_id.as_deref(), Some("thread-child"));
        assert_eq!(lineage.root_thread_id.as_deref(), Some("thread-root"));
        assert_eq!(
            lineage.ancestor_thread_ids,
            vec!["thread-child".to_owned(), "thread-root".to_owned()]
        );
        assert!(lineage.matches_ancestor("thread-grandchild"));
        assert!(lineage.matches_ancestor("thread-child"));
        assert!(lineage.matches_ancestor("thread-root"));
        assert!(!lineage.matches_ancestor("thread-unrelated"));

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].path, "/api/v1/namespaces/agents/pods/worker-1");
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer test-sa-token")
        );
        handle.abort();
    }

    #[tokio::test]
    async fn uid_mismatch_and_missing_uid_fail_closed_with_claim_mismatch() {
        let dir = TempDir::new().expect("tempdir");

        // 1. UID mismatch fails closed.
        let mismatch_body = json!({
            "metadata": {
                "name": "worker-1",
                "namespace": "agents",
                "uid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "annotations": {
                    ANNOTATION_THREAD_ID: "thread-1"
                }
            }
        })
        .to_string();
        let (url, _, handle) = spawn_mock_kube_pod_api("200 OK", mismatch_body).await;
        let resolver = resolver_for(&dir, url);
        let err = resolver
            .resolve_lineage(&peer(
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "agents",
                "worker-1",
            ))
            .await
            .expect_err("UID mismatch must fail closed");
        assert!(
            matches!(err, BrokerError::ClaimMismatch(_)),
            "expected ClaimMismatch, got {err:?}"
        );
        handle.abort();

        // 2. Missing metadata.uid fails closed.
        let missing_uid_body = json!({
            "metadata": {
                "name": "worker-1",
                "namespace": "agents",
                "annotations": {
                    ANNOTATION_THREAD_ID: "thread-1"
                }
            }
        })
        .to_string();
        let (url2, _, handle2) = spawn_mock_kube_pod_api("200 OK", missing_uid_body).await;
        let resolver2 = resolver_for(&dir, url2);
        let err = resolver2
            .resolve_lineage(&peer(
                "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                "agents",
                "worker-1",
            ))
            .await
            .expect_err("missing metadata.uid must fail closed");
        assert!(
            matches!(err, BrokerError::ClaimMismatch(_)),
            "expected ClaimMismatch, got {err:?}"
        );
        handle2.abort();
    }

    #[tokio::test]
    async fn missing_annotations_or_404_returns_none() {
        let dir = TempDir::new().expect("tempdir");
        let pod_uid = "12345678-90ab-cdef-1234-567890abcdef";

        let no_ann_body = json!({
            "metadata": {
                "name": "worker-2",
                "namespace": "agents",
                "uid": pod_uid
            }
        })
        .to_string();
        let (url, _, handle) = spawn_mock_kube_pod_api("200 OK", no_ann_body).await;
        let resolver = resolver_for(&dir, url);
        assert_eq!(
            resolver
                .resolve_lineage(&peer(pod_uid, "agents", "worker-2"))
                .await
                .expect("ok"),
            None
        );
        handle.abort();

        let (url404, _, handle404) =
            spawn_mock_kube_pod_api("404 Not Found", r#"{"status":"Failure"}"#.to_owned()).await;
        let resolver404 = resolver_for(&dir, url404);
        assert_eq!(
            resolver404
                .resolve_lineage(&peer(pod_uid, "agents", "worker-gone"))
                .await
                .expect("404 returns None"),
            None
        );
        handle404.abort();
    }

    #[tokio::test]
    async fn custom_annotation_prefix_is_honoured_and_invalid_prefix_rejected() {
        let dir = TempDir::new().expect("tempdir");
        let pod_uid = "12345678-90ab-cdef-1234-567890abcdef";
        let body = json!({
            "metadata": {
                "name": "worker-custom",
                "namespace": "agents",
                "uid": pod_uid,
                "annotations": {
                    "agents.example.com/thread-id": "thr-custom",
                    "agents.example.com/parent-thread-id": "thr-parent"
                }
            }
        })
        .to_string();
        let (url, _, handle) = spawn_mock_kube_pod_api("200 OK", body).await;
        let resolver = resolver_for_prefix(&dir, url, "agents.example.com");

        let lineage = resolver
            .resolve_lineage(&peer(pod_uid, "agents", "worker-custom"))
            .await
            .expect("resolve custom prefix")
            .expect("lineage present");
        assert_eq!(lineage.thread_id, "thr-custom");
        assert_eq!(lineage.parent_thread_id.as_deref(), Some("thr-parent"));
        handle.abort();

        let token_path = dir.path().join("token-bad");
        fs::write(&token_path, "test-sa-token\n").expect("write token");
        for bad_prefix in ["", " keywarden.io", "bad/prefix", "UPPER.example.com"] {
            let err = KubePodLineageResolver::new(KubePodLineageConfig {
                api_base_url: "http://127.0.0.1:8080".to_owned(),
                token_path: token_path.clone(),
                ca_cert_path: None,
                timeout: Duration::from_secs(5),
                annotation_prefix: bad_prefix.to_owned(),
            })
            .expect_err("invalid annotation_prefix must fail");
            assert!(
                matches!(err, BrokerError::Config(_)),
                "expected Config error for '{bad_prefix}', got {err:?}"
            );
        }
    }
}
