//! Kubernetes projected service-account token verification through the `TokenReview` API.
//!
//! The broker sends the caller's projected token to the in-cluster API server and
//! accepts it only when the API server confirms the configured audience and
//! reports the bound pod UID. [`NamespaceRestrictedVerifier`] then limits the
//! accepted namespaces. Both verifiers plug into
//! [`ServiceAccountVerifier`](crate::identity::ServiceAccountVerifier).

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};

use crate::error::BrokerError;
use crate::identity::{ServiceAccountClaims, ServiceAccountVerifier};

/// Default in-cluster service-account directory.
pub const DEFAULT_SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const POD_UID_EXTRA: &str = "authentication.kubernetes.io/pod-uid";
const POD_NAME_EXTRA: &str = "authentication.kubernetes.io/pod-name";
const SA_USER_PREFIX: &str = "system:serviceaccount:";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Wraps a verifier and accepts only claims from an allow-listed set of namespaces.
#[derive(Debug)]
pub struct NamespaceRestrictedVerifier {
    inner: Arc<dyn ServiceAccountVerifier>,
    allowed: BTreeSet<String>,
}

impl NamespaceRestrictedVerifier {
    /// Creates a restricted verifier. `allowed` must hold at least one namespace.
    pub fn new(
        inner: Arc<dyn ServiceAccountVerifier>,
        allowed: impl IntoIterator<Item = String>,
    ) -> Result<Self, BrokerError> {
        let allowed: BTreeSet<String> = allowed.into_iter().collect();
        if allowed.is_empty() {
            return Err(BrokerError::Config(
                "at least one allowed namespace is required".to_owned(),
            ));
        }
        Ok(Self { inner, allowed })
    }
}

impl ServiceAccountVerifier for NamespaceRestrictedVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        let claims = self.inner.verify(token)?;
        if !self.allowed.contains(&claims.namespace) {
            return Err(BrokerError::UnauthorizedPeer(format!(
                "service-account namespace '{}' is not allowed",
                claims.namespace
            )));
        }
        Ok(claims)
    }
}

/// Verifies tokens with the Kubernetes `TokenReview` API using the broker's own
/// in-cluster service account.
pub struct TokenReviewVerifier {
    audience: String,
    host: String,
    port: u16,
    broker_token_path: PathBuf,
    tls: Arc<ClientConfig>,
}

impl std::fmt::Debug for TokenReviewVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenReviewVerifier")
            .field("audience", &self.audience)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

impl TokenReviewVerifier {
    /// Builds a verifier from the in-cluster environment (`KUBERNETES_SERVICE_HOST`,
    /// `KUBERNETES_SERVICE_PORT`) and the service-account directory.
    pub fn from_in_cluster(
        audience: impl Into<String>,
        sa_dir: &Path,
    ) -> Result<Self, BrokerError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
            BrokerError::Config("KUBERNETES_SERVICE_HOST is not set (not in a cluster)".to_owned())
        })?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT")
            .ok()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        let ca_pem = fs::read(sa_dir.join("ca.crt"))
            .map_err(|e| BrokerError::Config(format!("read Kubernetes CA: {e}")))?;
        let broker_token_path = sa_dir.join("token");
        fs::metadata(&broker_token_path)
            .map_err(|e| BrokerError::Config(format!("broker service-account token: {e}")))?;
        let audience = audience.into();
        if audience.is_empty() {
            return Err(BrokerError::Config(
                "empty service-account audience".to_owned(),
            ));
        }
        Ok(Self {
            audience,
            host,
            port,
            broker_token_path,
            tls: Arc::new(build_tls(&ca_pem)?),
        })
    }

    fn review(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        let broker_token = fs::read_to_string(&self.broker_token_path)
            .map_err(|e| BrokerError::UnauthorizedPeer(format!("broker token unreadable: {e}")))?;
        let body = build_token_review_body(token, &self.audience);
        let request = format!(
            "POST /apis/authentication.k8s.io/v1/tokenreviews HTTP/1.1\r\nHost: {}\r\n\
             Authorization: Bearer {}\r\nContent-Type: application/json\r\n\
             Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            broker_token.trim(),
            body.len()
        );
        let raw = self.round_trip(request.as_bytes(), body.as_bytes())?;
        let body = http_json_body(&raw)?;
        parse_token_review(&body, &self.audience)
    }

    fn round_trip(&self, head: &[u8], body: &[u8]) -> Result<Vec<u8>, BrokerError> {
        let fail = |m: String| BrokerError::UnauthorizedPeer(format!("TokenReview: {m}"));
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| fail(format!("resolve: {e}")))?
            .next()
            .ok_or_else(|| fail("no address".to_owned()))?;
        let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
            .map_err(|e| fail(format!("connect: {e}")))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
        let name = ServerName::try_from(self.host.clone())
            .map_err(|e| fail(format!("server name: {e}")))?;
        let conn = ClientConnection::new(Arc::clone(&self.tls), name)
            .map_err(|e| fail(format!("tls: {e}")))?;
        let mut stream = StreamOwned::new(conn, tcp);
        stream
            .write_all(head)
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|e| fail(format!("write: {e}")))?;
        let mut out = Vec::new();
        // A peer that closes without a TLS close_notify yields an error after the data: keep the data.
        let _ = (&mut stream).take(MAX_RESPONSE_BYTES).read_to_end(&mut out);
        Ok(out)
    }
}

impl ServiceAccountVerifier for TokenReviewVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        use tokio::runtime::{Handle, RuntimeFlavor};
        match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| self.review(token))
            }
            _ => self.review(token),
        }
    }
}

fn build_tls(ca_pem: &[u8]) -> Result<ClientConfig, BrokerError> {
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
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Config(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Builds the `TokenReview` request body for one token and audience.
#[must_use]
pub fn build_token_review_body(token: &str, audience: &str) -> String {
    json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenReview",
        "spec": { "token": token, "audiences": [audience] }
    })
    .to_string()
}

/// Splits an HTTP/1.1 response, requires status 200 or 201 and returns the decoded body.
pub fn http_json_body(raw: &[u8]) -> Result<Vec<u8>, BrokerError> {
    let bad = |m: &str| BrokerError::UnauthorizedPeer(format!("TokenReview: {m}"));
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("incomplete HTTP response"))?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| bad("non-UTF-8 header"))?;
    let body = &raw[split + 4..];
    let mut lines = head.lines();
    let status = lines.next().unwrap_or_default();
    let code = status.split_whitespace().nth(1).unwrap_or_default();
    if code != "200" && code != "201" {
        return Err(bad(&format!("API server answered status {code}")));
    }
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if chunked {
        decode_chunked(body).ok_or_else(|| bad("invalid chunked body"))
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = data.windows(2).position(|w| w == b"\r\n")?;
        let size_txt = std::str::from_utf8(&data[..eol]).ok()?;
        let size = usize::from_str_radix(size_txt.split(';').next()?.trim(), 16).ok()?;
        data = &data[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Parses a `TokenReview` response into verified claims.
///
/// Requires `status.authenticated`, the configured audience in `status.audiences`,
/// a `system:serviceaccount:<namespace>:<name>` user and a pod UID in the user extras.
pub fn parse_token_review(
    body: &[u8],
    audience: &str,
) -> Result<ServiceAccountClaims, BrokerError> {
    let bad = |m: &str| BrokerError::UnauthorizedPeer(format!("TokenReview: {m}"));
    let v: Value = serde_json::from_slice(body).map_err(|_| bad("invalid JSON"))?;
    let status = v.get("status").ok_or_else(|| bad("missing status"))?;
    if status.get("authenticated").and_then(Value::as_bool) != Some(true) {
        return Err(bad("token is not authenticated"));
    }
    let aud_ok = status
        .get("audiences")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(audience)));
    if !aud_ok {
        return Err(bad("token audience does not match"));
    }
    let user = status.get("user").ok_or_else(|| bad("missing user"))?;
    let username = user
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("missing username"))?;
    let rest = username
        .strip_prefix(SA_USER_PREFIX)
        .ok_or_else(|| bad("token is not a service-account token"))?;
    let namespace = rest
        .split(':')
        .next()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| bad("missing namespace"))?;
    let extra = |key: &str| {
        user.get("extra")
            .and_then(|e| e.get(key))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let pod_uid = extra(POD_UID_EXTRA).ok_or_else(|| bad("token is not bound to a pod"))?;
    Ok(ServiceAccountClaims {
        pod_uid,
        namespace: namespace.to_owned(),
        pod_name: extra(POD_NAME_EXTRA),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Fixed(ServiceAccountClaims);
    impl ServiceAccountVerifier for Fixed {
        fn verify(&self, _token: &str) -> Result<ServiceAccountClaims, BrokerError> {
            Ok(self.0.clone())
        }
    }

    fn review(authenticated: bool, aud: &str, user: &str, uid: Option<&str>) -> Vec<u8> {
        let extra = uid.map_or_else(
            || json!({}),
            |u| json!({ POD_UID_EXTRA: [u], POD_NAME_EXTRA: ["agent-0"] }),
        );
        json!({"status": {
            "authenticated": authenticated,
            "audiences": [aud],
            "user": {"username": user, "extra": extra}
        }})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn parses_valid_review() {
        let body = review(
            true,
            "keywarden",
            "system:serviceaccount:agents:runner",
            Some("uid-1"),
        );
        let c = parse_token_review(&body, "keywarden").expect("valid");
        assert_eq!(c.pod_uid, "uid-1");
        assert_eq!(c.namespace, "agents");
        assert_eq!(c.pod_name.as_deref(), Some("agent-0"));
    }

    #[test]
    fn rejects_bad_reviews() {
        let ok_user = "system:serviceaccount:agents:runner";
        for body in [
            review(false, "keywarden", ok_user, Some("u")),
            review(true, "other", ok_user, Some("u")),
            review(true, "keywarden", "system:node:x", Some("u")),
            review(true, "keywarden", ok_user, None),
            b"not json".to_vec(),
            b"{}".to_vec(),
        ] {
            assert!(parse_token_review(&body, "keywarden").is_err());
        }
    }

    #[test]
    fn decodes_plain_and_chunked_http() {
        let plain = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(http_json_body(plain).expect("plain"), b"{}");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n3\r\n\":1\r\n2\r\n}\n\r\n0\r\n\r\n";
        assert_eq!(http_json_body(chunked).expect("chunked"), b"{\"a\":1}\n");
        assert!(http_json_body(b"HTTP/1.1 403 Forbidden\r\n\r\n{}").is_err());
        assert!(http_json_body(b"garbage").is_err());
    }

    #[test]
    fn namespace_restriction_enforced() {
        let claims = ServiceAccountClaims {
            pod_uid: "u".to_owned(),
            namespace: "agents".to_owned(),
            pod_name: None,
        };
        let inner: Arc<dyn ServiceAccountVerifier> = Arc::new(Fixed(claims));
        let ok = NamespaceRestrictedVerifier::new(Arc::clone(&inner), ["agents".to_owned()])
            .expect("config");
        assert!(ok.verify("t").is_ok());
        let wrong = NamespaceRestrictedVerifier::new(Arc::clone(&inner), ["other".to_owned()])
            .expect("config");
        assert_eq!(
            wrong.verify("t").expect_err("wrong ns").code(),
            "unauthorized_peer"
        );
        assert!(NamespaceRestrictedVerifier::new(inner, Vec::new()).is_err());
    }
}
