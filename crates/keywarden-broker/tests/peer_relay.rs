//! Integration tests for Ed25519-authenticated peer-relay HTTP endpoints (`mo-zywl24`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;
use std::time::Duration as StdDuration;

use ed25519_dalek::{SigningKey, VerifyingKey};
use keywarden_broker::{
    BrokerConfig, BrokerService, InMemoryStore, NewRevocation, NodeServer, NonceCheck,
    PeerNonceCache, PeerRelayHttpServer, RevokeSpool, SignerClient, Store,
};
use keywarden_signer::{
    ed25519_verifying_key_from_openssh, sign_attestation, sign_peer_request, verify_peer_response,
    CaSigner, NodeAttestation, NodeKeyRing, PeerAuthError, PeerRelayEnvelope, ServerConfig,
    SignedPeerResponse, SignerConfig, SignerServer, SignerService,
};
use keywarden_token::{format_utc_rfc3339, TrustedKeyRing};
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

struct Harness {
    _dir: TempDir,
    peer_addr: SocketAddr,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    ca_fp: String,
    ca_vk: VerifyingKey,
    node_a_sk: SigningKey,
    node_b_sk: SigningKey,
    rogue_sk: SigningKey,
    shutdown_tx: watch::Sender<bool>,
    signer_shutdown: Arc<std::sync::atomic::AtomicBool>,
}

impl Harness {
    async fn start() -> Self {
        Self::start_with_opts(None, None, None).await
    }

    async fn start_with_opts(
        audience: Option<&str>,
        nonces: Option<Arc<PeerNonceCache>>,
        max_conns_per_ip: Option<usize>,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let signer_sock = dir.path().join("signer.sock");
        let node_sock = dir.path().join("node.sock");
        let state_dir = dir.path().join("signer-state");
        std::fs::create_dir_all(&state_dir).expect("create state_dir");
        let spool_dir = dir.path().join("spool");

        let node_a_sk = SigningKey::from_bytes(&[11u8; 32]);
        let node_b_sk = SigningKey::from_bytes(&[22u8; 32]);
        let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);

        let mut node_keys = NodeKeyRing::new();
        node_keys
            .insert_bytes("node-a", node_a_sk.verifying_key().to_bytes())
            .expect("insert node-a");
        node_keys
            .insert_bytes("node-b", node_b_sk.verifying_key().to_bytes())
            .expect("insert node-b");

        let ca_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ca");
        let ca_pub_openssh = ca_key.public_key().to_openssh().expect("ca openssh pub");
        let ca_vk = ed25519_verifying_key_from_openssh(&ca_pub_openssh).expect("ca vk");
        let ca = CaSigner::from_private_key(ca_key).expect("ca signer");
        let ca_fp = ca.fingerprint().to_owned();
        let mut signer_cfg = SignerConfig::new(
            "test-deploy",
            &state_dir,
            TrustedKeyRing::new(),
            node_keys.clone(),
        );
        signer_cfg.strict_perms = false;
        let signer_svc = Arc::new(SignerService::new(signer_cfg, ca).expect("signer svc"));
        let signer_server = SignerServer::bind(
            ServerConfig {
                socket_path: signer_sock.clone(),
                allowed_broker_uid: current_uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            signer_svc,
        )
        .expect("bind signer");
        let signer_shutdown = signer_server.shutdown_handle();
        thread::spawn(move || {
            let _ = signer_server.serve();
        });

        let store = Arc::new(InMemoryStore::new());
        let spool = RevokeSpool::open(&spool_dir).expect("spool");
        let broker_cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), node_keys);
        let service = Arc::new(
            BrokerService::new(
                broker_cfg,
                Arc::clone(&store) as Arc<dyn Store>,
                SignerClient::new(&signer_sock, current_uid()),
                spool,
            )
            .expect("broker svc"),
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut peer_server =
            PeerRelayHttpServer::bind("127.0.0.1:0".parse().expect("addr"), Arc::clone(&service))
                .await
                .expect("bind peer relay")
                .with_shutdown_drain_grace(StdDuration::from_millis(250));
        if let Some(aud) = audience {
            peer_server = peer_server.with_audience(aud);
        }
        if let Some(nc) = nonces {
            peer_server = peer_server.with_nonce_cache(nc);
        }
        if let Some(limit) = max_conns_per_ip {
            peer_server = peer_server.with_max_conns_per_ip(limit);
        }
        let peer_addr = peer_server.local_addr();
        tokio::spawn(async move {
            let _ = peer_server.serve(shutdown_rx).await;
        });

        let node_server =
            NodeServer::bind(&node_sock, current_uid(), Arc::clone(&service)).expect("node server");
        let (_, node_rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = node_server.serve(node_rx).await;
        });

        Self {
            _dir: dir,
            peer_addr,
            service,
            store,
            ca_fp,
            ca_vk,
            node_a_sk,
            node_b_sk,
            rogue_sk,
            shutdown_tx,
            signer_shutdown,
        }
    }

    fn sign_valid_att(&self, node: &str, sk: &SigningKey, now: OffsetDateTime) -> String {
        sign_attestation(
            sk,
            &NodeAttestation {
                node: node.to_owned(),
                ca_fingerprint: self.ca_fp.clone(),
                timestamp: format_utc_rfc3339(now).expect("ts"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .expect("sign attestation")
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.signer_shutdown
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

async fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body_bytes = body.unwrap_or("").as_bytes();
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body_bytes.len(),
            body.unwrap_or("")
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).await.expect("write");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http split");
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status code");
    (code, body.to_owned())
}

fn wrap_signed<T: serde::Serialize>(
    sk: &SigningKey,
    node: &str,
    op: &str,
    aud: &str,
    nonce: &str,
    ts: OffsetDateTime,
    payload: T,
) -> String {
    let token = sign_peer_request(
        sk,
        &PeerRelayEnvelope {
            node: node.to_owned(),
            timestamp: format_utc_rfc3339(ts).expect("fmt ts"),
            nonce: nonce.to_owned(),
            op: op.to_owned(),
            aud: aud.to_owned(),
            payload,
        },
    )
    .expect("sign peer req");
    serde_json::json!({ "token": token }).to_string()
}

#[tokio::test]
async fn peer_relay_accepts_valid_attestation_and_revocations_and_rejects_abuse() {
    let h = Harness::start().await;
    let aud = h.peer_addr.to_string();
    let now = OffsetDateTime::now_utc();

    // Seed one revocation record for KRL sync test.
    h.store
        .apply_revocation(
            "pod-test",
            None,
            &NewRevocation {
                tombstone_id: Some("tomb-1".to_owned()),
                grant_id: "g-1".to_owned(),
                serial: Some(4242),
                pod: "pod-test".to_owned(),
                nodes: vec!["node-a".to_owned()],
                reason: "test".to_owned(),
                created_at: now,
            },
        )
        .await
        .expect("append revocation");

    // 1. Healthz works without auth.
    let (code, body) = raw_http_request(h.peer_addr, "GET", "/healthz", None).await;
    assert_eq!(code, 200);
    assert_eq!(body, "ok\n");

    // 2. Valid signed attestation accepted and response is CA-signed & bound to nonce/op/node.
    let att_a = h.sign_valid_att("node-a", &h.node_a_sk, now);
    let att_nonce = "0123456789abcdef0123456789abcdef";
    let body = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "submit_attestation",
        &aud,
        att_nonce,
        now,
        serde_json::json!({ "attestation": att_a }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/attestation", Some(&body)).await;
    assert_eq!(code, 200, "valid attestation failed: {resp}");
    let signed_resp: SignedPeerResponse = serde_json::from_str(&resp).expect("signed resp json");
    let parsed: serde_json::Value = verify_peer_response(
        &signed_resp.token,
        &h.ca_vk,
        att_nonce,
        "submit_attestation",
        "node-a",
    )
    .expect("valid CA-signed response");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["attestation"]["node"], "node-a");

    // Verify wrong nonce / op / node are rejected on the response token.
    assert!(verify_peer_response::<serde_json::Value>(
        &signed_resp.token,
        &h.ca_vk,
        "wrong-nonce-00000000000000000000",
        "submit_attestation",
        "node-a",
    )
    .is_err());
    assert!(verify_peer_response::<serde_json::Value>(
        &signed_resp.token,
        &h.ca_vk,
        att_nonce,
        "list_revocations",
        "node-a",
    )
    .is_err());
    assert!(verify_peer_response::<serde_json::Value>(
        &signed_resp.token,
        &h.ca_vk,
        att_nonce,
        "submit_attestation",
        "node-b",
    )
    .is_err());

    // 3. Replaying the exact same nonce is rejected (401).
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/attestation", Some(&body)).await;
    assert_eq!(code, 401, "replayed nonce should be rejected: {resp}");
    assert!(resp.contains("replayed_nonce"));

    // 4. Valid signed KRL (revocations) fetch accepted with CA-signed response.
    let rev_nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let rev_body = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        &aud,
        rev_nonce,
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&rev_body)).await;
    assert_eq!(code, 200, "valid revocations fetch failed: {resp}");
    let signed_rev: SignedPeerResponse = serde_json::from_str(&resp).expect("signed rev json");
    let parsed: serde_json::Value = verify_peer_response(
        &signed_rev.token,
        &h.ca_vk,
        rev_nonce,
        "list_revocations",
        "node-a",
    )
    .expect("valid CA-signed revocations response");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["revocations"][0]["serial"], 4242);

    // 5. Unsigned / malformed token rejected (401).
    let (code, _) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/attestation",
        Some(r#"{"token":"unsigned"}"#),
    )
    .await;
    assert_eq!(code, 401);

    // 6. Bad signature (claimed node-a, signed with rogue_sk) rejected (401).
    let bad_sig_body = wrap_signed(
        &h.rogue_sk,
        "node-a",
        "list_revocations",
        &aud,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/revocations",
        Some(&bad_sig_body),
    )
    .await;
    assert_eq!(code, 401, "bad signature should be 401: {resp}");
    assert!(resp.contains("invalid_signature"));

    // 7. Unknown node rejected (403).
    let unknown_body = wrap_signed(
        &h.rogue_sk,
        "node-unknown",
        "list_revocations",
        &aud,
        "cccccccccccccccccccccccccccccccc",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-unknown" }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/revocations",
        Some(&unknown_body),
    )
    .await;
    assert_eq!(code, 403, "unknown node should be 403: {resp}");
    assert!(resp.contains("untrusted_node"));

    // 8. Mismatched node_name on revocations (signed by node-a, asks for node-b) rejected (403).
    let mismatch_rev = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        &aud,
        "dddddddddddddddddddddddddddddddd",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-b" }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/revocations",
        Some(&mismatch_rev),
    )
    .await;
    assert_eq!(code, 403, "mismatched node should be 403: {resp}");
    assert!(resp.contains("node_mismatch"));

    // 9. Mismatched node_name on attestation (envelope node-a, inner att node-b) rejected (403).
    let att_b = h.sign_valid_att("node-b", &h.node_b_sk, now);
    let mismatch_att = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "submit_attestation",
        &aud,
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        now,
        serde_json::json!({ "attestation": att_b }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/attestation",
        Some(&mismatch_att),
    )
    .await;
    assert_eq!(
        code, 403,
        "mismatched attestation node should be 403: {resp}"
    );
    assert!(resp.contains("node_mismatch"));

    // 10. Expired timestamp rejected (401).
    let expired_body = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        &aud,
        "ffffffffffffffffffffffffffffffff",
        now - Duration::seconds(300),
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/revocations",
        Some(&expired_body),
    )
    .await;
    assert_eq!(code, 401, "expired request should be 401: {resp}");
    assert!(resp.contains("expired_request"));

    // 11. Wrong op in envelope rejected (401).
    let wrong_op = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "submit_attestation",
        &aud,
        "11111111111111111111111111111111",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&wrong_op)).await;
    assert_eq!(code, 401, "wrong op should be 401: {resp}");
    assert!(resp.contains("op_mismatch"));

    // 12. Wrong audience (captured request forwarded to another broker) rejected (403).
    let wrong_aud = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        "100.64.0.99:9120",
        "22222222222222222222222222222222",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) = raw_http_request(
        h.peer_addr,
        "POST",
        "/v1/peer/revocations",
        Some(&wrong_aud),
    )
    .await;
    assert_eq!(code, 403, "wrong audience should be 403: {resp}");
    assert!(resp.contains("audience_mismatch"));

    // 13. Prometheus metrics record peer relay traffic.
    let metrics = h.service.metrics().render_prometheus(None);
    assert!(metrics.contains(
        "keywarden_peer_relay_requests_total{op=\"submit_attestation\",result=\"ok\"} 1"
    ));
    assert!(metrics
        .contains("keywarden_peer_relay_requests_total{op=\"list_revocations\",result=\"ok\"} 1"));
    assert!(metrics.contains(
        "keywarden_peer_relay_requests_total{op=\"submit_attestation\",result=\"replay\"} 1"
    ));
}

#[tokio::test]
async fn nonce_cache_per_node_quota_returns_503_without_starving_other_nodes() {
    let cache = Arc::new(PeerNonceCache::with_per_node_quota(10, 2));
    assert_eq!(
        cache.check_and_insert("a", "n1", 100, 60),
        NonceCheck::Accepted
    );
    assert_eq!(
        cache.check_and_insert("a", "n2", 100, 60),
        NonceCheck::Accepted
    );
    assert_eq!(
        cache.check_and_insert("a", "n1", 100, 60),
        NonceCheck::Replay
    );
    assert_eq!(
        cache.check_and_insert("a", "n3", 100, 60),
        NonceCheck::QuotaExceeded
    );
    // Node b still has full quota.
    assert_eq!(
        cache.check_and_insert("b", "n1", 100, 60),
        NonceCheck::Accepted
    );

    let h = Harness::start_with_opts(
        None,
        Some(Arc::new(PeerNonceCache::with_per_node_quota(4, 1))),
        None,
    )
    .await;
    let aud = h.peer_addr.to_string();
    let now = OffsetDateTime::now_utc();

    let req1 = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        &aud,
        "aaaaaaaaaaaaaaaa0000000000000001",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, _) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&req1)).await;
    assert_eq!(code, 200);

    // Second distinct nonce from node-a exceeds per-node quota -> 503 nonce_cache_full (not replay).
    let req2 = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        &aud,
        "aaaaaaaaaaaaaaaa0000000000000002",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&req2)).await;
    assert_eq!(code, 503, "expected 503 for quota exceeded: {resp}");
    assert!(resp.contains("nonce_cache_full"));

    // node-b is completely unaffected by node-a filling its quota.
    let req_b = wrap_signed(
        &h.node_b_sk,
        "node-b",
        "list_revocations",
        &aud,
        "bbbbbbbbbbbbbbbb0000000000000001",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-b" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&req_b)).await;
    assert_eq!(code, 200, "node-b should succeed: {resp}");
}

#[tokio::test]
async fn duplicate_content_length_and_per_ip_conn_limit_and_log_safe_errors() {
    // 1. Log-safe formatting escapes newlines and truncates long untrusted node names.
    let evil = format!("bad\nnode-{}", "x".repeat(200));
    let err = PeerAuthError::UntrustedNode { node: evil };
    let msg = err.to_string();
    assert!(
        !msg.contains('\n'),
        "error message must not contain raw newline: {msg}"
    );
    assert!(msg.len() < 120, "error message must be truncated: {msg}");

    // 2. Duplicate Content-Length rejected with 400.
    let h = Harness::start_with_opts(None, None, Some(2)).await;
    let mut stream = TcpStream::connect(h.peer_addr).await.expect("connect");
    let raw = format!(
        "POST /v1/peer/attestation HTTP/1.1\r\nHost: {}\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        h.peer_addr
    );
    stream.write_all(raw.as_bytes()).await.expect("write");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read");
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "got: {text}");

    // 3. Per-IP concurrent connection limit rejects excess concurrent connections from same IP.
    let _idle1 = TcpStream::connect(h.peer_addr).await.expect("idle1");
    let _idle2 = TcpStream::connect(h.peer_addr).await.expect("idle2");
    let _idle3 = TcpStream::connect(h.peer_addr).await.expect("idle3");
    tokio::time::sleep(StdDuration::from_millis(50)).await;
    let metrics = h.service.metrics().render_prometheus(None);
    assert!(
        metrics.contains(
            "keywarden_peer_relay_requests_total{op=\"accept\",result=\"ip_conn_limit\"}"
        ),
        "expected ip_conn_limit metric in:\n{metrics}"
    );
}
