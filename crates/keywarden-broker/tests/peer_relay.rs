//! Integration tests for Ed25519-authenticated peer-relay HTTP endpoints (`mo-zywl24`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::thread;

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    BrokerConfig, BrokerService, InMemoryStore, NewRevocation, NodeServer, PeerRelayHttpServer,
    RevokeSpool, SignerClient, Store,
};
use keywarden_signer::{
    sign_attestation, sign_peer_request, CaSigner, NodeAttestation, NodeKeyRing, PeerRelayEnvelope,
    ServerConfig, SignerConfig, SignerServer, SignerService,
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
    node_a_sk: SigningKey,
    node_b_sk: SigningKey,
    rogue_sk: SigningKey,
    shutdown_tx: watch::Sender<bool>,
    signer_shutdown: Arc<std::sync::atomic::AtomicBool>,
}

impl Harness {
    async fn start() -> Self {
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
        let peer_server =
            PeerRelayHttpServer::bind("127.0.0.1:0".parse().expect("addr"), Arc::clone(&service))
                .await
                .expect("bind peer relay");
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
            payload,
        },
    )
    .expect("sign peer req");
    serde_json::json!({ "token": token }).to_string()
}

#[tokio::test]
async fn peer_relay_accepts_valid_attestation_and_revocations_and_rejects_abuse() {
    let h = Harness::start().await;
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

    // 2. Valid signed attestation accepted and stored.
    let att_a = h.sign_valid_att("node-a", &h.node_a_sk, now);
    let body = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "submit_attestation",
        "0123456789abcdef0123456789abcdef",
        now,
        serde_json::json!({ "attestation": att_a }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/attestation", Some(&body)).await;
    assert_eq!(code, 200, "valid attestation failed: {resp}");
    let parsed: serde_json::Value = serde_json::from_str(&resp).expect("json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["attestation"]["node"], "node-a");

    // 3. Replaying the exact same nonce is rejected (401).
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/attestation", Some(&body)).await;
    assert_eq!(code, 401, "replayed nonce should be rejected: {resp}");
    assert!(resp.contains("replayed_nonce"));

    // 4. Valid signed KRL (revocations) fetch accepted.
    let rev_body = wrap_signed(
        &h.node_a_sk,
        "node-a",
        "list_revocations",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&rev_body)).await;
    assert_eq!(code, 200, "valid revocations fetch failed: {resp}");
    let parsed: serde_json::Value = serde_json::from_str(&resp).expect("json");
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
        "11111111111111111111111111111111",
        now,
        serde_json::json!({ "after_id": 0, "node": "node-a" }),
    );
    let (code, resp) =
        raw_http_request(h.peer_addr, "POST", "/v1/peer/revocations", Some(&wrong_op)).await;
    assert_eq!(code, 401, "wrong op should be 401: {resp}");
    assert!(resp.contains("op_mismatch"));

    // 12. Prometheus metrics record peer relay traffic.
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
