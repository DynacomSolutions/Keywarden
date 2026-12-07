//! Unit and end-to-end integration tests for Phase A shadow tee comparison and socket server.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use keywarden_broker::{
    BrokerConfig, BrokerService, InMemoryStore, NodeAttestationRecord, RevokeSpool,
    ShadowCompareResponse, ShadowServer, SignerClient, Store, TeeShadowDecision, TeeShadowLimits,
    TeeShadowPayload, TeeShadowPod,
};
use keywarden_signer::{NodeKeyRing, StaticTarget, StaticTargets};
use keywarden_token::TrustedKeyRing;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn fixed_now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).expect("valid timestamp")
}

fn test_node_keys() -> NodeKeyRing {
    let mut ring = NodeKeyRing::new();
    for (i, node) in ["node-a", "node-missing", "node-stale"].iter().enumerate() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[u8::try_from(i).unwrap() + 1; 32]);
        ring.insert_bytes(*node, sk.verifying_key().to_bytes())
            .expect("insert node key");
    }
    ring
}

fn build_service(
    dir: &TempDir,
    static_targets: StaticTargets,
) -> (Arc<BrokerService>, Arc<InMemoryStore>) {
    let store = Arc::new(InMemoryStore::new());
    let svc = build_service_with_store(dir, static_targets, store.clone());
    (svc, store)
}

fn build_service_with_store(
    dir: &TempDir,
    static_targets: StaticTargets,
    store: Arc<dyn Store>,
) -> Arc<BrokerService> {
    let spool = RevokeSpool::open(dir.path().join("spool")).expect("open spool");
    let signer = SignerClient::new(dir.path().join("unused-signer.sock"), current_uid());
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), test_node_keys());
    cfg.max_grant_minutes = 60;
    cfg.static_targets = static_targets;
    let svc = BrokerService::with_clock(cfg, store, signer, spool, Arc::new(fixed_now))
        .expect("create broker service");
    Arc::new(svc)
}

/// Store wrapper that delays `get_node_attestation`, to model a slow Postgres.
#[derive(Debug)]
struct SlowStore {
    inner: InMemoryStore,
    delay: std::time::Duration,
}

macro_rules! slow_store_impl {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait::async_trait]
        impl Store for SlowStore {
            async fn get_node_attestation(
                &self,
                node: &str,
            ) -> Result<Option<NodeAttestationRecord>, keywarden_broker::BrokerError> {
                tokio::time::sleep(self.delay).await;
                self.inner.get_node_attestation(node).await
            }
            $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
        }
    };
}

slow_store_impl! {
        ping() -> Result<(), keywarden_broker::BrokerError>;
        spend_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<keywarden_token::SpendOutcome, keywarden_broker::BrokerError>;
        spend_shadow_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<keywarden_token::SpendOutcome, keywarden_broker::BrokerError>;
        cancel_nonce(jti: &str, reason: &str, at: OffsetDateTime) -> Result<(), keywarden_broker::BrokerError>;
        insert_grant(grant: &keywarden_broker::store::GrantRecord) -> Result<(), keywarden_broker::BrokerError>;
        update_grant(grant: &keywarden_broker::store::GrantRecord) -> Result<(), keywarden_broker::BrokerError>;
        get_active_grant(pod: &str, session: &str, kind: keywarden_broker::store::GrantKind, now: OffsetDateTime) -> Result<Option<keywarden_broker::store::GrantRecord>, keywarden_broker::BrokerError>;
        list_active_grants_for_pod(pod: &str, now: OffsetDateTime) -> Result<Vec<keywarden_broker::store::GrantRecord>, keywarden_broker::BrokerError>;
        count_active_grants_by_kind(now: OffsetDateTime) -> Result<Vec<(keywarden_broker::store::GrantKind, u64)>, keywarden_broker::BrokerError>;
        mark_grants_revoked(pod: &str, session: Option<&str>, at: OffsetDateTime) -> Result<Vec<keywarden_broker::store::GrantRecord>, keywarden_broker::BrokerError>;
        revoke_grant(grant_id: &str, pod: &str, at: OffsetDateTime, reason: &str, event: Option<&keywarden_broker::store::NewGrantEvent>, audit: Option<&keywarden_broker::store::NewAuditRecord>) -> Result<Option<keywarden_broker::store::GrantRecord>, keywarden_broker::BrokerError>;
        append_grant_event(event: &keywarden_broker::store::NewGrantEvent) -> Result<keywarden_broker::store::GrantEvent, keywarden_broker::BrokerError>;
        list_grant_events(grant_id: &str) -> Result<Vec<keywarden_broker::store::GrantEvent>, keywarden_broker::BrokerError>;
        record_revocation(revocation: &keywarden_broker::store::NewRevocation) -> Result<keywarden_broker::store::RevocationRecord, keywarden_broker::BrokerError>;
        list_revocations_after(last_id: i64) -> Result<Vec<keywarden_broker::store::RevocationRecord>, keywarden_broker::BrokerError>;
        upsert_node_attestation(attestation: &NodeAttestationRecord) -> Result<(), keywarden_broker::BrokerError>;
        list_node_attestations() -> Result<Vec<NodeAttestationRecord>, keywarden_broker::BrokerError>;
        append_audit(audit: &keywarden_broker::store::NewAuditRecord) -> Result<keywarden_broker::store::AuditRecord, keywarden_broker::BrokerError>;
        list_audits() -> Result<Vec<keywarden_broker::store::AuditRecord>, keywarden_broker::BrokerError>;
}

async fn insert_fresh_attestation(store: &InMemoryStore, node: &str) {
    let now = fixed_now();
    store
        .upsert_node_attestation(&NodeAttestationRecord {
            node: node.to_owned(),
            token: "att-token".to_owned(),
            ca_fingerprint: "SHA256:test".to_owned(),
            attested_at: now - Duration::seconds(10),
            expires_at: now + Duration::seconds(300),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
            updated_at: now,
        })
        .await
        .expect("insert attestation");
}

fn sample_grant_payload(nodes: Vec<&str>, minutes: u32, granted: bool) -> TeeShadowPayload {
    TeeShadowPayload {
        version: 1,
        time: "2026-01-01T00:00:00Z".to_owned(),
        source: "external-issuer".to_owned(),
        action: "ssh".to_owned(),
        pod: TeeShadowPod {
            name: "agent-0".to_owned(),
            uid: "pod-uid-123".to_owned(),
            session: Some("sess-1".to_owned()),
            thread: Some("thr-1".to_owned()),
            node: Some("worker-1".to_owned()),
        },
        request_id: Some("req-1".to_owned()),
        nodes: nodes.into_iter().map(str::to_owned).collect(),
        minutes,
        limits: Some(TeeShadowLimits {
            max_minutes: Some(60),
            extend_cap_minutes: Some(180),
            per_hour: Some(10),
        }),
        decision: TeeShadowDecision {
            status: if granted { 200 } else { 403 },
            granted,
            code: None,
            nodes: Some(vec!["node-a".to_owned()]),
            serial: Some(42),
            expires: Some("2026-01-01T00:30:00Z".to_owned()),
            revoked: None,
        },
    }
}

async fn send_http_unix(socket_path: &std::path::Path, raw_request: &[u8]) -> String {
    let mut stream = UnixStream::connect(socket_path).await.expect("connect");
    stream.write_all(raw_request).await.expect("write request");
    let _ = stream.shutdown().await;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read response");
    String::from_utf8(buf).expect("utf8 response")
}

#[tokio::test]
async fn shadow_compare_tee_matching_grant() {
    let dir = TempDir::new().expect("tmp");
    let (svc, store) = build_service(&dir, StaticTargets::default());
    insert_fresh_attestation(&store, "node-a").await;

    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["node-a"], 30, true))
        .await
        .expect("shadow compare");

    assert_eq!(
        resp,
        ShadowCompareResponse {
            matched: true,
            mismatches: vec![],
            shadow_token_spent: false,
        }
    );
    assert!(store
        .list_active_grants_for_pod("pod-uid-123", fixed_now())
        .await
        .expect("list grants")
        .is_empty());
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 0);
}

#[tokio::test]
async fn shadow_compare_tee_unattested_node_mismatch() {
    let dir = TempDir::new().expect("tmp");
    let (svc, store) = build_service(&dir, StaticTargets::default());

    // Missing attestation.
    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["node-missing"], 30, true))
        .await
        .expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["attestation"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 1);

    // Stale attestation.
    let now = fixed_now();
    store
        .upsert_node_attestation(&NodeAttestationRecord {
            node: "node-stale".to_owned(),
            token: "att-token".to_owned(),
            ca_fingerprint: "SHA256:test".to_owned(),
            attested_at: now - Duration::seconds(600),
            expires_at: now - Duration::seconds(1),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
            updated_at: now,
        })
        .await
        .expect("insert stale");

    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["node-stale"], 30, true))
        .await
        .expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["attestation"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 2);
}

#[tokio::test]
async fn shadow_compare_tee_duration_limit_mismatch() {
    let dir = TempDir::new().expect("tmp");
    let (svc, store) = build_service(&dir, StaticTargets::default());
    insert_fresh_attestation(&store, "node-a").await;

    let mut payload = sample_grant_payload(vec!["node-a"], 90, true);
    payload.action = "ssh-extend".to_owned();
    let resp = svc
        .shadow_compare_tee(payload)
        .await
        .expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["limits"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("limits"), 1);

    // Denied decision with over-limit minutes does not record a mismatch.
    let denied = sample_grant_payload(vec!["node-a"], 90, false);
    let resp = svc
        .shadow_compare_tee(denied)
        .await
        .expect("shadow compare");
    assert!(resp.matched);
    assert!(resp.mismatches.is_empty());
}

#[tokio::test]
async fn shadow_compare_tee_skips_static_targets() {
    let dir = TempDir::new().expect("tmp");
    let targets = StaticTargets::new(BTreeMap::from([(
        "static-box".to_owned(),
        StaticTarget::default(),
    )]))
    .expect("static targets");
    let (svc, _store) = build_service(&dir, targets);

    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["static-box"], 15, true))
        .await
        .expect("shadow compare");
    assert!(resp.matched);
    assert!(resp.mismatches.is_empty());
}

#[tokio::test]
async fn shadow_compare_tee_revoke_no_grant_is_match_and_non_2xx_is_mismatch() {
    let dir = TempDir::new().expect("tmp");
    let (svc, _store) = build_service(&dir, StaticTargets::default());

    // HTTP 200 with revoked:false means no grant existed: a normal no-op.
    let mut noop = sample_grant_payload(vec![], 0, true);
    noop.action = "ssh-revoke".to_owned();
    noop.decision.status = 200;
    noop.decision.revoked = Some(false);
    let resp = svc.shadow_compare_tee(noop).await.expect("shadow compare");
    assert!(resp.matched);
    assert_eq!(svc.metrics().shadow_mismatch_count("revoke"), 0);

    // HTTP 200 with revoked:true also matches.
    let mut ok_payload = sample_grant_payload(vec![], 0, true);
    ok_payload.action = "ssh-revoke".to_owned();
    ok_payload.decision.revoked = Some(true);
    assert!(
        svc.shadow_compare_tee(ok_payload)
            .await
            .expect("shadow compare")
            .matched
    );

    // Non-2xx from Go (e.g. 502) is a mismatch.
    let mut bad = sample_grant_payload(vec![], 0, false);
    bad.action = "ssh-revoke".to_owned();
    bad.decision.status = 502;
    bad.decision.revoked = Some(false);
    let resp = svc.shadow_compare_tee(bad).await.expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["revoke"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("revoke"), 1);
}

#[tokio::test]
async fn shadow_compare_tee_skips_go_only_nodes() {
    let dir = TempDir::new().expect("tmp");
    let (svc, _store) = build_service(&dir, StaticTargets::default());

    // `macbook-agent` has no node key here, so it is Go-only.
    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["macbook-agent"], 15, true))
        .await
        .expect("shadow compare");
    assert!(resp.matched, "{resp:?}");
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 0);
    assert_eq!(svc.metrics().shadow_node_skipped_count("macbook-agent"), 1);

    // A non-granted request does not count (keeps labels bounded).
    let resp = svc
        .shadow_compare_tee(sample_grant_payload(vec!["macbook-agent"], 15, false))
        .await
        .expect("shadow compare");
    assert!(resp.matched);
    assert_eq!(svc.metrics().shadow_node_skipped_count("macbook-agent"), 1);
}

#[tokio::test]
async fn shadow_compare_tee_empty_pod_uid_mismatch() {
    let dir = TempDir::new().expect("tmp");
    let (svc, store) = build_service(&dir, StaticTargets::default());
    insert_fresh_attestation(&store, "node-a").await;

    let mut payload = sample_grant_payload(vec!["node-a"], 20, true);
    payload.pod.uid = "   ".to_owned();

    let resp = svc
        .shadow_compare_tee(payload)
        .await
        .expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["pod"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("pod"), 1);
}

#[tokio::test]
async fn shadow_socket_http_end_to_end() {
    let dir = TempDir::new().expect("tmp");
    let (svc, store) = build_service(&dir, StaticTargets::default());
    insert_fresh_attestation(&store, "node-a").await;

    let sock_path = dir.path().join("shadow.sock");
    let server =
        ShadowServer::bind(&sock_path, current_uid(), Arc::clone(&svc)).expect("bind shadow");

    let mode = std::fs::symlink_metadata(&sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o666);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });

    // 1. Valid POST /shadow returns 202 Accepted at once; the compare runs after.
    let json_body = serde_json::json!({
        "version": 1,
        "time": "2026-01-01T00:00:00Z",
        "source": "external-issuer",
        "action": "ssh",
        "pod": { "name": "agent-0", "uid": "pod-uid-123", "session": "s1" },
        "requestId": "req-42",
        "nodes": ["node-a"],
        "minutes": 15,
        "limits": { "maxMinutes": 60, "extendCapMinutes": 180, "perHour": 10 },
        "decision": { "status": 200, "granted": true, "serial": 7 }
    })
    .to_string();
    let req = format!(
        "POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    let resp = send_http_unix(&sock_path, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 202 Accepted\r\n"),
        "resp: {resp}"
    );

    // A mismatching payload is still counted, after the reply.
    let bad_body = json_body.replace("node-a", "node-missing");
    let bad_req = format!(
        "POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        bad_body.len(),
        bad_body
    );
    let resp = send_http_unix(&sock_path, bad_req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 202 Accepted\r\n"),
        "resp: {resp}"
    );
    // 2. Wrong path returns 404 Not Found.
    let resp_404 = send_http_unix(
        &sock_path,
        b"POST /other HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        resp_404.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "resp: {resp_404}"
    );

    // 3. Wrong method returns 405 Method Not Allowed.
    let resp_405 = send_http_unix(
        &sock_path,
        b"GET /shadow HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(
        resp_405.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "resp: {resp_405}"
    );

    // 4. Oversized body returns 413 Payload Too Large.
    let oversized_len = 64 * 1024 + 1;
    let req_413 = format!(
        "POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {oversized_len}\r\n\r\n"
    );
    let resp_413 = send_http_unix(&sock_path, req_413.as_bytes()).await;
    assert!(
        resp_413.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "resp: {resp_413}"
    );

    // 5. Invalid JSON returns 400 Bad Request.
    let resp_400 = send_http_unix(
        &sock_path,
        b"POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 7\r\n\r\n{bad!!!",
    )
    .await;
    assert!(
        resp_400.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "resp: {resp_400}"
    );

    // Graceful shutdown drains in-flight compares and unlinks the socket.
    let _ = shutdown_tx.send(true);
    handle.await.expect("join").expect("serve ok");
    assert!(!sock_path.exists());
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 1);
}

#[tokio::test]
async fn shadow_socket_rejects_wrong_peer_uid() {
    let dir = TempDir::new().expect("tmp");
    let (svc, _store) = build_service(&dir, StaticTargets::default());

    let sock_path = dir.path().join("shadow-denied.sock");
    let wrong_uid = current_uid().wrapping_add(1);
    let server = ShadowServer::bind(&sock_path, wrong_uid, svc).expect("bind shadow");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let mut stream = UnixStream::connect(&sock_path).await.expect("connect");
    let _ = stream
        .write_all(b"POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
        .await;
    let mut buf = Vec::new();
    match stream.read_to_end(&mut buf).await {
        Ok(0) => {}
        Ok(_) => panic!(
            "expected immediate close for wrong UID, got: {}",
            String::from_utf8_lossy(&buf)
        ),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => {}
        Err(err) => panic!("unexpected read error for wrong UID: {err}"),
    }

    let _ = shutdown_tx.send(true);
    handle.await.expect("join").expect("serve ok");
}

#[tokio::test]
async fn shadow_socket_replies_fast_with_slow_store() {
    let dir = TempDir::new().expect("tmp");
    let store = Arc::new(SlowStore {
        inner: InMemoryStore::new(),
        delay: std::time::Duration::from_millis(1500),
    });
    let svc = build_service_with_store(&dir, StaticTargets::default(), store);

    let sock_path = dir.path().join("shadow-slow.sock");
    let server =
        ShadowServer::bind(&sock_path, current_uid(), Arc::clone(&svc)).expect("bind shadow");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let body = serde_json::json!({
        "version": 1, "time": "2026-01-01T00:00:00Z", "source": "external-issuer",
        "action": "ssh", "pod": { "name": "agent-0", "uid": "pod-uid-123" },
        "nodes": ["node-a"], "minutes": 15,
        "decision": { "status": 200, "granted": true }
    })
    .to_string();
    let req = format!(
        "POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let t0 = std::time::Instant::now();
    let resp = send_http_unix(&sock_path, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 202 Accepted\r\n"),
        "resp: {resp}"
    );
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(500),
        "reply took {:?}",
        t0.elapsed()
    );

    // Shutdown drains the in-flight compare, which then records the mismatch.
    let _ = shutdown_tx.send(true);
    handle.await.expect("join").expect("serve ok");
    assert_eq!(svc.metrics().shadow_mismatch_count("attestation"), 1);
}

#[tokio::test]
async fn shadow_compare_timeout_releases_permit() {
    let dir = TempDir::new().expect("tmp");
    let store = Arc::new(SlowStore {
        inner: InMemoryStore::new(),
        delay: std::time::Duration::from_secs(3600),
    });
    let svc = build_service_with_store(&dir, StaticTargets::default(), store);

    let sock_path = dir.path().join("shadow-hung.sock");
    let server = ShadowServer::bind(&sock_path, current_uid(), Arc::clone(&svc))
        .expect("bind shadow")
        .with_compare_timeout(std::time::Duration::from_millis(100));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let body = serde_json::json!({
        "version": 1, "time": "2026-01-01T00:00:00Z", "source": "external-issuer",
        "action": "ssh", "pod": { "name": "agent-0", "uid": "pod-uid-123" },
        "nodes": ["node-a"], "minutes": 15,
        "decision": { "status": 200, "granted": true }
    })
    .to_string();
    let req = format!(
        "POST /shadow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    // More requests than the 32 permits: all get 202 only if permits are released.
    for _ in 0..40 {
        let resp = send_http_unix(&sock_path, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 202 Accepted\r\n"),
            "resp: {resp}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Shutdown drains: the hung computes end by timeout, not after an hour.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(std::time::Duration::from_secs(10), handle)
        .await
        .expect("drain finished by timeout")
        .expect("join")
        .expect("serve ok");
    assert_eq!(svc.metrics().shadow_compare_timeout_count(), 40);
    assert_eq!(svc.metrics().shadow_dropped_count(), 0);
}
