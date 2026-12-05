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

fn build_service(
    dir: &TempDir,
    static_targets: StaticTargets,
) -> (Arc<BrokerService>, Arc<InMemoryStore>) {
    let spool = RevokeSpool::open(dir.path().join("spool")).expect("open spool");
    let signer = SignerClient::new(dir.path().join("unused-signer.sock"), current_uid());
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
    cfg.max_grant_minutes = 60;
    cfg.static_targets = static_targets;
    let store = Arc::new(InMemoryStore::new());
    let store_dyn: Arc<dyn Store> = store.clone();
    let svc = BrokerService::with_clock(cfg, store_dyn, signer, spool, Arc::new(fixed_now))
        .expect("create broker service");
    (Arc::new(svc), store)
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
async fn shadow_compare_tee_revoke_mismatch() {
    let dir = TempDir::new().expect("tmp");
    let (svc, _store) = build_service(&dir, StaticTargets::default());

    let mut payload = sample_grant_payload(vec![], 0, false);
    payload.action = "ssh-revoke".to_owned();
    payload.decision.revoked = Some(false);

    let resp = svc
        .shadow_compare_tee(payload)
        .await
        .expect("shadow compare");
    assert!(!resp.matched);
    assert_eq!(resp.mismatches, vec!["revoke"]);
    assert_eq!(svc.metrics().shadow_mismatch_count("revoke"), 1);

    let mut ok_payload = sample_grant_payload(vec![], 0, false);
    ok_payload.action = "ssh-revoke".to_owned();
    ok_payload.decision.revoked = Some(true);
    let ok_resp = svc
        .shadow_compare_tee(ok_payload)
        .await
        .expect("shadow compare");
    assert!(ok_resp.matched);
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

    // 1. Valid POST /shadow returns 200 OK with ShadowCompareResponse JSON.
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
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp: {resp}");
    assert!(resp.contains("Content-Type: application/json\r\n"));
    let (_, body) = resp.split_once("\r\n\r\n").expect("http split");
    let parsed: ShadowCompareResponse = serde_json::from_str(body).expect("parse json");
    assert_eq!(
        parsed,
        ShadowCompareResponse {
            matched: true,
            mismatches: vec![],
            shadow_token_spent: false,
        }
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

    // Graceful shutdown unlinks the socket.
    let _ = shutdown_tx.send(true);
    handle.await.expect("join").expect("serve ok");
    assert!(!sock_path.exists());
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
