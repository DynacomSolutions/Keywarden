//! Real end-to-end integration tests wiring `keywarden-mcp` (`UnixSocketBrokerClient`,
//! `McpServer`, and `WebServer`) directly against a live `keywarden_broker::BrokerService`
//! and `AgentServer` over a Unix domain socket.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

use keywarden_broker::{
    AgentServer, AgentServerConfig, BrokerConfig, BrokerError as RealBrokerError, BrokerService,
    GrantKind, GrantRecord, GrantState, InMemoryStore, NodeAttestationRecord, RecordingPodLabeler,
    RevokeSpool, ServiceAccountClaims, ServiceAccountVerifier, SignerClient,
    StaticPeerIdentityResolver, StaticThreadLineageResolver, Store, ThreadLineage,
    ThreadLineageResolver,
};
use keywarden_mcp::{
    AccessKind, AccessRequest, AccessTarget, ApprovePendingRequest, AwsSsoReadRequest,
    BrokerClient, BrokerError, CloudwardenSecretRequest, DbReadQueryRequest, DbReadRequest,
    DenyPendingRequest, GrantScope, GwsTokenRequest, McpConfig, McpServer, Metrics,
    MetricsScrapeRequest, RevokeAccessRequest, RevokeRequest, SpoolStatus, UnixSocketBrokerClient,
    WebAuthConfig, WebConfig, WebServer,
};
use keywarden_signer::{HealthzResponse, NodeKeyRing, RpcRequest, RpcResponse};
use keywarden_token::{GwsScope, TrustedKeyRing};
use serde_json::{json, Value};
use tempfile::TempDir;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::watch;

const TEST_POD_UID: &str = "pod-uid-integration-1";
const TEST_CA_FINGERPRINT: &str = "SHA256:integration-test-ca";
const TEST_WEB_TOKEN: &str = "integration-web-secret-token-0123456789";
const TEST_WEB_OWNER: &str = "thomas@dynacom.dev";

#[derive(Debug)]
struct StaticSaVerifier {
    expected_token: String,
    pod_uid: String,
    namespace: String,
}

impl ServiceAccountVerifier for StaticSaVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, RealBrokerError> {
        if token == self.expected_token {
            Ok(ServiceAccountClaims {
                pod_uid: self.pod_uid.clone(),
                namespace: self.namespace.clone(),
                pod_name: Some("agent-integration-0".to_owned()),
            })
        } else {
            Err(RealBrokerError::UnauthorizedPeer(
                "invalid service-account token".to_owned(),
            ))
        }
    }
}

struct TestBrokerHarness {
    _dir: TempDir,
    agent_socket: PathBuf,
    labeler: Arc<RecordingPodLabeler>,
    shutdown_tx: Option<watch::Sender<bool>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TestBrokerHarness {
    fn start(sa_verifier: Option<Arc<dyn ServiceAccountVerifier>>) -> Self {
        Self::start_with_options(sa_verifier, None, Vec::new())
    }

    fn start_with_options(
        sa_verifier: Option<Arc<dyn ServiceAccountVerifier>>,
        lineage_resolver: Option<Arc<dyn ThreadLineageResolver>>,
        seed_grants: Vec<GrantRecord>,
    ) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("kw")
            .tempdir()
            .expect("create tempdir");
        let signer_sock = dir.path().join("s.sock");
        let socket_dir = dir.path().to_path_buf();
        let spool_dir = dir.path().join("sp");

        let labeler = Arc::new(RecordingPodLabeler::new());
        let labeler_for_broker = Arc::clone(&labeler);

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<PathBuf>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let shutdown_for_agent = shutdown_rx.clone();

        let thread = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("build tokio runtime");

            rt.block_on(async move {
                // 1. Mock signer socket answering Healthz with current process UID.
                let signer_listener =
                    UnixListener::bind(&signer_sock).expect("bind mock signer socket");
                let current_uid = fs::metadata(&signer_sock)
                    .expect("stat signer socket")
                    .uid();
                let mut signer_shutdown = shutdown_rx.clone();
                let signer_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = signer_shutdown.changed() => break,
                            accepted = signer_listener.accept() => {
                                let Ok((mut stream, _)) = accepted else { break; };
                                tokio::spawn(async move {
                                    let (read_half, mut write_half) = stream.split();
                                    let mut reader = BufReader::new(read_half);
                                    let mut line = String::new();
                                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                        return;
                                    }
                                    let resp = match serde_json::from_str::<RpcRequest>(&line) {
                                        Ok(RpcRequest::Healthz) => RpcResponse::Healthz {
                                            ok: true,
                                            healthz: HealthzResponse {
                                                status: "ok".to_owned(),
                                                ca_fingerprint: TEST_CA_FINGERPRINT.to_owned(),
                                            },
                                        },
                                        _ => RpcResponse::Error {
                                            ok: false,
                                            code: "unsupported".to_owned(),
                                            error: "mock signer only supports healthz".to_owned(),
                                        },
                                    };
                                    let mut encoded = serde_json::to_vec(&resp).expect("encode signer resp");
                                    encoded.push(b'\n');
                                    let _ = write_half.write_all(&encoded).await;
                                    let _ = write_half.flush().await;
                                });
                            }
                        }
                    }
                });

                // 2. Real InMemoryStore seeded with one fresh and one stale node attestation.
                let store = Arc::new(InMemoryStore::new());
                let now = OffsetDateTime::now_utc();
                store
                    .upsert_node_attestation(&NodeAttestationRecord {
                        node: "node-fresh".to_owned(),
                        token: "attest-fresh".to_owned(),
                        ca_fingerprint: TEST_CA_FINGERPRINT.to_owned(),
                        attested_at: now,
                        expires_at: now + TimeDuration::hours(1),
                        sshd_config_ok: true,
                        revoked_keys_readable: true,
                        loopback_test_ok: true,
                        updated_at: now,
                    })
                    .await
                    .expect("seed fresh attestation");
                store
                    .upsert_node_attestation(&NodeAttestationRecord {
                        node: "node-stale".to_owned(),
                        token: "attest-stale".to_owned(),
                        ca_fingerprint: TEST_CA_FINGERPRINT.to_owned(),
                        attested_at: now - TimeDuration::hours(3),
                        expires_at: now - TimeDuration::hours(2),
                        sshd_config_ok: true,
                        revoked_keys_readable: true,
                        loopback_test_ok: true,
                        updated_at: now - TimeDuration::hours(3),
                    })
                    .await
                    .expect("seed stale attestation");

                for grant in seed_grants {
                    store.insert_grant(&grant).await.expect("seed grant record");
                }

                // 3. Real BrokerService with configured metrics targets and optional SA verifier.
                let mut metrics_targets = BTreeMap::new();
                metrics_targets.insert("prom-app".to_owned(), vec![9090]);
                metrics_targets.insert("prom-db".to_owned(), vec![9187]);

                let mut cfg = BrokerConfig::new(
                    "integration-deploy",
                    TrustedKeyRing::default(),
                    NodeKeyRing::default(),
                );
                cfg.metrics_targets = metrics_targets;
                cfg.pod_labeler = labeler_for_broker;
                cfg.sa_verifier = sa_verifier;
                cfg.lineage_resolver = lineage_resolver;

                let signer = SignerClient::new(&signer_sock, current_uid);
                let spool = RevokeSpool::open(&spool_dir).expect("open revoke spool");
                let service = Arc::new(
                    BrokerService::new(cfg, store, signer, spool).expect("create BrokerService"),
                );

                let resolver = StaticPeerIdentityResolver::new(TEST_POD_UID)
                    .with_metadata("agents", "agent-integration-0")
                    .into_arc();
                let ready = Arc::new(AtomicBool::new(false));
                let server = AgentServer::bind(
                    &AgentServerConfig::new(&socket_dir, "b1"),
                    service,
                    resolver,
                    ready,
                )
                .expect("bind AgentServer");
                server
                    .publish_after_warm_readiness()
                    .await
                    .expect("warm readiness and publish symlink");

                let stable_link = server.stable_link_path().to_path_buf();
                ready_tx.send(stable_link).expect("send socket path");

                let _ = server.serve(shutdown_for_agent).await;
                let _ = shutdown_rx.changed().await;
                let _ = signer_task.await;
            });
        });

        let agent_socket = ready_rx.recv().expect("receive published broker socket");
        Self {
            _dir: dir,
            agent_socket,
            labeler,
            shutdown_tx: Some(shutdown_tx),
            thread: Some(thread),
        }
    }

    fn socket_path(&self) -> &Path {
        &self.agent_socket
    }
}

impl Drop for TestBrokerHarness {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test web server");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(body_bytes))
        .and_then(|()| stream.flush())
        .expect("write HTTP request");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read HTTP response");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .expect("HTTP response contains header separator");
    let status_line = head.lines().next().expect("status line present");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code present")
        .parse()
        .expect("numeric status code");
    (status, head.to_owned(), resp_body.to_owned())
}

#[test]
fn unix_socket_client_round_trips_real_broker_status_metrics_and_revoke() {
    let harness = TestBrokerHarness::start(None);
    let client = UnixSocketBrokerClient::new(harness.socket_path());

    // 1. Initial status matches real BrokerService StatusResponse.
    let initial = client.status(None).expect("initial status");
    assert!(initial.broker_health.healthy);
    assert!(initial.broker_health.detail.contains(TEST_POD_UID));
    assert!(initial.signer_health.healthy);
    assert!(initial.signer_health.detail.contains(TEST_CA_FINGERPRINT));
    assert_eq!(initial.attested_nodes, vec!["node-fresh"]);
    assert!(initial.grants.is_empty());

    // 2. Request two metrics-scrape grants over the real broker socket.
    let grant_app = client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-app".to_owned(),
            minutes: Some(15),
            reason: "scrape app metrics".to_owned(),
            sa_token: None,
        })
        .expect("request prom-app");
    assert_eq!(grant_app.target, "prom-app");
    assert_eq!(grant_app.ports, vec![9090]);

    let grant_db = client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-db".to_owned(),
            minutes: Some(10),
            reason: "scrape db metrics".to_owned(),
            sa_token: None,
        })
        .expect("request prom-db");
    assert_eq!(grant_db.target, "prom-db");
    assert_eq!(grant_db.ports, vec![9187]);
    assert!(
        !harness.labeler.ops().is_empty(),
        "real broker applied pod access labels"
    );

    // 3. Status returns both grants and supports session filtering.
    let all_status = client.status(None).expect("status with two grants");
    assert_eq!(all_status.grants.len(), 2);
    assert!(all_status
        .grants
        .iter()
        .all(|g| g.kind == AccessKind::MetricsScrape && g.remaining_seconds > 0));

    let filtered = client
        .status(Some("prom-app"))
        .expect("session-filtered status");
    assert_eq!(filtered.grants.len(), 1);
    assert_eq!(filtered.grants[0].grant_id, grant_app.grant_id);
    assert_eq!(
        filtered.grants[0].target.namespace.as_deref(),
        Some("prom-app")
    );

    // 4. Revoke a specific grant_id via real flat broker revoke RPC.
    let rev_one = client
        .revoke(&RevokeRequest {
            grant_id: Some(grant_app.grant_id.clone()),
            session: Some("prom-app".to_owned()),
            reason: Some("done with app scrape".to_owned()),
            ..RevokeRequest::default()
        })
        .expect("revoke specific grant");
    // Broker RevokeResponse only returns tombstone_id/flushed/spool_depth, so client must not
    // fabricate revoked_grant_ids or local_revoked=true without explicit broker confirmation.
    assert!(!rev_one.local_revoked);
    assert_eq!(rev_one.spool_status, SpoolStatus::Synced);
    assert!(rev_one.revoked_grant_ids.is_empty());
    assert!(rev_one.message.contains("did not confirm"));

    let after_one = client.status(None).expect("status after single revoke");
    assert_eq!(after_one.grants.len(), 1);
    assert_eq!(after_one.grants[0].grant_id, grant_db.grant_id);
    assert_eq!(after_one.grants[0].grant_scope, None);
    assert_eq!(after_one.grants[0].issuer, None);
    assert_eq!(after_one.grants[0].approver, None);

    // 5. Revoke remaining grant via typed revoke_access RPC.
    let rev_access = client
        .revoke_access(&RevokeAccessRequest {
            kind: "metrics-scrape".to_owned(),
            target: Some("prom-db".to_owned()),
            sa_token: None,
        })
        .expect("revoke_access");
    assert_eq!(rev_access.revoked_count, 1);

    let after_access = client.status(None).expect("status after revoke_access");
    assert!(after_access.grants.is_empty());

    // 6. Request again and verify grant_id="all" normalizes cleanly to broker revoke-all.
    let _ = client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-app".to_owned(),
            minutes: Some(5),
            reason: "verify revoke-all".to_owned(),
            sa_token: None,
        })
        .expect("re-request prom-app");
    let rev_all = client
        .revoke(&RevokeRequest {
            grant_id: Some("all".to_owned()),
            reason: Some("revoke everything".to_owned()),
            ..RevokeRequest::default()
        })
        .expect("revoke all grants");
    assert!(!rev_all.local_revoked);
    assert!(rev_all.revoked_grant_ids.is_empty());
    assert_eq!(rev_all.spool_status, SpoolStatus::Synced);
    assert!(client.status(None).expect("final status").grants.is_empty());

    // 7. Unsupported approval-queue ops fail cleanly with BrokerError::Unsupported.
    assert!(matches!(
        client.request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: None,
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-fresh".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 5,
            reason: "unsupported generic op".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.list_pending(),
        Err(BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.get_pending("req-1"),
        Err(BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.approve_pending(&ApprovePendingRequest {
            request_id: "req-1".to_owned(),
            approver: TEST_WEB_OWNER.to_owned(),
            minutes: Some(5),
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.deny_pending(&DenyPendingRequest {
            request_id: "req-1".to_owned(),
            approver: TEST_WEB_OWNER.to_owned(),
            reason: None,
        }),
        Err(BrokerError::Unsupported(_))
    ));
}

#[test]
fn unix_socket_client_enforces_secondary_sa_token_with_real_broker() {
    let verifier = Arc::new(StaticSaVerifier {
        expected_token: "valid-sa-jwt-123".to_owned(),
        pod_uid: TEST_POD_UID.to_owned(),
        namespace: "agents".to_owned(),
    });
    let harness = TestBrokerHarness::start(Some(verifier));

    // 1. Without sa_token, real broker rejects status and revoke with unauthorized_peer.
    let unauth_client = UnixSocketBrokerClient::new(harness.socket_path());
    match unauth_client.status(None) {
        Err(BrokerError::Remote { code, .. }) => assert_eq!(code, "unauthorized_peer"),
        other => panic!("expected unauthorized_peer without sa_token, got {other:?}"),
    }
    match unauth_client.revoke(&RevokeRequest::default()) {
        Err(BrokerError::Remote { code, .. }) => assert_eq!(code, "unauthorized_peer"),
        other => panic!("expected unauthorized_peer on revoke without sa_token, got {other:?}"),
    }

    // 2. Wrong sa_token is rejected; valid per-call sa_token succeeds.
    match unauth_client.status_with_sa_token(None, Some("wrong-jwt")) {
        Err(BrokerError::Remote { code, .. }) => assert_eq!(code, "unauthorized_peer"),
        other => panic!("expected unauthorized_peer with wrong sa_token, got {other:?}"),
    }
    let ok_status = unauth_client
        .status_with_sa_token(None, Some("valid-sa-jwt-123"))
        .expect("status with valid per-call sa_token");
    assert!(ok_status.broker_health.healthy);

    // 3. Projected sa_token_file automatically authenticates status, metrics-scrape, and revoke.
    let token_dir = tempfile::tempdir().expect("token tempdir");
    let sa_file = token_dir.path().join("token");
    fs::write(&sa_file, "valid-sa-jwt-123\n").expect("write sa token file");

    let file_client =
        UnixSocketBrokerClient::new(harness.socket_path()).with_sa_token_file(&sa_file);
    let granted = file_client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-app".to_owned(),
            minutes: Some(5),
            reason: "sa-token-file integration".to_owned(),
            sa_token: None,
        })
        .expect("request_metrics_scrape via sa_token_file");
    let status = file_client.status(None).expect("status via sa_token_file");
    assert_eq!(status.grants.len(), 1);
    assert_eq!(status.grants[0].grant_id, granted.grant_id);

    let revoked = file_client
        .revoke(&RevokeRequest {
            grant_id: Some(granted.grant_id),
            ..RevokeRequest::default()
        })
        .expect("revoke via sa_token_file");
    assert!(!revoked.local_revoked);
    assert!(revoked.revoked_grant_ids.is_empty());
    assert!(file_client
        .status(None)
        .expect("status after revoke")
        .grants
        .is_empty());
}

#[test]
fn mcp_server_and_web_server_operate_end_to_end_against_real_broker() {
    let verifier = Arc::new(StaticSaVerifier {
        expected_token: "sa-jwt-e2e".to_owned(),
        pod_uid: TEST_POD_UID.to_owned(),
        namespace: "agents".to_owned(),
    });
    let harness = TestBrokerHarness::start(Some(verifier));

    // Part A: McpServer forwarding per-call sa_token over stdio JSON-RPC to real BrokerService.
    let mcp_client = Arc::new(UnixSocketBrokerClient::new(harness.socket_path()));
    let mcp_metrics = Arc::new(Metrics::new());
    let mcp_server = McpServer::new(mcp_client, mcp_metrics, McpConfig::default());

    let input_lines = vec![
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "keywarden_request_metrics_scrape",
                "arguments": {
                    "target": "prom-app",
                    "minutes": 10,
                    "reason": "mcp e2e test",
                    "sa_token": "sa-jwt-e2e"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "keywarden_status",
                "arguments": {
                    "sa_token": "sa-jwt-e2e"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "keywarden_revoke",
                "arguments": {
                    "grant_id": "all",
                    "reason": "mcp e2e cleanup",
                    "sa_token": "sa-jwt-e2e"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "keywarden_status",
                "arguments": {
                    "sa_token": "sa-jwt-e2e"
                }
            }
        }),
    ];
    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize MCP line"));
        wire_in.push('\n');
    }
    let mut wire_out = Vec::new();
    mcp_server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io against real broker");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8 MCP output")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["result"]["isError"], false);
    assert_eq!(responses[1]["result"]["isError"], false);
    assert_eq!(
        responses[1]["result"]["structuredContent"]["grants"]
            .as_array()
            .expect("grants array")
            .len(),
        1
    );
    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["local_revoked"],
        false
    );
    assert_eq!(
        responses[2]["result"]["structuredContent"]["revoked_grant_ids"],
        json!([])
    );
    assert_eq!(responses[3]["result"]["isError"], false);
    assert!(responses[3]["result"]["structuredContent"]["grants"]
        .as_array()
        .expect("grants array")
        .is_empty());

    // Part B: WebServer wired to UnixSocketBrokerClient against real BrokerService.
    let web_client =
        Arc::new(UnixSocketBrokerClient::new(harness.socket_path()).with_sa_token("sa-jwt-e2e"));
    let _ = web_client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-db".to_owned(),
            minutes: Some(10),
            reason: "web e2e grant".to_owned(),
            sa_token: None,
        })
        .expect("seed active grant for web UI");

    let web_server = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            base_url: None,
            auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER)),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
        },
        web_client,
        Arc::new(Metrics::new()),
    )
    .expect("bind web server");
    let handle = web_server.spawn();
    let addr = handle.local_addr();
    let auth_header = format!("Bearer {TEST_WEB_TOKEN}");
    let same_origin = format!("http://{addr}");

    // 1. Authenticated GET /api/cards returns live real broker grants and approval_queue_supported=false.
    let (status, _, cards_body) = send_http(
        addr,
        "GET",
        "/api/cards",
        &[("Authorization", &auth_header)],
        None,
    );
    assert_eq!(status, 200);
    let cards: Value = serde_json::from_str(&cards_body).expect("cards JSON");
    assert_eq!(cards["approval_queue_supported"], false);
    assert!(cards["approvals"].as_array().expect("approvals").is_empty());
    assert_eq!(
        cards["status"]["grants"].as_array().expect("grants").len(),
        1
    );
    assert_eq!(cards["status"]["attested_nodes"], json!(["node-fresh"]));

    // 2. Authenticated POST /api/grants/all/revoke revokes live grants on real broker.
    let (status, _, revoke_body) = send_http(
        addr,
        "POST",
        "/api/grants/all/revoke",
        &[("Authorization", &auth_header), ("Origin", &same_origin)],
        Some("{}"),
    );
    assert_eq!(status, 200);
    let revoke_json: Value = serde_json::from_str(&revoke_body).expect("revoke JSON");
    assert_eq!(revoke_json["card"]["local_revoked"], false);
    assert_eq!(revoke_json["card"]["revoked_grant_ids"], json!([]));

    let (status, _, cards_after) = send_http(
        addr,
        "GET",
        "/api/cards",
        &[("Authorization", &auth_header)],
        None,
    );
    assert_eq!(status, 200);
    let cards_after_json: Value = serde_json::from_str(&cards_after).expect("cards JSON");
    assert!(cards_after_json["status"]["grants"]
        .as_array()
        .expect("grants")
        .is_empty());

    // 3. Unsupported approval-queue web routes return 501 Not Implemented cleanly.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-1/approve",
        &[("Authorization", &auth_header), ("Origin", &same_origin)],
        Some("{}"),
    );
    assert_eq!(status, 501);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-1/deny",
        &[("Authorization", &auth_header), ("Origin", &same_origin)],
        Some("{}"),
    );
    assert_eq!(status, 501);

    handle.shutdown();
}

#[test]
fn real_broker_revoke_unknown_and_inherited_grants_never_claims_revoked() {
    let now = OffsetDateTime::now_utc();
    let inherited_grant_id = "grant-inherited-parent-1";
    let inherited_grant = GrantRecord {
        id: inherited_grant_id.to_owned(),
        kind: GrantKind::Ssh,
        pod: "pod-uid-parent-1".to_owned(),
        session: "sess-parent".to_owned(),
        principal: Some("agent".to_owned()),
        key_fingerprint: None,
        nodes: vec!["node-fresh".to_owned()],
        first_grant_at: now,
        expires_at: now + TimeDuration::minutes(30),
        state: GrantState::Active,
        approver: "thomas@dynacom.dev".to_owned(),
        issuer: "approval-card".to_owned(),
        serials: vec![42],
        metadata: json!({
            "grant_scope": "thread_and_children",
            "owner_thread_id": "thread-parent",
        }),
        created_at: now,
        updated_at: now,
    };

    let lineage = StaticThreadLineageResolver::new()
        .with_pod(
            TEST_POD_UID,
            ThreadLineage {
                thread_id: "thread-child".to_owned(),
                parent_thread_id: Some("thread-parent".to_owned()),
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: vec!["thread-parent".to_owned()],
            },
        )
        .into_arc();

    let harness = TestBrokerHarness::start_with_options(None, Some(lineage), vec![inherited_grant]);
    let client = UnixSocketBrokerClient::new(harness.socket_path());

    // 1. Status surfaces the inherited grant and leaves scope/issuer/approver unset (not invented).
    let initial = client.status(None).expect("status with inherited grant");
    assert_eq!(initial.grants.len(), 1);
    assert_eq!(initial.grants[0].grant_id, inherited_grant_id);
    assert_eq!(initial.grants[0].grant_scope, None);
    assert_eq!(initial.grants[0].issuer, None);
    assert_eq!(initial.grants[0].approver, None);

    // 2. When calling pod owns 0 grants, revoking an unknown grant_id records a tombstone but
    //    must NEVER report the unknown ID in revoked_grant_ids or claim local_revoked=true.
    let unknown_rev = client
        .revoke(&RevokeRequest {
            grant_id: Some("grant-does-not-exist".to_owned()),
            reason: Some("probe unknown grant".to_owned()),
            ..RevokeRequest::default()
        })
        .expect("revoke unknown grant returns tombstone response");
    assert!(!unknown_rev.local_revoked);
    assert!(unknown_rev.revoked_grant_ids.is_empty());
    assert!(unknown_rev.message.contains("did not confirm"));

    // 3. Revoking the inherited grant from the child pod when child owns 0 grants does NOT revoke
    //    the parent-owned grant, and client must NOT report it as revoked.
    let inherited_rev = client
        .revoke(&RevokeRequest {
            grant_id: Some(inherited_grant_id.to_owned()),
            reason: Some("attempt revoke inherited grant".to_owned()),
            ..RevokeRequest::default()
        })
        .expect("revoke inherited grant returns tombstone response");
    assert!(!inherited_rev.local_revoked);
    assert!(inherited_rev.revoked_grant_ids.is_empty());

    let after_inherited = client
        .status(None)
        .expect("status after child revoke attempt");
    assert_eq!(after_inherited.grants.len(), 1);
    assert_eq!(after_inherited.grants[0].grant_id, inherited_grant_id);

    // 4. Once the child pod owns an active grant, real broker rejects unknown or unowned
    //    (inherited) grant IDs with InvalidRequest, leaving both grants untouched.
    let owned = client
        .request_metrics_scrape(&MetricsScrapeRequest {
            target: "prom-app".to_owned(),
            minutes: Some(10),
            reason: "owned grant for revoke check".to_owned(),
            sa_token: None,
        })
        .expect("mint owned metrics grant");

    assert!(matches!(
        client.revoke(&RevokeRequest {
            grant_id: Some("grant-does-not-exist".to_owned()),
            ..RevokeRequest::default()
        }),
        Err(BrokerError::InvalidRequest(_))
    ));
    assert!(matches!(
        client.revoke(&RevokeRequest {
            grant_id: Some(inherited_grant_id.to_owned()),
            ..RevokeRequest::default()
        }),
        Err(BrokerError::InvalidRequest(_))
    ));

    let still_active = client.status(None).expect("status after rejected revokes");
    let ids: Vec<&str> = still_active
        .grants
        .iter()
        .map(|g| g.grant_id.as_str())
        .collect();
    assert!(ids.contains(&inherited_grant_id));
    assert!(ids.contains(&owned.grant_id.as_str()));
}

#[test]
fn real_broker_status_surfaces_aws_sso_read_without_inventing_metadata() {
    let now = OffsetDateTime::now_utc();
    let aws_grant = GrantRecord {
        id: "grant-aws-sso-1".to_owned(),
        kind: GrantKind::AwsSsoRead,
        pod: TEST_POD_UID.to_owned(),
        session: "sess-aws".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["123456789012:ReadOnlyRole".to_owned()],
        first_grant_at: now,
        expires_at: now + TimeDuration::minutes(20),
        state: GrantState::Active,
        approver: "thomas@dynacom.dev".to_owned(),
        issuer: "approval-card".to_owned(),
        serials: Vec::new(),
        metadata: json!({}),
        created_at: now,
        updated_at: now,
    };

    let harness = TestBrokerHarness::start_with_options(None, None, vec![aws_grant]);
    let client = UnixSocketBrokerClient::new(harness.socket_path());

    let status = client.status(None).expect("status with aws-sso-read grant");
    assert_eq!(status.grants.len(), 1);
    let grant = &status.grants[0];
    assert_eq!(grant.grant_id, "grant-aws-sso-1");
    assert_eq!(grant.kind, AccessKind::AwsSsoRead);
    assert_eq!(
        grant.target.account.as_deref(),
        Some("123456789012:ReadOnlyRole")
    );
    assert_eq!(grant.grant_scope, None);
    assert_eq!(grant.issuer, None);
    assert_eq!(grant.approver, None);
}

#[test]
fn real_broker_parses_all_typed_gate_rpc_wire_formats() {
    let verifier = Arc::new(StaticSaVerifier {
        expected_token: "sa-jwt-typed-rpcs".to_owned(),
        pod_uid: TEST_POD_UID.to_owned(),
        namespace: "agents".to_owned(),
    });
    let harness = TestBrokerHarness::start(Some(verifier));
    let client =
        UnixSocketBrokerClient::new(harness.socket_path()).with_sa_token("sa-jwt-typed-rpcs");

    // Real AgentServer deserializes each AgentRequest variant with #[serde(deny_unknown_fields)]
    // and routes to BrokerService, which returns BrokerError::Config ("config_error") when the
    // upstream gate is unconfigured. Receiving config_error (not invalid_request / protocol error)
    // proves the wire schema matches the live broker.
    match client.request_db_read(&DbReadRequest {
        session: "sess-1".to_owned(),
        tenant: "analytics".to_owned(),
        token: "v4.public.dummy".to_owned(),
        sa_token: None,
    }) {
        Err(BrokerError::Remote { code, message }) => {
            assert_eq!(code, "config_error");
            assert!(message.contains("db-gate"), "unexpected message: {message}");
        }
        other => panic!("expected config_error from real broker request_db_read, got {other:?}"),
    }

    match client.query_db_read(&DbReadQueryRequest {
        tenant: "analytics".to_owned(),
        sql: "SELECT 1".to_owned(),
        sa_token: None,
    }) {
        Err(BrokerError::Remote { code, message }) => {
            assert_eq!(code, "config_error");
            assert!(message.contains("db-gate"), "unexpected message: {message}");
        }
        other => panic!("expected config_error from real broker query_db_read, got {other:?}"),
    }

    match client.request_cloudwarden_secret(&CloudwardenSecretRequest {
        session: "sess-1".to_owned(),
        action: "read".to_owned(),
        project: "keywarden".to_owned(),
        keys: vec!["API_KEY".to_owned()],
        pod_token: "projected-pod-token".to_owned(),
        values: BTreeMap::new(),
        token: "v4.public.dummy".to_owned(),
        sa_token: None,
    }) {
        Err(BrokerError::Remote { code, message }) => {
            assert_eq!(code, "config_error");
            assert!(
                message.contains("secrets-gate"),
                "unexpected message: {message}"
            );
        }
        other => panic!(
            "expected config_error from real broker request_cloudwarden_secret, got {other:?}"
        ),
    }

    match client.request_gws_token(&GwsTokenRequest {
        session: "sess-1".to_owned(),
        account: "ops@dynacom.dev".to_owned(),
        access: GwsScope::ReadOnly,
        token: "v4.public.dummy".to_owned(),
        sa_token: None,
    }) {
        Err(BrokerError::Remote { code, message }) => {
            assert_eq!(code, "config_error");
            assert!(
                message.contains("gws-gate"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected config_error from real broker request_gws_token, got {other:?}"),
    }

    match client.request_aws_sso_read(&AwsSsoReadRequest {
        session: "sess-1".to_owned(),
        account_id: "123456789012".to_owned(),
        role_name: "ReadOnlyRole".to_owned(),
        region: Some("eu-west-1".to_owned()),
        token: "v4.public.dummy".to_owned(),
        sa_token: None,
    }) {
        Err(BrokerError::Remote { code, message }) => {
            assert_eq!(code, "config_error");
            assert!(
                message.contains("aws-gate"),
                "unexpected message: {message}"
            );
        }
        other => {
            panic!("expected config_error from real broker request_aws_sso_read, got {other:?}")
        }
    }
}
