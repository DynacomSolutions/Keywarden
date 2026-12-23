//! End-to-end integration tests for `db-read` wiring between `BrokerService` and `DbGateServer`.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    AgentRequest, AgentResponse, AgentServer, AgentServerConfig, BrokerConfig, BrokerError,
    BrokerService, DbGateClient, DbReadQueryRequest, DbReadRequest, GrantKind, GrantState,
    InMemoryStore, PeerIdentity, RevokeAccessRequest, RevokeSpool, ServiceAccountClaims,
    ServiceAccountVerifier, SignerClient, StaticPeerIdentityResolver, Store,
};
use keywarden_db_gate::{
    DbBackend, DbGateConfig, DbGateServer, DbGateService, GateKey, InMemoryDbBackend,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::{
    format_utc_rfc3339, sign_token, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing,
    SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use serde_json::json;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn test_peer(pod_uid: &str, namespace: &str) -> PeerIdentity {
    PeerIdentity {
        pid: 4242,
        uid: current_uid(),
        gid: current_uid(),
        pod_uid: pod_uid.to_owned(),
        namespace: Some(namespace.to_owned()),
        pod_name: Some("worker-0".to_owned()),
        lineage: None,
    }
}

fn make_db_read_token(
    signing_key: &SigningKey,
    now: OffsetDateTime,
    pod: &str,
    session: &str,
    tenant: &str,
    minutes: u32,
    jti: &str,
) -> String {
    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::DbRead,
        pod: pod.to_owned(),
        session: session.to_owned(),
        nodes: None,
        minutes,
        jti: jti.to_owned(),
        iat: format_utc_rfc3339(now).expect("format iat"),
        exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS))
            .expect("format exp"),
        approver: "owner".to_owned(),
        version: SUPPORTED_VERSION,
        key: None,
        tenant: Some(tenant.to_owned()),
        secret: None,
        account: None,
        scope: None,
        aws_account_id: None,
        aws_role: None,
        aws_region: None,
        grant_scope: None,
        thread_id: None,
        target_threads: None,
    };
    sign_token(signing_key, "k1", &claims).expect("sign db-read token")
}

struct DbReadHarness {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    backend: Arc<InMemoryDbBackend>,
    signing_key: SigningKey,
    clock: Arc<Mutex<OffsetDateTime>>,
    db_gate_socket: std::path::PathBuf,
    shutdown_tx: watch::Sender<bool>,
    gate_task: tokio::task::JoinHandle<()>,
}

impl DbReadHarness {
    async fn start(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));

        let backend = Arc::new(InMemoryDbBackend::new());
        backend.set_tenant_rows(
            "billing",
            vec!["id".to_owned(), "total".to_owned()],
            vec![
                json!({ "id": 1, "total": 42 }),
                json!({ "id": 2, "total": 99 }),
            ],
        );
        backend.set_tenant_rows(
            "analytics",
            vec!["events".to_owned()],
            vec![json!({ "events": 7 })],
        );

        let allowed_tenants = BTreeSet::from(["billing".to_owned(), "analytics".to_owned()]);
        let gate_key =
            GateKey::new(b"test-db-gate-hmac-key-32-bytes!!".to_vec()).expect("valid gate key");
        let gate_clock = Arc::clone(&clock);
        let gate_service = Arc::new(
            DbGateService::with_clock(
                DbGateConfig::new(allowed_tenants),
                gate_key,
                Arc::clone(&backend) as Arc<dyn DbBackend>,
                Arc::new(move || *gate_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create db-gate service"),
        );

        let db_gate_socket = dir.path().join("db-gate.sock");
        let gate_server =
            DbGateServer::bind(&db_gate_socket, current_uid(), gate_service).expect("bind gate");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gate_task = tokio::spawn(async move {
            gate_server.serve(shutdown_rx).await.expect("serve db-gate");
        });

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut issuer_keys = TrustedKeyRing::new();
        issuer_keys
            .insert(
                TrustedKey::from_bytes(
                    "k1",
                    "approval-service",
                    signing_key.verifying_key().to_bytes(),
                )
                .expect("trusted key"),
            )
            .expect("insert issuer key");

        let spool = RevokeSpool::open(dir.path().join("spool")).expect("open spool");
        let store = Arc::new(InMemoryStore::new());
        let mut cfg = BrokerConfig::new("test-deploy", issuer_keys, NodeKeyRing::new());
        cfg.db_gate = Some(Arc::new(DbGateClient::new(&db_gate_socket, current_uid())));
        configure(&mut cfg);

        let broker_clock = Arc::clone(&clock);
        let signer = SignerClient::new(dir.path().join("unused-signer.sock"), 0);
        let service = Arc::new(
            BrokerService::with_clock(
                cfg,
                Arc::clone(&store) as Arc<dyn Store>,
                signer,
                spool,
                Arc::new(move || *broker_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create broker service"),
        );

        Self {
            _dir: dir,
            service,
            store,
            backend,
            signing_key,
            clock,
            db_gate_socket,
            shutdown_tx,
            gate_task,
        }
    }

    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.gate_task.await;
    }
}

#[derive(Debug)]
struct StaticSaVerifier {
    expected_token: String,
    pod_uid: String,
    namespace: String,
}

impl ServiceAccountVerifier for StaticSaVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        if token != self.expected_token {
            return Err(BrokerError::UnauthorizedPeer("invalid sa token".to_owned()));
        }
        Ok(ServiceAccountClaims {
            pod_uid: self.pod_uid.clone(),
            namespace: self.namespace.clone(),
            pod_name: Some("verified-pod".to_owned()),
        })
    }
}

async fn agent_rpc(sock: &Path, req: &AgentRequest) -> AgentResponse {
    let mut stream = UnixStream::connect(sock).await.expect("connect agent sock");
    let mut bytes = serde_json::to_vec(req).expect("encode agent req");
    bytes.push(b'\n');
    stream.write_all(&bytes).await.expect("write agent req");
    stream.flush().await.expect("flush agent req");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read agent resp");
    serde_json::from_str(line.trim()).expect("decode agent resp")
}

#[tokio::test]
async fn db_read_end_to_end_mint_replay_query_sql_guard_and_revoke() {
    let h = DbReadHarness::start(|_| {}).await;
    let peer = test_peer("pod-db-1", "agents");

    // 1. Query before grant fails closed.
    let err = h
        .service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id, total FROM invoices".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("query without grant must fail");
    assert_eq!(err.code(), "grant_error");

    // 2. Mint with valid DbRead PASETO token succeeds.
    let token = make_db_read_token(
        &h.signing_key,
        h.now(),
        "pod-db-1",
        "sess-1",
        "billing",
        15,
        "jti-db-read-00000000000001",
    );
    let grant = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-1".to_owned(),
                tenant: "billing".to_owned(),
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect("mint db-read grant succeeds");
    assert!(grant.grant_id.starts_with("grt-"));
    assert_eq!(grant.tenant, "billing");
    assert!(grant.role.starts_with("agro_"));
    assert!(grant.role.ends_with("_billing"));
    assert_eq!(grant.group, "agent_ro_billing");

    // Verify grant and audit persisted.
    let active = h
        .store
        .list_active_grants_for_pod("pod-db-1", h.now())
        .await
        .expect("list grants");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].kind, GrantKind::DbRead);
    assert_eq!(active[0].nodes, vec!["billing".to_owned()]);
    assert_eq!(active[0].state, GrantState::Active);

    let audits = h.store.list_audits().await.expect("list audits");
    assert!(audits
        .iter()
        .any(|a| a.kind == "db-read" && a.action == "issue" && a.result == "ok"));

    // 3. Replaying the same token is rejected.
    let err = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-1".to_owned(),
                tenant: "billing".to_owned(),
                token,
                sa_token: None,
            },
        )
        .await
        .expect_err("replayed token must fail");
    assert_eq!(err.code(), "token_spent");

    // 4. Query on granted tenant succeeds.
    let q = h
        .service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id, total FROM invoices".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("read query succeeds");
    assert_eq!(q.rows.len(), 2);
    assert_eq!(q.rows[0]["total"], 42);
    assert!(!q.truncated);
    assert!(q.bytes > 0);

    // 5. Query on a different tenant fails closed.
    let err = h
        .service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "analytics".to_owned(),
                sql: "SELECT events FROM metrics".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("wrong tenant must fail");
    assert_eq!(err.code(), "grant_error");

    // 6. Write SQL is rejected by db-gate sql_guard.
    let err = h
        .service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "DELETE FROM invoices".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("write SQL must be rejected");
    assert_eq!(err.code(), "sql_rejected");

    // 7. Revoke drops the ephemeral role and blocks further queries.
    let rev = h
        .service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "db-read".to_owned(),
                target: Some("billing".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke db-read succeeds");
    assert_eq!(rev.revoked_count, 1);

    let roles = h.backend.list_roles().await.expect("list roles");
    assert!(roles.is_empty(), "ephemeral role must be dropped on revoke");

    let err = h
        .service
        .query_db_read(
            peer,
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id, total FROM invoices".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("query after revoke must fail");
    assert_eq!(err.code(), "grant_error");

    // 8. Verify broker request metrics recorded.
    let prom = h.service.metrics().render_prometheus(None);
    assert!(prom.contains(
        r#"keywarden_request_duration_seconds_count{kind="broker",op="db_read_grant"} 2"#
    ));
    assert!(prom.contains(
        r#"keywarden_request_duration_seconds_count{kind="broker",op="db_read_query"} 5"#
    ));

    h.stop().await;
}

#[tokio::test]
async fn db_read_fails_closed_when_unconfigured_or_cancelled_or_wrong_sa_or_uid() {
    let h = DbReadHarness::start(|cfg| {
        cfg.sa_verifier = Some(Arc::new(StaticSaVerifier {
            expected_token: "good-sa-jwt".to_owned(),
            pod_uid: "pod-sa-1".to_owned(),
            namespace: "agents".to_owned(),
        }));
    })
    .await;
    let peer = test_peer("pod-sa-1", "agents");

    // Missing SA token fails closed.
    let token = make_db_read_token(
        &h.signing_key,
        h.now(),
        "pod-sa-1",
        "sess-1",
        "billing",
        10,
        "jti-db-read-00000000000002",
    );
    let err = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-1".to_owned(),
                tenant: "billing".to_owned(),
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("missing SA token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Cancelled jti fails closed.
    h.store
        .cancel_nonce("jti-db-read-00000000000002", "owner cancelled", h.now())
        .await
        .expect("cancel nonce");
    let err = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-1".to_owned(),
                tenant: "billing".to_owned(),
                token,
                sa_token: Some("good-sa-jwt".to_owned()),
            },
        )
        .await
        .expect_err("cancelled token must fail");
    assert_eq!(err.code(), "token_cancelled");

    // Wrong expected UID on DbGateClient fails closed via SO_PEERCRED.
    let wrong_uid = current_uid().wrapping_add(1);
    let bad_client = DbGateClient::new(&h.db_gate_socket, wrong_uid);
    let err = bad_client
        .healthz()
        .await
        .expect_err("mismatched db-gate UID must fail");
    assert_eq!(err.code(), "db_gate_unavailable");

    h.stop().await;

    // Unconfigured db_gate fails closed.
    let h_none = DbReadHarness::start(|cfg| {
        cfg.db_gate = None;
    })
    .await;
    let tok = make_db_read_token(
        &h_none.signing_key,
        h_none.now(),
        "pod-db-1",
        "sess-1",
        "billing",
        10,
        "jti-db-read-00000000000003",
    );
    let err = h_none
        .service
        .request_db_read(
            test_peer("pod-db-1", "agents"),
            DbReadRequest {
                session: "sess-1".to_owned(),
                tenant: "billing".to_owned(),
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("unconfigured db_gate must fail closed");
    assert_eq!(err.code(), "config_error");
    h_none.stop().await;
}

#[tokio::test]
async fn agent_unix_socket_rpc_db_read_and_query_round_trip() {
    let h = DbReadHarness::start(|_| {}).await;
    let sock_dir = TempDir::new().expect("sock dir");
    let cfg = AgentServerConfig::new(sock_dir.path(), "broker-pod-1");
    let ready = Arc::new(AtomicBool::new(true));
    let server = AgentServer::bind(
        &cfg,
        Arc::clone(&h.service),
        Arc::new(StaticPeerIdentityResolver::new("pod-rpc-1")),
        ready,
    )
    .expect("bind agent server");
    let pod_sock = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        server.serve(rx).await.expect("serve agent");
    });

    let token = make_db_read_token(
        &h.signing_key,
        h.now(),
        "pod-rpc-1",
        "sess-rpc",
        "billing",
        10,
        "jti-db-read-00000000000004",
    );
    let resp = agent_rpc(
        &pod_sock,
        &AgentRequest::RequestDbRead(DbReadRequest {
            session: "sess-rpc".to_owned(),
            tenant: "billing".to_owned(),
            token,
            sa_token: None,
        }),
    )
    .await;
    match resp {
        AgentResponse::RequestDbRead { ok, db_read } => {
            assert!(ok);
            assert_eq!(db_read.tenant, "billing");
            assert_eq!(db_read.group, "agent_ro_billing");
        }
        other => panic!("unexpected RequestDbRead response: {other:?}"),
    }

    let q_resp = agent_rpc(
        &pod_sock,
        &AgentRequest::QueryDbRead(DbReadQueryRequest {
            tenant: "billing".to_owned(),
            sql: "SELECT id, total FROM invoices".to_owned(),
            sa_token: None,
        }),
    )
    .await;
    match q_resp {
        AgentResponse::QueryDbRead { ok, query } => {
            assert!(ok);
            assert_eq!(query.rows.len(), 2);
            assert!(!query.truncated);
            assert!(query.bytes > 0);
        }
        other => panic!("unexpected QueryDbRead response: {other:?}"),
    }

    let _ = tx.send(true);
    let _ = task.await;
    h.stop().await;
}

#[tokio::test]
async fn m3_broker_metrics_includes_db_gate_prometheus_and_handles_unreachable_gate() {
    let h = DbReadHarness::start(|_| {}).await;
    let svc = Arc::clone(&h.service);
    let body = svc.render_metrics().await;
    assert!(
        body.contains("keywarden_db_gate_"),
        "broker /metrics must include keywarden-db-gate Prometheus metrics:\n{body}"
    );
    h.stop().await;

    // After stopping db-gate, broker /metrics must still succeed gracefully without panicking.
    let degraded = svc.render_metrics().await;
    assert!(
        degraded.contains("keywarden_"),
        "broker /metrics must still render broker metrics when db-gate is unreachable"
    );
}
