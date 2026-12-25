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

#[tokio::test]
async fn db_read_supports_12h_24h_7d_optional_cap_and_rejects_overflow_without_burning_nonce() {
    let h = DbReadHarness::start(|_| {}).await;
    let peer = test_peer("pod-long", "agents");

    for (idx, minutes) in [720u32, 1440, 10080].into_iter().enumerate() {
        let jti = format!("jti-db-read-long-{idx:07}");
        let token = make_db_read_token(
            &h.signing_key,
            h.now(),
            &peer.pod_uid,
            "sess-long",
            "billing",
            minutes,
            &jti,
        );
        let resp = h
            .service
            .request_db_read(
                peer.clone(),
                DbReadRequest {
                    session: "sess-long".to_owned(),
                    tenant: "billing".to_owned(),
                    token,
                    sa_token: None,
                },
            )
            .await
            .expect("long db-read grant succeeds");
        let expected_exp =
            keywarden_token::format_utc_rfc3339(h.now() + Duration::minutes(i64::from(minutes)))
                .expect("format expected exp");
        assert_eq!(resp.expires_at, expected_exp);
    }

    // Query still works under the active long-lived grant.
    let q = h
        .service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id, total FROM billing".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("query under long db-read grant succeeds");
    assert_eq!(q.rows.len(), 2);

    // Optional max_db_read_minutes cap rejects tokens exceeding the configured cap.
    let h_capped = DbReadHarness::start(|cfg| {
        cfg.max_db_read_minutes = Some(120);
    })
    .await;
    let peer_capped = test_peer("pod-capped", "agents");
    let tok_over = make_db_read_token(
        &h_capped.signing_key,
        h_capped.now(),
        &peer_capped.pod_uid,
        "sess-capped",
        "billing",
        121,
        "jti-db-read-cap-0000001",
    );
    let err = h_capped
        .service
        .request_db_read(
            peer_capped.clone(),
            DbReadRequest {
                session: "sess-capped".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_over,
                sa_token: None,
            },
        )
        .await
        .expect_err("over-cap db-read rejected");
    assert!(matches!(err, BrokerError::ClaimMismatch(_)));

    // Exact cap succeeds.
    let tok_exact = make_db_read_token(
        &h_capped.signing_key,
        h_capped.now(),
        &peer_capped.pod_uid,
        "sess-capped",
        "billing",
        120,
        "jti-db-read-cap-0000002",
    );
    assert!(h_capped
        .service
        .request_db_read(
            peer_capped,
            DbReadRequest {
                session: "sess-capped".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_exact,
                sa_token: None,
            },
        )
        .await
        .is_ok());

    h_capped.stop().await;

    // RFC 3339 overflow relative to broker `now` must fail cleanly without spending the nonce.
    let overflow_jti = "jti-db-read-overflow-01";
    let near_max_now =
        OffsetDateTime::from_unix_timestamp(253_402_300_799 - 600).expect("year 9999");
    let orig_now = h.now();
    let raw_claims = TokenClaims {
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::DbRead,
        pod: peer.pod_uid.clone(),
        session: "sess-long".to_owned(),
        nodes: None,
        minutes: 100,
        jti: overflow_jti.to_owned(),
        iat: keywarden_token::format_utc_rfc3339(near_max_now).expect("iat"),
        exp: keywarden_token::format_utc_rfc3339(near_max_now + Duration::minutes(10))
            .expect("exp"),
        approver: "thomas".to_owned(),
        version: keywarden_token::SUPPORTED_VERSION,
        key: None,
        tenant: Some("billing".to_owned()),
        secret: None,
        account: None,
        scope: None,
        aws_account_id: None,
        aws_role: None,
        aws_region: None,
        grant_scope: None,
        thread_id: None,
        target_threads: None,
        request_id: None,
    };
    let raw_tok = keywarden_token::sign_raw_for_vectors(
        &h.signing_key,
        &serde_json::to_vec(&raw_claims).expect("json"),
        br#"{"kid":"k1"}"#,
    );
    *h.clock.lock().unwrap() = near_max_now;
    let err = h
        .service
        .request_db_read(
            peer,
            DbReadRequest {
                session: "sess-long".to_owned(),
                tenant: "billing".to_owned(),
                token: raw_tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("overflow db-read rejected");
    assert!(
        matches!(
            err,
            BrokerError::InvalidToken(keywarden_token::TokenError::InvalidClaim(msg))
                if msg.contains("overflows")
        ),
        "expected overflow rejection, got {err:?}"
    );
    let spend = h
        .store
        .spend_nonce(overflow_jti, "check-not-spent", orig_now)
        .await
        .expect("check nonce");
    assert_eq!(
        spend,
        keywarden_token::SpendOutcome::Spent,
        "nonce must not have been spent on overflow rejection"
    );

    *h.clock.lock().unwrap() = orig_now;
    h.stop().await;
}

#[tokio::test]
async fn owner_revoke_and_caller_revoke_drop_db_read_roles_for_parent_and_child() {
    use keywarden_broker::{
        OwnerRevokeRequest, RevokeRequest, StaticThreadLineageResolver, ThreadLineage,
    };
    use keywarden_token::GrantScope;

    let parent_pod = "pod-db-parent";
    let child_pod = "pod-db-child";
    let parent_peer = test_peer(parent_pod, "agents");
    let child_peer = test_peer(child_pod, "agents");

    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                parent_pod,
                ThreadLineage {
                    thread_id: "thread-db-root".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thread-db-root".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                child_pod,
                ThreadLineage {
                    thread_id: "thread-db-child".to_owned(),
                    parent_thread_id: Some("thread-db-root".to_owned()),
                    root_thread_id: Some("thread-db-root".to_owned()),
                    ancestor_thread_ids: vec!["thread-db-root".to_owned()],
                },
            ),
    );

    let h = DbReadHarness::start(|cfg| {
        cfg.lineage_resolver = Some(lineage);
    })
    .await;

    // Helper to sign a thread-scoped db-read token.
    let sign_scoped = |pod: &str, tenant: &str, minutes: u32, jti: &str, scope: GrantScope| {
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:test-deploy".to_owned(),
            kind: TokenKind::DbRead,
            pod: pod.to_owned(),
            session: "sess-rev".to_owned(),
            nodes: None,
            minutes,
            jti: jti.to_owned(),
            iat: format_utc_rfc3339(h.now()).expect("iat"),
            exp: format_utc_rfc3339(h.now() + Duration::seconds(TOKEN_LIFETIME_SECONDS))
                .expect("exp"),
            approver: "thomas".to_owned(),
            version: SUPPORTED_VERSION,
            key: None,
            tenant: Some(tenant.to_owned()),
            secret: None,
            account: None,
            scope: None,
            aws_account_id: None,
            aws_role: None,
            aws_region: None,
            grant_scope: Some(scope),
            thread_id: Some("thread-db-root".to_owned()),
            target_threads: None,
        };
        sign_token(&h.signing_key, "k1", &claims).expect("sign scoped")
    };

    // 1. Owner revoke of a 1-year db-read grant drops the PG role.
    let one_year_tok = make_db_read_token(
        &h.signing_key,
        h.now(),
        parent_pod,
        "sess-1y",
        "billing",
        525_600,
        "jti-owner-revoke-1y-01",
    );
    let g_1y = h
        .service
        .request_db_read(
            parent_peer.clone(),
            DbReadRequest {
                session: "sess-1y".to_owned(),
                tenant: "billing".to_owned(),
                token: one_year_tok,
                sa_token: None,
            },
        )
        .await
        .expect("mint 1y");
    assert!(h.backend.has_role(&g_1y.role));

    h.service
        .owner_revoke(OwnerRevokeRequest {
            actor: "thomas".to_owned(),
            grant_id: Some(g_1y.grant_id),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: Some("owner revoke 1y".to_owned()),
        })
        .await
        .expect("owner_revoke 1y");
    assert!(
        !h.backend.has_role(&g_1y.role),
        "owner_revoke must drop the PG role"
    );

    // 2. Thread-wide owner_revoke of a 7-day grant drops BOTH parent and child roles.
    let seven_day_tok = sign_scoped(
        parent_pod,
        "analytics",
        10_080,
        "jti-owner-revoke-7d-01",
        GrantScope::ThreadAndChildren,
    );
    let g_parent = h
        .service
        .request_db_read(
            parent_peer.clone(),
            DbReadRequest {
                session: "sess-rev".to_owned(),
                tenant: "analytics".to_owned(),
                token: seven_day_tok,
                sa_token: None,
            },
        )
        .await
        .expect("mint parent 7d");
    let g_child = h
        .service
        .request_db_read(
            child_peer.clone(),
            DbReadRequest {
                session: "sess-rev".to_owned(),
                tenant: "analytics".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("delegate child 7d");
    assert!(h.backend.has_role(&g_parent.role));
    assert!(h.backend.has_role(&g_child.role));

    h.service
        .owner_revoke(OwnerRevokeRequest {
            actor: "thomas".to_owned(),
            grant_id: None,
            pod: None,
            thread_id: Some("thread-db-root".to_owned()),
            include_descendants: true,
            reason: Some("thread revoke".to_owned()),
        })
        .await
        .expect("thread-wide owner_revoke");
    assert!(
        !h.backend.has_role(&g_parent.role),
        "thread-wide owner_revoke must drop parent PG role"
    );
    assert!(
        !h.backend.has_role(&g_child.role),
        "thread-wide owner_revoke must drop child PG role"
    );

    // 3. Caller revoke drops the PG role.
    let caller_tok = make_db_read_token(
        &h.signing_key,
        h.now(),
        parent_pod,
        "sess-caller",
        "billing",
        60,
        "jti-caller-revoke-0001",
    );
    let g_caller = h
        .service
        .request_db_read(
            parent_peer.clone(),
            DbReadRequest {
                session: "sess-caller".to_owned(),
                tenant: "billing".to_owned(),
                token: caller_tok,
                sa_token: None,
            },
        )
        .await
        .expect("mint caller");
    assert!(h.backend.has_role(&g_caller.role));

    h.service
        .revoke(
            parent_peer,
            RevokeRequest {
                session: Some("sess-caller".to_owned()),
                grant_id: Some(g_caller.grant_id),
                serial: None,
                nodes: Vec::new(),
                reason: Some("done".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("caller revoke");
    assert!(
        !h.backend.has_role(&g_caller.role),
        "caller revoke must drop the PG role"
    );

    h.stop().await;
}

#[tokio::test]
async fn revoke_access_only_drops_matching_tenant_role() {
    let h = DbReadHarness::start(|_| {}).await;
    let peer = test_peer("pod-two-tenants", "agents");

    let tok_billing = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-billing",
        "billing",
        1440,
        "jti-two-tenants-bill-1",
    );
    let tok_analytics = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-analytics",
        "analytics",
        60,
        "jti-two-tenants-anal-1",
    );

    let g_bill = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-billing".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_billing,
                sa_token: None,
            },
        )
        .await
        .expect("mint billing");
    let g_anal = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-analytics".to_owned(),
                tenant: "analytics".to_owned(),
                token: tok_analytics,
                sa_token: None,
            },
        )
        .await
        .expect("mint analytics");

    assert!(h.backend.has_role(&g_bill.role));
    assert!(h.backend.has_role(&g_anal.role));

    h.service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "db-read".to_owned(),
                target: Some("analytics".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke analytics only");

    assert!(
        !h.backend.has_role(&g_anal.role),
        "analytics role must be dropped"
    );
    assert!(
        h.backend.has_role(&g_bill.role),
        "billing role must remain intact"
    );

    let q = h
        .service
        .query_db_read(
            peer,
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id FROM billing".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("billing query still works");
    assert_eq!(q.rows.len(), 2);

    h.stop().await;
}

#[tokio::test]
async fn long_then_short_db_read_grant_preserves_role_and_resyncs_on_revoke() {
    use keywarden_broker::OwnerRevokeRequest;

    let h = DbReadHarness::start(|_| {}).await;
    let peer = test_peer("pod-long-short", "agents");

    let tok_long = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-long",
        "billing",
        1440,
        "jti-long-grant-24h-001",
    );
    let g_long = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-long".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_long,
                sa_token: None,
            },
        )
        .await
        .expect("mint 24h grant");

    let tok_short = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-short",
        "billing",
        15,
        "jti-short-grant-15m-01",
    );
    let _g_short = h
        .service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-short".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_short,
                sa_token: None,
            },
        )
        .await
        .expect("mint 15m grant");

    // Immediate query works (password not downgraded).
    h.service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id FROM billing".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("immediate query succeeds");

    // Revoking the 24h grant while 15m is still active must re-sync role to 15m.
    h.service
        .owner_revoke(OwnerRevokeRequest {
            actor: "thomas".to_owned(),
            grant_id: Some(g_long.grant_id),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: Some("revoke long grant".to_owned()),
        })
        .await
        .expect("revoke long grant");

    h.service
        .query_db_read(
            peer.clone(),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id FROM billing".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("query under surviving 15m grant succeeds after resync");

    // Mint another long grant, then short grant, then advance 2 hours: query still works.
    let tok_long2 = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-long2",
        "billing",
        1440,
        "jti-long-grant-24h-002",
    );
    h.service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-long2".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_long2,
                sa_token: None,
            },
        )
        .await
        .expect("mint second 24h grant");

    let tok_short2 = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-short2",
        "billing",
        15,
        "jti-short-grant-15m-02",
    );
    h.service
        .request_db_read(
            peer.clone(),
            DbReadRequest {
                session: "sess-short2".to_owned(),
                tenant: "billing".to_owned(),
                token: tok_short2,
                sa_token: None,
            },
        )
        .await
        .expect("mint second 15m grant");

    *h.clock.lock().unwrap() += Duration::hours(2);
    h.service
        .query_db_read(
            peer,
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT id FROM billing".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("query 2h later still succeeds under 24h grant");

    h.stop().await;
}

#[tokio::test]
async fn insert_grant_failure_rolls_back_minted_db_role() {
    use keywarden_broker::{
        AuditRecord, GrantChange, GrantEvent, GrantRecord, NewAuditRecord, NewGrantEvent,
        NewRevocation, NodeAttestationRecord, RevocationRecord,
    };
    use keywarden_token::SpendOutcome;

    #[derive(Debug)]
    struct FailInsertGrantStore {
        inner: Arc<InMemoryStore>,
    }

    #[async_trait::async_trait]
    impl Store for FailInsertGrantStore {
        async fn ping(&self) -> Result<(), BrokerError> {
            self.inner.ping().await
        }
        async fn spend_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<SpendOutcome, BrokerError> {
            self.inner.spend_nonce(jti, grant_id, at).await
        }
        async fn spend_shadow_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<SpendOutcome, BrokerError> {
            self.inner.spend_shadow_nonce(jti, grant_id, at).await
        }
        async fn cancel_nonce(
            &self,
            jti: &str,
            reason: &str,
            at: OffsetDateTime,
        ) -> Result<(), BrokerError> {
            self.inner.cancel_nonce(jti, reason, at).await
        }
        async fn insert_grant(&self, _record: &GrantRecord) -> Result<(), BrokerError> {
            Err(BrokerError::StoreUnavailable(
                "injected insert_grant failure".to_owned(),
            ))
        }
        async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
            self.inner.update_grant(grant).await
        }
        async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
            self.inner.write_grant_change(change).await
        }
        async fn get_active_grant(
            &self,
            pod: &str,
            session: &str,
            kind: GrantKind,
            now: OffsetDateTime,
        ) -> Result<Option<GrantRecord>, BrokerError> {
            self.inner.get_active_grant(pod, session, kind, now).await
        }
        async fn list_active_grants_for_pod(
            &self,
            pod: &str,
            now: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.list_active_grants_for_pod(pod, now).await
        }
        async fn list_active_scoped_grants(
            &self,
            kind: GrantKind,
            now: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.list_active_scoped_grants(kind, now).await
        }
        async fn count_active_grants_by_kind(
            &self,
            now: OffsetDateTime,
        ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
            self.inner.count_active_grants_by_kind(now).await
        }
        async fn mark_grants_revoked(
            &self,
            pod: &str,
            session: Option<&str>,
            at: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.mark_grants_revoked(pod, session, at).await
        }
        async fn revoke_grant(
            &self,
            grant_id: &str,
            pod: &str,
            at: OffsetDateTime,
            reason: &str,
            event: Option<&NewGrantEvent>,
            audit: Option<&NewAuditRecord>,
        ) -> Result<Option<GrantRecord>, BrokerError> {
            self.inner
                .revoke_grant(grant_id, pod, at, reason, event, audit)
                .await
        }
        async fn append_grant_event(
            &self,
            event: &NewGrantEvent,
        ) -> Result<GrantEvent, BrokerError> {
            self.inner.append_grant_event(event).await
        }
        async fn list_grant_events(&self, grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError> {
            self.inner.list_grant_events(grant_id).await
        }
        async fn record_revocation(
            &self,
            revocation: &NewRevocation,
        ) -> Result<RevocationRecord, BrokerError> {
            self.inner.record_revocation(revocation).await
        }
        async fn list_revocations_after(
            &self,
            last_id: i64,
        ) -> Result<Vec<RevocationRecord>, BrokerError> {
            self.inner.list_revocations_after(last_id).await
        }
        async fn upsert_node_attestation(
            &self,
            attestation: &NodeAttestationRecord,
        ) -> Result<(), BrokerError> {
            self.inner.upsert_node_attestation(attestation).await
        }
        async fn get_node_attestation(
            &self,
            node: &str,
        ) -> Result<Option<NodeAttestationRecord>, BrokerError> {
            self.inner.get_node_attestation(node).await
        }
        async fn list_node_attestations(&self) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
            self.inner.list_node_attestations().await
        }
        async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError> {
            self.inner.append_audit(audit).await
        }
        async fn list_audits(&self) -> Result<Vec<AuditRecord>, BrokerError> {
            self.inner.list_audits().await
        }
    }

    let h = DbReadHarness::start(|_| {}).await;
    let failing_store = Arc::new(FailInsertGrantStore {
        inner: Arc::clone(&h.store),
    });
    let mut cfg = BrokerConfig::new(
        "test-deploy",
        {
            let mut ring = TrustedKeyRing::new();
            ring.insert(
                TrustedKey::from_bytes(
                    "k1",
                    "approval-service",
                    h.signing_key.verifying_key().to_bytes(),
                )
                .expect("trusted key"),
            )
            .expect("insert");
            ring
        },
        NodeKeyRing::new(),
    );
    cfg.db_gate = Some(Arc::new(DbGateClient::new(
        &h.db_gate_socket,
        current_uid(),
    )));
    let clock = Arc::clone(&h.clock);
    let svc = BrokerService::with_clock(
        cfg,
        failing_store,
        SignerClient::new(h._dir.path().join("unused.sock"), 0),
        RevokeSpool::open(h._dir.path().join("spool2")).expect("spool2"),
        Arc::new(move || *clock.lock().unwrap_or_else(|e| e.into_inner())),
    )
    .expect("service");

    let peer = test_peer("pod-fail-insert", "agents");
    let tok = make_db_read_token(
        &h.signing_key,
        h.now(),
        &peer.pod_uid,
        "sess-fail",
        "billing",
        60,
        "jti-fail-insert-000001",
    );
    let err = svc
        .request_db_read(
            peer,
            DbReadRequest {
                session: "sess-fail".to_owned(),
                tenant: "billing".to_owned(),
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("insert_grant failure must propagate");
    assert!(matches!(err, BrokerError::StoreUnavailable(_)));

    let roles = h.backend.list_roles().await.expect("list_roles");
    assert!(
        roles.is_empty(),
        "orphaned PG role must be rolled back on insert_grant failure: {roles:?}"
    );

    h.stop().await;
}

#[tokio::test]
async fn sweep_stale_db_roles_keeps_active_parent_and_child_and_drops_orphans() {
    use keywarden_broker::{StaticThreadLineageResolver, ThreadLineage};
    use keywarden_token::GrantScope;

    let parent_pod = "pod-sweep-parent";
    let child_pod = "pod-sweep-child";
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                parent_pod,
                ThreadLineage {
                    thread_id: "thread-sweep-root".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thread-sweep-root".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                child_pod,
                ThreadLineage {
                    thread_id: "thread-sweep-child".to_owned(),
                    parent_thread_id: Some("thread-sweep-root".to_owned()),
                    root_thread_id: Some("thread-sweep-root".to_owned()),
                    ancestor_thread_ids: vec!["thread-sweep-root".to_owned()],
                },
            ),
    );

    let h = DbReadHarness::start(|cfg| {
        cfg.lineage_resolver = Some(lineage);
    })
    .await;

    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::DbRead,
        pod: parent_pod.to_owned(),
        session: "sess-sweep".to_owned(),
        nodes: None,
        minutes: 120,
        jti: "jti-sweep-parent-00001".to_owned(),
        iat: format_utc_rfc3339(h.now()).expect("iat"),
        exp: format_utc_rfc3339(h.now() + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("exp"),
        approver: "thomas".to_owned(),
        version: SUPPORTED_VERSION,
        key: None,
        tenant: Some("billing".to_owned()),
        secret: None,
        account: None,
        scope: None,
        aws_account_id: None,
        aws_role: None,
        aws_region: None,
        grant_scope: Some(GrantScope::ThreadAndChildren),
        thread_id: Some("thread-sweep-root".to_owned()),
        target_threads: None,
    };
    let tok = sign_token(&h.signing_key, "k1", &claims).expect("sign");

    let g_parent = h
        .service
        .request_db_read(
            test_peer(parent_pod, "agents"),
            DbReadRequest {
                session: "sess-sweep".to_owned(),
                tenant: "billing".to_owned(),
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect("mint parent");
    let g_child = h
        .service
        .request_db_read(
            test_peer(child_pod, "agents"),
            DbReadRequest {
                session: "sess-sweep".to_owned(),
                tenant: "billing".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("delegate child");

    // Seed an orphan role that has no matching active grant.
    h.backend.seed_role(
        "agro_deadbeef00_billing",
        "agent_ro_billing",
        "stale",
        Some(h.now() + Duration::hours(2)),
    );

    let dropped = h.service.sweep_stale_db_roles().await.expect("sweep");
    assert_eq!(dropped, 1);
    assert!(h.backend.has_role(&g_parent.role));
    assert!(h.backend.has_role(&g_child.role));
    assert!(!h.backend.has_role("agro_deadbeef00_billing"));

    h.stop().await;
}
