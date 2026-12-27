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

    // Seed a live foreign role (e.g. another broker sharing PostgreSQL) and an expired role.
    h.backend.seed_role(
        "agro_deadbeef00_billing",
        "agent_ro_billing",
        "foreign-live",
        Some(h.now() + Duration::hours(2)),
    );
    h.backend.seed_role(
        "agro_cafebabe00_billing",
        "agent_ro_billing",
        "expired",
        Some(h.now() - Duration::minutes(10)),
    );

    let dropped = h.service.sweep_stale_db_roles().await.expect("sweep");
    assert_eq!(dropped, 1);
    assert!(h.backend.has_role(&g_parent.role));
    assert!(h.backend.has_role(&g_child.role));
    assert!(h.backend.has_role("agro_deadbeef00_billing"));
    assert!(!h.backend.has_role("agro_cafebabe00_billing"));

    h.stop().await;
}

mod rereview {
    use super::*;
    use keywarden_broker::{OwnerRevokeRequest, StaticThreadLineageResolver, ThreadLineage};
    use keywarden_token::GrantScope;

    const PARENT: &str = "pod-rr-parent";
    const CHILD: &str = "pod-rr-child";

    async fn harness() -> DbReadHarness {
        let lineage = Arc::new(
            StaticThreadLineageResolver::new()
                .with_pod(
                    PARENT,
                    ThreadLineage {
                        thread_id: "t-root".to_owned(),
                        parent_thread_id: None,
                        root_thread_id: Some("t-root".to_owned()),
                        ancestor_thread_ids: Vec::new(),
                    },
                )
                .with_pod(
                    CHILD,
                    ThreadLineage {
                        thread_id: "t-child".to_owned(),
                        parent_thread_id: Some("t-root".to_owned()),
                        root_thread_id: Some("t-root".to_owned()),
                        ancestor_thread_ids: vec!["t-root".to_owned()],
                    },
                ),
        );
        DbReadHarness::start(|cfg| cfg.lineage_resolver = Some(lineage)).await
    }

    fn scoped(h: &DbReadHarness, minutes: u32, jti: &str) -> String {
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:test-deploy".to_owned(),
            kind: TokenKind::DbRead,
            pod: PARENT.to_owned(),
            session: "s".to_owned(),
            nodes: None,
            minutes,
            jti: jti.to_owned(),
            iat: format_utc_rfc3339(h.now()).unwrap(),
            exp: format_utc_rfc3339(h.now() + Duration::seconds(TOKEN_LIFETIME_SECONDS)).unwrap(),
            approver: "owner".to_owned(),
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
            thread_id: Some("t-root".to_owned()),
            target_threads: None,
        };
        sign_token(&h.signing_key, "k1", &claims).unwrap()
    }

    async fn req(h: &DbReadHarness, pod: &str, token: String) -> keywarden_broker::DbReadResponse {
        h.service
            .request_db_read(
                test_peer(pod, "agents"),
                DbReadRequest {
                    session: "s".to_owned(),
                    tenant: "billing".to_owned(),
                    token,
                    sa_token: None,
                },
            )
            .await
            .expect("request")
    }

    async fn q(h: &DbReadHarness, pod: &str) -> Result<(), String> {
        h.service
            .query_db_read(
                test_peer(pod, "agents"),
                DbReadQueryRequest {
                    tenant: "billing".to_owned(),
                    sql: "SELECT id FROM billing".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn own(h: &DbReadHarness, minutes: u32, jti: &str) -> String {
        make_db_read_token(&h.signing_key, h.now(), CHILD, "s", "billing", minutes, jti)
    }

    // A: child owns 24h, then delegates from a 30m parent.
    #[tokio::test]
    async fn a_own_long_then_delegate_short() {
        let h = harness().await;
        req(&h, PARENT, scoped(&h, 30, "jti-rr-a-parent-000001")).await;
        req(&h, CHILD, own(&h, 1440, "jti-rr-a-child-0000001")).await;
        q(&h, CHILD).await.expect("before delegate");
        req(&h, CHILD, String::new()).await;
        q(&h, CHILD)
            .await
            .expect("own 24h grant must survive a 30m delegate_issue");
        h.stop().await;
    }

    // B: child owns 30m, then delegates from a 24h parent.
    #[tokio::test]
    async fn b_own_short_then_delegate_long() {
        let h = harness().await;
        req(&h, PARENT, scoped(&h, 1440, "jti-rr-b-parent-000001")).await;
        req(&h, CHILD, own(&h, 30, "jti-rr-b-child-0000001")).await;
        req(&h, CHILD, String::new()).await;
        q(&h, CHILD).await.expect("query after delegate");
        h.stop().await;
    }

    // C: child is delegated from a 24h parent, then gets its own 15m token.
    #[tokio::test]
    async fn c_delegate_long_then_own_short() {
        let h = harness().await;
        req(&h, PARENT, scoped(&h, 1440, "jti-rr-c-parent-000001")).await;
        req(&h, CHILD, String::new()).await;
        q(&h, CHILD).await.expect("delegated query");
        req(&h, CHILD, own(&h, 15, "jti-rr-c-child-0000001")).await;
        q(&h, CHILD).await.expect("own 15m query");
        *h.clock.lock().unwrap() += Duration::minutes(20);
        q(&h, CHILD)
            .await
            .expect("24h delegated grant must survive the 15m own grant");
        h.stop().await;
    }

    // D: child owns 24h + own 15m and is delegated from a 2h parent; owner revokes the 24h grant.
    #[tokio::test]
    async fn d_revoke_long_with_own_short_and_delegated_mid() {
        let h = harness().await;
        req(&h, PARENT, scoped(&h, 120, "jti-rr-d-parent-000001")).await;
        req(&h, CHILD, String::new()).await;
        req(&h, CHILD, own(&h, 15, "jti-rr-d-child-0000001")).await;
        let long = req(&h, CHILD, own(&h, 1440, "jti-rr-d-child-0000002")).await;
        q(&h, CHILD).await.expect("before revoke");
        h.service
            .owner_revoke(OwnerRevokeRequest {
                actor: "o".to_owned(),
                grant_id: Some(long.grant_id),
                pod: None,
                thread_id: None,
                include_descendants: false,
                reason: None,
            })
            .await
            .expect("revoke");
        q(&h, CHILD)
            .await
            .expect("surviving grants must stay usable after resync");
        h.stop().await;
    }

    // E: a live, unexpired role that another broker sharing the PostgreSQL server minted
    // must never be dropped by snapshot absence.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e_role_of_another_minter_is_kept_by_sweep() {
        let h = harness().await;
        h.backend.seed_role(
            "agro_0123456789_billing",
            "agent_ro_billing",
            "x",
            Some(h.now() + Duration::minutes(30)),
        );
        h.service.sweep_stale_db_roles().await.expect("sweep");
        assert!(
            h.backend.has_role("agro_0123456789_billing"),
            "live foreign role dropped"
        );
        h.stop().await;
    }
}

mod rereview_races {
    use super::*;
    use keywarden_broker::{DbGateTransport, OwnerRevokeRequest};
    use keywarden_db_gate::{
        DbQueryResult, DropResponse, HealthzResponse, MintResponse, SweepResponse,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    /// Real db-gate client that can pause after `mint` or before `sweep`, or fail `drop_tenant`.
    #[derive(Debug)]
    struct HookGate {
        inner: DbGateClient,
        pause_mint: AtomicBool,
        pause_before_mint: AtomicBool,
        pause_sweep: AtomicBool,
        fail_drop_tenant: AtomicBool,
        pause_drop: AtomicBool,
        fail_mint: AtomicBool,
        skip_fail_mints: AtomicUsize,
        fail_next_mints: AtomicUsize,
        reached: Notify,
        go: Notify,
    }

    impl HookGate {
        fn new(h: &DbReadHarness) -> Arc<Self> {
            Arc::new(Self {
                inner: DbGateClient::new(&h.db_gate_socket, current_uid()),
                pause_mint: AtomicBool::new(false),
                pause_before_mint: AtomicBool::new(false),
                pause_sweep: AtomicBool::new(false),
                fail_drop_tenant: AtomicBool::new(false),
                pause_drop: AtomicBool::new(false),
                fail_mint: AtomicBool::new(false),
                skip_fail_mints: AtomicUsize::new(0),
                fail_next_mints: AtomicUsize::new(0),
                reached: Notify::new(),
                go: Notify::new(),
            })
        }
        async fn pause(&self, flag: &AtomicBool) {
            if flag.swap(false, Ordering::SeqCst) {
                self.reached.notify_one();
                self.go.notified().await;
            }
        }
    }

    #[async_trait::async_trait]
    impl DbGateTransport for HookGate {
        async fn healthz(&self) -> Result<HealthzResponse, BrokerError> {
            self.inner.healthz().await
        }
        async fn mint(
            &self,
            p: &str,
            t: &str,
            e: OffsetDateTime,
        ) -> Result<MintResponse, BrokerError> {
            self.pause(&self.pause_before_mint).await;
            if self.fail_mint.swap(false, Ordering::SeqCst) {
                return Err(BrokerError::DbGateUnavailable(
                    "injected mint failure".to_owned(),
                ));
            }
            let mut skipped = false;
            loop {
                let skip = self.skip_fail_mints.load(Ordering::SeqCst);
                if skip == 0 {
                    break;
                }
                if self
                    .skip_fail_mints
                    .compare_exchange(skip, skip - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    skipped = true;
                    break;
                }
            }
            if !skipped {
                loop {
                    let remaining = self.fail_next_mints.load(Ordering::SeqCst);
                    if remaining == 0 {
                        break;
                    }
                    if self
                        .fail_next_mints
                        .compare_exchange(
                            remaining,
                            remaining - 1,
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .is_ok()
                    {
                        return Err(BrokerError::DbGateUnavailable(
                            "injected counted mint failure".to_owned(),
                        ));
                    }
                }
            }
            let r = self.inner.mint(p, t, e).await;
            self.pause(&self.pause_mint).await;
            r
        }
        async fn query(
            &self,
            p: &str,
            t: &str,
            e: OffsetDateTime,
            q: &str,
        ) -> Result<DbQueryResult, BrokerError> {
            self.inner.query(p, t, e, q).await
        }
        async fn drop_pod(&self, p: &str) -> Result<DropResponse, BrokerError> {
            self.inner.drop_pod(p).await
        }
        async fn drop_tenant(&self, p: &str, t: &str) -> Result<DropResponse, BrokerError> {
            if self.fail_drop_tenant.swap(false, Ordering::SeqCst) {
                return Err(BrokerError::DbGateUnavailable(
                    "injected drop_tenant failure".to_owned(),
                ));
            }
            self.pause(&self.pause_drop).await;
            self.inner.drop_tenant(p, t).await
        }
        async fn drop_tenant_if_valid_until(
            &self,
            p: &str,
            t: &str,
            max_valid_until: OffsetDateTime,
        ) -> Result<DropResponse, BrokerError> {
            if self.fail_drop_tenant.swap(false, Ordering::SeqCst) {
                return Err(BrokerError::DbGateUnavailable(
                    "injected drop_tenant failure".to_owned(),
                ));
            }
            self.pause(&self.pause_drop).await;
            self.inner
                .drop_tenant_if_valid_until(p, t, max_valid_until)
                .await
        }
        async fn sweep(&self, a: Option<BTreeSet<String>>) -> Result<SweepResponse, BrokerError> {
            self.pause(&self.pause_sweep).await;
            self.inner.sweep(a).await
        }
    }

    fn broker(h: &DbReadHarness, gate: Arc<HookGate>, spool: &str) -> Arc<BrokerService> {
        let mut ring = TrustedKeyRing::new();
        ring.insert(
            TrustedKey::from_bytes(
                "k1",
                "approval-service",
                h.signing_key.verifying_key().to_bytes(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut cfg = BrokerConfig::new("test-deploy", ring, NodeKeyRing::new());
        cfg.db_gate = Some(gate);
        let clock = Arc::clone(&h.clock);
        Arc::new(
            BrokerService::with_clock(
                cfg,
                Arc::clone(&h.store) as Arc<dyn Store>,
                SignerClient::new(h._dir.path().join("unused.sock"), 0),
                RevokeSpool::open(h._dir.path().join(spool)).unwrap(),
                Arc::new(move || *clock.lock().unwrap()),
            )
            .unwrap(),
        )
    }

    fn rq_for(h: &DbReadHarness, pod: &str, tenant: &str, jti: &str) -> DbReadRequest {
        DbReadRequest {
            session: "s".to_owned(),
            tenant: tenant.to_owned(),
            token: make_db_read_token(&h.signing_key, h.now(), pod, "s", tenant, 1440, jti),
            sa_token: None,
        }
    }

    fn rq(h: &DbReadHarness, pod: &str, jti: &str) -> DbReadRequest {
        rq_for(h, pod, "billing", jti)
    }

    fn sql() -> DbReadQueryRequest {
        DbReadQueryRequest {
            tenant: "billing".to_owned(),
            sql: "SELECT id FROM billing".to_owned(),
            sa_token: None,
        }
    }

    // G: same broker. A whole request completes after the sweep started, before the gate runs.
    #[tokio::test]
    async fn g_same_broker_mint_after_snapshot() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-g");
        gate.pause_sweep.store(true, Ordering::SeqCst);
        let s2 = Arc::clone(&svc);
        let sweep = tokio::spawn(async move { s2.sweep_stale_db_roles().await });
        gate.reached.notified().await;
        let peer = test_peer("pod-g", "agents");
        svc.request_db_read(peer.clone(), rq(&h, "pod-g", "jti-rr-g-0000000000001"))
            .await
            .expect("grant");
        gate.go.notify_one();
        sweep.await.unwrap().expect("sweep");
        svc.query_db_read(peer, sql())
            .await
            .expect("fresh 24h grant must survive the sweep");
        h.stop().await;
    }

    // H: two node brokers share the store and PostgreSQL. Node 2 is between mint and insert_grant.
    #[tokio::test]
    async fn h_other_node_in_flight_mint() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate2 = HookGate::new(&h);
        let node1 = broker(&h, HookGate::new(&h), "sp-h1");
        let node2 = broker(&h, Arc::clone(&gate2), "sp-h2");
        gate2.pause_mint.store(true, Ordering::SeqCst);
        let peer = test_peer("pod-h", "agents");
        let (n2, r, p) = (
            Arc::clone(&node2),
            rq(&h, "pod-h", "jti-rr-h-0000000000001"),
            peer.clone(),
        );
        let task = tokio::spawn(async move { n2.request_db_read(p, r).await });
        gate2.reached.notified().await;
        node1.sweep_stale_db_roles().await.expect("sweep");
        gate2.go.notify_one();
        task.await.unwrap().expect("grant");
        node2
            .query_db_read(peer, sql())
            .await
            .expect("fresh 24h grant must survive a sweep of another node");
        h.stop().await;
    }

    // I: positive control. The guard protects an in-flight mint of the same broker.
    #[tokio::test]
    async fn i_same_broker_in_flight_mint_control() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-i");
        gate.pause_mint.store(true, Ordering::SeqCst);
        let peer = test_peer("pod-i", "agents");
        let (s2, r, p) = (
            Arc::clone(&svc),
            rq(&h, "pod-i", "jti-rr-i-0000000000001"),
            peer.clone(),
        );
        let task = tokio::spawn(async move { s2.request_db_read(p, r).await });
        gate.reached.notified().await;
        svc.sweep_stale_db_roles().await.expect("sweep");
        gate.go.notify_one();
        task.await.unwrap().expect("grant");
        svc.query_db_read(peer, sql()).await.expect("query");
        h.stop().await;
    }

    // J: failed billing drop on revoke while analytics stays active is retried and dropped on
    // the next sweep without touching analytics.
    #[tokio::test]
    async fn j_sweep_retries_failed_tenant_drop_without_touching_active_tenant() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-j");
        let peer = test_peer("pod-j", "agents");

        let billing = svc
            .request_db_read(
                peer.clone(),
                rq_for(&h, "pod-j", "billing", "jti-rr-j-billing-00001"),
            )
            .await
            .expect("billing grant");
        let analytics = svc
            .request_db_read(
                peer.clone(),
                rq_for(&h, "pod-j", "analytics", "jti-rr-j-analytics-001"),
            )
            .await
            .expect("analytics grant");

        // Fail the inline drop_tenant during owner_revoke of billing.
        gate.fail_drop_tenant.store(true, Ordering::SeqCst);
        svc.owner_revoke(OwnerRevokeRequest {
            actor: "owner".to_owned(),
            grant_id: Some(billing.grant_id),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: Some("revoke billing".to_owned()),
        })
        .await
        .expect("owner_revoke");
        // Role is still present because the inline drop failed.
        assert!(h.backend.has_role(&billing.role));
        assert!(h.backend.has_role(&analytics.role));

        // Next sweep retries the revoked (pod, billing) role and drops it without touching analytics.
        let dropped = svc.sweep_stale_db_roles().await.expect("sweep retry");
        assert_eq!(dropped, 1);
        assert!(!h.backend.has_role(&billing.role));
        assert!(h.backend.has_role(&analytics.role));
        h.stop().await;
    }

    async fn renew_setup(h: &DbReadHarness, svc: &BrokerService, pod: &str) {
        let peer = test_peer(pod, "agents");
        let r = DbReadRequest {
            session: "s".to_owned(),
            tenant: "billing".to_owned(),
            token: make_db_read_token(
                &h.signing_key,
                h.now(),
                pod,
                "s",
                "billing",
                15,
                "jti-old-000000000000001",
            ),
            sa_token: None,
        };
        svc.request_db_read(peer, r).await.expect("old grant");
        *h.clock.lock().unwrap() += Duration::minutes(16);
    }

    // L: renewal after natural expiry; another node sweeps between mint and insert_grant.
    #[tokio::test]
    async fn l_cross_node_renewal_in_flight() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate2 = HookGate::new(&h);
        let node1 = broker(&h, HookGate::new(&h), "sp-l1");
        let node2 = broker(&h, Arc::clone(&gate2), "sp-l2");
        renew_setup(&h, &node2, "pod-l").await;
        gate2.pause_mint.store(true, Ordering::SeqCst);
        let peer = test_peer("pod-l", "agents");
        let (n2, r, p) = (
            Arc::clone(&node2),
            rq(&h, "pod-l", "jti-new-l-00000000000001"),
            peer.clone(),
        );
        let task = tokio::spawn(async move { n2.request_db_read(p, r).await });
        gate2.reached.notified().await;
        node1.sweep_stale_db_roles().await.expect("sweep");
        gate2.go.notify_one();
        task.await.unwrap().expect("grant");
        let first = node2.query_db_read(peer.clone(), sql()).await;
        node1.sweep_stale_db_roles().await.expect("sweep 2");
        node2.sweep_stale_db_roles().await.expect("sweep 3");
        let later = node2.query_db_read(peer, sql()).await;
        assert!(
            first.is_ok() && later.is_ok(),
            "first={first:?} after more sweeps={later:?}"
        );
        h.stop().await;
    }

    // P: delegate mint fails after the child is recorded on the parent; own grant must still work.
    #[tokio::test]
    async fn p_failed_delegate_mint_keeps_own_grant_usable() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-p");
        let peer = test_peer("pod-pc", "agents");
        svc.request_db_read(peer.clone(), rq(&h, "pod-pc", "jti-own-p-0000000000001"))
            .await
            .expect("own 24h");
        let own = h.store.list_active_grants(h.now()).await.unwrap().remove(0);
        let mut parent = own.clone();
        parent.id = "g-parent".to_owned();
        parent.pod = "pod-pp".to_owned();
        parent.expires_at = h.now() + Duration::hours(48);
        parent.metadata = json!({
            "tenant": "billing", "grant_scope": "thread_and_children", "thread_id": "t-root",
            "owner_thread_id": "t-root",
        });
        h.store.insert_grant(&parent).await.expect("parent");
        let mut lp = peer.clone();
        lp.lineage = Some(keywarden_broker::ThreadLineage {
            thread_id: "t-child".to_owned(),
            parent_thread_id: Some("t-root".to_owned()),
            root_thread_id: Some("t-root".to_owned()),
            ancestor_thread_ids: vec!["t-root".to_owned()],
        });
        gate.fail_mint.store(true, Ordering::SeqCst);
        let err = svc
            .request_db_read(
                lp,
                DbReadRequest {
                    session: "s".to_owned(),
                    tenant: "billing".to_owned(),
                    token: String::new(),
                    sa_token: None,
                },
            )
            .await
            .expect_err("mint fails");
        assert_eq!(err.code(), "db_gate_unavailable", "{err}");
        // Query without lineage so only recorded state matters.
        let r = svc.query_db_read(peer, sql()).await;
        assert!(r.is_ok(), "own grant after failed delegate: first={r:?}");
        h.stop().await;
    }

    // S: more than DB_SWEEP_BATCH * DB_SWEEP_MAX_PAGES ended grants hide later ids.
    #[tokio::test]
    async fn s_page_cap_starves_later_ids() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-s");
        let g = svc
            .request_db_read(
                test_peer("pod-s", "agents"),
                rq(&h, "pod-s", "jti-s-000000000000000001"),
            )
            .await
            .expect("grant");
        let mut rec = h.store.get_grant(&g.grant_id).await.unwrap().unwrap();
        rec.state = GrantState::Revoked;
        for i in 0..1000 {
            let mut e = rec.clone();
            e.id = format!("!{i:06}");
            e.pod = format!("pod-noise-{i}");
            h.store.insert_grant(&e).await.expect("noise");
        }
        h.store.update_grant(&rec).await.expect("revoke");
        let t = std::time::Instant::now();
        for _ in 0..2 {
            svc.sweep_stale_db_roles().await.expect("sweep");
        }
        assert!(
            !h.backend.has_role(&g.role),
            "first= revoked role never swept; 2 sweeps {:?}",
            t.elapsed()
        );
        h.stop().await;
    }

    // M: same broker; whole renewal completes between the sweep's checks and its conditional drop.
    // Revokes the old grant so the broker sweep reaches `drop_tenant_if_valid_until` and pauses
    // right before dropping; the conditional `VALID UNTIL` check must preserve the newer renewal.
    #[tokio::test]
    async fn m_same_broker_renewal_between_check_and_drop() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-m");
        let peer = test_peer("pod-m", "agents");
        let old = svc
            .request_db_read(peer.clone(), rq(&h, "pod-m", "jti-old-m-00000000000001"))
            .await
            .expect("old grant");
        let mut old_rec = h.store.get_grant(&old.grant_id).await.unwrap().unwrap();
        old_rec.state = GrantState::Revoked;
        h.store.update_grant(&old_rec).await.expect("revoke old");
        gate.pause_drop.store(true, Ordering::SeqCst);
        let s2 = Arc::clone(&svc);
        let sweep = tokio::spawn(async move { s2.sweep_stale_db_roles().await });
        gate.reached.notified().await;
        *h.clock.lock().unwrap() += Duration::minutes(1);
        svc.request_db_read(peer.clone(), rq(&h, "pod-m", "jti-new-m-00000000000001"))
            .await
            .expect("grant");
        gate.go.notify_one();
        sweep.await.unwrap().expect("sweep");
        let first = svc.query_db_read(peer.clone(), sql()).await;
        svc.sweep_stale_db_roles().await.expect("sweep 2");
        let later = svc.query_db_read(peer, sql()).await;
        assert!(
            first.is_ok() && later.is_ok(),
            "first={first:?} after another sweep={later:?}"
        );
        h.stop().await;
    }

    fn rqm(h: &DbReadHarness, pod: &str, m: u32, jti: &str) -> DbReadRequest {
        DbReadRequest {
            session: "s".to_owned(),
            tenant: "billing".to_owned(),
            token: make_db_read_token(&h.signing_key, h.now(), pod, "s", "billing", m, jti),
            sa_token: None,
        }
    }

    async fn mark_revoked(h: &DbReadHarness, id: &str) {
        let mut g = h.store.get_grant(id).await.unwrap().unwrap();
        g.state = GrantState::Revoked;
        h.store.update_grant(&g).await.unwrap();
    }

    async fn r3_resync(renew: bool) -> (Result<(), String>, Result<(), String>) {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r3");
        let (a, b) = (test_peer("pod-a", "agents"), test_peer("pod-b", "agents"));
        let ga = svc
            .request_db_read(a, rqm(&h, "pod-a", 60, "jti-r3-a-0000000000000001"))
            .await
            .unwrap();
        svc.request_db_read(
            b.clone(),
            rqm(&h, "pod-b", 300, "jti-r3-b-0000000000000001"),
        )
        .await
        .unwrap();
        let g6 = svc
            .request_db_read(
                b.clone(),
                rqm(&h, "pod-b", 360, "jti-r3-b-0000000000000002"),
            )
            .await
            .unwrap();
        mark_revoked(&h, &ga.grant_id).await;
        mark_revoked(&h, &g6.grant_id).await;
        gate.pause_drop.store(true, Ordering::SeqCst);
        let s2 = Arc::clone(&svc);
        let sweep = tokio::spawn(async move { s2.sweep_stale_db_roles().await });
        gate.reached.notified().await;
        if renew {
            svc.request_db_read(
                b.clone(),
                rqm(&h, "pod-b", 600, "jti-r3-b-0000000000000003"),
            )
            .await
            .unwrap();
        }
        gate.go.notify_one();
        sweep.await.unwrap().unwrap();
        let first = svc
            .query_db_read(b.clone(), sql())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        for _ in 0..3 {
            svc.sweep_stale_db_roles().await.unwrap();
        }
        let later = svc
            .query_db_read(b, sql())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        h.stop().await;
        (first, later)
    }

    #[tokio::test]
    async fn r3_stale_snapshot_resync_control() {
        let r = r3_resync(false).await;
        assert!(r.0.is_ok() && r.1.is_ok(), "{r:?}");
    }

    #[tokio::test]
    async fn r3_stale_snapshot_resync_downgrades_renewal() {
        let r = r3_resync(true).await;
        assert!(r.0.is_ok() && r.1.is_ok(), "{r:?}");
    }

    #[tokio::test]
    async fn r3_shorter_renewal_dropped() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r3s");
        let p = test_peer("pod-a", "agents");
        let g = svc
            .request_db_read(
                p.clone(),
                rqm(&h, "pod-a", 1440, "jti-r3-s-0000000000000001"),
            )
            .await
            .unwrap();
        mark_revoked(&h, &g.grant_id).await;
        gate.pause_drop.store(true, Ordering::SeqCst);
        let s2 = Arc::clone(&svc);
        let sweep = tokio::spawn(async move { s2.sweep_stale_db_roles().await });
        gate.reached.notified().await;
        svc.request_db_read(p.clone(), rqm(&h, "pod-a", 60, "jti-r3-s-0000000000000002"))
            .await
            .unwrap();
        gate.go.notify_one();
        sweep.await.unwrap().unwrap();
        let first = svc
            .query_db_read(p.clone(), sql())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        svc.sweep_stale_db_roles().await.unwrap();
        let later = svc
            .query_db_read(p, sql())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());
        h.stop().await;
        assert!(
            first.is_ok() && later.is_ok(),
            "first={first:?} later={later:?}"
        );
    }

    async fn r4_q(svc: &BrokerService, p: &PeerIdentity) -> Result<(), String> {
        svc.query_db_read(p.clone(), sql())
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// M1: Renewal is between gate mint and insert_grant while an owner revoke reconciles.
    async fn r4_inflight(own_b: bool) -> (Result<(), String>, Result<(), String>) {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4");
        let p = test_peer("pod-b", "agents");
        if own_b {
            svc.request_db_read(
                p.clone(),
                rqm(&h, "pod-b", 300, "jti-r4-b-0000000000000001"),
            )
            .await
            .unwrap();
        }
        let g6 = svc
            .request_db_read(
                p.clone(),
                rqm(&h, "pod-b", 360, "jti-r4-b-0000000000000002"),
            )
            .await
            .unwrap();
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-b-0000000000000003"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.owner_revoke(OwnerRevokeRequest {
            actor: "o".to_owned(),
            grant_id: Some(g6.grant_id),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .unwrap();
        gate.go.notify_one();
        renew.await.unwrap().unwrap();
        let first = r4_q(&svc, &p).await;
        for _ in 0..3 {
            svc.sweep_stale_db_roles().await.unwrap();
        }
        let later = r4_q(&svc, &p).await;
        h.stop().await;
        (first, later)
    }

    #[tokio::test]
    async fn m1_revoke_during_inflight_renewal_other_active() {
        let r = r4_inflight(true).await;
        assert!(r.0.is_ok() && r.1.is_ok(), "{r:?}");
    }

    #[tokio::test]
    async fn m1_revoke_during_inflight_renewal_none_active() {
        let r = r4_inflight(false).await;
        assert!(r.0.is_ok() && r.1.is_ok(), "{r:?}");
    }

    #[tokio::test]
    async fn m1_two_concurrent_renewals_10h_and_1h() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4c");
        let p = test_peer("pod-b", "agents");
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-c-0000000000000001"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.request_db_read(p.clone(), rqm(&h, "pod-b", 60, "jti-r4-c-0000000000000002"))
            .await
            .unwrap();
        gate.go.notify_one();
        renew.await.unwrap().unwrap();
        let first = r4_q(&svc, &p).await;
        for _ in 0..3 {
            svc.sweep_stale_db_roles().await.unwrap();
        }
        let later = r4_q(&svc, &p).await;
        h.stop().await;
        assert!(
            first.is_ok() && later.is_ok(),
            "first={first:?} later={later:?}"
        );
    }

    #[tokio::test]
    async fn m1_resync_transient_failure_retries_and_recovers() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4c-retry");
        let p = test_peer("pod-b", "agents");
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-retry-0000000000001"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.request_db_read(
            p.clone(),
            rqm(&h, "pod-b", 60, "jti-r4-retry-0000000000002"),
        )
        .await
        .unwrap();
        // Fail the first post-insert resync attempt; bounded retry should recover.
        gate.fail_next_mints.store(1, Ordering::SeqCst);
        gate.go.notify_one();
        let res = renew.await.unwrap();
        let q = r4_q(&svc, &p).await;
        h.stop().await;
        assert!(
            res.is_ok(),
            "expected transient resync retry to succeed: {res:?}"
        );
        assert!(
            q.is_ok(),
            "expected query after retry recovery to succeed: {q:?}"
        );
    }

    #[tokio::test]
    async fn m1_resync_persistent_failure_returns_err_and_sweep_repairs() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4c-sweep");
        let p = test_peer("pod-b", "agents");
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-sweep-0000000000001"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.request_db_read(
            p.clone(),
            rqm(&h, "pod-b", 60, "jti-r4-sweep-0000000000002"),
        )
        .await
        .unwrap();
        // Fail all 3 post-insert resync attempts so request_db_read must surface the error
        // and queue (pod-b, billing) for sweep repair.
        gate.fail_next_mints.store(3, Ordering::SeqCst);
        gate.go.notify_one();
        let res = renew.await.unwrap();
        assert!(
            res.is_err(),
            "post-insert resync failure must not be swallowed: {res:?}"
        );
        let before_sweep = r4_q(&svc, &p).await;
        assert!(
            before_sweep.is_err(),
            "role should still have 1h password before sweep repair: {before_sweep:?}"
        );
        // Sweep runs with no ended grants in store and must repair the queued active target.
        svc.sweep_stale_db_roles().await.unwrap();
        let after_sweep = r4_q(&svc, &p).await;
        h.stop().await;
        assert!(
            after_sweep.is_ok(),
            "sweep must repair queued post-write resync mismatch: {after_sweep:?}"
        );
    }

    #[tokio::test]
    async fn m1_reconcile_converges_across_overlapping_third_renewal() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4c-3way");
        let p = test_peer("pod-b", "agents");
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-3way-000000000001"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.request_db_read(p.clone(), rqm(&h, "pod-b", 60, "jti-r4-3way-000000000002"))
            .await
            .unwrap();
        // Pause again right after the corrective 10h mint in reconcile_db_role round 0,
        // then insert a 12h active grant before round 0's verification read runs.
        gate.pause_mint.store(true, Ordering::SeqCst);
        gate.go.notify_one();
        gate.reached.notified().await;
        let now = h.now();
        let exp_12h = now + Duration::minutes(720);
        h.store
            .insert_grant(&keywarden_broker::GrantRecord {
                id: "grant-12h-overlapping".to_owned(),
                kind: GrantKind::DbRead,
                pod: "pod-b".to_owned(),
                session: "sess-12h".to_owned(),
                principal: None,
                key_fingerprint: None,
                nodes: vec!["billing".to_owned()],
                first_grant_at: now,
                expires_at: exp_12h,
                state: GrantState::Active,
                approver: "thomas".to_owned(),
                issuer: "test-issuer".to_owned(),
                serials: Vec::new(),
                metadata: json!({"tenant": "billing"}),
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        gate.go.notify_one();
        let res = renew.await.unwrap();
        let q = r4_q(&svc, &p).await;
        h.stop().await;
        assert!(
            res.is_ok(),
            "reconcile_db_role should converge across overlapping 12h grant: {res:?}"
        );
        assert!(
            q.is_ok(),
            "query against 12h effective grant must succeed after convergence: {q:?}"
        );
    }

    #[tokio::test]
    async fn m1_sweep_cancellation_and_restart_recover_pending_resync() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4c-cancel");
        let p = test_peer("pod-b", "agents");
        // Seed startup sweep first so Part A specifically exercises pending_db_resyncs.
        svc.sweep_stale_db_roles().await.unwrap();

        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-cancel-0000000001"),
        );
        let renew = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        svc.request_db_read(p.clone(), rqm(&h, "pod-b", 60, "jti-r4-cancel-0000000002"))
            .await
            .unwrap();
        gate.fail_next_mints.store(3, Ordering::SeqCst);
        gate.go.notify_one();
        assert!(renew.await.unwrap().is_err());

        // Part A: abort sweep mid-await before mint executes; pending entry must not be lost.
        gate.pause_before_mint.store(true, Ordering::SeqCst);
        let s_cancel = Arc::clone(&svc);
        let sweep_task = tokio::spawn(async move { s_cancel.sweep_stale_db_roles().await });
        gate.reached.notified().await;
        sweep_task.abort();
        let _ = sweep_task.await;
        assert!(
            r4_q(&svc, &p).await.is_err(),
            "role must still be mismatched after aborted sweep"
        );
        svc.sweep_stale_db_roles().await.unwrap();
        assert!(
            r4_q(&svc, &p).await.is_ok(),
            "subsequent sweep must still repair pending entry after cancellation"
        );

        // Part B: simulate broker restart (fresh BrokerService with empty in-memory queue)
        // when a new 12h grant failed post-insert resync while PG still has the 10h password.
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s3, p3, r3) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 720, "jti-r4-cancel-0000000003"),
        );
        let renew2 = tokio::spawn(async move { s3.request_db_read(p3, r3).await });
        gate.reached.notified().await;
        svc.request_db_read(p.clone(), rqm(&h, "pod-b", 60, "jti-r4-cancel-0000000004"))
            .await
            .unwrap();
        gate.fail_next_mints.store(3, Ordering::SeqCst);
        gate.go.notify_one();
        assert!(renew2.await.unwrap().is_err());
        drop(svc);

        let restarted = broker(&h, Arc::clone(&gate), "sp-r4c-restarted");
        assert!(
            r4_q(&restarted, &p).await.is_err(),
            "role must be mismatched immediately after broker restart"
        );
        restarted.sweep_stale_db_roles().await.unwrap();
        let after_restart_sweep = r4_q(&restarted, &p).await;
        h.stop().await;
        assert!(
            after_restart_sweep.is_ok(),
            "first sweep after broker restart must repair active grant mismatch: {after_restart_sweep:?}"
        );
    }

    #[tokio::test]
    async fn m1_sweep_preserves_concurrent_same_cutoff_pending_resync() {
        let h = DbReadHarness::start(|_| {}).await;
        let gate = HookGate::new(&h);
        let svc = broker(&h, Arc::clone(&gate), "sp-r4d-gen");
        let p = test_peer("pod-b", "agents");
        // Seed startup sweep first so this test exercises pending_db_resyncs generation tracking.
        svc.sweep_stale_db_roles().await.unwrap();

        // Enqueue gen 1 with cutoff = now + 600m (10h grant active, PG left at 1h password).
        gate.pause_mint.store(true, Ordering::SeqCst);
        let (s2, p2, r2) = (
            Arc::clone(&svc),
            p.clone(),
            rqm(&h, "pod-b", 600, "jti-r4-gen-0000000000001"),
        );
        let renew1 = tokio::spawn(async move { s2.request_db_read(p2, r2).await });
        gate.reached.notified().await;
        let g_short = svc
            .request_db_read(p.clone(), rqm(&h, "pod-b", 60, "jti-r4-gen-0000000000002"))
            .await
            .unwrap();
        let pod_hash = g_short
            .role
            .strip_prefix("agro_")
            .and_then(|s| s.strip_suffix("_billing"))
            .expect("role format")
            .to_owned();
        gate.fail_next_mints.store(3, Ordering::SeqCst);
        gate.go.notify_one();
        assert!(renew1.await.unwrap().is_err());

        // Start Sweep #1 and pause it right after its corrective mint for gen 1,
        // before Sweep #1 finishes reconcile_db_role and removes the pending entry.
        gate.pause_mint.store(true, Ordering::SeqCst);
        let s_sweep = Arc::clone(&svc);
        let sweep1 = tokio::spawn(async move { s_sweep.sweep_stale_db_roles().await });
        gate.reached.notified().await;

        // While Sweep #1 is paused, a concurrent 10h renewal (same cutoff = now + 600m)
        // fails its 3 post-insert resync attempts, re-enqueuing the same key with the same
        // cutoff and bumping generation to gen 2, while a concurrent shorter mint leaves PG
        // at the 1h password.
        gate.skip_fail_mints.store(1, Ordering::SeqCst);
        gate.fail_next_mints.store(3, Ordering::SeqCst);
        let renew2 = svc
            .request_db_read(p.clone(), rqm(&h, "pod-b", 600, "jti-r4-gen-0000000000003"))
            .await;
        assert!(
            renew2.is_err(),
            "concurrent renewal post-insert resync must fail and enqueue gen 2"
        );
        gate.inner
            .mint(&pod_hash, "billing", h.now() + Duration::minutes(60))
            .await
            .expect("simulate concurrent shorter mint overwriting PG role");

        // Resume Sweep #1. It must NOT remove gen 2 even though the stored cutoff is unchanged.
        gate.go.notify_one();
        sweep1.await.unwrap().expect("sweep 1");
        assert!(
            r4_q(&svc, &p).await.is_err(),
            "PG role is still at the 1h password immediately after Sweep #1"
        );

        // Sweep #2 must still see gen 2 and repair PG back to the 10h password.
        svc.sweep_stale_db_roles().await.expect("sweep 2");
        let after_sweep2 = r4_q(&svc, &p).await;
        h.stop().await;
        assert!(
            after_sweep2.is_ok(),
            "sweep 2 must repair concurrent same-cutoff pending resync: {after_sweep2:?}"
        );
    }

    #[tokio::test]
    async fn l3_list_active_db_read_grants_for_target_filters_correctly() {
        let h = DbReadHarness::start(|_| {}).await;
        let now = h.now();

        let make_grant = |id: &str,
                          kind: GrantKind,
                          pod: &str,
                          tenant: &str,
                          state: GrantState,
                          exp_mins: i64,
                          metadata: serde_json::Value| {
            keywarden_broker::GrantRecord {
                id: id.to_owned(),
                kind,
                pod: pod.to_owned(),
                session: "s".to_owned(),
                principal: None,
                key_fingerprint: None,
                nodes: vec![tenant.to_owned()],
                first_grant_at: now,
                expires_at: now + Duration::minutes(exp_mins),
                state,
                approver: "owner".to_owned(),
                issuer: "approval-service".to_owned(),
                serials: Vec::new(),
                metadata,
                created_at: now,
                updated_at: now,
            }
        };

        h.store
            .insert_grant(&make_grant(
                "g-own",
                GrantKind::DbRead,
                "pod-target",
                "billing",
                GrantState::Active,
                60,
                json!({}),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-child-obj",
                GrantKind::DbRead,
                "pod-parent-1",
                "billing",
                GrantState::Active,
                90,
                json!({ "child_pods": [{ "pod": "pod-target" }] }),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-child-str",
                GrantKind::DbRead,
                "pod-parent-2",
                "billing",
                GrantState::Active,
                120,
                json!({ "child_pods": ["pod-target"] }),
            ))
            .await
            .unwrap();
        // Should be excluded: wrong tenant, wrong pod, wrong kind, expired, revoked.
        h.store
            .insert_grant(&make_grant(
                "g-wrong-tenant",
                GrantKind::DbRead,
                "pod-target",
                "analytics",
                GrantState::Active,
                60,
                json!({}),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-wrong-pod",
                GrantKind::DbRead,
                "pod-other",
                "billing",
                GrantState::Active,
                60,
                json!({ "child_pods": [{ "pod": "pod-someone-else" }] }),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-wrong-kind",
                GrantKind::Ssh,
                "pod-target",
                "billing",
                GrantState::Active,
                60,
                json!({}),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-expired",
                GrantKind::DbRead,
                "pod-target",
                "billing",
                GrantState::Active,
                -5,
                json!({}),
            ))
            .await
            .unwrap();
        h.store
            .insert_grant(&make_grant(
                "g-revoked",
                GrantKind::DbRead,
                "pod-target",
                "billing",
                GrantState::Revoked,
                60,
                json!({}),
            ))
            .await
            .unwrap();

        let matched = h
            .store
            .list_active_db_read_grants_for_target("pod-target", "billing", now)
            .await
            .unwrap();
        let mut ids: Vec<&str> = matched.iter().map(|g| g.id.as_str()).collect();
        ids.sort_unstable();
        assert_eq!(ids, vec!["g-child-obj", "g-child-str", "g-own"]);
        h.stop().await;
    }

    #[tokio::test]
    async fn l4_repeat_delegated_request_store_error_keeps_working_role() {
        use keywarden_broker::{
            GrantChange, GrantWrite, StaticThreadLineageResolver, ThreadLineage,
        };
        use keywarden_token::GrantScope;

        #[derive(Debug)]
        struct FailSecondUpdateStore {
            inner: Arc<InMemoryStore>,
            fail_next_update: AtomicBool,
            update_count: std::sync::atomic::AtomicUsize,
        }

        #[async_trait::async_trait]
        impl Store for FailSecondUpdateStore {
            async fn ping(&self) -> Result<(), BrokerError> {
                self.inner.ping().await
            }
            async fn spend_nonce(
                &self,
                jti: &str,
                grant_id: &str,
                at: OffsetDateTime,
            ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
                self.inner.spend_nonce(jti, grant_id, at).await
            }
            async fn spend_shadow_nonce(
                &self,
                jti: &str,
                grant_id: &str,
                at: OffsetDateTime,
            ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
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
            async fn insert_grant(
                &self,
                grant: &keywarden_broker::GrantRecord,
            ) -> Result<(), BrokerError> {
                self.inner.insert_grant(grant).await
            }
            async fn update_grant(
                &self,
                grant: &keywarden_broker::GrantRecord,
            ) -> Result<(), BrokerError> {
                self.inner.update_grant(grant).await
            }
            async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
                if change.write == GrantWrite::Update {
                    let n = self.update_count.fetch_add(1, Ordering::SeqCst);
                    // On the repeat delegated request: first update is the pre-mint active check,
                    // second update is the post-mint record_child_pod update. Fail the second one.
                    if n == 1 && self.fail_next_update.swap(false, Ordering::SeqCst) {
                        return Err(BrokerError::StoreUnavailable(
                            "injected transient update failure".to_owned(),
                        ));
                    }
                }
                self.inner.write_grant_change(change).await
            }
            async fn get_active_grant(
                &self,
                pod: &str,
                session: &str,
                kind: GrantKind,
                now: OffsetDateTime,
            ) -> Result<Option<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.get_active_grant(pod, session, kind, now).await
            }
            async fn get_grant(
                &self,
                grant_id: &str,
            ) -> Result<Option<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.get_grant(grant_id).await
            }
            async fn list_active_grants_for_pod(
                &self,
                pod: &str,
                now: OffsetDateTime,
            ) -> Result<Vec<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.list_active_grants_for_pod(pod, now).await
            }
            async fn list_active_grants(
                &self,
                now: OffsetDateTime,
            ) -> Result<Vec<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.list_active_grants(now).await
            }
            async fn list_active_scoped_grants(
                &self,
                kind: GrantKind,
                now: OffsetDateTime,
            ) -> Result<Vec<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.list_active_scoped_grants(kind, now).await
            }
            async fn list_active_db_read_grants_for_target(
                &self,
                pod: &str,
                tenant: &str,
                now: OffsetDateTime,
            ) -> Result<Vec<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner
                    .list_active_db_read_grants_for_target(pod, tenant, now)
                    .await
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
            ) -> Result<Vec<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner.mark_grants_revoked(pod, session, at).await
            }
            async fn append_grant_event(
                &self,
                event: &keywarden_broker::NewGrantEvent,
            ) -> Result<keywarden_broker::GrantEvent, BrokerError> {
                self.inner.append_grant_event(event).await
            }
            async fn list_grant_events(
                &self,
                grant_id: &str,
            ) -> Result<Vec<keywarden_broker::GrantEvent>, BrokerError> {
                self.inner.list_grant_events(grant_id).await
            }
            async fn record_revocation(
                &self,
                rev: &keywarden_broker::NewRevocation,
            ) -> Result<keywarden_broker::RevocationRecord, BrokerError> {
                self.inner.record_revocation(rev).await
            }
            async fn list_revocations_after(
                &self,
                last_id: i64,
            ) -> Result<Vec<keywarden_broker::RevocationRecord>, BrokerError> {
                self.inner.list_revocations_after(last_id).await
            }
            async fn upsert_node_attestation(
                &self,
                attest: &keywarden_broker::NodeAttestationRecord,
            ) -> Result<(), BrokerError> {
                self.inner.upsert_node_attestation(attest).await
            }
            async fn get_node_attestation(
                &self,
                node: &str,
            ) -> Result<Option<keywarden_broker::NodeAttestationRecord>, BrokerError> {
                self.inner.get_node_attestation(node).await
            }
            async fn revoke_grant(
                &self,
                grant_id: &str,
                pod: &str,
                at: OffsetDateTime,
                reason: &str,
                event: Option<&keywarden_broker::NewGrantEvent>,
                audit: Option<&keywarden_broker::NewAuditRecord>,
            ) -> Result<Option<keywarden_broker::GrantRecord>, BrokerError> {
                self.inner
                    .revoke_grant(grant_id, pod, at, reason, event, audit)
                    .await
            }
            async fn list_node_attestations(
                &self,
            ) -> Result<Vec<keywarden_broker::NodeAttestationRecord>, BrokerError> {
                self.inner.list_node_attestations().await
            }
            async fn append_audit(
                &self,
                audit: &keywarden_broker::NewAuditRecord,
            ) -> Result<keywarden_broker::AuditRecord, BrokerError> {
                self.inner.append_audit(audit).await
            }
            async fn list_audits(&self) -> Result<Vec<keywarden_broker::AuditRecord>, BrokerError> {
                self.inner.list_audits().await
            }
        }

        let parent_pod = "pod-l4-parent";
        let child_pod = "pod-l4-child";
        let lineage = Arc::new(
            StaticThreadLineageResolver::new()
                .with_pod(
                    parent_pod,
                    ThreadLineage {
                        thread_id: "t-l4-root".to_owned(),
                        parent_thread_id: None,
                        root_thread_id: Some("t-l4-root".to_owned()),
                        ancestor_thread_ids: Vec::new(),
                    },
                )
                .with_pod(
                    child_pod,
                    ThreadLineage {
                        thread_id: "t-l4-child".to_owned(),
                        parent_thread_id: Some("t-l4-root".to_owned()),
                        root_thread_id: Some("t-l4-root".to_owned()),
                        ancestor_thread_ids: vec!["t-l4-root".to_owned()],
                    },
                ),
        );

        let h = DbReadHarness::start(|_| {}).await;
        let wrapped_store = Arc::new(FailSecondUpdateStore {
            inner: Arc::clone(&h.store),
            fail_next_update: AtomicBool::new(false),
            update_count: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut issuer_keys = TrustedKeyRing::new();
        issuer_keys
            .insert(
                TrustedKey::from_bytes(
                    "k1",
                    "approval-service",
                    h.signing_key.verifying_key().to_bytes(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut cfg = BrokerConfig::new("test-deploy", issuer_keys, NodeKeyRing::new());
        cfg.db_gate = Some(Arc::new(DbGateClient::new(
            &h.db_gate_socket,
            current_uid(),
        )));
        cfg.lineage_resolver = Some(lineage);
        let clock = Arc::clone(&h.clock);
        let svc = BrokerService::with_clock(
            cfg,
            Arc::clone(&wrapped_store) as Arc<dyn Store>,
            SignerClient::new(h._dir.path().join("x.sock"), 0),
            RevokeSpool::open(h._dir.path().join("sp-l4")).unwrap(),
            Arc::new(move || *clock.lock().unwrap_or_else(|e| e.into_inner())),
        )
        .unwrap();

        let scoped_claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:test-deploy".to_owned(),
            kind: TokenKind::DbRead,
            pod: parent_pod.to_owned(),
            session: "s".to_owned(),
            nodes: None,
            minutes: 60,
            jti: "jti-l4-parent-0000000001".to_owned(),
            iat: format_utc_rfc3339(h.now()).unwrap(),
            exp: format_utc_rfc3339(h.now() + Duration::seconds(TOKEN_LIFETIME_SECONDS)).unwrap(),
            approver: "owner".to_owned(),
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
            thread_id: Some("t-l4-root".to_owned()),
            target_threads: None,
        };
        let parent_tok = sign_token(&h.signing_key, "k1", &scoped_claims).unwrap();
        svc.request_db_read(
            test_peer(parent_pod, "agents"),
            DbReadRequest {
                session: "s".to_owned(),
                tenant: "billing".to_owned(),
                token: parent_tok,
                sa_token: None,
            },
        )
        .await
        .unwrap();

        // First delegated request succeeds and records child_pod on the parent grant.
        let child_peer = test_peer(child_pod, "agents");
        svc.request_db_read(
            child_peer.clone(),
            DbReadRequest {
                session: "s".to_owned(),
                tenant: "billing".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .unwrap();
        assert!(r4_q(&svc, &child_peer).await.is_ok());

        // Repeat delegated request fails transiently on the post-mint update.
        wrapped_store.update_count.store(0, Ordering::SeqCst);
        wrapped_store.fail_next_update.store(true, Ordering::SeqCst);
        let err = svc
            .request_db_read(
                child_peer.clone(),
                DbReadRequest {
                    session: "s".to_owned(),
                    tenant: "billing".to_owned(),
                    token: String::new(),
                    sa_token: None,
                },
            )
            .await
            .expect_err("injected transient store failure");
        assert!(matches!(err, BrokerError::StoreUnavailable(_)));

        // Because child_pod was already recorded on the parent grant, rollback must NOT drop
        // the working role.
        assert!(
            r4_q(&svc, &child_peer).await.is_ok(),
            "working delegated role must remain usable after transient error on repeat request"
        );
        h.stop().await;
    }
}

mod probe {
    use super::*;
    use keywarden_broker::{ThreadLineage, ThreadLineageResolver};
    use keywarden_token::GrantScope;

    const PARENT: &str = "pod-p-parent";
    const CHILD: &str = "pod-p-child";

    /// 0 = child of t-root, 1 = unrelated thread, 2 = no lineage, 3 = resolver error.
    #[derive(Debug, Default)]
    struct Switch(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl ThreadLineageResolver for Switch {
        async fn resolve_lineage(
            &self,
            peer: &PeerIdentity,
        ) -> Result<Option<ThreadLineage>, BrokerError> {
            let l = |t: &str, a: Vec<String>| ThreadLineage {
                thread_id: t.to_owned(),
                parent_thread_id: a.first().cloned(),
                root_thread_id: Some(a.first().cloned().unwrap_or_else(|| t.to_owned())),
                ancestor_thread_ids: a,
            };
            if peer.pod_uid == PARENT {
                return Ok(Some(l("t-root", vec![])));
            }
            match self.0.load(std::sync::atomic::Ordering::SeqCst) {
                0 => Ok(Some(l("t-child", vec!["t-root".to_owned()]))),
                1 => Ok(Some(l("t-unrelated", vec![]))),
                2 => Ok(None),
                _ => Err(BrokerError::Io("kube api down".to_owned())),
            }
        }
    }

    async fn harness() -> (DbReadHarness, Arc<Switch>) {
        let sw = Arc::new(Switch::default());
        let s2 = Arc::clone(&sw);
        (
            DbReadHarness::start(|cfg| cfg.lineage_resolver = Some(s2)).await,
            sw,
        )
    }

    fn scoped(h: &DbReadHarness, minutes: u32, jti: &str) -> String {
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:test-deploy".to_owned(),
            kind: TokenKind::DbRead,
            pod: PARENT.to_owned(),
            session: "s".to_owned(),
            nodes: None,
            minutes,
            jti: jti.to_owned(),
            iat: format_utc_rfc3339(h.now()).unwrap(),
            exp: format_utc_rfc3339(h.now() + Duration::seconds(TOKEN_LIFETIME_SECONDS)).unwrap(),
            approver: "owner".to_owned(),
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
            thread_id: Some("t-root".to_owned()),
            target_threads: None,
        };
        sign_token(&h.signing_key, "k1", &claims).unwrap()
    }

    async fn req(h: &DbReadHarness, pod: &str, token: String) {
        h.service
            .request_db_read(
                test_peer(pod, "agents"),
                DbReadRequest {
                    session: "s".to_owned(),
                    tenant: "billing".to_owned(),
                    token,
                    sa_token: None,
                },
            )
            .await
            .expect("request");
    }

    async fn q(h: &DbReadHarness) -> Result<(), String> {
        h.service
            .query_db_read(
                test_peer(CHILD, "agents"),
                DbReadQueryRequest {
                    tenant: "billing".to_owned(),
                    sql: "SELECT id FROM billing".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn own(h: &DbReadHarness, m: u32, jti: &str) -> String {
        make_db_read_token(&h.signing_key, h.now(), CHILD, "s", "billing", m, jti)
    }

    // K: own 15m works; owner approves a 60m scoped parent; child never delegates.
    #[tokio::test]
    async fn k_undelegated_longer_scoped_grant_keeps_own_grant_usable() {
        let (h, _) = harness().await;
        req(&h, CHILD, own(&h, 15, "jti-pk-child-000000001")).await;
        q(&h).await.expect("own grant before parent approval");
        req(&h, PARENT, scoped(&h, 60, "jti-pk-parent-00000001")).await;
        q(&h).await.expect("own grant after parent approval");
        h.stop().await;
    }

    // N: delegated child moves to an unrelated thread; query must be denied.
    #[tokio::test]
    async fn n_delegated_query_is_denied_after_lineage_changes() {
        for mode in [1usize, 2] {
            let (h, sw) = harness().await;
            req(&h, PARENT, scoped(&h, 60, "jti-pn-parent-00000001")).await;
            req(&h, CHILD, String::new()).await;
            q(&h).await.expect("delegated query");
            sw.0.store(mode, std::sync::atomic::Ordering::SeqCst);
            let r = q(&h).await;
            assert!(
                r.is_err(),
                "mode {mode}: query allowed without authorising lineage"
            );
            h.stop().await;
        }
    }

    // O: an own unscoped grant must not depend on the lineage resolver.
    #[tokio::test]
    async fn o_own_grant_query_survives_lineage_resolver_error() {
        let (h, sw) = harness().await;
        req(&h, CHILD, own(&h, 15, "jti-po-child-000000001")).await;
        sw.0.store(3, std::sync::atomic::Ordering::SeqCst);
        q(&h).await.expect("own grant with resolver down");
        h.stop().await;
    }

    // Child recorded on two parents; the longer one stops authorising, the shorter one still does.
    #[tokio::test]
    async fn r3_two_parents_one_deauthorised() {
        let (h, sw) = harness().await;
        req(&h, PARENT, scoped(&h, 60, "jti-r3t-parent-0000001")).await;
        req(&h, CHILD, String::new()).await;
        let mut g = h.store.list_active_grants(h.now()).await.unwrap().remove(0);
        g.id = "g-second".to_owned();
        g.expires_at = h.now() + Duration::minutes(30);
        g.metadata["owner_thread_id"] = json!("t-unrelated");
        g.metadata["thread_id"] = json!("t-unrelated");
        h.store.insert_grant(&g).await.unwrap();
        q(&h).await.expect("before");
        sw.0.store(1, std::sync::atomic::Ordering::SeqCst);
        let r = q(&h).await;
        h.stop().await;
        assert!(r.is_ok(), "still authorised by second parent: {r:?}");
    }
}

mod r3_pg {
    use super::*;
    use keywarden_broker::{OwnerRevokeRequest, PostgresConfig, PostgresStore};
    use keywarden_db_gate::{PgDbBackend, PgDbConfig};

    fn test_dsn() -> Option<String> {
        std::env::var("KEYWARDEN_TEST_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
    }

    async fn admin(dsn: &str) -> tokio_postgres::Client {
        let (c, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        c
    }

    /// Real PostgreSQL store and backend. `ns` fixes the sub-microsecond part; None = system clock.
    async fn survivors(dsn: &str, tag: &str, ns: Option<i64>) -> (usize, usize, usize) {
        let a = admin(dsn).await;
        let h = DbReadHarness::start(|_| {}).await;
        let store = Arc::new(
            PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn.to_owned()))
                .await
                .unwrap(),
        );
        let backend = Arc::new(
            PgDbBackend::new(PgDbConfig::without_tls(dsn.to_owned(), "127.0.0.1:55451")).unwrap(),
        );
        let clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync> = Arc::new(move || {
            let n = OffsetDateTime::now_utc();
            match ns {
                None => n,
                Some(x) => n
                    .replace_nanosecond(n.microsecond() * 1000 + x as u32)
                    .unwrap(),
            }
        });
        let gc = Arc::clone(&clock);
        let gate = Arc::new(
            DbGateService::with_clock(
                DbGateConfig::new(BTreeSet::from(["billing".to_owned()])),
                GateKey::new(b"test-db-gate-hmac-key-32-bytes!!".to_vec()).unwrap(),
                backend,
                Arc::new(move || gc()),
            )
            .unwrap(),
        );
        let sock = h._dir.path().join("pg-gate.sock");
        let server = DbGateServer::bind(&sock, current_uid(), gate).unwrap();
        let (tx, rx) = watch::channel(false);
        let t = tokio::spawn(async move { server.serve(rx).await.unwrap() });
        let mut ring = TrustedKeyRing::new();
        ring.insert(
            TrustedKey::from_bytes(
                "k1",
                "approval-service",
                h.signing_key.verifying_key().to_bytes(),
            )
            .unwrap(),
        )
        .unwrap();
        let mut cfg = BrokerConfig::new("test-deploy", ring, NodeKeyRing::new());
        cfg.db_gate = Some(Arc::new(DbGateClient::new(&sock, current_uid())));
        let bc = Arc::clone(&clock);
        let svc = BrokerService::with_clock(
            cfg,
            store as Arc<dyn Store>,
            SignerClient::new(h._dir.path().join("x.sock"), 0),
            RevokeSpool::open(h._dir.path().join("sp-pg")).unwrap(),
            Arc::new(move || bc()),
        )
        .unwrap();
        let run = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let mut roles = Vec::new();
        for i in 0..100 {
            let pod = format!("pod-{tag}-{run}-{i}");
            let tok = make_db_read_token(
                &h.signing_key,
                clock(),
                &pod,
                "s",
                "billing",
                43_200,
                &format!("jti-{tag}-{run}-{i:04}"),
            );
            let g = svc
                .request_db_read(
                    test_peer(&pod, "agents"),
                    DbReadRequest {
                        session: "s".to_owned(),
                        tenant: "billing".to_owned(),
                        token: tok,
                        sa_token: None,
                    },
                )
                .await
                .unwrap();
            svc.owner_revoke(OwnerRevokeRequest {
                actor: "o".to_owned(),
                grant_id: Some(g.grant_id),
                pod: None,
                thread_id: None,
                include_descendants: false,
                reason: None,
            })
            .await
            .unwrap();
            roles.push(g.role);
        }
        let q = "SELECT count(*) FROM pg_roles WHERE rolname = ANY($1)";
        let after_revoke: i64 = a.query_one(q, &[&roles]).await.unwrap().get(0);
        for _ in 0..3 {
            svc.sweep_stale_db_roles().await.unwrap();
        }
        let after_sweep: i64 = a.query_one(q, &[&roles]).await.unwrap().get(0);
        let _ = tx.send(true);
        let _ = t.await;
        h.stop().await;
        (roles.len(), after_revoke as usize, after_sweep as usize)
    }

    #[tokio::test]
    async fn r3_pg_revoke_drops_role() {
        let Some(dsn) = test_dsn() else {
            return;
        };
        admin(&dsn)
            .await
            .batch_execute(
                "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='agent_ro_billing') THEN CREATE ROLE agent_ro_billing NOLOGIN; END IF; END $$",
            )
            .await
            .unwrap();
        let lo = survivors(&dsn, "lo", Some(400)).await;
        let hi = survivors(&dsn, "hi", Some(600)).await;
        let sys = survivors(&dsn, "sys", None).await;
        assert_eq!((lo.2, hi.2, sys.2), (0, 0, 0));
    }

    // Verifies the per-role advisory lock prevents a concurrent renewal from being dropped.
    #[tokio::test]
    async fn r3_pg_do_block_race() {
        let Some(dsn) = test_dsn() else {
            return;
        };
        let (a, b) = (admin(&dsn).await, admin(&dsn).await);
        let role = "agro_0123456789_billing";
        b.batch_execute(&format!(
            "DROP ROLE IF EXISTS {role}; CREATE ROLE {role} LOGIN VALID UNTIL '2030-01-01T00:00:00Z'"
        ))
        .await
        .unwrap();
        let backend = Arc::new(
            PgDbBackend::new(PgDbConfig::without_tls(dsn.clone(), "127.0.0.1:55451")).unwrap(),
        );
        let backend_drop = Arc::clone(&backend);
        let d = tokio::spawn(async move {
            // Simulate a renewal holding the same per-role transaction lock.
            let mut client = a;
            let tx = client.transaction().await.unwrap();
            let digest = {
                use ssh_key::sha2::{Digest, Sha256};
                Sha256::digest(role.as_bytes())
            };
            let lock_key = i64::from_be_bytes([
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]);
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key])
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            tx.batch_execute(&format!(
                "ALTER ROLE {role} VALID UNTIL '2031-01-01T00:00:00Z'"
            ))
            .await
            .unwrap();
            tx.commit().await.unwrap();
            drop(backend_drop);
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let cutoff = OffsetDateTime::from_unix_timestamp(1_893_456_000).unwrap(); // 2030-01-01Z
        let dropped = backend
            .drop_role_if_valid_until(role, cutoff)
            .await
            .unwrap();
        d.await.unwrap();
        assert!(!dropped, "renewed role must not be dropped");
        let left: i64 = b
            .query_one("SELECT count(*) FROM pg_roles WHERE rolname = $1", &[&role])
            .await
            .unwrap()
            .get(0);
        b.batch_execute(&format!("DROP ROLE IF EXISTS {role}"))
            .await
            .unwrap();
        assert_eq!(left, 1);
    }
}
