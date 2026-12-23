use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use ed25519_dalek::SigningKey;
use keywarden_broker::store::contract::{
    run_concurrent_resign_revoke_check, run_revoke_grant_check, run_store_contract_suite,
};
use keywarden_broker::{
    retry_on_unavailable, AgentRequest, AgentResponse, AgentServer, AgentServerConfig,
    BrokerConfig, BrokerError, BrokerService, InMemoryStore, MetricsHttpServer, NodeRequest,
    NodeResponse, NodeServer, OwnerRevokeRequest, PostgresConfig, PostgresStore, RevokeRequest,
    RevokeSpool, ServiceAccountClaims, ServiceAccountVerifier, ShadowCompareRequest, SignerClient,
    SshAccessRequest, StaticPeerIdentityResolver, Store, MAX_REVOCATION_PAGE_BYTES,
    MAX_REVOCATION_PAGE_ROWS, MAX_REVOKE_GRANT_ID_CHARS, MAX_REVOKE_NODES,
    MAX_REVOKE_NODE_NAME_CHARS, MAX_REVOKE_REASON_CHARS, MAX_REVOKE_SESSION_CHARS,
};
use keywarden_signer::{
    sign_attestation, CaSigner, NodeAttestation, NodeKeyRing, ServerConfig, SignerConfig,
    SignerServer, SignerService,
};
use keywarden_token::{
    format_utc_rfc3339, sign_token, SpendOutcome, TokenClaims, TokenKind, TrustedKey,
    TrustedKeyRing, SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::watch;

#[path = "fixtures/t3_ssh.rs"]
mod t3_ssh;

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn make_user_ed25519_pubkey() -> String {
    let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ed25519");
    key.public_key().to_openssh().expect("openssh pubkey")
}

#[allow(clippy::too_many_arguments)]
fn make_token(
    issuer_sk: &SigningKey,
    kid: &str,
    iss: &str,
    deployment_id: &str,
    kind: TokenKind,
    pod: &str,
    session: &str,
    nodes: Vec<String>,
    minutes: u32,
    jti: &str,
    now: OffsetDateTime,
) -> String {
    let claims = TokenClaims {
        request_id: None,
        iss: iss.to_owned(),
        aud: format!("keywarden:{deployment_id}"),
        kind,
        pod: pod.to_owned(),
        session: session.to_owned(),
        nodes: Some(nodes),
        minutes,
        jti: jti.to_owned(),
        iat: format_utc_rfc3339(now).expect("fmt iat"),
        exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("fmt exp"),
        approver: "owner-test".to_owned(),
        version: SUPPORTED_VERSION,
        key: None,
        tenant: None,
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
    sign_token(issuer_sk, kid, &claims).expect("sign approval token")
}

async fn agent_rpc(sock: &std::path::Path, req: &AgentRequest) -> AgentResponse {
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

async fn node_rpc(sock: &std::path::Path, req: &NodeRequest) -> NodeResponse {
    let mut stream = UnixStream::connect(sock).await.expect("connect node sock");
    let mut bytes = serde_json::to_vec(req).expect("encode node req");
    bytes.push(b'\n');
    stream.write_all(&bytes).await.expect("write node req");
    stream.flush().await.expect("flush node req");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read node resp");
    serde_json::from_str(line.trim()).expect("decode node resp")
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect http");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write http");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read http");
    let (head, body) = raw.split_once("\r\n\r\n").expect("http response framing");
    let status_line = head.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("parse status code");
    (code, body.to_owned())
}

struct TestSignerHarness {
    _dir: TempDir,
    socket_path: std::path::PathBuf,
    ca_fingerprint: String,
    issuer_sk: SigningKey,
    issuer_keys: TrustedKeyRing,
    node_keys_sk: BTreeMap<String, SigningKey>,
    node_keys: NodeKeyRing,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestSignerHarness {
    fn start(deployment_id: &str, nodes: &[&str]) -> Self {
        Self::with_clock(deployment_id, nodes, Arc::new(OffsetDateTime::now_utc))
    }

    fn with_clock(
        deployment_id: &str,
        nodes: &[&str],
        clock: Arc<dyn Fn() -> OffsetDateTime + Send + Sync>,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let state_dir = dir.path().join("signer-state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        let socket_path = dir.path().join("signer.sock");

        let issuer_sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut issuer_keys = TrustedKeyRing::new();
        issuer_keys
            .insert(
                TrustedKey::from_bytes(
                    "issuer-1",
                    "approval-service",
                    issuer_sk.verifying_key().to_bytes(),
                )
                .expect("trusted key"),
            )
            .expect("insert issuer key");

        let mut node_keys_sk = BTreeMap::new();
        let mut node_keys = NodeKeyRing::new();
        for (i, &node) in nodes.iter().enumerate() {
            let sk = SigningKey::from_bytes(&[(i as u8) + 21; 32]);
            node_keys
                .insert_bytes(node, sk.verifying_key().to_bytes())
                .expect("insert node key");
            node_keys_sk.insert(node.to_owned(), sk);
        }

        let ca_private =
            PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ca");
        let ca_key_path = dir.path().join("ca_ed25519");
        std::fs::write(
            &ca_key_path,
            ca_private
                .to_openssh(ssh_key::LineEnding::LF)
                .expect("ca pem")
                .as_bytes(),
        )
        .expect("write ca key");
        let ca = CaSigner::from_file(&ca_key_path, false).expect("load ca");
        let ca_fingerprint = ca.fingerprint().to_owned();

        let mut cfg = SignerConfig::new(
            deployment_id,
            state_dir,
            issuer_keys.clone(),
            node_keys.clone(),
        );
        cfg.strict_perms = false;
        let service = Arc::new(SignerService::with_clock(cfg, ca, clock).expect("signer service"));
        let server = SignerServer::bind(
            ServerConfig {
                socket_path: socket_path.clone(),
                allowed_broker_uid: current_uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            service,
        )
        .expect("bind signer");
        let shutdown = server.shutdown_handle();
        let handle = std::thread::spawn(move || {
            let _ = server.serve();
        });

        Self {
            _dir: dir,
            socket_path,
            ca_fingerprint,
            issuer_sk,
            issuer_keys,
            node_keys_sk,
            node_keys,
            shutdown,
            handle: Some(handle),
        }
    }

    fn sign_node_attestation(&self, node: &str, now: OffsetDateTime) -> String {
        let sk = self.node_keys_sk.get(node).expect("node sk");
        let att = NodeAttestation {
            node: node.to_owned(),
            ca_fingerprint: self.ca_fingerprint.clone(),
            timestamp: format_utc_rfc3339(now).expect("fmt ts"),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
        };
        sign_attestation(sk, &att).expect("sign attestation")
    }
}

impl Drop for TestSignerHarness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[tokio::test]
async fn in_memory_store_passes_contract_suite_and_transient_retry() {
    let store = Arc::new(InMemoryStore::new());
    let store_for_reopen = Arc::clone(&store);
    run_store_contract_suite(
        Arc::clone(&store),
        move || {
            let snap = store_for_reopen.snapshot();
            async move { Arc::new(InMemoryStore::from_snapshot(snap)) }
        },
        "mem",
    )
    .await;

    // Transient failover retry semantics: fail twice, succeed on third attempt.
    store.fail_next(2);
    retry_on_unavailable(4, StdDuration::from_millis(5), || store.ping())
        .await
        .expect("retry succeeds after transient failures");

    // Exhausted retry budget returns StoreUnavailable.
    store.fail_next(5);
    let err = retry_on_unavailable(2, StdDuration::from_millis(2), || store.ping())
        .await
        .expect_err("retry budget exhausted");
    assert!(err.is_retryable());
    assert_eq!(err.code(), "store_unavailable");
}

#[tokio::test]
async fn postgres_store_contract_suite_when_env_configured() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        // CI must never skip this suite silently.
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    eprintln!("postgres contract suite: running against a live database");
    let pg = Arc::new(
        PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn.clone()))
            .await
            .expect("connect and migrate postgres"),
    );
    let dsn_reopen = dsn.clone();
    let prefix = format!("pg-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    run_store_contract_suite(
        pg,
        move || {
            let d = dsn_reopen.clone();
            async move {
                Arc::new(PostgresStore::new(PostgresConfig::without_tls(d)).expect("reopen pg"))
            }
        },
        &prefix,
    )
    .await;

    // Two separate handles (two connections): the row lock really makes one re-sign wait.
    let second = Arc::new(
        PostgresStore::new(PostgresConfig::without_tls(dsn.clone())).expect("second pg handle"),
    );
    let first =
        Arc::new(PostgresStore::new(PostgresConfig::without_tls(dsn)).expect("first pg handle"));
    for via_change in [false, true] {
        run_concurrent_resign_revoke_check(
            Arc::clone(&first),
            Arc::clone(&second),
            &format!("{prefix}-rs"),
            via_change,
        )
        .await;
    }
    run_revoke_grant_check(first, second, &format!("{prefix}-rg")).await;
}

#[tokio::test]
async fn in_memory_store_revoke_grant_tombstones_every_serial() {
    let store = Arc::new(InMemoryStore::new());
    run_revoke_grant_check(Arc::clone(&store), store, "mem-rg").await;
}

#[tokio::test]
async fn in_memory_store_keeps_every_resigned_serial_for_revoke() {
    let store = Arc::new(InMemoryStore::new());
    for via_change in [false, true] {
        run_concurrent_resign_revoke_check(
            Arc::clone(&store),
            Arc::clone(&store),
            "mem-rs",
            via_change,
        )
        .await;
    }
}

#[tokio::test]
async fn end_to_end_broker_signer_lifecycle_offline_revoke_and_metrics() {
    let deployment_id = "test-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a", "node-b"]);
    let work = TempDir::new().expect("work tempdir");
    let sock_dir = work.path().join("s");
    let node_sock = work.path().join("n.sock");
    let spool_dir = work.path().join("sp");

    let store = Arc::new(InMemoryStore::new());
    let spool = RevokeSpool::open(&spool_dir).expect("open spool");
    let signer_client = SignerClient::new(&signer.socket_path, current_uid());
    let cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let service = Arc::new(
        BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            signer_client,
            spool,
        )
        .expect("broker service"),
    );

    let ready = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let agent_cfg = AgentServerConfig::new(&sock_dir, "p1");
    let agent_server = AgentServer::bind(
        &agent_cfg,
        Arc::clone(&service),
        StaticPeerIdentityResolver::new("agent-pod-uid-1").into_arc(),
        Arc::clone(&ready),
    )
    .expect("bind agent server");
    let stable_sock = agent_server.stable_link_path().to_path_buf();

    let node_server = NodeServer::bind(&node_sock, current_uid(), Arc::clone(&service))
        .expect("bind node server");
    let http_server = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&service),
        Arc::clone(&ready),
    )
    .await
    .expect("bind http");
    let http_addr = http_server.local_addr();

    // Before warm readiness, /readyz must return 503.
    let agent_task = tokio::spawn(agent_server.publish_and_serve_for_test(shutdown_rx.clone()));
    let node_task = tokio::spawn(node_server.serve(shutdown_rx.clone()));
    let http_task = tokio::spawn(http_server.serve(shutdown_rx.clone()));

    // Wait for stable symlink to be published.
    for _ in 0..50 {
        if stable_sock.exists() && ready.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    assert!(stable_sock.exists(), "keywarden.sock symlink published");

    let (code, body) = http_get(http_addr, "/readyz").await;
    assert_eq!(code, 200, "/readyz body: {body}");
    let (code, _) = http_get(http_addr, "/healthz").await;
    assert_eq!(code, 200);

    let now = OffsetDateTime::now_utc();

    // 1. Node submits signed attestations for node-a and node-b.
    for node in ["node-a", "node-b"] {
        let att_token = signer.sign_node_attestation(node, now);
        let resp = node_rpc(
            &node_sock,
            &NodeRequest::SubmitAttestation { token: att_token },
        )
        .await;
        match resp {
            NodeResponse::SubmitAttestation {
                ok: true,
                attestation,
            } => {
                assert_eq!(attestation.node, node);
            }
            other => panic!("unexpected submit_attestation response: {other:?}"),
        }
    }

    // 1b. The node binary sends the field `attestation`, not `token`.
    {
        let att_token = signer.sign_node_attestation("node-a", now);
        let raw = serde_json::json!({"op": "submit_attestation", "attestation": att_token});
        let mut stream = UnixStream::connect(&node_sock)
            .await
            .expect("connect node sock");
        let mut bytes = serde_json::to_vec(&raw).expect("encode");
        bytes.push(b'\n');
        stream.write_all(&bytes).await.expect("write");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read");
        match serde_json::from_str::<NodeResponse>(line.trim()).expect("decode") {
            NodeResponse::SubmitAttestation {
                ok: true,
                attestation,
            } => {
                assert_eq!(attestation.node, "node-a");
            }
            other => panic!("unexpected node-format response: {other:?}"),
        }
    }

    // 2. Agent calls status.
    match agent_rpc(&stable_sock, &AgentRequest::Status { sa_token: None }).await {
        AgentResponse::Status { ok: true, status } => {
            assert_eq!(status.pod_uid, "agent-pod-uid-1");
            assert_eq!(status.ca_fingerprint, signer.ca_fingerprint);
            assert_eq!(status.attested_nodes.len(), 2);
            assert!(status.attested_nodes.iter().all(|n| n.fresh));
        }
        other => panic!("unexpected status response: {other:?}"),
    }

    let user_pubkey = make_user_ed25519_pubkey();

    // 3. First sign (ssh token for node-a, 20 minutes).
    let tok_ssh = make_token(
        &signer.issuer_sk,
        "issuer-1",
        "approval-service",
        deployment_id,
        TokenKind::Ssh,
        "agent-pod-uid-1",
        "sess-1",
        vec!["node-a".to_owned()],
        20,
        "jti-first-sign-0123456789abcdef",
        now,
    );
    let first_grant = match agent_rpc(
        &stable_sock,
        &AgentRequest::RequestSsh(Box::new(SshAccessRequest {
            request_id: None,
            session: "sess-1".to_owned(),
            user: pod_principal(),
            thread: "thread-1".to_owned(),
            principal: pod_principal(),
            public_key: user_pubkey.clone(),
            nodes: vec!["node-a".to_owned()],
            minutes: Some(20),
            token: Some(tok_ssh),
            sa_token: None,
        })),
    )
    .await
    {
        AgentResponse::RequestSsh { ok: true, ssh } => {
            assert!(ssh
                .sign
                .certificate
                .contains("ssh-ed25519-cert-v01@openssh.com"));
            assert_eq!(ssh.sign.approved_nodes, vec!["node-a"]);
            ssh
        }
        other => panic!("unexpected first sign response: {other:?}"),
    };

    // 4. Amend sign (ssh-amend adding node-b).
    let tok_amend = make_token(
        &signer.issuer_sk,
        "issuer-1",
        "approval-service",
        deployment_id,
        TokenKind::SshAmend,
        "agent-pod-uid-1",
        "sess-1",
        vec!["node-b".to_owned()],
        0,
        "jti-amend-sign-0123456789abcdef",
        now,
    );
    match agent_rpc(
        &stable_sock,
        &AgentRequest::RequestSsh(Box::new(SshAccessRequest {
            request_id: None,
            session: "sess-1".to_owned(),
            user: pod_principal(),
            thread: "thread-1".to_owned(),
            principal: pod_principal(),
            public_key: user_pubkey.clone(),
            nodes: vec!["node-a".to_owned(), "node-b".to_owned()],
            minutes: Some(0),
            token: Some(tok_amend),
            sa_token: None,
        })),
    )
    .await
    {
        AgentResponse::RequestSsh { ok: true, ssh } => {
            assert_eq!(ssh.grant_id, first_grant.grant_id);
            assert_eq!(ssh.sign.approved_nodes, vec!["node-a", "node-b"]);
        }
        other => panic!("unexpected amend sign response: {other:?}"),
    }

    // 5. Extend sign (ssh-extend for node-a + node-b, +15 minutes).
    let tok_extend = make_token(
        &signer.issuer_sk,
        "issuer-1",
        "approval-service",
        deployment_id,
        TokenKind::SshExtend,
        "agent-pod-uid-1",
        "sess-1",
        vec!["node-a".to_owned(), "node-b".to_owned()],
        15,
        "jti-extend-sign-0123456789abcde",
        now,
    );
    match agent_rpc(
        &stable_sock,
        &AgentRequest::RequestSsh(Box::new(SshAccessRequest {
            request_id: None,
            session: "sess-1".to_owned(),
            user: pod_principal(),
            thread: "thread-1".to_owned(),
            principal: pod_principal(),
            public_key: user_pubkey.clone(),
            nodes: vec!["node-a".to_owned(), "node-b".to_owned()],
            minutes: Some(15),
            token: Some(tok_extend),
            sa_token: None,
        })),
    )
    .await
    {
        AgentResponse::RequestSsh { ok: true, ssh } => {
            assert!(ssh.sign.valid_before > first_grant.sign.valid_before);
        }
        other => panic!("unexpected extend sign response: {other:?}"),
    }

    // 6. Re-sign without a new approval token (subset node-b inside approved window).
    match agent_rpc(
        &stable_sock,
        &AgentRequest::RequestSsh(Box::new(SshAccessRequest {
            request_id: None,
            session: "sess-1".to_owned(),
            user: pod_principal(),
            thread: "thread-1".to_owned(),
            principal: pod_principal(),
            public_key: user_pubkey.clone(),
            nodes: vec!["node-b".to_owned()],
            minutes: None,
            token: None,
            sa_token: None,
        })),
    )
    .await
    {
        AgentResponse::RequestSsh { ok: true, ssh } => {
            assert_eq!(ssh.grant_id, first_grant.grant_id);
        }
        other => panic!("unexpected re-sign response: {other:?}"),
    }

    // 7. Simulate PostgreSQL DOWN -> revoke MUST succeed locally and spool tombstone.
    store.set_offline(true);
    let mut rx = service.subscribe_revocations();
    let rev_resp = match agent_rpc(
        &stable_sock,
        &AgentRequest::Revoke(RevokeRequest {
            session: Some("sess-1".to_owned()),
            grant_id: Some(first_grant.grant_id.clone()),
            serial: Some(first_grant.sign.serial),
            nodes: vec!["node-a".to_owned(), "node-b".to_owned()],
            reason: Some("emergency revoke while DB down".to_owned()),
            sa_token: None,
        }),
    )
    .await
    {
        AgentResponse::Revoke { ok: true, revoke } => revoke,
        other => panic!("revoke must succeed while store is offline: {other:?}"),
    };
    assert!(!rev_resp.flushed);
    assert_eq!(rev_resp.spool_depth, 1);

    // Local subscriber received immediate notification.
    let notified = rx.try_recv().expect("local revoke listener notified");
    assert_eq!(notified.tombstone_id, rev_resp.tombstone_id);

    // Node socket sees spooled revocation even while store is offline, with incomplete=true (F-11).
    match node_rpc(
        &node_sock,
        &NodeRequest::ListRevocations {
            after_id: 0,
            node: Some("node-a".to_owned()),
            limit: None,
            max_bytes: None,
            spool_cursor: None,
        },
    )
    .await
    {
        NodeResponse::ListRevocations {
            ok: true,
            revocations,
            incomplete,
            ..
        } => {
            assert!(
                incomplete,
                "list_revocations must report incomplete=true when store is offline"
            );
            assert!(revocations
                .iter()
                .any(|r| r.tombstone_id.as_deref() == Some(&rev_resp.tombstone_id)));
            assert!(
                revocations.iter().all(|r| r.reason.is_empty()),
                "node revocation feed must omit free-text reasons"
            );
        }
        other => panic!("unexpected offline list_revocations: {other:?}"),
    }

    // 8. Bring store back online and flush spool -> tombstones land in store.
    store.set_offline(false);
    let (flushed, remaining) = service.flush_spool().await.expect("flush spool");
    assert_eq!(flushed, 1);
    assert_eq!(remaining, 0);

    match node_rpc(
        &node_sock,
        &NodeRequest::ListRevocations {
            after_id: 0,
            node: Some("node-a".to_owned()),
            limit: None,
            max_bytes: None,
            spool_cursor: None,
        },
    )
    .await
    {
        NodeResponse::ListRevocations {
            ok: true,
            revocations,
            has_more,
            next_cursor,
            next_spool_cursor,
            incomplete,
        } => {
            assert!(!incomplete);
            assert!(!has_more);
            assert!(next_cursor > 0);
            assert!(next_spool_cursor.is_none());
            // The flush revokes the whole grant row, so it also tombstones the other
            // serials stored on the row (the extend sign and the re-sign).
            assert!(revocations.len() > 1, "{revocations:?}");
            assert!(revocations.iter().all(|r| r.id > 0));
            assert!(revocations.iter().all(|r| r.reason.is_empty()));
            let primary = revocations
                .iter()
                .find(|r| r.tombstone_id.as_deref() == Some(rev_resp.tombstone_id.as_str()))
                .expect("requested tombstone present");
            assert_eq!(primary.serial, Some(first_grant.sign.serial));
            let serials: BTreeSet<_> = revocations.iter().filter_map(|r| r.serial).collect();
            assert_eq!(serials.len(), revocations.len(), "one tombstone per serial");
        }
        other => panic!("unexpected flushed list_revocations: {other:?}"),
    }

    // 9. Verify Prometheus /metrics output includes broker and scraped signer metrics.
    let (code, metrics) = http_get(http_addr, "/metrics").await;
    assert_eq!(code, 200);
    for expected in [
        "keywarden_request_duration_seconds",
        "keywarden_approval_tokens_total",
        "keywarden_grants_total",
        "keywarden_grants_active",
        "keywarden_revokes_total",
        "keywarden_revoke_spool_depth 0",
        "keywarden_node_attestation_age_seconds",
        "keywarden_tombstone_lag_seconds",
        "keywarden_store_errors_total",
        "keywarden_signer_calls_total",
        "keywarden_shadow_mismatch_total",
        "keywarden_process_resident_memory_bytes",
        "keywarden_signer_certs_signed_total 4",
    ] {
        assert!(
            metrics.contains(expected),
            "missing metric '{expected}' in:\n{metrics}"
        );
    }

    // 10. Graceful shutdown fails readiness immediately and drains servers cleanly.
    ready.store(false, Ordering::Release);
    let (code, _) = http_get(http_addr, "/readyz").await;
    assert_eq!(code, 503);

    let _ = shutdown_tx.send(true);
    agent_task.await.expect("agent join").expect("agent clean");
    node_task.await.expect("node join").expect("node clean");
    http_task.await.expect("http join").expect("http clean");
}

#[tokio::test]
async fn atomic_symlink_rollout_has_zero_connect_errors() {
    let deployment_id = "rollout-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("rollout tempdir");
    let sock_dir = work.path().join("s");
    let spool_a = RevokeSpool::open(work.path().join("sa")).expect("spool a");
    let spool_b = RevokeSpool::open(work.path().join("sb")).expect("spool b");

    let store = Arc::new(InMemoryStore::new());
    let cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let svc_old = Arc::new(
        BrokerService::new(
            cfg.clone(),
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&signer.socket_path, current_uid()),
            spool_a,
        )
        .expect("svc old"),
    );
    let svc_new = Arc::new(
        BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&signer.socket_path, current_uid()),
            spool_b,
        )
        .expect("svc new"),
    );

    let (old_tx, old_rx) = watch::channel(false);
    let (new_tx, new_rx) = watch::channel(false);

    let old_server = AgentServer::bind(
        &AgentServerConfig::new(&sock_dir, "pod-old"),
        svc_old,
        StaticPeerIdentityResolver::new("caller-pod").into_arc(),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("bind old");
    let stable_link = old_server.stable_link_path().to_path_buf();
    old_server
        .publish_after_warm_readiness()
        .await
        .expect("publish old");
    let old_task = tokio::spawn(old_server.serve(old_rx));

    // Client loop hammering keywarden.sock while we swap symlink from pod-old to pod-new.
    let client_sock = stable_link.clone();
    let client_task = tokio::spawn(async move {
        for i in 0..60 {
            let resp = agent_rpc(&client_sock, &AgentRequest::Healthz).await;
            match resp {
                AgentResponse::Healthz { ok: true, .. } => {}
                other => panic!("unexpected healthz at iter {i}: {other:?}"),
            }
            tokio::time::sleep(StdDuration::from_millis(2)).await;
        }
    });

    tokio::time::sleep(StdDuration::from_millis(20)).await;

    // Start pod-new, warm-check and atomically rename keywarden.sock -> pod-new.
    let new_server = AgentServer::bind(
        &AgentServerConfig::new(&sock_dir, "pod-new"),
        svc_new,
        StaticPeerIdentityResolver::new("caller-pod").into_arc(),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("bind new");
    new_server
        .publish_after_warm_readiness()
        .await
        .expect("publish new");
    let new_task = tokio::spawn(new_server.serve(new_rx));

    // As in production, the old pod gets shutdown only after the new socket answers.
    match agent_rpc(&stable_link, &AgentRequest::Healthz).await {
        AgentResponse::Healthz { ok: true, .. } => {}
        other => panic!("new socket not ready: {other:?}"),
    }

    // Drain old pod while client loop keeps running.
    let _ = old_tx.send(true);
    old_task.await.expect("old join").expect("old clean");

    client_task.await.expect("client loop zero errors");

    let _ = new_tx.send(true);
    new_task.await.expect("new join").expect("new clean");
}

/// A client that connected through the old socket just before the rollout swap waits in
/// the kernel accept queue. Shutdown of the old server must still answer it.
#[tokio::test]
async fn shutdown_answers_connections_already_queued_in_accept_backlog() {
    let deployment_id = "backlog-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("backlog tempdir");
    let sock_dir = work.path().join("s");
    let store = Arc::new(InMemoryStore::new());
    let cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let svc = Arc::new(
        BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&signer.socket_path, current_uid()),
            RevokeSpool::open(work.path().join("sp")).expect("spool"),
        )
        .expect("svc"),
    );

    for round in 0..20 {
        let server = AgentServer::bind(
            &AgentServerConfig::new(&sock_dir, format!("pod-{round}")),
            Arc::clone(&svc),
            StaticPeerIdentityResolver::new("caller-pod").into_arc(),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("bind");
        let sock = server.pod_socket_path().to_path_buf();
        // The server does not accept yet: these connections wait in the backlog.
        let mut clients = Vec::new();
        for _ in 0..3 {
            clients.push(UnixStream::connect(&sock).await.expect("connect queued"));
        }
        let (tx, rx) = watch::channel(false);
        let _ = tx.send(true);
        let task = tokio::spawn(server.serve(rx));
        for (i, mut stream) in clients.into_iter().enumerate() {
            let mut bytes = serde_json::to_vec(&AgentRequest::Healthz).expect("encode");
            bytes.push(b'\n');
            stream.write_all(&bytes).await.expect("write queued");
            let mut line = String::new();
            BufReader::new(stream)
                .read_line(&mut line)
                .await
                .unwrap_or_else(|e| panic!("round {round} client {i} reset: {e}"));
            match serde_json::from_str(line.trim()).expect("decode") {
                AgentResponse::Healthz { ok: true, .. } => {}
                other => panic!("round {round} client {i}: {other:?}"),
            }
        }
        task.await.expect("join").expect("clean");
    }
}

/// Starts a service and a bound agent server (not yet serving) for the shutdown tests.
fn shutdown_fixture(tag: &str, work: &TempDir, signer: &TestSignerHarness) -> AgentServer {
    let store = Arc::new(InMemoryStore::new());
    let cfg = BrokerConfig::new(tag, signer.issuer_keys.clone(), signer.node_keys.clone());
    let svc = Arc::new(
        BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&signer.socket_path, current_uid()),
            RevokeSpool::open(work.path().join("sp")).expect("spool"),
        )
        .expect("svc"),
    );
    AgentServer::bind(
        &AgentServerConfig::new(work.path().join("s"), format!("pod-{tag}")),
        svc,
        StaticPeerIdentityResolver::new("caller-pod").into_arc(),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("bind")
}

async fn healthz_ok(stream: UnixStream) -> std::io::Result<bool> {
    let mut stream = stream;
    let mut bytes = serde_json::to_vec(&AgentRequest::Healthz).expect("encode");
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).await?;
    Ok(matches!(
        serde_json::from_str(line.trim()),
        Ok(AgentResponse::Healthz { ok: true, .. })
    ))
}

/// A client that connects every 50 ms must not keep the server in its accept window.
#[tokio::test]
async fn shutdown_accept_window_has_a_hard_cap() {
    let signer = TestSignerHarness::start("cap-deploy", &["node-a"]);
    let work = TempDir::new().expect("cap tempdir");
    let server = shutdown_fixture("cap", &work, &signer);
    let sock = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let res = server.serve(rx).await;
        (res, tokio::time::Instant::now())
    });
    // The client runs for 6 s. It would hold the server for 6 s without a cap.
    let client = tokio::spawn(async move {
        let end = tokio::time::Instant::now() + StdDuration::from_secs(6);
        while tokio::time::Instant::now() < end {
            match UnixStream::connect(&sock).await {
                Ok(s) => drop(s),
                Err(_) => break,
            }
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
    });
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    let start = tokio::time::Instant::now();
    let _ = tx.send(true);
    let (res, done) = task.await.expect("join");
    res.expect("serve clean");
    let waited = done - start;
    assert!(
        waited >= StdDuration::from_millis(1800) && waited <= StdDuration::from_millis(3000),
        "server stopped accepting after {waited:?}, expected near the 2 s cap"
    );
    client.abort();
}

/// A task stall longer than the quiet period must not reset connections that are queued.
#[tokio::test(flavor = "current_thread")]
async fn shutdown_after_a_stall_still_answers_queued_connections() {
    let signer = TestSignerHarness::start("stall-deploy", &["node-a"]);
    for round in 0..10 {
        let work = TempDir::new().expect("stall tempdir");
        let server = shutdown_fixture("stall", &work, &signer);
        let sock = server.pod_socket_path().to_path_buf();
        let (tx, rx) = watch::channel(false);
        let _ = tx.send(true);
        let task = tokio::spawn(server.serve(rx));
        // Let serve see shutdown and arm its quiet timer with an empty backlog.
        tokio::task::yield_now().await;
        let mut clients = Vec::new();
        for _ in 0..3 {
            let s = std::os::unix::net::UnixStream::connect(&sock).expect("connect queued");
            s.set_nonblocking(true).expect("nonblocking");
            clients.push(UnixStream::from_std(s).expect("from_std"));
        }
        // Block the only runtime thread for longer than the quiet period.
        std::thread::sleep(StdDuration::from_millis(200));
        for (i, c) in clients.into_iter().enumerate() {
            let ok = healthz_ok(c)
                .await
                .unwrap_or_else(|e| panic!("round {round} client {i} reset: {e}"));
            assert!(ok, "round {round} client {i}: bad reply");
        }
        task.await.expect("join").expect("clean");
    }
}

/// An accept error in the shutdown window must drain, not return `Err`. The test lowers
/// `RLIMIT_NOFILE`, so it runs in a child process and leaves the other tests alone.
#[tokio::test(flavor = "current_thread")]
async fn accept_error_in_shutdown_window_drains_without_error() {
    const CHILD_ENV: &str = "KEYWARDEN_TEST_EMFILE_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args([
                "--exact",
                "accept_error_in_shutdown_window_drains_without_error",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run child");
        assert!(
            out.status.success(),
            "child failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let signer = TestSignerHarness::start("emfile-deploy", &["node-a"]);
    let work = TempDir::new().expect("emfile tempdir");
    let server = shutdown_fixture("emfile", &work, &signer);
    let sock = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let _ = tx.send(true);
    let task = tokio::spawn(server.serve(rx));
    // Let serve see shutdown and arm its quiet timer with an empty backlog.
    tokio::task::yield_now().await;
    let client = std::os::unix::net::UnixStream::connect(&sock).expect("connect");
    let old = getrlimit(Resource::Nofile);
    let max_fd = std::fs::read_dir("/proc/self/fd")
        .expect("fd dir")
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .expect("max fd");
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(max_fd + 1),
            maximum: old.maximum,
        },
    )
    .expect("setrlimit");
    let mut fillers = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        fillers.push(f);
    }
    let res = tokio::time::timeout(StdDuration::from_secs(5), task).await;
    drop(fillers);
    drop(client);
    setrlimit(Resource::Nofile, old).expect("restore rlimit");
    res.expect("serve hung")
        .expect("join")
        .expect("accept error in the shutdown window must not fail serve");
}

#[tokio::test]
async fn shadow_compare_detects_mismatches_without_signing_or_spending_real_nonce() {
    let deployment_id = "shadow-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("shadow tempdir");
    let store = Arc::new(InMemoryStore::new());
    let spool = RevokeSpool::open(work.path().join("spool")).expect("spool");
    let cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let service = Arc::new(
        BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&signer.socket_path, current_uid()),
            spool,
        )
        .expect("broker service"),
    );

    let now = OffsetDateTime::now_utc();
    let jti = "jti-shadow-only-0123456789abcdef";
    let tok = make_token(
        &signer.issuer_sk,
        "issuer-1",
        "approval-service",
        deployment_id,
        TokenKind::Ssh,
        "real-pod-uid",
        "sess-shadow",
        vec!["node-a".to_owned()],
        30,
        jti,
        now,
    );

    let peer = keywarden_broker::PeerIdentity {
        pid: 1234,
        uid: 1000,
        gid: 1000,
        pod_uid: "real-pod-uid".to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    };

    let resp = service
        .shadow_compare(
            peer,
            ShadowCompareRequest {
                observed_pod: "wrong-pod-uid".to_owned(),
                observed_nodes: vec!["node-unattested".to_owned()],
                observed_minutes: 90, // exceeds default 60 min limit
                observed_first_grant_epoch: Some((now - Duration::minutes(220)).unix_timestamp()),
                observed_allowed: true,
                observed_revoke_ok: Some(false),
                token: Some(tok),
                sa_token: None,
            },
        )
        .await
        .expect("shadow_compare succeeds");

    assert!(!resp.matched);
    assert!(resp.shadow_token_spent);
    for field in [
        "pod",
        "limits",
        "extension_cap",
        "attestation",
        "nodes",
        "revoke",
    ] {
        assert!(
            resp.mismatches.iter().any(|m| m == field),
            "expected mismatch '{field}', got {:?}",
            resp.mismatches
        );
        assert_eq!(service.metrics().shadow_mismatch_count(field), 1);
    }

    // Verify no cert was signed by the signer.
    let metrics = service.render_metrics().await;
    assert!(metrics.contains("keywarden_signer_certs_signed_total 0"));

    // Verify the real approval_spent table was NOT touched (jti can still be spent for real).
    assert_eq!(
        store
            .spend_nonce(jti, "real-grant-after-shadow", now)
            .await
            .expect("real spend"),
        SpendOutcome::Spent
    );
}

#[derive(Debug)]
struct MockSaVerifier {
    expected_pod_uid: String,
}

impl ServiceAccountVerifier for MockSaVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        if token != "valid-sa-jwt" {
            return Err(BrokerError::UnauthorizedPeer("bad sa jwt".to_owned()));
        }
        Ok(ServiceAccountClaims {
            pod_uid: self.expected_pod_uid.clone(),
            namespace: "agents".to_owned(),
            pod_name: Some("agent-0".to_owned()),
        })
    }
}

#[tokio::test]
async fn secondary_sa_token_verifier_rejects_mismatched_pod() {
    let deployment_id = "sa-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("sa tempdir");
    let store = Arc::new(InMemoryStore::new());
    let spool = RevokeSpool::open(work.path().join("spool")).expect("spool");
    let mut cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    cfg.sa_verifier = Some(Arc::new(MockSaVerifier {
        expected_pod_uid: "sa-pod-uid".to_owned(),
    }));
    let service = BrokerService::new(
        cfg,
        store,
        SignerClient::new(&signer.socket_path, current_uid()),
        spool,
    )
    .expect("broker service");

    let peer = keywarden_broker::PeerIdentity {
        pid: 1234,
        uid: 1000,
        gid: 1000,
        pod_uid: "cgroup-pod-uid".to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    };

    let err = service
        .status(peer, Some("valid-sa-jwt"))
        .await
        .expect_err("mismatched SA pod UID must fail");
    assert_eq!(err.code(), "unauthorized_peer");
}

trait AgentServerTestExt {
    fn publish_and_serve_for_test(
        self,
        shutdown: watch::Receiver<bool>,
    ) -> impl std::future::Future<Output = Result<(), BrokerError>> + Send;
}

impl AgentServerTestExt for AgentServer {
    async fn publish_and_serve_for_test(
        self,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), BrokerError> {
        self.publish_after_warm_readiness().await?;
        self.serve(shutdown).await
    }
}

// ---------------------------------------------------------------------------
// PR 7 review regression tests
// ---------------------------------------------------------------------------

use keywarden_broker::store::{AuditRecord, GrantChange, GrantEvent, GrantWrite};
use keywarden_broker::{
    parse_pod_uid_from_cgroup, GrantKind, GrantRecord, GrantState, NewAuditRecord, NewGrantEvent,
    NewRevocation, NodeAttestationRecord, PeerIdentity, PostgresTlsMode, RevocationRecord,
    SshAccessResponse,
};

fn peer_for(pod: &str) -> PeerIdentity {
    PeerIdentity {
        pid: 4242,
        uid: current_uid(),
        gid: 0,
        pod_uid: pod.to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    }
}

/// Store wrapper that can hang the calls used by `revoke` to simulate a
/// black-holed PostgreSQL connection.
#[derive(Debug, Default)]
struct HangingStore {
    inner: InMemoryStore,
    hang: AtomicBool,
    /// Revoke the pod's grants just before the next non-revoke `update_grant` or
    /// `write_grant_change`, to simulate a revoke between the read and the write.
    revoke_before_write: AtomicBool,
    /// Fail revoke writes with `StoreUnavailable` while reads still work, so a revoke waits
    /// in the spool and the store still shows the grant as active.
    block_revoke_writes: AtomicBool,
    /// Fail revoke writes with a non-quarantinable operational `BrokerError::Store` (e.g.
    /// SQLSTATE 53100 disk full) so H1 tests can verify items stay spooled rather than dropped.
    fail_revoke_writes_disk_full: AtomicBool,
    /// Fail revocation feed reads with `StoreUnavailable` so tests can verify degraded
    /// `incomplete: true` feed signalling (F-11).
    fail_reads: AtomicBool,
    /// Fail `list_active_grants` with `StoreUnavailable` while `get_grant` succeeds, so H6
    /// tests can reproduce partial store failure in `owner_revoke`.
    fail_list_active_grants: AtomicBool,
}

impl HangingStore {
    fn check_revoke_writes(&self) -> Result<(), BrokerError> {
        if self.fail_revoke_writes_disk_full.load(Ordering::Acquire) {
            return Err(BrokerError::Store(
                "database error: ERROR: could not extend file (SQLSTATE 53100): No space left on device"
                    .to_owned(),
            ));
        }
        if self.block_revoke_writes.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "revoke writes blocked by test".to_owned(),
            ));
        }
        Ok(())
    }

    async fn race_revoke(&self, grant: &GrantRecord) {
        if grant.state == GrantState::Active
            && self.revoke_before_write.swap(false, Ordering::AcqRel)
        {
            self.inner
                .mark_grants_revoked(&grant.pod, None, OffsetDateTime::now_utc())
                .await
                .expect("racing revoke");
        }
    }

    async fn gate(&self) {
        if self.hang.load(Ordering::Acquire) {
            tokio::time::sleep(StdDuration::from_secs(3600)).await;
        }
    }
}

#[async_trait::async_trait]
impl Store for HangingStore {
    async fn ping(&self) -> Result<(), BrokerError> {
        self.gate().await;
        self.inner.ping().await
    }
    async fn spend_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.gate().await;
        self.inner.spend_nonce(jti, grant_id, at).await
    }
    async fn spend_shadow_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.gate().await;
        self.inner.spend_shadow_nonce(jti, grant_id, at).await
    }
    async fn cancel_nonce(
        &self,
        jti: &str,
        reason: &str,
        at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        self.gate().await;
        self.inner.cancel_nonce(jti, reason, at).await
    }
    async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.gate().await;
        self.inner.insert_grant(grant).await
    }
    async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.gate().await;
        self.race_revoke(grant).await;
        self.inner.update_grant(grant).await
    }
    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        self.gate().await;
        if matches!(change.write, GrantWrite::Update | GrantWrite::AppendResign) {
            self.race_revoke(&change.grant).await;
        }
        self.inner.write_grant_change(change).await
    }
    async fn get_active_grant(
        &self,
        pod: &str,
        session: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        self.gate().await;
        self.inner.get_active_grant(pod, session, kind, now).await
    }
    async fn get_grant(&self, grant_id: &str) -> Result<Option<GrantRecord>, BrokerError> {
        self.gate().await;
        self.inner.get_grant(grant_id).await
    }
    async fn list_active_grants_for_pod(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.gate().await;
        self.inner.list_active_grants_for_pod(pod, now).await
    }
    async fn list_active_grants(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.gate().await;
        if self.fail_list_active_grants.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "list_active_grants failed by test".to_owned(),
            ));
        }
        self.inner.list_active_grants(now).await
    }
    async fn list_active_scoped_grants(
        &self,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.gate().await;
        self.inner.list_active_scoped_grants(kind, now).await
    }
    async fn count_active_grants_by_kind(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
        self.gate().await;
        self.inner.count_active_grants_by_kind(now).await
    }
    async fn mark_grants_revoked(
        &self,
        pod: &str,
        session: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner.mark_grants_revoked(pod, session, at).await
    }
    async fn mark_grants_revoked_by_ids(
        &self,
        grant_ids: &[String],
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner.mark_grants_revoked_by_ids(grant_ids, at).await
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
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner
            .revoke_grant(grant_id, pod, at, reason, event, audit)
            .await
    }
    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError> {
        self.gate().await;
        self.inner.append_grant_event(event).await
    }
    async fn list_grant_events(&self, grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError> {
        self.gate().await;
        self.inner.list_grant_events(grant_id).await
    }
    async fn record_revocation(
        &self,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner.record_revocation(revocation).await
    }
    async fn list_revocations_after(
        &self,
        last_id: i64,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.gate().await;
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "revocation reads blocked by test".to_owned(),
            ));
        }
        self.inner.list_revocations_after(last_id).await
    }
    async fn list_revocations_after_limited(
        &self,
        last_id: i64,
        limit: usize,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.gate().await;
        if self.fail_reads.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "revocation reads blocked by test".to_owned(),
            ));
        }
        self.inner
            .list_revocations_after_limited(last_id, limit)
            .await
    }
    async fn prune_revocations_before(&self, cutoff: OffsetDateTime) -> Result<u64, BrokerError> {
        self.gate().await;
        self.inner.prune_revocations_before(cutoff).await
    }
    async fn apply_revocation(
        &self,
        pod: &str,
        session: Option<&str>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner.apply_revocation(pod, session, revocation).await
    }
    async fn apply_revocation_for_grants(
        &self,
        pod: &str,
        session: Option<&str>,
        grant_ids: Option<&[String]>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.gate().await;
        self.check_revoke_writes()?;
        self.inner
            .apply_revocation_for_grants(pod, session, grant_ids, revocation)
            .await
    }
    async fn upsert_node_attestation(
        &self,
        attestation: &NodeAttestationRecord,
    ) -> Result<(), BrokerError> {
        self.gate().await;
        self.inner.upsert_node_attestation(attestation).await
    }
    async fn get_node_attestation(
        &self,
        node: &str,
    ) -> Result<Option<NodeAttestationRecord>, BrokerError> {
        self.gate().await;
        self.inner.get_node_attestation(node).await
    }
    async fn list_node_attestations(&self) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        self.gate().await;
        self.inner.list_node_attestations().await
    }
    async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError> {
        self.gate().await;
        self.inner.append_audit(audit).await
    }
    async fn list_audits(&self) -> Result<Vec<AuditRecord>, BrokerError> {
        self.gate().await;
        self.inner.list_audits().await
    }
}

struct Fixture {
    signer: TestSignerHarness,
    store: Arc<HangingStore>,
    service: Arc<BrokerService>,
    deployment_id: &'static str,
    /// One user key for every grant of the fixture, so re-sign and extend match the grant.
    user_key: String,
    _work: TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_nodes(&["node-a"]).await
    }

    async fn with_nodes(nodes: &[&str]) -> Self {
        let deployment_id = "pr7-deploy";
        let signer = TestSignerHarness::start(deployment_id, nodes);
        let work = TempDir::new().expect("work tempdir");
        let store = Arc::new(HangingStore {
            inner: InMemoryStore::new(),
            hang: AtomicBool::new(false),
            revoke_before_write: AtomicBool::new(false),
            block_revoke_writes: AtomicBool::new(false),
            fail_revoke_writes_disk_full: AtomicBool::new(false),
            fail_reads: AtomicBool::new(false),
            fail_list_active_grants: AtomicBool::new(false),
        });
        let spool = RevokeSpool::open(work.path().join("sp")).expect("open spool");
        let cfg = BrokerConfig::new(
            deployment_id,
            signer.issuer_keys.clone(),
            signer.node_keys.clone(),
        );
        let service = Arc::new(
            BrokerService::new(
                cfg,
                Arc::clone(&store) as Arc<dyn Store>,
                SignerClient::new(&signer.socket_path, current_uid()),
                spool,
            )
            .expect("broker service"),
        );
        for node in nodes {
            let att = signer.sign_node_attestation(node, OffsetDateTime::now_utc());
            service.submit_attestation(&att).await.expect("attest");
        }
        Self {
            signer,
            store,
            service,
            deployment_id,
            user_key: make_user_ed25519_pubkey(),
            _work: work,
        }
    }

    async fn issue(&self, pod: &str, session: &str, jti: &str) -> SshAccessResponse {
        let now = OffsetDateTime::now_utc();
        let token = make_token(
            &self.signer.issuer_sk,
            "issuer-1",
            "approval-service",
            self.deployment_id,
            TokenKind::Ssh,
            pod,
            session,
            vec!["node-a".to_owned()],
            20,
            jti,
            now,
        );
        self.service
            .request_ssh(
                peer_for(pod),
                SshAccessRequest {
                    request_id: None,
                    session: session.to_owned(),
                    user: keywarden_token::derive_principal(pod),
                    thread: "thread".to_owned(),
                    principal: keywarden_token::derive_principal(pod),
                    public_key: self.user_key.clone(),
                    nodes: vec!["node-a".to_owned()],
                    minutes: Some(20),
                    token: Some(token),
                    sa_token: None,
                },
            )
            .await
            .expect("issue ssh grant")
    }
}

fn revoke_req(session: Option<&str>, grant_id: Option<&str>, serial: Option<u64>) -> RevokeRequest {
    RevokeRequest {
        session: session.map(str::to_owned),
        grant_id: grant_id.map(str::to_owned),
        serial,
        nodes: vec!["node-a".to_owned()],
        reason: None,
        sa_token: None,
    }
}

#[tokio::test]
async fn revoke_cannot_target_another_pods_serial_or_grant() {
    let fx = Fixture::new().await;
    let pod_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let pod_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let pod_c = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    let grant_a = fx
        .issue(pod_a, "sess-a", "jti-pod-a-0123456789abcdef")
        .await;
    let grant_b = fx
        .issue(pod_b, "sess-b", "jti-pod-b-0123456789abcdef")
        .await;

    // Pod A owns a grant: naming pod B's grant or serial is rejected outright.
    for req in [
        revoke_req(None, Some(&grant_b.grant_id), None),
        revoke_req(None, None, Some(grant_b.sign.serial)),
        revoke_req(None, Some(&grant_b.grant_id), Some(grant_b.sign.serial)),
    ] {
        let err = fx
            .service
            .revoke(peer_for(pod_a), req)
            .await
            .expect_err("cross-pod revoke must fail");
        assert_eq!(err.code(), "invalid_request");
    }

    // Pod C owns nothing: naming pod B's grant or serial must fail explicitly and
    // must NOT write any silent pod-wide tombstone (F-01).
    let err = fx
        .service
        .revoke(
            peer_for(pod_c),
            revoke_req(None, Some(&grant_b.grant_id), Some(grant_b.sign.serial)),
        )
        .await
        .expect_err("unowned cross-pod revoke must fail");
    assert_eq!(err.code(), "invalid_request");

    let revocations = fx
        .service
        .list_revocations(0, None)
        .await
        .expect("list revocations");
    assert!(
        revocations.is_empty(),
        "rejected revoke must not emit any tombstone: {revocations:?}"
    );

    // Pod B is still active and can revoke its own verified serial.
    let status = fx
        .service
        .status(peer_for(pod_b), None)
        .await
        .expect("status b");
    assert_eq!(status.active_grants.len(), 1);
    fx.service
        .revoke(
            peer_for(pod_b),
            revoke_req(None, Some(&grant_b.grant_id), Some(grant_b.sign.serial)),
        )
        .await
        .expect("own revoke");
    let revocations = fx.service.list_revocations(0, None).await.expect("list");
    assert!(revocations
        .iter()
        .any(|r| r.pod == pod_b && r.serial == Some(grant_b.sign.serial)));
    assert!(!revocations
        .iter()
        .any(|r| r.pod == pod_a || r.serial == Some(grant_a.sign.serial)));
}

/// Asserts that a racing revoke made `outcome` fail with `grant_conflict` and left the grant
/// revoked, with no active grant for the pod.
async fn assert_stale_update_rejected(
    fx: &Fixture,
    pod: &str,
    outcome: Result<SshAccessResponse, BrokerError>,
) {
    let err = outcome.expect_err("stale update must fail");
    assert_eq!(err.code(), "grant_conflict", "unexpected error: {err}");
    assert!(!err.is_retryable());
    let active = fx
        .store
        .list_active_grants_for_pod(pod, OffsetDateTime::now_utc())
        .await
        .expect("list active");
    assert!(active.is_empty(), "revoked grant must stay revoked");
}

async fn stale_ssh_update(
    fx: &Fixture,
    pod: &str,
    kind: Option<TokenKind>,
    nodes: usize,
    jti: &str,
) {
    let node_list = ["node-a".to_owned(), "node-b".to_owned()];
    let nodes_req: Vec<String> = node_list.iter().take(nodes).cloned().collect();
    let token = kind.map(|k| {
        make_token(
            &fx.signer.issuer_sk,
            "issuer-1",
            "approval-service",
            fx.deployment_id,
            k,
            pod,
            "sess-stale",
            if k == TokenKind::SshAmend {
                vec!["node-b".to_owned()]
            } else {
                nodes_req.clone()
            },
            if k == TokenKind::SshExtend { 15 } else { 0 },
            jti,
            OffsetDateTime::now_utc(),
        )
    });
    fx.store.revoke_before_write.store(true, Ordering::Release);
    let outcome = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: "sess-stale".to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "thread".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: nodes_req,
                minutes: Some(match kind {
                    Some(TokenKind::SshExtend) => 15,
                    Some(_) => 0,
                    None => 20,
                }),
                token,
                sa_token: None,
            },
        )
        .await;
    assert_stale_update_rejected(fx, pod, outcome).await;
}

#[tokio::test]
async fn stale_extend_after_revoke_fails_and_grant_stays_revoked() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-stale", "jti-stale-issue-0123456789abc")
        .await;
    stale_ssh_update(
        &fx,
        pod,
        Some(TokenKind::SshExtend),
        1,
        "jti-stale-extend-0123456789ab",
    )
    .await;
}

#[tokio::test]
async fn stale_resign_after_revoke_fails_and_grant_stays_revoked() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-stale", "jti-stale-issue-0123456789abc")
        .await;
    stale_ssh_update(&fx, pod, None, 1, "unused").await;
}

#[tokio::test]
async fn stale_amend_after_revoke_fails_and_grant_stays_revoked() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-stale", "jti-stale-issue-0123456789abc")
        .await;
    stale_ssh_update(
        &fx,
        pod,
        Some(TokenKind::SshAmend),
        2,
        "jti-stale-amend-0123456789abc",
    )
    .await;
}

#[tokio::test]
async fn revoke_still_lands_on_revoked_grant_and_in_memory_store_rejects_stale_writes() {
    let store = InMemoryStore::new();
    let now = OffsetDateTime::now_utc();
    let mut grant = GrantRecord {
        id: "race-grant".to_owned(),
        kind: GrantKind::Ssh,
        pod: "race-pod".to_owned(),
        session: "race-sess".to_owned(),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: None,
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(30),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![1],
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    };
    store.insert_grant(&grant).await.expect("insert");
    let stale = grant.clone();
    store
        .mark_grants_revoked(&grant.pod, None, now)
        .await
        .expect("revoke");
    // Stale non-revoke write: typed conflict, state unchanged.
    let err = store.update_grant(&stale).await.expect_err("stale update");
    assert_eq!(err.code(), "grant_conflict");
    let change = GrantChange {
        write: GrantWrite::Update,
        grant: stale.clone(),
        event: None,
        audit: None,
    };
    let err = store
        .write_grant_change(&change)
        .await
        .expect_err("stale change");
    assert_eq!(err.code(), "grant_conflict");
    assert!(store
        .list_active_grants_for_pod(&grant.pod, now)
        .await
        .expect("list")
        .is_empty());
    // A revoke write always lands.
    grant.state = GrantState::Revoked;
    store
        .update_grant(&grant)
        .await
        .expect("revoke write lands");
}

#[test]
fn verify_full_rejects_sslmode_disable() {
    let cfg = PostgresConfig::verify_full(
        "postgres://u:p@db.example.org:5432/keywarden?sslmode=disable",
        "/nonexistent/ca.pem",
    );
    assert!(matches!(cfg.tls, PostgresTlsMode::VerifyFull { .. }));
    let err = PostgresStore::new(cfg).expect_err("sslmode=disable must be rejected");
    assert_eq!(err.code(), "config_error");
    assert!(err.to_string().contains("sslmode=disable"), "{err}");
}

#[test]
fn cgroup_parser_rejects_spoofed_paths() {
    let uid_us = "12345678_90ab_cdef_1234_567890abcdef";
    let uid_hy = "12345678-90ab-cdef-1234-567890abcdef";

    // Valid shapes.
    assert_eq!(
        parse_pod_uid_from_cgroup(&format!(
            "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{uid_us}.slice/cri-containerd-x.scope\n"
        ))
        .as_deref(),
        Some(uid_hy)
    );
    assert_eq!(
        parse_pod_uid_from_cgroup(&format!("0::/kubepods/besteffort/pod{uid_hy}/ctr\n")).as_deref(),
        Some(uid_hy)
    );

    let spoofs = [
        // Not under kubepods: a user can create these cgroup names.
        format!("0::/user.slice/user-1000.slice/kubepods-pod{uid_us}.slice/x.scope\n"),
        format!("0::/user.slice/kubepods/pod{uid_hy}/x\n"),
        format!("0::/system.slice/kubepods-burstable-pod{uid_us}.slice\n"),
        // Mixed separators.
        "0::/kubepods.slice/kubepods-pod12345678_90ab-cdef_1234_567890abcdef.slice/x\n".to_owned(),
        format!("0::/kubepods.slice/kubepods-pod{uid_hy}.slice/x\n"),
        format!("0::/kubepods/pod{uid_us}/x\n"),
        // cgroup v1 lines are ignored.
        format!("4:memory:/kubepods/burstable/pod{uid_hy}/ctr\n"),
        format!("1:name=systemd:/kubepods.slice/kubepods-pod{uid_us}.slice/x\n"),
        // Pod UID in an unexpected, deeper position.
        format!("0::/kubepods.slice/evil.slice/kubepods-pod{uid_us}.slice\n"),
        format!("0::/kubepods/evil/pod{uid_hy}\n"),
    ];
    for spoof in &spoofs {
        assert_eq!(
            parse_pod_uid_from_cgroup(spoof),
            None,
            "spoof accepted: {spoof}"
        );
    }

    // A v1 line before the genuine v2 line must not hide or replace it.
    let mixed = format!("4:memory:/user.slice\n0::/kubepods/burstable/pod{uid_hy}/ctr\n");
    assert_eq!(parse_pod_uid_from_cgroup(&mixed).as_deref(), Some(uid_hy));
}

async fn raw_http(addr: SocketAddr, request: Vec<u8>) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect http");
    // The server may reset the connection while we are still sending.
    let _ = stream.write_all(&request).await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(StdDuration::from_secs(5), stream.read_to_end(&mut raw)).await;
    String::from_utf8_lossy(&raw).into_owned()
}

#[tokio::test]
async fn http_server_rejects_oversized_and_excessive_headers() {
    let fx = Fixture::new().await;
    let ready = Arc::new(AtomicBool::new(true));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let http = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&fx.service),
        ready,
    )
    .await
    .expect("bind http");
    let addr = http.local_addr();
    let task = tokio::spawn(http.serve(shutdown_rx));

    // Single header line above 16 KiB.
    let mut big = b"GET /healthz HTTP/1.1\r\nX-Big: ".to_vec();
    big.extend(std::iter::repeat_n(b'a', 20 * 1024));
    big.extend_from_slice(b"\r\n\r\n");
    let resp = raw_http(addr, big).await;
    assert!(!resp.contains("200 OK"), "oversized header served: {resp}");

    // Oversized request line.
    let mut long_line = b"GET /".to_vec();
    long_line.extend(std::iter::repeat_n(b'a', 20 * 1024));
    long_line.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    let resp = raw_http(addr, long_line).await;
    assert!(!resp.contains("200 OK"), "oversized line served: {resp}");

    // More than 64 headers.
    let mut many = b"GET /healthz HTTP/1.1\r\n".to_vec();
    for i in 0..100 {
        many.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    let resp = raw_http(addr, many).await;
    assert!(!resp.contains("200 OK"), "too many headers served: {resp}");
    assert!(resp.contains("431"), "expected 431, got: {resp}");

    // A normal request still works afterwards.
    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 200);

    let _ = shutdown_tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn grants_active_gauge_resets_to_zero_after_revoke() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-d", "jti-gauge-0123456789abcdef").await;

    let metrics = fx.service.render_metrics().await;
    assert!(
        metrics.contains("keywarden_grants_active{kind=\"ssh\"} 1"),
        "{metrics}"
    );

    let resp = fx
        .service
        .revoke(peer_for(pod), revoke_req(Some("sess-d"), None, None))
        .await
        .expect("revoke");
    assert!(resp.flushed);

    let metrics = fx.service.render_metrics().await;
    assert!(
        metrics.contains("keywarden_grants_active{kind=\"ssh\"} 0"),
        "gauge must reset to zero:\n{metrics}"
    );
}

#[tokio::test]
async fn revoke_is_fast_when_store_hangs() {
    let fx = Fixture::new().await;
    let pod = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
    let grant = fx.issue(pod, "sess-e", "jti-hang-0123456789abcdef").await;

    fx.store.hang.store(true, Ordering::Release);
    let t0 = std::time::Instant::now();
    let resp = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, None, None))
        .await
        .expect("revoke must succeed while store hangs");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < StdDuration::from_secs(1),
        "revoke took {elapsed:?} against a hanging store"
    );
    assert!(!resp.flushed);
    assert!(resp.spool_depth >= 1);

    // The spooled tombstone carries the locally verified serial.
    fx.store.hang.store(false, Ordering::Release);
    let records = fx.service.list_revocations(0, None).await.expect("list");
    assert!(records
        .iter()
        .any(|r| r.pod == pod && r.serial == Some(grant.sign.serial)));
}

fn resign_req(pod: &str, session: &str, key: &str) -> SshAccessRequest {
    SshAccessRequest {
        request_id: None,
        session: session.to_owned(),
        user: keywarden_token::derive_principal(pod),
        thread: "thread".to_owned(),
        principal: keywarden_token::derive_principal(pod),
        public_key: key.to_owned(),
        nodes: vec!["node-a".to_owned()],
        minutes: Some(20),
        token: None,
        sa_token: None,
    }
}

#[tokio::test]
async fn resign_is_refused_while_a_revoke_waits_in_the_spool() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-spool", "jti-spool-0123456789abcdef")
        .await;
    fx.store.block_revoke_writes.store(true, Ordering::Release);
    let resp = fx
        .service
        .revoke(peer_for(pod), revoke_req(Some("sess-spool"), None, None))
        .await
        .expect("revoke is spooled");
    assert!(!resp.flushed);
    assert_eq!(resp.spool_depth, 1);

    // The store still shows the grant as active, but the spooled revoke must stop a new serial.
    let err = fx
        .service
        .request_ssh(peer_for(pod), resign_req(pod, "sess-spool", &fx.user_key))
        .await
        .expect_err("re-sign must fail while the revoke waits");
    assert_eq!(err.code(), "grant_error", "{err}");
    // Another session of the same pod is not affected by a session-scoped revoke.
    let other = fx
        .service
        .request_ssh(peer_for(pod), resign_req(pod, "sess-other", &fx.user_key))
        .await;
    assert!(
        !matches!(&other, Err(e) if e.code() == "grant_error" && e.to_string().contains("waiting to flush")),
        "{other:?}"
    );
}

#[tokio::test]
async fn spooled_flush_tombstones_serials_added_after_the_spool_snapshot() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    let first = fx
        .issue(pod, "sess-late", "jti-late-0123456789abcdefg")
        .await;
    fx.store.block_revoke_writes.store(true, Ordering::Release);
    let resp = fx
        .service
        .revoke(peer_for(pod), revoke_req(Some("sess-late"), None, None))
        .await
        .expect("revoke is spooled");
    assert!(!resp.flushed);

    // A re-sign that committed after the broker listed the serials: add a serial to the row.
    let now = OffsetDateTime::now_utc();
    let mut row = fx
        .store
        .inner
        .list_active_grants_for_pod(pod, now)
        .await
        .expect("list")
        .pop()
        .expect("grant still active in the store");
    let late_serial = first.sign.serial.wrapping_add(1_000_003);
    row.serials.push(late_serial);
    fx.store
        .inner
        .update_grant(&row)
        .await
        .expect("late serial");

    fx.store.block_revoke_writes.store(false, Ordering::Release);
    let (flushed, remaining) = fx.service.flush_spool().await.expect("flush");
    assert_eq!((flushed, remaining), (1, 0));
    let tombstones = fx
        .store
        .inner
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    for serial in [first.sign.serial, late_serial] {
        assert!(
            tombstones.iter().any(|r| r.serial == Some(serial)),
            "serial {serial} has no tombstone: {tombstones:?}"
        );
    }
}

#[tokio::test]
async fn grant_conflict_is_counted_as_conflict_not_store_error() {
    let fx = Fixture::new().await;
    let pod = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    fx.issue(pod, "sess-stale", "jti-stale-issue-0123456789abc")
        .await;
    stale_ssh_update(&fx, pod, None, 1, "unused").await;
    let metrics = fx.service.render_metrics().await;
    assert!(
        metrics.contains("keywarden_grants_total{kind=\"ssh\",action=\"conflict\"} 1"),
        "{metrics}"
    );
    assert!(
        !metrics.contains("keywarden_store_errors_total{op=\"update_grant\"}"),
        "{metrics}"
    );
}

#[test]
fn state_and_kind_constants_are_exhaustive() {
    assert_eq!(GrantKind::ALL.len(), 6);
    assert_eq!(GrantState::Active.as_str(), "active");
}

#[tokio::test]
async fn linux_resolver_passes_pidfd_guard_for_live_peer() {
    use keywarden_broker::{LinuxPeerIdentityResolver, PeerIdentityResolver};
    let (a, _b) = UnixStream::pair().expect("pair");
    // The test process is not in a kubepods cgroup, so resolution must get past
    // the pidfd checks and fail only on the missing pod UID.
    let err = LinuxPeerIdentityResolver::new()
        .resolve(&a)
        .expect_err("not a pod cgroup");
    let msg = err.to_string();
    assert!(msg.contains("Kubernetes pod UID"), "unexpected: {msg}");
}

fn pod_principal() -> String {
    keywarden_token::derive_principal("agent-pod-uid-1")
}

fn ssh_req_for(
    public_key: &str,
    principal: &str,
    user: &str,
    token: Option<String>,
) -> SshAccessRequest {
    SshAccessRequest {
        request_id: None,
        session: "sess-a".to_owned(),
        user: user.to_owned(),
        thread: "thread".to_owned(),
        principal: principal.to_owned(),
        public_key: public_key.to_owned(),
        nodes: vec!["node-a".to_owned()],
        minutes: Some(20),
        token,
        sa_token: None,
    }
}

#[tokio::test]
async fn request_ssh_rejects_another_pods_principal_or_user() {
    let fx = Fixture::new().await;
    let pod_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let pod_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let own = keywarden_token::derive_principal(pod_a);
    let other = keywarden_token::derive_principal(pod_b);
    let key = make_user_ed25519_pubkey();
    let now = OffsetDateTime::now_utc();
    let token = |jti: &str| {
        make_token(
            &fx.signer.issuer_sk,
            "issuer-1",
            "approval-service",
            fx.deployment_id,
            TokenKind::Ssh,
            pod_a,
            "sess-a",
            vec!["node-a".to_owned()],
            20,
            jti,
            now,
        )
    };

    // Initial request: foreign principal, foreign user, or an arbitrary user name.
    for (principal, user) in [(&other, &own), (&own, &other), (&own, &"alice".to_owned())] {
        let err = fx
            .service
            .request_ssh(
                peer_for(pod_a),
                ssh_req_for(
                    &key,
                    principal,
                    user,
                    Some(token("jti-reject-0123456789abcdef")),
                ),
            )
            .await
            .expect_err("foreign principal or user must fail");
        assert_eq!(err.code(), "unauthorized_peer");
    }

    // The rejected requests did not spend the token: the honest request succeeds.
    fx.service
        .request_ssh(
            peer_for(pod_a),
            ssh_req_for(&key, &own, &own, Some(token("jti-reject-0123456789abcdef"))),
        )
        .await
        .expect("own principal succeeds");

    // Re-sign without a token must fail the same way.
    for (principal, user) in [(&other, &own), (&own, &other)] {
        let err = fx
            .service
            .request_ssh(peer_for(pod_a), ssh_req_for(&key, principal, user, None))
            .await
            .expect_err("foreign principal on re-sign must fail");
        assert_eq!(err.code(), "unauthorized_peer");
    }
    fx.service
        .request_ssh(peer_for(pod_a), ssh_req_for(&key, &own, &own, None))
        .await
        .expect("own principal re-sign succeeds");
}

#[derive(Debug)]
struct ClaimsVerifier(ServiceAccountClaims);

impl ServiceAccountVerifier for ClaimsVerifier {
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        if token == "good" {
            Ok(self.0.clone())
        } else {
            Err(BrokerError::UnauthorizedPeer("bad token".to_owned()))
        }
    }
}

async fn sa_service(
    claims: ServiceAccountClaims,
    allowed_ns: &str,
) -> (BrokerService, TestSignerHarness, TempDir) {
    let signer = TestSignerHarness::start("sa-ns-deploy", &["node-a"]);
    let work = TempDir::new().expect("sa tempdir");
    let spool = RevokeSpool::open(work.path().join("spool")).expect("spool");
    let mut cfg = BrokerConfig::new(
        "sa-ns-deploy",
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let inner: Arc<dyn ServiceAccountVerifier> = Arc::new(ClaimsVerifier(claims));
    cfg.sa_verifier = Some(Arc::new(
        keywarden_broker::NamespaceRestrictedVerifier::new(inner, [allowed_ns.to_owned()])
            .expect("restricted"),
    ));
    let svc = BrokerService::new(
        cfg,
        Arc::new(InMemoryStore::new()),
        SignerClient::new(&signer.socket_path, current_uid()),
        spool,
    )
    .expect("service");
    (svc, signer, work)
}

#[tokio::test]
async fn sa_token_required_and_checked_for_uid_and_namespace() {
    let claims = ServiceAccountClaims {
        pod_uid: "pod-sa".to_owned(),
        namespace: "agents".to_owned(),
        pod_name: Some("agent-0".to_owned()),
    };
    let (svc, _signer, _work) = sa_service(claims.clone(), "agents").await;

    // Missing token.
    let err = svc
        .status(peer_for("pod-sa"), None)
        .await
        .expect_err("missing sa_token");
    assert_eq!(err.code(), "unauthorized_peer");
    // Invalid token.
    let err = svc
        .status(peer_for("pod-sa"), Some("forged"))
        .await
        .expect_err("invalid sa_token");
    assert_eq!(err.code(), "unauthorized_peer");
    // Mismatched pod UID.
    let err = svc
        .status(peer_for("other-pod"), Some("good"))
        .await
        .expect_err("uid mismatch");
    assert_eq!(err.code(), "unauthorized_peer");
    // Matching UID and allowed namespace.
    svc.status(peer_for("pod-sa"), Some("good"))
        .await
        .expect("valid sa_token");

    // Wrong namespace.
    let (svc, _signer, _work) = sa_service(claims, "other-ns").await;
    let err = svc
        .status(peer_for("pod-sa"), Some("good"))
        .await
        .expect_err("namespace not allowed");
    assert_eq!(err.code(), "unauthorized_peer");
}

#[tokio::test]
async fn agent_socket_serves_one_request_per_connection() {
    let work = TempDir::new().expect("tempdir");
    let signer = TestSignerHarness::start("one-req", &["node-a"]);
    let spool = RevokeSpool::open(work.path().join("spool")).expect("spool");
    let cfg = BrokerConfig::new(
        "one-req",
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let svc = Arc::new(
        BrokerService::new(
            cfg,
            Arc::new(InMemoryStore::new()),
            SignerClient::new(&signer.socket_path, current_uid()),
            spool,
        )
        .expect("service"),
    );
    let server = AgentServer::bind(
        &AgentServerConfig::new(work.path().join("sock"), "pod-one"),
        svc,
        StaticPeerIdentityResolver::new("caller").into_arc(),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("bind");
    let path = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(rx));

    let mut stream = UnixStream::connect(&path).await.expect("connect");
    let mut req = serde_json::to_vec(&AgentRequest::Healthz).expect("encode");
    req.push(b'\n');
    stream.write_all(&req).await.expect("first");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("first reply");
    assert!(line.contains("\"ok\":true"));
    // The broker closes the connection after the first reply.
    line.clear();
    let n = reader.read_line(&mut line).await.expect("eof read");
    assert_eq!(n, 0, "connection must be closed after one request");

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn old_node_server_drain_keeps_replacement_socket() {
    let fx = Fixture::new().await;
    let work = TempDir::new().expect("node tempdir");
    let node_sock = work.path().join("node.sock");

    let server_a = NodeServer::bind(&node_sock, current_uid(), Arc::clone(&fx.service))
        .expect("bind node server A");
    // Server B replaces the path, as a new pod does during a rolling update.
    let server_b = NodeServer::bind(&node_sock, current_uid(), Arc::clone(&fx.service))
        .expect("bind node server B");

    let (tx_a, rx_a) = watch::channel(false);
    let (tx_b, rx_b) = watch::channel(false);
    let task_a = tokio::spawn(server_a.serve(rx_a));
    let task_b = tokio::spawn(server_b.serve(rx_b));

    // Drain the old server only.
    let _ = tx_a.send(true);
    task_a.await.expect("join A").expect("clean A");

    assert!(node_sock.exists(), "node.sock must survive old pod drain");
    let resp = node_rpc(
        &node_sock,
        &NodeRequest::ListRevocations {
            after_id: 0,
            node: None,
            limit: None,
            max_bytes: None,
            spool_cursor: None,
        },
    )
    .await;
    assert!(
        matches!(resp, NodeResponse::ListRevocations { ok: true, .. }),
        "server B must still answer: {resp:?}"
    );

    // The owner still removes its own socket on shutdown.
    let _ = tx_b.send(true);
    task_b.await.expect("join B").expect("clean B");
    assert!(!node_sock.exists(), "server B removes its own socket");
}

#[tokio::test]
async fn signer_healthz_is_independent_of_database() {
    let fx = Fixture::new().await;
    // The store hangs: PostgreSQL is "down". Signer is healthy.
    fx.store.hang.store(true, Ordering::Release);
    let (tx, rx) = watch::channel(false);
    let http = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&fx.service),
        Arc::new(AtomicBool::new(true)),
    )
    .await
    .expect("bind http");
    let addr = http.local_addr();
    let task = tokio::spawn(http.serve(rx));

    let (code, body) = http_get(addr, "/signer-healthz").await;
    assert_eq!(code, 200, "body: {body}");
    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 200);

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn signer_healthz_returns_503_when_signer_is_down() {
    let work = TempDir::new().expect("tempdir");
    let signer = TestSignerHarness::start("down-deploy", &["node-a"]);
    let cfg = BrokerConfig::new(
        "down-deploy",
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let service = Arc::new(
        BrokerService::new(
            cfg,
            Arc::new(InMemoryStore::new()),
            SignerClient::new(work.path().join("missing-signer.sock"), current_uid()),
            RevokeSpool::open(work.path().join("sp")).expect("spool"),
        )
        .expect("service"),
    );
    let (tx, rx) = watch::channel(false);
    let http = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        service,
        Arc::new(AtomicBool::new(true)),
    )
    .await
    .expect("bind http");
    let addr = http.local_addr();
    let task = tokio::spawn(http.serve(rx));

    let (code, _) = http_get(addr, "/signer-healthz").await;
    assert_eq!(code, 503);
    // Broker liveness does not depend on the signer.
    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 200);

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn healthz_requires_live_agent_and_node_listeners() {
    let fx = Fixture::new().await;
    let work = TempDir::new().expect("tempdir");
    let node_sock = work.path().join("node.sock");
    let node_server =
        NodeServer::bind(&node_sock, current_uid(), Arc::clone(&fx.service)).expect("bind node");
    let (node_tx, node_rx) = watch::channel(false);
    let node_task = tokio::spawn(node_server.serve(node_rx));

    let (tx, rx) = watch::channel(false);
    let http = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&fx.service),
        Arc::new(AtomicBool::new(true)),
    )
    .await
    .expect("bind http")
    .with_liveness_sockets(vec![node_sock.clone()]);
    let addr = http.local_addr();
    let task = tokio::spawn(http.serve(rx));

    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 200);

    let _ = node_tx.send(true);
    node_task.await.expect("join node").expect("clean node");
    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 503, "healthz must fail when a listener is gone");

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn healthz_fails_when_listener_never_accepts() {
    let fx = Fixture::new().await;
    let work = TempDir::new().expect("tempdir");
    let hung_sock = work.path().join("hung.sock");
    // Bound but never accepted: connect succeeds from the backlog, no reply ever comes.
    let _hung = tokio::net::UnixListener::bind(&hung_sock).expect("bind hung");

    let (tx, rx) = watch::channel(false);
    let http = MetricsHttpServer::bind(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&fx.service),
        Arc::new(AtomicBool::new(true)),
    )
    .await
    .expect("bind http")
    .with_liveness_sockets(vec![hung_sock.clone()]);
    let addr = http.local_addr();
    let task = tokio::spawn(http.serve(rx));

    let (code, _) = http_get(addr, "/healthz").await;
    assert_eq!(code, 503, "healthz must fail when the accept loop is hung");

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

// ---------------------------------------------------------------------------
// Tombstone id order must equal commit order (PostgreSQL only)
// ---------------------------------------------------------------------------

/// Both tests below hold the global revocation lock while they wait. They share one database,
/// so they must not run at the same time.
static REVOCATION_LOCK_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A revoke waits for a row lock that a held-open transaction owns. A second revoke on
/// another pod starts later. A node cursor moves to the highest id it sees, so the later
/// revoke must not become visible before the waiting one, or the node loses the first one.
#[tokio::test]
async fn postgres_tombstone_ids_become_visible_in_id_order() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("ord-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let tagged_dsn = dsn_with_application_name(&dsn, &prefix);
    let store_a = Arc::new(
        PostgresStore::connect_and_migrate(PostgresConfig::without_tls(tagged_dsn.clone()))
            .await
            .expect("connect and migrate postgres"),
    );
    let store_b =
        Arc::new(PostgresStore::new(PostgresConfig::without_tls(tagged_dsn)).expect("second pg"));
    // A third store reads while store_a is blocked, so the read does not depend on a timeout.
    let reader = PostgresStore::new(PostgresConfig::without_tls(dsn.clone())).expect("reader pg");
    let now = OffsetDateTime::now_utc();
    let grant = GrantRecord {
        id: format!("{prefix}-grant"),
        kind: GrantKind::Ssh,
        pod: format!("{prefix}-pod"),
        session: format!("{prefix}-sess"),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::hours(1),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![7000],
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    };
    store_a.insert_grant(&grant).await.expect("insert grant");
    let revocation = |name: &str, pod: &str, serial: u64| NewRevocation {
        tombstone_id: Some(format!("{prefix}-{name}")),
        serial: Some(serial),
        grant_id: format!("{prefix}-{name}-grant"),
        pod: pod.to_owned(),
        nodes: vec!["node-a".to_owned()],
        reason: "order".to_owned(),
        created_at: now + Duration::seconds(1),
    };
    let baseline = reader
        .list_revocations_after(0)
        .await
        .expect("baseline")
        .iter()
        .map(|r| r.id)
        .max()
        .unwrap_or(0);

    // Hold the row lock on the grant with a separate connection.
    let (holder, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("holder connection");
    let conn_task = tokio::spawn(conn);
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .execute(
            "UPDATE \"grant\" SET updated_at = updated_at WHERE id = $1",
            &[&grant.id],
        )
        .await
        .expect("lock grant row");

    let first = {
        let (s, g) = (Arc::clone(&store_a), grant.clone());
        let rev = revocation("first", &g.pod, 7000);
        tokio::spawn(async move { s.apply_revocation(&g.pod, Some(&g.session), &rev).await })
    };
    // Wait until the first revoke waits for the row lock.
    let mut waiting = false;
    for _ in 0..100 {
        let n = holder
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND application_name = $1 \
                   AND query LIKE '%UPDATE \"grant\" SET state%'",
                &[&prefix],
            )
            .await
            .expect("activity")
            .get::<_, i64>(0);
        if n > 0 {
            waiting = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert!(waiting, "first revoke never waited for the row lock");

    // The second revoke starts later and may finish first or wait. Both are allowed.
    let second = {
        let s = Arc::clone(&store_b);
        let rev = revocation("second", &format!("{prefix}-other-pod"), 7001);
        tokio::spawn(async move { s.record_revocation(&rev).await })
    };
    tokio::time::sleep(StdDuration::from_millis(500)).await;
    let visible_while_blocked: Vec<i64> = reader
        .list_revocations_after(baseline)
        .await
        .expect("list while blocked")
        .iter()
        .map(|r| r.id)
        .collect();

    holder.batch_execute("COMMIT").await.expect("commit");
    let first = first.await.expect("join").expect("first revoke");
    let second = second.await.expect("join").expect("second revoke");
    drop(holder);
    conn_task.abort();
    let (first_id, second_id) = (first.id, second.id);
    assert!(
        !(visible_while_blocked.iter().any(|id| *id > first_id)
            && !visible_while_blocked.contains(&first_id)),
        "a node reading now would move its cursor past tombstone {first_id} and lose it \
         (visible ids {visible_while_blocked:?}, second id {second_id})"
    );
    assert!(first_id < second_id, "ids must follow commit order");
}

fn dsn_with_application_name(dsn: &str, name: &str) -> String {
    let sep = if dsn.contains('?') { '&' } else { '?' };
    format!("{dsn}{sep}application_name={name}")
}

/// A revoke that waits for a grant row lock holds the global revocation lock. The server must
/// stop that statement on its own, because the 10 s client timeout leaves the backend running.
/// The revoke must return a retryable error. Then the global lock must be free again.
#[tokio::test]
async fn postgres_revoke_row_lock_wait_times_out_and_frees_the_global_lock() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("tmo-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let tagged = dsn_with_application_name(&dsn, &prefix);
    let mut cfg_a = PostgresConfig::without_tls(tagged.clone());
    cfg_a.max_retries = 1;
    let store_a = Arc::new(
        PostgresStore::connect_and_migrate(cfg_a)
            .await
            .expect("connect and migrate postgres"),
    );
    let store_b = PostgresStore::new(PostgresConfig::without_tls(dsn.clone())).expect("second pg");
    let now = OffsetDateTime::now_utc();
    let grant = GrantRecord {
        id: format!("{prefix}-grant"),
        kind: GrantKind::Ssh,
        pod: format!("{prefix}-pod"),
        session: format!("{prefix}-sess"),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::hours(1),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![7100],
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    };
    store_a.insert_grant(&grant).await.expect("insert grant");
    let revocation = |name: &str, serial: u64| NewRevocation {
        tombstone_id: Some(format!("{prefix}-{name}")),
        serial: Some(serial),
        grant_id: format!("{prefix}-{name}-grant"),
        pod: grant.pod.clone(),
        nodes: vec!["node-a".to_owned()],
        reason: "timeout".to_owned(),
        created_at: now + Duration::seconds(1),
    };

    let (holder, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("holder connection");
    let conn_task = tokio::spawn(conn);
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .execute(
            "UPDATE \"grant\" SET updated_at = updated_at WHERE id = $1",
            &[&grant.id],
        )
        .await
        .expect("lock grant row");

    let started = std::time::Instant::now();
    let first = {
        let (s, g) = (Arc::clone(&store_a), grant.clone());
        let rev = revocation("first", 7100);
        tokio::spawn(async move { s.apply_revocation(&g.pod, Some(&g.session), &rev).await })
    };
    let err = first
        .await
        .expect("join")
        .expect_err("a revoke that waits for the row lock must time out");
    assert!(err.is_retryable(), "timeout must be retryable, got {err:?}");
    assert!(
        started.elapsed() < StdDuration::from_secs(10),
        "the server must stop the statement before the 10 s client timeout ({:?})",
        started.elapsed()
    );

    // The holder still owns the row lock. The global lock must be free for another revoke.
    let second = tokio::time::timeout(
        StdDuration::from_secs(3),
        store_b.record_revocation(&revocation("second", 7101)),
    )
    .await
    .expect("second revoke must not wait for an orphan statement")
    .expect("second revoke");
    assert!(second.id > 0);

    // No backend of the first store is left behind.
    let leftover = holder
        .query_one(
            "SELECT count(*)::bigint FROM pg_stat_activity \
             WHERE application_name = $1 AND state = 'active' AND pid <> pg_backend_pid() \
               AND query LIKE '%UPDATE \"grant\" SET state%'",
            &[&prefix],
        )
        .await
        .expect("activity")
        .get::<_, i64>(0);
    assert_eq!(
        leftover, 0,
        "the timed-out revoke must not stay on the server"
    );

    holder.batch_execute("ROLLBACK").await.expect("rollback");
    drop(holder);
    conn_task.abort();
}

fn pg_test_grant(prefix: &str, serials: Vec<u64>) -> GrantRecord {
    let now = OffsetDateTime::now_utc();
    GrantRecord {
        id: format!("{prefix}-grant"),
        kind: GrantKind::Ssh,
        pod: format!("{prefix}-pod"),
        session: format!("{prefix}-sess"),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::hours(1),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    }
}

/// `revoke_grant` writes tombstones, so it must take the same advisory lock as every other
/// writer of `revocation`. While it waits for the grant row lock, a writer for another pod
/// must wait too. Otherwise that writer commits a higher id first, a node cursor moves past
/// it and the node loses the lower tombstone. The test fails when the lock CTE is missing.
#[tokio::test]
async fn postgres_revoke_grant_does_not_let_a_later_writer_overtake_it() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("rgo-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let tagged = dsn_with_application_name(&dsn, &prefix);
    let store_a = Arc::new(
        PostgresStore::connect_and_migrate(PostgresConfig::without_tls(tagged.clone()))
            .await
            .expect("connect and migrate postgres"),
    );
    let store_b = Arc::new(PostgresStore::new(PostgresConfig::without_tls(tagged)).expect("pg b"));
    let reader = PostgresStore::new(PostgresConfig::without_tls(dsn.clone())).expect("reader pg");
    let now = OffsetDateTime::now_utc();
    let grant = pg_test_grant(&prefix, vec![7200, 7201]);
    store_a.insert_grant(&grant).await.expect("insert grant");
    let baseline = reader
        .list_revocations_after(0)
        .await
        .expect("baseline")
        .iter()
        .map(|r| r.id)
        .max()
        .unwrap_or(0);

    let (holder, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("holder connection");
    let conn_task = tokio::spawn(conn);
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .execute(
            "UPDATE \"grant\" SET updated_at = updated_at WHERE id = $1",
            &[&grant.id],
        )
        .await
        .expect("lock grant row");

    let first = {
        let (s, g) = (Arc::clone(&store_a), grant.clone());
        tokio::spawn(async move {
            s.revoke_grant(&g.id, &g.pod, now, "order", None, None)
                .await
        })
    };
    let mut waiting = false;
    for _ in 0..100 {
        let n = holder
            .query_one(
                "SELECT count(*)::bigint FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND application_name = $1 \
                   AND query LIKE '%UPDATE \"grant\" SET state%'",
                &[&prefix],
            )
            .await
            .expect("activity")
            .get::<_, i64>(0);
        if n > 0 {
            waiting = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert!(waiting, "revoke_grant never waited for the row lock");

    let second = {
        let s = Arc::clone(&store_b);
        let rev = NewRevocation {
            tombstone_id: Some(format!("{prefix}-second")),
            serial: Some(7299),
            grant_id: format!("{prefix}-second-grant"),
            pod: format!("{prefix}-other-pod"),
            nodes: vec!["node-a".to_owned()],
            reason: "order".to_owned(),
            created_at: now,
        };
        tokio::spawn(async move { s.record_revocation(&rev).await })
    };
    tokio::time::sleep(StdDuration::from_millis(500)).await;
    let visible_while_blocked: Vec<i64> = reader
        .list_revocations_after(baseline)
        .await
        .expect("list while blocked")
        .iter()
        .map(|r| r.id)
        .collect();

    holder.batch_execute("COMMIT").await.expect("commit");
    let revoked = first
        .await
        .expect("join")
        .expect("revoke_grant")
        .expect("grant was active");
    let second = second.await.expect("join").expect("second writer");
    drop(holder);
    conn_task.abort();
    assert_eq!(revoked.id, grant.id);
    assert!(
        visible_while_blocked.is_empty(),
        "a later writer committed while revoke_grant waited: a node cursor would move past \
         the grant tombstones (visible ids {visible_while_blocked:?})"
    );
    let grant_ids: Vec<i64> = reader
        .list_revocations_after(baseline)
        .await
        .expect("list after")
        .iter()
        .filter(|r| r.grant_id == grant.id)
        .map(|r| r.id)
        .collect();
    assert_eq!(grant_ids.len(), 2, "one tombstone for each serial");
    assert!(
        grant_ids.iter().all(|id| *id < second.id),
        "ids must follow commit order: grant {grant_ids:?}, second {}",
        second.id
    );
}

/// A `revoke_grant` that waits for a grant row lock holds the global revocation lock. The
/// server must stop it with `lock_timeout`. The call must return a retryable error and never
/// report success, in both forms: the combined statement and the fail-closed retry.
///
/// Note: this test also passes without the advisory order lock. Only
/// `postgres_revoke_grant_does_not_let_a_later_writer_overtake_it` guards the lock order.
#[tokio::test]
async fn postgres_revoke_grant_row_lock_timeout_is_retryable_and_never_succeeds() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("rgt-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let mut cfg = PostgresConfig::without_tls(dsn_with_application_name(&dsn, &prefix));
    cfg.max_retries = 1;
    let store = PostgresStore::connect_and_migrate(cfg)
        .await
        .expect("connect and migrate postgres");
    let other = PostgresStore::new(PostgresConfig::without_tls(dsn.clone())).expect("other pg");
    let now = OffsetDateTime::now_utc();
    let grant = pg_test_grant(&prefix, vec![7300]);
    store.insert_grant(&grant).await.expect("insert grant");

    let (holder, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("holder connection");
    let conn_task = tokio::spawn(conn);
    holder.batch_execute("BEGIN").await.expect("begin");
    holder
        .execute(
            "UPDATE \"grant\" SET updated_at = updated_at WHERE id = $1",
            &[&grant.id],
        )
        .await
        .expect("lock grant row");

    let event = NewGrantEvent {
        grant_id: grant.id.clone(),
        event_type: "revoke".to_owned(),
        actor: "test".to_owned(),
        details: serde_json::json!({}),
        created_at: now,
    };
    for ev in [Some(&event), None] {
        let started = std::time::Instant::now();
        let res = store
            .revoke_grant(&grant.id, &grant.pod, now, "timeout", ev, None)
            .await;
        let err = res.expect_err("a revoke that waits for the row lock must not succeed");
        assert!(err.is_retryable(), "timeout must be retryable, got {err:?}");
        assert!(
            started.elapsed() < StdDuration::from_secs(10),
            "the server must stop the statement before the client timeout ({:?})",
            started.elapsed()
        );
    }

    // The global lock is free again and the grant is still active.
    let free = tokio::time::timeout(
        StdDuration::from_secs(3),
        other.record_revocation(&NewRevocation {
            tombstone_id: Some(format!("{prefix}-free")),
            serial: Some(7399),
            grant_id: format!("{prefix}-free-grant"),
            pod: format!("{prefix}-other-pod"),
            nodes: vec!["node-a".to_owned()],
            reason: "timeout".to_owned(),
            created_at: now,
        }),
    )
    .await
    .expect("the global lock must be free after the timeout")
    .expect("record revocation");
    assert!(free.id > 0);
    holder.batch_execute("ROLLBACK").await.expect("rollback");
    drop(holder);
    conn_task.abort();
    let after = store
        .revoke_grant(&grant.id, &grant.pod, now, "retry", None, None)
        .await
        .expect("revoke after the lock is free")
        .expect("grant still active");
    assert_eq!(after.id, grant.id);
}

#[tokio::test]
async fn spooled_pod_tombstone_carries_the_principal_of_the_calling_pod() {
    let fx = Fixture::new().await;
    let pod_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let pod_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    // The store refuses revoke writes, so the revoke waits in the spool.
    fx.store.block_revoke_writes.store(true, Ordering::Release);
    // Pod B owning nothing must fail explicitly instead of writing a silent tombstone (F-01).
    let err = fx
        .service
        .revoke(peer_for(pod_b), revoke_req(None, None, None))
        .await
        .expect_err("revoke with no matching grant must fail");
    assert_eq!(err.code(), "grant_error");

    // Once pod B holds an active serial-less grant, an unfiltered pod-wide revoke spools a
    // serial-less tombstone carrying pod B's principal.
    let now = OffsetDateTime::now_utc();
    fx.store
        .insert_grant(&GrantRecord {
            id: "grant-pod-b-serialless".to_owned(),
            kind: GrantKind::Ssh,
            pod: pod_b.to_owned(),
            session: "sess-b".to_owned(),
            principal: Some(keywarden_token::derive_principal(pod_b)),
            key_fingerprint: None,
            nodes: vec!["node-a".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(10),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "issuer-1".to_owned(),
            serials: Vec::new(),
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert serial-less grant");

    let resp = fx
        .service
        .revoke(peer_for(pod_b), revoke_req(None, None, None))
        .await
        .expect("spooled pod revoke");
    assert_eq!(resp.spool_depth, 1);

    let revocations = fx.service.list_revocations(0, None).await.expect("list");
    let rec = revocations
        .iter()
        .find(|r| r.id == 0 && r.pod == pod_b)
        .expect("spooled tombstone");
    assert_eq!(rec.serial, None);
    assert_eq!(rec.user, Some(keywarden_token::derive_principal(pod_b)));
    assert_ne!(rec.user, Some(keywarden_token::derive_principal(pod_a)));
}

#[tokio::test]
async fn spooled_session_revoke_keeps_a_healthy_session_of_the_same_pod_out_of_the_node_effect() {
    let fx = Fixture::new().await;
    let pod = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
    let s1 = fx.issue(pod, "sess-1", "jti-s1-0123456789abcdefgh").await;
    let s2 = fx.issue(pod, "sess-2", "jti-s2-0123456789abcdefgh").await;
    fx.store.block_revoke_writes.store(true, Ordering::Release);
    fx.service
        .revoke(peer_for(pod), revoke_req(Some("sess-1"), None, None))
        .await
        .expect("spooled session revoke");
    // A session that matches no grant must return an explicit error instead of writing a tombstone (F-01).
    let err = fx
        .service
        .revoke(
            peer_for(pod),
            revoke_req(Some("no-such-session"), None, None),
        )
        .await
        .expect_err("unknown session revoke must fail");
    assert_eq!(err.code(), "grant_error");

    let spooled: Vec<_> = fx
        .service
        .list_revocations(0, None)
        .await
        .expect("list")
        .into_iter()
        .filter(|r| r.id == 0)
        .collect();
    assert_eq!(spooled.len(), 1);
    assert!(spooled.iter().any(|r| r.serial == Some(s1.sign.serial)));
    assert!(
        spooled.iter().all(|r| r.serial != Some(s2.sign.serial)),
        "the healthy session keeps its serial"
    );
    assert!(
        spooled.iter().all(|r| r.user.is_none()),
        "a session-scoped tombstone must name no user: {spooled:?}"
    );
}

#[tokio::test]
async fn flushed_revoke_that_matches_no_grant_names_no_user() {
    let fx = Fixture::new().await;
    let pod = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    let granted = fx.issue(pod, "sess-x", "jti-x-0123456789abcdefghi").await;
    // F-01 / F-24: revokes that match no owned grant must return explicit errors and
    // must NOT write silent tombstones or name any user.
    let err = fx
        .service
        .revoke(
            peer_for("99999999-9999-9999-9999-999999999999"),
            revoke_req(None, Some(&granted.grant_id), None),
        )
        .await
        .expect_err("revoke naming a grant of another pod must fail");
    assert_eq!(err.code(), "invalid_request");

    let other = "12121212-1212-1212-1212-121212121212";
    let err = fx
        .service
        .revoke(
            peer_for(other),
            revoke_req(Some("no-such-session"), None, None),
        )
        .await
        .expect_err("revoke for unknown session must fail");
    assert_eq!(err.code(), "grant_error");

    let all = fx.service.list_revocations(0, None).await.expect("list");
    assert!(
        all.is_empty(),
        "no-match revokes must record no tombstones: {all:?}"
    );
}

#[tokio::test]
async fn postgres_unknown_session_revoke_has_no_node_effect() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    // A revoke takes the global revocation lock: do not run beside the lock tests.
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let deployment_id = "pr34-pg-deploy";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("work tempdir");
    let store = Arc::new(
        PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn))
            .await
            .expect("connect and migrate postgres"),
    );
    let spool = RevokeSpool::open(work.path().join("sp")).expect("open spool");
    let cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    let service = BrokerService::new(
        cfg,
        Arc::clone(&store) as Arc<dyn Store>,
        SignerClient::new(&signer.socket_path, current_uid()),
        spool,
    )
    .expect("broker service");
    let pod = format!("pr34-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let err = service
        .revoke(
            peer_for(&pod),
            revoke_req(Some("no-such-session"), None, None),
        )
        .await
        .expect_err("unknown session revoke must fail explicitly (F-01)");
    assert_eq!(err.code(), "grant_error");
    let listed = service.list_revocations(0, None).await.expect("list");
    assert!(
        listed.iter().all(|r| r.pod != pod),
        "unknown session revoke must not emit any tombstone"
    );
    let raw = store.list_revocations_after(0).await.expect("raw read");
    assert!(raw.iter().all(|r| r.pod != pod));
}

/// The full form of `revoke_grant` (event and audit) is the main production path. A silent
/// fallback to the plain revoke would drop the audit row. This test checks that the full form
/// writes the event, the audit row and every tombstone, and returns the stored metadata that
/// the label cleanup reads.
#[tokio::test]
async fn postgres_revoke_grant_full_form_writes_event_audit_and_tombstones() {
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("rgf-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let store = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(
        dsn_with_application_name(&dsn, &prefix),
    ))
    .await
    .expect("connect and migrate postgres");
    let now = OffsetDateTime::now_utc();
    let mut grant = pg_test_grant(&prefix, vec![7400, 7401]);
    grant.metadata = serde_json::json!({"label_key": format!("{prefix}-label")});
    store.insert_grant(&grant).await.expect("insert grant");

    let event = NewGrantEvent {
        grant_id: grant.id.clone(),
        event_type: "revoke".to_owned(),
        actor: grant.pod.clone(),
        details: serde_json::json!({}),
        created_at: now,
    };
    let audit = NewAuditRecord {
        kind: "ssh".to_owned(),
        action: "revoke".to_owned(),
        pod: Some(grant.pod.clone()),
        session: Some(grant.session.clone()),
        issuer: Some("broker".to_owned()),
        approver: Some(grant.pod.clone()),
        result: "ok".to_owned(),
        details: serde_json::json!({"grant_id": grant.id}),
        created_at: now,
    };
    let revoked = store
        .revoke_grant(
            &grant.id,
            &grant.pod,
            now,
            "full",
            Some(&event),
            Some(&audit),
        )
        .await
        .expect("full form revoke")
        .expect("the grant was active");
    assert_eq!(revoked.metadata, grant.metadata, "label path metadata");

    let events = store.list_grant_events(&grant.id).await.expect("events");
    assert!(
        events.iter().any(|e| e.event_type == "revoke"),
        "the revoke event row must exist"
    );
    let audit_rows_for_grant = |audits: &[keywarden_broker::store::AuditRecord]| {
        audits
            .iter()
            .filter(|a| {
                a.action == "revoke"
                    && a.details.get("grant_id").and_then(|v| v.as_str()) == Some(grant.id.as_str())
            })
            .count()
    };
    let audits = store.list_audits().await.expect("audits");
    let audit_count = audit_rows_for_grant(&audits);
    assert_eq!(audit_count, 1, "exactly one audit row must exist");
    let tombstones = store.list_revocations_after(0).await.expect("revocations");
    for serial in [7400, 7401] {
        assert!(
            tombstones
                .iter()
                .any(|r| r.grant_id == grant.id && r.serial == Some(serial)),
            "serial {serial} has no tombstone"
        );
    }

    // A repeat finds no active grant and writes no second event.
    let again = store
        .revoke_grant(
            &grant.id,
            &grant.pod,
            now,
            "full",
            Some(&event),
            Some(&audit),
        )
        .await
        .expect("repeat");
    assert!(again.is_none());
    let events_after = store.list_grant_events(&grant.id).await.expect("events");
    assert_eq!(events_after.len(), events.len());
    let audits_after = store.list_audits().await.expect("audits");
    assert_eq!(
        audit_rows_for_grant(&audits_after),
        audit_count,
        "a repeat must write no second audit row"
    );
}

#[tokio::test]
async fn revoke_rejects_oversized_and_control_char_inputs_and_enforces_rate_limit() {
    let deployment_id = "test-wsa-limits";
    let signer = TestSignerHarness::start(deployment_id, &["node-a"]);
    let work = TempDir::new().expect("work tempdir");
    let store = Arc::new(HangingStore::default());
    let spool = RevokeSpool::open(work.path().join("sp")).expect("open spool");
    let mut cfg = BrokerConfig::new(
        deployment_id,
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    cfg.revoke_per_minute = 2;
    let service = BrokerService::new(
        cfg,
        Arc::clone(&store) as Arc<dyn Store>,
        SignerClient::new(&signer.socket_path, current_uid()),
        spool,
    )
    .expect("service");
    let now = OffsetDateTime::now_utc();
    service
        .submit_attestation(&signer.sign_node_attestation("node-a", now))
        .await
        .expect("attest");

    let pod = "11111111-1111-1111-1111-111111111111";
    let other_pod = "22222222-2222-2222-2222-222222222222";

    // F-02 & F-03: reject oversized inputs and NUL / control characters before touching spool/store.
    let invalid_requests = [
        RevokeRequest {
            reason: Some("x".repeat(MAX_REVOKE_REASON_CHARS + 1)),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            reason: Some("bad\0reason".to_owned()),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            reason: Some("bad\nreason".to_owned()),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            session: Some("s".repeat(MAX_REVOKE_SESSION_CHARS + 1)),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            session: Some("sess\0x".to_owned()),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            grant_id: Some("g".repeat(MAX_REVOKE_GRANT_ID_CHARS + 1)),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            grant_id: Some("grant\x07x".to_owned()),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            nodes: (0..=MAX_REVOKE_NODES).map(|i| format!("n-{i}")).collect(),
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            nodes: vec!["n".repeat(MAX_REVOKE_NODE_NAME_CHARS + 1)],
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            nodes: vec!["node\0a".to_owned()],
            ..revoke_req(None, None, None)
        },
        RevokeRequest {
            nodes: vec![String::new()],
            ..revoke_req(None, None, None)
        },
    ];
    for bad in invalid_requests {
        let err = service
            .revoke(peer_for(pod), bad)
            .await
            .expect_err("malformed or oversized revoke input must be rejected");
        assert_eq!(err.code(), "invalid_request");
    }

    // F-02: per-pod rate limit enforced cleanly without affecting other pods.
    for _ in 0..2 {
        let err = service
            .revoke(peer_for(pod), revoke_req(None, None, None))
            .await
            .expect_err("no grant yet");
        assert_eq!(err.code(), "grant_error");
    }
    let limited = service
        .revoke(peer_for(pod), revoke_req(None, None, None))
        .await
        .expect_err("3rd call in same minute must hit per-pod rate limit");
    assert_eq!(limited.code(), "rate_limited");
    assert!(limited.is_retryable());

    // Another pod still has its own independent rate-limit bucket.
    let other_err = service
        .revoke(peer_for(other_pod), revoke_req(None, None, None))
        .await
        .expect_err("other pod reaches grant lookup, not rate_limited");
    assert_eq!(other_err.code(), "grant_error");
}

#[tokio::test]
async fn revocation_feed_is_paged_omits_reason_signals_incomplete_and_prunes_expired() {
    let fx = Fixture::new().await;
    let now = OffsetDateTime::now_utc();

    // Seed 5 revocations with long free-text reasons: 2 older than retention (72h), 3 fresh.
    let old_ts = now - Duration::hours(100);
    for i in 0..2 {
        fx.store
            .record_revocation(&NewRevocation {
                tombstone_id: Some(format!("old-tomb-{i}")),
                serial: Some(100 + i),
                grant_id: format!("grant-old-{i}"),
                pod: format!("pod-old-{i}"),
                nodes: vec!["node-a".to_owned()],
                reason: "sensitive free text reason that nodes must never see ".repeat(4),
                created_at: old_ts,
            })
            .await
            .expect("seed old revocation");
    }
    for i in 0..3 {
        fx.store
            .record_revocation(&NewRevocation {
                tombstone_id: Some(format!("fresh-tomb-{i}")),
                serial: Some(200 + i),
                grant_id: format!("grant-fresh-{i}"),
                pod: format!("pod-fresh-{i}"),
                nodes: vec!["node-a".to_owned()],
                reason: "another free text reason that must be omitted ".repeat(4),
                created_at: now,
            })
            .await
            .expect("seed fresh revocation");
    }

    // 1. Row-count paging: limit=2 over 5 records yields 3 pages (2, 2, 1).
    let mut cursor = 0i64;
    let mut seen_ids = Vec::new();
    let mut pages = 0usize;
    loop {
        let page = fx
            .service
            .list_revocations_page(cursor, Some("node-a"), Some(2), None)
            .await
            .expect("list page");
        assert!(!page.incomplete);
        assert!(page.revocations.len() <= 2);
        for rec in &page.revocations {
            assert!(
                rec.reason.is_empty(),
                "node revocation feed must omit reason (F-02)"
            );
            let encoded = serde_json::to_string(rec).expect("serialize rec");
            assert!(
                !encoded.contains("\"reason\""),
                "reason field must be omitted on the wire: {encoded}"
            );
            seen_ids.push(rec.id);
        }
        pages += 1;
        cursor = page.next_cursor;
        if !page.has_more {
            break;
        }
        assert!(pages < 10, "pagination loop must converge");
    }
    assert_eq!(pages, 3);
    assert_eq!(seen_ids.len(), 5);

    // 2. Byte-size paging: tiny max_bytes forces multiple pages while still making progress.
    let small_page = fx
        .service
        .list_revocations_page(0, Some("node-a"), Some(100), Some(300))
        .await
        .expect("byte-limited page");
    assert!(!small_page.revocations.is_empty());
    assert!(
        small_page.revocations.len() < 5,
        "byte cap must split the 5 records into smaller pages"
    );
    assert!(small_page.has_more);
    assert!(small_page.next_cursor > 0);

    // 3. F-11: when backing store fails, feed returns incomplete=true explicitly.
    fx.store.fail_reads.store(true, Ordering::Release);
    let degraded = fx
        .service
        .list_revocations_page(0, Some("node-a"), Some(10), None)
        .await
        .expect("degraded feed still answers with incomplete flag");
    assert!(
        degraded.incomplete,
        "store failure must set incomplete=true (F-11)"
    );
    fx.store.fail_reads.store(false, Ordering::Release);

    // 4. F-02: pruning expired revocations removes the 2 old rows and retains the 3 fresh rows.
    let pruned = fx
        .service
        .prune_expired_revocations()
        .await
        .expect("prune expired revocations");
    assert_eq!(pruned, 2);
    let remaining = fx
        .service
        .list_revocations_page(0, Some("node-a"), Some(100), None)
        .await
        .expect("list after prune");
    assert_eq!(remaining.revocations.len(), 3);
    assert!(!remaining.has_more);
    assert!(!remaining.incomplete);
    assert!(remaining
        .revocations
        .iter()
        .all(|r| r.grant_id.starts_with("grant-fresh-")));
}

#[tokio::test]
async fn revoking_one_grant_by_id_or_serial_preserves_unrelated_grants_of_same_pod() {
    let fx = Fixture::new().await;
    let pod = "33333333-3333-3333-3333-333333333333";

    // Pod holds two SSH grants and one unrelated metrics-scrape grant.
    let ssh_1 = fx.issue(pod, "sess-1", "jti-f09-ssh-1-0123456789").await;
    let ssh_2 = fx.issue(pod, "sess-2", "jti-f09-ssh-2-0123456789").await;
    let now = OffsetDateTime::now_utc();
    let metrics_grant_id = "grant-metrics-unrelated".to_owned();
    fx.store
        .insert_grant(&GrantRecord {
            id: metrics_grant_id.clone(),
            kind: GrantKind::MetricsScrape,
            pod: pod.to_owned(),
            session: "runwarden".to_owned(),
            principal: None,
            key_fingerprint: None,
            nodes: vec!["runwarden".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(20),
            state: GrantState::Active,
            approver: "auto".to_owned(),
            issuer: "broker".to_owned(),
            serials: Vec::new(),
            metadata: serde_json::json!({"target": "runwarden"}),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert metrics grant");

    // 1. Revoke ssh_1 by grant_id: ssh_2 and metrics_grant remain Active (F-09).
    let r1 = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, Some(&ssh_1.grant_id), None))
        .await
        .expect("revoke ssh_1 by grant_id");
    assert!(r1.flushed);
    assert_eq!(r1.revoked_grant_ids, vec![ssh_1.grant_id.clone()]);

    let active_after_1: BTreeSet<String> = fx
        .store
        .list_active_grants_for_pod(pod, now)
        .await
        .expect("list active after 1")
        .into_iter()
        .map(|g| g.id)
        .collect();
    assert!(!active_after_1.contains(&ssh_1.grant_id));
    assert!(
        active_after_1.contains(&ssh_2.grant_id),
        "revoking ssh_1 must not wipe ssh_2"
    );
    assert!(
        active_after_1.contains(&metrics_grant_id),
        "revoking ssh_1 must not wipe unrelated metrics-scrape grant"
    );

    // 2. Revoke ssh_2 by serial: metrics_grant STILL remains Active (F-09).
    let r2 = fx
        .service
        .revoke(
            peer_for(pod),
            revoke_req(None, None, Some(ssh_2.sign.serial)),
        )
        .await
        .expect("revoke ssh_2 by serial");
    assert!(r2.flushed);
    assert_eq!(r2.revoked_grant_ids, vec![ssh_2.grant_id.clone()]);

    let active_after_2: BTreeSet<String> = fx
        .store
        .list_active_grants_for_pod(pod, now)
        .await
        .expect("list active after 2")
        .into_iter()
        .map(|g| g.id)
        .collect();
    assert!(!active_after_2.contains(&ssh_2.grant_id));
    assert!(
        active_after_2.contains(&metrics_grant_id),
        "revoking ssh_2 by serial must not wipe unrelated metrics-scrape grant"
    );

    // 3. Explicit unfiltered pod-wide revoke still revokes the remaining active grant.
    let r3 = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, None, None))
        .await
        .expect("explicit pod-wide revoke");
    assert!(r3.flushed);
    assert_eq!(r3.revoked_grant_ids, vec![metrics_grant_id.clone()]);
    let active_after_3 = fx
        .store
        .list_active_grants_for_pod(pod, now)
        .await
        .expect("list active after 3");
    assert!(
        active_after_3.is_empty(),
        "explicit pod-wide revoke must revoke all remaining active grants"
    );
}

#[tokio::test]
async fn spool_53100_disk_full_preserves_revoke_until_store_recovers() {
    // H1 regression: operational errors like PostgreSQL SQLSTATE 53100 (disk full) must NOT
    // quarantine the spooled revocation. It must stay in the spool and flush once PG recovers.
    let fx = Fixture::new().await;
    let pod = "53100531-0053-1005-3100-531005310053";
    let ssh = fx
        .issue(pod, "sess-53100", "jti-53100-0123456789abcdefgh")
        .await;

    fx.store
        .fail_revoke_writes_disk_full
        .store(true, Ordering::Release);

    let rev = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, Some(&ssh.grant_id), None))
        .await
        .expect("revoke during 53100 disk full must spool rather than lose the revoke");
    assert!(!rev.flushed);
    assert_eq!(rev.spool_depth, 1);

    // Repeated flush attempt during disk-full must NOT quarantine or drop the item.
    let err = fx
        .service
        .flush_spool()
        .await
        .expect_err("flush during 53100 must report store error");
    assert!(!err.is_quarantinable_data_error());
    let prom = fx.service.metrics().render_prometheus(None);
    assert!(
        prom.contains("keywarden_revoke_spool_depth 1\n"),
        "53100 disk full must leave the revoke in the spool: {prom}"
    );
    assert!(
        prom.contains("keywarden_revoke_spool_quarantined_total 0\n"),
        "53100 disk full must not increment spool_quarantined: {prom}"
    );

    // Once disk space recovers, flush applies the tombstone and revokes the grant.
    fx.store
        .fail_revoke_writes_disk_full
        .store(false, Ordering::Release);
    let (flushed, remaining) = fx
        .service
        .flush_spool()
        .await
        .expect("flush after recovery");
    assert_eq!(flushed, 1);
    assert_eq!(remaining, 0);
    let g = fx
        .store
        .get_grant(&ssh.grant_id)
        .await
        .expect("get grant")
        .expect("grant exists");
    assert_eq!(g.state, GrantState::Revoked);
}

#[tokio::test]
async fn owner_revoke_partial_store_failure_reports_incomplete_and_still_audits() {
    // H6 + M4 + L4 regression: when owner_revoke matches a grant via get_grant but the
    // descendant query fails, it must revoke what matched, return incomplete=true with a
    // reason, and still record the audit trail even when revoke writes are blocked (outage).
    let fx = Fixture::new().await;
    let pod = "66666666-6666-6666-6666-666666666666";
    let ssh = fx
        .issue(pod, "sess-h6", "jti-h6-0123456789abcdefghijk")
        .await;

    // 1. Partial failure: get_grant succeeds, list_active_grants fails (include_descendants).
    fx.store
        .fail_list_active_grants
        .store(true, Ordering::Release);
    let resp = fx
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "thomas".to_owned(),
            grant_id: Some(ssh.grant_id.clone()),
            pod: None,
            thread_id: None,
            include_descendants: true,
            reason: Some("partial outage check".to_owned()),
        })
        .await
        .expect("owner_revoke revokes matched grant and flags incomplete");
    assert_eq!(resp.revoked_grant_ids, vec![ssh.grant_id.clone()]);
    assert!(
        resp.incomplete,
        "partial store failure must set incomplete=true (H6)"
    );
    assert!(
        resp.incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("list_active_grants")),
        "incomplete_reason should explain the failure: {:?}",
        resp.incomplete_reason
    );
    fx.store
        .fail_list_active_grants
        .store(false, Ordering::Release);

    // 2. M4: owner_revoke during revoke-write outage (flushed=false) must STILL write the
    // audit record attributing the root socket separately from the self-reported actor.
    let ssh2 = fx
        .issue(pod, "sess-m4", "jti-m4-0123456789abcdefghijk")
        .await;
    fx.store.block_revoke_writes.store(true, Ordering::Release);
    let outage_resp = fx
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "ops-alice".to_owned(),
            grant_id: Some(ssh2.grant_id.clone()),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: Some("revoke during write outage".to_owned()),
        })
        .await
        .expect("owner_revoke during write outage must spool");
    assert!(!outage_resp.flushed);
    assert_eq!(outage_resp.revoked_grant_ids, vec![ssh2.grant_id.clone()]);
    fx.store.block_revoke_writes.store(false, Ordering::Release);

    let audits = fx.store.list_audits().await.expect("list audits");
    let matching_audit = audits
        .iter()
        .find(|a| {
            a.action == "owner_revoke"
                && a.details.get("grant_id").and_then(|v| v.as_str())
                    == Some(ssh2.grant_id.as_str())
        })
        .expect("owner_revoke must record an audit row even when flushed=false (M4)");
    assert_eq!(
        matching_audit.approver.as_deref(),
        Some("root_socket:ops-alice")
    );
    assert_eq!(
        matching_audit
            .details
            .get("self_reported_actor")
            .and_then(|v| v.as_str()),
        Some("ops-alice")
    );
    assert_eq!(
        matching_audit
            .details
            .get("auth_source")
            .and_then(|v| v.as_str()),
        Some("root_node_socket_uid")
    );
}

#[tokio::test]
async fn owner_revoke_over_node_unix_socket_end_to_end() {
    // M4 + M5 regression: calling `owner_revoke` over the NodeServer Unix socket with raw
    // minimal JSON (like the `keywarden owner-revoke` CLI) revokes the grant end-to-end.
    let fx = Fixture::new().await;
    let pod = "77777777-7777-7777-7777-777777777777";
    let ssh = fx
        .issue(pod, "sess-sock-owner", "jti-sock-owner-0123456789abc")
        .await;

    let work = TempDir::new().expect("node sock tempdir");
    let node_sock = work.path().join("node.sock");
    let server =
        NodeServer::bind(&node_sock, current_uid(), Arc::clone(&fx.service)).expect("bind node");
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(rx));

    // Send raw JSON matching the CLI wire format.
    let mut stream = UnixStream::connect(&node_sock)
        .await
        .expect("connect node sock");
    let raw = serde_json::json!({
        "op": "owner_revoke",
        "actor": "ops-cli",
        "grant_id": ssh.grant_id,
        "reason": "socket e2e"
    });
    let mut line = serde_json::to_vec(&raw).expect("encode");
    line.push(b'\n');
    stream.write_all(&line).await.expect("write");
    stream.flush().await.expect("flush");

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.expect("read resp");
    let resp: NodeResponse = serde_json::from_str(resp_line.trim()).expect("decode resp");
    match resp {
        NodeResponse::OwnerRevoke {
            ok: true,
            owner_revoke,
        } => {
            assert!(owner_revoke.flushed);
            assert!(!owner_revoke.incomplete);
            assert_eq!(owner_revoke.revoked_grant_ids, vec![ssh.grant_id.clone()]);
        }
        other => panic!("unexpected node socket owner_revoke response: {other:?}"),
    }

    let g = fx
        .store
        .get_grant(&ssh.grant_id)
        .await
        .expect("get grant")
        .expect("grant exists");
    assert_eq!(g.state, GrantState::Revoked);

    let _ = tx.send(true);
    task.await.expect("join").expect("clean");
}

#[tokio::test]
async fn max_size_revocation_feed_page_fits_well_within_1mib_frame_limit() {
    // M5 + H2 regression: even with maximum-sized rows (max nodes, max reason, max grant_id,
    // max pod) and maximum page limits, the serialized NodeResponse::ListRevocations frame
    // must stay well under the 1 MiB node daemon RPC frame limit.
    let fx = Fixture::new().await;
    let now = OffsetDateTime::now_utc();
    let max_nodes: Vec<String> = (0..MAX_REVOKE_NODES)
        .map(|i| format!("node-{i:03}-{}", "x".repeat(MAX_REVOKE_NODE_NAME_CHARS - 9)))
        .collect();
    let max_reason = "r".repeat(MAX_REVOKE_REASON_CHARS);
    for i in 0..(MAX_REVOCATION_PAGE_ROWS + 50) {
        fx.store
            .record_revocation(&NewRevocation {
                tombstone_id: Some(format!("max-page-tomb-{i:04}")),
                serial: Some(900_000 + i as u64),
                grant_id: format!("g-{i:04}-{}", "a".repeat(MAX_REVOKE_GRANT_ID_CHARS - 7)),
                pod: format!("pod-{i:04}-{}", "b".repeat(50)),
                nodes: max_nodes.clone(),
                reason: max_reason.clone(),
                created_at: now,
            })
            .await
            .expect("seed max-size revocation");
    }

    let page = fx
        .service
        .list_revocations_page_with_spool(
            0,
            Some("node-a"),
            Some(MAX_REVOCATION_PAGE_ROWS),
            Some(MAX_REVOCATION_PAGE_BYTES),
            None,
        )
        .await
        .expect("list max page");
    assert!(!page.revocations.is_empty());
    assert!(page.has_more);
    for rec in &page.revocations {
        assert!(rec.reason.is_empty(), "reason must be omitted");
        assert!(rec.nodes.is_empty(), "nodes must be omitted (H2)");
    }

    let wire = NodeResponse::ListRevocations {
        ok: true,
        revocations: page.revocations,
        has_more: page.has_more,
        next_cursor: page.next_cursor,
        next_spool_cursor: page.next_spool_cursor,
        incomplete: page.incomplete,
    };
    let encoded = serde_json::to_vec(&wire).expect("serialize wire response");
    assert!(
        encoded.len() < 768 * 1024,
        "max-size revocation feed response ({} bytes) must stay well below 1 MiB limit",
        encoded.len()
    );
}

#[tokio::test]
async fn postgres_revocation_grant_ids_child_serials_and_batched_prune() {
    // M5 + L1 PostgreSQL integration test: verifies `apply_revocation_for_grants` with
    // explicit `grant_ids`, `mark_grants_revoked_by_ids`, `child_serials` JSONB preservation
    // across updates, and batched `prune_revocations_before` over >1 batch (>1000 rows).
    let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        );
        return;
    };
    let _serial = REVOCATION_LOCK_TESTS.lock().await;
    let prefix = format!("wsa-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
    let store = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(
        dsn_with_application_name(&dsn, &prefix),
    ))
    .await
    .expect("connect and migrate postgres");
    let now = OffsetDateTime::now_utc();
    let pod = format!("{prefix}-pod");

    let mut g1 = pg_test_grant(&format!("{prefix}-1"), vec![8101]);
    g1.pod = pod.clone();
    g1.session = "sess-1".to_owned();
    g1.metadata = serde_json::json!({
        "child_serials": [
            {"serial": 9101, "pod": format!("{prefix}-child-1"), "thread_id": "t-child-1"}
        ]
    });

    let mut g2 = pg_test_grant(&format!("{prefix}-2"), vec![8102]);
    g2.pod = pod.clone();
    g2.session = "sess-2".to_owned();

    let mut g3 = pg_test_grant(&format!("{prefix}-3"), vec![8103]);
    g3.pod = pod.clone();
    g3.kind = GrantKind::DbRead;
    g3.session = "db-sess".to_owned();

    store.insert_grant(&g1).await.expect("insert g1");
    store.insert_grant(&g2).await.expect("insert g2");
    store.insert_grant(&g3).await.expect("insert g3");

    // 1. child_serials merge via update_grant preserves existing entries and adds new ones.
    let mut g1_updated = store
        .get_grant(&g1.id)
        .await
        .expect("get g1")
        .expect("g1 exists");
    g1_updated.metadata = serde_json::json!({
        "child_serials": [
            {"serial": 9101, "pod": format!("{prefix}-child-1"), "thread_id": "t-child-1"},
            {"serial": 9102, "pod": format!("{prefix}-child-2"), "thread_id": "t-child-2"}
        ]
    });
    g1_updated.updated_at = now + Duration::seconds(1);
    store.update_grant(&g1_updated).await.expect("update g1");
    let fetched_g1 = store
        .get_grant(&g1.id)
        .await
        .expect("get g1 after update")
        .expect("g1 exists");
    let child_arr = fetched_g1
        .metadata
        .get("child_serials")
        .and_then(|v| v.as_array())
        .expect("child_serials array");
    assert_eq!(child_arr.len(), 2, "both child_serials must be persisted");

    // 2. apply_revocation_for_grants with grant_ids revokes ONLY g1, keeping g2 and g3 active.
    let rev = NewRevocation {
        tombstone_id: Some(format!("{prefix}-tomb-g1")),
        serial: Some(8101),
        grant_id: g1.id.clone(),
        pod: pod.clone(),
        nodes: vec!["node-a".to_owned()],
        reason: "selective".to_owned(),
        created_at: now + Duration::seconds(2),
    };
    let rec = store
        .apply_revocation_for_grants(&pod, None, Some(std::slice::from_ref(&g1.id)), &rev)
        .await
        .expect("apply_revocation_for_grants");
    assert!(rec.id > 0);
    assert_eq!(
        store.get_grant(&g1.id).await.unwrap().unwrap().state,
        GrantState::Revoked
    );
    assert_eq!(
        store.get_grant(&g2.id).await.unwrap().unwrap().state,
        GrantState::Active
    );
    assert_eq!(
        store.get_grant(&g3.id).await.unwrap().unwrap().state,
        GrantState::Active
    );

    // 3. mark_grants_revoked_by_ids revokes ONLY g2, keeping g3 active.
    let marked = store
        .mark_grants_revoked_by_ids(std::slice::from_ref(&g2.id), now + Duration::seconds(3))
        .await
        .expect("mark_grants_revoked_by_ids");
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0].id, g2.id);
    assert_eq!(
        store.get_grant(&g2.id).await.unwrap().unwrap().state,
        GrantState::Revoked
    );
    assert_eq!(
        store.get_grant(&g3.id).await.unwrap().unwrap().state,
        GrantState::Active
    );

    // 4. L1 batched prune_revocations_before: insert 1,050 very old revocations (far older
    // than any live test data) so the batch loop (1,000/batch) executes at least 2 iterations.
    let ancient_ts = OffsetDateTime::from_unix_timestamp(946_684_800).expect("2000-01-01");
    let cutoff = OffsetDateTime::from_unix_timestamp(946_684_900).expect("2000-01-01+100s");
    let (raw_client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect raw pg");
    let conn_task = tokio::spawn(conn);
    raw_client
        .execute(
            "INSERT INTO revocation (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
             SELECT $1 || '-' || g::text, 900000 + g, $1 || '-g', $2, '{}'::text[], 'prune', $3 \
             FROM generate_series(1, 1050) AS g",
            &[&prefix, &pod, &ancient_ts],
        )
        .await
        .expect("bulk seed 1050 ancient revocations");
    drop(raw_client);
    conn_task.abort();

    let pruned = store
        .prune_revocations_before(cutoff)
        .await
        .expect("batched prune");
    assert!(
        pruned >= 1050,
        "batched prune must delete all 1,050 ancient rows across multiple batches, got {pruned}"
    );
}

#[tokio::test]
async fn owner_revoke_audit_budget_stays_bounded_under_hanging_store_for_many_grants() {
    // M4 (Low) regression: revoking 25 grants while the backing store hangs must NOT wait
    // 25 * 2 * 250ms (12.5s+, exceeding the 10s CLI socket timeout). It must finish promptly
    // within the shared audit budget and record audit_write_failure metrics for all targets.
    let fx = Fixture::new().await;
    let pod = "77777777-7777-7777-7777-777777777777";
    for i in 0..25usize {
        fx.issue(
            pod,
            &format!("sess-m4-hang-{i:02}"),
            &format!("jti-m4-hang-{i:02}-0123456789abcdef"),
        )
        .await;
    }

    fx.store.hang.store(true, Ordering::Release);
    let started = std::time::Instant::now();
    let resp = fx
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "ops-hang-test".to_owned(),
            grant_id: None,
            pod: Some(pod.to_owned()),
            thread_id: None,
            include_descendants: false,
            reason: Some("hanging store audit budget test".to_owned()),
        })
        .await
        .expect("owner_revoke must complete promptly via local fallback and bounded audit");
    let elapsed = started.elapsed();
    fx.store.hang.store(false, Ordering::Release);

    assert_eq!(resp.revoked_grant_ids.len(), 25);
    assert!(!resp.flushed);
    assert!(resp.incomplete);
    assert!(
        elapsed < StdDuration::from_secs(3),
        "owner_revoke over 25 grants during a hanging store took {elapsed:?}, exceeding bounded budget"
    );

    let prom = fx.service.metrics().render_prometheus(None);
    assert!(
        prom.contains("keywarden_audit_write_failures_total{op=\"audit\"} 25\n"),
        "all 25 audit fallbacks must be accounted in metrics:\n{prom}"
    );
}

#[tokio::test]
async fn f06_revoke_notifies_signer_and_allows_immediate_reapproval() {
    let fx = Fixture::new().await;
    let pod = "88888888-8888-8888-8888-888888888881";
    let sess = "sess-f06-reapprove";
    let first = fx.issue(pod, sess, "jti-f06-first-0123456789abcdef").await;

    // Revoke the grant through the broker (which notifies the signer).
    fx.service
        .revoke(peer_for(pod), revoke_req(Some(sess), None, None))
        .await
        .expect("revoke");

    // Re-sign without a fresh token must fail.
    let resign_err = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: sess.to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "thread".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: vec!["node-a".to_owned()],
                minutes: Some(20),
                token: None,
                sa_token: None,
            },
        )
        .await
        .expect_err("re-sign after revoke must fail");
    assert_eq!(resign_err.code(), "grant_error");

    // A fresh owner approval for the SAME (pod, session) must succeed immediately.
    let second = fx.issue(pod, sess, "jti-f06-second-0123456789abcde").await;
    assert_ne!(second.grant_id, first.grant_id);
    assert_ne!(second.sign.serial, first.sign.serial);
}

#[tokio::test]
async fn f07_extend_caps_cert_ttl_auto_resigns_and_lists_grant_expiries() {
    let fx = Fixture::new().await;
    let pod = "88888888-8888-8888-8888-888888888882";
    let sess = "sess-f07-cap";
    let now = OffsetDateTime::now_utc();
    let tok_init = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::Ssh,
        pod,
        sess,
        vec!["node-a".to_owned()],
        60,
        "jti-f07-init-0123456789abcdef0",
        now,
    );
    let init = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: sess.to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "thr-f07".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: vec!["node-a".to_owned()],
                minutes: Some(60),
                token: Some(tok_init),
                sa_token: None,
            },
        )
        .await
        .expect("initial 60m sign");

    // Extend by another 60m (120m total grant window). Per-cert TTL must remain <= 60m.
    let tok_ext = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::SshExtend,
        pod,
        sess,
        vec!["node-a".to_owned()],
        60,
        "jti-f07-ext-0123456789abcdef01",
        now,
    );
    let ext = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: sess.to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "thr-f07".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: vec!["node-a".to_owned()],
                minutes: Some(60),
                token: Some(tok_ext),
                sa_token: None,
            },
        )
        .await
        .expect("extend sign");
    assert_eq!(ext.grant_id, init.grant_id);
    assert!(
        ext.sign.valid_before <= ext.sign.valid_after + 3600,
        "per-cert TTL must be capped at 60m: valid_after={}, valid_before={}",
        ext.sign.valid_after,
        ext.sign.valid_before
    );
    assert!(
        ext.sign.grant_expires_at.unwrap_or(0) >= ext.sign.valid_after + 7100,
        "grant window must extend to ~120m: {:?}",
        ext.sign.grant_expires_at
    );

    // list_grant_expiries reports the active cert expiry for node-a.
    let expiries = fx
        .service
        .list_grant_expiries("node-a")
        .await
        .expect("list_grant_expiries");
    assert_eq!(expiries.len(), 1);
    assert_eq!(expiries[0].pod, pod);
    assert_eq!(expiries[0].session, sess);
    assert_eq!(expiries[0].expires_at, ext.sign.valid_before);
    assert_eq!(expiries[0].serial, Some(ext.sign.serial));

    // Auto re-sign with a 70-minute lead time picks up the 60m cert inside the 120m window.
    let resigned = fx
        .service
        .resign_expiring_ssh_grants(StdDuration::from_secs(70 * 60))
        .await
        .expect("resign_expiring_ssh_grants");
    assert_eq!(resigned, 1);

    let stored = fx
        .store
        .get_grant(&init.grant_id)
        .await
        .expect("get grant")
        .expect("grant present");
    assert_eq!(
        stored.serials.len(),
        3,
        "init + extend + auto_resign serials"
    );
}

#[tokio::test]
async fn f10_concurrent_resigns_preserve_all_serials() {
    let fx = Fixture::new().await;
    let pod = "88888888-8888-8888-8888-888888888883";
    let sess = "sess-f10-race";
    let init = fx.issue(pod, sess, "jti-f10-init-0123456789abcdef0").await;

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8usize {
        let svc = Arc::clone(&fx.service);
        let pub_key = fx.user_key.clone();
        set.spawn(async move {
            svc.request_ssh(
                peer_for(pod),
                SshAccessRequest {
                    request_id: None,
                    session: sess.to_owned(),
                    user: keywarden_token::derive_principal(pod),
                    thread: "thr-f10".to_owned(),
                    principal: keywarden_token::derive_principal(pod),
                    public_key: pub_key,
                    nodes: vec!["node-a".to_owned()],
                    minutes: Some(20),
                    token: None,
                    sa_token: None,
                },
            )
            .await
        });
    }

    let mut expected_serials = std::collections::BTreeSet::from([init.sign.serial]);
    while let Some(joined) = set.join_next().await {
        let resp = joined
            .expect("task join")
            .expect("concurrent re-sign succeeds");
        expected_serials.insert(resp.sign.serial);
    }
    assert_eq!(
        expected_serials.len(),
        9,
        "all 8 re-signs must mint unique serials"
    );

    let stored = fx
        .store
        .get_grant(&init.grant_id)
        .await
        .expect("get grant")
        .expect("grant present");
    let stored_set: std::collections::BTreeSet<u64> = stored.serials.iter().copied().collect();
    assert_eq!(
        stored_set, expected_serials,
        "concurrent re-signs must not lose any serial"
    );
}

#[tokio::test]
async fn f17_malformed_key_id_rejected_before_spending_central_nonce() {
    let fx = Fixture::new().await;
    let pod = "88888888-8888-8888-8888-888888888884";
    let sess = "sess-f17-kid";
    let tok = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::Ssh,
        pod,
        sess,
        vec!["node-a".to_owned()],
        20,
        "jti-f17-broker-0123456789abcde",
        OffsetDateTime::now_utc(),
    );

    let err = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: sess.to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "bad/thread@id".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: vec!["node-a".to_owned()],
                minutes: Some(20),
                token: Some(tok.clone()),
                sa_token: None,
            },
        )
        .await
        .expect_err("malformed key_id thread must fail");
    assert_eq!(err.code(), "invalid_request");

    // Retrying the exact same token with a valid thread ID must succeed, proving the
    // central nonce was NOT spent by the rejected request.
    let ok = fx
        .service
        .request_ssh(
            peer_for(pod),
            SshAccessRequest {
                request_id: None,
                session: sess.to_owned(),
                user: keywarden_token::derive_principal(pod),
                thread: "good-thread-id".to_owned(),
                principal: keywarden_token::derive_principal(pod),
                public_key: fx.user_key.clone(),
                nodes: vec!["node-a".to_owned()],
                minutes: Some(20),
                token: Some(tok),
                sa_token: None,
            },
        )
        .await
        .expect("central nonce must still be unspent after invalid key_id rejection");
    assert!(ok.sign.key_id.contains("t=good-thread-id"));
}

#[tokio::test]
async fn r2_owner_revoke_healthy_store_writes_all_audits_without_short_circuit() {
    // Healthy store with 4 grants: owner_revoke must write all audit records and report
    // zero audit_write_failures.
    let fx = Fixture::new().await;
    let pod = "88888888-8888-8888-8888-888888888885";
    for i in 0..4usize {
        fx.issue(
            pod,
            &format!("sess-r2-healthy-{i}"),
            &format!("jti-r2-healthy-{i}-0123456789abcd"),
        )
        .await;
    }

    let resp = fx
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "ops-healthy-test".to_owned(),
            grant_id: None,
            pod: Some(pod.to_owned()),
            thread_id: None,
            include_descendants: false,
            reason: Some("healthy store audit completeness test".to_owned()),
        })
        .await
        .expect("owner_revoke succeeds");

    assert_eq!(resp.revoked_grant_ids.len(), 4);
    assert!(resp.flushed);
    assert!(!resp.incomplete);
    let prom = fx.service.metrics().render_prometheus(None);
    assert!(
        !prom.contains("keywarden_audit_write_failures_total{op=\"audit\"}"),
        "healthy store must not record any audit write failure:\n{prom}"
    );
}

// ---- PR #47 review regression tests (B1–B5) ----

async fn rv_issue(
    fx: &Fixture,
    pod: &str,
    sess: &str,
    nodes: &[&str],
    minutes: u32,
    jti: &str,
) -> SshAccessResponse {
    let nodes: Vec<String> = nodes.iter().map(|s| (*s).to_owned()).collect();
    let tok = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::Ssh,
        pod,
        sess,
        nodes.clone(),
        minutes,
        jti,
        OffsetDateTime::now_utc(),
    );
    let mut r = resign_req(pod, sess, &fx.user_key);
    r.nodes = nodes;
    r.minutes = Some(minutes);
    r.token = Some(tok);
    fx.service
        .request_ssh(peer_for(pod), r)
        .await
        .expect("rv issue")
}

fn rv_db_grant(id: &str, pod: &str, sess: &str) -> GrantRecord {
    let mut g = pg_test_grant("rv", vec![]);
    g.id = id.into();
    g.kind = GrantKind::DbRead;
    g.pod = pod.into();
    g.session = sess.into();
    g.principal = None;
    g.key_fingerprint = None;
    g.nodes = vec![];
    g
}

/// P1 (B1): revoking an unrelated DB grant of the same (pod, session) must not break the SSH grant.
#[tokio::test]
async fn rv_p1_db_grant_revoke_keeps_ssh_resign() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999991";
    let ssh = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p1-0123456789abcdef",
    )
    .await;
    fx.store
        .insert_grant(&rv_db_grant("grt-db", pod, "s1"))
        .await
        .unwrap();
    let r = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, Some("grt-db"), None))
        .await
        .unwrap();
    assert_eq!(r.revoked_grant_ids, vec!["grt-db".to_owned()]);
    let g = fx.store.get_grant(&ssh.grant_id).await.unwrap().unwrap();
    assert_eq!(g.state, GrantState::Active);
    let res = fx
        .service
        .request_ssh(peer_for(pod), resign_req(pod, "s1", &fx.user_key))
        .await;
    assert!(
        res.is_ok(),
        "SSH grant still active in store but re-sign fails: {res:?}"
    );
}

/// P1b (B1): owner-revoking a DB grant of the same (pod, session) must not break the SSH grant.
#[tokio::test]
async fn rv_p1b_owner_db_grant_revoke_keeps_ssh_resign() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999992";
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p1b-0123456789abcdef",
    )
    .await;
    fx.store
        .insert_grant(&rv_db_grant("grt-db", pod, "s1"))
        .await
        .unwrap();
    fx.service
        .owner_revoke(OwnerRevokeRequest {
            actor: "o".into(),
            grant_id: Some("grt-db".into()),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .unwrap();
    let res = fx
        .service
        .request_ssh(peer_for(pod), resign_req(pod, "s1", &fx.user_key))
        .await;
    assert!(
        res.is_ok(),
        "SSH grant still active in store but re-sign fails: {res:?}"
    );
}

/// P2 (B1+B2): revoking an older superseded grant ID must not break the newer replacement grant.
#[tokio::test]
async fn rv_p2_revoke_replaced_grant_keeps_new_grant() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999993";
    let a = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p2a-0123456789abcdef",
    )
    .await;
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p2b-0123456789abcdef",
    )
    .await;
    let n = fx
        .store
        .list_active_grants_for_pod(pod, OffsetDateTime::now_utc())
        .await
        .unwrap()
        .len();
    assert_eq!(n, 1, "only replacement grant must remain active");
    // Superseded grant A is already revoked and tombstoned atomically on replacement.
    assert_eq!(
        fx.store
            .get_grant(&a.grant_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        GrantState::Revoked
    );
    assert!(
        fx.store
            .list_revocations_after(0)
            .await
            .unwrap()
            .iter()
            .any(|r| r.serial == Some(a.sign.serial)),
        "superseded grant serial must be tombstoned on replacement"
    );
    // Attempting to revoke the already-superseded grant ID must not affect the newer grant B.
    let _ = fx
        .service
        .revoke(peer_for(pod), revoke_req(None, Some(&a.grant_id), None))
        .await;
    let res = fx
        .service
        .request_ssh(peer_for(pod), resign_req(pod, "s1", &fx.user_key))
        .await;
    assert!(
        res.is_ok(),
        "new grant cannot re-sign after old id revoked: {res:?}"
    );
}

/// P2b (B2): replacing an SSH grant atomically supersedes the old store row.
#[tokio::test]
async fn rv_p2b_replacement_supersedes_old_store_row() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999994";
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p2c-0123456789abcdef",
    )
    .await;
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p2d-0123456789abcdef",
    )
    .await;
    let n = fx
        .store
        .list_active_grants_for_pod(pod, OffsetDateTime::now_utc())
        .await
        .unwrap()
        .len();
    assert_eq!(n, 1, "replaced grant is still active in the store");
}

/// P3 (B2): when replacement grant B (with node-b) is revoked via another broker, the local
/// pod must not be able to mint a node-b certificate via old grant A or stale signer state.
#[tokio::test]
async fn rv_p3_revoked_replacement_not_resignable_via_old_grant() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-999999999995";
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a"],
        20,
        "jti-rv-p3a-0123456789abcdef",
    )
    .await;
    let b = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        20,
        "jti-rv-p3b-0123456789abcdef",
    )
    .await;
    let work = TempDir::new().unwrap();
    let remote = BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&fx.store) as Arc<dyn Store>,
        SignerClient::new(work.path().join("other-signer.sock"), current_uid()),
        RevokeSpool::open(work.path().join("sp")).unwrap(),
    )
    .unwrap();
    let r = remote
        .owner_revoke(OwnerRevokeRequest {
            actor: "o".into(),
            grant_id: Some(b.grant_id.clone()),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .unwrap();
    assert!(r.flushed && !r.incomplete);
    let mut req = resign_req(pod, "s1", &fx.user_key);
    req.nodes = vec!["node-b".into()];
    let res = fx.service.request_ssh(peer_for(pod), req).await;
    assert!(
        res.is_err(),
        "node-b certificate minted after grant B was revoked: {:?}",
        res.map(|r| (r.grant_id, r.sign.serial, r.sign.approved_nodes))
    );
}

/// P7 (B4): a hung signer must not stall revoke or make a healthy store look degraded.
#[tokio::test]
async fn rv_p7_hung_signer_does_not_stall_owner_revoke() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999996";
    for i in 0..3 {
        fx.store
            .insert_grant(&rv_db_grant(&format!("grt-{i}"), pod, &format!("s{i}")))
            .await
            .unwrap();
    }
    let work = TempDir::new().unwrap();
    let sock = work.path().join("hung.sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let svc = BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&fx.store) as Arc<dyn Store>,
        SignerClient::new(&sock, current_uid()),
        RevokeSpool::open(work.path().join("sp")).unwrap(),
    )
    .unwrap();
    let t = std::time::Instant::now();
    let r = svc
        .owner_revoke(OwnerRevokeRequest {
            actor: "o".into(),
            grant_id: None,
            pod: Some(pod.into()),
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .unwrap();
    let el = t.elapsed();
    assert!(
        el < StdDuration::from_secs(2) && r.flushed,
        "elapsed={el:?} flushed={} (store healthy)",
        r.flushed
    );
}

/// P7b (B4): even when revoking multiple SSH grants against a hung signer, store flush lands
/// first and signer notifications finish within the shared 500ms budget.
#[tokio::test]
async fn rv_p7b_hung_signer_does_not_stall_ssh_owner_revoke() {
    let fx = Fixture::new().await;
    let pod = "99999999-9999-9999-9999-999999999998";
    for i in 0..3 {
        rv_issue(
            &fx,
            pod,
            &format!("s{i}"),
            &["node-a"],
            20,
            &format!("jti-rv-p7b-{i}-0123456789abcdef"),
        )
        .await;
    }
    let work = TempDir::new().unwrap();
    let sock = work.path().join("hung-ssh.sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let svc = BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&fx.store) as Arc<dyn Store>,
        SignerClient::new(&sock, current_uid()),
        RevokeSpool::open(work.path().join("sp")).unwrap(),
    )
    .unwrap();
    let t = std::time::Instant::now();
    let r = svc
        .owner_revoke(OwnerRevokeRequest {
            actor: "o".into(),
            grant_id: None,
            pod: Some(pod.into()),
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .unwrap();
    let el = t.elapsed();
    assert_eq!(r.revoked_grant_ids.len(), 3);
    assert!(
        el < StdDuration::from_secs(2) && r.flushed,
        "elapsed={el:?} flushed={} (store healthy)",
        r.flushed
    );
}

/// P6 (B5): one unattested/unhealthy node must not stop renewal for sessions on healthy nodes.
#[tokio::test]
async fn rv_p6_one_dead_node_blocks_renewal() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-999999999997";
    let init = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        60,
        "jti-rv-p6a-0123456789abcdef",
    )
    .await;
    let tok = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::SshExtend,
        pod,
        "s1",
        vec!["node-a".into(), "node-b".into()],
        60,
        "jti-rv-p6b-0123456789abcdef",
        OffsetDateTime::now_utc(),
    );
    let mut r = resign_req(pod, "s1", &fx.user_key);
    r.nodes = vec!["node-a".into(), "node-b".into()];
    r.minutes = Some(60);
    r.token = Some(tok);
    fx.service.request_ssh(peer_for(pod), r).await.unwrap();
    let mut att = fx
        .store
        .get_node_attestation("node-b")
        .await
        .unwrap()
        .unwrap();
    att.sshd_config_ok = false;
    fx.store.upsert_node_attestation(&att).await.unwrap();
    let work = TempDir::new().unwrap();
    let svc = BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&fx.store) as Arc<dyn Store>,
        SignerClient::new(&fx.signer.socket_path, current_uid()),
        RevokeSpool::open(work.path().join("sp")).unwrap(),
    )
    .unwrap();
    let n = svc
        .resign_expiring_ssh_grants(StdDuration::from_secs(70 * 60))
        .await
        .unwrap();
    assert_eq!(
        n, 1,
        "grant {} not renewed for healthy node-a because node-b is down",
        init.grant_id
    );
}

fn n_fresh_broker(fx: &Fixture, dir: &std::path::Path) -> BrokerService {
    BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&fx.store) as Arc<dyn Store>,
        SignerClient::new(&fx.signer.socket_path, current_uid()),
        RevokeSpool::open(dir.join("sp")).unwrap(),
    )
    .unwrap()
}

fn n_owner(grant: Option<String>, pod: Option<&str>) -> OwnerRevokeRequest {
    OwnerRevokeRequest {
        actor: "o".into(),
        grant_id: grant,
        pod: pod.map(str::to_owned),
        thread_id: None,
        include_descendants: false,
        reason: None,
    }
}

async fn n_tombstoned(fx: &Fixture) -> Vec<u64> {
    fx.store
        .list_revocations_after(0)
        .await
        .unwrap()
        .iter()
        .filter_map(|r| r.serial)
        .collect()
}

/// N1: A{node-a,node-b} replaced by B{node-a}; the owner revokes the POD on the SAME broker.
#[tokio::test]
async fn n1_owner_pod_revoke_covers_superseded_cert() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a1";
    let a = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        60,
        "jti-n1a-0123456789abcdef",
    )
    .await;
    let b = rv_issue(&fx, pod, "s1", &["node-a"], 60, "jti-n1b-0123456789abcdef").await;
    let r = fx
        .service
        .owner_revoke(n_owner(None, Some(pod)))
        .await
        .unwrap();
    assert!(r.flushed && !r.incomplete);
    let t = n_tombstoned(&fx).await;
    assert!(t.contains(&b.sign.serial), "control");
    assert!(
        t.contains(&a.sign.serial),
        "superseded cert serial {} has NO tombstone; revoked={:?} incomplete={}",
        a.sign.serial,
        r.revoked_grant_ids,
        r.incomplete
    );
}

/// N1b: superseding an SSH grant atomically tombstones both its own serials and any `child_serials`.
#[tokio::test]
async fn n1b_superseded_grant_serials_and_child_serials_tombstoned_on_replace() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a2";
    let a = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        60,
        "jti-n1c-0123456789abcdef",
    )
    .await;
    // Record a delegated child serial on grant A before replacement.
    let mut rec_a = fx.store.get_grant(&a.grant_id).await.unwrap().unwrap();
    rec_a.metadata["child_serials"] = serde_json::json!([
        { "serial": 424242_u64, "pod": "child-pod", "thread_id": "thr-child" }
    ]);
    fx.store.update_grant(&rec_a).await.unwrap();

    let b = rv_issue(&fx, pod, "s1", &["node-a"], 60, "jti-n1d-0123456789abcdef").await;
    assert_eq!(
        fx.store
            .get_grant(&a.grant_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        GrantState::Revoked
    );
    assert_eq!(
        fx.store
            .get_grant(&b.grant_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        GrantState::Active
    );
    let t = n_tombstoned(&fx).await;
    assert!(
        t.contains(&a.sign.serial),
        "superseded parent serial {} not tombstoned",
        a.sign.serial
    );
    assert!(
        t.contains(&424242_u64),
        "superseded child serial 424242 not tombstoned"
    );
    assert!(
        !t.contains(&b.sign.serial),
        "active replacement serial {} must not be tombstoned",
        b.sign.serial
    );
}

/// N1c: the pod revokes everything after a broker restart (no in-memory grants).
#[tokio::test]
async fn n1c_pod_revoke_after_restart_covers_superseded_cert() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a3";
    let a = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        60,
        "jti-n1e-0123456789abcdef",
    )
    .await;
    rv_issue(&fx, pod, "s1", &["node-a"], 60, "jti-n1f-0123456789abcdef").await;
    let w = TempDir::new().unwrap();
    let svc = n_fresh_broker(&fx, w.path());
    svc.revoke(peer_for(pod), revoke_req(None, None, None))
        .await
        .unwrap();
    assert!(
        n_tombstoned(&fx).await.contains(&a.sign.serial),
        "superseded cert not tombstoned"
    );
}

/// N1 control: with no replacement, owner revoke covers A.
#[tokio::test]
async fn n1_control_no_replacement() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a4";
    let a = rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        60,
        "jti-n1g-0123456789abcdef",
    )
    .await;
    fx.service
        .owner_revoke(n_owner(None, Some(pod)))
        .await
        .unwrap();
    assert!(n_tombstoned(&fx).await.contains(&a.sign.serial));
}

/// N2: partial renewal must extend healthy node-a without extending unready node-b.
#[tokio::test]
async fn n2_partial_renewal_does_not_extend_unready_node() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a5";
    let nodes = vec!["node-a".to_owned(), "node-b".to_owned()];
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        30,
        "jti-n2a-0123456789abcdef",
    )
    .await;
    let tok = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::SshExtend,
        pod,
        "s1",
        nodes.clone(),
        60,
        "jti-n2b-0123456789abcdef",
        OffsetDateTime::now_utc(),
    );
    let mut r = resign_req(pod, "s1", &fx.user_key);
    r.nodes = nodes;
    r.minutes = Some(60);
    r.token = Some(tok);
    fx.service.request_ssh(peer_for(pod), r).await.unwrap();
    let mut att = fx
        .store
        .get_node_attestation("node-b")
        .await
        .unwrap()
        .unwrap();
    att.sshd_config_ok = false;
    fx.store.upsert_node_attestation(&att).await.unwrap();
    let w = TempDir::new().unwrap();
    let svc = n_fresh_broker(&fx, w.path());
    let before_a = svc.list_grant_expiries("node-a").await.unwrap()[0].expires_at;
    let before_b = svc.list_grant_expiries("node-b").await.unwrap()[0].expires_at;
    tokio::time::sleep(StdDuration::from_millis(2100)).await;
    assert_eq!(
        svc.resign_expiring_ssh_grants(StdDuration::from_secs(70 * 60))
            .await
            .unwrap(),
        1
    );
    let after_a = svc.list_grant_expiries("node-a").await.unwrap()[0].expires_at;
    let after_b = svc.list_grant_expiries("node-b").await.unwrap()[0].expires_at;
    assert!(
        after_a > before_a,
        "healthy node-a did not receive renewed expiry ({before_a} -> {after_a})"
    );
    assert_eq!(
        after_b, before_b,
        "node-b (failed attestation) got a renewal"
    );
}

/// R3: partial renewal of a pre-upgrade grant (no `node_cert_expires_at` map yet) must backfill
/// unready nodes with the old `cert_expires_at` so they do not inherit the raised `cert_expires_at`.
#[tokio::test]
async fn r3_legacy_partial_renewal_does_not_extend_unready_node() {
    let fx = Fixture::with_nodes(&["node-a", "node-b"]).await;
    let pod = "99999999-9999-9999-9999-9999999999a6";
    let nodes = vec!["node-a".to_owned(), "node-b".to_owned()];
    rv_issue(
        &fx,
        pod,
        "s1",
        &["node-a", "node-b"],
        30,
        "jti-r3a-0123456789abcdef",
    )
    .await;
    let tok = make_token(
        &fx.signer.issuer_sk,
        "issuer-1",
        "approval-service",
        fx.deployment_id,
        TokenKind::SshExtend,
        pod,
        "s1",
        nodes.clone(),
        60,
        "jti-r3b-0123456789abcdef",
        OffsetDateTime::now_utc(),
    );
    let mut r = resign_req(pod, "s1", &fx.user_key);
    r.nodes = nodes;
    r.minutes = Some(60);
    r.token = Some(tok);
    fx.service.request_ssh(peer_for(pod), r).await.unwrap();
    let mut att = fx
        .store
        .get_node_attestation("node-b")
        .await
        .unwrap()
        .unwrap();
    att.sshd_config_ok = false;
    fx.store.upsert_node_attestation(&att).await.unwrap();

    let w = TempDir::new().unwrap();
    let st = Arc::new(InMemoryStore::new());
    let mut old = fx
        .store
        .list_active_grants(OffsetDateTime::now_utc())
        .await
        .unwrap()
        .remove(0);
    old.metadata
        .as_object_mut()
        .unwrap()
        .remove("node_cert_expires_at");
    st.insert_grant(&old).await.unwrap();
    for n in ["node-a", "node-b"] {
        let x = fx.store.get_node_attestation(n).await.unwrap().unwrap();
        st.upsert_node_attestation(&x).await.unwrap();
    }
    let svc = BrokerService::new(
        BrokerConfig::new(
            fx.deployment_id,
            fx.signer.issuer_keys.clone(),
            fx.signer.node_keys.clone(),
        ),
        Arc::clone(&st) as Arc<dyn Store>,
        SignerClient::new(&fx.signer.socket_path, current_uid()),
        RevokeSpool::open(w.path().join("sp")).unwrap(),
    )
    .unwrap();
    let before_a = svc.list_grant_expiries("node-a").await.unwrap()[0].expires_at;
    let before_b = svc.list_grant_expiries("node-b").await.unwrap()[0].expires_at;
    tokio::time::sleep(StdDuration::from_millis(2100)).await;
    assert_eq!(
        svc.resign_expiring_ssh_grants(StdDuration::from_secs(70 * 60))
            .await
            .unwrap(),
        1
    );
    let after_a = svc.list_grant_expiries("node-a").await.unwrap()[0].expires_at;
    let after_b = svc.list_grant_expiries("node-b").await.unwrap()[0].expires_at;
    assert!(
        after_a > before_a,
        "healthy node-a did not receive renewed expiry ({before_a} -> {after_a})"
    );
    assert_eq!(
        after_b, before_b,
        "legacy grant node-b (failed attestation) got a renewal"
    );
}
