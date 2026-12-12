//! End-to-end integration tests for `aws-sso-read` wiring between `BrokerService` and `AwsGateServer`.

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use keywarden_aws_gate::{
    AwsCredentialsBackend, AwsGateConfig, AwsGateServer, AwsGateService, AwsProfileConfig,
    InMemoryAwsBackend,
};
use keywarden_broker::{
    AgentRequest, AgentResponse, AgentServer, AgentServerConfig, AwsGateClient, AwsSsoReadRequest,
    BrokerConfig, BrokerError, BrokerService, InMemoryStore, PeerIdentity, RevokeSpool,
    ServiceAccountClaims, ServiceAccountVerifier, SignerClient, StaticPeerIdentityResolver, Store,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::{
    format_utc_rfc3339, sign_token, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing,
    SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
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

#[allow(clippy::too_many_arguments)]
fn make_aws_token(
    signing_key: &SigningKey,
    now: OffsetDateTime,
    pod: &str,
    session: &str,
    account_id: &str,
    role_name: &str,
    region: Option<&str>,
    minutes: u32,
    jti: &str,
) -> String {
    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::AwsSsoRead,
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
        tenant: None,
        secret: None,
        account: None,
        scope: None,
        aws_account_id: Some(account_id.to_owned()),
        aws_role: Some(role_name.to_owned()),
        aws_region: region.map(str::to_owned),
        grant_scope: None,
        thread_id: None,
        target_threads: None,
    };
    sign_token(signing_key, "k1", &claims).expect("sign aws-sso-read token")
}

struct AwsGateHarness {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    signing_key: SigningKey,
    clock: Arc<Mutex<OffsetDateTime>>,
    gate_socket: std::path::PathBuf,
    shutdown_tx: watch::Sender<bool>,
    gate_task: tokio::task::JoinHandle<()>,
}

impl AwsGateHarness {
    async fn start(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));

        let backend = Arc::new(InMemoryAwsBackend::with_credentials(
            "ASIAEXAMPLE000000001",
            "secret-access-key-never-audit-value",
            "session-token-never-audit-value",
            now + Duration::seconds(3600),
        ));

        let profile = AwsProfileConfig {
            name: "audit-ro".to_owned(),
            account_id: "123456789012".to_owned(),
            role_name: "ReadOnlyAudit".to_owned(),
            region: "us-east-1".to_owned(),
            read_only: true,
        };

        let gate_clock = Arc::clone(&clock);
        let gate_service = Arc::new(
            AwsGateService::with_clock(
                AwsGateConfig::new(vec![profile]),
                backend as Arc<dyn AwsCredentialsBackend>,
                Arc::new(move || *gate_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create aws-gate service"),
        );

        let gate_socket = dir.path().join("aws-gate.sock");
        let gate_server =
            AwsGateServer::bind(&gate_socket, current_uid(), gate_service).expect("bind aws-gate");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gate_task = tokio::spawn(async move {
            gate_server
                .serve(shutdown_rx)
                .await
                .expect("serve aws-gate");
        });

        let signing_key = SigningKey::from_bytes(&[17u8; 32]);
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
        cfg.aws_gate = Some(Arc::new(AwsGateClient::new(&gate_socket, current_uid())));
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
            signing_key,
            clock,
            gate_socket,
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
async fn aws_gate_end_to_end_mint_replay_mismatch_and_audit_redaction() {
    let h = AwsGateHarness::start(|_| {}).await;
    let peer = test_peer("pod-aws-1", "agents");

    // 1. Valid AwsSsoRead PASETO token succeeds.
    let token = make_aws_token(
        &h.signing_key,
        h.now(),
        "pod-aws-1",
        "sess-1",
        "123456789012",
        "ReadOnlyAudit",
        Some("us-east-1"),
        15,
        "jti-aws-mint-000000000000001",
    );
    let resp = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-1".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: Some("us-east-1".to_owned()),
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect("mint aws credentials succeeds");
    assert_eq!(resp.account_id, "123456789012");
    assert_eq!(resp.role_name, "ReadOnlyAudit");
    assert_eq!(resp.region, "us-east-1");
    assert_eq!(resp.access_key_id, "ASIAEXAMPLE000000001");
    assert_eq!(
        resp.secret_access_key.as_str(),
        "secret-access-key-never-audit-value"
    );
    assert_eq!(
        resp.session_token.as_str(),
        "session-token-never-audit-value"
    );

    // 2. Replaying the same token is rejected.
    let err = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-1".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: Some("us-east-1".to_owned()),
                token,
                sa_token: None,
            },
        )
        .await
        .expect_err("replayed token must fail");
    assert_eq!(err.code(), "token_spent");

    // 3. Mismatched account_id is rejected.
    let mismatch_token = make_aws_token(
        &h.signing_key,
        h.now(),
        "pod-aws-1",
        "sess-1",
        "123456789012",
        "ReadOnlyAudit",
        Some("us-east-1"),
        15,
        "jti-aws-mismatch-00000000001",
    );
    let err = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-1".to_owned(),
                account_id: "999999999999".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: Some("us-east-1".to_owned()),
                token: mismatch_token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched account_id must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 4. Mismatched role_name is rejected.
    let err = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-1".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "OtherRole".to_owned(),
                region: Some("us-east-1".to_owned()),
                token: mismatch_token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched role_name must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 5. Mismatched region is rejected.
    let err = h
        .service
        .request_aws_sso_read(
            peer,
            AwsSsoReadRequest {
                session: "sess-1".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: Some("eu-west-1".to_owned()),
                token: mismatch_token,
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched region must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 6. Audit record written WITHOUT secret_access_key or session_token.
    let audits = h.store.list_audits().await.expect("list audits");
    let aws_audits: Vec<_> = audits.iter().filter(|a| a.kind == "aws-sso-read").collect();
    assert_eq!(aws_audits.len(), 1);
    let audit_json = serde_json::to_string(&aws_audits).expect("serialize audits");
    assert!(!audit_json.contains("secret-access-key-never-audit-value"));
    assert!(!audit_json.contains("session-token-never-audit-value"));
    assert!(audit_json.contains("ASIAEXAMPLE000000001"));
    assert!(audit_json.contains("123456789012"));
    assert!(audit_json.contains("ReadOnlyAudit"));

    // 7. Broker metrics recorded.
    let prom = h.service.metrics().render_prometheus(None);
    assert!(prom.contains(
        r#"keywarden_request_duration_seconds_count{kind="broker",op="aws_sso_read"} 5"#
    ));

    h.stop().await;
}

#[tokio::test]
async fn aws_gate_fails_closed_when_unconfigured_or_cancelled_or_wrong_sa_or_uid() {
    let h = AwsGateHarness::start(|cfg| {
        cfg.sa_verifier = Some(Arc::new(StaticSaVerifier {
            expected_token: "good-sa-jwt".to_owned(),
            pod_uid: "pod-sa-aws".to_owned(),
            namespace: "agents".to_owned(),
        }));
    })
    .await;
    let peer = test_peer("pod-sa-aws", "agents");

    let token = make_aws_token(
        &h.signing_key,
        h.now(),
        "pod-sa-aws",
        "sess-sa",
        "123456789012",
        "ReadOnlyAudit",
        None,
        15,
        "jti-aws-sa-00000000000000001",
    );

    // Bad SA token fails closed.
    let err = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-sa".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: None,
                token: token.clone(),
                sa_token: Some("bad-sa-jwt".to_owned()),
            },
        )
        .await
        .expect_err("bad sa token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Cancelled approval nonce fails closed.
    h.store
        .cancel_nonce("jti-aws-sa-00000000000000001", "owner", h.now())
        .await
        .expect("cancel nonce");
    let err = h
        .service
        .request_aws_sso_read(
            peer.clone(),
            AwsSsoReadRequest {
                session: "sess-sa".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: None,
                token,
                sa_token: Some("good-sa-jwt".to_owned()),
            },
        )
        .await
        .expect_err("cancelled token must fail");
    assert_eq!(err.code(), "token_cancelled");

    // Wrong expected UID on AwsGateClient fails closed via SO_PEERCRED.
    let wrong_uid = current_uid().wrapping_add(1);
    let bad_client = AwsGateClient::new(&h.gate_socket, wrong_uid);
    let err = bad_client
        .healthz()
        .await
        .expect_err("wrong UID must fail SO_PEERCRED");
    assert_eq!(err.code(), "aws_gate_unavailable");

    // Unconfigured aws_gate fails closed.
    let h_none = AwsGateHarness::start(|cfg| {
        cfg.aws_gate = None;
    })
    .await;
    let tok = make_aws_token(
        &h_none.signing_key,
        h_none.now(),
        "pod-none",
        "sess-none",
        "123456789012",
        "ReadOnlyAudit",
        None,
        15,
        "jti-aws-none-000000000000001",
    );
    let err = h_none
        .service
        .request_aws_sso_read(
            test_peer("pod-none", "agents"),
            AwsSsoReadRequest {
                session: "sess-none".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: None,
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("unconfigured aws_gate must fail closed");
    assert_eq!(err.code(), "config_error");

    h_none.stop().await;
    h.stop().await;
}

#[tokio::test]
async fn agent_unix_socket_rpc_aws_sso_read_round_trip() {
    let h = AwsGateHarness::start(|_| {}).await;
    let resolver = Arc::new(StaticPeerIdentityResolver::new("pod-rpc-aws"));
    let ready = Arc::new(AtomicBool::new(true));
    let agent_cfg = AgentServerConfig::new(h._dir.path(), "a1");
    let server = AgentServer::bind(&agent_cfg, Arc::clone(&h.service), resolver, ready)
        .expect("bind agent server");
    let sock_path = server.pod_socket_path().to_path_buf();
    let (agent_tx, agent_rx) = watch::channel(false);
    let agent_task = tokio::spawn(async move {
        server.serve(agent_rx).await.expect("serve agent");
    });

    let token = make_aws_token(
        &h.signing_key,
        h.now(),
        "pod-rpc-aws",
        "sess-rpc",
        "123456789012",
        "ReadOnlyAudit",
        Some("us-east-1"),
        15,
        "jti-aws-rpc-0000000000000001",
    );
    let resp = agent_rpc(
        &sock_path,
        &AgentRequest::RequestAwsSsoRead(AwsSsoReadRequest {
            session: "sess-rpc".to_owned(),
            account_id: "123456789012".to_owned(),
            role_name: "ReadOnlyAudit".to_owned(),
            region: Some("us-east-1".to_owned()),
            token,
            sa_token: None,
        }),
    )
    .await;

    match resp {
        AgentResponse::AwsSsoRead { ok, aws_sso_read } => {
            assert!(ok);
            assert_eq!(aws_sso_read.account_id, "123456789012");
            assert_eq!(aws_sso_read.role_name, "ReadOnlyAudit");
            assert_eq!(aws_sso_read.region, "us-east-1");
            assert_eq!(aws_sso_read.access_key_id, "ASIAEXAMPLE000000001");
            assert_eq!(
                aws_sso_read.secret_access_key.as_str(),
                "secret-access-key-never-audit-value"
            );
            assert_eq!(
                aws_sso_read.session_token.as_str(),
                "session-token-never-audit-value"
            );
        }
        other => panic!("unexpected AwsSsoRead response: {other:?}"),
    }

    let _ = agent_tx.send(true);
    let _ = agent_task.await;
    h.stop().await;
}
