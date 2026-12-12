//! End-to-end integration tests for `gws-token` wiring between `BrokerService` and `GwsGateServer`.

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    AgentRequest, AgentResponse, AgentServer, AgentServerConfig, BrokerConfig, BrokerError,
    BrokerService, GwsGateClient, GwsTokenRequest, InMemoryStore, PeerIdentity, RevokeSpool,
    ServiceAccountClaims, ServiceAccountVerifier, SignerClient, StaticPeerIdentityResolver, Store,
};
use keywarden_gws_gate::{
    GwsAccessLevel, GwsAccountConfig, GwsGateConfig, GwsGateServer, GwsGateService,
    GwsTokenExchange, InMemoryGwsTokenExchange, PrivateKeyPem, DEFAULT_TOKEN_URI,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::{
    format_utc_rfc3339, sign_token, GwsScope, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing,
    SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn test_rsa_2048_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA-2048 key");
        key.to_pkcs8_pem(LineEnding::LF)
            .expect("encode PKCS#8 PEM")
            .to_string()
    })
}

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
fn make_gws_token(
    signing_key: &SigningKey,
    now: OffsetDateTime,
    pod: &str,
    session: &str,
    account: &str,
    scope: GwsScope,
    minutes: u32,
    jti: &str,
) -> String {
    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::GwsToken,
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
        account: Some(account.to_owned()),
        scope: Some(scope),
        aws_account_id: None,
        aws_role: None,
        aws_region: None,
        grant_scope: None,
        thread_id: None,
        target_threads: None,
    };
    sign_token(signing_key, "k1", &claims).expect("sign gws-token")
}

struct GwsGateHarness {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    signing_key: SigningKey,
    clock: Arc<Mutex<OffsetDateTime>>,
    gate_socket: std::path::PathBuf,
    shutdown_tx: watch::Sender<bool>,
    gate_task: tokio::task::JoinHandle<()>,
}

impl GwsGateHarness {
    async fn start(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));

        let exchange = Arc::new(InMemoryGwsTokenExchange::with_response(
            "ya29.secret-never-audit-token",
            3600,
        ));

        let account = GwsAccountConfig {
            name: "ops-mail".to_owned(),
            email: "ops@example.com".to_owned(),
            client_email: "svc-gws@example-project.iam.gserviceaccount.com".to_owned(),
            private_key_pem: PrivateKeyPem::new(test_rsa_2048_pem()).expect("valid PEM"),
            token_uri: DEFAULT_TOKEN_URI.to_owned(),
            readonly_scopes: vec![
                "https://www.googleapis.com/auth/gmail.readonly".to_owned(),
                "https://www.googleapis.com/auth/calendar.readonly".to_owned(),
            ],
            readwrite_scopes: vec!["https://www.googleapis.com/auth/gmail.modify".to_owned()],
        };

        let gate_clock = Arc::clone(&clock);
        let gate_service = Arc::new(
            GwsGateService::with_clock(
                GwsGateConfig::new(vec![account]),
                exchange as Arc<dyn GwsTokenExchange>,
                Arc::new(move || *gate_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create gws-gate service"),
        );

        let gate_socket = dir.path().join("gws-gate.sock");
        let gate_server =
            GwsGateServer::bind(&gate_socket, current_uid(), gate_service).expect("bind gws-gate");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gate_task = tokio::spawn(async move {
            gate_server
                .serve(shutdown_rx)
                .await
                .expect("serve gws-gate");
        });

        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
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
        cfg.gws_gate = Some(Arc::new(GwsGateClient::new(&gate_socket, current_uid())));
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
async fn gws_gate_end_to_end_mint_replay_mismatch_and_audit_redaction() {
    let h = GwsGateHarness::start(|_| {}).await;
    let peer = test_peer("pod-gws-1", "agents");

    // 1. Valid GwsToken PASETO token succeeds.
    let token = make_gws_token(
        &h.signing_key,
        h.now(),
        "pod-gws-1",
        "sess-1",
        "ops-mail",
        GwsScope::ReadOnly,
        15,
        "jti-gws-mint-000000000000001",
    );
    let resp = h
        .service
        .request_gws_token(
            peer.clone(),
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect("mint gws token succeeds");
    assert_eq!(resp.account, "ops-mail");
    assert_eq!(resp.access, GwsAccessLevel::ReadOnly);
    assert!(resp
        .access_token
        .as_str()
        .starts_with("ya29.secret-never-audit-"));
    assert_eq!(resp.scopes.len(), 2);

    // 2. Replaying the same token is rejected.
    let err = h
        .service
        .request_gws_token(
            peer.clone(),
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token,
                sa_token: None,
            },
        )
        .await
        .expect_err("replayed token must fail");
    assert_eq!(err.code(), "token_spent");

    // 3. Mismatched account is rejected.
    let mismatch_token = make_gws_token(
        &h.signing_key,
        h.now(),
        "pod-gws-1",
        "sess-1",
        "ops-mail",
        GwsScope::ReadOnly,
        15,
        "jti-gws-mismatch-00000000001",
    );
    let err = h
        .service
        .request_gws_token(
            peer.clone(),
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "other-account".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: mismatch_token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched account must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 4. Mismatched access level (requesting ReadWrite with ReadOnly token) is rejected.
    let err = h
        .service
        .request_gws_token(
            peer,
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadWrite,
                token: mismatch_token,
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched access level must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 5. Audit record written WITHOUT access token.
    let audits = h.store.list_audits().await.expect("list audits");
    let gws_audits: Vec<_> = audits.iter().filter(|a| a.kind == "gws-token").collect();
    assert_eq!(gws_audits.len(), 1);
    let audit_json = serde_json::to_string(&gws_audits).expect("serialize audits");
    assert!(!audit_json.contains("ya29.secret-never-audit-"));
    assert!(!audit_json.contains(resp.access_token.as_str()));

    // 6. Broker metrics recorded.
    let prom = h.service.metrics().render_prometheus(None);
    assert!(prom
        .contains(r#"keywarden_request_duration_seconds_count{kind="broker",op="gws_token"} 4"#));

    h.stop().await;
}

#[tokio::test]
async fn gws_gate_fails_closed_when_unconfigured_or_cancelled_or_wrong_sa_or_uid() {
    let h = GwsGateHarness::start(|cfg| {
        cfg.sa_verifier = Some(Arc::new(StaticSaVerifier {
            expected_token: "good-sa-jwt".to_owned(),
            pod_uid: "pod-sa-gws".to_owned(),
            namespace: "agents".to_owned(),
        }));
    })
    .await;
    let peer = test_peer("pod-sa-gws", "agents");

    // Missing SA token fails closed.
    let token = make_gws_token(
        &h.signing_key,
        h.now(),
        "pod-sa-gws",
        "sess-1",
        "ops-mail",
        GwsScope::ReadOnly,
        10,
        "jti-gws-cancel-0000000000001",
    );
    let err = h
        .service
        .request_gws_token(
            peer.clone(),
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("missing SA token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Cancelled jti fails closed.
    h.store
        .cancel_nonce("jti-gws-cancel-0000000000001", "owner cancelled", h.now())
        .await
        .expect("cancel nonce");
    let err = h
        .service
        .request_gws_token(
            peer,
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token,
                sa_token: Some("good-sa-jwt".to_owned()),
            },
        )
        .await
        .expect_err("cancelled token must fail");
    assert_eq!(err.code(), "token_cancelled");

    // Wrong expected UID on GwsGateClient fails closed via SO_PEERCRED.
    let wrong_uid = current_uid().wrapping_add(1);
    let bad_client = GwsGateClient::new(&h.gate_socket, wrong_uid);
    let err = bad_client
        .healthz()
        .await
        .expect_err("mismatched gws-gate UID must fail");
    assert_eq!(err.code(), "gws_gate_unavailable");

    h.stop().await;

    // Unconfigured gws_gate fails closed.
    let h_none = GwsGateHarness::start(|cfg| {
        cfg.gws_gate = None;
    })
    .await;
    let tok = make_gws_token(
        &h_none.signing_key,
        h_none.now(),
        "pod-gws-1",
        "sess-1",
        "ops-mail",
        GwsScope::ReadOnly,
        10,
        "jti-gws-unconf-0000000000001",
    );
    let err = h_none
        .service
        .request_gws_token(
            test_peer("pod-gws-1", "agents"),
            GwsTokenRequest {
                session: "sess-1".to_owned(),
                account: "ops-mail".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("unconfigured gws_gate must fail closed");
    assert_eq!(err.code(), "config_error");
    h_none.stop().await;
}

#[tokio::test]
async fn agent_unix_socket_rpc_gws_token_round_trip() {
    let h = GwsGateHarness::start(|_| {}).await;
    let sock_dir = TempDir::new().expect("sock dir");
    let cfg = AgentServerConfig::new(sock_dir.path(), "broker-pod-gws");
    let ready = Arc::new(AtomicBool::new(true));
    let server = AgentServer::bind(
        &cfg,
        Arc::clone(&h.service),
        Arc::new(StaticPeerIdentityResolver::new("pod-rpc-gws")),
        ready,
    )
    .expect("bind agent server");
    let pod_sock = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        server.serve(rx).await.expect("serve agent");
    });

    let token = make_gws_token(
        &h.signing_key,
        h.now(),
        "pod-rpc-gws",
        "sess-rpc",
        "ops-mail",
        GwsScope::ReadWrite,
        10,
        "jti-gws-rpc-0000000000000001",
    );
    let resp = agent_rpc(
        &pod_sock,
        &AgentRequest::RequestGwsToken(GwsTokenRequest {
            session: "sess-rpc".to_owned(),
            account: "ops-mail".to_owned(),
            access: GwsAccessLevel::ReadWrite,
            token,
            sa_token: None,
        }),
    )
    .await;

    match resp {
        AgentResponse::RequestGwsToken { ok, gws_token } => {
            assert!(ok);
            assert_eq!(gws_token.account, "ops-mail");
            assert_eq!(gws_token.access, GwsAccessLevel::ReadWrite);
            assert!(gws_token
                .access_token
                .as_str()
                .starts_with("ya29.secret-never-audit-"));
            assert_eq!(
                gws_token.scopes,
                vec!["https://www.googleapis.com/auth/gmail.modify".to_owned()]
            );
        }
        other => panic!("unexpected RequestGwsToken response: {other:?}"),
    }

    let _ = tx.send(true);
    let _ = task.await;
    h.stop().await;
}
