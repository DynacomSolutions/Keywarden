//! End-to-end integration tests for `cloudwarden-secret` wiring between `BrokerService` and `SecretsGateServer`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    AgentRequest, AgentResponse, AgentServer, AgentServerConfig, BrokerConfig, BrokerError,
    BrokerService, CloudwardenSecretRequest, InMemoryStore, PeerIdentity, RevokeSpool,
    SecretsGateClient, ServiceAccountClaims, ServiceAccountVerifier, SignerClient,
    StaticPeerIdentityResolver, Store,
};
use keywarden_secrets_gate::{
    InMemorySecretsBackend, PodToken, SecretAction, SecretValue, SecretsBackend, SecretsGateConfig,
    SecretsGateServer, SecretsGateService,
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

fn make_secret_token(
    signing_key: &SigningKey,
    now: OffsetDateTime,
    pod: &str,
    session: &str,
    secret_claim: &str,
    minutes: u32,
    jti: &str,
) -> String {
    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:test-deploy".to_owned(),
        kind: TokenKind::CloudwardenSecret,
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
        secret: Some(secret_claim.to_owned()),
        account: None,
        scope: None,
        aws_account_id: None,
        aws_role: None,
        aws_region: None,
        grant_scope: None,
        thread_id: None,
        target_threads: None,
    };
    sign_token(signing_key, "k1", &claims).expect("sign cloudwarden-secret token")
}

struct SecretsGateHarness {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    backend: Arc<InMemorySecretsBackend>,
    signing_key: SigningKey,
    clock: Arc<Mutex<OffsetDateTime>>,
    gate_socket: std::path::PathBuf,
    shutdown_tx: watch::Sender<bool>,
    gate_task: tokio::task::JoinHandle<()>,
}

impl SecretsGateHarness {
    async fn start(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));

        let backend = Arc::new(InMemorySecretsBackend::new());
        backend.seed_secret("billing", "API_KEY", "super-secret-api-key-value");
        backend.seed_secret("billing", "WEBHOOK_SECRET", "super-secret-webhook-value");

        let gate_clock = Arc::clone(&clock);
        let gate_service = Arc::new(
            SecretsGateService::with_clock(
                SecretsGateConfig::default(),
                Arc::clone(&backend) as Arc<dyn SecretsBackend>,
                Arc::new(move || *gate_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create secrets-gate service"),
        );

        let gate_socket = dir.path().join("secrets-gate.sock");
        let gate_server = SecretsGateServer::bind(&gate_socket, current_uid(), gate_service)
            .expect("bind secrets-gate");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gate_task = tokio::spawn(async move {
            gate_server
                .serve(shutdown_rx)
                .await
                .expect("serve secrets-gate");
        });

        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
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
        cfg.secrets_gate = Some(Arc::new(SecretsGateClient::new(
            &gate_socket,
            current_uid(),
        )));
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
async fn secrets_gate_end_to_end_read_write_replay_mismatch_and_audit_redaction() {
    let h = SecretsGateHarness::start(|_| {}).await;
    let peer = test_peer("pod-sec-1", "agents");
    let pod_token_raw = "projected-pod-jwt-never-audit-me";

    // 1. Valid CloudwardenSecret PASETO token succeeds for read.
    let token = make_secret_token(
        &h.signing_key,
        h.now(),
        "pod-sec-1",
        "sess-1",
        "billing/API_KEY,WEBHOOK_SECRET",
        10,
        "jti-secret-read-000000000001",
    );
    let resp = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned(), "WEBHOOK_SECRET".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::new(),
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect("secret read succeeds");
    assert_eq!(resp.action, SecretAction::Read);
    assert_eq!(resp.project, "billing");
    assert_eq!(
        resp.secrets.get("API_KEY").map(SecretValue::as_str),
        Some("super-secret-api-key-value")
    );
    assert_eq!(
        resp.secrets.get("WEBHOOK_SECRET").map(SecretValue::as_str),
        Some("super-secret-webhook-value")
    );

    // 2. Replaying the same token is rejected.
    let err = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned(), "WEBHOOK_SECRET".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::new(),
                token,
                sa_token: None,
            },
        )
        .await
        .expect_err("replayed token must fail");
    assert_eq!(err.code(), "token_spent");

    // 3. Mismatched project is rejected without burning the nonce.
    let mismatch_token = make_secret_token(
        &h.signing_key,
        h.now(),
        "pod-sec-1",
        "sess-1",
        "billing/API_KEY",
        10,
        "jti-secret-mismatch-00000001",
    );
    let err = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "other-project".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::new(),
                token: mismatch_token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched project must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 4. Mismatched keys are rejected.
    let err = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["OTHER_KEY".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::new(),
                token: mismatch_token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("mismatched keys must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 5. Write action without explicit write: prefix is rejected.
    let err = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Write,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::from([("API_KEY".to_owned(), SecretValue::new("new-val"))]),
                token: mismatch_token,
                sa_token: None,
            },
        )
        .await
        .expect_err("write without write: prefix must fail");
    assert_eq!(err.code(), "claim_mismatch");

    // 6. Explicit write: token succeeds and updates backend.
    let write_token = make_secret_token(
        &h.signing_key,
        h.now(),
        "pod-sec-1",
        "sess-1",
        "write:billing/NEW_TOKEN",
        10,
        "jti-secret-write-00000000001",
    );
    let write_resp = h
        .service
        .request_cloudwarden_secret(
            peer,
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Write,
                project: "billing".to_owned(),
                keys: vec!["NEW_TOKEN".to_owned()],
                pod_token: PodToken::new(pod_token_raw),
                values: BTreeMap::from([(
                    "NEW_TOKEN".to_owned(),
                    SecretValue::new("written-secret-never-audit-me"),
                )]),
                token: write_token,
                sa_token: None,
            },
        )
        .await
        .expect("secret write succeeds");
    assert_eq!(write_resp.action, SecretAction::Write);
    assert_eq!(write_resp.written, vec!["NEW_TOKEN".to_owned()]);
    assert_eq!(
        h.backend
            .get_secret("billing", "NEW_TOKEN")
            .as_ref()
            .map(SecretValue::as_str),
        Some("written-secret-never-audit-me")
    );

    // 7. Audit records exist and NEVER contain secret values or pod tokens.
    let audits = h.store.list_audits().await.expect("list audits");
    let sec_audits: Vec<_> = audits
        .iter()
        .filter(|a| a.kind == "cloudwarden-secret")
        .collect();
    assert_eq!(sec_audits.len(), 2);
    let audit_json = serde_json::to_string(&sec_audits).expect("serialize audits");
    assert!(!audit_json.contains("super-secret-api-key-value"));
    assert!(!audit_json.contains("super-secret-webhook-value"));
    assert!(!audit_json.contains("written-secret-never-audit-me"));
    assert!(!audit_json.contains(pod_token_raw));

    // 8. Broker metrics recorded.
    let prom = h.service.metrics().render_prometheus(None);
    assert!(prom.contains(
        r#"keywarden_request_duration_seconds_count{kind="broker",op="cloudwarden_secret"} 6"#
    ));

    h.stop().await;
}

#[tokio::test]
async fn secrets_gate_fails_closed_when_unconfigured_or_cancelled_or_wrong_sa_or_uid() {
    let h = SecretsGateHarness::start(|cfg| {
        cfg.sa_verifier = Some(Arc::new(StaticSaVerifier {
            expected_token: "good-sa-jwt".to_owned(),
            pod_uid: "pod-sa-sec".to_owned(),
            namespace: "agents".to_owned(),
        }));
    })
    .await;
    let peer = test_peer("pod-sa-sec", "agents");

    // Missing SA token fails closed.
    let token = make_secret_token(
        &h.signing_key,
        h.now(),
        "pod-sa-sec",
        "sess-1",
        "billing/API_KEY",
        10,
        "jti-secret-cancel-0000000001",
    );
    let err = h
        .service
        .request_cloudwarden_secret(
            peer.clone(),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt"),
                values: BTreeMap::new(),
                token: token.clone(),
                sa_token: None,
            },
        )
        .await
        .expect_err("missing SA token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Cancelled jti fails closed.
    h.store
        .cancel_nonce("jti-secret-cancel-0000000001", "owner cancelled", h.now())
        .await
        .expect("cancel nonce");
    let err = h
        .service
        .request_cloudwarden_secret(
            peer,
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt"),
                values: BTreeMap::new(),
                token,
                sa_token: Some("good-sa-jwt".to_owned()),
            },
        )
        .await
        .expect_err("cancelled token must fail");
    assert_eq!(err.code(), "token_cancelled");

    // Wrong expected UID on SecretsGateClient fails closed via SO_PEERCRED.
    let wrong_uid = current_uid().wrapping_add(1);
    let bad_client = SecretsGateClient::new(&h.gate_socket, wrong_uid);
    let err = bad_client
        .healthz()
        .await
        .expect_err("mismatched secrets-gate UID must fail");
    assert_eq!(err.code(), "secrets_gate_unavailable");

    h.stop().await;

    // Unconfigured secrets_gate fails closed.
    let h_none = SecretsGateHarness::start(|cfg| {
        cfg.secrets_gate = None;
    })
    .await;
    let tok = make_secret_token(
        &h_none.signing_key,
        h_none.now(),
        "pod-sec-1",
        "sess-1",
        "billing/API_KEY",
        10,
        "jti-secret-unconf-0000000001",
    );
    let err = h_none
        .service
        .request_cloudwarden_secret(
            test_peer("pod-sec-1", "agents"),
            CloudwardenSecretRequest {
                session: "sess-1".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt"),
                values: BTreeMap::new(),
                token: tok,
                sa_token: None,
            },
        )
        .await
        .expect_err("unconfigured secrets_gate must fail closed");
    assert_eq!(err.code(), "config_error");
    h_none.stop().await;
}

#[tokio::test]
async fn agent_unix_socket_rpc_cloudwarden_secret_round_trip() {
    let h = SecretsGateHarness::start(|_| {}).await;
    let sock_dir = TempDir::new().expect("sock dir");
    let cfg = AgentServerConfig::new(sock_dir.path(), "broker-pod-sec");
    let ready = Arc::new(AtomicBool::new(true));
    let server = AgentServer::bind(
        &cfg,
        Arc::clone(&h.service),
        Arc::new(StaticPeerIdentityResolver::new("pod-rpc-sec")),
        ready,
    )
    .expect("bind agent server");
    let pod_sock = server.pod_socket_path().to_path_buf();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        server.serve(rx).await.expect("serve agent");
    });

    let token = make_secret_token(
        &h.signing_key,
        h.now(),
        "pod-rpc-sec",
        "sess-rpc",
        "billing/API_KEY",
        10,
        "jti-secret-rpc-0000000000001",
    );
    let resp = agent_rpc(
        &pod_sock,
        &AgentRequest::RequestCloudwardenSecret(Box::new(CloudwardenSecretRequest {
            session: "sess-rpc".to_owned(),
            action: SecretAction::Read,
            project: "billing".to_owned(),
            keys: vec!["API_KEY".to_owned()],
            pod_token: PodToken::new("pod-rpc-jwt"),
            values: BTreeMap::new(),
            token,
            sa_token: None,
        })),
    )
    .await;

    match resp {
        AgentResponse::RequestCloudwardenSecret {
            ok,
            cloudwarden_secret,
        } => {
            assert!(ok);
            assert_eq!(cloudwarden_secret.project, "billing");
            assert_eq!(
                cloudwarden_secret
                    .secrets
                    .get("API_KEY")
                    .map(SecretValue::as_str),
                Some("super-secret-api-key-value")
            );
        }
        other => panic!("unexpected RequestCloudwardenSecret response: {other:?}"),
    }

    let _ = tx.send(true);
    let _ = task.await;
    h.stop().await;
}
