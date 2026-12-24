//! Integration tests for broker self-canary probing and `keywarden_canary_*` metrics.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    probe_agent_status_canary, AgentServer, AgentServerConfig, BrokerConfig, BrokerError,
    BrokerService, InMemoryStore, PeerIdentity, RevokeAccessRequest, RevokeRequest, RevokeSpool,
    ServiceAccountClaims, ServiceAccountVerifier, SignerClient, SshAccessRequest,
    StaticPeerIdentityResolver,
};
use keywarden_signer::{
    CaSigner, NodeKeyRing, ServerConfig, SignerConfig, SignerServer, SignerService,
};
use keywarden_token::{TrustedKey, TrustedKeyRing};
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use tokio::sync::watch;

const DEPLOY: &str = "canary-deploy";
const SELF_POD_UID: &str = "p1";

#[derive(Debug)]
struct RejectAllSaVerifier;

impl ServiceAccountVerifier for RejectAllSaVerifier {
    fn verify(&self, _token: &str) -> Result<ServiceAccountClaims, BrokerError> {
        Err(BrokerError::UnauthorizedPeer(
            "reject-all verifier".to_owned(),
        ))
    }
}

fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn start_test_signer(work: &TempDir) -> (std::path::PathBuf, std::thread::JoinHandle<()>) {
    let issuer_signing = SigningKey::from_bytes(&[7u8; 32]);
    let mut issuer_keys = TrustedKeyRing::new();
    issuer_keys
        .insert(
            TrustedKey::from_bytes("kid-1", "issuer", issuer_signing.verifying_key().to_bytes())
                .expect("issuer key"),
        )
        .expect("insert issuer key");

    let node_keys = NodeKeyRing::new();
    let ca_key = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).expect("ca key");
    let ca = CaSigner::from_private_key(ca_key).expect("ca signer");
    let state_dir = work.path().join("signer-state");
    std::fs::create_dir_all(&state_dir).expect("create signer state dir");
    let signer_sock = work.path().join("signer.sock");

    let mut signer_cfg = SignerConfig::new(DEPLOY, state_dir, issuer_keys, node_keys);
    signer_cfg.strict_perms = false;
    let signer_svc = Arc::new(SignerService::new(signer_cfg, ca).expect("signer service"));
    let server = SignerServer::bind(
        ServerConfig {
            socket_path: signer_sock.clone(),
            allowed_broker_uid: current_euid(),
            strict_perms: false,
            enable_seccomp: false,
        },
        signer_svc,
    )
    .expect("bind signer");

    let handle = std::thread::spawn(move || {
        let _ = server.serve();
    });
    (signer_sock, handle)
}

fn make_broker_service(
    work: &TempDir,
    signer_sock: &std::path::Path,
    self_pod_uid: Option<&str>,
    with_sa_verifier: bool,
) -> Arc<BrokerService> {
    let issuer_signing = SigningKey::from_bytes(&[7u8; 32]);
    let mut issuer_keys = TrustedKeyRing::new();
    issuer_keys
        .insert(
            TrustedKey::from_bytes("kid-1", "issuer", issuer_signing.verifying_key().to_bytes())
                .expect("issuer key"),
        )
        .expect("insert issuer key");

    let mut cfg = BrokerConfig::new(DEPLOY, issuer_keys, NodeKeyRing::new());
    cfg.self_pod_uid = self_pod_uid.map(str::to_owned);
    if with_sa_verifier {
        cfg.sa_verifier = Some(Arc::new(RejectAllSaVerifier));
    }

    let store = Arc::new(InMemoryStore::new());
    let signer = SignerClient::new(signer_sock, current_euid());
    let spool = RevokeSpool::open(work.path().join("spool")).expect("open spool");
    Arc::new(BrokerService::new(cfg, store, signer, spool).expect("broker service"))
}

fn self_peer(pod_uid: &str) -> PeerIdentity {
    PeerIdentity {
        pid: std::process::id(),
        uid: current_euid(),
        gid: current_euid(),
        pod_uid: pod_uid.to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    }
}

#[tokio::test]
async fn real_socket_self_canary_succeeds_with_sa_verifier_and_tracks_failure() {
    let work = TempDir::new().expect("tempdir");
    let (signer_sock, _signer_thread) = start_test_signer(&work);
    let service = make_broker_service(&work, &signer_sock, Some(SELF_POD_UID), true);

    let ready = Arc::new(AtomicBool::new(false));
    let agent_cfg = AgentServerConfig::new(work.path(), SELF_POD_UID);
    let resolver = StaticPeerIdentityResolver::new(SELF_POD_UID).into_arc();
    let agent_server = AgentServer::bind(&agent_cfg, Arc::clone(&service), resolver, ready)
        .expect("bind agent server");
    let pod_sock = agent_server.pod_socket_path().to_path_buf();
    agent_server
        .publish_after_warm_readiness()
        .await
        .expect("publish agent socket");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(agent_server.serve(shutdown_rx));

    // Success path over the real Unix socket with sa_verifier enabled.
    let ok = probe_agent_status_canary(&pod_sock, Duration::from_secs(5)).await;
    assert!(ok, "self-canary status probe must succeed");
    service.metrics().record_canary(ok, 1_700_000_500);

    let metrics_ok = service.render_metrics().await;
    assert!(metrics_ok.contains("keywarden_canary_success 1\n"));
    assert!(metrics_ok.contains("keywarden_canary_last_success_timestamp_seconds 1700000500\n"));
    assert!(!metrics_ok.contains("keywarden_canary_success{"));
    assert!(!metrics_ok.contains("keywarden_canary_last_success_timestamp_seconds{"));

    // Failure path: unreachable socket returns false and preserves prior timestamp.
    let missing_ok = probe_agent_status_canary(
        &work.path().join("does-not-exist.sock"),
        Duration::from_secs(1),
    )
    .await;
    assert!(!missing_ok);
    service.metrics().record_canary(missing_ok, 1_700_000_560);

    let metrics_fail = service.render_metrics().await;
    assert!(metrics_fail.contains("keywarden_canary_success 0\n"));
    assert!(metrics_fail.contains("keywarden_canary_last_success_timestamp_seconds 1700000500\n"));
    assert!(!metrics_fail.contains("1700000560"));

    // Failure path: signer socket removed causes status_inner to fail over the real socket.
    std::fs::remove_file(&signer_sock).expect("remove signer socket");
    let signer_down_ok = probe_agent_status_canary(&pod_sock, Duration::from_secs(5)).await;
    assert!(
        !signer_down_ok,
        "self-canary must fail when signer is unreachable"
    );

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
}

#[tokio::test]
async fn self_canary_rejects_mismatched_pid_uid_pod_uid_and_non_status_ops() {
    let work = TempDir::new().expect("tempdir");
    let (signer_sock, _signer_thread) = start_test_signer(&work);
    let service = make_broker_service(&work, &signer_sock, Some(SELF_POD_UID), true);
    let service_no_uid = make_broker_service(&work, &signer_sock, None, true);

    // Positive control: exact self peer succeeds on `status` without sa_token.
    service
        .status(self_peer(SELF_POD_UID), None)
        .await
        .expect("self peer status must succeed");

    // Different PID (matching uid and pod_uid).
    let mut wrong_pid = self_peer(SELF_POD_UID);
    wrong_pid.pid = std::process::id().wrapping_add(1);
    let err = service
        .status(wrong_pid, None)
        .await
        .expect_err("wrong pid must be rejected");
    assert_eq!(err.code(), "unauthorized_peer");

    // Different UID (matching pid and pod_uid).
    let mut wrong_uid = self_peer(SELF_POD_UID);
    wrong_uid.uid = current_euid().wrapping_add(1);
    let err = service
        .status(wrong_uid, None)
        .await
        .expect_err("wrong uid must be rejected");
    assert_eq!(err.code(), "unauthorized_peer");

    // Different pod_uid (matching pid and uid).
    let wrong_pod = self_peer("other-pod-uid");
    let err = service
        .status(wrong_pod, None)
        .await
        .expect_err("wrong pod_uid must be rejected");
    assert_eq!(err.code(), "unauthorized_peer");

    // Missing self_pod_uid fails closed even when pid and uid match.
    let err = service_no_uid
        .status(self_peer(SELF_POD_UID), None)
        .await
        .expect_err("missing self_pod_uid must fail closed");
    assert_eq!(err.code(), "unauthorized_peer");

    // Non-status ops MUST still reject the self-canary peer without sa_token.
    let err = service
        .revoke(
            self_peer(SELF_POD_UID),
            RevokeRequest {
                session: None,
                grant_id: Some("grant-1".to_owned()),
                serial: None,
                nodes: Vec::new(),
                reason: Some("test".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("revoke must still require sa_token");
    assert_eq!(err.code(), "unauthorized_peer");

    let err = service
        .revoke_access(
            self_peer(SELF_POD_UID),
            RevokeAccessRequest {
                kind: "ssh".to_owned(),
                target: Some("node-a".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("revoke_access must still require sa_token");
    assert_eq!(err.code(), "unauthorized_peer");

    let err = service
        .request_ssh(
            self_peer(SELF_POD_UID),
            SshAccessRequest {
                session: "s".to_owned(),
                user: "u".to_owned(),
                thread: "t".to_owned(),
                principal: "p".to_owned(),
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI".to_owned(),
                nodes: vec!["n".to_owned()],
                minutes: None,
                token: None,
                request_id: None,
                sa_token: None,
            },
        )
        .await
        .expect_err("request_ssh must still require sa_token");
    assert_eq!(err.code(), "unauthorized_peer");
}
