//! Broker and signer integration for static targets (targets without a node daemon).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use keywarden_broker::{
    BrokerConfig, BrokerError, BrokerService, InMemoryStore, NodeAttestationRecord, PeerIdentity,
    RevokeSpool, SignerClient, SshAccessRequest, SshAccessResponse, Store,
};
use keywarden_signer::{
    sign_attestation, CaSigner, NodeAttestation, NodeKeyRing, ServerConfig, SignerConfig,
    SignerServer, SignerService, StaticTarget, StaticTargets,
};
use keywarden_token::{
    format_utc_rfc3339, sign_token, SpendOutcome, TokenClaims, TokenKind, TrustedKey,
    TrustedKeyRing, SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use ssh_key::{Algorithm, Certificate, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

const DEPLOY: &str = "static-deploy";
const POD: &str = "pod-uid-1";
const OPS: &str = "static-ops";
const DBG: &str = "static-debug";

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn targets() -> StaticTargets {
    StaticTargets::new(BTreeMap::from([
        (
            DBG.to_owned(),
            StaticTarget {
                extra_principals: vec!["debug-user".into()],
                ..StaticTarget::default()
            },
        ),
        (
            OPS.to_owned(),
            StaticTarget {
                extra_principals: vec!["ops-role".into()],
                exclusive: true,
                max_minutes: Some(15),
                allow_extension: false,
                ..StaticTarget::default()
            },
        ),
    ]))
    .expect("targets")
}

struct Env {
    _dir: TempDir,
    socket: std::path::PathBuf,
    ca_fp: String,
    issuer_sk: SigningKey,
    node_sk: SigningKey,
    issuers: TrustedKeyRing,
    nodes: NodeKeyRing,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Env {
    fn start(signer_targets: StaticTargets) -> Self {
        let dir = TempDir::new().expect("tmp");
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).expect("state");
        let socket = dir.path().join("signer.sock");
        let issuer_sk = SigningKey::from_bytes(&[11; 32]);
        let node_sk = SigningKey::from_bytes(&[21; 32]);
        let mut issuers = TrustedKeyRing::new();
        let k = TrustedKey::from_bytes(
            "issuer-1",
            "approval-service",
            issuer_sk.verifying_key().to_bytes(),
        )
        .expect("key");
        issuers.insert(k).expect("insert");
        let mut nodes = NodeKeyRing::new();
        nodes
            .insert_bytes("node-a", node_sk.verifying_key().to_bytes())
            .expect("node key");
        let ca = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("ca");
        let ca_path = dir.path().join("ca");
        std::fs::write(
            &ca_path,
            ca.to_openssh(ssh_key::LineEnding::LF)
                .expect("pem")
                .as_bytes(),
        )
        .expect("write ca");
        let ca = CaSigner::from_file(&ca_path, false).expect("load ca");
        let ca_fp = ca.fingerprint().to_owned();
        let mut cfg = SignerConfig::new(DEPLOY, state, issuers.clone(), nodes.clone());
        cfg.strict_perms = false;
        cfg.static_targets = signer_targets;
        let service = Arc::new(SignerService::new(cfg, ca).expect("signer"));
        let server = SignerServer::bind(
            ServerConfig {
                socket_path: socket.clone(),
                allowed_broker_uid: uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            service,
        )
        .expect("bind");
        let shutdown = server.shutdown_handle();
        let handle = std::thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            _dir: dir,
            socket,
            ca_fp,
            issuer_sk,
            node_sk,
            issuers,
            nodes,
            shutdown,
            handle: Some(handle),
        }
    }

    fn broker(&self, broker_targets: StaticTargets) -> (BrokerService, Arc<InMemoryStore>) {
        let mut cfg = BrokerConfig::new(DEPLOY, self.issuers.clone(), self.nodes.clone());
        cfg.static_targets = broker_targets;
        let store = Arc::new(InMemoryStore::new());
        let spool = RevokeSpool::open(self._dir.path().join("spool")).expect("spool");
        let svc = BrokerService::new(
            cfg,
            Arc::clone(&store) as Arc<dyn Store>,
            SignerClient::new(&self.socket, uid()),
            spool,
        )
        .expect("broker");
        (svc, store)
    }

    async fn attest_node_a(&self, store: &InMemoryStore) {
        let now = OffsetDateTime::now_utc();
        let token = sign_attestation(
            &self.node_sk,
            &NodeAttestation {
                node: "node-a".into(),
                ca_fingerprint: self.ca_fp.clone(),
                timestamp: format_utc_rfc3339(now).expect("ts"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .expect("att");
        store
            .upsert_node_attestation(&NodeAttestationRecord {
                node: "node-a".into(),
                token,
                ca_fingerprint: self.ca_fp.clone(),
                attested_at: now,
                expires_at: now + Duration::minutes(5),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
                updated_at: now,
            })
            .await
            .expect("upsert");
    }

    fn token(&self, kind: TokenKind, nodes: &[&str], minutes: u32, jti: &str) -> String {
        let now = OffsetDateTime::now_utc();
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".into(),
            aud: format!("keywarden:{DEPLOY}"),
            kind,
            pod: POD.into(),
            session: "sess-1".into(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: format!("{jti:_<24}"),
            iat: format_utc_rfc3339(now).expect("iat"),
            exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("exp"),
            approver: "owner-test".into(),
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
        sign_token(&self.issuer_sk, "issuer-1", &claims).expect("token")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn peer() -> PeerIdentity {
    PeerIdentity {
        pid: 1,
        uid: uid(),
        gid: 0,
        pod_uid: POD.to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    }
}

fn request(
    key: &str,
    nodes: &[&str],
    minutes: Option<u32>,
    token: Option<String>,
) -> SshAccessRequest {
    SshAccessRequest {
        request_id: None,
        session: "sess-1".into(),
        user: pod_principal(),
        thread: "thread-1".into(),
        principal: pod_principal(),
        public_key: key.to_owned(),
        nodes: nodes.iter().map(|s| (*s).to_owned()).collect(),
        minutes,
        token,
        sa_token: None,
    }
}

fn user_key() -> String {
    PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519)
        .expect("key")
        .public_key()
        .to_openssh()
        .expect("pub")
}

fn cert_principals(r: &SshAccessResponse) -> Vec<String> {
    Certificate::from_openssh(&r.sign.certificate)
        .expect("cert")
        .valid_principals()
        .to_vec()
}

#[tokio::test]
async fn static_target_is_signed_without_attestation_and_carries_extra_principals() {
    let env = Env::start(targets());
    let (svc, _store) = env.broker(targets());
    let key = user_key();
    let tok = env.token(TokenKind::Ssh, &[DBG], 30, "jti-static-debug");
    let r = svc
        .request_ssh(peer(), request(&key, &[DBG], Some(30), Some(tok)))
        .await
        .expect("static target signs");
    assert_eq!(
        cert_principals(&r),
        [pod_principal().as_str(), "debug-user"]
    );
    assert_eq!(r.sign.principals, [pod_principal().as_str(), "debug-user"]);
}

#[tokio::test]
async fn normal_node_still_needs_attestation_and_is_unaffected() {
    let env = Env::start(targets());
    let (svc, store) = env.broker(targets());
    let key = user_key();
    let tok = env.token(TokenKind::Ssh, &["node-a"], 60, "jti-normal-first");
    let err = svc
        .request_ssh(peer(), request(&key, &["node-a"], Some(60), Some(tok)))
        .await
        .expect_err("no attestation, no certificate");
    assert!(matches!(err, BrokerError::NodeError(_)));

    env.attest_node_a(&store).await;
    let tok = env.token(TokenKind::Ssh, &["node-a"], 60, "jti-normal-second");
    let r = svc
        .request_ssh(peer(), request(&key, &["node-a"], Some(60), Some(tok)))
        .await
        .expect("attested node signs");
    assert_eq!(cert_principals(&r), [pod_principal().as_str()]);
    assert_eq!(r.sign.valid_before - r.sign.valid_after, 3600);
    let ext = env.token(TokenKind::SshExtend, &["node-a"], 30, "jti-normal-extend");
    svc.request_ssh(peer(), request(&key, &["node-a"], Some(30), Some(ext)))
        .await
        .expect("normal node extends");
}

#[tokio::test]
async fn exclusive_target_combined_is_refused_before_the_token_is_spent() {
    let env = Env::start(targets());
    let (svc, store) = env.broker(targets());
    env.attest_node_a(&store).await;
    let key = user_key();
    let jti = format!("{:_<24}", "jti-exclusive-mixed");
    let tok = env.token(TokenKind::Ssh, &["node-a", OPS], 15, "jti-exclusive-mixed");
    let err = svc
        .request_ssh(peer(), request(&key, &["node-a", OPS], Some(15), Some(tok)))
        .await
        .expect_err("exclusive target combined");
    assert!(matches!(err, BrokerError::TargetPolicy(_)));
    assert_eq!(err.code(), "target_policy");
    let outcome = store
        .spend_nonce(&jti, "probe", OffsetDateTime::now_utc())
        .await
        .expect("spend");
    assert!(
        matches!(outcome, SpendOutcome::Spent),
        "token must stay unspent"
    );

    let tok = env.token(TokenKind::Ssh, &[OPS], 15, "jti-exclusive-alone");
    let r = svc
        .request_ssh(peer(), request(&key, &[OPS], Some(15), Some(tok)))
        .await
        .expect("exclusive target alone");
    assert_eq!(cert_principals(&r), [pod_principal().as_str(), "ops-role"]);
    assert_eq!(r.sign.valid_before - r.sign.valid_after, 900);
}

#[tokio::test]
async fn ttl_cap_and_extension_rule_are_enforced() {
    let env = Env::start(targets());
    let (svc, _store) = env.broker(targets());
    let key = user_key();
    let tok = env.token(TokenKind::Ssh, &[OPS], 30, "jti-ttl-over");
    let err = svc
        .request_ssh(peer(), request(&key, &[OPS], Some(30), Some(tok)))
        .await
        .expect_err("30 minutes is over the cap");
    assert!(matches!(err, BrokerError::TargetPolicy(_)));

    let tok = env.token(TokenKind::Ssh, &[OPS], 10, "jti-ttl-ok");
    svc.request_ssh(peer(), request(&key, &[OPS], Some(10), Some(tok)))
        .await
        .expect("within cap");
    let ext = env.token(TokenKind::SshExtend, &[OPS], 5, "jti-ttl-extend");
    let err = svc
        .request_ssh(peer(), request(&key, &[OPS], Some(5), Some(ext)))
        .await
        .expect_err("extension refused");
    assert!(matches!(err, BrokerError::TargetPolicy(_)));
}

#[tokio::test]
async fn signer_enforces_the_rules_even_when_the_broker_has_none() {
    // The broker has no static targets: the signer is the authority.
    let env = Env::start(targets());
    let (svc, store) = env.broker(StaticTargets::default());
    env.attest_node_a(&store).await;
    let key = user_key();
    // The broker still wants an attestation for a target it does not know.
    store
        .upsert_node_attestation(&NodeAttestationRecord {
            node: OPS.into(),
            token: "x".into(),
            ca_fingerprint: env.ca_fp.clone(),
            attested_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc() + Duration::minutes(5),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("upsert");
    let tok = env.token(TokenKind::Ssh, &[OPS], 30, "jti-signer-cap");
    let err = svc
        .request_ssh(peer(), request(&key, &[OPS], Some(30), Some(tok)))
        .await
        .expect_err("signer refuses the life");
    assert_eq!(err.code(), "target_policy");
    assert!(matches!(err, BrokerError::SignerFailed { .. }));
}

#[tokio::test]
async fn broker_bypass_alone_does_not_make_the_signer_sign() {
    // The broker declares the target static. The signer does not.
    let env = Env::start(StaticTargets::default());
    let (svc, _store) = env.broker(targets());
    let key = user_key();
    let tok = env.token(TokenKind::Ssh, &[DBG], 30, "jti-no-signer-rule");
    let err = svc
        .request_ssh(peer(), request(&key, &[DBG], Some(30), Some(tok)))
        .await
        .expect_err("signer demands attestation");
    assert_eq!(err.code(), "attestation_failed");
}

#[tokio::test]
async fn refused_amend_and_extend_leave_the_token_unspent() {
    let env = Env::start(targets());
    let (svc, store) = env.broker(targets());
    env.attest_node_a(&store).await;
    let key = user_key();
    let tok = env.token(TokenKind::Ssh, &[OPS], 10, "jti-unspent-base");
    svc.request_ssh(peer(), request(&key, &[OPS], Some(10), Some(tok)))
        .await
        .expect("exclusive grant");

    // Amending a normal node onto an exclusive grant is refused.
    let amend = env.token(TokenKind::SshAmend, &["node-a"], 0, "jti-unspent-amend");
    let err = svc
        .request_ssh(peer(), request(&key, &[OPS, "node-a"], None, Some(amend)))
        .await
        .expect_err("amend refused");
    assert_eq!(err.code(), "target_policy");
    // Extending a grant whose target forbids it is refused.
    let ext = env.token(TokenKind::SshExtend, &[OPS], 5, "jti-unspent-extend");
    let err = svc
        .request_ssh(peer(), request(&key, &[OPS], Some(5), Some(ext)))
        .await
        .expect_err("extend refused");
    assert_eq!(err.code(), "target_policy");

    for jti in ["jti-unspent-amend", "jti-unspent-extend"] {
        let outcome = store
            .spend_nonce(&format!("{jti:_<24}"), "probe", OffsetDateTime::now_utc())
            .await
            .expect("spend");
        assert!(
            matches!(outcome, SpendOutcome::Spent),
            "{jti} stays unspent"
        );
    }
}

fn pod_principal() -> String {
    keywarden_token::derive_principal("pod-uid-1")
}
