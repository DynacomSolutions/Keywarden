//! Network labels of SSH grants. A network policy reads them and opens SSH from the pod to exactly
//! the nodes of the grant, so a certificate without its labels reaches no node.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keywarden_broker::{
    BrokerConfig, BrokerError, BrokerService, GrantKind, GrantRecord, InMemoryStore, PeerIdentity,
    PodLabeler, RecordingPodLabeler, RevokeAccessRequest, RevokeRequest, RevokeSpool, SignerClient,
    SshAccessRequest, SshAccessResponse, SshLabels, StaticThreadLineageResolver, Store,
    ThreadLineage,
};
use keywarden_signer::{
    sign_attestation, CaSigner, NodeAttestation, NodeKeyRing, ServerConfig, SignerConfig,
    SignerServer, SignerService, StaticTarget, StaticTargets,
};
use keywarden_token::{
    derive_principal, format_utc_rfc3339, sign_token, GrantScope, TokenClaims, TokenKind,
    TrustedKey, TrustedKeyRing, SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

const DEPLOY: &str = "label-deploy";
const NODES: [&str; 2] = ["node-a", "node-b"];
const STATIC: &str = "static-host";
const OWNER: &str = "example.io/ssh-owner";
const MINUTES: u32 = 30;

type Labels = BTreeMap<String, String>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn peer(pod: &str) -> PeerIdentity {
    PeerIdentity {
        pid: 1,
        uid: uid(),
        gid: uid(),
        pod_uid: pod.to_owned(),
        namespace: Some("agents".to_owned()),
        pod_name: Some(format!("name-of-{pod}")),
        lineage: None,
    }
}

/// The labels that open the network to `nodes`.
fn open(nodes: &[&str]) -> Labels {
    let mut labels: Labels = nodes
        .iter()
        .map(|node| (format!("example.io/ssh-{node}"), "granted".to_owned()))
        .collect();
    labels.insert(OWNER.to_owned(), "keywarden".to_owned());
    labels
}

/// Something that happens at a chosen moment of a test.
struct Action(Pin<Box<dyn Future<Output = ()> + Send>>);

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Action")
    }
}

/// Never ends. Nothing else runs then, so the paused clock jumps to the end of the time limit.
async fn hang() {
    tokio::time::pause();
    std::future::pending::<()>().await;
}

/// Stands in for the Kubernetes API.
#[derive(Debug, Default)]
struct TestLabeler {
    pods: RecordingPodLabeler,
    writes: AtomicUsize,
    /// Errors for the next writes.
    errors: Mutex<VecDeque<BrokerError>>,
    hang: AtomicBool,
    removals_fail: AtomicBool,
    removals_hang: AtomicBool,
    /// Pods that ended. The API refuses each write to them.
    gone: Mutex<BTreeSet<String>>,
    /// Happens once, right before the next write lands.
    before_write: Mutex<Option<Action>>,
}

impl TestLabeler {
    fn fail(&self, times: usize) {
        for _ in 0..times {
            lock(&self.errors).push_back(BrokerError::Io("no API".to_owned()));
        }
    }
}

#[async_trait]
impl PodLabeler for TestLabeler {
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError> {
        self.pods
            .apply_access_label(namespace, pod_uid, pod_name, label_key, label_value)
            .await
    }

    async fn apply_access_labels(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        labels: &Labels,
    ) -> Result<(), BrokerError> {
        if self.hang.load(Ordering::Acquire) {
            hang().await;
        }
        if let Some(err) = lock(&self.errors).pop_front() {
            return Err(err);
        }
        if lock(&self.gone).contains(pod_uid) {
            return Err(BrokerError::ClaimMismatch("the pod ended".to_owned()));
        }
        let before = lock(&self.before_write).take();
        if let Some(Action(run)) = before {
            run.await;
        }
        self.writes.fetch_add(1, Ordering::AcqRel);
        for (key, value) in labels {
            self.apply_access_label(namespace, pod_uid, pod_name, key, value)
                .await?;
        }
        Ok(())
    }

    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
    ) -> Result<(), BrokerError> {
        if self.removals_hang.load(Ordering::Acquire) {
            hang().await;
        }
        if self.removals_fail.load(Ordering::Acquire) {
            return Err(BrokerError::Io("no API".to_owned()));
        }
        self.pods
            .remove_access_label(namespace, pod_uid, pod_name, label_key)
            .await
    }
}

struct Env {
    dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    labeler: Arc<TestLabeler>,
    clock: Arc<Mutex<OffsetDateTime>>,
    issuer: SigningKey,
    issuers: TrustedKeyRing,
    nodes: NodeKeyRing,
    user_key: String,
    tokens: AtomicUsize,
    stop: Arc<AtomicBool>,
    signer: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(signer) = self.signer.take() {
            let _ = signer.join();
        }
    }
}

fn static_targets() -> StaticTargets {
    let target = StaticTarget {
        extra_principals: vec!["ops-user".to_owned()],
        ..StaticTarget::default()
    };
    StaticTargets::new(BTreeMap::from([(STATIC.to_owned(), target)])).expect("static targets")
}

fn ssh_labels() -> SshLabels {
    SshLabels::new(
        "example.io/ssh",
        Some((OWNER.to_owned(), "keywarden".to_owned())),
    )
    .expect("labels")
}

impl Env {
    async fn start() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let clock = Arc::new(Mutex::new(now));
        let state = dir.path().join("signer-state");
        std::fs::create_dir_all(&state).expect("signer state");

        let issuer = SigningKey::from_bytes(&[11; 32]);
        let mut issuers = TrustedKeyRing::new();
        issuers
            .insert(
                TrustedKey::from_bytes(
                    "issuer-1",
                    "approval-service",
                    issuer.verifying_key().to_bytes(),
                )
                .expect("issuer key"),
            )
            .expect("insert issuer key");
        let node_key = SigningKey::from_bytes(&[21; 32]);
        let mut nodes = NodeKeyRing::new();
        for node in NODES {
            nodes
                .insert_bytes(node, node_key.verifying_key().to_bytes())
                .expect("node key");
        }

        let ca = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("ca");
        let ca_path = dir.path().join("ca");
        let ca = ca.to_openssh(ssh_key::LineEnding::LF).expect("ca pem");
        std::fs::write(&ca_path, ca.as_bytes()).expect("write ca");
        let ca = CaSigner::from_file(&ca_path, false).expect("load ca");
        let ca_fingerprint = ca.fingerprint().to_owned();

        let mut cfg = SignerConfig::new(DEPLOY, state, issuers.clone(), nodes.clone());
        cfg.strict_perms = false;
        cfg.static_targets = static_targets();
        let signer_clock = Arc::clone(&clock);
        let signer = SignerService::with_clock(cfg, ca, Arc::new(move || *lock(&signer_clock)))
            .expect("signer");
        let server = SignerServer::bind(
            ServerConfig {
                socket_path: dir.path().join("signer.sock"),
                allowed_broker_uid: uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            Arc::new(signer),
        )
        .expect("bind signer");
        let stop = server.shutdown_handle();
        let signer = std::thread::spawn(move || {
            let _ = server.serve();
        });

        let store = Arc::new(InMemoryStore::new());
        let labeler = Arc::new(TestLabeler::default());
        let service = broker(
            &dir,
            &issuers,
            &nodes,
            &store,
            &labeler,
            &clock,
            Some(ssh_labels()),
        );
        for node in NODES {
            let attestation = NodeAttestation {
                node: node.to_owned(),
                ca_fingerprint: ca_fingerprint.clone(),
                timestamp: format_utc_rfc3339(now).expect("timestamp"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            };
            service
                .submit_attestation(&sign_attestation(&node_key, &attestation).expect("sign"))
                .await
                .expect("attest");
        }
        let user_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("key");
        Self {
            dir,
            service: Arc::new(service),
            store,
            labeler,
            clock,
            issuer,
            issuers,
            nodes,
            user_key: user_key.public_key().to_openssh().expect("public key"),
            tokens: AtomicUsize::new(0),
            stop,
            signer: Some(signer),
        }
    }

    /// Another broker on the same store. Without `labels` it is like one from before the option.
    fn another_broker(&self, labels: Option<SshLabels>) -> BrokerService {
        broker(
            &self.dir,
            &self.issuers,
            &self.nodes,
            &self.store,
            &self.labeler,
            &self.clock,
            labels,
        )
    }

    /// `action` happens once, right before the next label write lands.
    fn before_next_write(&self, action: impl Future<Output = ()> + Send + 'static) {
        *lock(&self.labeler.before_write) = Some(Action(Box::pin(action)));
    }

    /// Every grant of `pod` ends in the store.
    fn end_grants(&self, pod: &'static str) -> impl Future<Output = ()> + Send + 'static {
        let (store, at) = (Arc::clone(&self.store), self.now());
        async move {
            store
                .mark_grants_revoked(pod, None, at)
                .await
                .expect("revoke");
        }
    }

    /// Lets the time of a grant run out.
    fn let_grants_expire(&self) {
        *lock(&self.clock) += Duration::minutes(i64::from(MINUTES) + 1);
    }

    fn now(&self) -> OffsetDateTime {
        *lock(&self.clock)
    }

    /// An approval of the owner. With `thread`, the children of that thread can use the grant too.
    fn approval(
        &self,
        kind: TokenKind,
        pod: &str,
        nodes: &[&str],
        minutes: u32,
        thread: Option<&str>,
    ) -> String {
        let number = self.tokens.fetch_add(1, Ordering::AcqRel);
        let now = self.now();
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: format!("keywarden:{DEPLOY}"),
            kind,
            pod: pod.to_owned(),
            session: format!("session-{pod}"),
            nodes: Some(nodes.iter().map(|node| (*node).to_owned()).collect()),
            minutes,
            jti: format!("jti_ssh_labels_{number:010}"),
            iat: format_utc_rfc3339(now).expect("iat"),
            exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("exp"),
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
            grant_scope: thread.map(|_| GrantScope::ThreadAndChildren),
            thread_id: thread.map(str::to_owned),
            target_threads: None,
        };
        sign_token(&self.issuer, "issuer-1", &claims).expect("sign approval")
    }

    fn request(
        &self,
        pod: &str,
        nodes: &[&str],
        minutes: Option<u32>,
        token: Option<String>,
    ) -> SshAccessRequest {
        SshAccessRequest {
            request_id: None,
            session: format!("session-{pod}"),
            user: derive_principal(pod),
            thread: format!("thread-{pod}"),
            principal: derive_principal(pod),
            public_key: self.user_key.clone(),
            nodes: nodes.iter().map(|node| (*node).to_owned()).collect(),
            minutes,
            token,
            sa_token: None,
        }
    }

    /// The owner approves SSH from `pod` to `nodes`, and the pod redeems it.
    async fn approve(&self, pod: &str, nodes: &[&str]) -> Result<SshAccessResponse, BrokerError> {
        let token = self.approval(TokenKind::Ssh, pod, nodes, MINUTES, None);
        self.service
            .request_ssh(
                peer(pod),
                self.request(pod, nodes, Some(MINUTES), Some(token)),
            )
            .await
    }

    async fn revoke(&self, pod: &str) {
        let request = RevokeAccessRequest {
            kind: "ssh".to_owned(),
            target: None,
            sa_token: None,
        };
        let done = self
            .service
            .revoke_access(peer(pod), request)
            .await
            .expect("revoke");
        assert_eq!(done.revoked_count, 1);
    }

    async fn sweep(&self) -> usize {
        self.service.sweep_stale_labels().await.expect("sweep")
    }

    async fn grant(&self, pod: &str) -> GrantRecord {
        self.store
            .get_active_grant(pod, &format!("session-{pod}"), GrantKind::Ssh, self.now())
            .await
            .expect("read grant")
            .expect("active grant")
    }

    fn labels(&self, pod: &str) -> Labels {
        self.labeler.pods.labels_for_pod("agents", pod)
    }

    fn writes(&self) -> usize {
        self.labeler.writes.load(Ordering::Acquire)
    }

    fn counted(&self, result: &str) -> bool {
        let line = format!("keywarden_ssh_labels_total{{result=\"{result}\"}} 1");
        let text = self.service.metrics().render_prometheus(None);
        text.lines().any(|found| found == line)
    }
}

static SPOOLS: AtomicUsize = AtomicUsize::new(0);

fn broker(
    dir: &TempDir,
    issuers: &TrustedKeyRing,
    nodes: &NodeKeyRing,
    store: &Arc<InMemoryStore>,
    labeler: &Arc<TestLabeler>,
    clock: &Arc<Mutex<OffsetDateTime>>,
    labels: Option<SshLabels>,
) -> BrokerService {
    let threads = ["parent", "child"].map(|name| ThreadLineage {
        thread_id: format!("thread-{name}"),
        parent_thread_id: (name == "child").then(|| "thread-parent".to_owned()),
        root_thread_id: Some("thread-parent".to_owned()),
        ancestor_thread_ids: (name == "child")
            .then(|| "thread-parent".to_owned())
            .into_iter()
            .collect(),
    });
    let mut lineage = StaticThreadLineageResolver::new();
    for (pod, thread) in ["parent", "child"].into_iter().zip(threads) {
        lineage.insert(pod.to_owned(), thread);
    }
    let mut cfg = BrokerConfig::new(DEPLOY, issuers.clone(), nodes.clone());
    cfg.static_targets = static_targets();
    cfg.lineage_resolver = Some(Arc::new(lineage));
    cfg.pod_labeler = Arc::clone(labeler) as Arc<dyn PodLabeler>;
    let spool = SPOOLS.fetch_add(1, Ordering::AcqRel);
    let spool = dir.path().join(format!("spool-{spool}"));
    cfg.ssh_labels = labels;
    let clock = Arc::clone(clock);
    BrokerService::with_clock(
        cfg,
        Arc::clone(store) as Arc<dyn Store>,
        SignerClient::new(dir.path().join("signer.sock"), uid()),
        RevokeSpool::open(spool).expect("spool"),
        Arc::new(move || *lock(&clock)),
    )
    .expect("broker")
}

#[tokio::test]
async fn a_grant_opens_the_network_to_its_nodes_in_one_write() {
    let env = Env::start().await;
    let response = env.approve("pod-1", &NODES).await.expect("grant");
    assert_eq!(env.labels("pod-1"), open(&NODES));
    assert_eq!(env.writes(), 1, "no reader may see only a part");
    assert!(env.counted("ok"));

    // The clean-up finds the labels through the grant.
    let grant = env.grant("pod-1").await;
    assert_eq!(grant.id, response.grant_id);
    let keys: Vec<String> = open(&NODES).into_keys().collect();
    assert_eq!(grant.metadata["label_key"], json!(keys));
    assert_eq!(grant.metadata["namespace"], "agents");
    assert_eq!(grant.metadata["pod_name"], "name-of-pod-1");
}

#[tokio::test]
async fn an_amended_grant_opens_the_network_to_the_added_node() {
    let env = Env::start().await;
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));

    let token = env.approval(TokenKind::SshAmend, "pod-1", &["node-b"], 0, None);
    env.service
        .request_ssh(
            peer("pod-1"),
            env.request("pod-1", &NODES, Some(0), Some(token)),
        )
        .await
        .expect("amend");
    assert_eq!(env.labels("pod-1"), open(&NODES));

    env.revoke("pod-1").await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_static_target_gets_no_label() {
    let env = Env::start().await;
    env.approve("pod-1", &[STATIC]).await.expect("static only");
    assert_eq!(env.labels("pod-1"), Labels::new());
    assert_eq!(env.writes(), 0);
    let grant = env.grant("pod-1").await;
    assert!(grant.metadata.get("label_key").is_none());

    env.approve("pod-2", &["node-a", STATIC])
        .await
        .expect("node and static target");
    assert_eq!(env.labels("pod-2"), open(&["node-a"]));
}

#[tokio::test]
async fn a_pod_without_a_verified_name_keeps_its_approval() {
    let env = Env::start().await;
    let token = env.approval(TokenKind::Ssh, "pod-1", &["node-a"], MINUTES, None);
    let request = env.request("pod-1", &["node-a"], Some(MINUTES), Some(token));
    let mut unnamed = peer("pod-1");
    unnamed.pod_name = None;
    let refused = env
        .service
        .request_ssh(unnamed, request.clone())
        .await
        .expect_err("nobody can open the network for this pod");
    assert_eq!(refused.code(), "unauthorized_peer");

    env.service
        .request_ssh(peer("pod-1"), request)
        .await
        .expect("the approval was not spent");
}

#[tokio::test]
async fn a_failed_label_write_is_repeated_at_once() {
    let env = Env::start().await;
    env.labeler.fail(1);
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));
    assert!(env.counted("ok") && !env.counted("error"));
}

#[tokio::test]
async fn the_sweep_sets_the_labels_that_failed_with_their_grant() {
    let env = Env::start().await;
    env.labeler.fail(3);
    env.approve("pod-1", &["node-a"])
        .await
        .expect("the approval is spent, so the certificate goes out without labels");
    assert_eq!(env.labels("pod-1"), Labels::new());
    assert!(env.counted("error"));

    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new(), "the API is still down");
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));
}

#[tokio::test]
async fn a_restarted_broker_sets_the_labels_that_failed_before() {
    let env = Env::start().await;
    env.labeler.fail(2);
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    assert_eq!(env.labels("pod-1"), Labels::new());

    let restarted = env.another_broker(Some(ssh_labels()));
    restarted.sweep_stale_labels().await.expect("sweep");
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));
}

#[tokio::test]
async fn labels_that_somebody_else_removed_come_back() {
    let env = Env::start().await;
    let nodes = &["node-a"];
    let token = env.approval(TokenKind::Ssh, "parent", nodes, 30, Some("thread-parent"));
    let request = env.request("parent", nodes, Some(MINUTES), Some(token));
    let grant = env.service.request_ssh(peer("parent"), request).await;
    grant.expect("grant of the parent");
    let request = env.request("child", nodes, None, None);
    let shared = env.service.request_ssh(peer("child"), request).await;
    shared.expect("the child uses it");

    for pod in ["parent", "child"] {
        for key in open(nodes).keys() {
            env.labeler
                .pods
                .remove_access_label("agents", pod, None, key)
                .await
                .expect("remove");
        }
        assert_eq!(env.labels(pod), Labels::new());
    }
    env.sweep().await;
    assert_eq!(env.labels("parent"), open(nodes));
    assert_eq!(env.labels("child"), open(nodes));
}

#[tokio::test]
async fn a_pod_that_ended_does_not_stop_the_others() {
    let env = Env::start().await;
    for pod in ["pod-1", "pod-2"] {
        env.labeler.fail(2);
        env.approve(pod, &["node-a"]).await.expect("grant");
        // The sweep goes through the grants by age.
        *lock(&env.clock) += Duration::seconds(1);
    }
    lock(&env.labeler.gone).insert("pod-1".to_owned());
    env.sweep().await;
    assert_eq!(env.labels("pod-2"), open(&["node-a"]));
    let metrics = env.service.metrics().render_prometheus(None);
    assert!(
        !metrics.contains("keywarden_label_sweep_errors_total{"),
        "a pod that ended is no error"
    );
}

#[tokio::test]
async fn a_revoke_that_waits_for_the_store_keeps_the_network_closed() {
    let env = Env::start().await;
    env.labeler.fail(2);
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    env.store.set_offline(true);
    let everything = RevokeRequest {
        session: None,
        grant_id: None,
        serial: None,
        nodes: Vec::new(),
        reason: None,
        sa_token: None,
    };
    let answer = env.service.revoke(peer("pod-1"), everything).await;
    answer.expect("a revoke needs no store");
    env.store.set_offline(false);
    env.grant("pod-1").await;
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_label_write_that_hangs_does_not_hold_the_certificate() {
    let env = Env::start().await;
    env.labeler.hang.store(true, Ordering::Release);
    let start = tokio::time::Instant::now();
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    let waited = start.elapsed();
    tokio::time::resume();
    assert!(waited.as_secs() < 20, "the client waits 30 s: {waited:?}");
    assert!(env.counted("error"));

    env.labeler.hang.store(false, Ordering::Release);
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));
}

#[tokio::test]
async fn a_label_that_failed_is_not_set_after_the_grant_ended() {
    let env = Env::start().await;
    env.labeler.fail(2);
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    env.end_grants("pod-1").await;
    env.sweep().await;
    assert_eq!(env.writes(), 0);
}

#[tokio::test]
async fn a_revoke_closes_the_network_at_once() {
    let env = Env::start().await;
    env.labeler
        .pods
        .seed_label("agents", "pod-1", "app", "worker");
    env.approve("pod-1", &NODES).await.expect("grant");
    env.revoke("pod-1").await;
    let left = Labels::from([("app".to_owned(), "worker".to_owned())]);
    assert_eq!(env.labels("pod-1"), left);
}

#[tokio::test]
async fn the_sweep_closes_the_network_of_an_expired_grant() {
    let env = Env::start().await;
    env.approve("pod-1", &NODES).await.expect("grant");
    assert_eq!(env.sweep().await, 0, "the grant is active");
    env.let_grants_expire();
    assert_eq!(env.sweep().await, 3);
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_revoke_during_the_label_write_wins() {
    let env = Env::start().await;
    env.before_next_write(env.end_grants("pod-1"));
    let refused = env
        .approve("pod-1", &["node-a"])
        .await
        .expect_err("the grant ended");
    assert_eq!(refused.code(), "grant_error");
    assert_eq!(env.labels("pod-1"), Labels::new());
    assert!(env.counted("withdrawn"));
}

/// The sweep that ends the grant comes before its labels, and their own removal fails.
#[tokio::test]
async fn labels_that_land_after_the_sweep_do_not_stay() {
    let env = Env::start().await;
    let (end, service) = (env.end_grants("pod-1"), Arc::clone(&env.service));
    let labeler = Arc::clone(&env.labeler);
    env.before_next_write(async move {
        end.await;
        service.sweep_stale_labels().await.expect("sweep");
        labeler.removals_fail.store(true, Ordering::Release);
    });
    env.approve("pod-1", &["node-a"])
        .await
        .expect_err("the grant ended");
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));

    env.labeler.removals_fail.store(false, Ordering::Release);
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_revoke_during_the_sweep_wins_at_once() {
    let env = Env::start().await;
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let end = env.end_grants("pod-1");
    env.before_next_write(async move {
        end.await;
        // The broker stops now, so the part of the sweep that removes old labels does not run.
        stop.send(true).expect("stop");
    });
    env.service
        .sweep_stale_labels_with_shutdown(stopped)
        .await
        .expect("sweep");
    assert_eq!(env.writes(), 2, "the sweep sets the labels again");
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_check_that_hangs_does_not_hold_the_certificate() {
    let env = Env::start().await;
    env.before_next_write(env.end_grants("pod-1"));
    env.labeler.removals_hang.store(true, Ordering::Release);
    let start = tokio::time::Instant::now();
    let answer = env.approve("pod-1", &["node-a"]).await;
    let waited = start.elapsed();
    tokio::time::resume();
    assert!(waited.as_secs() < 20, "the client waits 30 s: {waited:?}");
    answer.expect("the certificate goes out");

    env.labeler.removals_hang.store(false, Ordering::Release);
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn labels_go_after_an_outage_that_is_longer_than_the_retries() {
    let env = Env::start().await;
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    env.let_grants_expire();
    env.labeler.removals_fail.store(true, Ordering::Release);
    for _ in 0..60 {
        env.sweep().await;
        *lock(&env.clock) += Duration::minutes(1);
    }
    assert_eq!(env.labels("pod-1"), open(&["node-a"]));

    env.labeler.removals_fail.store(false, Ordering::Release);
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

/// Another request read the row before the amendment and writes its old copy after it.
#[tokio::test]
async fn an_old_copy_of_the_row_does_not_lose_a_label() {
    let env = Env::start().await;
    env.approve("pod-1", &["node-a"]).await.expect("grant");
    let (store, old) = (Arc::clone(&env.store), env.grant("pod-1").await);
    env.before_next_write(async move {
        store.update_grant(&old).await.expect("old copy");
    });
    let token = env.approval(TokenKind::SshAmend, "pod-1", &["node-b"], 0, None);
    env.service
        .request_ssh(
            peer("pod-1"),
            env.request("pod-1", &NODES, Some(0), Some(token)),
        )
        .await
        .expect("the approval is spent, so the amendment has to work");
    assert_eq!(env.labels("pod-1"), open(&NODES));

    env.let_grants_expire();
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_resign_opens_the_network_of_a_grant_from_before_the_option() {
    let env = Env::start().await;
    let token = env.approval(TokenKind::Ssh, "pod-1", &NODES, MINUTES, None);
    env.another_broker(None)
        .request_ssh(
            peer("pod-1"),
            env.request("pod-1", &NODES, Some(MINUTES), Some(token)),
        )
        .await
        .expect("grant");
    assert_eq!(env.labels("pod-1"), Labels::new());
    assert_eq!(env.writes(), 0);
    let grant = env.grant("pod-1").await;
    assert!(grant.metadata.get("label_key").is_none());

    env.service
        .request_ssh(
            peer("pod-1"),
            env.request("pod-1", &["node-a"], Some(5), None),
        )
        .await
        .expect("re-sign");
    assert_eq!(env.labels("pod-1"), open(&NODES), "the grant covers both");
    env.let_grants_expire();
    env.sweep().await;
    assert_eq!(env.labels("pod-1"), Labels::new());
}

#[tokio::test]
async fn a_child_agent_has_the_labels_of_its_nodes_for_as_long_as_the_grant() {
    let env = Env::start().await;
    let token = env.approval(
        TokenKind::Ssh,
        "parent",
        &["node-a"],
        MINUTES,
        Some("thread-parent"),
    );
    env.service
        .request_ssh(
            peer("parent"),
            env.request("parent", &["node-a"], Some(MINUTES), Some(token)),
        )
        .await
        .expect("grant of the parent");
    env.service
        .request_ssh(peer("child"), env.request("child", &["node-a"], None, None))
        .await
        .expect("the child uses it");
    assert_eq!(env.labels("child"), open(&["node-a"]));

    // The end of its own grant does not take away what it has through its parent.
    env.approve("child", &["node-b"]).await.expect("own grant");
    assert_eq!(env.labels("child"), open(&NODES));
    env.revoke("child").await;
    assert_eq!(env.labels("child"), open(&["node-a"]));
    env.sweep().await;
    assert_eq!(env.labels("child"), open(&["node-a"]));

    env.revoke("parent").await;
    assert_eq!(env.labels("parent"), Labels::new());
    assert_eq!(env.labels("child"), Labels::new());
}

#[tokio::test]
async fn a_child_agent_reaches_every_node_of_a_grant_from_before_the_option() {
    let env = Env::start().await;
    let token = env.approval(
        TokenKind::Ssh,
        "parent",
        &NODES,
        MINUTES,
        Some("thread-parent"),
    );
    env.another_broker(None)
        .request_ssh(
            peer("parent"),
            env.request("parent", &NODES, Some(MINUTES), Some(token)),
        )
        .await
        .expect("grant of the parent");
    env.service
        .request_ssh(peer("child"), env.request("child", &["node-a"], None, None))
        .await
        .expect("the child uses it");
    assert_eq!(env.labels("child"), open(&NODES));
    assert_eq!(env.labels("parent"), Labels::new());

    env.let_grants_expire();
    env.sweep().await;
    assert_eq!(env.labels("child"), Labels::new());
}

#[test]
fn bad_label_names_are_refused_at_the_start() {
    let owner = |key: &str, value: &str| Some((key.to_owned(), value.to_owned()));
    assert!(SshLabels::new("example.io/ssh", None).is_ok());
    assert!(SshLabels::new("not a label", None).is_err());
    assert!(SshLabels::new("", None).is_err());
    assert!(SshLabels::new("example.io/ssh", owner("not a label", "x")).is_err());
    assert!(SshLabels::new("example.io/ssh", owner(OWNER, "not a value")).is_err());
}
