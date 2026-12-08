//! Tests for auto-approved `metrics-scrape` grants, `revoke_access`, and pod label coexistence.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use keywarden_broker::{
    AgentRequest, AgentResponse, AgentServer, AgentServerConfig, BrokerConfig, BrokerError,
    BrokerService, GrantKind, GrantState, InMemoryStore, KubePodLabeler, KubePodLabelerConfig,
    LabelOp, MetricsScrapeRequest, PeerIdentity, RecordingPodLabeler, RevokeAccessRequest,
    RevokeSpool, ServiceAccountClaims, ServiceAccountVerifier, SignerClient,
    StaticPeerIdentityResolver, Store,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::TrustedKeyRing;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;

fn test_peer(pod_uid: &str, namespace: &str) -> PeerIdentity {
    PeerIdentity {
        pid: 4242,
        uid: 1000,
        gid: 1000,
        pod_uid: pod_uid.to_owned(),
        namespace: Some(namespace.to_owned()),
        pod_name: Some("worker-0".to_owned()),
        lineage: None,
    }
}

struct TestBroker {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    labeler: Arc<RecordingPodLabeler>,
    clock: Arc<Mutex<OffsetDateTime>>,
}

impl TestBroker {
    fn build(configure: impl FnOnce(&mut BrokerConfig)) -> Self {
        let store = Arc::new(InMemoryStore::new());
        let served = Arc::clone(&store) as Arc<dyn Store>;
        Self::build_over(store, served, configure)
    }

    /// Builds a broker that serves `served`, a wrapper over `store`.
    fn build_over(
        store: Arc<InMemoryStore>,
        served: Arc<dyn Store>,
        configure: impl FnOnce(&mut BrokerConfig),
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let spool = RevokeSpool::open(dir.path().join("spool")).expect("open spool");
        let labeler = Arc::new(RecordingPodLabeler::new());
        let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
        cfg.metrics_targets = BTreeMap::from([
            ("app".to_owned(), vec![9090, 9100]),
            ("db".to_owned(), vec![9187]),
            ("cache".to_owned(), vec![9121]),
        ]);
        cfg.pod_labeler = Arc::clone(&labeler) as Arc<dyn keywarden_broker::PodLabeler>;
        configure(&mut cfg);

        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));
        let clock_ref = Arc::clone(&clock);
        let signer = SignerClient::new(dir.path().join("unused-signer.sock"), 0);
        let service = Arc::new(
            BrokerService::with_clock(
                cfg,
                served,
                signer,
                spool,
                Arc::new(move || *clock_ref.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("create broker service"),
        );

        Self {
            _dir: dir,
            service,
            store,
            labeler,
            clock,
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        *guard += delta;
    }

    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Store wrapper that revokes the pod's grants through the session path just before the next
/// `revoke_grant`, to model a revoke that commits between the list and the by-ID revoke.
#[derive(Debug)]
struct RacingStore {
    inner: Arc<InMemoryStore>,
    race_revoke: AtomicBool,
    /// Fails the Nth `revoke_grant` call (1 based) with a retryable error. Zero means never.
    fail_call: std::sync::atomic::AtomicUsize,
    calls: std::sync::atomic::AtomicUsize,
}

macro_rules! racing_store_impl {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait::async_trait]
        impl Store for RacingStore {
            async fn revoke_grant(
                &self,
                grant_id: &str,
                pod: &str,
                at: OffsetDateTime,
                reason: &str,
                event: Option<&keywarden_broker::store::NewGrantEvent>,
                audit: Option<&keywarden_broker::store::NewAuditRecord>,
            ) -> Result<Option<keywarden_broker::store::GrantRecord>, BrokerError> {
                let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                if call == self.fail_call.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(BrokerError::StoreUnavailable("injected timeout".to_owned()));
                }
                if self.race_revoke.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    self.inner
                        .mark_grants_revoked(pod, None, at)
                        .await
                        .expect("racing revoke");
                }
                self.inner
                    .revoke_grant(grant_id, pod, at, reason, event, audit)
                    .await
            }
            $(async fn $name(&self, $($arg: $ty),*) -> $ret { self.inner.$name($($arg),*).await })*
        }
    };
}

racing_store_impl! {
    get_node_attestation(node: &str) -> Result<Option<keywarden_broker::NodeAttestationRecord>, BrokerError>;
    ping() -> Result<(), BrokerError>;
    spend_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<keywarden_token::SpendOutcome, BrokerError>;
    spend_shadow_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<keywarden_token::SpendOutcome, BrokerError>;
    cancel_nonce(jti: &str, reason: &str, at: OffsetDateTime) -> Result<(), BrokerError>;
    insert_grant(grant: &keywarden_broker::store::GrantRecord) -> Result<(), BrokerError>;
    update_grant(grant: &keywarden_broker::store::GrantRecord) -> Result<(), BrokerError>;
    get_active_grant(pod: &str, session: &str, kind: GrantKind, now: OffsetDateTime) -> Result<Option<keywarden_broker::store::GrantRecord>, BrokerError>;
    list_active_grants_for_pod(pod: &str, now: OffsetDateTime) -> Result<Vec<keywarden_broker::store::GrantRecord>, BrokerError>;
    count_active_grants_by_kind(now: OffsetDateTime) -> Result<Vec<(GrantKind, u64)>, BrokerError>;
    mark_grants_revoked(pod: &str, session: Option<&str>, at: OffsetDateTime) -> Result<Vec<keywarden_broker::store::GrantRecord>, BrokerError>;
    append_grant_event(event: &keywarden_broker::store::NewGrantEvent) -> Result<keywarden_broker::store::GrantEvent, BrokerError>;
    list_grant_events(grant_id: &str) -> Result<Vec<keywarden_broker::store::GrantEvent>, BrokerError>;
    record_revocation(revocation: &keywarden_broker::store::NewRevocation) -> Result<keywarden_broker::store::RevocationRecord, BrokerError>;
    list_revocations_after(last_id: i64) -> Result<Vec<keywarden_broker::store::RevocationRecord>, BrokerError>;
    upsert_node_attestation(attestation: &keywarden_broker::NodeAttestationRecord) -> Result<(), BrokerError>;
    list_node_attestations() -> Result<Vec<keywarden_broker::NodeAttestationRecord>, BrokerError>;
    append_audit(audit: &keywarden_broker::store::NewAuditRecord) -> Result<keywarden_broker::store::AuditRecord, BrokerError>;
    list_audits() -> Result<Vec<keywarden_broker::store::AuditRecord>, BrokerError>;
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
async fn metrics_scrape_happy_path_persists_grant_audit_and_label() {
    let env = TestBroker::build(|_| {});
    let peer = test_peer("pod-1", "agents");

    let resp = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: None,
                reason: "investigate latency spike".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("metrics scrape succeeds");

    assert!(resp.grant_id.starts_with("grt-"));
    assert_eq!(resp.target, "app");
    assert_eq!(resp.ports, vec![9090, 9100]);
    assert_eq!(resp.label_key, "keywarden.io/access-metrics-app");

    // Verify grant persisted in store with kind = metrics-scrape and target in nodes.
    let active = env
        .store
        .list_active_grants_for_pod("pod-1", env.now())
        .await
        .expect("list grants");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, resp.grant_id);
    assert_eq!(active[0].kind, GrantKind::MetricsScrape);
    assert_eq!(active[0].nodes, vec!["app".to_owned()]);
    assert_eq!(active[0].state, GrantState::Active);
    assert_eq!(active[0].expires_at, env.now() + Duration::minutes(15));

    // Verify audit record persisted.
    let audits = env.store.list_audits().await.expect("list audits");
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].kind, "metrics-scrape");
    assert_eq!(audits[0].action, "issue");
    assert_eq!(audits[0].pod.as_deref(), Some("pod-1"));
    assert_eq!(audits[0].result, "ok");

    // Verify label applied.
    let labels = env.labeler.labels_for_pod("agents", "pod-1");
    assert_eq!(
        labels
            .get("keywarden.io/access-metrics-app")
            .map(String::as_str),
        Some("granted")
    );
    assert_eq!(
        env.labeler.ops(),
        vec![LabelOp::Apply {
            namespace: "agents".to_owned(),
            pod_uid: "pod-1".to_owned(),
            label_key: "keywarden.io/access-metrics-app".to_owned(),
            label_value: "granted".to_owned(),
        }]
    );

    // Verify broker request metric recorded.
    let prom = env.service.metrics().render_prometheus(None);
    assert!(
        prom.contains(
            r#"keywarden_request_duration_seconds_count{kind="broker",op="metrics_scrape"} 1"#
        ),
        "expected metrics_scrape latency counter in:\n{prom}"
    );
}

#[tokio::test]
async fn metrics_scrape_refuses_unknown_target_empty_reason_and_invalid_duration() {
    let env = TestBroker::build(|cfg| {
        cfg.metrics_max_minutes = 30;
    });
    let peer = test_peer("pod-1", "agents");

    // Unknown target.
    let err = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "unknown".to_owned(),
                minutes: Some(10),
                reason: "check metrics".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("unknown target must fail");
    assert_eq!(err.code(), "invalid_request");

    // Empty / whitespace reason.
    let err = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(10),
                reason: "   ".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("empty reason must fail");
    assert_eq!(err.code(), "invalid_request");

    // Reason longer than 256 chars.
    let err = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(10),
                reason: "a".repeat(257),
                sa_token: None,
            },
        )
        .await
        .expect_err("overlong reason must fail");
    assert_eq!(err.code(), "invalid_request");

    // Duration 0.
    let err = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(0),
                reason: "check metrics".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("zero minutes must fail");
    assert_eq!(err.code(), "invalid_request");

    // Duration over cap.
    let err = env
        .service
        .request_metrics_scrape(
            peer,
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(31),
                reason: "check metrics".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("minutes over cap must fail");
    assert_eq!(err.code(), "invalid_request");

    assert!(env.labeler.ops().is_empty(), "no labels applied on error");
}

#[tokio::test]
async fn metrics_scrape_fails_closed_when_no_targets_configured() {
    let env = TestBroker::build(|cfg| {
        cfg.metrics_targets.clear();
    });
    let err = env
        .service
        .request_metrics_scrape(
            test_peer("pod-1", "agents"),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(5),
                reason: "check metrics".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("empty targets must fail closed");
    assert_eq!(err.code(), "invalid_request");
}

#[tokio::test]
async fn metrics_scrape_enforces_concurrent_target_cap_per_pod() {
    let env = TestBroker::build(|cfg| {
        cfg.metrics_max_targets = 2;
    });
    let pod1 = test_peer("pod-1", "agents");
    let pod2 = test_peer("pod-2", "agents");

    env.service
        .request_metrics_scrape(
            pod1.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(15),
                reason: "scrape app".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("first target succeeds");

    env.service
        .request_metrics_scrape(
            pod1.clone(),
            MetricsScrapeRequest {
                target: "db".to_owned(),
                minutes: Some(15),
                reason: "scrape db".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("second target succeeds");

    // Third distinct target for pod-1 must be refused.
    let err = env
        .service
        .request_metrics_scrape(
            pod1.clone(),
            MetricsScrapeRequest {
                target: "cache".to_owned(),
                minutes: Some(15),
                reason: "scrape cache".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("third concurrent target must fail");
    assert_eq!(err.code(), "grant_error");

    // Different pod keeps its own concurrent target budget.
    env.service
        .request_metrics_scrape(
            pod2,
            MetricsScrapeRequest {
                target: "cache".to_owned(),
                minutes: Some(15),
                reason: "scrape cache from pod-2".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("second pod unaffected");

    // Revoking one target on pod-1 frees a slot.
    env.service
        .revoke_access(
            pod1.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke app");

    env.service
        .request_metrics_scrape(
            pod1,
            MetricsScrapeRequest {
                target: "cache".to_owned(),
                minutes: Some(15),
                reason: "scrape cache after revoke".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("slot freed after revoke");
}

#[tokio::test]
async fn metrics_scrape_enforces_hourly_rate_limit_and_resets_after_one_hour() {
    let env = TestBroker::build(|cfg| {
        cfg.metrics_per_hour = 2;
    });
    let pod1 = test_peer("pod-1", "agents");

    for i in 0..2 {
        env.service
            .request_metrics_scrape(
                pod1.clone(),
                MetricsScrapeRequest {
                    target: "app".to_owned(),
                    minutes: Some(5),
                    reason: format!("scrape #{i}"),
                    sa_token: None,
                },
            )
            .await
            .expect("within hourly limit");
    }

    // Third request in the same hour is refused even after revoking active grants.
    env.service
        .revoke_access(
            pod1.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("revoke");

    let err = env
        .service
        .request_metrics_scrape(
            pod1.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(5),
                reason: "third in same hour".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("hourly cap must fail");
    assert_eq!(err.code(), "grant_error");

    // Advance clock past 1 hour: quota resets.
    env.advance(Duration::minutes(61));
    env.service
        .request_metrics_scrape(
            pod1,
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(5),
                reason: "after window reset".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("succeeds after 1 hour");
}

#[tokio::test]
async fn revoke_access_removes_only_revoked_target_label_and_preserves_other_labels() {
    let env = TestBroker::build(|cfg| {
        cfg.access_label_prefix = "example.io/access".to_owned();
    });
    let peer = test_peer("pod-coexist", "agents");

    // Pre-existing unrelated pod label must never be removed.
    env.labeler
        .seed_label("agents", "pod-coexist", "app", "agent-worker");

    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(15),
                reason: "check app".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("grant app");

    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "db".to_owned(),
                minutes: Some(15),
                reason: "check db".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("grant db");

    // Revoke only "app": "db" and unrelated "app=agent-worker" must remain.
    let revoked = env
        .service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke app");
    assert_eq!(revoked.revoked_count, 1);

    let labels = env.labeler.labels_for_pod("agents", "pod-coexist");
    assert_eq!(labels.get("app").map(String::as_str), Some("agent-worker"));
    assert_eq!(
        labels
            .get("example.io/access-metrics-db")
            .map(String::as_str),
        Some("granted")
    );
    assert!(!labels.contains_key("example.io/access-metrics-app"));

    // Revoke remaining metrics-scrape grants (target = None).
    let revoked_all = env
        .service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("revoke all remaining");
    assert_eq!(revoked_all.revoked_count, 1);

    let labels_after = env.labeler.labels_for_pod("agents", "pod-coexist");
    assert_eq!(
        labels_after.get("app").map(String::as_str),
        Some("agent-worker")
    );
    assert!(!labels_after.contains_key("example.io/access-metrics-db"));

    // Unknown access kind fails closed.
    let err = env
        .service
        .revoke_access(
            peer,
            RevokeAccessRequest {
                kind: "nonexistent-kind".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect_err("unknown kind must fail");
    assert_eq!(err.code(), "invalid_request");

    let prom = env.service.metrics().render_prometheus(None);
    assert!(
        prom.contains(
            r#"keywarden_request_duration_seconds_count{kind="broker",op="revoke_access"} 3"#
        ),
        "expected revoke_access latency counter in:\n{prom}"
    );
}

#[tokio::test]
async fn metrics_scrape_and_revoke_enforce_sa_verifier_when_configured() {
    let env = TestBroker::build(|cfg| {
        cfg.sa_verifier = Some(Arc::new(StaticSaVerifier {
            expected_token: "valid-sa".to_owned(),
            pod_uid: "pod-sa".to_owned(),
            namespace: "verified-ns".to_owned(),
        }));
    });
    let peer = PeerIdentity {
        pid: 100,
        uid: 1000,
        gid: 1000,
        pod_uid: "pod-sa".to_owned(),
        namespace: None,
        pod_name: None,
        lineage: None,
    };

    // Missing SA token refused.
    let err = env
        .service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(5),
                reason: "check app".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect_err("missing sa_token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Valid SA token succeeds and uses verified namespace for pod labeler.
    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(5),
                reason: "check app".to_owned(),
                sa_token: Some("valid-sa".to_owned()),
            },
        )
        .await
        .expect("valid sa_token succeeds");

    let labels = env.labeler.labels_for_pod("verified-ns", "pod-sa");
    assert_eq!(
        labels
            .get("keywarden.io/access-metrics-app")
            .map(String::as_str),
        Some("granted")
    );

    // Revoke without SA token refused.
    let err = env
        .service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("revoke without sa_token must fail");
    assert_eq!(err.code(), "unauthorized_peer");

    // Revoke with valid SA token removes label in verified namespace.
    let resp = env
        .service
        .revoke_access(
            peer,
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: Some("valid-sa".to_owned()),
            },
        )
        .await
        .expect("revoke with sa_token succeeds");
    assert_eq!(resp.revoked_count, 1);
    assert!(env
        .labeler
        .labels_for_pod("verified-ns", "pod-sa")
        .is_empty());
}

#[tokio::test]
async fn unix_socket_rpc_metrics_scrape_and_revoke_access_end_to_end() {
    let env = TestBroker::build(|_| {});
    env.labeler
        .seed_label("agents", "pod-rpc-1", "unrelated", "keep-me");

    let agent_cfg = AgentServerConfig::new(env._dir.path(), "b1");
    let ready = Arc::new(AtomicBool::new(true));
    let resolver = StaticPeerIdentityResolver::new("pod-rpc-1")
        .with_metadata("agents", "worker-1")
        .into_arc();
    let server = AgentServer::bind(&agent_cfg, Arc::clone(&env.service), resolver, ready)
        .expect("bind agent server");
    let sock_path = server.pod_socket_path().to_path_buf();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    // 1. Request metrics-scrape over Unix socket.
    let resp = agent_rpc(
        &sock_path,
        &AgentRequest::RequestMetricsScrape(MetricsScrapeRequest {
            target: "app".to_owned(),
            minutes: Some(10),
            reason: "rpc integration check".to_owned(),
            sa_token: None,
        }),
    )
    .await;

    let grant_id = match resp {
        AgentResponse::RequestMetricsScrape { ok, metrics_scrape } => {
            assert!(ok);
            assert_eq!(metrics_scrape.target, "app");
            assert_eq!(metrics_scrape.ports, vec![9090, 9100]);
            assert_eq!(metrics_scrape.label_key, "keywarden.io/access-metrics-app");
            metrics_scrape.grant_id
        }
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(grant_id.starts_with("grt-"));
    assert_eq!(
        env.labeler
            .labels_for_pod("agents", "pod-rpc-1")
            .get("keywarden.io/access-metrics-app")
            .map(String::as_str),
        Some("granted")
    );

    // 2. Unknown target returns invalid_request error envelope.
    let err_resp = agent_rpc(
        &sock_path,
        &AgentRequest::RequestMetricsScrape(MetricsScrapeRequest {
            target: "missing".to_owned(),
            minutes: None,
            reason: "should fail".to_owned(),
            sa_token: None,
        }),
    )
    .await;
    match err_resp {
        AgentResponse::Error { ok, code, .. } => {
            assert!(!ok);
            assert_eq!(code, "invalid_request");
        }
        other => panic!("expected error response, got: {other:?}"),
    }

    // 3. Revoke access over Unix socket.
    let revoke_resp = agent_rpc(
        &sock_path,
        &AgentRequest::RevokeAccess(RevokeAccessRequest {
            kind: "metrics-scrape".to_owned(),
            target: Some("app".to_owned()),
            sa_token: None,
        }),
    )
    .await;
    match revoke_resp {
        AgentResponse::RevokeAccess { ok, revoke_access } => {
            assert!(ok);
            assert_eq!(revoke_access.revoked_count, 1);
        }
        other => panic!("unexpected revoke_access response: {other:?}"),
    }

    let remaining = env.labeler.labels_for_pod("agents", "pod-rpc-1");
    assert_eq!(
        remaining.get("unrelated").map(String::as_str),
        Some("keep-me")
    );
    assert!(!remaining.contains_key("keywarden.io/access-metrics-app"));

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
    assert!(!sock_path.exists());
}

#[tokio::test]
async fn broker_with_kube_pod_labeler_patches_and_removes_individual_labels() {
    use serde_json::{json, Value};
    use std::time::Duration as StdDuration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock kube api");
    let addr = listener.local_addr().expect("mock addr");
    let patches: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let patches_bg = Arc::clone(&patches);

    let pod_uid = "12345678-90ab-cdef-1234-567890abcdef";
    let resp_body = json!({
        "metadata": {
            "name": "worker-0",
            "namespace": "agents",
            "uid": pod_uid
        }
    })
    .to_string();

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let path = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body).await;
            }
            let parsed: Value = serde_json::from_slice(&body).expect("valid patch json");
            patches_bg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((path, parsed));

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });

    let token_dir = TempDir::new().expect("token dir");
    let token_path = token_dir.path().join("token");
    std::fs::write(&token_path, "broker-sa-token").expect("write token");

    let kube_labeler = Arc::new(
        KubePodLabeler::new(KubePodLabelerConfig {
            api_base_url: format!("http://{addr}"),
            token_path,
            ca_cert_path: None,
            timeout: StdDuration::from_secs(5),
        })
        .expect("create KubePodLabeler"),
    );

    let env = TestBroker::build(|cfg| {
        cfg.pod_labeler = kube_labeler;
    });
    let peer = test_peer(pod_uid, "agents");

    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(15),
                reason: "check app latency".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("grant app metrics");

    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "db".to_owned(),
                minutes: Some(15),
                reason: "check db latency".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("grant db metrics");

    let revoked = env
        .service
        .revoke_access(
            peer,
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke app metrics");
    assert_eq!(revoked.revoked_count, 1);

    server.abort();

    let recorded = patches.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0].0, "/api/v1/namespaces/agents/pods/worker-0");
    assert_eq!(
        recorded[0].1,
        json!({
            "metadata": {
                "uid": "12345678-90ab-cdef-1234-567890abcdef",
                "labels": {"keywarden.io/access-metrics-app": "granted"}
            }
        })
    );
    assert_eq!(recorded[1].0, "/api/v1/namespaces/agents/pods/worker-0");
    assert_eq!(
        recorded[1].1,
        json!({
            "metadata": {
                "uid": "12345678-90ab-cdef-1234-567890abcdef",
                "labels": {"keywarden.io/access-metrics-db": "granted"}
            }
        })
    );
    assert_eq!(recorded[2].0, "/api/v1/namespaces/agents/pods/worker-0");
    assert_eq!(
        recorded[2].1,
        json!({
            "metadata": {
                "uid": "12345678-90ab-cdef-1234-567890abcdef",
                "labels": {"keywarden.io/access-metrics-app": null}
            }
        })
    );
}

#[tokio::test]
async fn revoke_access_ssh_tombstones_every_serial_stored_on_the_grant() {
    let env = TestBroker::build(|_| {});
    let now = env.now();
    let grant = keywarden_broker::store::GrantRecord {
        id: "ssh-grant-1".to_owned(),
        kind: GrantKind::Ssh,
        pod: "pod-1".to_owned(),
        session: "sess-1".to_owned(),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::hours(1),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![11, 12, 13],
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    };
    env.store.insert_grant(&grant).await.expect("insert grant");

    let res = env
        .service
        .revoke_access(
            test_peer("pod-1", "agents"),
            RevokeAccessRequest {
                kind: "ssh".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("revoke ssh access");
    assert_eq!(res.revoked_count, 1);

    let stored = env
        .store
        .list_active_grants_for_pod("pod-1", now)
        .await
        .expect("list");
    assert!(stored.is_empty(), "the grant is no longer active");
    let recs = env
        .store
        .list_revocations_after(0)
        .await
        .expect("revocations");
    for serial in [11, 12, 13] {
        assert!(
            recs.iter()
                .any(|r| r.grant_id == "ssh-grant-1" && r.serial == Some(serial)),
            "serial {serial} has no tombstone"
        );
    }
    assert!(recs.iter().all(|r| r.nodes == vec!["node-a".to_owned()]));

    // A second revoke finds no active grant and adds no tombstone.
    let again = env
        .service
        .revoke_access(
            test_peer("pod-1", "agents"),
            RevokeAccessRequest {
                kind: "ssh".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("repeat revoke");
    assert_eq!(again.revoked_count, 0);
    assert_eq!(
        env.store
            .list_revocations_after(0)
            .await
            .expect("again")
            .len(),
        recs.len()
    );
}

#[tokio::test]
async fn revoke_access_removes_the_label_when_another_revoke_committed_first() {
    let inner = Arc::new(InMemoryStore::new());
    let racing = Arc::new(RacingStore {
        inner: Arc::clone(&inner),
        race_revoke: AtomicBool::new(false),
        fail_call: Default::default(),
        calls: Default::default(),
    });
    let env = TestBroker::build_over(
        Arc::clone(&inner),
        Arc::clone(&racing) as Arc<dyn Store>,
        |_| {},
    );
    let peer = test_peer("pod-race", "agents");
    env.service
        .request_metrics_scrape(
            peer.clone(),
            MetricsScrapeRequest {
                target: "app".to_owned(),
                minutes: Some(15),
                reason: "check app".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("grant app");
    assert!(env
        .labeler
        .labels_for_pod("agents", "pod-race")
        .contains_key("keywarden.io/access-metrics-app"));

    racing
        .race_revoke
        .store(true, std::sync::atomic::Ordering::Release);
    let res = env
        .service
        .revoke_access(
            peer,
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke app");
    // The racing revoke won, so this call does not count the grant.
    assert_eq!(res.revoked_count, 0);
    assert!(
        env.labeler.labels_for_pod("agents", "pod-race").is_empty(),
        "the label must go even when another revoke committed first"
    );
    assert!(
        inner
            .list_audits()
            .await
            .expect("audits")
            .iter()
            .all(|a| a.action != "revoke"),
        "the losing call writes no audit"
    );
}

#[tokio::test]
async fn revoke_access_removes_labels_of_revoked_grants_when_a_later_revoke_fails() {
    let inner = Arc::new(InMemoryStore::new());
    let racing = Arc::new(RacingStore {
        inner: Arc::clone(&inner),
        race_revoke: AtomicBool::new(false),
        fail_call: std::sync::atomic::AtomicUsize::new(2),
        calls: Default::default(),
    });
    let env = TestBroker::build_over(
        Arc::clone(&inner),
        Arc::clone(&racing) as Arc<dyn Store>,
        |_| {},
    );
    let peer = test_peer("pod-partial", "agents");
    for target in ["app", "db"] {
        env.service
            .request_metrics_scrape(
                peer.clone(),
                MetricsScrapeRequest {
                    target: target.to_owned(),
                    minutes: Some(15),
                    reason: "check".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .expect("grant");
    }
    assert_eq!(env.labeler.labels_for_pod("agents", "pod-partial").len(), 2);
    let req = || RevokeAccessRequest {
        kind: "metrics-scrape".to_owned(),
        target: None,
        sa_token: None,
    };

    let err = env
        .service
        .revoke_access(peer.clone(), req())
        .await
        .expect_err("the second revoke fails");
    assert!(err.is_retryable(), "the error stays retryable: {err:?}");
    let still_active = inner
        .list_active_grants_for_pod("pod-partial", env.now())
        .await
        .expect("list");
    assert_eq!(still_active.len(), 1, "only the first grant was revoked");
    let labels = env.labeler.labels_for_pod("agents", "pod-partial");
    let kept_key = format!("keywarden.io/access-metrics-{}", still_active[0].nodes[0]);
    assert_eq!(
        labels.keys().collect::<Vec<_>>(),
        vec![&kept_key],
        "only the label of the grant that is still active may stay"
    );

    let res = env
        .service
        .revoke_access(peer, req())
        .await
        .expect("retry revokes the rest");
    assert_eq!(res.revoked_count, 1);
    assert!(env
        .labeler
        .labels_for_pod("agents", "pod-partial")
        .is_empty());
}

#[tokio::test]
async fn revoke_access_keeps_shared_label_while_a_later_grant_with_the_same_key_is_active() {
    let inner = Arc::new(InMemoryStore::new());
    let racing = Arc::new(RacingStore {
        inner: Arc::clone(&inner),
        race_revoke: AtomicBool::new(false),
        fail_call: std::sync::atomic::AtomicUsize::new(2),
        calls: Default::default(),
    });
    let env = TestBroker::build_over(
        Arc::clone(&inner),
        Arc::clone(&racing) as Arc<dyn Store>,
        |_| {},
    );
    let peer = test_peer("pod-shared", "agents");
    // Two grants on the same target share one label key.
    for _ in 0..2 {
        env.service
            .request_metrics_scrape(
                peer.clone(),
                MetricsScrapeRequest {
                    target: "app".to_owned(),
                    minutes: Some(15),
                    reason: "check".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .expect("grant");
    }
    let shared_key = "keywarden.io/access-metrics-app".to_owned();
    assert_eq!(
        env.labeler
            .labels_for_pod("agents", "pod-shared")
            .keys()
            .collect::<Vec<_>>(),
        vec![&shared_key]
    );
    let err = env
        .service
        .revoke_access(
            peer.clone(),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect_err("the second revoke fails");
    assert!(err.is_retryable(), "the error stays retryable: {err:?}");
    let still_active = inner
        .list_active_grants_for_pod("pod-shared", env.now())
        .await
        .expect("list");
    assert_eq!(still_active.len(), 1, "the second grant is still active");
    assert_eq!(
        env.labeler
            .labels_for_pod("agents", "pod-shared")
            .keys()
            .collect::<Vec<_>>(),
        vec![&shared_key],
        "the label must stay while a grant with the same key is active"
    );
}
