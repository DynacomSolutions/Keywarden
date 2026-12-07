//! Tests for the stale pod label sweep. Each scenario runs on the in-memory store and, when
//! `KEYWARDEN_TEST_DATABASE_URL` is set, on a real PostgreSQL database.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keywarden_broker::{
    BrokerConfig, BrokerError, BrokerService, GrantKind, GrantRecord, GrantState, InMemoryStore,
    LabelOp, MetricsScrapeRequest, PeerIdentity, PodLabeler, PostgresConfig, PostgresStore,
    RecordingPodLabeler, RevokeSpool, SignerClient, Store,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::TrustedKeyRing;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

const KEY_APP: &str = "keywarden.io/access-metrics-app";

/// Labeler that can fail every removal on demand.
#[derive(Debug)]
struct SwitchLabeler {
    inner: Arc<RecordingPodLabeler>,
    fail_remove: AtomicBool,
}

#[async_trait]
impl PodLabeler for SwitchLabeler {
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError> {
        self.inner
            .apply_access_label(namespace, pod_uid, pod_name, label_key, label_value)
            .await
    }

    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        pod_name: Option<&str>,
        label_key: &str,
    ) -> Result<(), BrokerError> {
        if self.fail_remove.load(Ordering::Acquire) {
            return Err(BrokerError::Io("injected label failure".to_owned()));
        }
        self.inner
            .remove_access_label(namespace, pod_uid, pod_name, label_key)
            .await
    }
}

struct Env {
    _dir: TempDir,
    service: BrokerService,
    store: Arc<dyn Store>,
    labels: Arc<RecordingPodLabeler>,
    switch: Arc<SwitchLabeler>,
    clock: Arc<Mutex<OffsetDateTime>>,
}

fn env(store: Arc<dyn Store>) -> Env {
    let dir = TempDir::new().expect("tempdir");
    let spool = RevokeSpool::open(dir.path().join("spool")).expect("spool");
    let labels = Arc::new(RecordingPodLabeler::new());
    let switch = Arc::new(SwitchLabeler {
        inner: Arc::clone(&labels),
        fail_remove: AtomicBool::new(false),
    });
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
    cfg.metrics_targets = std::collections::BTreeMap::from([("app".to_owned(), vec![9090])]);
    cfg.pod_labeler = Arc::clone(&switch) as Arc<dyn PodLabeler>;
    let clock = Arc::new(Mutex::new(OffsetDateTime::now_utc()));
    let clock_ref = Arc::clone(&clock);
    let service = BrokerService::with_clock(
        cfg,
        Arc::clone(&store),
        SignerClient::new(dir.path().join("unused.sock"), 0),
        spool,
        Arc::new(move || *clock_ref.lock().unwrap_or_else(|e| e.into_inner())),
    )
    .expect("service");
    Env {
        _dir: dir,
        service,
        store,
        labels,
        switch,
        clock,
    }
}

impl Env {
    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn grant(&self, pod: &str) -> GrantRecord {
        let peer = PeerIdentity {
            pid: 1,
            uid: 1000,
            gid: 1000,
            pod_uid: pod.to_owned(),
            namespace: Some("agents".to_owned()),
            pod_name: Some("worker-0".to_owned()),
        };
        self.service
            .request_metrics_scrape(
                peer,
                MetricsScrapeRequest {
                    target: "app".to_owned(),
                    minutes: Some(15),
                    reason: "check".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .expect("grant");
        self.store
            .list_active_grants_for_pod(pod, self.now())
            .await
            .expect("list")
            .pop()
            .expect("grant listed")
    }

    /// Revokes in the store only, as a revoke whose commit reply was lost leaves the pod.
    async fn revoke_in_store(&self, grant: &GrantRecord) {
        self.store
            .revoke_grant(&grant.id, &grant.pod, self.now(), "test", None, None)
            .await
            .expect("revoke")
            .expect("revoked");
    }

    fn labels(&self, pod: &str) -> Vec<String> {
        self.labels
            .labels_for_pod("agents", pod)
            .keys()
            .cloned()
            .collect()
    }

    fn removes(&self, pod: &str) -> usize {
        self.labels
            .ops()
            .iter()
            .filter(|op| matches!(op, LabelOp::Remove { pod_uid, .. } if pod_uid == pod))
            .count()
    }
}

async fn stores() -> Vec<(&'static str, Arc<dyn Store>)> {
    let mut out: Vec<(&'static str, Arc<dyn Store>)> =
        vec![("memory", Arc::new(InMemoryStore::new()))];
    match std::env::var("KEYWARDEN_TEST_DATABASE_URL") {
        Ok(dsn) => {
            let pg = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn))
                .await
                .expect("connect and migrate postgres");
            out.push(("postgres", Arc::new(pg)));
        }
        Err(_) => assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
        ),
    }
    out
}

fn unique(tag: &str) -> String {
    format!("{tag}-{}", OffsetDateTime::now_utc().unix_timestamp_nanos())
}

#[tokio::test]
async fn sweep_removes_leftover_label_of_revoked_grant_and_second_run_is_a_noop() {
    for (name, store) in stores().await {
        let e = env(store);
        let pod = unique("sweep-leftover");
        let grant = e.grant(&pod).await;
        assert_eq!(e.labels(&pod), vec![KEY_APP.to_owned()], "{name}");
        e.revoke_in_store(&grant).await;
        assert_eq!(e.labels(&pod), vec![KEY_APP.to_owned()], "{name}: leftover");

        e.service.sweep_stale_labels().await.expect("sweep");
        assert!(e.labels(&pod).is_empty(), "{name}: label must go");
        let removes = e.removes(&pod);
        assert_eq!(removes, 1, "{name}");

        e.service.sweep_stale_labels().await.expect("second sweep");
        assert_eq!(e.removes(&pod), removes, "{name}: second run is a no-op");
        assert!(e.labels(&pod).is_empty(), "{name}");
        let text = e.service.metrics().render_prometheus(None);
        assert!(
            text.contains("keywarden_label_sweep_removed_total"),
            "{name}"
        );
    }
}

#[tokio::test]
async fn sweep_cleans_label_of_grant_that_expired_by_time() {
    for (name, store) in stores().await {
        let e = env(store);
        let pod = unique("sweep-expired");
        e.grant(&pod).await;
        *e.clock.lock().unwrap() += Duration::minutes(30);
        e.service.sweep_stale_labels().await.expect("sweep");
        assert!(e.labels(&pod).is_empty(), "{name}");
    }
}

#[tokio::test]
async fn sweep_keeps_label_while_another_grant_with_the_same_key_is_active() {
    for (name, store) in stores().await {
        let e = env(store);
        let pod = unique("sweep-shared");
        e.grant(&pod).await;
        e.grant(&pod).await;
        let mut both = e
            .store
            .list_active_grants_for_pod(&pod, e.now())
            .await
            .expect("list");
        assert_eq!(both.len(), 2, "{name}");
        let newer = both.pop().expect("newer");
        let older = both.pop().expect("older");
        assert_ne!(older.id, newer.id, "{name}");
        e.revoke_in_store(&older).await;

        e.service.sweep_stale_labels().await.expect("sweep");
        assert_eq!(e.labels(&pod), vec![KEY_APP.to_owned()], "{name}: kept");
        assert_eq!(e.removes(&pod), 0, "{name}: no removal call at all");

        // Once the last grant ends too, the next sweep removes the label.
        e.revoke_in_store(&newer).await;
        e.service.sweep_stale_labels().await.expect("sweep");
        assert!(e.labels(&pod).is_empty(), "{name}");
    }
}

#[tokio::test]
async fn sweep_labeler_error_leaves_the_label_and_the_next_run_retries() {
    for (name, store) in stores().await {
        let e = env(store);
        let pod = unique("sweep-labeler-err");
        let grant = e.grant(&pod).await;
        e.revoke_in_store(&grant).await;

        e.switch.fail_remove.store(true, Ordering::Release);
        let removed = e.service.sweep_stale_labels().await.expect("no panic");
        assert_eq!(removed, 0, "{name}");
        assert_eq!(e.labels(&pod), vec![KEY_APP.to_owned()], "{name}: stays");
        let text = e.service.metrics().render_prometheus(None);
        assert!(
            text.contains("keywarden_label_sweep_errors_total{stage=\"labeler\"}"),
            "{name}: {text}"
        );

        e.switch.fail_remove.store(false, Ordering::Release);
        e.service.sweep_stale_labels().await.expect("retry");
        assert!(e.labels(&pod).is_empty(), "{name}: retried");
    }
}

#[tokio::test]
async fn sweep_store_error_removes_nothing_and_counts_the_error() {
    let store = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&store) as Arc<dyn Store>);
    let pod = unique("sweep-store-err");
    let grant = e.grant(&pod).await;
    e.revoke_in_store(&grant).await;

    store.set_offline(true);
    e.service
        .sweep_stale_labels()
        .await
        .expect_err("store is offline");
    assert_eq!(e.labels(&pod), vec![KEY_APP.to_owned()]);
    let text = e.service.metrics().render_prometheus(None);
    assert!(text.contains("keywarden_label_sweep_errors_total{stage=\"store\"} 1"));

    store.set_offline(false);
    e.service.sweep_stale_labels().await.expect("retry");
    assert!(e.labels(&pod).is_empty());
}

#[tokio::test]
async fn sweep_ignores_old_grants_and_grants_without_pod_reference() {
    let store = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&store) as Arc<dyn Store>);
    let now = e.now();
    let old = GrantRecord {
        id: unique("old"),
        kind: GrantKind::MetricsScrape,
        pod: "pod-old".to_owned(),
        session: "app".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app".to_owned()],
        first_grant_at: now - Duration::days(3),
        expires_at: now - Duration::days(3),
        state: GrantState::Revoked,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: serde_json::json!({
            "label_key": KEY_APP, "namespace": "agents", "pod_name": "w"
        }),
        created_at: now - Duration::days(3),
        updated_at: now - Duration::days(3),
    };
    let mut no_ref = old.clone();
    no_ref.id = unique("noref");
    no_ref.pod = "pod-noref".to_owned();
    no_ref.updated_at = now;
    no_ref.expires_at = now;
    no_ref.metadata = serde_json::json!({ "label_key": KEY_APP });
    store.insert_grant(&old).await.expect("insert old");
    store.insert_grant(&no_ref).await.expect("insert noref");
    let removed = e.service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 0);
    assert!(e.labels.ops().is_empty());
}
