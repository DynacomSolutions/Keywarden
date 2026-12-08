//! Tests for the stale pod label sweep. Each core scenario runs on the in-memory store and,
//! when `KEYWARDEN_TEST_DATABASE_URL` is set, on a real PostgreSQL database.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keywarden_broker::{
    AuditRecord, BrokerConfig, BrokerError, BrokerService, GrantChange, GrantEvent, GrantKind,
    GrantRecord, GrantState, InMemoryStore, KubePodLabeler, KubePodLabelerConfig, LabelOp,
    MetricsScrapeRequest, NewAuditRecord, NewGrantEvent, NewRevocation, NodeAttestationRecord,
    PeerIdentity, PodLabeler, PostgresConfig, PostgresStore, RecordingPodLabeler, RevocationRecord,
    RevokeSpool, SignerClient, Store,
};
use keywarden_signer::NodeKeyRing;
use keywarden_token::{SpendOutcome, TrustedKeyRing};
use serde_json::{json, Value};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const KEY_APP: &str = "keywarden.io/access-metrics-app";

/// Parses the integer value of a Prometheus counter line (exact metric name plus optional labels).
fn metric_value(text: &str, name_and_labels: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        if line.starts_with('#') {
            return None;
        }
        let mut parts = line.split_whitespace();
        let metric = parts.next()?;
        let value = parts.next()?;
        if metric == name_and_labels {
            value.parse::<u64>().ok()
        } else {
            None
        }
    })
}

/// Deterministic action triggered once inside [`SwitchLabeler::remove_access_label`] after
/// the underlying removal succeeds.
struct RemoveAction {
    trigger_pod: Option<String>,
    insert_grant: Option<(Arc<InMemoryStore>, GrantRecord)>,
    set_fail_apply: bool,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

/// Labeler that can inject apply/remove failures (globally or per pod) and run an action on remove.
struct SwitchLabeler {
    inner: Arc<RecordingPodLabeler>,
    fail_remove: AtomicBool,
    fail_apply: AtomicBool,
    fail_remove_pods: Mutex<BTreeSet<String>>,
    on_remove: Mutex<Option<RemoveAction>>,
}

impl std::fmt::Debug for SwitchLabeler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwitchLabeler")
            .field("fail_remove", &self.fail_remove.load(Ordering::Acquire))
            .field("fail_apply", &self.fail_apply.load(Ordering::Acquire))
            .finish()
    }
}

impl SwitchLabeler {
    fn new(inner: Arc<RecordingPodLabeler>) -> Self {
        Self {
            inner,
            fail_remove: AtomicBool::new(false),
            fail_apply: AtomicBool::new(false),
            fail_remove_pods: Mutex::new(BTreeSet::new()),
            on_remove: Mutex::new(None),
        }
    }

    fn set_on_remove(&self, action: RemoveAction) {
        *self.on_remove.lock().unwrap_or_else(|e| e.into_inner()) = Some(action);
    }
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
        if self.fail_apply.load(Ordering::Acquire) {
            return Err(BrokerError::Io("injected apply label failure".to_owned()));
        }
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
        if self.fail_remove.load(Ordering::Acquire)
            || self
                .fail_remove_pods
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(pod_uid)
        {
            return Err(BrokerError::Io("injected label failure".to_owned()));
        }
        self.inner
            .remove_access_label(namespace, pod_uid, pod_name, label_key)
            .await?;
        let action = {
            let mut guard = self.on_remove.lock().unwrap_or_else(|e| e.into_inner());
            let should_take = guard.as_ref().is_some_and(|a| {
                a.trigger_pod
                    .as_deref()
                    .is_none_or(|wanted| wanted == pod_uid)
            });
            if should_take {
                guard.take()
            } else {
                None
            }
        };
        if let Some(action) = action {
            if let Some((store, grant)) = action.insert_grant {
                store
                    .insert_grant(&grant)
                    .await
                    .expect("insert racing grant");
            }
            if action.set_fail_apply {
                self.fail_apply.store(true, Ordering::Release);
            }
            if let Some(tx) = action.shutdown_tx {
                let _ = tx.send(true);
            }
        }
        Ok(())
    }
}

/// Store wrapper that can fail `list_active_grants_for_pod` for chosen pods or call indices.
#[derive(Debug)]
struct FaultStore {
    inner: Arc<InMemoryStore>,
    fail_active_pods: Mutex<BTreeSet<String>>,
    /// When set to `Some(n)`, the `n`-th call (1-based) to `list_active_grants_for_pod` fails.
    fail_active_on_call: Mutex<Option<usize>>,
    active_calls: AtomicUsize,
}

impl FaultStore {
    fn new(inner: Arc<InMemoryStore>) -> Self {
        Self {
            inner,
            fail_active_pods: Mutex::new(BTreeSet::new()),
            fail_active_on_call: Mutex::new(None),
            active_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl Store for FaultStore {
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

    async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.inner.insert_grant(grant).await
    }

    async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.inner.update_grant(grant).await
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
        let call = self.active_calls.fetch_add(1, Ordering::AcqRel) + 1;
        if self
            .fail_active_pods
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(pod)
            || *self
                .fail_active_on_call
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                == Some(call)
        {
            return Err(BrokerError::StoreUnavailable(format!(
                "injected list_active_grants_for_pod failure for {pod} (call {call})"
            )));
        }
        self.inner.list_active_grants_for_pod(pod, now).await
    }

    async fn list_ended_label_grants(
        &self,
        now: OffsetDateTime,
        since: OffsetDateTime,
        after_id: &str,
        limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.inner
            .list_ended_label_grants(now, since, after_id, limit)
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
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.inner.mark_grants_revoked(pod, session, at).await
    }

    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError> {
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

    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        self.inner.write_grant_change(change).await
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

    async fn apply_revocation(
        &self,
        pod: &str,
        session: Option<&str>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.inner.apply_revocation(pod, session, revocation).await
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
    let switch = Arc::new(SwitchLabeler::new(Arc::clone(&labels)));
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
    cfg.metrics_targets = BTreeMap::from([("app".to_owned(), vec![9090])]);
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

fn ended_grant(id: &str, pod: &str, now: OffsetDateTime) -> GrantRecord {
    GrantRecord {
        id: id.to_owned(),
        kind: GrantKind::MetricsScrape,
        pod: pod.to_owned(),
        session: "app".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app".to_owned()],
        first_grant_at: now - Duration::minutes(20),
        expires_at: now - Duration::minutes(5),
        state: GrantState::Revoked,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: json!({
            "label_key": KEY_APP,
            "namespace": "agents",
            "pod_name": "worker-0",
        }),
        created_at: now - Duration::minutes(20),
        updated_at: now - Duration::minutes(5),
    }
}

fn active_grant(id: &str, pod: &str, now: OffsetDateTime) -> GrantRecord {
    GrantRecord {
        id: id.to_owned(),
        kind: GrantKind::MetricsScrape,
        pod: pod.to_owned(),
        session: "app".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(15),
        state: GrantState::Active,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: json!({
            "label_key": KEY_APP,
            "namespace": "agents",
            "pod_name": "worker-0",
        }),
        created_at: now,
        updated_at: now,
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
            lineage: None,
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

    fn applies(&self, pod: &str) -> usize {
        self.labels
            .ops()
            .iter()
            .filter(|op| matches!(op, LabelOp::Apply { pod_uid, .. } if pod_uid == pod))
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

        let removed = e.service.sweep_stale_labels().await.expect("sweep");
        assert!(removed >= 1, "{name}: must remove at least one label");
        if name == "memory" {
            assert_eq!(removed, 1, "{name}");
        }
        assert!(e.labels(&pod).is_empty(), "{name}: label must go");
        let removes = e.removes(&pod);
        assert_eq!(removes, 1, "{name}");

        e.service.sweep_stale_labels().await.expect("second sweep");
        assert_eq!(e.removes(&pod), removes, "{name}: second run is a no-op");
        assert!(e.labels(&pod).is_empty(), "{name}");
        let text = e.service.metrics().render_prometheus(None);
        let counter = metric_value(&text, "keywarden_label_sweep_removed_total");
        assert!(
            counter.is_some_and(|v| v >= removed as u64 && v >= 1),
            "{name}: expected non-zero counter, got {counter:?} in:\n{text}"
        );
        if name == "memory" {
            assert_eq!(counter, Some(1), "{name}: {text}");
        }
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
            metric_value(
                &text,
                "keywarden_label_sweep_errors_total{stage=\"labeler\"}"
            )
            .is_some_and(|v| v >= 1),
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
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_errors_total{stage=\"store\"}"),
        Some(1)
    );

    store.set_offline(false);
    e.service.sweep_stale_labels().await.expect("retry");
    assert!(e.labels(&pod).is_empty());
}

#[tokio::test]
async fn sweep_ignores_old_grants_and_grants_without_pod_reference() {
    for (name, store) in stores().await {
        let e = env(Arc::clone(&store));
        let now = e.now();
        let old_pod = unique("pod-old");
        let noref_pod = unique("pod-noref");
        let old = GrantRecord {
            id: unique("old"),
            kind: GrantKind::MetricsScrape,
            pod: old_pod.clone(),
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
            metadata: json!({
                "label_key": KEY_APP, "namespace": "agents", "pod_name": "w"
            }),
            created_at: now - Duration::days(3),
            updated_at: now - Duration::days(3),
        };
        let mut no_ref = old.clone();
        no_ref.id = unique("noref");
        no_ref.pod = noref_pod.clone();
        no_ref.updated_at = now;
        no_ref.expires_at = now;
        no_ref.metadata = json!({ "label_key": KEY_APP });
        store.insert_grant(&old).await.expect("insert old");
        store.insert_grant(&no_ref).await.expect("insert noref");

        let listed = store
            .list_ended_label_grants(now, now - Duration::hours(6), "", 500)
            .await
            .expect("list ended");
        assert!(
            !listed.iter().any(|g| g.id == old.id),
            "{name}: old grant must be outside lookback"
        );
        assert!(
            listed.iter().any(|g| g.id == no_ref.id),
            "{name}: recent grant without pod ref is listed by store"
        );

        let removed = e.service.sweep_stale_labels().await.expect("sweep");
        if name == "memory" {
            assert_eq!(removed, 0, "{name}");
            assert!(e.labels.ops().is_empty(), "{name}");
        }
        assert_eq!(e.removes(&old_pod), 0, "{name}: old grant never removed");
        assert_eq!(
            e.removes(&noref_pod),
            0,
            "{name}: grant without pod ref never removed"
        );
    }
}

#[tokio::test]
async fn sweep_restores_label_on_concurrent_grant_and_deduplicates_pod_keys_in_batch() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();
    let pod = "pod-race-dedup";
    e.labels.seed_label("agents", pod, KEY_APP, "granted");

    // Two ended grants for the same pod and same `(namespace, pod_name, key)` in one batch.
    mem.insert_grant(&ended_grant("g-1", pod, now))
        .await
        .expect("insert g-1");
    mem.insert_grant(&ended_grant("g-2", pod, now))
        .await
        .expect("insert g-2");

    // Simulate a concurrent grant arriving right after remove_access_label runs.
    e.switch.set_on_remove(RemoveAction {
        trigger_pod: Some(pod.to_owned()),
        insert_grant: Some((Arc::clone(&mem), active_grant("g-concurrent", pod, now))),
        set_fail_apply: false,
        shutdown_tx: None,
    });

    let removed = e.service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 1, "batch must deduplicate repeated pod label key");
    assert_eq!(
        e.removes(pod),
        1,
        "only one removal call despite two ended grants"
    );
    assert_eq!(e.applies(pod), 1, "restored label after concurrent grant");
    assert_eq!(
        e.labels(pod),
        vec![KEY_APP.to_owned()],
        "restored label must stay on pod"
    );
    let text = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_removed_total"),
        Some(1)
    );
    assert_eq!(
        metric_value(
            &text,
            "keywarden_label_sweep_errors_total{stage=\"labeler\"}"
        ),
        None
    );
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_errors_total{stage=\"store\"}"),
        None
    );
}

#[tokio::test]
async fn sweep_recovery_apply_failure_leaves_grant_retryable_and_counts_error() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();
    let pod = "pod-race-apply-fail";
    e.labels.seed_label("agents", pod, KEY_APP, "granted");
    mem.insert_grant(&ended_grant("g-1", pod, now))
        .await
        .expect("insert g-1");

    e.switch.set_on_remove(RemoveAction {
        trigger_pod: Some(pod.to_owned()),
        insert_grant: Some((Arc::clone(&mem), active_grant("g-concurrent", pod, now))),
        set_fail_apply: true,
        shutdown_tx: None,
    });

    let removed = e.service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 1);
    assert!(
        e.labels(pod).is_empty(),
        "label stays missing while restore fails"
    );
    let text = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(
            &text,
            "keywarden_label_sweep_errors_total{stage=\"labeler\"}"
        ),
        Some(1),
        "{text}"
    );

    // Once the labeler recovers, the next run retries the grant and restores the label.
    e.switch.fail_apply.store(false, Ordering::Release);
    let removed2 = e.service.sweep_stale_labels().await.expect("retry sweep");
    assert_eq!(removed2, 0, "retry must restore, not remove again");
    assert_eq!(
        e.labels(pod),
        vec![KEY_APP.to_owned()],
        "retry restored label for the active grant"
    );
    let text2 = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(
            &text2,
            "keywarden_label_sweep_errors_total{stage=\"labeler\"}"
        ),
        Some(1)
    );
}

#[tokio::test]
async fn sweep_recovery_store_failure_leaves_grant_retryable_and_counts_error() {
    let mem = Arc::new(InMemoryStore::new());
    let fault = Arc::new(FaultStore::new(Arc::clone(&mem)));
    let e = env(Arc::clone(&fault) as Arc<dyn Store>);
    let now = e.now();
    let pod = "pod-race-store-fail";
    e.labels.seed_label("agents", pod, KEY_APP, "granted");
    mem.insert_grant(&ended_grant("g-1", pod, now))
        .await
        .expect("insert g-1");

    // 1st active_label_keys succeeds (pre-removal); 2nd fails (post-removal race check).
    *fault.fail_active_on_call.lock().unwrap() = Some(2);
    e.switch.set_on_remove(RemoveAction {
        trigger_pod: Some(pod.to_owned()),
        insert_grant: Some((Arc::clone(&mem), active_grant("g-concurrent", pod, now))),
        set_fail_apply: false,
        shutdown_tx: None,
    });

    let removed = e.service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 1);
    assert!(e.labels(pod).is_empty());
    let text = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_errors_total{stage=\"store\"}"),
        Some(1),
        "{text}"
    );

    // Next sweep succeeds on active_label_keys and restores the active grant's label.
    *fault.fail_active_on_call.lock().unwrap() = None;
    let removed2 = e.service.sweep_stale_labels().await.expect("retry sweep");
    assert_eq!(removed2, 0);
    assert_eq!(e.labels(pod), vec![KEY_APP.to_owned()]);
    let text2 = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(
            &text2,
            "keywarden_label_sweep_errors_total{stage=\"store\"}"
        ),
        Some(1)
    );
}

#[tokio::test]
async fn sweep_per_pod_active_grants_store_error_keeps_label_and_retries() {
    let mem = Arc::new(InMemoryStore::new());
    let fault = Arc::new(FaultStore::new(Arc::clone(&mem)));
    let e = env(Arc::clone(&fault) as Arc<dyn Store>);
    let now = e.now();
    let pod_a = "pod-a";
    let pod_b = "pod-b";
    e.labels.seed_label("agents", pod_a, KEY_APP, "granted");
    e.labels.seed_label("agents", pod_b, KEY_APP, "granted");
    mem.insert_grant(&ended_grant("g-01", pod_a, now))
        .await
        .expect("insert g-01");
    mem.insert_grant(&ended_grant("g-02", pod_b, now))
        .await
        .expect("insert g-02");

    fault
        .fail_active_pods
        .lock()
        .unwrap()
        .insert(pod_a.to_owned());

    let removed = e.service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 1, "pod_b is swept while pod_a fails");
    assert_eq!(e.labels(pod_a), vec![KEY_APP.to_owned()], "pod_a untouched");
    assert_eq!(e.removes(pod_a), 0);
    assert!(e.labels(pod_b).is_empty(), "pod_b cleaned");
    assert_eq!(e.removes(pod_b), 1);
    let text = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_errors_total{stage=\"store\"}"),
        Some(1),
        "{text}"
    );

    fault.fail_active_pods.lock().unwrap().clear();
    let removed2 = e.service.sweep_stale_labels().await.expect("retry");
    assert_eq!(removed2, 1, "pod_a retries immediately");
    assert!(e.labels(pod_a).is_empty());
    assert_eq!(e.removes(pod_a), 1);
    assert_eq!(e.removes(pod_b), 1, "pod_b is not removed again");
}

#[tokio::test]
async fn sweep_claim_mismatch_does_not_mutate_replacement_pod_label() {
    let dir = TempDir::new().expect("tempdir");
    let token_path = dir.path().join("token");
    fs::write(&token_path, "sa-token").expect("write token");

    let replacement_uid = "new-uid-22222222-2222-2222-2222-222222222222".to_owned();
    let replacement_labels = Arc::new(Mutex::new(BTreeMap::from([(
        KEY_APP.to_owned(),
        "granted".to_owned(),
    )])));
    let hits = Arc::new(AtomicUsize::new(0));
    let labels_bg = Arc::clone(&replacement_labels);
    let hits_bg = Arc::clone(&hits);
    let uid_bg = replacement_uid.clone();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake kube api");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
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
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body).await;
            }
            let patch: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let req_uid = patch
                .get("metadata")
                .and_then(|m| m.get("uid"))
                .and_then(Value::as_str);

            let (status_line, resp_body) = if req_uid != Some(uid_bg.as_str()) {
                (
                    "422 Unprocessable Entity",
                    json!({
                        "kind": "Status",
                        "status": "Failure",
                        "reason": "Invalid",
                        "code": 422,
                        "message": "Pod \"worker-0\" is invalid: metadata.uid: field is immutable",
                        "details": {
                            "causes": [{
                                "field": "metadata.uid",
                                "message": "field is immutable"
                            }]
                        }
                    })
                    .to_string(),
                )
            } else {
                let mut map = labels_bg.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(patch_labels) = patch
                    .get("metadata")
                    .and_then(|m| m.get("labels"))
                    .and_then(Value::as_object)
                {
                    for (k, v) in patch_labels {
                        match v {
                            Value::Null => {
                                map.remove(k);
                            }
                            Value::String(s) => {
                                map.insert(k.clone(), s.clone());
                            }
                            _ => {}
                        }
                    }
                }
                (
                    "200 OK",
                    json!({
                        "metadata": {
                            "name": "worker-0",
                            "namespace": "agents",
                            "uid": uid_bg,
                            "labels": *map,
                        }
                    })
                    .to_string(),
                )
            };

            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });

    let labeler = KubePodLabeler::new(KubePodLabelerConfig {
        api_base_url: format!("http://{addr}"),
        token_path,
        ca_cert_path: None,
        timeout: std::time::Duration::from_secs(5),
    })
    .expect("kube labeler");

    let store = Arc::new(InMemoryStore::new());
    let spool = RevokeSpool::open(dir.path().join("spool")).expect("spool");
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
    cfg.metrics_targets = BTreeMap::from([("app".to_owned(), vec![9090])]);
    cfg.pod_labeler = Arc::new(labeler);
    let now = OffsetDateTime::now_utc();
    let service = BrokerService::with_clock(
        cfg,
        Arc::clone(&store) as Arc<dyn Store>,
        SignerClient::new(dir.path().join("unused.sock"), 0),
        spool,
        Arc::new(move || now),
    )
    .expect("service");

    let old_uid = "old-uid-11111111-1111-1111-1111-111111111111";
    store
        .insert_grant(&ended_grant("g-old-pod", old_uid, now))
        .await
        .expect("insert ended grant");

    let removed = service.sweep_stale_labels().await.expect("sweep");
    assert_eq!(removed, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        replacement_labels
            .lock()
            .unwrap()
            .get(KEY_APP)
            .map(String::as_str),
        Some("granted"),
        "replacement pod's active label must remain untouched"
    );
    let text = service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(
            &text,
            "keywarden_label_sweep_errors_total{stage=\"labeler\"}"
        ),
        None,
        "ClaimMismatch on replaced pod is not an error: {text}"
    );

    // Second sweep must skip the old grant without calling Kubernetes again.
    let removed2 = service.sweep_stale_labels().await.expect("second sweep");
    assert_eq!(removed2, 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn sweep_paginates_and_wraps_across_more_than_one_batch() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();

    for i in 0..65usize {
        let pod = format!("pod-{i:03}");
        let id = format!("g-{i:03}");
        e.labels.seed_label("agents", &pod, KEY_APP, "granted");
        mem.insert_grant(&ended_grant(&id, &pod, now))
            .await
            .expect("insert grant");
    }

    // Batch 1 removes the first 50 grants (LABEL_SWEEP_BATCH).
    let r1 = e.service.sweep_stale_labels().await.expect("batch 1");
    assert_eq!(r1, 50);
    for i in 0..50usize {
        assert!(e.labels(&format!("pod-{i:03}")).is_empty());
    }
    for i in 50..65usize {
        assert_eq!(e.labels(&format!("pod-{i:03}")), vec![KEY_APP.to_owned()]);
    }

    // Batch 2 removes the remaining 15 grants and wraps the cursor back to "".
    let r2 = e.service.sweep_stale_labels().await.expect("batch 2");
    assert_eq!(r2, 15);
    for i in 0..65usize {
        assert!(e.labels(&format!("pod-{i:03}")).is_empty());
    }

    // Insert a grant whose ID sorts BEFORE `g-000` to prove the cursor wrapped.
    e.labels
        .seed_label("agents", "pod-early", KEY_APP, "granted");
    mem.insert_grant(&ended_grant("a-000", "pod-early", now))
        .await
        .expect("insert early grant");
    let r3 = e.service.sweep_stale_labels().await.expect("batch 3");
    assert_eq!(r3, 1);
    assert!(e.labels("pod-early").is_empty());

    let text = e.service.metrics().render_prometheus(None);
    assert_eq!(
        metric_value(&text, "keywarden_label_sweep_removed_total"),
        Some(66),
        "{text}"
    );
}

#[tokio::test]
async fn sweep_cursor_does_not_advance_past_failed_pod_in_full_batch() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();

    for i in 0..55usize {
        let pod = format!("pod-{i:03}");
        let id = format!("g-{i:03}");
        e.labels.seed_label("agents", &pod, KEY_APP, "granted");
        mem.insert_grant(&ended_grant(&id, &pod, now))
            .await
            .expect("insert grant");
    }

    // Fail removal on the 3rd grant (`g-002` / `pod-002`) in batch 1.
    e.switch
        .fail_remove_pods
        .lock()
        .unwrap()
        .insert("pod-002".to_owned());

    let r1 = e.service.sweep_stale_labels().await.expect("batch 1");
    assert_eq!(r1, 49);
    assert_eq!(
        e.labels("pod-002"),
        vec![KEY_APP.to_owned()],
        "failed pod keeps label"
    );

    // Clear the failure. The very next run must retry `pod-002` without waiting for a full wrap.
    e.switch.fail_remove_pods.lock().unwrap().clear();
    let r2 = e.service.sweep_stale_labels().await.expect("batch 2");
    assert!(
        e.labels("pod-002").is_empty(),
        "failed pod must retry immediately on next run"
    );
    assert_eq!(e.removes("pod-002"), 1);
    assert_eq!(
        e.removes("pod-003"),
        1,
        "already-done pod not removed again"
    );
    assert!(r2 >= 1);

    // One more run cleans any remaining tail grants.
    let _ = e.service.sweep_stale_labels().await.expect("batch 3");
    for i in 0..55usize {
        assert!(
            e.labels(&format!("pod-{i:03}")).is_empty(),
            "pod-{i:03} must be cleaned"
        );
        assert_eq!(e.removes(&format!("pod-{i:03}")), 1);
    }
}

#[tokio::test]
async fn sweep_stops_cleanly_between_grants_on_shutdown() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();

    for (id, pod) in [("g-1", "pod-1"), ("g-2", "pod-2"), ("g-3", "pod-3")] {
        e.labels.seed_label("agents", pod, KEY_APP, "granted");
        mem.insert_grant(&ended_grant(id, pod, now))
            .await
            .expect("insert");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    e.switch.set_on_remove(RemoveAction {
        trigger_pod: Some("pod-1".to_owned()),
        insert_grant: None,
        set_fail_apply: false,
        shutdown_tx: Some(shutdown_tx),
    });

    let r1 = e
        .service
        .sweep_stale_labels_with_shutdown(shutdown_rx)
        .await
        .expect("shutdown sweep");
    assert_eq!(r1, 1, "only pod-1 finishes before shutdown stops the sweep");
    assert!(e.labels("pod-1").is_empty());
    assert_eq!(e.labels("pod-2"), vec![KEY_APP.to_owned()]);
    assert_eq!(e.labels("pod-3"), vec![KEY_APP.to_owned()]);

    // Confirm the next run picks up at pod-2 without repeating pod-1.
    let r2 = e.service.sweep_stale_labels().await.expect("resume sweep");
    assert_eq!(r2, 2);
    assert_eq!(e.removes("pod-1"), 1);
    assert!(e.labels("pod-2").is_empty());
    assert!(e.labels("pod-3").is_empty());
}

#[tokio::test]
async fn sweep_shutdown_does_not_cancel_active_reapply_after_removal() {
    let mem = Arc::new(InMemoryStore::new());
    let e = env(Arc::clone(&mem) as Arc<dyn Store>);
    let now = e.now();

    for (id, pod) in [("g-1", "pod-1"), ("g-2", "pod-2")] {
        e.labels.seed_label("agents", pod, KEY_APP, "granted");
        mem.insert_grant(&ended_grant(id, pod, now))
            .await
            .expect("insert");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    e.switch.set_on_remove(RemoveAction {
        trigger_pod: Some("pod-1".to_owned()),
        insert_grant: Some((Arc::clone(&mem), active_grant("g-new", "pod-1", now))),
        set_fail_apply: false,
        shutdown_tx: Some(shutdown_tx),
    });

    let r1 = e
        .service
        .sweep_stale_labels_with_shutdown(shutdown_rx)
        .await
        .expect("shutdown sweep");
    assert_eq!(r1, 1);
    assert_eq!(
        e.labels("pod-1"),
        vec![KEY_APP.to_owned()],
        "active re-apply after removal must complete despite shutdown"
    );
    assert_eq!(e.applies("pod-1"), 1);
    assert_eq!(
        e.labels("pod-2"),
        vec![KEY_APP.to_owned()],
        "pod-2 must not start after shutdown"
    );
    assert_eq!(e.removes("pod-2"), 0);
}
