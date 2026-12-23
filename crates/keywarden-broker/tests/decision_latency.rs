//! Decision latency tests (row 198.1305): batch attestation reads, the attestation cache and
//! single-transaction grant writes.
//!
//! The same service code runs against two store modes. `stepwise` is the old behaviour:
//! the three new store methods decompose into one call per record. `native` is the new
//! behaviour. A counting store wrapper counts every primitive store call, which is one
//! round trip on PostgreSQL.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keywarden_broker::store::{
    apply_revocation_stepwise, get_node_attestations_stepwise, write_grant_change_stepwise,
    AuditRecord, GrantChange, GrantEvent, GrantKind, GrantRecord, NewAuditRecord, NewGrantEvent,
    NewRevocation, RevocationRecord,
};
use keywarden_broker::{
    BrokerConfig, BrokerError, BrokerService, InMemoryStore, NodeAttestationRecord, PeerIdentity,
    RevokeAccessRequest, RevokeRequest, RevokeSpool, SignerClient, SshAccessRequest, Store,
    TeeShadowDecision, TeeShadowLimits, TeeShadowPayload, TeeShadowPod,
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

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn user_pubkey() -> String {
    PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519)
        .expect("gen ed25519")
        .public_key()
        .to_openssh()
        .expect("openssh pubkey")
}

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

// ---------------------------------------------------------------------------------------------
// Counting store
// ---------------------------------------------------------------------------------------------

/// In-memory store that counts every primitive call and can add latency per call.
///
/// With `native == false` the three batch methods decompose into per-record calls, which is the
/// pre-change behaviour. With `native == true` each batch method is one counted call.
#[derive(Debug)]
struct CountingStore {
    inner: InMemoryStore,
    native: bool,
    delay: StdDuration,
    calls: Mutex<BTreeMap<&'static str, usize>>,
    fail_attestation_reads: AtomicBool,
    /// Reads that include this node fail with a store error.
    fail_node: Mutex<Option<String>>,
    /// 0 none, 1 non-transient store error, 2 transient `StoreUnavailable`.
    fail_grant_change: AtomicU8,
    /// Event and audit appends fail, and a native grant change with them rolls back.
    fail_audit: AtomicBool,
}

impl CountingStore {
    fn new(native: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryStore::new(),
            native,
            delay: StdDuration::ZERO,
            calls: Mutex::new(BTreeMap::new()),
            fail_attestation_reads: AtomicBool::new(false),
            fail_node: Mutex::new(None),
            fail_grant_change: AtomicU8::new(0),
            fail_audit: AtomicBool::new(false),
        })
    }

    fn with_delay(native: bool, delay: StdDuration) -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryStore::new(),
            native,
            delay,
            calls: Mutex::new(BTreeMap::new()),
            fail_attestation_reads: AtomicBool::new(false),
            fail_node: Mutex::new(None),
            fail_grant_change: AtomicU8::new(0),
            fail_audit: AtomicBool::new(false),
        })
    }

    async fn hit(&self, name: &'static str) {
        *self.calls.lock().unwrap().entry(name).or_default() += 1;
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }

    fn total(&self) -> usize {
        self.calls.lock().unwrap().values().sum()
    }

    fn count(&self, name: &str) -> usize {
        self.calls.lock().unwrap().get(name).copied().unwrap_or(0)
    }

    fn reset(&self) {
        self.calls.lock().unwrap().clear();
    }

    fn attestation_reads(&self) -> usize {
        self.count("get_node_attestation") + self.count("get_node_attestations")
    }

    fn check_grant_change_failure(&self, change: &GrantChange) -> Result<(), BrokerError> {
        match self.fail_grant_change.load(Ordering::Acquire) {
            1 => return Err(BrokerError::Store("injected grant change failure".into())),
            2 => return Err(BrokerError::StoreUnavailable("injected outage".into())),
            _ => {}
        }
        let has_trail = change.event.is_some() || change.audit.is_some();
        if has_trail && self.fail_audit.load(Ordering::Acquire) {
            return Err(BrokerError::Store("injected audit failure".into()));
        }
        Ok(())
    }

    fn maybe_fail_read(&self, nodes: &[String]) -> Result<(), BrokerError> {
        let failing = self.fail_node.lock().unwrap().clone();
        if failing.is_some_and(|f| nodes.contains(&f)) {
            return Err(BrokerError::StoreUnavailable(
                "injected node read failure".into(),
            ));
        }
        if self.fail_attestation_reads.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "injected read failure".into(),
            ));
        }
        Ok(())
    }
}

macro_rules! counted_store_impl {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait]
        impl Store for CountingStore {
            $(async fn $name(&self, $($arg: $ty),*) -> $ret {
                self.hit(stringify!($name)).await;
                self.inner.$name($($arg),*).await
            })*

    async fn get_node_attestation(
        &self,
        node: &str,
    ) -> Result<Option<NodeAttestationRecord>, BrokerError> {
        self.hit("get_node_attestation").await;
        self.maybe_fail_read(&[node.to_owned()])?;
        self.inner.get_node_attestation(node).await
    }

    async fn get_node_attestations(
        &self,
        nodes: &[String],
    ) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        if !self.native {
            return get_node_attestations_stepwise(self, nodes).await;
        }
        self.hit("get_node_attestations").await;
        self.maybe_fail_read(nodes)?;
        self.inner.get_node_attestations(nodes).await
    }

    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError> {
        self.hit("append_grant_event").await;
        if self.fail_audit.load(Ordering::Acquire) {
            return Err(BrokerError::Store("injected event failure".into()));
        }
        self.inner.append_grant_event(event).await
    }

    async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError> {
        self.hit("append_audit").await;
        if self.fail_audit.load(Ordering::Acquire) {
            return Err(BrokerError::Store("injected audit failure".into()));
        }
        self.inner.append_audit(audit).await
    }

    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        if !self.native {
            return write_grant_change_stepwise(self, change).await;
        }
        self.hit("write_grant_change").await;
        self.check_grant_change_failure(change)?;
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
        if !self.native {
            // A driver without a native path pays one call for each part.
            self.hit("update_grant").await;
            if event.is_some() {
                self.hit("append_grant_event").await;
            }
            if audit.is_some() {
                self.hit("append_audit").await;
            }
        } else {
            self.hit("revoke_grant").await;
        }
        // The injected failures hit the combined write only, not the plain revoke.
        if event.is_some() || audit.is_some() {
            match self.fail_grant_change.load(Ordering::Acquire) {
                1 => return Err(BrokerError::Store("injected grant change failure".into())),
                2 => return Err(BrokerError::StoreUnavailable("injected outage".into())),
                _ => {}
            }
            if self.fail_audit.load(Ordering::Acquire) {
                return Err(BrokerError::Store("injected audit failure".into()));
            }
        }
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
        if !self.native {
            return apply_revocation_stepwise(self, pod, session, revocation).await;
        }
        self.hit("apply_revocation").await;
        self.inner.apply_revocation(pod, session, revocation).await
    }

    async fn apply_revocation_for_grants(
        &self,
        pod: &str,
        session: Option<&str>,
        grant_ids: Option<&[String]>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        if !self.native {
            return keywarden_broker::apply_revocation_for_grants_stepwise(
                self,
                pod,
                session,
                grant_ids,
                revocation,
            )
            .await;
        }
        self.hit("apply_revocation").await;
        self.inner
            .apply_revocation_for_grants(pod, session, grant_ids, revocation)
            .await
    }
        }
    };
}

counted_store_impl! {
        ping() -> Result<(), BrokerError>;
        spend_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<SpendOutcome, BrokerError>;
        spend_shadow_nonce(jti: &str, grant_id: &str, at: OffsetDateTime) -> Result<SpendOutcome, BrokerError>;
        cancel_nonce(jti: &str, reason: &str, at: OffsetDateTime) -> Result<(), BrokerError>;
        insert_grant(grant: &GrantRecord) -> Result<(), BrokerError>;
        update_grant(grant: &GrantRecord) -> Result<(), BrokerError>;
        get_active_grant(pod: &str, session: &str, kind: GrantKind, now: OffsetDateTime) -> Result<Option<GrantRecord>, BrokerError>;
        list_active_grants_for_pod(pod: &str, now: OffsetDateTime) -> Result<Vec<GrantRecord>, BrokerError>;
        count_active_grants_by_kind(now: OffsetDateTime) -> Result<Vec<(GrantKind, u64)>, BrokerError>;
        mark_grants_revoked(pod: &str, session: Option<&str>, at: OffsetDateTime) -> Result<Vec<GrantRecord>, BrokerError>;
        mark_grants_revoked_by_ids(grant_ids: &[String], at: OffsetDateTime) -> Result<Vec<GrantRecord>, BrokerError>;
        list_grant_events(grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError>;
        record_revocation(revocation: &NewRevocation) -> Result<RevocationRecord, BrokerError>;
        list_revocations_after(last_id: i64) -> Result<Vec<RevocationRecord>, BrokerError>;
        upsert_node_attestation(attestation: &NodeAttestationRecord) -> Result<(), BrokerError>;
        list_node_attestations() -> Result<Vec<NodeAttestationRecord>, BrokerError>;
        list_audits() -> Result<Vec<AuditRecord>, BrokerError>;
}

// ---------------------------------------------------------------------------------------------
// Parity and cache tests (no signer needed: the checks run before the signer call)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttState {
    Missing,
    Ready,
    Expired,
    SshdBad,
    KrlBad,
    LoopBad,
}

const ALL_STATES: [AttState; 6] = [
    AttState::Missing,
    AttState::Ready,
    AttState::Expired,
    AttState::SshdBad,
    AttState::KrlBad,
    AttState::LoopBad,
];

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_760_000_000).expect("timestamp")
}

fn record(node: &str, now: OffsetDateTime, state: AttState) -> Option<NodeAttestationRecord> {
    if state == AttState::Missing {
        return None;
    }
    Some(NodeAttestationRecord {
        node: node.to_owned(),
        token: format!("att-{node}"),
        ca_fingerprint: "SHA256:test".to_owned(),
        attested_at: now - Duration::seconds(10),
        expires_at: if state == AttState::Expired {
            now - Duration::seconds(1)
        } else {
            now + Duration::seconds(110)
        },
        sshd_config_ok: state != AttState::SshdBad,
        revoked_keys_readable: state != AttState::KrlBad,
        loopback_test_ok: state != AttState::LoopBad,
        updated_at: now,
    })
}

fn node_keys(nodes: &[&str]) -> NodeKeyRing {
    let mut ring = NodeKeyRing::new();
    for (i, node) in nodes.iter().enumerate() {
        let sk = SigningKey::from_bytes(&[u8::try_from(i).unwrap() + 1; 32]);
        ring.insert_bytes(*node, sk.verifying_key().to_bytes())
            .expect("insert node key");
    }
    ring
}

type SharedClock = Arc<Mutex<OffsetDateTime>>;

fn clocked_service(
    dir: &TempDir,
    store: Arc<CountingStore>,
    nodes: &[&str],
    tune: impl FnOnce(&mut BrokerConfig),
) -> (BrokerService, SharedClock) {
    let clock: SharedClock = Arc::new(Mutex::new(t0()));
    let c2 = Arc::clone(&clock);
    let mut cfg = BrokerConfig::new("test-deploy", TrustedKeyRing::new(), node_keys(nodes));
    cfg.max_grant_minutes = 60;
    tune(&mut cfg);
    let svc = BrokerService::with_clock(
        cfg,
        store,
        SignerClient::new(dir.path().join("unused-signer.sock"), current_uid()),
        RevokeSpool::open(dir.path().join("spool")).expect("spool"),
        Arc::new(move || *c2.lock().unwrap()),
    )
    .expect("service");
    (svc, clock)
}

async fn seed(store: &CountingStore, nodes: &[&str], states: &[AttState], now: OffsetDateTime) {
    for (node, state) in nodes.iter().zip(states) {
        if let Some(rec) = record(node, now, *state) {
            store
                .inner
                .upsert_node_attestation(&rec)
                .await
                .expect("seed");
        }
    }
}

fn ssh_req(nodes: &[&str], pod: &str, key: &str) -> SshAccessRequest {
    SshAccessRequest {
        request_id: None,
        session: "sess".to_owned(),
        user: keywarden_token::derive_principal(pod),
        thread: "thr".to_owned(),
        principal: keywarden_token::derive_principal(pod),
        public_key: key.to_owned(),
        nodes: nodes.iter().map(|n| (*n).to_owned()).collect(),
        minutes: Some(20),
        token: None,
        sa_token: None,
    }
}

/// Decision of the pre-change loop: first failing node in request order, else proceed.
fn oracle(nodes: &[&str], states: &[AttState]) -> String {
    for (node, state) in nodes.iter().zip(states) {
        match state {
            AttState::Ready => {}
            AttState::Missing => return format!("node '{node}' has no attestation"),
            _ => return format!("node '{node}' attestation is stale or failed readiness checks"),
        }
    }
    "proceed".to_owned()
}

fn outcome_text(res: Result<keywarden_broker::SshAccessResponse, BrokerError>) -> String {
    match res {
        Err(BrokerError::NodeError(m)) => m,
        // Past the attestation checks the re-sign path finds no grant: the decision was "proceed".
        Err(BrokerError::GrantError(m)) if m.contains("no active grant found for re-sign") => {
            "proceed".to_owned()
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

/// Exhaustive table: 6 states per node, 3 nodes, 216 combinations. Both store modes (cache off
/// and on) must give the same decision as the old per-node loop for every combination.
#[tokio::test]
async fn request_ssh_attestation_decision_matches_old_loop_for_all_combinations() {
    let nodes = ["node-0", "node-1", "node-2"];
    let pod = "pod-uid-table";
    let key = user_pubkey();
    for native in [false, true] {
        for ttl in [0, 15] {
            let mut checked = 0;
            for a in ALL_STATES {
                for b in ALL_STATES {
                    for c in ALL_STATES {
                        let states = [a, b, c];
                        let dir = TempDir::new().unwrap();
                        let store = CountingStore::new(native);
                        let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |cfg| {
                            cfg.attestation_cache_seconds = ttl;
                        });
                        let now = *clock.lock().unwrap();
                        seed(&store, &nodes, &states, now).await;
                        let want = oracle(&nodes, &states);
                        // Twice: the second call may be served from the cache.
                        for _ in 0..2 {
                            let got = outcome_text(
                                svc.request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
                                    .await,
                            );
                            assert_eq!(got, want, "native={native} ttl={ttl} states={states:?}");
                        }
                        checked += 1;
                    }
                }
            }
            assert_eq!(checked, 216);
        }
    }
}

/// Same table through the Phase A shadow tee path.
#[tokio::test]
async fn shadow_tee_attestation_decision_matches_old_loop_for_all_combinations() {
    let nodes = ["node-0", "node-1", "node-2"];
    for native in [false, true] {
        for ttl in [0, 15] {
            for a in ALL_STATES {
                for b in ALL_STATES {
                    for c in ALL_STATES {
                        let states = [a, b, c];
                        let dir = TempDir::new().unwrap();
                        let store = CountingStore::new(native);
                        let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |cfg| {
                            cfg.attestation_cache_seconds = ttl;
                        });
                        let now = *clock.lock().unwrap();
                        seed(&store, &nodes, &states, now).await;
                        let all_ready = states.iter().all(|s| *s == AttState::Ready);
                        for _ in 0..2 {
                            let resp = svc
                                .shadow_compare_tee(tee_payload(&nodes))
                                .await
                                .expect("tee");
                            assert_eq!(
                                resp.matched, all_ready,
                                "native={native} ttl={ttl} states={states:?}"
                            );
                            if !all_ready {
                                assert_eq!(resp.mismatches, vec!["attestation".to_owned()]);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Old-loop decision for a node list that may hold duplicates and static targets.
/// A name in `statics` skips the check. Every other name looks up its state in `states`.
fn oracle_named(nodes: &[&str], statics: &[&str], states: &BTreeMap<&str, AttState>) -> String {
    for node in nodes {
        if statics.contains(node) {
            continue;
        }
        match states[node] {
            AttState::Ready => {}
            AttState::Missing => return format!("node '{node}' has no attestation"),
            _ => return format!("node '{node}' attestation is stale or failed readiness checks"),
        }
    }
    "proceed".to_owned()
}

/// Duplicates in the node list and static targets give the same decision as the old loop.
#[tokio::test]
async fn request_ssh_decision_matches_old_loop_for_duplicates_and_static_targets() {
    let statics = ["s0"];
    let lists: [&[&str]; 8] = [
        &["n0", "n0"],
        &["n0", "n1", "n0"],
        &["n1", "n0", "n1", "n1"],
        &["s0"],
        &["s0", "s0"],
        &["s0", "n0"],
        &["n0", "s0", "n1", "s0", "n0"],
        &["n1", "s0", "n1"],
    ];
    let pod = "pod-uid-dups";
    let key = user_pubkey();
    let mut checked = 0;
    for native in [false, true] {
        for ttl in [0, 15] {
            for list in lists {
                for a in ALL_STATES {
                    for b in ALL_STATES {
                        let states = BTreeMap::from([("n0", a), ("n1", b)]);
                        let dir = TempDir::new().unwrap();
                        let store = CountingStore::new(native);
                        let (svc, clock) =
                            clocked_service(&dir, store.clone(), &["n0", "n1", "s0"], |cfg| {
                                cfg.attestation_cache_seconds = ttl;
                                cfg.static_targets =
                                    keywarden_signer::StaticTargets::new(BTreeMap::from([(
                                        "s0".to_owned(),
                                        keywarden_signer::StaticTarget::default(),
                                    )]))
                                    .expect("static targets");
                            });
                        let now = *clock.lock().unwrap();
                        seed(&store, &["n0", "n1"], &[a, b], now).await;
                        let want = oracle_named(list, &statics, &states);
                        for _ in 0..2 {
                            let got = outcome_text(
                                svc.request_ssh(peer_for(pod), ssh_req(list, pod, &key))
                                    .await,
                            );
                            assert_eq!(
                                got, want,
                                "native={native} ttl={ttl} list={list:?} states={states:?}"
                            );
                        }
                        if list.iter().all(|n| statics.contains(n)) {
                            assert_eq!(
                                store.attestation_reads(),
                                0,
                                "a list of static targets reads no attestation"
                            );
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 2 * 2 * 8 * 36);
}

/// A store error in the middle of the node list is returned as a store error and never as a
/// grant. The old loop returned a node decision when an earlier node was not ready, and the
/// store error otherwise. The batch read fails as a whole, so it reports the store error for
/// every state of the other nodes. This is the one known difference. It denies access too, and
/// the client retries a store error.
#[tokio::test]
async fn store_error_in_the_middle_of_the_list_denies_access() {
    let nodes = ["n0", "n1", "n2"];
    let pod = "pod-uid-mid-error";
    let key = user_pubkey();
    for native in [false, true] {
        for ttl in [0, 15] {
            for a in ALL_STATES {
                for c in ALL_STATES {
                    let states = [a, AttState::Ready, c];
                    let dir = TempDir::new().unwrap();
                    let store = CountingStore::new(native);
                    let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |cfg| {
                        cfg.attestation_cache_seconds = ttl;
                    });
                    let now = *clock.lock().unwrap();
                    seed(&store, &nodes, &states, now).await;
                    *store.fail_node.lock().unwrap() = Some("n1".to_owned());
                    let res = svc
                        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
                        .await;
                    assert!(
                        matches!(res, Err(BrokerError::StoreUnavailable(_))),
                        "native={native} ttl={ttl} states={states:?}: {res:?}"
                    );
                    // Once the store recovers, the decision equals the old loop again.
                    *store.fail_node.lock().unwrap() = None;
                    let got = outcome_text(
                        svc.request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
                            .await,
                    );
                    assert_eq!(got, oracle(&nodes, &states), "states={states:?}");
                }
            }
        }
    }
}

fn seeded_grant(kind: GrantKind, pod: &str, now: OffsetDateTime) -> GrantRecord {
    GrantRecord {
        id: format!("grt-{}-{pod}", kind.as_str()),
        kind,
        pod: pod.to_owned(),
        session: "sess".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["n0".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::hours(1),
        state: keywarden_broker::store::GrantState::Active,
        approver: "owner".to_owned(),
        issuer: "issuer".to_owned(),
        serials: vec![],
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    }
}

fn revoke_req(kind: GrantKind) -> RevokeAccessRequest {
    RevokeAccessRequest {
        kind: kind.as_str().to_owned(),
        target: None,
        sa_token: None,
    }
}

/// A failed event or audit write must never keep a grant active. The revoke lands on its own,
/// for every grant kind that `revoke_access` serves, and a metric counts the lost audit write.
#[tokio::test]
async fn revoke_access_still_revokes_when_the_audit_write_fails() {
    let pod = "pod-fail-closed";
    for native in [false, true] {
        for kind in [GrantKind::Ssh, GrantKind::MetricsScrape, GrantKind::DbRead] {
            let dir = TempDir::new().unwrap();
            let store = CountingStore::new(native);
            let (svc, clock) = clocked_service(&dir, store.clone(), &["n0"], |_| {});
            let now = *clock.lock().unwrap();
            let grant = seeded_grant(kind, pod, now);
            store.inner.insert_grant(&grant).await.unwrap();
            store.fail_audit.store(true, Ordering::Release);

            let res = svc
                .revoke_access(peer_for(pod), revoke_req(kind))
                .await
                .expect("revoke_access succeeds");
            assert_eq!(res.revoked_count, 1, "native={native} kind={kind:?}");
            assert!(
                store
                    .inner
                    .list_active_grants_for_pod(pod, now)
                    .await
                    .unwrap()
                    .is_empty(),
                "the grant must be revoked: native={native} kind={kind:?}"
            );
            assert!(store.inner.list_audits().await.unwrap().is_empty());
            let metrics = svc.render_metrics().await;
            assert!(
                metrics.contains("keywarden_audit_write_failures_total{op=\"audit\"} 1"),
                "audit failure metric missing: {metrics}"
            );
            assert!(
                metrics.contains("keywarden_audit_write_failures_total{op=\"grant_event\"} 1"),
                "event failure metric missing: {metrics}"
            );
        }
    }
}

/// A non-transient failure of the combined write falls back to a plain revoke and the audit
/// trail is still written when the store accepts it.
#[tokio::test]
async fn revoke_access_falls_back_to_a_plain_revoke_and_keeps_the_audit_trail() {
    let pod = "pod-fallback";
    for kind in [GrantKind::Ssh, GrantKind::MetricsScrape, GrantKind::DbRead] {
        let dir = TempDir::new().unwrap();
        let store = CountingStore::new(true);
        let (svc, clock) = clocked_service(&dir, store.clone(), &["n0"], |_| {});
        let now = *clock.lock().unwrap();
        store
            .inner
            .insert_grant(&seeded_grant(kind, pod, now))
            .await
            .unwrap();
        store.fail_grant_change.store(1, Ordering::Release);
        let res = svc
            .revoke_access(peer_for(pod), revoke_req(kind))
            .await
            .expect("revoke_access succeeds");
        assert_eq!(res.revoked_count, 1, "kind={kind:?}");
        assert!(store
            .inner
            .list_active_grants_for_pod(pod, now)
            .await
            .unwrap()
            .is_empty());
        let audits = store.inner.list_audits().await.unwrap();
        assert_eq!(audits.len(), 1, "kind={kind:?}");
        assert_eq!(audits[0].action, "revoke");
        assert!(!svc
            .render_metrics()
            .await
            .contains("keywarden_audit_write_failures_total{"));
    }
}

/// A transient outage is still returned to the client, which retries. Nothing is half written.
#[tokio::test]
async fn revoke_access_returns_a_transient_store_error_for_retry() {
    let pod = "pod-transient";
    let dir = TempDir::new().unwrap();
    let store = CountingStore::new(true);
    let (svc, clock) = clocked_service(&dir, store.clone(), &["n0"], |_| {});
    let now = *clock.lock().unwrap();
    store
        .inner
        .insert_grant(&seeded_grant(GrantKind::Ssh, pod, now))
        .await
        .unwrap();
    store.fail_grant_change.store(2, Ordering::Release);
    let err = svc
        .revoke_access(peer_for(pod), revoke_req(GrantKind::Ssh))
        .await
        .expect_err("transient error");
    assert!(matches!(err, BrokerError::StoreUnavailable(_)), "{err:?}");
    store.fail_grant_change.store(0, Ordering::Release);
    let res = svc
        .revoke_access(peer_for(pod), revoke_req(GrantKind::Ssh))
        .await
        .expect("retry succeeds");
    assert_eq!(res.revoked_count, 1);
}

fn tee_payload(nodes: &[&str]) -> TeeShadowPayload {
    TeeShadowPayload {
        version: 1,
        time: "2026-01-01T00:00:00Z".to_owned(),
        source: "external-issuer".to_owned(),
        action: "ssh".to_owned(),
        pod: TeeShadowPod {
            name: "agent-0".to_owned(),
            uid: "pod-uid-123".to_owned(),
            session: Some("sess-1".to_owned()),
            thread: Some("thr-1".to_owned()),
            node: Some("worker-1".to_owned()),
        },
        request_id: Some("req-1".to_owned()),
        nodes: nodes.iter().map(|n| (*n).to_owned()).collect(),
        minutes: 30,
        limits: Some(TeeShadowLimits {
            max_minutes: Some(60),
            extend_cap_minutes: Some(180),
            per_hour: Some(10),
        }),
        decision: TeeShadowDecision {
            status: 200,
            granted: true,
            code: None,
            nodes: Some(nodes.iter().map(|n| (*n).to_owned()).collect()),
            serial: Some(42),
            expires: Some("2026-01-01T00:30:00Z".to_owned()),
            revoked: None,
        },
    }
}

#[tokio::test]
async fn batch_read_is_one_store_call_for_six_nodes_and_error_behaviour_is_kept() {
    let nodes = ["n0", "n1", "n2", "n3", "n4", "n5"];
    let pod = "pod-uid-batch";
    let key = user_pubkey();

    let dir = TempDir::new().unwrap();
    let old = CountingStore::new(false);
    let (svc_old, _) = clocked_service(&dir, old.clone(), &nodes, |c| {
        c.attestation_cache_seconds = 0
    });
    seed(&old, &nodes, &[AttState::Ready; 6], t0()).await;
    let _ = svc_old
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(old.attestation_reads(), 6, "old path reads once per node");

    let dir2 = TempDir::new().unwrap();
    let new = CountingStore::new(true);
    let (svc_new, _) = clocked_service(&dir2, new.clone(), &nodes, |c| {
        c.attestation_cache_seconds = 0
    });
    seed(&new, &nodes, &[AttState::Ready; 6], t0()).await;
    let _ = svc_new
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(
        new.attestation_reads(),
        1,
        "new path reads all nodes at once"
    );
    assert_eq!(new.count("get_node_attestation"), 0);

    // A store error is still returned as a store error, never as a decision.
    new.fail_attestation_reads.store(true, Ordering::Release);
    let err = svc_new
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await
        .expect_err("store failure");
    assert!(matches!(err, BrokerError::StoreUnavailable(_)), "{err:?}");
}

#[tokio::test]
async fn cache_serves_within_ttl_and_rereads_after_ttl() {
    let nodes = ["n0", "n1"];
    let pod = "pod-uid-cache";
    let key = user_pubkey();
    let dir = TempDir::new().unwrap();
    let store = CountingStore::new(true);
    let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |_| {});
    seed(&store, &nodes, &[AttState::Ready; 2], t0()).await;
    let call = || svc.request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key));

    let _ = call().await;
    assert_eq!(store.attestation_reads(), 1);
    *clock.lock().unwrap() = t0() + Duration::seconds(14);
    let _ = call().await;
    assert_eq!(store.attestation_reads(), 1, "served from cache at 14 s");
    *clock.lock().unwrap() = t0() + Duration::seconds(15);
    let _ = call().await;
    assert_eq!(store.attestation_reads(), 2, "cache entry ends at the TTL");
}

#[tokio::test]
async fn cache_never_serves_a_record_past_its_expiry() {
    let nodes = ["n0"];
    let pod = "pod-uid-expiry";
    let key = user_pubkey();
    let dir = TempDir::new().unwrap();
    let store = CountingStore::new(true);
    let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |_| {});
    // Record valid for only 5 more seconds, cache TTL 15 s.
    let mut rec = record("n0", t0(), AttState::Ready).unwrap();
    rec.expires_at = t0() + Duration::seconds(5);
    store.inner.upsert_node_attestation(&rec).await.unwrap();

    let first = svc
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(outcome_text(first), "proceed");
    *clock.lock().unwrap() = t0() + Duration::seconds(6);
    let second = svc
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(
        outcome_text(second),
        "node 'n0' attestation is stale or failed readiness checks",
        "an expired record is denied even when the cache entry is younger than the TTL"
    );
}

#[tokio::test]
async fn cache_ttl_is_clamped_to_the_attestation_freshness_window() {
    let nodes = ["n0"];
    let pod = "pod-uid-clamp";
    let key = user_pubkey();
    let dir = TempDir::new().unwrap();
    let store = CountingStore::new(true);
    // Operator asks for 600 s but the freshness window is 10 s.
    let (svc, clock) = clocked_service(&dir, store.clone(), &nodes, |c| {
        c.attestation_cache_seconds = 600;
        c.attestation_max_age_seconds = 10;
    });
    let mut rec = record("n0", t0(), AttState::Ready).unwrap();
    rec.expires_at = t0() + Duration::seconds(1000);
    store.inner.upsert_node_attestation(&rec).await.unwrap();

    let _ = svc
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    *clock.lock().unwrap() = t0() + Duration::seconds(9);
    let _ = svc
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(store.attestation_reads(), 1);
    *clock.lock().unwrap() = t0() + Duration::seconds(10);
    let _ = svc
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(
        store.attestation_reads(),
        2,
        "TTL is min(cache, freshness window)"
    );
}

#[tokio::test]
async fn cache_can_be_disabled_and_never_stores_unready_records() {
    let nodes = ["n0"];
    let pod = "pod-uid-off";
    let key = user_pubkey();

    let dir = TempDir::new().unwrap();
    let store = CountingStore::new(true);
    let (svc, _) = clocked_service(&dir, store.clone(), &nodes, |c| {
        c.attestation_cache_seconds = 0
    });
    seed(&store, &nodes, &[AttState::Ready], t0()).await;
    for _ in 0..3 {
        let _ = svc
            .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
            .await;
    }
    assert_eq!(store.attestation_reads(), 3, "TTL 0 disables the cache");

    // Not-ready record: re-read each time, and a fix in the store applies on the next request.
    let dir2 = TempDir::new().unwrap();
    let store2 = CountingStore::new(true);
    let (svc2, _) = clocked_service(&dir2, store2.clone(), &nodes, |_| {});
    seed(&store2, &nodes, &[AttState::LoopBad], t0()).await;
    for _ in 0..2 {
        let got = svc2
            .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
            .await;
        assert!(outcome_text(got).contains("stale or failed readiness"));
    }
    assert_eq!(store2.attestation_reads(), 2, "denials are never cached");
    seed(&store2, &nodes, &[AttState::Ready], t0()).await;
    let got = svc2
        .request_ssh(peer_for(pod), ssh_req(&nodes, pod, &key))
        .await;
    assert_eq!(outcome_text(got), "proceed");
}

// ---------------------------------------------------------------------------------------------
// Round trips on the full issue, extend and revoke paths (real signer)
// ---------------------------------------------------------------------------------------------

struct Signer {
    _dir: TempDir,
    socket: std::path::PathBuf,
    ca_fp: String,
    issuer_sk: SigningKey,
    issuer_keys: TrustedKeyRing,
    node_sk: BTreeMap<String, SigningKey>,
    node_keys: NodeKeyRing,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Signer {
    fn start(deployment: &str, nodes: &[String]) -> Self {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        let socket = dir.path().join("signer.sock");
        let issuer_sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut issuer_keys = TrustedKeyRing::new();
        issuer_keys
            .insert(
                TrustedKey::from_bytes(
                    "issuer-1",
                    "approval-service",
                    issuer_sk.verifying_key().to_bytes(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut node_sk = BTreeMap::new();
        let mut node_keys = NodeKeyRing::new();
        for (i, node) in nodes.iter().enumerate() {
            let sk = SigningKey::from_bytes(&[u8::try_from(i).unwrap() + 21; 32]);
            node_keys
                .insert_bytes(node, sk.verifying_key().to_bytes())
                .unwrap();
            node_sk.insert(node.clone(), sk);
        }
        let ca_private = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let ca_path = dir.path().join("ca");
        std::fs::write(
            &ca_path,
            ca_private
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let ca = CaSigner::from_file(&ca_path, false).unwrap();
        let ca_fp = ca.fingerprint().to_owned();
        let mut cfg = SignerConfig::new(deployment, state, issuer_keys.clone(), node_keys.clone());
        cfg.strict_perms = false;
        let service = Arc::new(SignerService::new(cfg, ca).unwrap());
        let server = SignerServer::bind(
            ServerConfig {
                socket_path: socket.clone(),
                allowed_broker_uid: current_uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            service,
        )
        .unwrap();
        let shutdown = server.shutdown_handle();
        let handle = std::thread::spawn(move || {
            let _ = server.serve();
        });
        Self {
            _dir: dir,
            socket,
            ca_fp,
            issuer_sk,
            issuer_keys,
            node_sk,
            node_keys,
            shutdown,
            handle: Some(handle),
        }
    }

    fn attestation(&self, node: &str, now: OffsetDateTime) -> String {
        sign_attestation(
            self.node_sk.get(node).unwrap(),
            &NodeAttestation {
                node: node.to_owned(),
                ca_fingerprint: self.ca_fp.clone(),
                timestamp: format_utc_rfc3339(now).unwrap(),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .unwrap()
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn approval_token(
    sk: &SigningKey,
    deployment: &str,
    kind: TokenKind,
    pod: &str,
    session: &str,
    nodes: &[String],
    jti: &str,
) -> String {
    let now = OffsetDateTime::now_utc();
    let claims = TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: format!("keywarden:{deployment}"),
        kind,
        pod: pod.to_owned(),
        session: session.to_owned(),
        nodes: Some(nodes.to_vec()),
        minutes: 20,
        jti: format!("{jti}-0123456789abcdefghijklmnop"),
        iat: format_utc_rfc3339(now).unwrap(),
        exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).unwrap(),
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
    sign_token(sk, "issuer-1", &claims).unwrap()
}

struct Env {
    signer: Signer,
    store: Arc<CountingStore>,
    svc: BrokerService,
    nodes: Vec<String>,
    key: String,
    _dir: TempDir,
}

const DEPLOY: &str = "latency-deploy";

impl Env {
    async fn new(native: bool, ttl: i64, node_count: usize, delay: StdDuration) -> Self {
        let nodes: Vec<String> = (0..node_count).map(|i| format!("node-{i}")).collect();
        let signer = Signer::start(DEPLOY, &nodes);
        let dir = TempDir::new().unwrap();
        let store = CountingStore::with_delay(native, delay);
        let mut cfg =
            BrokerConfig::new(DEPLOY, signer.issuer_keys.clone(), signer.node_keys.clone());
        cfg.attestation_cache_seconds = ttl;
        let svc = BrokerService::new(
            cfg,
            store.clone(),
            SignerClient::new(&signer.socket, current_uid()),
            RevokeSpool::open(dir.path().join("spool")).unwrap(),
        )
        .unwrap();
        for node in &nodes {
            let att = signer.attestation(node, OffsetDateTime::now_utc());
            svc.submit_attestation(&att).await.expect("attest");
        }
        store.reset();
        Self {
            signer,
            store,
            svc,
            nodes,
            key: user_pubkey(),
            _dir: dir,
        }
    }

    async fn request(
        &self,
        pod: &str,
        session: &str,
        kind: TokenKind,
        jti: &str,
    ) -> keywarden_broker::SshAccessResponse {
        let token = approval_token(
            &self.signer.issuer_sk,
            DEPLOY,
            kind,
            pod,
            session,
            &self.nodes,
            jti,
        );
        let principal = keywarden_token::derive_principal(pod);
        self.svc
            .request_ssh(
                peer_for(pod),
                SshAccessRequest {
                    request_id: None,
                    session: session.to_owned(),
                    user: principal.clone(),
                    thread: "thr".to_owned(),
                    principal,
                    public_key: self.key.clone(),
                    nodes: self.nodes.clone(),
                    minutes: Some(20),
                    token: Some(token),
                    sa_token: None,
                },
            )
            .await
            .expect("request_ssh")
    }
}

/// Round trips for a 6-node issue: old 11, new 4 cold and 3 warm.
#[tokio::test]
async fn issue_round_trips_drop_from_eleven_to_four_cold_and_three_warm() {
    let pod = "pod-issue-count";

    let old = Env::new(false, 0, 6, StdDuration::ZERO).await;
    old.request(pod, "s1", TokenKind::Ssh, "jti-old-1").await;
    let before = old.store.total();
    let before_calls = old.store.calls.lock().unwrap().clone();

    let new = Env::new(true, 15, 6, StdDuration::ZERO).await;
    new.request(pod, "s1", TokenKind::Ssh, "jti-new-1").await;
    let cold = new.store.total();
    let cold_calls = new.store.calls.lock().unwrap().clone();
    new.store.reset();
    new.request(pod, "s2", TokenKind::Ssh, "jti-new-2").await;
    let warm = new.store.total();

    eprintln!("issue round trips before={before} {before_calls:?}");
    eprintln!("issue round trips after cold={cold} {cold_calls:?}");
    eprintln!("issue round trips after warm={warm}");
    assert_eq!(before, 11);
    assert_eq!(cold, 4);
    assert_eq!(warm, 3);
    assert_eq!(cold_calls.get("write_grant_change"), Some(&1));

    // Same stored result: one grant, one event, one audit row, same shape.
    for env in [&old, &new] {
        let grants = env
            .store
            .inner
            .list_active_grants_for_pod(pod, OffsetDateTime::now_utc())
            .await
            .unwrap();
        assert!(!grants.is_empty());
        let g = grants.iter().find(|g| g.session == "s1").expect("grant s1");
        assert_eq!(g.nodes.len(), 6);
        assert_eq!(g.serials.len(), 1);
        let events = env.store.inner.list_grant_events(&g.id).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "issue");
        assert_eq!(events[0].actor, "owner-test");
        let audits = env.store.inner.list_audits().await.unwrap();
        assert_eq!(
            audits.iter().filter(|a| a.action == "issue").count(),
            grants.len()
        );
    }
}

#[tokio::test]
async fn extend_and_revoke_access_use_one_write_call() {
    let pod = "pod-extend-count";
    let mut results = Vec::new();
    for native in [false, true] {
        let env = Env::new(native, if native { 15 } else { 0 }, 6, StdDuration::ZERO).await;
        env.request(pod, "s1", TokenKind::Ssh, "jti-1").await;
        env.store.reset();
        env.request(pod, "s1", TokenKind::SshExtend, "jti-2").await;
        let extend_total = env.store.total();
        let extend_writes = env.store.count("update_grant")
            + env.store.count("append_grant_event")
            + env.store.count("append_audit")
            + env.store.count("write_grant_change");

        env.store.reset();
        let revoked = env
            .svc
            .revoke_access(
                peer_for(pod),
                RevokeAccessRequest {
                    kind: "ssh".to_owned(),
                    target: None,
                    sa_token: None,
                },
            )
            .await
            .expect("revoke_access");
        assert_eq!(revoked.revoked_count, 1);
        let revoke_total = env.store.total();

        let grants = env.store.inner.list_audits().await.unwrap();
        let actions: Vec<String> = grants.iter().map(|a| a.action.clone()).collect();
        assert_eq!(actions, vec!["issue", "extend", "revoke"]);
        results.push((extend_total, extend_writes, revoke_total));
    }
    eprintln!("extend/revoke_access (total, writes, revoke_total) old/new = {results:?}");
    // Old: 6 reads + grant read + spend + 3 writes = 11. New (cache warm): grant read + spend + 1.
    assert_eq!(results[0], (11, 3, 4));
    assert_eq!(results[1], (3, 1, 2));
}

#[tokio::test]
async fn revoke_flush_records_tombstone_and_revokes_grants_in_one_call() {
    let pod = "pod-revoke-count";
    let mut results = Vec::new();
    for native in [false, true] {
        let env = Env::new(native, 15, 2, StdDuration::ZERO).await;
        env.request(pod, "s1", TokenKind::Ssh, "jti-1").await;
        env.store.reset();
        let resp = env
            .svc
            .revoke(
                peer_for(pod),
                RevokeRequest {
                    session: Some("s1".to_owned()),
                    grant_id: None,
                    serial: None,
                    nodes: env.nodes.clone(),
                    reason: None,
                    sa_token: None,
                },
            )
            .await
            .expect("revoke");
        assert!(resp.flushed);
        let flush_calls = env.store.count("mark_grants_revoked")
            + env.store.count("record_revocation")
            + env.store.count("apply_revocation");
        let revs = env.store.inner.list_revocations_after(0).await.unwrap();
        assert_eq!(revs.len(), 1);
        assert!(env
            .store
            .inner
            .list_active_grants_for_pod(pod, OffsetDateTime::now_utc())
            .await
            .unwrap()
            .is_empty());
        results.push(flush_calls);
    }
    eprintln!("revoke flush store calls old/new = {results:?}");
    assert_eq!(results, vec![2, 1]);
}

/// With a per-call latency, the new path is much faster on a 6-node issue.
#[tokio::test]
async fn issue_wall_time_drops_with_per_call_latency() {
    let delay = StdDuration::from_millis(40);
    let pod = "pod-issue-latency";
    let old = Env::new(false, 0, 6, delay).await;
    let t = std::time::Instant::now();
    old.request(pod, "s1", TokenKind::Ssh, "jti-a").await;
    let old_elapsed = t.elapsed();

    let new = Env::new(true, 15, 6, delay).await;
    let t = std::time::Instant::now();
    new.request(pod, "s1", TokenKind::Ssh, "jti-b").await;
    let new_elapsed = t.elapsed();
    eprintln!("issue wall time at 40 ms per call: old={old_elapsed:?} new={new_elapsed:?}");
    // Old: 11 sequential calls (>= 440 ms). New: the grant read overlaps the batch read, so
    // 3 sequential steps (about 120 ms).
    assert!(
        old_elapsed >= StdDuration::from_millis(440),
        "{old_elapsed:?}"
    );
    assert!(
        new_elapsed + delay * 4 < old_elapsed,
        "{new_elapsed:?} vs {old_elapsed:?}"
    );
}

#[tokio::test]
async fn submit_attestation_drops_the_cached_copy() {
    let env = Env::new(true, 15, 1, StdDuration::ZERO).await;
    let pod = "pod-submit";
    env.request(pod, "s1", TokenKind::Ssh, "jti-1").await;
    assert_eq!(env.store.attestation_reads(), 1);
    env.request(pod, "s2", TokenKind::Ssh, "jti-2").await;
    assert_eq!(
        env.store.attestation_reads(),
        1,
        "second issue hits the cache"
    );
    let att = env
        .signer
        .attestation(&env.nodes[0], OffsetDateTime::now_utc());
    env.svc.submit_attestation(&att).await.expect("submit");
    env.request(pod, "s3", TokenKind::Ssh, "jti-3").await;
    assert_eq!(
        env.store.attestation_reads(),
        2,
        "a new attestation forces a re-read"
    );
}
