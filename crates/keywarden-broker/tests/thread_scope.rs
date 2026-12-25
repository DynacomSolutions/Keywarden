//! Integration tests for thread-level, thread-to-child (`thread_and_children`),
//! and thread-to-thread (`thread_to_thread`) scoped grants across SSH and gate RPCs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use keywarden_aws_gate::{
    AwsCredentials, AwsSecretValue, GetCredentialsRequest, HealthzResponse as AwsHealthz,
};
use keywarden_broker::{
    AwsGateTransport, AwsSsoReadRequest, BrokerConfig, BrokerError, BrokerService,
    CloudwardenSecretRequest, DbGateTransport, DbReadQueryRequest, DbReadRequest, GrantKind,
    GrantRecord, GrantState, GwsGateTransport, GwsTokenRequest, InMemoryStore,
    MetricsScrapeRequest, OwnerRevokeRequest, PeerIdentity, PodLabeler, RecordingPodLabeler,
    RevokeAccessRequest, RevokeRequest, RevokeSpool, SecretsGateTransport, SignerClient,
    SshAccessRequest, StaticThreadLineageResolver, Store, ThreadLineage,
};
use keywarden_db_gate::{
    DbQueryResult, DropResponse, HealthzResponse as DbHealthz, MintResponse, SweepResponse,
};
use keywarden_gws_gate::{
    AccessToken, GwsAccessLevel, GwsTokenResponse as GateGwsTokenResponse,
    HealthzResponse as GwsHealthz, MintTokenRequest,
};
use keywarden_secrets_gate::{
    HealthzResponse as SecretsHealthz, PodToken, SecretAction, SecretRelayRequest,
    SecretRelayResponse, SecretValue,
};
use keywarden_signer::{
    sign_attestation, CaSigner, NodeAttestation, NodeKeyRing, ServerConfig, SignerConfig,
    SignerServer, SignerService,
};
use keywarden_token::{
    derive_principal, format_utc_rfc3339, sign_token, GrantScope, GwsScope, TokenClaims, TokenKind,
    TrustedKey, TrustedKeyRing, SUPPORTED_VERSION, TOKEN_LIFETIME_SECONDS,
};
use serde_json::json;
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn make_pubkey() -> String {
    let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ed25519");
    key.public_key().to_openssh().expect("openssh pubkey")
}

fn peer_for(pod_uid: &str) -> PeerIdentity {
    PeerIdentity {
        pid: 4242,
        uid: current_uid(),
        gid: current_uid(),
        pod_uid: pod_uid.to_owned(),
        namespace: Some("agents".to_owned()),
        pod_name: Some(format!("pod-{pod_uid}")),
        lineage: None,
    }
}

struct ScopedSshHarness {
    _dir: TempDir,
    service: Arc<BrokerService>,
    store: Arc<InMemoryStore>,
    issuer_sk: SigningKey,
    clock: Arc<Mutex<OffsetDateTime>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ScopedSshHarness {
    async fn start(
        nodes: &[&str],
        lineage_resolver: Option<Arc<StaticThreadLineageResolver>>,
        configure: impl FnOnce(&mut BrokerConfig),
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
        let clock = Arc::new(Mutex::new(now));

        let state_dir = dir.path().join("signer-state");
        std::fs::create_dir_all(&state_dir).expect("mkdir signer-state");
        let socket_path = dir.path().join("signer.sock");

        let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut issuer_keys = TrustedKeyRing::new();
        issuer_keys
            .insert(
                TrustedKey::from_bytes(
                    "issuer-1",
                    "approval-service",
                    issuer_sk.verifying_key().to_bytes(),
                )
                .expect("trusted key"),
            )
            .expect("insert issuer key");

        let mut node_keys_sk = BTreeMap::new();
        let mut node_keys = NodeKeyRing::new();
        for (i, &node) in nodes.iter().enumerate() {
            let sk = SigningKey::from_bytes(&[(i as u8) + 31; 32]);
            node_keys
                .insert_bytes(node, sk.verifying_key().to_bytes())
                .expect("insert node key");
            node_keys_sk.insert(node.to_owned(), sk);
        }

        let ca_private =
            PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ca");
        let ca_key_path = dir.path().join("ca_ed25519");
        std::fs::write(
            &ca_key_path,
            ca_private
                .to_openssh(ssh_key::LineEnding::LF)
                .expect("ca pem")
                .as_bytes(),
        )
        .expect("write ca key");
        let ca = CaSigner::from_file(&ca_key_path, false).expect("load ca");
        let ca_fingerprint = ca.fingerprint().to_owned();

        let mut signer_cfg = SignerConfig::new(
            "scope-deploy",
            state_dir,
            issuer_keys.clone(),
            node_keys.clone(),
        );
        signer_cfg.strict_perms = false;
        let signer_clock = Arc::clone(&clock);
        let signer_svc = Arc::new(
            SignerService::with_clock(
                signer_cfg,
                ca,
                Arc::new(move || *signer_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("signer service"),
        );
        let signer_server = SignerServer::bind(
            ServerConfig {
                socket_path: socket_path.clone(),
                allowed_broker_uid: current_uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            signer_svc,
        )
        .expect("bind signer");
        let shutdown = signer_server.shutdown_handle();
        let handle = std::thread::spawn(move || {
            let _ = signer_server.serve();
        });

        let store = Arc::new(InMemoryStore::new());
        let spool = RevokeSpool::open(dir.path().join("spool")).expect("open spool");
        let mut cfg = BrokerConfig::new("scope-deploy", issuer_keys, node_keys);
        if let Some(resolver) = lineage_resolver {
            cfg.lineage_resolver = Some(resolver);
        }
        configure(&mut cfg);

        let broker_clock = Arc::clone(&clock);
        let service = Arc::new(
            BrokerService::with_clock(
                cfg,
                Arc::clone(&store) as Arc<dyn Store>,
                SignerClient::new(&socket_path, current_uid()),
                spool,
                Arc::new(move || *broker_clock.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("broker service"),
        );

        // Attest every node.
        for (&node, sk) in nodes.iter().zip(node_keys_sk.values()) {
            let att = NodeAttestation {
                node: node.to_owned(),
                ca_fingerprint: ca_fingerprint.clone(),
                timestamp: format_utc_rfc3339(now).expect("fmt"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            };
            let raw = sign_attestation(sk, &att).expect("sign attestation");
            service
                .submit_attestation(&raw)
                .await
                .expect("submit attestation");
        }

        Self {
            _dir: dir,
            service,
            store,
            issuer_sk,
            clock,
            shutdown,
            handle: Some(handle),
        }
    }

    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_ssh_token(
        &self,
        pod: &str,
        session: &str,
        nodes: &[&str],
        minutes: u32,
        jti: &str,
        grant_scope: Option<GrantScope>,
        thread_id: Option<&str>,
        target_threads: Option<Vec<&str>>,
    ) -> String {
        let now = self.now();
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:scope-deploy".to_owned(),
            kind: TokenKind::Ssh,
            pod: pod.to_owned(),
            session: session.to_owned(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: jti.to_owned(),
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
            grant_scope,
            thread_id: thread_id.map(str::to_owned),
            target_threads: target_threads.map(|v| v.into_iter().map(str::to_owned).collect()),
        };
        sign_token(&self.issuer_sk, "issuer-1", &claims).expect("sign token")
    }

    fn ssh_req(
        &self,
        pod: &str,
        session: &str,
        thread: &str,
        nodes: &[&str],
        minutes: Option<u32>,
        token: Option<String>,
    ) -> SshAccessRequest {
        let principal = derive_principal(pod);
        SshAccessRequest {
            request_id: None,
            session: session.to_owned(),
            user: principal.clone(),
            thread: thread.to_owned(),
            principal,
            public_key: make_pubkey(),
            nodes: nodes.iter().map(|s| (*s).to_owned()).collect(),
            minutes,
            token,
            sa_token: None,
        }
    }
}

impl Drop for ScopedSshHarness {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Test 1: Parent approves SSH with `thread_and_children` -> 4 child threads with verified parent
/// lineage each obtain SSH certs without any new approval token -> all 4 cert serials are recorded
/// on the parent grant -> revoking parent grant tombstones all 5 serials (parent + 4 children),
/// emits pod tombstones for all 4 child pods, and rejects subsequent child requests.
#[tokio::test]
async fn test1_parent_thread_and_children_grants_four_children_and_revokes_all() {
    let mut resolver = StaticThreadLineageResolver::new().with_pod(
        "pod-parent",
        ThreadLineage {
            thread_id: "thread-parent".to_owned(),
            parent_thread_id: None,
            root_thread_id: Some("thread-parent".to_owned()),
            ancestor_thread_ids: Vec::new(),
        },
    );
    for i in 1..=4 {
        resolver.insert(
            format!("pod-child-{i}"),
            ThreadLineage {
                thread_id: format!("thread-child-{i}"),
                parent_thread_id: Some("thread-parent".to_owned()),
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: vec!["thread-parent".to_owned()],
            },
        );
    }
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(Arc::new(resolver)), |_| {}).await;

    // Parent approves SSH with thread_and_children for 30 minutes.
    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a", "node-b"],
        30,
        "jti_parent_children_00001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-parent"),
        None,
    );
    let parent_resp = h
        .service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thread-parent",
                &["node-a", "node-b"],
                Some(30),
                Some(tok),
            ),
        )
        .await
        .expect("parent ssh grant succeeds");

    // 4 child threads request SSH certs without any approval token.
    let mut all_serials = BTreeSet::from([parent_resp.sign.serial]);
    for i in 1..=4 {
        let child_pod = format!("pod-child-{i}");
        let child_thread = format!("thread-child-{i}");
        let child_resp = h
            .service
            .request_ssh(
                peer_for(&child_pod),
                h.ssh_req(
                    &child_pod,
                    &format!("sess-child-{i}"),
                    &child_thread,
                    &["node-a"],
                    Some(45), // must be capped at parent grant expiry (30m)
                    None,
                ),
            )
            .await
            .expect("child ssh cert succeeds without token");
        assert_eq!(child_resp.grant_id, parent_resp.grant_id);
        assert_eq!(child_resp.sign.principal, derive_principal(&child_pod));
        assert!(
            child_resp.sign.valid_before <= parent_resp.sign.valid_before,
            "child cert expiry must not outlive parent grant"
        );
        assert!(all_serials.insert(child_resp.sign.serial));
    }
    assert_eq!(
        all_serials.len(),
        5,
        "parent + 4 children = 5 distinct serials"
    );

    // Verify parent grant carries all 5 serials and all 4 child pods.
    let stored = h
        .store
        .get_active_grant("pod-parent", "sess-parent", GrantKind::Ssh, h.now())
        .await
        .expect("read grant")
        .expect("parent grant active");
    let stored_serials: BTreeSet<u64> = stored.serials.iter().copied().collect();
    assert_eq!(stored_serials, all_serials);
    let child_pods = stored
        .metadata
        .get("child_pods")
        .and_then(serde_json::Value::as_array)
        .expect("child_pods recorded");
    assert_eq!(child_pods.len(), 4);

    // Verify delegation audit events contain all required fields.
    let audits = h.store.list_audits().await.expect("list audits");
    let delegated_audits: Vec<_> = audits
        .iter()
        .filter(|a| a.action == "delegate_sign")
        .collect();
    assert_eq!(delegated_audits.len(), 4);
    for (idx, a) in delegated_audits.iter().enumerate() {
        let i = idx + 1;
        assert_eq!(a.details["delegated_from_grant_id"], parent_resp.grant_id);
        assert_eq!(a.details["grant_scope"], "thread_and_children");
        assert_eq!(a.details["owner_thread_id"], "thread-parent");
        assert_eq!(a.details["caller_thread_id"], format!("thread-child-{i}"));
        assert_eq!(a.details["caller_pod"], format!("pod-child-{i}"));
    }

    // Revoke parent grant via revoke_access.
    let revoked = h
        .service
        .revoke_access(
            peer_for("pod-parent"),
            RevokeAccessRequest {
                kind: "ssh".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("revoke parent grant");
    assert_eq!(revoked.revoked_count, 1);

    // Verify all 5 serials AND all 4 child pod principals have tombstones.
    let revocations = h
        .service
        .list_revocations(0, None)
        .await
        .expect("list revocations");
    for serial in &all_serials {
        assert!(
            revocations
                .iter()
                .any(|r| r.grant_id == parent_resp.grant_id && r.serial == Some(*serial)),
            "serial {serial} must be tombstoned"
        );
    }
    for i in 1..=4 {
        let child_pod = format!("pod-child-{i}");
        let expected_user = derive_principal(&child_pod);
        assert!(
            revocations.iter().any(|r| {
                r.grant_id == parent_resp.grant_id
                    && r.serial.is_none()
                    && r.pod == child_pod
                    && r.user.as_deref() == Some(expected_user.as_str())
            }),
            "child pod tombstone with principal must be emitted for {child_pod}"
        );
    }

    // Subsequent child request must be rejected.
    let err = h
        .service
        .request_ssh(
            peer_for("pod-child-1"),
            h.ssh_req(
                "pod-child-1",
                "sess-child-1-after",
                "thread-child-1",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("child rejected after parent revoke");
    assert_eq!(err.code(), "grant_error");
}

/// Test 2: Unrelated thread (different parent/root) is REJECTED for `thread_and_children`.
#[tokio::test]
async fn test2_unrelated_thread_rejected_for_thread_and_children() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-parent",
            ThreadLineage {
                thread_id: "thread-parent".to_owned(),
                parent_thread_id: None,
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-unrelated",
            ThreadLineage {
                thread_id: "thread-other".to_owned(),
                parent_thread_id: Some("thread-different-parent".to_owned()),
                root_thread_id: Some("thread-different-root".to_owned()),
                ancestor_thread_ids: vec!["thread-different-parent".to_owned()],
            },
        );
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        20,
        "jti_unrelated_test_000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-parent"),
        None,
    );
    h.service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thread-parent",
                &["node-a"],
                Some(20),
                Some(tok),
            ),
        )
        .await
        .expect("parent succeeds");

    let err = h
        .service
        .request_ssh(
            peer_for("pod-unrelated"),
            h.ssh_req(
                "pod-unrelated",
                "sess-unrelated",
                "thread-other",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("unrelated thread must be rejected");
    assert_eq!(err.code(), "grant_error");
}

/// Test 3: `thread` scope REJECTS child threads.
#[tokio::test]
async fn test3_thread_scope_rejects_child_threads() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-parent",
            ThreadLineage {
                thread_id: "thread-parent".to_owned(),
                parent_thread_id: None,
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-child",
            ThreadLineage {
                thread_id: "thread-child".to_owned(),
                parent_thread_id: Some("thread-parent".to_owned()),
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: vec!["thread-parent".to_owned()],
            },
        );
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        20,
        "jti_thread_only_000000001",
        Some(GrantScope::Thread),
        Some("thread-parent"),
        None,
    );
    h.service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thread-parent",
                &["node-a"],
                Some(20),
                Some(tok),
            ),
        )
        .await
        .expect("parent succeeds");

    let err = h
        .service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child",
                "thread-child",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("child thread must be rejected under thread scope");
    assert_eq!(err.code(), "grant_error");
}

/// Test 4: `thread_to_thread` allows ONLY explicitly listed target thread IDs and REJECTS unlisted threads.
#[tokio::test]
async fn test4_thread_to_thread_allows_only_explicit_targets() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-src",
            ThreadLineage {
                thread_id: "thread-src".to_owned(),
                parent_thread_id: None,
                root_thread_id: None,
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-target-ok",
            ThreadLineage {
                thread_id: "thread-target-1".to_owned(),
                parent_thread_id: None,
                root_thread_id: None,
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-unlisted",
            ThreadLineage {
                thread_id: "thread-target-2".to_owned(),
                parent_thread_id: Some("thread-src".to_owned()),
                root_thread_id: Some("thread-src".to_owned()),
                ancestor_thread_ids: vec!["thread-src".to_owned()],
            },
        );
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-src",
        "sess-src",
        &["node-a"],
        20,
        "jti_t2t_explicit_00000001",
        Some(GrantScope::ThreadToThread),
        Some("thread-src"),
        Some(vec!["thread-target-1"]),
    );
    let parent_resp = h
        .service
        .request_ssh(
            peer_for("pod-src"),
            h.ssh_req(
                "pod-src",
                "sess-src",
                "thread-src",
                &["node-a"],
                Some(20),
                Some(tok),
            ),
        )
        .await
        .expect("source grant succeeds");

    // Listed target succeeds without a token.
    let target_resp = h
        .service
        .request_ssh(
            peer_for("pod-target-ok"),
            h.ssh_req(
                "pod-target-ok",
                "sess-target",
                "thread-target-1",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("listed target succeeds");
    assert_eq!(target_resp.grant_id, parent_resp.grant_id);

    // Unlisted thread (even if a child of source!) is rejected.
    let err = h
        .service
        .request_ssh(
            peer_for("pod-unlisted"),
            h.ssh_req(
                "pod-unlisted",
                "sess-unlisted",
                "thread-target-2",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect_err("unlisted thread must be rejected under thread_to_thread");
    assert_eq!(err.code(), "grant_error");
}

/// Test 5: Child requesting a node NOT in the parent grant is REJECTED.
#[tokio::test]
async fn test5_child_requesting_unapproved_node_rejected() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-parent",
            ThreadLineage {
                thread_id: "thread-parent".to_owned(),
                parent_thread_id: None,
                root_thread_id: None,
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-child",
            ThreadLineage {
                thread_id: "thread-child".to_owned(),
                parent_thread_id: Some("thread-parent".to_owned()),
                root_thread_id: Some("thread-parent".to_owned()),
                ancestor_thread_ids: vec!["thread-parent".to_owned()],
            },
        );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(Arc::new(resolver)), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        20,
        "jti_node_subset_000000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-parent"),
        None,
    );
    h.service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thread-parent",
                &["node-a"],
                Some(20),
                Some(tok),
            ),
        )
        .await
        .expect("parent approved for node-a");

    let err = h
        .service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child",
                "thread-child",
                &["node-a", "node-b"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("child requesting unapproved node-b must be rejected");
    assert_eq!(err.code(), "grant_error");
}

/// Test 6: Missing/unverified lineage fails closed (`UnauthorizedPeer`).
#[tokio::test]
async fn test6_missing_unverified_lineage_fails_closed() {
    let resolver = StaticThreadLineageResolver::new().with_pod(
        "pod-parent",
        ThreadLineage {
            thread_id: "thread-parent".to_owned(),
            parent_thread_id: None,
            root_thread_id: None,
            ancestor_thread_ids: Vec::new(),
        },
    );
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;

    // 1. Parent token issuance with missing verified lineage fails closed.
    let bad_parent_tok = h.sign_ssh_token(
        "pod-unverified",
        "sess-unverified",
        &["node-a"],
        20,
        "jti_unverified_parent_001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-parent"),
        None,
    );
    let err = h
        .service
        .request_ssh(
            peer_for("pod-unverified"),
            h.ssh_req(
                "pod-unverified",
                "sess-unverified",
                "thread-parent",
                &["node-a"],
                Some(20),
                Some(bad_parent_tok),
            ),
        )
        .await
        .expect_err("unverified caller issuing scoped token must fail closed");
    assert!(
        matches!(err, BrokerError::UnauthorizedPeer(_)),
        "expected UnauthorizedPeer, got {err:?}"
    );

    // 2. Parent issues valid grant, then unverified child requests without token -> UnauthorizedPeer.
    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        20,
        "jti_verified_parent_0001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-parent"),
        None,
    );
    h.service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thread-parent",
                &["node-a"],
                Some(20),
                Some(tok),
            ),
        )
        .await
        .expect("parent grant succeeds");

    let err = h
        .service
        .request_ssh(
            peer_for("pod-no-lineage"),
            h.ssh_req(
                "pod-no-lineage",
                "sess-no-lineage",
                "thread-parent",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("missing lineage must fail closed");
    assert!(
        matches!(err, BrokerError::UnauthorizedPeer(_)),
        "expected UnauthorizedPeer, got {err:?}"
    );
}

/// Test 7: Grandchild (2 levels deep via `ancestor_thread_ids`) succeeds under `thread_and_children`.
#[tokio::test]
async fn test7_grandchild_via_ancestor_thread_ids_succeeds() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-root",
            ThreadLineage {
                thread_id: "thread-root".to_owned(),
                parent_thread_id: None,
                root_thread_id: Some("thread-root".to_owned()),
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-grandchild",
            ThreadLineage {
                thread_id: "thread-grandchild".to_owned(),
                parent_thread_id: Some("thread-mid".to_owned()),
                root_thread_id: None,
                ancestor_thread_ids: vec!["thread-mid".to_owned(), "thread-root".to_owned()],
            },
        );
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-root",
        "sess-root",
        &["node-a"],
        30,
        "jti_grandchild_root_00001",
        Some(GrantScope::ThreadAndChildren),
        Some("thread-root"),
        None,
    );
    let root_resp = h
        .service
        .request_ssh(
            peer_for("pod-root"),
            h.ssh_req(
                "pod-root",
                "sess-root",
                "thread-root",
                &["node-a"],
                Some(30),
                Some(tok),
            ),
        )
        .await
        .expect("root succeeds");

    let gc_resp = h
        .service
        .request_ssh(
            peer_for("pod-grandchild"),
            h.ssh_req(
                "pod-grandchild",
                "sess-gc",
                "thread-grandchild",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("grandchild succeeds under thread_and_children");
    assert_eq!(gc_resp.grant_id, root_resp.grant_id);
    assert_eq!(gc_resp.sign.principal, derive_principal("pod-grandchild"));
}

// ---------------------------------------------------------------------------
// Non-SSH gate inheritance tests (db-read, secret, gws-token, aws-sso-read, metrics-scrape)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct StubDbGate {
    dropped_pods: Mutex<Vec<String>>,
}

#[async_trait]
impl DbGateTransport for StubDbGate {
    async fn healthz(&self) -> Result<DbHealthz, BrokerError> {
        Err(BrokerError::Config("unused in stub".to_owned()))
    }

    async fn mint(
        &self,
        pod_hash: &str,
        tenant: &str,
        expires_at: OffsetDateTime,
    ) -> Result<MintResponse, BrokerError> {
        Ok(MintResponse {
            role: format!("ro_{pod_hash}_{tenant}"),
            group: format!("grp_{tenant}"),
            not_after: expires_at,
        })
    }

    async fn query(
        &self,
        _pod_hash: &str,
        _tenant: &str,
        _expires_at: OffsetDateTime,
        _sql: &str,
    ) -> Result<DbQueryResult, BrokerError> {
        Ok(DbQueryResult {
            columns: vec!["ok".to_owned()],
            rows: vec![json!({"ok": 1})],
            row_count: 1,
            truncated: false,
        })
    }

    async fn drop_pod(&self, pod_hash: &str) -> Result<DropResponse, BrokerError> {
        self.dropped_pods.lock().unwrap().push(pod_hash.to_owned());
        Ok(DropResponse {
            dropped: vec![pod_hash.to_owned()],
        })
    }

    async fn drop_tenant(&self, pod_hash: &str, tenant: &str) -> Result<DropResponse, BrokerError> {
        self.dropped_pods
            .lock()
            .unwrap()
            .push(format!("{pod_hash}:{tenant}"));
        Ok(DropResponse {
            dropped: vec![format!("agro_{pod_hash}_{tenant}")],
        })
    }

    async fn sweep(
        &self,
        _active_pod_hashes: Option<BTreeSet<String>>,
    ) -> Result<SweepResponse, BrokerError> {
        Ok(SweepResponse {
            dropped: Vec::new(),
        })
    }
}

#[derive(Debug, Default)]
struct StubSecretsGate;

#[async_trait]
impl SecretsGateTransport for StubSecretsGate {
    async fn healthz(&self) -> Result<SecretsHealthz, BrokerError> {
        Err(BrokerError::Config("unused in stub".to_owned()))
    }

    async fn relay(&self, req: &SecretRelayRequest) -> Result<SecretRelayResponse, BrokerError> {
        let mut secrets = BTreeMap::new();
        for k in &req.keys {
            secrets.insert(k.clone(), SecretValue::new("secret-val"));
        }
        Ok(SecretRelayResponse {
            action: req.action,
            project: req.project.clone(),
            secrets,
            written: Vec::new(),
        })
    }
}

#[derive(Debug, Default)]
struct StubGwsGate;

#[async_trait]
impl GwsGateTransport for StubGwsGate {
    async fn healthz(&self) -> Result<GwsHealthz, BrokerError> {
        Err(BrokerError::Config("unused in stub".to_owned()))
    }

    async fn mint_token(
        &self,
        _req: &MintTokenRequest,
    ) -> Result<GateGwsTokenResponse, BrokerError> {
        Ok(GateGwsTokenResponse {
            access_token: AccessToken::new("ya29.test-token"),
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_003_600).unwrap(),
            scopes: vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
        })
    }
}

#[derive(Debug, Default)]
struct StubAwsGate;

#[async_trait]
impl AwsGateTransport for StubAwsGate {
    async fn healthz(&self) -> Result<AwsHealthz, BrokerError> {
        Err(BrokerError::Config("unused in stub".to_owned()))
    }

    async fn get_credentials(
        &self,
        req: &GetCredentialsRequest,
    ) -> Result<AwsCredentials, BrokerError> {
        Ok(AwsCredentials {
            access_key_id: "ASIAEXAMPLE000000001".to_owned(),
            secret_access_key: AwsSecretValue::new("secret"),
            session_token: AwsSecretValue::new("token"),
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_003_600).unwrap(),
            region: req.region.clone().unwrap_or_else(|| "us-east-1".to_owned()),
        })
    }
}

#[tokio::test]
async fn non_ssh_gates_support_scoped_inheritance_and_target_isolation() {
    let resolver = StaticThreadLineageResolver::new()
        .with_pod(
            "pod-parent",
            ThreadLineage {
                thread_id: "t-parent".to_owned(),
                parent_thread_id: None,
                root_thread_id: Some("t-parent".to_owned()),
                ancestor_thread_ids: Vec::new(),
            },
        )
        .with_pod(
            "pod-child",
            ThreadLineage {
                thread_id: "t-child".to_owned(),
                parent_thread_id: Some("t-parent".to_owned()),
                root_thread_id: Some("t-parent".to_owned()),
                ancestor_thread_ids: vec!["t-parent".to_owned()],
            },
        );
    let db_gate = Arc::new(StubDbGate::default());
    let labeler = Arc::new(RecordingPodLabeler::new());
    let db_gate_cfg = Arc::clone(&db_gate);
    let labeler_cfg = Arc::clone(&labeler);
    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), move |cfg| {
        cfg.db_gate = Some(db_gate_cfg);
        cfg.secrets_gate = Some(Arc::new(StubSecretsGate));
        cfg.gws_gate = Some(Arc::new(StubGwsGate));
        cfg.aws_gate = Some(Arc::new(StubAwsGate));
        cfg.pod_labeler = labeler_cfg;
        cfg.metrics_targets = BTreeMap::from([("app-ns".to_owned(), vec![9090])]);
    })
    .await;

    let now = h.now();
    let sign_gate_token = |mut claims: TokenClaims| {
        claims.grant_scope = Some(GrantScope::ThreadAndChildren);
        claims.thread_id = Some("t-parent".to_owned());
        sign_token(&h.issuer_sk, "issuer-1", &claims).expect("sign gate token")
    };
    let base_claims = |kind: TokenKind, jti: &str| TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:scope-deploy".to_owned(),
        kind,
        pod: "pod-parent".to_owned(),
        session: "sess-parent".to_owned(),
        nodes: None,
        minutes: 20,
        jti: jti.to_owned(),
        iat: format_utc_rfc3339(now).expect("iat"),
        exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("exp"),
        approver: "owner".to_owned(),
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

    // 1. db-read: parent approves billing -> child inherits billing (and can query), rejected on analytics.
    let mut db_claims = base_claims(TokenKind::DbRead, "jti_db_scoped_0000000001");
    db_claims.tenant = Some("billing".to_owned());
    let db_tok = sign_gate_token(db_claims);
    let db_parent = h
        .service
        .request_db_read(
            peer_for("pod-parent"),
            DbReadRequest {
                session: "sess-parent".to_owned(),
                tenant: "billing".to_owned(),
                token: db_tok,
                sa_token: None,
            },
        )
        .await
        .expect("parent db-read");

    let db_child = h
        .service
        .request_db_read(
            peer_for("pod-child"),
            DbReadRequest {
                session: "sess-child".to_owned(),
                tenant: "billing".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("child inherits db-read without token");
    assert_eq!(db_child.grant_id, db_parent.grant_id);
    h.service
        .query_db_read(
            peer_for("pod-child"),
            DbReadQueryRequest {
                tenant: "billing".to_owned(),
                sql: "SELECT 1".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("child queries inherited db-read");
    assert!(h
        .service
        .request_db_read(
            peer_for("pod-child"),
            DbReadRequest {
                session: "sess-child".to_owned(),
                tenant: "analytics".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .is_err());

    // Revoking parent db-read drops both parent and child pod DB roles.
    h.service
        .revoke_access(
            peer_for("pod-parent"),
            RevokeAccessRequest {
                kind: "db-read".to_owned(),
                target: Some("billing".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke db-read");
    assert_eq!(db_gate.dropped_pods.lock().unwrap().len(), 2);

    // 2. cloudwarden-secret: parent approves read:billing/API_KEY -> child inherits exact match, rejected on wrong key.
    let mut sec_claims = base_claims(TokenKind::CloudwardenSecret, "jti_sec_scoped_000000001");
    sec_claims.secret = Some("read:billing/API_KEY".to_owned());
    let sec_tok = sign_gate_token(sec_claims);
    h.service
        .request_cloudwarden_secret(
            peer_for("pod-parent"),
            CloudwardenSecretRequest {
                session: "sess-parent".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt-parent"),
                values: BTreeMap::new(),
                token: sec_tok,
                sa_token: None,
            },
        )
        .await
        .expect("parent secret");
    h.service
        .request_cloudwarden_secret(
            peer_for("pod-child"),
            CloudwardenSecretRequest {
                session: "sess-child".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt-child"),
                values: BTreeMap::new(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("child inherits exact secret");
    assert!(h
        .service
        .request_cloudwarden_secret(
            peer_for("pod-child"),
            CloudwardenSecretRequest {
                session: "sess-child".to_owned(),
                action: SecretAction::Read,
                project: "billing".to_owned(),
                keys: vec!["OTHER_KEY".to_owned()],
                pod_token: PodToken::new("pod-jwt-child"),
                values: BTreeMap::new(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .is_err());

    // 3. gws-token: parent approves ops@example.com readonly -> child inherits readonly, rejected on readwrite.
    let mut gws_claims = base_claims(TokenKind::GwsToken, "jti_gws_scoped_000000001");
    gws_claims.account = Some("ops@example.com".to_owned());
    gws_claims.scope = Some(GwsScope::ReadOnly);
    let gws_tok = sign_gate_token(gws_claims);
    h.service
        .request_gws_token(
            peer_for("pod-parent"),
            GwsTokenRequest {
                session: "sess-parent".to_owned(),
                account: "ops@example.com".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: gws_tok,
                sa_token: None,
            },
        )
        .await
        .expect("parent gws");
    h.service
        .request_gws_token(
            peer_for("pod-child"),
            GwsTokenRequest {
                session: "sess-child".to_owned(),
                account: "ops@example.com".to_owned(),
                access: GwsAccessLevel::ReadOnly,
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("child inherits gws readonly");
    assert!(h
        .service
        .request_gws_token(
            peer_for("pod-child"),
            GwsTokenRequest {
                session: "sess-child".to_owned(),
                account: "ops@example.com".to_owned(),
                access: GwsAccessLevel::ReadWrite,
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .is_err());

    // 4. aws-sso-read: parent approves 123456789012/ReadOnlyAudit -> child inherits exact account+role, rejected on other role.
    let mut aws_claims = base_claims(TokenKind::AwsSsoRead, "jti_aws_scoped_000000001");
    aws_claims.aws_account_id = Some("123456789012".to_owned());
    aws_claims.aws_role = Some("ReadOnlyAudit".to_owned());
    aws_claims.aws_region = Some("us-east-1".to_owned());
    let aws_tok = sign_gate_token(aws_claims);
    h.service
        .request_aws_sso_read(
            peer_for("pod-parent"),
            AwsSsoReadRequest {
                session: "sess-parent".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: Some("us-east-1".to_owned()),
                token: aws_tok,
                sa_token: None,
            },
        )
        .await
        .expect("parent aws");
    h.service
        .request_aws_sso_read(
            peer_for("pod-child"),
            AwsSsoReadRequest {
                session: "sess-child".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "ReadOnlyAudit".to_owned(),
                region: None,
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect("child inherits aws-sso-read");
    assert!(h
        .service
        .request_aws_sso_read(
            peer_for("pod-child"),
            AwsSsoReadRequest {
                session: "sess-child".to_owned(),
                account_id: "123456789012".to_owned(),
                role_name: "OtherRole".to_owned(),
                region: None,
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .is_err());

    // 5. metrics-scrape: scoped parent grant inherited by child and cleaned up on revoke.
    let parent_metrics_grant = GrantRecord {
        id: "grt-metrics-scoped-1".to_owned(),
        kind: GrantKind::MetricsScrape,
        pod: "pod-parent".to_owned(),
        session: "app-ns".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app-ns".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(15),
        state: GrantState::Active,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: json!({
            "target": "app-ns",
            "namespace": "agents",
            "pod_name": "pod-pod-parent",
            "label_key": "keywarden.io/access-metrics-app-ns",
            "grant_scope": "thread_and_children",
            "owner_thread_id": "t-parent",
        }),
        created_at: now,
        updated_at: now,
    };
    h.store
        .insert_grant(&parent_metrics_grant)
        .await
        .expect("insert scoped metrics grant");
    let child_metrics = h
        .service
        .request_metrics_scrape(
            peer_for("pod-child"),
            MetricsScrapeRequest {
                target: "app-ns".to_owned(),
                minutes: Some(30),
                reason: "child debug".to_owned(),
                sa_token: None,
            },
        )
        .await
        .expect("child inherits metrics-scrape");
    assert_eq!(child_metrics.grant_id, parent_metrics_grant.id);
    assert_eq!(
        labeler
            .labels_for_pod("agents", "pod-child")
            .get("keywarden.io/access-metrics-app-ns")
            .map(String::as_str),
        Some("granted")
    );
    h.service
        .revoke_access(
            peer_for("pod-parent"),
            RevokeAccessRequest {
                kind: "metrics-scrape".to_owned(),
                target: Some("app-ns".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke metrics-scrape");
    assert!(
        labeler.labels_for_pod("agents", "pod-child").is_empty(),
        "child metrics label must be removed when parent grant is revoked"
    );
}

/// Test 8: Cross-node SSH delegation with TWO separate signers and brokers sharing one Store.
/// Parent signs on Node A (Signer A); child runs on Node B (Signer B with empty state.json) and
/// obtains a delegated SSH certificate offline-verified from the parent's signed approval tokens.
#[tokio::test]
async fn test8_cross_node_delegated_ssh_works_across_two_separate_signers() {
    let dir = TempDir::new().expect("tempdir");
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid timestamp");
    let clock = Arc::new(Mutex::new(now));

    let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
    let mut issuer_keys = TrustedKeyRing::new();
    issuer_keys
        .insert(
            TrustedKey::from_bytes(
                "issuer-1",
                "approval-service",
                issuer_sk.verifying_key().to_bytes(),
            )
            .expect("trusted key"),
        )
        .expect("insert issuer key");

    let node_a_sk = SigningKey::from_bytes(&[31u8; 32]);
    let node_b_sk = SigningKey::from_bytes(&[32u8; 32]);
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", node_a_sk.verifying_key().to_bytes())
        .expect("node-a");
    node_keys
        .insert_bytes("node-b", node_b_sk.verifying_key().to_bytes())
        .expect("node-b");

    let ca_private = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ca");
    let ca_key_path = dir.path().join("ca_ed25519");
    std::fs::write(
        &ca_key_path,
        ca_private
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("ca pem")
            .as_bytes(),
    )
    .expect("write ca key");

    let start_signer = |name: &str| {
        let state_dir = dir.path().join(format!("state-{name}"));
        std::fs::create_dir_all(&state_dir).expect("mkdir state");
        let sock = dir.path().join(format!("signer-{name}.sock"));
        let ca = CaSigner::from_file(&ca_key_path, false).expect("load ca");
        let ca_fp = ca.fingerprint().to_owned();
        let mut cfg = SignerConfig::new(
            "cross-deploy",
            state_dir,
            issuer_keys.clone(),
            node_keys.clone(),
        );
        cfg.strict_perms = false;
        let clk = Arc::clone(&clock);
        let svc = Arc::new(
            SignerService::with_clock(
                cfg,
                ca,
                Arc::new(move || *clk.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("signer service"),
        );
        let server = SignerServer::bind(
            ServerConfig {
                socket_path: sock.clone(),
                allowed_broker_uid: current_uid(),
                strict_perms: false,
                enable_seccomp: false,
            },
            svc,
        )
        .expect("bind signer");
        let shutdown = server.shutdown_handle();
        let handle = std::thread::spawn(move || {
            let _ = server.serve();
        });
        (sock, ca_fp, shutdown, handle)
    };

    let (sock_a, ca_fp, shutdown_a, handle_a) = start_signer("node-a");
    let (sock_b, _, shutdown_b, handle_b) = start_signer("node-b");

    let resolver = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-parent-a",
                ThreadLineage {
                    thread_id: "thr-parent".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                "pod-child-b",
                ThreadLineage {
                    thread_id: "thr-child-b".to_owned(),
                    parent_thread_id: Some("thr-parent".to_owned()),
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: vec!["thr-parent".to_owned()],
                },
            ),
    );

    let shared_store = Arc::new(InMemoryStore::new());
    let make_broker = |name: &str, sock: &std::path::Path| {
        let spool = RevokeSpool::open(dir.path().join(format!("spool-{name}"))).expect("spool");
        let mut cfg = BrokerConfig::new("cross-deploy", issuer_keys.clone(), node_keys.clone());
        cfg.lineage_resolver =
            Some(Arc::clone(&resolver) as Arc<dyn keywarden_broker::ThreadLineageResolver>);
        let clk = Arc::clone(&clock);
        Arc::new(
            BrokerService::with_clock(
                cfg,
                Arc::clone(&shared_store) as Arc<dyn Store>,
                SignerClient::new(sock, current_uid()),
                spool,
                Arc::new(move || *clk.lock().unwrap_or_else(|e| e.into_inner())),
            )
            .expect("broker"),
        )
    };

    let broker_a = make_broker("node-a", &sock_a);
    let broker_b = make_broker("node-b", &sock_b);

    // Attest node-a and node-b into the shared store.
    for (node, sk) in [("node-a", &node_a_sk), ("node-b", &node_b_sk)] {
        let raw = sign_attestation(
            sk,
            &NodeAttestation {
                node: node.to_owned(),
                ca_fingerprint: ca_fp.clone(),
                timestamp: format_utc_rfc3339(now).expect("ts"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .expect("sign att");
        broker_a.submit_attestation(&raw).await.expect("submit att");
    }

    // Parent signs on Node A with `thread_and_children`.
    let tok = sign_token(
        &issuer_sk,
        "issuer-1",
        &TokenClaims {
            request_id: None,
            iss: "approval-service".to_owned(),
            aud: "keywarden:cross-deploy".to_owned(),
            kind: TokenKind::Ssh,
            pod: "pod-parent-a".to_owned(),
            session: "sess-parent".to_owned(),
            nodes: Some(vec!["node-a".to_owned(), "node-b".to_owned()]),
            minutes: 45,
            jti: "jti_cross_node_broker_001".to_owned(),
            iat: format_utc_rfc3339(now).expect("iat"),
            exp: format_utc_rfc3339(now + Duration::seconds(TOKEN_LIFETIME_SECONDS)).expect("exp"),
            approver: "owner-1".to_owned(),
            version: SUPPORTED_VERSION,
            key: None,
            tenant: None,
            secret: None,
            account: None,
            scope: None,
            aws_account_id: None,
            aws_role: None,
            aws_region: None,
            grant_scope: Some(GrantScope::ThreadAndChildren),
            thread_id: Some("thr-parent".to_owned()),
            target_threads: None,
        },
    )
    .expect("sign token");

    let parent_principal = derive_principal("pod-parent-a");
    let parent_resp = broker_a
        .request_ssh(
            peer_for("pod-parent-a"),
            SshAccessRequest {
                request_id: None,
                session: "sess-parent".to_owned(),
                user: parent_principal.clone(),
                thread: "thr-parent".to_owned(),
                principal: parent_principal,
                public_key: make_pubkey(),
                nodes: vec!["node-a".to_owned(), "node-b".to_owned()],
                minutes: Some(45),
                token: Some(tok),
                sa_token: None,
            },
        )
        .await
        .expect("parent ssh on Node A");

    // Advance 15 minutes (past the 10-minute approval token issue window) and re-attest node-b.
    {
        let mut g = clock.lock().unwrap();
        *g += Duration::minutes(15);
    }
    let t1 = *clock.lock().unwrap();
    let raw_b = sign_attestation(
        &node_b_sk,
        &NodeAttestation {
            node: "node-b".to_owned(),
            ca_fingerprint: ca_fp.clone(),
            timestamp: format_utc_rfc3339(t1).expect("ts"),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
        },
    )
    .expect("sign att b");
    broker_b
        .submit_attestation(&raw_b)
        .await
        .expect("submit att b");

    // Child pod on Node B calls Broker B -> Signer B (which has NO local state.json entry for parent).
    let child_principal = derive_principal("pod-child-b");
    let child_resp = broker_b
        .request_ssh(
            peer_for("pod-child-b"),
            SshAccessRequest {
                request_id: None,
                session: "sess-child-b".to_owned(),
                user: child_principal.clone(),
                thread: "thr-child-b".to_owned(),
                principal: child_principal.clone(),
                public_key: make_pubkey(),
                nodes: vec!["node-b".to_owned()],
                minutes: Some(10),
                token: None,
                sa_token: None,
            },
        )
        .await
        .expect("cross-node child ssh on Node B succeeds");
    assert_eq!(child_resp.grant_id, parent_resp.grant_id);
    assert_eq!(child_resp.sign.principal, child_principal);

    // Revoking parent on Node A tombstones both the child serial and child pod atomically.
    broker_a
        .revoke_access(
            peer_for("pod-parent-a"),
            RevokeAccessRequest {
                kind: "ssh".to_owned(),
                target: None,
                sa_token: None,
            },
        )
        .await
        .expect("parent revoke on Node A");
    let revs = shared_store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(revs
        .iter()
        .any(|r| r.serial == Some(child_resp.sign.serial)));
    assert!(revs.iter().any(|r| {
        r.tombstone_id.as_deref()
            == Some(format!("grant:{}:child-pod:pod-child-b", parent_resp.grant_id).as_str())
    }));

    shutdown_a.store(true, Ordering::Release);
    shutdown_b.store(true, Ordering::Release);
    let _ = handle_a.join();
    let _ = handle_b.join();
}

/// Test 9: Revoking a parent grant via `revoke()` while the store is offline spools a
/// `record_only` child-pod tombstone. When flushed, it MUST NOT revoke an unrelated active
/// grant owned directly by `child_pod`.
#[tokio::test]
async fn test9_spooled_parent_revoke_preserves_unrelated_active_grant_owned_by_child_pod() {
    let resolver = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-parent",
                ThreadLineage {
                    thread_id: "thr-parent".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                "pod-child",
                ThreadLineage {
                    thread_id: "thr-child".to_owned(),
                    parent_thread_id: Some("thr-parent".to_owned()),
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: vec!["thr-parent".to_owned()],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(resolver), |_| {}).await;

    // 1. Parent obtains a scoped SSH grant on node-a.
    let parent_tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        30,
        "jti_parent_spool_000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    let parent_resp = h
        .service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thr-parent",
                &["node-a"],
                Some(30),
                Some(parent_tok),
            ),
        )
        .await
        .expect("parent ssh");

    // 2. Child inherits parent's grant on node-a.
    h.service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child-inherited",
                "thr-child",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("child inherited ssh");

    // 3. Child ALSO obtains its OWN independent SSH grant on node-b.
    let child_own_tok = h.sign_ssh_token(
        "pod-child",
        "sess-child-own",
        &["node-b"],
        30,
        "jti_child_own_grant_001",
        None,
        None,
        None,
    );
    h.service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child-own",
                "thr-child",
                &["node-b"],
                Some(30),
                Some(child_own_tok),
            ),
        )
        .await
        .expect("child own ssh");

    // 4. Simulate store outage, revoke parent via `revoke()`, then bring store back and flush.
    h.store.set_offline(true);
    let rev = h
        .service
        .revoke(
            peer_for("pod-parent"),
            RevokeRequest {
                session: Some("sess-parent".to_owned()),
                grant_id: None,
                serial: None,
                nodes: vec!["node-a".to_owned()],
                reason: Some("outage revoke".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("spooled revoke succeeds offline");
    assert!(!rev.flushed);
    assert!(rev.spool_depth >= 2);

    h.store.set_offline(false);
    let (flushed, remaining) = h.service.flush_spool().await.expect("flush spool");
    assert!(flushed >= 2);
    assert_eq!(remaining, 0);

    // Parent grant is revoked and child-pod tombstone was recorded.
    assert!(h
        .store
        .get_active_grant("pod-parent", "sess-parent", GrantKind::Ssh, h.now())
        .await
        .expect("check parent")
        .is_none());
    let revs = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(revs.iter().any(|r| {
        r.tombstone_id.as_deref()
            == Some(format!("grant:{}:child-pod:pod-child", parent_resp.grant_id).as_str())
    }));

    // Child's OWN unrelated active grant on node-b MUST remain active!
    let child_own_still_active = h
        .store
        .get_active_grant("pod-child", "sess-child-own", GrantKind::Ssh, h.now())
        .await
        .expect("check child own grant");
    assert!(
        child_own_still_active.is_some(),
        "spooled child-pod tombstone must NOT revoke unrelated active grants owned by child_pod"
    );
}

/// Test 10: Expired scoped `metrics-scrape` grant cleans up child pod labels during
/// `sweep_stale_labels()` while preserving a child pod's own active label (and `revoke_access`
/// does the same).
#[tokio::test]
async fn test10_expired_and_revoked_scoped_metrics_clean_child_labels_preserving_child_own_grant() {
    let labeler = Arc::new(RecordingPodLabeler::new());
    let resolver = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-parent",
                ThreadLineage {
                    thread_id: "t-parent".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("t-parent".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                "pod-child-1",
                ThreadLineage {
                    thread_id: "t-child-1".to_owned(),
                    parent_thread_id: Some("t-parent".to_owned()),
                    root_thread_id: Some("t-parent".to_owned()),
                    ancestor_thread_ids: vec!["t-parent".to_owned()],
                },
            )
            .with_pod(
                "pod-child-2",
                ThreadLineage {
                    thread_id: "t-child-2".to_owned(),
                    parent_thread_id: Some("t-parent".to_owned()),
                    root_thread_id: Some("t-parent".to_owned()),
                    ancestor_thread_ids: vec!["t-parent".to_owned()],
                },
            ),
    );
    let labeler_cfg = Arc::clone(&labeler);
    let h = ScopedSshHarness::start(&["node-a"], Some(resolver), move |cfg| {
        cfg.metrics_targets.insert("app-ns".to_owned(), vec![9090]);
        cfg.pod_labeler = labeler_cfg;
    })
    .await;

    let now = h.now();
    let label_key = "keywarden.io/access-metrics-app-ns";

    // Insert a scoped metrics-scrape grant for parent expiring in 10 minutes.
    let parent_grant = GrantRecord {
        id: "grt-metrics-expire-1".to_owned(),
        kind: GrantKind::MetricsScrape,
        pod: "pod-parent".to_owned(),
        session: "app-ns".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app-ns".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(10),
        state: GrantState::Active,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: json!({
            "target": "app-ns",
            "namespace": "agents",
            "pod_name": "pod-pod-parent",
            "label_key": label_key,
            "grant_scope": "thread_and_children",
            "owner_thread_id": "t-parent",
        }),
        created_at: now,
        updated_at: now,
    };
    h.store
        .insert_grant(&parent_grant)
        .await
        .expect("insert parent metrics grant");
    labeler
        .apply_access_label(
            "agents",
            "pod-parent",
            Some("pod-pod-parent"),
            label_key,
            "granted",
        )
        .await
        .expect("apply parent label");

    // Both children inherit the scoped grant.
    for child in ["pod-child-1", "pod-child-2"] {
        h.service
            .request_metrics_scrape(
                peer_for(child),
                MetricsScrapeRequest {
                    target: "app-ns".to_owned(),
                    minutes: Some(10),
                    reason: "inherit".to_owned(),
                    sa_token: None,
                },
            )
            .await
            .expect("child inherits metrics");
    }

    // Give pod-child-2 its OWN active metrics-scrape grant expiring in 30 minutes.
    let child2_own = GrantRecord {
        id: "grt-child2-own".to_owned(),
        kind: GrantKind::MetricsScrape,
        pod: "pod-child-2".to_owned(),
        session: "app-ns".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app-ns".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(30),
        state: GrantState::Active,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata: json!({
            "target": "app-ns",
            "namespace": "agents",
            "pod_name": "pod-pod-child-2",
            "label_key": label_key,
        }),
        created_at: now,
        updated_at: now,
    };
    h.store
        .insert_grant(&child2_own)
        .await
        .expect("insert child2 own grant");

    // Advance past parent expiry (15m > 10m), while child2's own grant (30m) is still active.
    {
        let mut g = h.clock.lock().unwrap();
        *g += Duration::minutes(15);
    }
    let removed = h.service.sweep_stale_labels().await.expect("sweep labels");
    assert_eq!(removed, 2, "must remove labels for parent and child-1 only");
    assert!(
        labeler.labels_for_pod("agents", "pod-parent").is_empty(),
        "expired parent label must be removed"
    );
    assert!(
        labeler.labels_for_pod("agents", "pod-child-1").is_empty(),
        "expired child-1 label must be removed"
    );
    assert_eq!(
        labeler
            .labels_for_pod("agents", "pod-child-2")
            .get(label_key)
            .map(String::as_str),
        Some("granted"),
        "child-2 own active metrics label must be preserved"
    );
}

/// Test 11: A concurrently revoked parent grant fails `write_grant_change` BEFORE
/// `secrets_gate.relay` or `db_gate.mint` executes.
#[tokio::test]
async fn test11_concurrent_revoke_blocks_delegated_secrets_and_db_gates_before_execution() {
    use std::sync::atomic::AtomicUsize;

    #[derive(Debug)]
    struct CountingSecretsGate {
        calls: AtomicUsize,
    }
    #[async_trait]
    impl SecretsGateTransport for CountingSecretsGate {
        async fn healthz(&self) -> Result<SecretsHealthz, BrokerError> {
            Err(BrokerError::Config("unused in stub".to_owned()))
        }
        async fn relay(
            &self,
            req: &SecretRelayRequest,
        ) -> Result<SecretRelayResponse, BrokerError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(SecretRelayResponse {
                action: req.action,
                project: req.project.clone(),
                secrets: BTreeMap::new(),
                written: Vec::new(),
            })
        }
    }

    #[derive(Debug)]
    struct CountingDbGate {
        mint_calls: AtomicUsize,
    }
    #[async_trait]
    impl DbGateTransport for CountingDbGate {
        async fn healthz(&self) -> Result<DbHealthz, BrokerError> {
            Err(BrokerError::Config("unused in stub".to_owned()))
        }
        async fn mint(
            &self,
            pod_hash: &str,
            tenant: &str,
            not_after: OffsetDateTime,
        ) -> Result<MintResponse, BrokerError> {
            self.mint_calls.fetch_add(1, Ordering::AcqRel);
            Ok(MintResponse {
                role: format!("kw_{pod_hash}"),
                group: format!("kw_ro_{tenant}"),
                not_after,
            })
        }
        async fn query(
            &self,
            _pod_hash: &str,
            _tenant: &str,
            _not_after: OffsetDateTime,
            _sql: &str,
        ) -> Result<DbQueryResult, BrokerError> {
            Ok(DbQueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                truncated: false,
            })
        }
        async fn drop_pod(&self, _pod_hash: &str) -> Result<DropResponse, BrokerError> {
            Ok(DropResponse {
                dropped: Vec::new(),
            })
        }
        async fn drop_tenant(
            &self,
            _pod_hash: &str,
            _tenant: &str,
        ) -> Result<DropResponse, BrokerError> {
            Ok(DropResponse {
                dropped: Vec::new(),
            })
        }
        async fn sweep(
            &self,
            _active_pod_hashes: Option<BTreeSet<String>>,
        ) -> Result<SweepResponse, BrokerError> {
            Ok(SweepResponse {
                dropped: Vec::new(),
            })
        }
    }

    /// Store wrapper that revokes the grant right as `write_grant_change` runs,
    /// simulating a concurrent parent revocation between `find_scoped_grant` and `write_grant_change`.
    #[derive(Debug)]
    struct RevokeBeforeWriteStore {
        inner: Arc<InMemoryStore>,
    }
    #[async_trait]
    impl Store for RevokeBeforeWriteStore {
        async fn ping(&self) -> Result<(), BrokerError> {
            self.inner.ping().await
        }
        async fn spend_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
            self.inner.spend_nonce(jti, grant_id, at).await
        }
        async fn spend_shadow_nonce(
            &self,
            jti: &str,
            grant_id: &str,
            at: OffsetDateTime,
        ) -> Result<keywarden_token::SpendOutcome, BrokerError> {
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
            self.inner.list_active_grants_for_pod(pod, now).await
        }
        async fn list_active_scoped_grants(
            &self,
            kind: GrantKind,
            now: OffsetDateTime,
        ) -> Result<Vec<GrantRecord>, BrokerError> {
            self.inner.list_active_scoped_grants(kind, now).await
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
        async fn append_grant_event(
            &self,
            event: &keywarden_broker::NewGrantEvent,
        ) -> Result<keywarden_broker::GrantEvent, BrokerError> {
            self.inner.append_grant_event(event).await
        }
        async fn list_grant_events(
            &self,
            grant_id: &str,
        ) -> Result<Vec<keywarden_broker::GrantEvent>, BrokerError> {
            self.inner.list_grant_events(grant_id).await
        }
        async fn record_revocation(
            &self,
            revocation: &keywarden_broker::NewRevocation,
        ) -> Result<keywarden_broker::RevocationRecord, BrokerError> {
            self.inner.record_revocation(revocation).await
        }
        async fn list_revocations_after(
            &self,
            last_id: i64,
        ) -> Result<Vec<keywarden_broker::RevocationRecord>, BrokerError> {
            self.inner.list_revocations_after(last_id).await
        }
        async fn upsert_node_attestation(
            &self,
            attestation: &keywarden_broker::NodeAttestationRecord,
        ) -> Result<(), BrokerError> {
            self.inner.upsert_node_attestation(attestation).await
        }
        async fn get_node_attestation(
            &self,
            node: &str,
        ) -> Result<Option<keywarden_broker::NodeAttestationRecord>, BrokerError> {
            self.inner.get_node_attestation(node).await
        }
        async fn write_grant_change(
            &self,
            change: &keywarden_broker::GrantChange,
        ) -> Result<(), BrokerError> {
            // Simulate a concurrent revoke landing just before our write_grant_change.
            self.inner
                .mark_grants_revoked(
                    &change.grant.pod,
                    Some(&change.grant.session),
                    change.grant.updated_at,
                )
                .await?;
            self.inner.write_grant_change(change).await
        }
        async fn revoke_grant(
            &self,
            grant_id: &str,
            pod: &str,
            at: OffsetDateTime,
            reason: &str,
            event: Option<&keywarden_broker::NewGrantEvent>,
            audit: Option<&keywarden_broker::NewAuditRecord>,
        ) -> Result<Option<GrantRecord>, BrokerError> {
            self.inner
                .revoke_grant(grant_id, pod, at, reason, event, audit)
                .await
        }
        async fn list_node_attestations(
            &self,
        ) -> Result<Vec<keywarden_broker::NodeAttestationRecord>, BrokerError> {
            self.inner.list_node_attestations().await
        }
        async fn append_audit(
            &self,
            audit: &keywarden_broker::NewAuditRecord,
        ) -> Result<keywarden_broker::AuditRecord, BrokerError> {
            self.inner.append_audit(audit).await
        }
        async fn list_audits(&self) -> Result<Vec<keywarden_broker::AuditRecord>, BrokerError> {
            self.inner.list_audits().await
        }
    }

    let dir = TempDir::new().expect("tempdir");
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts");
    let inner = Arc::new(InMemoryStore::new());
    let store = Arc::new(RevokeBeforeWriteStore {
        inner: Arc::clone(&inner),
    });
    let secrets_gate = Arc::new(CountingSecretsGate {
        calls: AtomicUsize::new(0),
    });
    let db_gate = Arc::new(CountingDbGate {
        mint_calls: AtomicUsize::new(0),
    });
    let resolver = Arc::new(StaticThreadLineageResolver::new().with_pod(
        "pod-child",
        ThreadLineage {
            thread_id: "t-child".to_owned(),
            parent_thread_id: Some("t-parent".to_owned()),
            root_thread_id: Some("t-parent".to_owned()),
            ancestor_thread_ids: vec!["t-parent".to_owned()],
        },
    ));
    let mut cfg = BrokerConfig::new("race-deploy", TrustedKeyRing::new(), NodeKeyRing::new());
    cfg.lineage_resolver = Some(resolver);
    cfg.secrets_gate = Some(Arc::clone(&secrets_gate) as Arc<dyn SecretsGateTransport>);
    cfg.db_gate = Some(Arc::clone(&db_gate) as Arc<dyn DbGateTransport>);
    let spool = RevokeSpool::open(dir.path().join("spool")).expect("spool");
    let broker = BrokerService::with_clock(
        cfg,
        store,
        SignerClient::new(dir.path().join("unused.sock"), current_uid()),
        spool,
        Arc::new(move || now),
    )
    .expect("broker");

    inner
        .insert_grant(&GrantRecord {
            id: "grt-race-secret".to_owned(),
            kind: GrantKind::CloudwardenSecret,
            pod: "pod-parent".to_owned(),
            session: "sess-sec".to_owned(),
            principal: None,
            key_fingerprint: None,
            nodes: vec!["read:proj/API_KEY".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(15),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: Vec::new(),
            metadata: json!({
                "secret_claim": "read:proj/API_KEY",
                "grant_scope": "thread_and_children",
                "owner_thread_id": "t-parent",
            }),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert secret grant");

    inner
        .insert_grant(&GrantRecord {
            id: "grt-race-db".to_owned(),
            kind: GrantKind::DbRead,
            pod: "pod-parent".to_owned(),
            session: "sess-db".to_owned(),
            principal: Some("kw_parent".to_owned()),
            key_fingerprint: None,
            nodes: vec!["analytics".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(15),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: Vec::new(),
            metadata: json!({
                "tenant": "analytics",
                "grant_scope": "thread_and_children",
                "owner_thread_id": "t-parent",
            }),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert db grant");

    let sec_err = broker
        .request_cloudwarden_secret(
            peer_for("pod-child"),
            CloudwardenSecretRequest {
                session: "sess-child".to_owned(),
                action: SecretAction::Read,
                project: "proj".to_owned(),
                keys: vec!["API_KEY".to_owned()],
                pod_token: PodToken::new("pod-tok"),
                values: BTreeMap::new(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect_err("concurrently revoked parent must reject secret relay");
    assert_eq!(sec_err.code(), "grant_conflict");
    assert_eq!(
        secrets_gate.calls.load(Ordering::Acquire),
        0,
        "secrets_gate.relay must NOT execute when parent is concurrently revoked"
    );

    let db_err = broker
        .request_db_read(
            peer_for("pod-child"),
            DbReadRequest {
                session: "sess-child".to_owned(),
                tenant: "analytics".to_owned(),
                token: String::new(),
                sa_token: None,
            },
        )
        .await
        .expect_err("concurrently revoked parent must reject db mint");
    assert_eq!(db_err.code(), "grant_conflict");
    assert_eq!(
        db_gate.mint_calls.load(Ordering::Acquire),
        0,
        "db_gate.mint must NOT execute when parent is concurrently revoked"
    );
}

/// Test 12: When a pod is evicted or dies and `agent-run resume` starts a replacement pod
/// with a new pod UID, session, and ephemeral SSH keypair on the same verified thread, the
/// replacement pod retains active `GrantScope::Thread` SSH and `metrics-scrape` grants, sees
/// them in `status`, receives its own pod access labels, and is covered by revocation.
#[tokio::test]
async fn test12_resumed_pod_on_same_thread_retains_ssh_and_metrics_grants_and_status() {
    let labeler = Arc::new(RecordingPodLabeler::new());
    let resolver = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-orig",
                ThreadLineage {
                    thread_id: "thr-resume".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-resume".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                "pod-resumed",
                ThreadLineage {
                    thread_id: "thr-resume".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-resume".to_owned()),
                    ancestor_thread_ids: Vec::new(),
                },
            )
            .with_pod(
                "pod-child",
                ThreadLineage {
                    thread_id: "thr-child".to_owned(),
                    parent_thread_id: Some("thr-resume".to_owned()),
                    root_thread_id: Some("thr-resume".to_owned()),
                    ancestor_thread_ids: vec!["thr-resume".to_owned()],
                },
            ),
    );
    let labeler_clone = Arc::clone(&labeler);
    let h = ScopedSshHarness::start(&["node-a"], Some(resolver), move |cfg| {
        cfg.pod_labeler = labeler_clone;
        cfg.metrics_targets = BTreeMap::from([("runwarden".to_owned(), vec![9090])]);
    })
    .await;

    // 1. Original pod gets a thread-scoped SSH grant and an auto-approved metrics-scrape grant.
    let tok = h.sign_ssh_token(
        "pod-orig",
        "sess-orig",
        &["node-a"],
        30,
        "jti_resume_thread_00001",
        Some(GrantScope::Thread),
        Some("thr-resume"),
        None,
    );
    let orig_ssh = h
        .service
        .request_ssh(
            peer_for("pod-orig"),
            h.ssh_req(
                "pod-orig",
                "sess-orig",
                "thr-resume",
                &["node-a"],
                Some(30),
                Some(tok),
            ),
        )
        .await
        .expect("original pod ssh grant");
    let orig_metrics = h
        .service
        .request_metrics_scrape(
            peer_for("pod-orig"),
            MetricsScrapeRequest {
                target: "runwarden".to_owned(),
                reason: "check metrics".to_owned(),
                minutes: Some(20),
                sa_token: None,
            },
        )
        .await
        .expect("original pod metrics-scrape grant");

    // 2. Replacement pod (new pod UID, new session, new ephemeral keypair, same verified thread).
    let status = h
        .service
        .status(peer_for("pod-resumed"), None)
        .await
        .expect("status on resumed pod");
    let active_ids: BTreeSet<&str> = status.active_grants.iter().map(|g| g.id.as_str()).collect();
    assert!(
        active_ids.contains(orig_ssh.grant_id.as_str()),
        "resumed pod status must include active thread SSH grant"
    );
    assert!(
        active_ids.contains(orig_metrics.grant_id.as_str()),
        "resumed pod status must include active thread metrics-scrape grant"
    );

    let resumed_key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519)
        .expect("resumed key");
    let resumed_pub = resumed_key.public_key().to_openssh().expect("resumed pub");
    let mut resumed_req = h.ssh_req(
        "pod-resumed",
        "sess-resumed",
        "thr-resume",
        &["node-a"],
        Some(15),
        None,
    );
    resumed_req.public_key = resumed_pub;
    let resumed_ssh = h
        .service
        .request_ssh(peer_for("pod-resumed"), resumed_req)
        .await
        .expect("resumed pod retains SSH grant on same verified thread");
    assert_eq!(resumed_ssh.grant_id, orig_ssh.grant_id);
    assert_eq!(resumed_ssh.sign.principal, derive_principal("pod-resumed"));

    let resumed_metrics = h
        .service
        .request_metrics_scrape(
            peer_for("pod-resumed"),
            MetricsScrapeRequest {
                target: "runwarden".to_owned(),
                reason: "resume metrics".to_owned(),
                minutes: Some(15),
                sa_token: None,
            },
        )
        .await
        .expect("resumed pod retains metrics-scrape grant");
    assert_eq!(resumed_metrics.grant_id, orig_metrics.grant_id);
    assert_eq!(
        labeler
            .labels_for_pod("agents", "pod-resumed")
            .get(&resumed_metrics.label_key)
            .map(String::as_str),
        Some("granted"),
        "resumed pod must receive its own network policy access label"
    );

    // 3. A child thread must STILL be rejected for GrantScope::Thread.
    let child_err = h
        .service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child",
                "thr-child",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect_err("child thread must not inherit GrantScope::Thread");
    assert_eq!(child_err.code(), "grant_error");

    // 4. Revoking the grant tombstones BOTH original and resumed pod serials.
    let rev = h
        .service
        .revoke(
            peer_for("pod-orig"),
            RevokeRequest {
                session: Some("sess-orig".to_owned()),
                grant_id: Some(orig_ssh.grant_id.clone()),
                serial: None,
                nodes: vec!["node-a".to_owned()],
                reason: Some("revoke after resume".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke ssh grant");
    assert!(rev.flushed);
    let revs = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(
        revs.iter().any(|r| r.serial == Some(orig_ssh.sign.serial)),
        "original pod cert serial must be tombstoned"
    );
    assert!(
        revs.iter()
            .any(|r| r.serial == Some(resumed_ssh.sign.serial)),
        "resumed pod cert serial must be tombstoned"
    );
}

#[tokio::test]
async fn test13_resumed_pod_on_same_thread_can_revoke_grant_and_blocks_resign() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-orig",
                ThreadLineage {
                    thread_id: "thr-resume-rev".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-resume-rev".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-resumed",
                ThreadLineage {
                    thread_id: "thr-resume-rev".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-resume-rev".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a"], Some(lineage), |_| {}).await;

    let tok = h.sign_ssh_token(
        "pod-orig",
        "sess-orig",
        &["node-a"],
        30,
        "jti-resume-rev-00000001",
        Some(GrantScope::Thread),
        Some("thr-resume-rev"),
        None,
    );
    let orig_ssh = h
        .service
        .request_ssh(
            peer_for("pod-orig"),
            h.ssh_req(
                "pod-orig",
                "sess-orig",
                "thr-resume-rev",
                &["node-a"],
                Some(30),
                Some(tok),
            ),
        )
        .await
        .expect("original pod ssh grant");

    let resumed_ssh = h
        .service
        .request_ssh(
            peer_for("pod-resumed"),
            h.ssh_req(
                "pod-resumed",
                "sess-resumed",
                "thr-resume-rev",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("resumed pod ssh cert");
    assert_eq!(resumed_ssh.grant_id, orig_ssh.grant_id);

    // Resumed pod on the same verified thread revokes the grant itself (F-01).
    let rev = h
        .service
        .revoke(
            peer_for("pod-resumed"),
            RevokeRequest {
                session: None,
                grant_id: Some(orig_ssh.grant_id.clone()),
                serial: None,
                nodes: vec!["node-a".to_owned()],
                reason: Some("resumed pod revoking thread grant".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("resumed pod must be able to revoke its own thread's grant");
    assert!(rev.flushed);

    let revs = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(
        revs.iter().any(|r| r.serial == Some(orig_ssh.sign.serial)),
        "original pod serial must be tombstoned"
    );
    assert!(
        revs.iter()
            .any(|r| r.serial == Some(resumed_ssh.sign.serial)),
        "resumed pod serial must be tombstoned"
    );

    let stored = h
        .store
        .get_grant(&orig_ssh.grant_id)
        .await
        .expect("get grant")
        .expect("grant exists");
    assert_eq!(stored.state, GrantState::Revoked);

    // Neither original nor resumed pod can re-sign after revocation.
    for (pod, sess) in [("pod-orig", "sess-orig"), ("pod-resumed", "sess-resumed")] {
        let err = h
            .service
            .request_ssh(
                peer_for(pod),
                h.ssh_req(pod, sess, "thr-resume-rev", &["node-a"], Some(10), None),
            )
            .await
            .expect_err("re-sign after resumed-pod revoke must fail");
        assert_eq!(err.code(), "grant_error");
    }
}

#[tokio::test]
async fn test14_child_pod_and_cross_thread_grantee_can_only_revoke_own_cert() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-parent",
                ThreadLineage {
                    thread_id: "thr-parent".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-child-1",
                ThreadLineage {
                    thread_id: "thr-child-1".to_owned(),
                    parent_thread_id: Some("thr-parent".to_owned()),
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: vec!["thr-parent".to_owned()],
                },
            )
            .with_pod(
                "pod-child-2",
                ThreadLineage {
                    thread_id: "thr-child-2".to_owned(),
                    parent_thread_id: Some("thr-parent".to_owned()),
                    root_thread_id: Some("thr-parent".to_owned()),
                    ancestor_thread_ids: vec!["thr-parent".to_owned()],
                },
            )
            .with_pod(
                "pod-target",
                ThreadLineage {
                    thread_id: "thr-target".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-target".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(lineage), |_| {}).await;

    // 1. ThreadAndChildren grant owned by pod-parent.
    let parent_tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        30,
        "jti-child-rev-parent-001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    let parent_req = h.ssh_req(
        "pod-parent",
        "sess-parent",
        "thr-parent",
        &["node-a"],
        Some(30),
        Some(parent_tok),
    );
    let parent_pubkey = parent_req.public_key.clone();
    let parent_ssh = h
        .service
        .request_ssh(peer_for("pod-parent"), parent_req)
        .await
        .expect("parent grant");

    let child1_ssh = h
        .service
        .request_ssh(
            peer_for("pod-child-1"),
            h.ssh_req(
                "pod-child-1",
                "sess-child-1",
                "thr-child-1",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("child 1 cert");
    let child2_ssh = h
        .service
        .request_ssh(
            peer_for("pod-child-2"),
            h.ssh_req(
                "pod-child-2",
                "sess-child-2",
                "thr-child-2",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("child 2 cert");

    // Child 1 trying to target parent's serial must be rejected.
    let err = h
        .service
        .revoke(
            peer_for("pod-child-1"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: Some(parent_ssh.sign.serial),
                nodes: vec!["node-a".to_owned()],
                reason: Some("attempt to revoke parent".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("child must not revoke parent's serial");
    assert_eq!(err.code(), "invalid_request");

    // Child 1 revokes its own cert: only child1_ssh.sign.serial is tombstoned;
    // parent grant stays Active and parent + child 2 can still re-sign!
    let child_rev = h
        .service
        .revoke(
            peer_for("pod-child-1"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: vec!["node-a".to_owned()],
                reason: Some("child done".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("child can revoke its own delegated certificate");
    assert!(child_rev.flushed);

    let revs = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(
        revs.iter()
            .any(|r| r.serial == Some(child1_ssh.sign.serial)),
        "child 1 serial must be tombstoned"
    );
    assert!(
        revs.iter()
            .all(|r| r.serial != Some(parent_ssh.sign.serial)),
        "parent serial must NOT be tombstoned by child revoke"
    );
    assert!(
        revs.iter()
            .all(|r| r.serial != Some(child2_ssh.sign.serial)),
        "sibling child 2 serial must NOT be tombstoned by child 1 revoke"
    );

    let parent_grant = h
        .store
        .get_grant(&parent_ssh.grant_id)
        .await
        .expect("get parent grant")
        .expect("parent grant exists");
    assert_eq!(
        parent_grant.state,
        GrantState::Active,
        "child revoke must leave parent grant Active"
    );

    // Parent and sibling child 2 can still re-sign.
    let mut parent_resign = h.ssh_req(
        "pod-parent",
        "sess-parent",
        "thr-parent",
        &["node-a"],
        Some(10),
        None,
    );
    parent_resign.public_key = parent_pubkey;
    h.service
        .request_ssh(peer_for("pod-parent"), parent_resign)
        .await
        .expect("parent re-sign still works");
    h.service
        .request_ssh(
            peer_for("pod-child-2"),
            h.ssh_req(
                "pod-child-2",
                "sess-child-2",
                "thr-child-2",
                &["node-a"],
                Some(10),
                None,
            ),
        )
        .await
        .expect("sibling child 2 re-sign still works");

    // 2. ThreadToThread cross-thread grantee can also only revoke its own cert.
    let t2t_tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent-b",
        &["node-b"],
        30,
        "jti-t2t-rev-0000000001",
        Some(GrantScope::ThreadToThread),
        Some("thr-parent"),
        Some(vec!["thr-target"]),
    );
    let t2t_parent = h
        .service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent-b",
                "thr-parent",
                &["node-b"],
                Some(30),
                Some(t2t_tok),
            ),
        )
        .await
        .expect("t2t parent grant");
    let target_ssh = h
        .service
        .request_ssh(
            peer_for("pod-target"),
            h.ssh_req(
                "pod-target",
                "sess-target",
                "thr-target",
                &["node-b"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("t2t target cert");

    let target_rev = h
        .service
        .revoke(
            peer_for("pod-target"),
            RevokeRequest {
                session: None,
                grant_id: Some(t2t_parent.grant_id.clone()),
                serial: None,
                nodes: vec!["node-b".to_owned()],
                reason: Some("target done".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("cross-thread grantee can revoke its own cert");
    assert!(target_rev.flushed);

    let revs_after = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    assert!(revs_after
        .iter()
        .any(|r| r.serial == Some(target_ssh.sign.serial)));
    assert!(revs_after
        .iter()
        .all(|r| r.serial != Some(t2t_parent.sign.serial)));
    let t2t_grant = h
        .store
        .get_grant(&t2t_parent.grant_id)
        .await
        .expect("get t2t grant")
        .expect("t2t grant exists");
    assert_eq!(t2t_grant.state, GrantState::Active);
}

#[tokio::test]
async fn test15_owner_authenticated_revoke_revokes_grant_or_full_thread_tree() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-root",
                ThreadLineage {
                    thread_id: "thr-root".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-root".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-child",
                ThreadLineage {
                    thread_id: "thr-child".to_owned(),
                    parent_thread_id: Some("thr-root".to_owned()),
                    root_thread_id: Some("thr-root".to_owned()),
                    ancestor_thread_ids: vec!["thr-root".to_owned()],
                },
            )
            .with_pod(
                "pod-grandchild",
                ThreadLineage {
                    thread_id: "thr-grandchild".to_owned(),
                    parent_thread_id: Some("thr-child".to_owned()),
                    root_thread_id: Some("thr-root".to_owned()),
                    ancestor_thread_ids: vec!["thr-child".to_owned(), "thr-root".to_owned()],
                },
            )
            .with_pod(
                "pod-unrelated",
                ThreadLineage {
                    thread_id: "thr-unrelated".to_owned(),
                    parent_thread_id: None,
                    root_thread_id: Some("thr-unrelated".to_owned()),
                    ancestor_thread_ids: vec![],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(lineage), |_| {}).await;

    let root_tok = h.sign_ssh_token(
        "pod-root",
        "sess-root",
        &["node-a"],
        30,
        "jti-owner-tree-root-01",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-root"),
        None,
    );
    let root_ssh = h
        .service
        .request_ssh(
            peer_for("pod-root"),
            h.ssh_req(
                "pod-root",
                "sess-root",
                "thr-root",
                &["node-a"],
                Some(30),
                Some(root_tok),
            ),
        )
        .await
        .expect("root grant");

    // Child owns its own separate grant AND also received a cert under root's grant.
    let child_delegated = h
        .service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child-del",
                "thr-child",
                &["node-a"],
                Some(15),
                None,
            ),
        )
        .await
        .expect("child delegated cert");

    let child_own_tok = h.sign_ssh_token(
        "pod-child",
        "sess-child-own",
        &["node-b"],
        30,
        "jti-owner-tree-child-01",
        Some(GrantScope::Thread),
        Some("thr-child"),
        None,
    );
    let child_own_ssh = h
        .service
        .request_ssh(
            peer_for("pod-child"),
            h.ssh_req(
                "pod-child",
                "sess-child-own",
                "thr-child",
                &["node-b"],
                Some(30),
                Some(child_own_tok),
            ),
        )
        .await
        .expect("child own grant");

    let grandchild_tok = h.sign_ssh_token(
        "pod-grandchild",
        "sess-grandchild",
        &["node-b"],
        30,
        "jti-owner-tree-grand-01",
        Some(GrantScope::Thread),
        Some("thr-grandchild"),
        None,
    );
    let grandchild_ssh = h
        .service
        .request_ssh(
            peer_for("pod-grandchild"),
            h.ssh_req(
                "pod-grandchild",
                "sess-grandchild",
                "thr-grandchild",
                &["node-b"],
                Some(30),
                Some(grandchild_tok),
            ),
        )
        .await
        .expect("grandchild own grant");

    let unrelated_tok = h.sign_ssh_token(
        "pod-unrelated",
        "sess-unrelated",
        &["node-a"],
        30,
        "jti-owner-tree-unrel-01",
        Some(GrantScope::Thread),
        Some("thr-unrelated"),
        None,
    );
    let unrelated_ssh = h
        .service
        .request_ssh(
            peer_for("pod-unrelated"),
            h.ssh_req(
                "pod-unrelated",
                "sess-unrelated",
                "thr-unrelated",
                &["node-a"],
                Some(30),
                Some(unrelated_tok),
            ),
        )
        .await
        .expect("unrelated grant");

    // Owner revokes the entire `thr-root` tree (root + child + grandchild).
    let tree_resp = h
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "owner:thomas".to_owned(),
            grant_id: None,
            pod: None,
            thread_id: Some("thr-root".to_owned()),
            include_descendants: true,
            reason: Some("incident response".to_owned()),
        })
        .await
        .expect("owner tree revoke");
    assert!(tree_resp.flushed);
    let revoked_set: BTreeSet<&str> = tree_resp
        .revoked_grant_ids
        .iter()
        .map(String::as_str)
        .collect();
    assert!(revoked_set.contains(root_ssh.grant_id.as_str()));
    assert!(revoked_set.contains(child_own_ssh.grant_id.as_str()));
    assert!(revoked_set.contains(grandchild_ssh.grant_id.as_str()));
    assert!(!revoked_set.contains(unrelated_ssh.grant_id.as_str()));

    let revs = h
        .store
        .list_revocations_after(0)
        .await
        .expect("list revocations");
    for expected_serial in [
        root_ssh.sign.serial,
        child_delegated.sign.serial,
        child_own_ssh.sign.serial,
        grandchild_ssh.sign.serial,
    ] {
        assert!(
            revs.iter().any(|r| r.serial == Some(expected_serial)),
            "serial {expected_serial} must be tombstoned"
        );
    }
    assert!(
        revs.iter()
            .all(|r| r.serial != Some(unrelated_ssh.sign.serial)),
        "unrelated thread grant must remain untouched"
    );

    // Owner can also revoke a single specific grant by grant_id.
    let single_resp = h
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "owner:thomas".to_owned(),
            grant_id: Some(unrelated_ssh.grant_id.clone()),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: Some("single grant revoke".to_owned()),
        })
        .await
        .expect("owner single grant revoke");
    assert_eq!(
        single_resp.revoked_grant_ids,
        vec![unrelated_ssh.grant_id.clone()]
    );
    assert!(single_resp.flushed);

    // Owner revoking an already-revoked / missing grant returns an explicit error.
    let missing_err = h
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "owner:thomas".to_owned(),
            grant_id: Some(unrelated_ssh.grant_id),
            pod: None,
            thread_id: None,
            include_descendants: false,
            reason: None,
        })
        .await
        .expect_err("re-revoking inactive grant must fail");
    assert_eq!(missing_err.code(), "grant_error");

    // Audit trail recorded owner_revoke entries with explicit root_socket attribution.
    let audits = h.store.list_audits().await.expect("list audits");
    let owner_audit = audits
        .iter()
        .find(|a| {
            a.action == "owner_revoke" && a.approver.as_deref() == Some("root_socket:owner:thomas")
        })
        .expect("owner_revoke audit entry with root_socket attribution");
    assert_eq!(
        owner_audit.details.get("self_reported_actor"),
        Some(&json!("owner:thomas"))
    );
    assert_eq!(
        owner_audit.details.get("auth_source"),
        Some(&json!("root_node_socket_uid"))
    );
}

#[tokio::test]
async fn child_pod_repeated_revoke_is_idempotent_and_omits_nodes_from_feed() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-p",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-c",
                ThreadLineage {
                    thread_id: "thr-c".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: Some("thr-p".to_owned()),
                    ancestor_thread_ids: vec!["thr-p".to_owned()],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a"], Some(lineage), |cfg| {
        cfg.revoke_per_minute = 100;
    })
    .await;

    let tok = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        30,
        "jti-h2-parent-0123456789",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let p = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(30), Some(tok)),
        )
        .await
        .expect("parent grant");

    let mut child_serials = BTreeSet::new();
    for i in 0..3 {
        let c = h
            .service
            .request_ssh(
                peer_for("pod-c"),
                h.ssh_req(
                    "pod-c",
                    &format!("sc-{i}"),
                    "thr-c",
                    &["node-a"],
                    None,
                    None,
                ),
            )
            .await
            .expect("child delegated cert");
        child_serials.insert(c.sign.serial);
    }

    // Multi-byte UTF-8 node names exceeding 128 bytes must be rejected at validation.
    let emoji_err = h
        .service
        .revoke(
            peer_for("pod-c"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: vec!["\u{1F600}".repeat(64)],
                reason: None,
                sa_token: None,
            },
        )
        .await
        .expect_err("oversized multi-byte node name must be rejected");
    assert_eq!(emoji_err.code(), "invalid_request");

    // Repeated child revokes with max valid nodes must be idempotent: zero duplicate rows.
    let valid_nodes: Vec<String> = (0..64).map(|i| format!("node-{i:03}")).collect();
    for _ in 0..10 {
        let resp = h
            .service
            .revoke(
                peer_for("pod-c"),
                RevokeRequest {
                    session: None,
                    grant_id: None,
                    serial: None,
                    nodes: valid_nodes.clone(),
                    reason: Some("repeat".to_owned()),
                    sa_token: None,
                },
            )
            .await
            .expect("child revoke succeeds");
        assert!(resp.flushed);
        assert!(
            resp.revoked_grant_ids.is_empty(),
            "child-only revoke must not report parent grant as revoked"
        );
    }

    let rows = h.store.list_revocations_after(0).await.expect("list rows");
    assert_eq!(
        rows.len(),
        child_serials.len(),
        "repeated child revokes must create exactly one deterministic tombstone per serial: {rows:?}"
    );
    for serial in &child_serials {
        let expected_tid = format!("grant:{}:{serial}", p.grant_id);
        assert!(
            rows.iter()
                .any(|r| r.tombstone_id.as_deref() == Some(expected_tid.as_str())),
            "missing deterministic tombstone {expected_tid}"
        );
    }

    // Node revocation feed must omit `nodes` entirely on the wire.
    let page = h
        .service
        .list_revocations_page(0, Some("node-a"), Some(100), None)
        .await
        .expect("list feed");
    assert_eq!(page.revocations.len(), child_serials.len());
    for rec in &page.revocations {
        assert!(rec.nodes.is_empty(), "feed must clear nodes");
        let wire = serde_json::to_string(rec).expect("serialize rec");
        assert!(
            !wire.contains("\"nodes\""),
            "nodes must be omitted from wire JSON: {wire}"
        );
    }
}

#[tokio::test]
async fn store_outage_unfiltered_revoke_spools_and_applies_on_recovery_while_filtered_errors_retryably(
) {
    let h = ScopedSshHarness::start(&["node-a"], None, |_| {}).await;
    let now = h.now();

    // Seed an active grant directly in the store (as if issued by another broker or before restart
    // so it is absent from this broker's in-memory `local_grants`).
    let grant_id = "grt-store-only-h3".to_owned();
    h.store
        .insert_grant(&GrantRecord {
            id: grant_id.clone(),
            kind: GrantKind::Ssh,
            pod: "pod-h3".to_owned(),
            session: "sess-h3".to_owned(),
            principal: Some(derive_principal("pod-h3")),
            key_fingerprint: None,
            nodes: vec!["node-a".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::minutes(30),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: vec![4242],
            metadata: json!({}),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("insert store-only grant");

    // Take the store offline.
    h.store.set_offline(true);

    // 1. Filtered revoke during store outage returns retryable StoreUnavailable.
    let filtered_err = h
        .service
        .revoke(
            peer_for("pod-h3"),
            RevokeRequest {
                session: None,
                grant_id: Some(grant_id.clone()),
                serial: None,
                nodes: vec![],
                reason: Some("filtered during outage".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("filtered revoke during store outage must return retryable error");
    assert!(
        filtered_err.is_retryable(),
        "expected retryable: {filtered_err:?}"
    );
    assert_eq!(filtered_err.code(), "store_unavailable");

    // 2. Unfiltered revoke during store outage spools a pod-scoped revocation instead of failing.
    let spooled_resp = h
        .service
        .revoke(
            peer_for("pod-h3"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: vec![],
                reason: Some("unfiltered during outage".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("unfiltered revoke during store outage must spool");
    assert!(!spooled_resp.flushed);
    assert_eq!(spooled_resp.spool_depth, 1);

    // While offline, node feed immediately exposes the spooled tombstone with the pod principal.
    let offline_page = h
        .service
        .list_revocations_page(0, Some("node-a"), Some(50), None)
        .await
        .expect("offline feed");
    assert!(offline_page.incomplete);
    assert!(offline_page.revocations.iter().any(|r| {
        r.tombstone_id.as_deref() == Some(spooled_resp.tombstone_id.as_str())
            && r.user.as_deref() == Some(derive_principal("pod-h3").as_str())
    }));

    // 3. Bring store back online and flush: the store-only grant is now revoked!
    h.store.set_offline(false);
    let (flushed, remaining) = h.service.flush_spool().await.expect("flush spool");
    assert_eq!((flushed, remaining), (1, 0));

    let g_after = h
        .store
        .get_grant(&grant_id)
        .await
        .expect("get grant")
        .expect("grant exists");
    assert_eq!(
        g_after.state,
        GrantState::Revoked,
        "spooled pod-wide revoke must revoke the grant on recovery"
    );
}

#[tokio::test]
async fn lineage_resolver_failure_for_resumed_pod_returns_retryable_error() {
    #[derive(Debug)]
    struct FlakyLineage {
        inner: StaticThreadLineageResolver,
        fail: AtomicBool,
    }

    #[async_trait]
    impl keywarden_broker::ThreadLineageResolver for FlakyLineage {
        async fn resolve_lineage(
            &self,
            peer: &PeerIdentity,
        ) -> Result<Option<ThreadLineage>, BrokerError> {
            if self.fail.load(Ordering::Acquire) {
                return Err(BrokerError::Io("kube api timed out".to_owned()));
            }
            self.inner.resolve_lineage(peer).await
        }
    }

    let flaky = Arc::new(FlakyLineage {
        inner: StaticThreadLineageResolver::new()
            .with_pod(
                "pod-p",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-p2",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            ),
        fail: AtomicBool::new(false),
    });
    let flaky_cfg = Arc::clone(&flaky);
    let h = ScopedSshHarness::start(&["node-a"], None, move |cfg| {
        cfg.lineage_resolver = Some(flaky_cfg);
    })
    .await;

    let tok = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        30,
        "jti-h4-parent-0123456789",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let p = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(30), Some(tok)),
        )
        .await
        .expect("parent grant");
    // Resumed pod signs a cert on the same thread before lineage fails.
    let _p2_cert = h
        .service
        .request_ssh(
            peer_for("pod-p2"),
            h.ssh_req("pod-p2", "s-p2", "thr-p", &["node-a"], None, None),
        )
        .await
        .expect("resumed pod cert");

    // Break lineage resolution: resumed pod revoking the thread's grant MUST fail retryably,
    // NEVER return flushed=true while leaving the grant active!
    flaky.fail.store(true, Ordering::Release);
    let err = h
        .service
        .revoke(
            peer_for("pod-p2"),
            RevokeRequest {
                session: None,
                grant_id: Some(p.grant_id.clone()),
                serial: None,
                nodes: vec![],
                reason: Some("revoke while lineage down".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("lineage failure must return retryable error");
    assert!(err.is_retryable(), "expected retryable error, got: {err:?}");
    assert_eq!(err.code(), "lineage_unavailable");

    // Grant must still be active (not partially/falsely revoked).
    assert_eq!(
        h.store
            .get_grant(&p.grant_id)
            .await
            .expect("get grant")
            .expect("grant")
            .state,
        GrantState::Active
    );

    // Once lineage recovers, the resumed pod successfully revokes the thread's grant.
    flaky.fail.store(false, Ordering::Release);
    let resp = h
        .service
        .revoke(
            peer_for("pod-p2"),
            RevokeRequest {
                session: None,
                grant_id: Some(p.grant_id.clone()),
                serial: None,
                nodes: vec![],
                reason: Some("revoke after lineage recovery".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("revoke succeeds after lineage recovers");
    assert!(resp.flushed);
    assert_eq!(resp.revoked_grant_ids, vec![p.grant_id.clone()]);
    assert_eq!(
        h.store
            .get_grant(&p.grant_id)
            .await
            .expect("get grant")
            .expect("grant")
            .state,
        GrantState::Revoked
    );
}

#[tokio::test]
async fn pod_holding_own_grant_and_delegated_cert_revokes_both_on_unfiltered_revoke() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-p",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-c",
                ThreadLineage {
                    thread_id: "thr-c".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: Some("thr-p".to_owned()),
                    ancestor_thread_ids: vec!["thr-p".to_owned()],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(lineage), |_| {}).await;

    let tok_p = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        30,
        "jti-h5-parent-0123456789",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let p = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(30), Some(tok_p)),
        )
        .await
        .expect("parent grant");
    let del = h
        .service
        .request_ssh(
            peer_for("pod-c"),
            h.ssh_req("pod-c", "s-c-del", "thr-c", &["node-a"], None, None),
        )
        .await
        .expect("delegated child cert");

    let tok_c = h.sign_ssh_token(
        "pod-c",
        "s-c-own",
        &["node-b"],
        30,
        "jti-h5-child-own-01234567",
        Some(GrantScope::Thread),
        Some("thr-c"),
        None,
    );
    let own = h
        .service
        .request_ssh(
            peer_for("pod-c"),
            h.ssh_req(
                "pod-c",
                "s-c-own",
                "thr-c",
                &["node-b"],
                Some(30),
                Some(tok_c),
            ),
        )
        .await
        .expect("child own grant");

    // Unfiltered revoke by pod-c must tombstone BOTH its own grant's serial AND its delegated serial,
    // while leaving pod-p's parent grant active.
    let resp = h
        .service
        .revoke(
            peer_for("pod-c"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: vec![],
                reason: Some("revoke all for pod-c".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("unfiltered revoke");
    assert!(resp.flushed);
    assert_eq!(resp.revoked_grant_ids, vec![own.grant_id.clone()]);

    let rows = h.store.list_revocations_after(0).await.expect("list rows");
    assert!(
        rows.iter().any(|r| r.serial == Some(own.sign.serial)),
        "own serial must be tombstoned: {rows:?}"
    );
    assert!(
        rows.iter().any(|r| r.serial == Some(del.sign.serial)),
        "delegated serial must also be tombstoned: {rows:?}"
    );
    assert_eq!(
        h.store
            .get_grant(&own.grant_id)
            .await
            .expect("get own")
            .expect("own")
            .state,
        GrantState::Revoked
    );
    assert_eq!(
        h.store
            .get_grant(&p.grant_id)
            .await
            .expect("get parent")
            .expect("parent")
            .state,
        GrantState::Active,
        "parent grant must remain active"
    );
}

#[tokio::test]
async fn spooled_revocation_feed_paginates_past_page_one_and_terminates() {
    let h = ScopedSshHarness::start(&["node-a"], None, |_| {}).await;
    let mut expected_tids = BTreeSet::new();
    for i in 0..5 {
        let tok = h.sign_ssh_token(
            &format!("pod-{i}"),
            &format!("s-{i}"),
            &["node-a"],
            30,
            &format!("jti-m1-{i:02}-01234567890123"),
            None,
            None,
            None,
        );
        h.service
            .request_ssh(
                peer_for(&format!("pod-{i}")),
                h.ssh_req(
                    &format!("pod-{i}"),
                    &format!("s-{i}"),
                    "thr-m1",
                    &["node-a"],
                    Some(30),
                    Some(tok),
                ),
            )
            .await
            .expect("issue ssh");
    }

    // Store goes offline -> 5 revocations remain spooled locally.
    h.store.set_offline(true);
    for i in 0..5 {
        let resp = h
            .service
            .revoke(
                peer_for(&format!("pod-{i}")),
                RevokeRequest {
                    session: None,
                    grant_id: None,
                    serial: None,
                    nodes: vec![],
                    reason: None,
                    sa_token: None,
                },
            )
            .await
            .expect("spooled revoke");
        assert!(!resp.flushed);
        expected_tids.insert(resp.tombstone_id);
    }

    // Paginate through spooled entries with limit=2 using `next_spool_cursor`.
    let mut cursor = 0i64;
    let mut spool_cursor: Option<String> = None;
    let mut delivered = Vec::new();
    let mut pages = 0usize;
    loop {
        let page = h
            .service
            .list_revocations_page_with_spool(
                cursor,
                Some("node-a"),
                Some(2),
                None,
                spool_cursor.as_deref(),
            )
            .await
            .expect("spooled page");
        assert!(page.incomplete);
        assert!(page.revocations.len() <= 2);
        for rec in page.revocations {
            delivered.push(rec.tombstone_id.expect("tombstone_id"));
        }
        pages += 1;
        cursor = page.next_cursor;
        spool_cursor = page.next_spool_cursor;
        if !page.has_more {
            break;
        }
        assert!(
            spool_cursor.is_some(),
            "has_more on spooled entries must return a continuation spool cursor"
        );
        assert!(
            pages < 10,
            "spooled pagination must terminate without looping"
        );
    }
    assert_eq!(pages, 3, "5 spooled items at limit=2 must take 3 pages");
    assert_eq!(
        delivered.len(),
        5,
        "zero duplicates and zero missing entries"
    );
    let delivered_set: BTreeSet<String> = delivered.into_iter().collect();
    assert_eq!(delivered_set, expected_tids);
}

#[tokio::test]
async fn resumed_pod_can_revoke_same_thread_db_read_grant() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-p",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-p2",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a"], Some(lineage), |_| {}).await;
    let now = h.now();

    let insert_db_grant = |id: &str, session: &str| GrantRecord {
        id: id.to_owned(),
        kind: GrantKind::DbRead,
        pod: "pod-p".to_owned(),
        session: session.to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["billing".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(30),
        state: GrantState::Active,
        approver: "owner".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![],
        metadata: json!({
            "grant_scope": "thread",
            "owner_thread_id": "thr-p",
            "target_threads": [],
            "owner_ancestor_thread_ids": [],
        }),
        created_at: now,
        updated_at: now,
    };

    // 1. Revoke same-thread db-read grant by grant_id from resumed pod-p2.
    h.store
        .insert_grant(&insert_db_grant("grt-db-m2-by-id", "s-db-1"))
        .await
        .expect("insert db grant 1");
    let resp_id = h
        .service
        .revoke(
            peer_for("pod-p2"),
            RevokeRequest {
                session: None,
                grant_id: Some("grt-db-m2-by-id".to_owned()),
                serial: None,
                nodes: vec![],
                reason: Some("revoke db grant by id".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("resumed pod revokes same-thread db-read grant by id");
    assert!(resp_id.flushed);
    assert_eq!(
        resp_id.revoked_grant_ids,
        vec!["grt-db-m2-by-id".to_owned()]
    );
    assert_eq!(
        h.store
            .get_grant("grt-db-m2-by-id")
            .await
            .expect("get")
            .expect("grant")
            .state,
        GrantState::Revoked
    );

    // 2. Unfiltered revoke from resumed pod-p2 revokes another same-thread db-read grant.
    h.store
        .insert_grant(&insert_db_grant("grt-db-m2-unfiltered", "s-db-2"))
        .await
        .expect("insert db grant 2");
    let resp_all = h
        .service
        .revoke(
            peer_for("pod-p2"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: vec![],
                reason: Some("revoke all same-thread grants".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect("resumed pod revokes same-thread db-read grant unfiltered");
    assert!(resp_all.flushed);
    assert_eq!(
        resp_all.revoked_grant_ids,
        vec!["grt-db-m2-unfiltered".to_owned()]
    );
    assert_eq!(
        h.store
            .get_grant("grt-db-m2-unfiltered")
            .await
            .expect("get")
            .expect("grant")
            .state,
        GrantState::Revoked
    );
}

#[tokio::test]
async fn owner_revoke_include_descendants_does_not_revoke_thread_to_thread_grantee_own_grant() {
    let lineage = Arc::new(
        StaticThreadLineageResolver::new()
            .with_pod(
                "pod-p",
                ThreadLineage {
                    thread_id: "thr-p".to_owned(),
                    root_thread_id: Some("thr-p".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            )
            .with_pod(
                "pod-t",
                ThreadLineage {
                    thread_id: "thr-t".to_owned(),
                    root_thread_id: Some("thr-t".to_owned()),
                    parent_thread_id: None,
                    ancestor_thread_ids: vec![],
                },
            ),
    );
    let h = ScopedSshHarness::start(&["node-a", "node-b"], Some(lineage), |_| {}).await;

    // Thread P shares a ThreadToThread grant with peer thread T.
    let tok_p = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        30,
        "jti-m3-parent-0123456789",
        Some(GrantScope::ThreadToThread),
        Some("thr-p"),
        Some(vec!["thr-t"]),
    );
    let p = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(30), Some(tok_p)),
        )
        .await
        .expect("thread-to-thread grant");
    // Peer pod-t uses the delegated grant (recording thr-t in child_pods of grant P).
    let _del = h
        .service
        .request_ssh(
            peer_for("pod-t"),
            h.ssh_req("pod-t", "s-t-del", "thr-t", &["node-a"], None, None),
        )
        .await
        .expect("delegated cert for peer thr-t");

    // Peer thread T also holds its own independent grant on node-b.
    let tok_t = h.sign_ssh_token(
        "pod-t",
        "s-t-own",
        &["node-b"],
        30,
        "jti-m3-peer-own-01234567",
        Some(GrantScope::Thread),
        Some("thr-t"),
        None,
    );
    let own_t = h
        .service
        .request_ssh(
            peer_for("pod-t"),
            h.ssh_req(
                "pod-t",
                "s-t-own",
                "thr-t",
                &["node-b"],
                Some(30),
                Some(tok_t),
            ),
        )
        .await
        .expect("peer thr-t own grant");

    // Owner revokes thr-p with include_descendants=true: P is revoked, but peer thr-t's
    // independent grant MUST remain Active.
    let resp = h
        .service
        .owner_revoke(OwnerRevokeRequest {
            actor: "owner:thomas".to_owned(),
            grant_id: None,
            pod: None,
            thread_id: Some("thr-p".to_owned()),
            include_descendants: true,
            reason: Some("incident on thr-p".to_owned()),
        })
        .await
        .expect("owner revoke thr-p");
    assert!(resp.flushed);
    assert!(!resp.incomplete);
    assert_eq!(resp.revoked_grant_ids, vec![p.grant_id.clone()]);
    assert_eq!(
        h.store
            .get_grant(&p.grant_id)
            .await
            .expect("get p")
            .expect("p")
            .state,
        GrantState::Revoked
    );
    assert_eq!(
        h.store
            .get_grant(&own_t.grant_id)
            .await
            .expect("get own_t")
            .expect("own_t")
            .state,
        GrantState::Active,
        "unrelated ThreadToThread peer's own grant must NOT be revoked as a descendant"
    );
}

#[derive(Debug)]
struct RrFlakyLineage {
    inner: StaticThreadLineageResolver,
    fail: Arc<AtomicBool>,
}

#[async_trait]
impl keywarden_broker::ThreadLineageResolver for RrFlakyLineage {
    async fn resolve_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        if self.fail.load(Ordering::Acquire) {
            return Err(BrokerError::Io("kube api timed out".into()));
        }
        self.inner.resolve_lineage(peer).await
    }
}

fn rr_lineage(thread: &str, parents: &[&str]) -> ThreadLineage {
    ThreadLineage {
        thread_id: thread.to_owned(),
        parent_thread_id: parents.first().map(|s| (*s).to_owned()),
        root_thread_id: Some(parents.last().copied().unwrap_or(thread).to_owned()),
        ancestor_thread_ids: parents.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn rr_family_resolver() -> StaticThreadLineageResolver {
    StaticThreadLineageResolver::new()
        .with_pod("pod-p", rr_lineage("thr-p", &[]))
        .with_pod("pod-p2", rr_lineage("thr-p", &[]))
        .with_pod("pod-c", rr_lineage("thr-c", &["thr-p"]))
}

fn rr_revoke_req(grant_id: Option<&str>) -> RevokeRequest {
    RevokeRequest {
        session: None,
        grant_id: grant_id.map(str::to_owned),
        serial: None,
        nodes: Vec::new(),
        reason: None,
        sa_token: None,
    }
}

fn rr_seed_grant(
    id: &str,
    pod: &str,
    serials: Vec<u64>,
    meta: serde_json::Value,
    now: OffsetDateTime,
) -> GrantRecord {
    GrantRecord {
        id: id.to_owned(),
        kind: GrantKind::Ssh,
        pod: pod.to_owned(),
        session: format!("s-{id}"),
        principal: Some(derive_principal(pod)),
        key_fingerprint: None,
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(30),
        state: GrantState::Active,
        approver: "owner".to_owned(),
        issuer: "issuer".to_owned(),
        serials,
        metadata: meta,
        created_at: now,
        updated_at: now,
    }
}

async fn rr_flaky_harness() -> (ScopedSshHarness, Arc<AtomicBool>) {
    let fail = Arc::new(AtomicBool::new(false));
    let fail_clone = Arc::clone(&fail);
    let h = ScopedSshHarness::start(&["node-a", "node-b"], None, move |c| {
        c.lineage_resolver = Some(Arc::new(RrFlakyLineage {
            inner: rr_family_resolver(),
            fail: fail_clone,
        }));
    })
    .await;
    (h, fail)
}

#[tokio::test]
async fn resumed_and_child_pod_revoke_during_store_outage_applies_on_recovery() {
    // B4 regression (Opus PoC rr_a): during a store outage (both brief inline recovery and
    // sustained outage followed by flush_spool):
    // 1. A child pod (`pod-c` on `thr-c`) revoking must tombstone its own delegated serial (73)
    //    on recovery while leaving the parent's `g-thr` grant Active.
    // 2. A resumed pod (`pod-p2` on `thr-p`) revoking must revoke `g-thr` and tombstone all of
    //    its serials (71, 72, 73) on recovery.
    for recover_inline in [true, false] {
        // Part 1: child pod (`pod-c`)
        let (h_child, _) = rr_flaky_harness().await;
        let now = h_child.now();
        let meta = json!({
            "grant_scope": "thread_and_children",
            "owner_thread_id": "thr-p",
            "child_pods": [
                {"pod": "pod-p2", "principal": derive_principal("pod-p2"), "thread_id": "thr-p"},
                {"pod": "pod-c", "principal": derive_principal("pod-c"), "thread_id": "thr-c"}
            ],
            "child_serials": [
                {"pod": "pod-p2", "serial": 72, "thread_id": "thr-p", "session": "x"},
                {"pod": "pod-c", "serial": 73, "thread_id": "thr-c", "session": "y"}
            ]
        });
        h_child
            .store
            .insert_grant(&rr_seed_grant(
                "g-thr",
                "pod-p",
                vec![71, 72, 73],
                meta.clone(),
                now,
            ))
            .await
            .expect("seed g-thr");

        if recover_inline {
            h_child.store.fail_next(2);
        } else {
            h_child.store.set_offline(true);
        }
        let child_resp = h_child
            .service
            .revoke(peer_for("pod-c"), rr_revoke_req(None))
            .await
            .expect("child outage revoke succeeds/spools");
        if !recover_inline {
            assert!(!child_resp.flushed);
            assert!(child_resp.spool_depth >= 1);
            h_child.store.set_offline(false);
            h_child.service.flush_spool().await.expect("flush spool");
        } else {
            assert!(child_resp.flushed);
        }
        assert_eq!(
            h_child
                .store
                .get_grant("g-thr")
                .await
                .unwrap()
                .unwrap()
                .state,
            GrantState::Active,
            "child pod outage revoke must NOT revoke parent grant (inline={recover_inline})"
        );
        let child_serials: BTreeSet<u64> = h_child
            .store
            .list_revocations_after(0)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|r| r.serial)
            .collect();
        assert_eq!(
            child_serials,
            BTreeSet::from([73]),
            "child pod outage revoke must tombstone only its own serial 73 (inline={recover_inline})"
        );

        // Part 2: resumed pod (`pod-p2` on same owner thread `thr-p`)
        let (h_resumed, _) = rr_flaky_harness().await;
        let now = h_resumed.now();
        h_resumed
            .store
            .insert_grant(&rr_seed_grant(
                "g-thr",
                "pod-p",
                vec![71, 72, 73],
                meta,
                now,
            ))
            .await
            .expect("seed g-thr");

        if recover_inline {
            h_resumed.store.fail_next(2);
        } else {
            h_resumed.store.set_offline(true);
        }
        let resumed_resp = h_resumed
            .service
            .revoke(peer_for("pod-p2"), rr_revoke_req(None))
            .await
            .expect("resumed pod outage revoke succeeds/spools");
        if !recover_inline {
            assert!(!resumed_resp.flushed);
            assert!(resumed_resp.spool_depth >= 1);
            h_resumed.store.set_offline(false);
            h_resumed.service.flush_spool().await.expect("flush spool");
        } else {
            assert!(resumed_resp.flushed);
        }
        assert_eq!(
            h_resumed
                .store
                .get_grant("g-thr")
                .await
                .unwrap()
                .unwrap()
                .state,
            GrantState::Revoked,
            "resumed pod outage revoke must revoke same-thread grant on recovery (inline={recover_inline})"
        );
        let resumed_serials: BTreeSet<u64> = h_resumed
            .store
            .list_revocations_after(0)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|r| r.serial)
            .collect();
        assert_eq!(
            resumed_serials,
            BTreeSet::from([71, 72, 73]),
            "resumed pod outage revoke must tombstone all grant serials on recovery (inline={recover_inline})"
        );
    }
}

#[tokio::test]
async fn partial_local_match_during_store_outage_still_spools_and_revokes_store_only_grant() {
    // B2 regression (Opus PoC rr_b): pod-c holds a delegated cert in memory and its own grant
    // `g-own` only in the store. When store lookups fail during an unfiltered revoke, the broker
    // must spool BOTH the delegated cert tombstone AND the pod-scoped fallback so `g-own` is
    // revoked once the store recovers; a filtered revoke during an outage must return retryable
    // StoreUnavailable.
    let (h, _) = rr_flaky_harness().await;
    let tok = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        30,
        "jti-b2-parent-000000000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let parent = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(30), Some(tok)),
        )
        .await
        .expect("parent grant");
    let child_cert = h
        .service
        .request_ssh(
            peer_for("pod-c"),
            h.ssh_req("pod-c", "s-c", "thr-c", &["node-a"], None, None),
        )
        .await
        .expect("child delegated cert");
    h.store
        .insert_grant(&rr_seed_grant(
            "g-own",
            "pod-c",
            vec![99],
            json!({}),
            h.now(),
        ))
        .await
        .expect("seed store-only g-own");

    // Filtered revoke while store is down must return retryable StoreUnavailable.
    h.store.set_offline(true);
    let filtered_err = h
        .service
        .revoke(peer_for("pod-c"), rr_revoke_req(Some("g-own")))
        .await
        .expect_err("filtered revoke during outage must fail retryably");
    assert_eq!(filtered_err.code(), "store_unavailable");
    assert!(filtered_err.is_retryable());
    h.store.set_offline(false);

    // Unfiltered revoke when lookups fail (fail_next(2)), then store recovers inline for flush.
    h.store.fail_next(2);
    let resp = h
        .service
        .revoke(peer_for("pod-c"), rr_revoke_req(None))
        .await
        .expect("unfiltered revoke succeeds");
    assert!(resp.flushed);

    assert_eq!(
        h.store.get_grant("g-own").await.unwrap().unwrap().state,
        GrantState::Revoked,
        "store-only own grant must be revoked even when a local delegated cert also matched"
    );
    assert_eq!(
        h.store
            .get_grant(&parent.grant_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        GrantState::Active,
        "parent grant must remain Active when child pod revokes"
    );
    let tombstoned_serials: BTreeSet<u64> = h
        .store
        .list_revocations_after(0)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|r| r.serial)
        .collect();
    assert!(
        tombstoned_serials.contains(&child_cert.sign.serial),
        "delegated child cert serial must be tombstoned"
    );
    assert!(
        tombstoned_serials.contains(&99),
        "store-only own grant serial 99 must be tombstoned"
    );
}

#[tokio::test]
async fn double_outage_spools_pod_revoke_before_returning_lineage_unavailable() {
    // B3 regression (Opus PoC rr_c): when BOTH store and lineage are down on an unfiltered
    // revoke, the broker must durably spool the pod-scoped fallback FIRST and then return a
    // retryable LineageUnavailable error so the pod's own grant still revokes on store recovery.
    let (h, fail_lineage) = rr_flaky_harness().await;
    h.store
        .insert_grant(&rr_seed_grant(
            "g-own",
            "pod-p",
            vec![99],
            json!({}),
            h.now(),
        ))
        .await
        .expect("seed g-own");

    h.store.set_offline(true);
    fail_lineage.store(true, Ordering::Release);
    let err = h
        .service
        .revoke(peer_for("pod-p"), rr_revoke_req(None))
        .await
        .expect_err("double outage must return retryable LineageUnavailable");
    assert_eq!(err.code(), "lineage_unavailable");
    assert!(err.is_retryable());

    // Once the store recovers, flushing the spool must revoke `g-own` and tombstone serial 99.
    h.store.set_offline(false);
    let (flushed, remaining) = h.service.flush_spool().await.expect("flush spool");
    assert!(
        flushed >= 1,
        "spooled fallback must exist after double outage"
    );
    assert_eq!(remaining, 0);
    assert_eq!(
        h.store.get_grant("g-own").await.unwrap().unwrap().state,
        GrantState::Revoked,
        "pod's own grant must be revoked once store recovers after double outage"
    );
    let serials: BTreeSet<u64> = h
        .store
        .list_revocations_after(0)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|r| r.serial)
        .collect();
    assert!(serials.contains(&99));
}

#[tokio::test]
async fn unfiltered_revoke_with_lineage_down_reports_incomplete_when_pod_owns_other_grant() {
    // H4 (Medium) regression (Opus PoC rr_d):
    // D1: pod-p2 owns g-own AND has a child_serials record on g-thr -> returns LineageUnavailable.
    // D2: pod-p2 owns g-own and has no cert on g-thr yet -> revokes g-own AND reports
    //     `incomplete: true` with an explicit `incomplete_reason` instead of silent success.
    let (h1, fail1) = rr_flaky_harness().await;
    let now = h1.now();
    h1.store
        .insert_grant(&rr_seed_grant("g-own", "pod-p2", vec![99], json!({}), now))
        .await
        .expect("seed g-own");
    let mut meta = json!({
        "grant_scope": "thread",
        "owner_thread_id": "thr-p",
        "child_serials": [{"pod": "pod-p2", "serial": 72, "thread_id": "thr-p", "session": "x"}]
    });
    h1.store
        .insert_grant(&rr_seed_grant(
            "g-thr",
            "pod-p",
            vec![71, 72],
            meta.clone(),
            now,
        ))
        .await
        .expect("seed g-thr");
    fail1.store(true, Ordering::Release);
    let err_d1 = h1
        .service
        .revoke(peer_for("pod-p2"), rr_revoke_req(None))
        .await
        .expect_err("D1 must fail with LineageUnavailable");
    assert_eq!(err_d1.code(), "lineage_unavailable");
    assert!(err_d1.is_retryable());

    let (h2, fail2) = rr_flaky_harness().await;
    let now2 = h2.now();
    meta.as_object_mut().unwrap().remove("child_serials");
    h2.store
        .insert_grant(&rr_seed_grant("g-own", "pod-p2", vec![99], json!({}), now2))
        .await
        .expect("seed g-own");
    h2.store
        .insert_grant(&rr_seed_grant("g-thr", "pod-p", vec![71], meta, now2))
        .await
        .expect("seed g-thr");
    fail2.store(true, Ordering::Release);
    let resp_d2 = h2
        .service
        .revoke(peer_for("pod-p2"), rr_revoke_req(None))
        .await
        .expect("D2 revokes directly owned grant");
    assert!(resp_d2.flushed);
    assert_eq!(resp_d2.revoked_grant_ids, vec!["g-own".to_owned()]);
    assert!(
        resp_d2.incomplete,
        "unfiltered revoke with lineage down and unverified scoped grants must set incomplete=true"
    );
    assert!(
        resp_d2
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("lineage")),
        "incomplete_reason should explain lineage failure: {:?}",
        resp_d2.incomplete_reason
    );
    assert_eq!(
        h2.store.get_grant("g-own").await.unwrap().unwrap().state,
        GrantState::Revoked
    );
    assert_eq!(
        h2.store.get_grant("g-thr").await.unwrap().unwrap().state,
        GrantState::Active
    );
}

#[tokio::test]
async fn repeated_no_grant_outage_revokes_deduplicate_and_never_crowd_out_real_revokes() {
    // B1 regression (Opus PoC rr_e): during a store outage, repeated unfiltered revokes from
    // `pod-nobody` must deduplicate to 1 deterministic spool entry (`pod:pod-nobody`), so they
    // cannot flood past page 1 and crowd out `pod-p`'s real SSH certificate revocation.
    let (h, _) = rr_flaky_harness().await;
    let tok = h.sign_ssh_token(
        "pod-p",
        "s-p",
        &["node-a"],
        60,
        "jti-b1-dedup-0000000000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let victim = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "s-p", "thr-p", &["node-a"], Some(60), Some(tok)),
        )
        .await
        .expect("victim grant");

    h.store.set_offline(true);
    let mut accepted = 0usize;
    while accepted < 260 {
        for _ in 0..30 {
            if h.service
                .revoke(peer_for("pod-nobody"), rr_revoke_req(None))
                .await
                .is_ok()
            {
                accepted += 1;
            }
        }
        *h.clock.lock().unwrap() += Duration::seconds(61);
    }

    let victim_resp = h
        .service
        .revoke(peer_for("pod-p"), rr_revoke_req(None))
        .await
        .expect("victim revoke");
    assert_eq!(
        victim_resp.spool_depth, 2,
        "260 repeated outage revokes by pod-nobody must deduplicate to 1 entry + 1 victim entry"
    );

    let page = h
        .service
        .list_revocations_page_with_spool(0, None, None, None, None)
        .await
        .expect("list revocations");
    assert!(!page.has_more);
    assert!(
        page.revocations
            .iter()
            .any(|r| r.serial == Some(victim.sign.serial)),
        "victim serial must appear immediately on page 1"
    );
}

#[tokio::test]
async fn full_db_page_preserves_incoming_spool_cursor() {
    // M1 (Low) regression (Opus PoC rr_f): when DB rows alone fill a requested page while the
    // caller already passed a `spool_cursor`, `next_spool_cursor` must preserve the incoming
    // cursor instead of returning `None` (which would reset spool pagination to 0).
    let (h, _) = rr_flaky_harness().await;
    for i in 0..3u64 {
        h.store
            .record_revocation(&keywarden_broker::NewRevocation {
                tombstone_id: Some(format!("db-{i}")),
                serial: Some(i),
                grant_id: "g".to_owned(),
                pod: "p".to_owned(),
                nodes: Vec::new(),
                reason: String::new(),
                created_at: h.now(),
            })
            .await
            .expect("seed db revocation");
    }

    let page = h
        .service
        .list_revocations_page_with_spool(0, None, Some(2), None, Some("zzz"))
        .await
        .expect("list page");
    assert!(page.has_more);
    assert_eq!(page.revocations.len(), 2);
    assert_eq!(
        page.next_spool_cursor.as_deref(),
        Some("zzz"),
        "full DB page must preserve incoming spool_cursor instead of resetting it to None"
    );
}

#[tokio::test]
async fn f10_concurrent_delegated_signs_preserve_all_child_serials() {
    let mut resolver = StaticThreadLineageResolver::default();
    resolver.insert(
        "pod-parent",
        ThreadLineage {
            thread_id: "thr-parent".to_owned(),
            parent_thread_id: None,
            root_thread_id: Some("thr-parent".to_owned()),
            ancestor_thread_ids: Vec::new(),
        },
    );
    for i in 0..6usize {
        resolver.insert(
            format!("pod-child-{i}"),
            ThreadLineage {
                thread_id: format!("thr-child-{i}"),
                parent_thread_id: Some("thr-parent".to_owned()),
                root_thread_id: Some("thr-parent".to_owned()),
                ancestor_thread_ids: vec!["thr-parent".to_owned()],
            },
        );
    }

    let h = ScopedSshHarness::start(&["node-a"], Some(Arc::new(resolver)), |_| {}).await;
    let tok = h.sign_ssh_token(
        "pod-parent",
        "sess-parent",
        &["node-a"],
        30,
        "jti-f10-parent-0123456789abcde",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    let parent = h
        .service
        .request_ssh(
            peer_for("pod-parent"),
            h.ssh_req(
                "pod-parent",
                "sess-parent",
                "thr-parent",
                &["node-a"],
                Some(30),
                Some(tok),
            ),
        )
        .await
        .expect("parent scoped ssh grant");

    let mut set = tokio::task::JoinSet::new();
    for i in 0..6usize {
        let svc = Arc::clone(&h.service);
        let pod = format!("pod-child-{i}");
        let sess = format!("sess-child-{i}");
        let thr = format!("thr-child-{i}");
        let req = h.ssh_req(&pod, &sess, &thr, &["node-a"], Some(15), None);
        set.spawn(async move { svc.request_ssh(peer_for(&pod), req).await });
    }

    let mut expected_child_serials = BTreeSet::new();
    while let Some(res) = set.join_next().await {
        let resp = res.expect("join").expect("concurrent delegated sign");
        assert_eq!(resp.grant_id, parent.grant_id);
        expected_child_serials.insert(resp.sign.serial);
    }
    assert_eq!(expected_child_serials.len(), 6);

    let stored = h
        .store
        .get_grant(&parent.grant_id)
        .await
        .expect("get parent grant")
        .expect("parent grant present");
    let stored_child_serials: BTreeSet<u64> = stored
        .metadata
        .get("child_serials")
        .and_then(serde_json::Value::as_array)
        .expect("child_serials array")
        .iter()
        .filter_map(|v| v.get("serial").and_then(serde_json::Value::as_u64))
        .collect();
    assert_eq!(
        stored_child_serials, expected_child_serials,
        "concurrent delegated signs must not drop any child_serials entry"
    );
    for s in &expected_child_serials {
        assert!(
            stored.serials.contains(s),
            "parent grant.serials must contain child serial {s}"
        );
    }
}

#[tokio::test]
async fn r2_child_pod_filtered_revoke_during_store_outage_spools_known_serial() {
    let (h, _lineage_fail) = rr_flaky_harness().await;
    let tok = h.sign_ssh_token(
        "pod-p",
        "sess-p",
        &["node-a"],
        30,
        "jti-r2-child-outage-0123456789",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-p"),
        None,
    );
    let parent = h
        .service
        .request_ssh(
            peer_for("pod-p"),
            h.ssh_req("pod-p", "sess-p", "thr-p", &["node-a"], Some(30), Some(tok)),
        )
        .await
        .expect("parent grant");

    let child = h
        .service
        .request_ssh(
            peer_for("pod-c"),
            h.ssh_req("pod-c", "sess-c", "thr-c", &["node-a"], Some(15), None),
        )
        .await
        .expect("child delegated sign");
    assert_eq!(child.grant_id, parent.grant_id);

    // Simulate store outage.
    h.store.set_offline(true);

    // Child pod attempts a filtered revoke by its own serial during store outage.
    let err = h
        .service
        .revoke(
            peer_for("pod-c"),
            RevokeRequest {
                session: None,
                grant_id: None,
                serial: Some(child.sign.serial),
                nodes: Vec::new(),
                reason: Some("child outage revoke".to_owned()),
                sa_token: None,
            },
        )
        .await
        .expect_err("filtered revoke during store outage returns StoreUnavailable");
    assert_eq!(err.code(), "store_unavailable");

    // The child's known in-memory serial MUST already be spooled so nodes see it immediately!
    let page = h
        .service
        .list_revocations_page(0, None, None, None)
        .await
        .expect("list revocations");
    assert!(
        page.revocations
            .iter()
            .any(|r| r.serial == Some(child.sign.serial)),
        "child's known delegated serial must be spooled before returning StoreUnavailable: {:?}",
        page.revocations
    );
}
