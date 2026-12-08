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
    MetricsScrapeRequest, PeerIdentity, RecordingPodLabeler, RevokeAccessRequest, RevokeSpool,
    SecretsGateTransport, SignerClient, SshAccessRequest, StaticThreadLineageResolver, Store,
    ThreadLineage,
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
