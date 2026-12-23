use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use ed25519_dalek::SigningKey;
use keywarden_signer::{
    sign_attestation, verify_attestation, CaSigner, NodeAttestation, NodeKeyRing, RpcRequest,
    RpcResponse, ServerConfig, SignRequest, SignerConfig, SignerError, SignerServer, SignerService,
    DEFAULT_ATTESTATION_MAX_AGE_SECONDS, DEFAULT_ATTESTATION_SKEW_SECONDS,
};
use keywarden_token::{
    format_utc_rfc3339, sign_token, GrantScope, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing,
    SUPPORTED_VERSION,
};
use rand_core::OsRng;
use rustix::process::getuid;
use ssh_key::certificate::CertType;
use ssh_key::{Algorithm, Certificate, HashAlg, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

struct TestHarness {
    _tmp: TempDir,
    state_dir: std::path::PathBuf,
    ca_pem: String,
    ca_fingerprint: String,
    issuer_sk: SigningKey,
    break_glass_sk: SigningKey,
    node_keys_sk: Vec<(String, SigningKey)>,
    issuer_ring: TrustedKeyRing,
    node_ring: NodeKeyRing,
    user_pub: String,
    user_pub_other: String,
    clock: Arc<Mutex<OffsetDateTime>>,
}

impl TestHarness {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let state_dir = tmp.path().join("state");
        fs::create_dir(&state_dir).expect("mkdir state");
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

        let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("ca key");
        let ca_fingerprint = ca_priv
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let ca_pem = ca_priv
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("ca pem")
            .to_string();

        let user_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("user key");
        let user_pub = user_priv.public_key().to_openssh().expect("user pub");
        let user_priv_other =
            PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("other user key");
        let user_pub_other = user_priv_other
            .public_key()
            .to_openssh()
            .expect("other user pub");

        let issuer_sk = SigningKey::from_bytes(&[11u8; 32]);
        let break_glass_sk = SigningKey::from_bytes(&[22u8; 32]);
        let mut issuer_ring = TrustedKeyRing::new();
        issuer_ring
            .insert(
                TrustedKey::from_bytes(
                    "issuer-k1",
                    "approval-service",
                    issuer_sk.verifying_key().to_bytes(),
                )
                .expect("issuer key"),
            )
            .expect("insert issuer");
        issuer_ring
            .insert(
                TrustedKey::from_bytes(
                    "bg-k1",
                    "break-glass",
                    break_glass_sk.verifying_key().to_bytes(),
                )
                .expect("bg key"),
            )
            .expect("insert bg");

        let node_a_sk = SigningKey::from_bytes(&[31u8; 32]);
        let node_b_sk = SigningKey::from_bytes(&[32u8; 32]);
        let node_c_sk = SigningKey::from_bytes(&[33u8; 32]);
        let mut node_ring = NodeKeyRing::new();
        node_ring
            .insert_bytes("node-a", node_a_sk.verifying_key().to_bytes())
            .expect("node-a");
        node_ring
            .insert_bytes("node-b", node_b_sk.verifying_key().to_bytes())
            .expect("node-b");
        node_ring
            .insert_bytes("node-c", node_c_sk.verifying_key().to_bytes())
            .expect("node-c");

        let base_time = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid ts");
        Self {
            _tmp: tmp,
            state_dir,
            ca_pem,
            ca_fingerprint,
            issuer_sk,
            break_glass_sk,
            node_keys_sk: vec![
                ("node-a".into(), node_a_sk),
                ("node-b".into(), node_b_sk),
                ("node-c".into(), node_c_sk),
            ],
            issuer_ring,
            node_ring,
            user_pub,
            user_pub_other,
            clock: Arc::new(Mutex::new(base_time)),
        }
    }

    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().expect("clock lock")
    }

    fn advance(&self, dur: Duration) {
        let mut g = self.clock.lock().expect("clock lock");
        *g += dur;
    }

    fn service(&self) -> SignerService {
        self.service_with_cap(keywarden_token::DEFAULT_MAX_GRANT_MINUTES)
    }

    fn service_with_cap(&self, max_grant_minutes: u32) -> SignerService {
        let mut cfg = SignerConfig::new(
            "test-cluster",
            &self.state_dir,
            self.issuer_ring.clone(),
            self.node_ring.clone(),
        );
        cfg.max_grant_minutes = max_grant_minutes;
        let ca = CaSigner::from_openssh(&self.ca_pem).expect("ca");
        let clk = Arc::clone(&self.clock);
        SignerService::with_clock(cfg, ca, Arc::new(move || *clk.lock().expect("clock")))
            .expect("service")
    }

    fn rewrite_grant_as_old_writer(&self, update: impl FnOnce(&mut serde_json::Value)) {
        let path = self.state_dir.join("state.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let grant = state["grants"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .next()
            .unwrap();
        assert!(grant
            .as_object_mut()
            .unwrap()
            .remove("approval_version")
            .is_some());
        update(grant);
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
    }

    fn stored_approval_version(&self) -> u64 {
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(self.state_dir.join("state.json")).unwrap()).unwrap();
        let grant = state["grants"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        grant["approval_version"].as_u64().unwrap()
    }

    fn attest(&self, node: &str, at: OffsetDateTime) -> String {
        let (_, sk) = self
            .node_keys_sk
            .iter()
            .find(|(n, _)| n == node)
            .expect("node sk");
        sign_attestation(
            sk,
            &NodeAttestation {
                node: node.into(),
                ca_fingerprint: self.ca_fingerprint.clone(),
                timestamp: format_utc_rfc3339(at).expect("ts"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .expect("sign att")
    }

    fn token(
        &self,
        kind: TokenKind,
        nodes: &[&str],
        minutes: u32,
        jti: &str,
        break_glass: bool,
    ) -> String {
        let now = self.now();
        let (sk, kid, iss) = if break_glass {
            (&self.break_glass_sk, "bg-k1", "break-glass")
        } else {
            (&self.issuer_sk, "issuer-k1", "approval-service")
        };
        let claims = TokenClaims {
            request_id: None,
            iss: iss.into(),
            aud: "keywarden:test-cluster".into(),
            kind,
            pod: "pod-123".into(),
            session: "sess-abc".into(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: jti.into(),
            iat: format_utc_rfc3339(now).expect("iat"),
            exp: format_utc_rfc3339(now + Duration::minutes(10)).expect("exp"),
            approver: "owner-1".into(),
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
        sign_token(sk, kid, &claims).expect("sign token")
    }

    fn base_req(&self, nodes: &[&str], minutes: Option<u32>, token: Option<String>) -> SignRequest {
        let now = self.now();
        let attestations = nodes.iter().map(|n| self.attest(n, now)).collect();
        SignRequest {
            request_id: None,
            pod: "pod-123".into(),
            session: "sess-abc".into(),
            user: pod_principal(),
            thread: "thr-1".into(),
            principal: pod_principal(),
            public_key: self.user_pub.clone(),
            nodes: nodes.iter().map(|s| (*s).to_owned()).collect(),
            minutes,
            token,
            attestations,
            delegated_from_pod: None,
            delegated_from_session: None,
            delegated_thread_id: None,
            delegated_ancestor_thread_ids: None,
            delegated_approval_tokens: None,
            parent_first_grant_at: None,
            parent_expires_at: None,
            expected_jti: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scoped_token(
        &self,
        kind: TokenKind,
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
            iss: "approval-service".into(),
            aud: "keywarden:test-cluster".into(),
            kind,
            pod: pod.into(),
            session: session.into(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: jti.into(),
            iat: format_utc_rfc3339(now).expect("iat"),
            exp: format_utc_rfc3339(now + Duration::minutes(10)).expect("exp"),
            approver: "owner-1".into(),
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
        sign_token(&self.issuer_sk, "issuer-k1", &claims).expect("sign scoped token")
    }
}

#[test]
fn t3_signer_enforces_request_id_and_original_extension_scope() {
    let h = TestHarness::new();
    let signer = h.service();
    let make_token = |kind, nodes: &[&str], thread: &str, request_id: &str| {
        let v1 = h.token(kind, nodes, 5, "fixture_t3_nonce_0000000", false);
        let mut claims = keywarden_token::verify_token(
            &v1,
            &h.issuer_ring,
            &keywarden_token::VerifyOptions::new("test-cluster", h.now()),
        )
        .unwrap()
        .claims;
        claims.version = keywarden_token::T3_SSH_VERSION;
        claims.jti = format!("fixture_t3_nonce_{request_id}");
        claims.request_id = Some(request_id.to_owned());
        claims.thread_id = Some(thread.to_owned());
        claims.key = Some(
            keywarden_signer::parse_ed25519_public_key(&h.user_pub)
                .unwrap()
                .1,
        );
        sign_token(&h.issuer_sk, "issuer-k1", &claims).unwrap()
    };
    let original = make_token(TokenKind::Ssh, &["node-a"], "thr-1", "request-original");
    let mut req = h.base_req(&["node-a"], Some(5), Some(original));
    assert!(
        matches!(signer.sign(&req), Err(SignerError::ClaimMismatch(field)) if field == "request_id")
    );
    req.request_id = Some("request-wrong".into());
    assert!(
        matches!(signer.sign(&req), Err(SignerError::ClaimMismatch(field)) if field == "request_id")
    );
    req.request_id = Some("request-original".into());
    signer.sign(&req).unwrap();
    h.rewrite_grant_as_old_writer(|_| {});

    let legacy = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        5,
        "legacy_extension_nonce_0000",
        false,
    );
    assert!(
        matches!(signer.sign(&h.base_req(&["node-a"], Some(5), Some(legacy.clone()))),
        Err(SignerError::ClaimMismatch(field)) if field == "grant approval version")
    );
    for (node, thread) in [("node-a", "another-thread"), ("node-b", "thr-1")] {
        let token = make_token(TokenKind::SshExtend, &[node], thread, "request-extension");
        let mut extend = h.base_req(&[node], Some(5), Some(token));
        extend.thread = thread.into();
        extend.request_id = Some("request-extension".into());
        assert!(
            matches!(signer.sign(&extend), Err(SignerError::ClaimMismatch(field))
            if field == "stored T3 owner or scope")
        );
    }
    let valid = make_token(
        TokenKind::SshExtend,
        &["node-a"],
        "thr-1",
        "request-extension",
    );
    let mut extend = h.base_req(&["node-a"], Some(5), Some(valid));
    extend.request_id = Some("request-original".into());
    assert!(
        matches!(signer.sign(&extend), Err(SignerError::ClaimMismatch(field)) if field == "request_id")
    );
    extend.request_id = Some("request-extension".into());
    signer.sign(&extend).unwrap();
    assert_eq!(
        h.stored_approval_version(),
        u64::from(keywarden_token::T3_SSH_VERSION)
    );

    h.rewrite_grant_as_old_writer(|_| {});
    let resign = h.base_req(&["node-a"], Some(5), None);
    signer.sign(&resign).unwrap();
    assert_eq!(
        h.stored_approval_version(),
        u64::from(keywarden_token::T3_SSH_VERSION)
    );

    // A pre-v2 signer can also append a legacy update to the shared grant.
    h.rewrite_grant_as_old_writer(|grant| {
        grant["tokens"].as_array_mut().unwrap().push(legacy.into());
    });
    let next = make_token(TokenKind::SshExtend, &["node-a"], "thr-1", "request-next");
    let mut extend = h.base_req(&["node-a"], Some(5), Some(next));
    extend.request_id = Some("request-next".into());
    for update in [&resign, &extend] {
        assert!(
            matches!(signer.sign(update), Err(SignerError::ClaimMismatch(field))
                if field == "grant approval version")
        );
    }
}

#[test]
fn legacy_grant_extends_and_amends_after_duration_cap_drops() {
    let h = TestHarness::new();
    let signer = h.service();
    let original = h.token(
        TokenKind::Ssh,
        &["node-a"],
        60,
        "legacy_original_nonce_001",
        false,
    );
    let initial = signer
        .sign(&h.base_req(&["node-a"], Some(60), Some(original)))
        .unwrap();

    h.rewrite_grant_as_old_writer(|_| {});

    let signer = h.service_with_cap(5);
    let oversized = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        6,
        "legacy_oversized_nonce_01",
        false,
    );
    assert!(matches!(
        signer.sign(&h.base_req(&["node-a"], Some(6), Some(oversized))),
        Err(SignerError::InvalidToken(_))
    ));
    let legacy_extend = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        5,
        "legacy_extend_nonce_0001",
        false,
    );
    let mut t3_claims = keywarden_token::verify_token(
        &legacy_extend,
        &h.issuer_ring,
        &keywarden_token::VerifyOptions::new("test-cluster", h.now()),
    )
    .unwrap()
    .claims;
    t3_claims.version = keywarden_token::T3_SSH_VERSION;
    t3_claims.request_id = Some("request-extension".into());
    t3_claims.thread_id = Some("thr-1".into());
    t3_claims.key = Some(
        keywarden_signer::parse_ed25519_public_key(&h.user_pub)
            .unwrap()
            .1,
    );
    let mut t3_update = h.base_req(
        &["node-a"],
        Some(5),
        Some(sign_token(&h.issuer_sk, "issuer-k1", &t3_claims).unwrap()),
    );
    t3_update.request_id = t3_claims.request_id;
    assert!(
        matches!(signer.sign(&t3_update), Err(SignerError::ClaimMismatch(field))
        if field == "grant approval version")
    );

    let extended = signer
        .sign(&h.base_req(&["node-a"], Some(5), Some(legacy_extend)))
        .unwrap();
    // F-07 Option (a): individual certificate lifetime stays capped at 60m while
    // the overall grant window extends by 5 minutes.
    assert_eq!(extended.valid_before, initial.valid_before);
    assert_eq!(extended.grant_expires_at, Some(initial.valid_before + 300));
    assert_eq!(h.stored_approval_version(), u64::from(SUPPORTED_VERSION));
    h.rewrite_grant_as_old_writer(|_| {});
    let amend = h.token(
        TokenKind::SshAmend,
        &["node-b"],
        0,
        "legacy_amend_nonce_0001",
        false,
    );
    let amended = signer
        .sign(&h.base_req(&["node-a", "node-b"], Some(0), Some(amend)))
        .unwrap();
    assert_eq!(amended.approved_nodes, ["node-a", "node-b"]);
    assert_eq!(amended.valid_before, extended.valid_before);
    assert_eq!(h.stored_approval_version(), u64::from(SUPPORTED_VERSION));
}

#[test]
fn first_sign_extend_amend_resign_and_cert_validation() {
    let h = TestHarness::new();
    let svc = h.service();

    // 1. First sign (60m on node-a)
    let jti1 = "jti_first_sign_00000001";
    let tok1 = h.token(TokenKind::Ssh, &["node-a"], 60, jti1, false);
    let req1 = h.base_req(&["node-a"], Some(60), Some(tok1));
    let resp1 = svc.sign(&req1).expect("first sign succeeds");

    assert_eq!(resp1.principal, pod_principal());
    assert_eq!(resp1.approved_nodes, vec!["node-a"]);
    assert_eq!(resp1.valid_before - resp1.valid_after, 3600);
    assert_eq!(
        resp1.key_id,
        format!(
            "v1,u={},t=thr-1,p=pod-123,s=sess-abc,a={jti1},e={},n=node-a",
            pod_principal(),
            resp1.valid_before
        )
    );

    // Parse certificate with ssh-key and verify fields.
    let parsed = Certificate::from_openssh(&resp1.certificate).expect("parse openssh cert");
    assert_eq!(parsed.cert_type(), CertType::User);
    assert_eq!(parsed.serial(), resp1.serial);
    assert_eq!(parsed.key_id(), resp1.key_id);
    assert_eq!(parsed.valid_principals(), &[pod_principal().as_str()]);
    assert_eq!(parsed.valid_after(), resp1.valid_after);
    assert_eq!(parsed.valid_before(), resp1.valid_before);
    assert_eq!(parsed.extensions().len(), 1);
    assert!(parsed.extensions().contains_key("permit-pty"));
    assert_eq!(
        parsed
            .signature_key()
            .fingerprint(HashAlg::Sha256)
            .to_string(),
        h.ca_fingerprint
    );

    // Also verify with `ssh-keygen -L` when available on PATH.
    if Command::new("ssh-keygen").arg("-V").output().is_ok() {
        let cert_path = h._tmp.path().join("id_ed25519-cert.pub");
        fs::write(&cert_path, format!("{}\n", resp1.certificate)).expect("write cert");
        let out = Command::new("ssh-keygen")
            .args(["-L", "-f"])
            .arg(&cert_path)
            .output()
            .expect("ssh-keygen -L");
        assert!(out.status.success(), "ssh-keygen -L failed: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Type: ssh-ed25519-cert-v01@openssh.com user certificate"));
        assert!(stdout.contains(&resp1.key_id));
        assert!(stdout.contains(&pod_principal()));
        assert!(stdout.contains("permit-pty"));
        assert!(!stdout.contains("permit-agent-forwarding"));
    }

    // 2. F-06: identical jti retry is idempotent (returns the same certificate/serial),
    // while a duplicate jti with mismatched request binding is refused with DuplicateJti.
    let retry_resp = svc.sign(&req1).expect("identical jti retry is idempotent");
    assert_eq!(retry_resp.serial, resp1.serial);
    assert_eq!(retry_resp.certificate, resp1.certificate);
    let mut mismatch_req = req1.clone();
    mismatch_req.thread = "thr-other".to_owned();
    let dup_err = svc
        .sign(&mismatch_req)
        .expect_err("duplicate jti with mismatched binding refused");
    assert!(matches!(dup_err, SignerError::DuplicateJti));

    // 3. Amend sign: add node-b (minutes == 0, keeps window_end)
    let jti_amend = "jti_amend_node_00000002";
    let tok_amend = h.token(TokenKind::SshAmend, &["node-b"], 0, jti_amend, false);
    let req_amend = h.base_req(&["node-b", "node-a"], None, Some(tok_amend));
    let resp_amend = svc.sign(&req_amend).expect("amend succeeds");
    assert_eq!(resp_amend.valid_before, resp1.valid_before);
    assert_eq!(resp_amend.approved_nodes, vec!["node-a", "node-b"]);
    assert!(resp_amend.key_id.ends_with(",n=node-a+node-b"));

    // Amending a node already in the approved set must fail.
    let tok_amend_dup = h.token(
        TokenKind::SshAmend,
        &["node-a"],
        0,
        "jti_amend_dup_00000003",
        false,
    );
    let err = svc
        .sign(&h.base_req(&["node-a"], None, Some(tok_amend_dup)))
        .expect_err("already approved node rejected");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));

    // 4. Extend: must match full approved node set (node-a + node-b).
    let tok_ext_wrong = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        60,
        "jti_ext_wrong_00000004",
        false,
    );
    let err = svc
        .sign(&h.base_req(&["node-a"], Some(60), Some(tok_ext_wrong)))
        .expect_err("extend with partial node set rejected");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));

    // Valid extensions up to 240m cap (60 + 60 + 60 + 60 = 240m).
    for (idx, jti) in [
        "jti_extend_ok_00000005",
        "jti_extend_ok_00000006",
        "jti_extend_ok_00000007",
    ]
    .iter()
    .enumerate()
    {
        let tok_ext = h.token(TokenKind::SshExtend, &["node-a", "node-b"], 60, jti, false);
        let resp = svc
            .sign(&h.base_req(&["node-a", "node-b"], Some(60), Some(tok_ext)))
            .expect("extend within 240m succeeds");
        // F-07 Option (a): per-certificate TTL stays <= 60m while grant_expires_at extends up to 240m.
        assert_eq!(resp.valid_before, resp1.valid_after + 3600);
        assert_eq!(
            resp.grant_expires_at,
            Some(resp1.valid_after + ((idx as u64 + 2) * 3600))
        );
    }

    // Extending beyond 240m from first grant must be rejected.
    let tok_over = h.token(
        TokenKind::SshExtend,
        &["node-a", "node-b"],
        60,
        "jti_extend_cap_0000008",
        false,
    );
    let err = svc
        .sign(&h.base_req(&["node-a", "node-b"], Some(60), Some(tok_over)))
        .expect_err("240m cap enforced");
    assert!(matches!(err, SignerError::WindowCapExceeded));

    // 5. Re-sign after 15 minutes (stored tokens expired > 10m ago, but grant window still open).
    h.advance(Duration::minutes(15));
    let resign_req = h.base_req(&["node-b"], None, None);
    let resign_resp = svc
        .sign(&resign_req)
        .expect("re-sign succeeds after token expiry");
    assert_eq!(resign_resp.valid_before, resp1.valid_after + 15 * 60 + 3600);
    assert_eq!(
        resign_resp.grant_expires_at,
        Some(resp1.valid_after + 4 * 3600)
    );
    assert_ne!(resign_resp.serial, resp1.serial);

    // Wrong key fingerprint on re-sign must fail.
    let mut bad_key_req = h.base_req(&["node-b"], None, None);
    bad_key_req.public_key = h.user_pub_other.clone();
    let err = svc
        .sign(&bad_key_req)
        .expect_err("wrong key fingerprint rejected");
    assert!(matches!(err, SignerError::KeyFingerprintMismatch));

    // Unapproved node on re-sign must fail.
    let err = svc
        .sign(&h.base_req(&["node-c"], None, None))
        .expect_err("unapproved node rejected on re-sign");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));
}

#[test]
fn attestation_rejects_expired_forged_wrong_ca_and_failed_checks() {
    let h = TestHarness::new();
    let now = h.now();
    let (_, sk_a) = &h.node_keys_sk[0];

    // Expired (> 120s old).
    let expired = h.attest("node-a", now - Duration::seconds(121));
    assert!(verify_attestation(
        &expired,
        &h.node_ring,
        &h.ca_fingerprint,
        now,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .is_err());

    // Forged signature (signed with node-b's key claiming node-a).
    let (_, sk_b) = &h.node_keys_sk[1];
    let forged = sign_attestation(
        sk_b,
        &NodeAttestation {
            node: "node-a".into(),
            ca_fingerprint: h.ca_fingerprint.clone(),
            timestamp: format_utc_rfc3339(now).expect("ts"),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
        },
    )
    .expect("sign forged");
    assert!(verify_attestation(
        &forged,
        &h.node_ring,
        &h.ca_fingerprint,
        now,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .is_err());

    // Wrong CA fingerprint.
    let wrong_ca = sign_attestation(
        sk_a,
        &NodeAttestation {
            node: "node-a".into(),
            ca_fingerprint: "SHA256:wrongca".into(),
            timestamp: format_utc_rfc3339(now).expect("ts"),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
        },
    )
    .expect("sign wrong ca");
    let svc = h.service();
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        30,
        "jti_att_wrong_ca_00001",
        false,
    );
    let mut req = h.base_req(&["node-a"], Some(30), Some(tok));
    req.attestations = vec![wrong_ca];
    assert!(matches!(
        svc.sign(&req),
        Err(SignerError::Attestation { .. })
    ));

    // Failed readiness boolean check.
    let bad_check = sign_attestation(
        sk_a,
        &NodeAttestation {
            node: "node-a".into(),
            ca_fingerprint: h.ca_fingerprint.clone(),
            timestamp: format_utc_rfc3339(now).expect("ts"),
            sshd_config_ok: true,
            revoked_keys_readable: false,
            loopback_test_ok: true,
        },
    )
    .expect("sign bad check");
    req.attestations = vec![bad_check];
    assert!(matches!(
        svc.sign(&req),
        Err(SignerError::Attestation { .. })
    ));
}

#[test]
fn rollout_state_persistence_and_concurrent_flock_race() {
    let h = TestHarness::new();

    // Sign with instance 1, drop it, then re-sign with instance 2 after token expires.
    let jti = "jti_rollout_persist_01";
    let tok = h.token(TokenKind::Ssh, &["node-a"], 60, jti, false);
    {
        let svc1 = h.service();
        svc1.sign(&h.base_req(&["node-a"], Some(60), Some(tok.clone())))
            .expect("instance 1 sign");
    }
    h.advance(Duration::minutes(15));
    let svc2 = h.service();
    svc2.sign(&h.base_req(&["node-a"], None, None))
        .expect("instance 2 re-sign across restart");

    // Concurrent flock single-use race across two service instances sharing state_dir.
    let race_jti = "jti_concurrent_race_01";
    let race_tok = h.token(TokenKind::Ssh, &["node-b"], 30, race_jti, false);
    let mut race_req = h.base_req(&["node-b"], Some(30), Some(race_tok));
    race_req.session = "sess-race".into();
    // Recreate token with matching session.
    let race_tok = {
        let now = h.now();
        sign_token(
            &h.issuer_sk,
            "issuer-k1",
            &TokenClaims {
                request_id: None,
                iss: "approval-service".into(),
                aud: "keywarden:test-cluster".into(),
                kind: TokenKind::Ssh,
                pod: "pod-123".into(),
                session: "sess-race".into(),
                nodes: Some(vec!["node-b".into()]),
                minutes: 30,
                jti: race_jti.into(),
                iat: format_utc_rfc3339(now).expect("iat"),
                exp: format_utc_rfc3339(now + Duration::minutes(10)).expect("exp"),
                approver: "owner-1".into(),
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
            },
        )
        .expect("race token")
    };
    race_req.token = Some(race_tok);

    let threads = 12;
    let barrier = Arc::new(Barrier::new(threads));
    let svc_a = Arc::new(h.service());
    let svc_b = Arc::new(h.service());
    let mut handles = Vec::with_capacity(threads);
    for i in 0..threads {
        let b = Arc::clone(&barrier);
        let svc = if i % 2 == 0 {
            Arc::clone(&svc_a)
        } else {
            Arc::clone(&svc_b)
        };
        let req = race_req.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            svc.sign(&req)
        }));
    }

    let mut serials = std::collections::BTreeSet::new();
    let mut certs = std::collections::BTreeSet::new();
    for handle in handles {
        match handle.join().expect("thread join") {
            Ok(resp) => {
                serials.insert(resp.serial);
                certs.insert(resp.certificate);
            }
            Err(other) => panic!("unexpected error in flock race: {other:?}"),
        }
    }
    assert_eq!(
        serials.len(),
        1,
        "concurrent identical jti retries must return the single signed certificate"
    );
    assert_eq!(certs.len(), 1);
}

fn rpc_call(sock: &Path, req: &RpcRequest) -> RpcResponse {
    let mut stream = UnixStream::connect(sock).expect("connect unix socket");
    let mut bytes = serde_json::to_vec(req).expect("serialize rpc");
    bytes.push(b'\n');
    stream.write_all(&bytes).expect("write rpc");
    stream.flush().expect("flush rpc");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read rpc");
    serde_json::from_str(&line).expect("parse rpc response")
}

#[test]
fn unix_socket_rpc_peercred_permissions_and_metrics() {
    let h = TestHarness::new();
    let sock_dir = h._tmp.path().join("run");
    fs::create_dir(&sock_dir).expect("mkdir sock_dir");

    // Strict mode must refuse wrong socket directory permissions (0755 instead of 0750).
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    let sock_path = sock_dir.join("signer.sock");
    let svc = Arc::new(h.service());
    let bad_bind = SignerServer::bind(
        ServerConfig {
            socket_path: sock_path.clone(),
            allowed_broker_uid: getuid().as_raw(),
            strict_perms: true,
            enable_seccomp: false,
        },
        Arc::clone(&svc),
    );
    assert!(matches!(bad_bind, Err(SignerError::Permission(_))));

    // Fix socket directory to 0750 and bind with matching UID.
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o750)).expect("chmod 0750");
    let server = Arc::new(
        SignerServer::bind(
            ServerConfig {
                socket_path: sock_path.clone(),
                allowed_broker_uid: getuid().as_raw(),
                strict_perms: true,
                enable_seccomp: false,
            },
            Arc::clone(&svc),
        )
        .expect("bind 0750 succeeds"),
    );
    let shutdown = server.shutdown_handle();
    let srv_thread = {
        let srv = Arc::clone(&server);
        thread::spawn(move || srv.serve())
    };

    // healthz
    match rpc_call(&sock_path, &RpcRequest::Healthz) {
        RpcResponse::Healthz { ok, healthz } => {
            assert!(ok);
            assert_eq!(healthz.status, "ok");
            assert_eq!(healthz.ca_fingerprint, h.ca_fingerprint);
        }
        other => panic!("unexpected healthz: {other:?}"),
    }

    // sign with break-glass issuer token
    let bg_tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        30,
        "jti_break_glass_000001",
        true,
    );
    let sign_req = h.base_req(&["node-a"], Some(30), Some(bg_tok));
    match rpc_call(&sock_path, &RpcRequest::Sign(Box::new(sign_req))) {
        RpcResponse::Sign { ok, sign } => {
            assert!(ok);
            assert!(sign
                .certificate
                .starts_with("ssh-ed25519-cert-v01@openssh.com "));
        }
        other => panic!("unexpected sign response: {other:?}"),
    }

    // metrics RPC returns Prometheus text with break-glass counter & latency histogram
    match rpc_call(&sock_path, &RpcRequest::Metrics) {
        RpcResponse::Metrics { ok, metrics } => {
            assert!(ok);
            assert!(
                metrics.contains("keywarden_signer_request_duration_seconds_bucket{op=\"sign\"")
            );
            assert!(
                metrics.contains("keywarden_signer_requests_total{op=\"sign\",result=\"ok\"} 1")
            );
            assert!(metrics.contains(
                "keywarden_approval_tokens_total{issuer=\"break-glass\",result=\"valid\"} 1"
            ));
            assert!(metrics.contains("keywarden_signer_certs_signed_total 1"));
        }
        other => panic!("unexpected metrics: {other:?}"),
    }

    shutdown.store(true, std::sync::atomic::Ordering::Release);
    srv_thread.join().expect("join").expect("serve ok");

    // Now test SO_PEERCRED refusal when allowed_broker_uid does not match caller UID.
    let sock_denied = sock_dir.join("signer-denied.sock");
    let denied_uid = getuid().as_raw().wrapping_add(1);
    let srv_denied = Arc::new(
        SignerServer::bind(
            ServerConfig {
                socket_path: sock_denied.clone(),
                allowed_broker_uid: denied_uid,
                strict_perms: true,
                enable_seccomp: false,
            },
            Arc::clone(&svc),
        )
        .expect("bind denied server"),
    );
    let shutdown2 = srv_denied.shutdown_handle();
    let srv_thread2 = {
        let srv = Arc::clone(&srv_denied);
        thread::spawn(move || srv.serve())
    };

    match rpc_call(&sock_denied, &RpcRequest::Healthz) {
        RpcResponse::Error { ok, code, .. } => {
            assert!(!ok);
            assert_eq!(code, "unauthorized_peer");
        }
        other => panic!("expected unauthorized_peer, got {other:?}"),
    }

    shutdown2.store(true, std::sync::atomic::Ordering::Release);
    srv_thread2.join().expect("join2").expect("serve2 ok");
}

#[test]
fn security_hardening_regression_checks() {
    use std::os::unix::fs::symlink;

    let h = TestHarness::new();
    let svc = h.service();

    // 1. Initial grant so we can test amend and resign edge cases.
    let tok1 = h.token(
        TokenKind::Ssh,
        &["node-a"],
        60,
        "jti_sec_init_00000000001",
        false,
    );
    let resp1 = svc
        .sign(&h.base_req(&["node-a"], Some(60), Some(tok1)))
        .expect("initial sign");

    // 2. ssh-amend rejects non-zero minutes (e.g. Some(5)).
    let tok_amend = h.token(
        TokenKind::SshAmend,
        &["node-b"],
        0,
        "jti_sec_amend_0000000002",
        false,
    );
    let err = svc
        .sign(&h.base_req(&["node-a", "node-b"], Some(5), Some(tok_amend)))
        .expect_err("ssh-amend must reject non-zero minutes");
    assert!(matches!(err, SignerError::ClaimMismatch(_)));

    // 3. resign with minutes: Some(u32::MAX) clamps safely to window_end without panicking.
    let resign_max = svc
        .sign(&h.base_req(&["node-a"], Some(u32::MAX), None))
        .expect("resign with u32::MAX must clamp cleanly");
    assert_eq!(resign_max.valid_before, resp1.valid_before);

    // 4. Symlinked state_dir is rejected.
    let real_state = h._tmp.path().join("real-state");
    fs::create_dir(&real_state).expect("mkdir real_state");
    fs::set_permissions(&real_state, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let link_state = h._tmp.path().join("link-state");
    symlink(&real_state, &link_state).expect("symlink state");
    let cfg_sym = SignerConfig::new(
        "test-cluster",
        &link_state,
        h.issuer_ring.clone(),
        h.node_ring.clone(),
    );
    let ca = CaSigner::from_openssh(&h.ca_pem).expect("ca");
    assert!(matches!(
        SignerService::new(cfg_sym, ca),
        Err(SignerError::Permission(_))
    ));

    // 5. Symlinked socket directory is rejected.
    let real_sock_dir = h._tmp.path().join("real-run");
    fs::create_dir(&real_sock_dir).expect("mkdir real_sock_dir");
    fs::set_permissions(&real_sock_dir, fs::Permissions::from_mode(0o750)).expect("chmod 0750");
    let link_sock_dir = h._tmp.path().join("link-run");
    symlink(&real_sock_dir, &link_sock_dir).expect("symlink sock dir");
    let svc_arc = Arc::new(h.service());
    let bind_sym_dir = SignerServer::bind(
        ServerConfig {
            socket_path: link_sock_dir.join("signer.sock"),
            allowed_broker_uid: getuid().as_raw(),
            strict_perms: true,
            enable_seccomp: false,
        },
        Arc::clone(&svc_arc),
    );
    assert!(matches!(bind_sym_dir, Err(SignerError::Permission(_))));

    // 6. Regular file or symlink at socket_path is refused and never unlinked.
    let regular_file = real_sock_dir.join("not-a-socket.sock");
    fs::write(&regular_file, b"keep-me").expect("write regular file");
    let bind_regular = SignerServer::bind(
        ServerConfig {
            socket_path: regular_file.clone(),
            allowed_broker_uid: getuid().as_raw(),
            strict_perms: true,
            enable_seccomp: false,
        },
        Arc::clone(&svc_arc),
    );
    assert!(matches!(bind_regular, Err(SignerError::Permission(_))));
    assert!(
        regular_file.exists(),
        "regular file at socket_path must not be unlinked"
    );

    let sym_sock = real_sock_dir.join("sym.sock");
    symlink(&regular_file, &sym_sock).expect("symlink at socket_path");
    let bind_sym_sock = SignerServer::bind(
        ServerConfig {
            socket_path: sym_sock.clone(),
            allowed_broker_uid: getuid().as_raw(),
            strict_perms: true,
            enable_seccomp: false,
        },
        Arc::clone(&svc_arc),
    );
    assert!(matches!(bind_sym_sock, Err(SignerError::Permission(_))));
    assert!(
        fs::symlink_metadata(&sym_sock).is_ok(),
        "symlink at socket_path must not be unlinked"
    );

    // 7. Encrypted CA private key is rejected at startup.
    let enc_path = h._tmp.path().join("ca_encrypted");
    let gen = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "test-passphrase", "-q", "-f"])
        .arg(&enc_path)
        .output()
        .expect("ssh-keygen encrypted key");
    assert!(gen.status.success(), "ssh-keygen failed: {gen:?}");
    fs::set_permissions(&enc_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    assert!(matches!(
        CaSigner::from_file(&enc_path, true),
        Err(SignerError::Config(_))
    ));

    // 8. Symlinked state.lock is rejected via O_NOFOLLOW.
    let lock_dir = h._tmp.path().join("lock-sym-state");
    fs::create_dir(&lock_dir).expect("mkdir lock_dir");
    fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let lock_target = h._tmp.path().join("lock-target");
    fs::write(&lock_target, b"").expect("write lock target");
    symlink(&lock_target, lock_dir.join("state.lock")).expect("symlink state.lock");
    let cfg_lock = SignerConfig::new(
        "test-cluster",
        &lock_dir,
        h.issuer_ring.clone(),
        h.node_ring.clone(),
    );
    let ca2 = CaSigner::from_openssh(&h.ca_pem).expect("ca2");
    assert!(matches!(
        SignerService::new(cfg_lock, ca2),
        Err(SignerError::StateIo(_))
    ));

    // 9. CA key file with 0644 is rejected in strict mode, 0400 (including via K8s-style symlink) succeeds.
    let key_file = h._tmp.path().join("ca_ed25519");
    fs::write(&key_file, &h.ca_pem).expect("write ca key");
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(matches!(
        CaSigner::from_file(&key_file, true),
        Err(SignerError::Permission(_))
    ));
    assert!(CaSigner::from_file(&key_file, false).is_ok());

    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
    assert!(CaSigner::from_file(&key_file, true).is_ok());
    let k8s_link = h._tmp.path().join("ca_ed25519_k8s_link");
    symlink(&key_file, &k8s_link).expect("symlink ca key");
    assert!(CaSigner::from_file(&k8s_link, true).is_ok());
}

fn pod_principal() -> String {
    keywarden_token::derive_principal("pod-123")
}

#[test]
fn sign_and_resign_reject_another_pods_principal_or_user() {
    let h = TestHarness::new();
    let svc = h.service();
    let other = keywarden_token::derive_principal("pod-other");

    // Initial sign with a valid token but the principal of another pod.
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        60,
        "jti_principal_bind_000001",
        false,
    );
    let mut bad = h.base_req(&["node-a"], Some(60), Some(tok.clone()));
    bad.principal = other.clone();
    bad.user = other.clone();
    assert!(matches!(
        svc.sign(&bad).expect_err("foreign principal"),
        SignerError::InvalidRequest(_)
    ));
    // Only the user differs.
    let mut bad_user = h.base_req(&["node-a"], Some(60), Some(tok.clone()));
    bad_user.user = "alice".into();
    assert!(matches!(
        svc.sign(&bad_user).expect_err("free-form user"),
        SignerError::InvalidRequest(_)
    ));
    // Only the principal differs.
    let mut bad_principal = h.base_req(&["node-a"], Some(60), Some(tok.clone()));
    bad_principal.principal = other.clone();
    assert!(matches!(
        svc.sign(&bad_principal)
            .expect_err("foreign principal only"),
        SignerError::InvalidRequest(_)
    ));

    // The honest request still works (the token was never spent) and enables re-sign.
    svc.sign(&h.base_req(&["node-a"], Some(60), Some(tok)))
        .expect("own principal succeeds");
    let mut resign = h.base_req(&["node-a"], None, None);
    resign.principal = other.clone();
    resign.user = other;
    assert!(matches!(
        svc.sign(&resign).expect_err("foreign principal on re-sign"),
        SignerError::InvalidRequest(_)
    ));
    svc.sign(&h.base_req(&["node-a"], None, None))
        .expect("own principal re-sign succeeds");
}

#[test]
fn delegated_sign_enforces_thread_lineage_and_pod_key_binding() {
    let h = TestHarness::new();
    let svc = h.service();
    let now = h.now();

    // 1. GrantScope::Thread allows replacement pods (new pod UID + ephemeral key) on the
    //    same verified thread (pod eviction / agent-run resume), while rejecting other threads.
    let tok_thread = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-thread",
        &["node-a"],
        30,
        "jti_scope_thread_000001",
        Some(GrantScope::Thread),
        Some("thr-owner"),
        None,
    );
    let mut init_thread = h.base_req(&["node-a"], Some(30), Some(tok_thread));
    init_thread.session = "sess-thread".into();
    svc.sign(&init_thread).expect("initial thread-scoped sign");

    let child_principal = keywarden_token::derive_principal("pod-child");
    let mut diff_pod = SignRequest {
        request_id: None,
        pod: "pod-child".into(),
        session: "sess-child".into(),
        user: child_principal.clone(),
        thread: "thr-owner".into(),
        principal: child_principal.clone(),
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(10),
        token: None,
        attestations: vec![h.attest("node-a", now)],
        delegated_from_pod: Some("pod-123".into()),
        delegated_from_session: Some("sess-thread".into()),
        delegated_thread_id: Some("thr-owner".into()),
        delegated_ancestor_thread_ids: None,
        delegated_approval_tokens: None,
        parent_first_grant_at: None,
        parent_expires_at: None,
        expected_jti: None,
    };
    let resumed_resp = svc
        .sign(&diff_pod)
        .expect("Thread scope allows replacement pod with new key on the same verified thread");
    assert_eq!(resumed_resp.principal, child_principal);

    // Different thread (even with an ancestor link) must still fail with ClaimMismatch.
    let mut diff_thread = diff_pod.clone();
    diff_thread.delegated_thread_id = Some("thr-other".into());
    diff_thread.delegated_ancestor_thread_ids = Some(vec!["thr-owner".into()]);
    assert!(matches!(
        svc.sign(&diff_thread)
            .expect_err("Thread scope must reject different thread"),
        SignerError::ClaimMismatch(_)
    ));

    // Same pod, key, and thread also succeeds.
    let mut same_pod = diff_pod.clone();
    same_pod.pod = "pod-123".into();
    same_pod.user = pod_principal();
    same_pod.principal = pod_principal();
    same_pod.public_key = h.user_pub.clone();
    svc.sign(&same_pod)
        .expect("Thread scope allows same pod, key, and thread");

    // 2. GrantScope::ThreadAndChildren must reject unrelated threads and invalid thread IDs.
    let tok_children = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-children",
        &["node-a"],
        30,
        "jti_scope_children_0001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    let mut init_children = h.base_req(&["node-a"], Some(30), Some(tok_children));
    init_children.session = "sess-children".into();
    svc.sign(&init_children)
        .expect("initial thread_and_children sign");

    // Unrelated thread without owner in ancestors is rejected.
    diff_pod.delegated_from_session = Some("sess-children".into());
    diff_pod.public_key = h.user_pub_other.clone();
    diff_pod.delegated_thread_id = Some("thr-unrelated".into());
    diff_pod.delegated_ancestor_thread_ids = Some(vec!["thr-someone-else".into()]);
    assert!(matches!(
        svc.sign(&diff_pod)
            .expect_err("ThreadAndChildren must reject unrelated thread"),
        SignerError::ClaimMismatch(_)
    ));

    // Missing ancestors for non-owner thread is rejected.
    diff_pod.delegated_ancestor_thread_ids = None;
    assert!(matches!(
        svc.sign(&diff_pod)
            .expect_err("ThreadAndChildren must reject missing ancestors"),
        SignerError::ClaimMismatch(_)
    ));

    // Invalid thread ID or invalid ancestor entry is rejected as InvalidRequest.
    let mut bad_tid = diff_pod.clone();
    bad_tid.delegated_thread_id = Some("bad thread id".into());
    assert!(matches!(
        svc.sign(&bad_tid)
            .expect_err("invalid delegated_thread_id must fail"),
        SignerError::InvalidRequest(_)
    ));
    let mut bad_anc = diff_pod.clone();
    bad_anc.delegated_thread_id = Some("thr-child".into());
    bad_anc.delegated_ancestor_thread_ids = Some(vec!["thr-parent".into(), "bad ancestor".into()]);
    assert!(matches!(
        svc.sign(&bad_anc)
            .expect_err("invalid delegated_ancestor_thread_ids entry must fail"),
        SignerError::InvalidRequest(_)
    ));

    // Verified descendant carrying owner in ancestors succeeds with its own pod and key.
    diff_pod.delegated_thread_id = Some("thr-grandchild".into());
    diff_pod.delegated_ancestor_thread_ids = Some(vec!["thr-child".into(), "thr-parent".into()]);
    let child_resp = svc
        .sign(&diff_pod)
        .expect("ThreadAndChildren allows descendant thread");
    assert_eq!(child_resp.principal, child_principal);

    // 3. GrantScope::ThreadToThread must reject unlisted threads and allow listed targets.
    let tok_t2t = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-t2t",
        &["node-a"],
        30,
        "jti_scope_t2t_000000001",
        Some(GrantScope::ThreadToThread),
        Some("thr-owner"),
        Some(vec!["thr-target-1"]),
    );
    let mut init_t2t = h.base_req(&["node-a"], Some(30), Some(tok_t2t));
    init_t2t.session = "sess-t2t".into();
    svc.sign(&init_t2t).expect("initial thread_to_thread sign");

    diff_pod.delegated_from_session = Some("sess-t2t".into());
    diff_pod.delegated_thread_id = Some("thr-not-listed".into());
    diff_pod.delegated_ancestor_thread_ids = Some(vec!["thr-owner".into()]);
    assert!(matches!(
        svc.sign(&diff_pod)
            .expect_err("ThreadToThread must reject unlisted thread"),
        SignerError::ClaimMismatch(_)
    ));

    diff_pod.delegated_thread_id = Some("thr-target-1".into());
    svc.sign(&diff_pod)
        .expect("ThreadToThread allows listed target thread");
}

#[test]
fn cross_node_delegated_sign_verifies_signed_tokens_offline_without_local_state() {
    let h = TestHarness::new();
    let signer_node_a = h.service();

    // Node B has a completely separate state directory (empty state.json) sharing the same
    // trusted issuer keys, node keys, and CA key.
    let state_b = h._tmp.path().join("state-node-b");
    fs::create_dir(&state_b).expect("mkdir state-b");
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).expect("chmod state-b");
    let cfg_b = SignerConfig::new(
        "test-cluster",
        &state_b,
        h.issuer_ring.clone(),
        h.node_ring.clone(),
    );
    let ca_b = CaSigner::from_openssh(&h.ca_pem).expect("ca b");
    let clk_b = Arc::clone(&h.clock);
    let signer_node_b =
        SignerService::with_clock(cfg_b, ca_b, Arc::new(move || *clk_b.lock().expect("clock")))
            .expect("signer b");

    let start = h.now();
    let tok_init = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-cross",
        &["node-a"],
        30,
        "jti_cross_node_init_001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    let mut init_req = h.base_req(&["node-a"], Some(30), Some(tok_init.clone()));
    init_req.session = "sess-cross".into();
    let init_resp = signer_node_a
        .sign(&init_req)
        .expect("parent signs on node A");

    // Parent amends on Node A to add node-b.
    let tok_amend = h.scoped_token(
        TokenKind::SshAmend,
        "pod-123",
        "sess-cross",
        &["node-b"],
        0,
        "jti_cross_node_amend_01",
        None,
        None,
        None,
    );
    let mut amend_req = h.base_req(&["node-a", "node-b"], None, Some(tok_amend.clone()));
    amend_req.session = "sess-cross".into();
    signer_node_a
        .sign(&amend_req)
        .expect("parent amends on node A");

    // Advance 15 minutes (past the 10-minute approval token exp, still inside the 30-min grant).
    h.advance(Duration::minutes(15));
    let now = h.now();
    let child_principal = keywarden_token::derive_principal("pod-child-b");
    let parent_first = format_utc_rfc3339(start).expect("first");
    let parent_exp = format_utc_rfc3339(
        OffsetDateTime::from_unix_timestamp(init_resp.valid_before as i64).expect("exp"),
    )
    .expect("exp str");

    let mut req_b = SignRequest {
        request_id: None,
        pod: "pod-child-b".into(),
        session: "sess-child-b".into(),
        user: child_principal.clone(),
        thread: "thr-child-b".into(),
        principal: child_principal.clone(),
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-b".into()],
        minutes: Some(10),
        token: None,
        attestations: vec![h.attest("node-b", now)],
        delegated_from_pod: Some("pod-123".into()),
        delegated_from_session: Some("sess-cross".into()),
        delegated_thread_id: Some("thr-child-b".into()),
        delegated_ancestor_thread_ids: Some(vec!["thr-parent".into()]),
        delegated_approval_tokens: Some(vec![tok_init.clone(), tok_amend.clone()]),
        parent_first_grant_at: Some(parent_first.clone()),
        parent_expires_at: Some(parent_exp.clone()),
        expected_jti: None,
    };

    // Unrelated thread on Node B must fail.
    let mut bad_lineage = req_b.clone();
    bad_lineage.delegated_ancestor_thread_ids = Some(vec!["thr-stranger".into()]);
    assert!(matches!(
        signer_node_b
            .sign(&bad_lineage)
            .expect_err("unrelated lineage rejected on node B"),
        SignerError::ClaimMismatch(_)
    ));

    // Inflated parent_expires_at beyond signed token minutes must fail.
    let mut bad_exp = req_b.clone();
    bad_exp.parent_expires_at =
        Some(format_utc_rfc3339(start + Duration::minutes(60)).expect("bad exp"));
    assert!(matches!(
        signer_node_b
            .sign(&bad_exp)
            .expect_err("inflated expires_at rejected on node B"),
        SignerError::WindowCapExceeded
    ));

    // Valid child request on Node B succeeds and issues a cert for node-b.
    let resp_b = signer_node_b
        .sign(&req_b)
        .expect("cross-node delegated sign succeeds on node B");
    assert_eq!(resp_b.principal, child_principal);
    assert_eq!(resp_b.approved_nodes, vec!["node-a", "node-b"]);

    // After the parent grant window expires, Node B refuses.
    h.advance(Duration::minutes(20));
    req_b.attestations = vec![h.attest("node-b", h.now())];
    assert!(matches!(
        signer_node_b
            .sign(&req_b)
            .expect_err("expired cross-node parent rejected"),
        SignerError::GrantExpired
    ));
}

#[test]
fn cross_node_delegated_sign_rejects_stale_followup_tokens_and_key_mismatch() {
    let h = TestHarness::new();

    // Node B has an empty state directory and relies on offline token-chain verification.
    let state_b = h._tmp.path().join("state-node-b-stale");
    fs::create_dir(&state_b).expect("mkdir state-b-stale");
    fs::set_permissions(&state_b, fs::Permissions::from_mode(0o700)).expect("chmod state-b-stale");
    let cfg_b = SignerConfig::new(
        "test-cluster",
        &state_b,
        h.issuer_ring.clone(),
        h.node_ring.clone(),
    );
    let ca_b = CaSigner::from_openssh(&h.ca_pem).expect("ca b");
    let clk_b = Arc::clone(&h.clock);
    let signer_node_b =
        SignerService::with_clock(cfg_b, ca_b, Arc::new(move || *clk_b.lock().expect("clock")))
            .expect("signer b");

    // 1. Mint stale SshExtend and SshAmend tokens from an older expired grant with the same
    //    (pod, session) pair.
    let stale_extend = h.scoped_token(
        TokenKind::SshExtend,
        "pod-123",
        "sess-reuse",
        &["node-a"],
        30,
        "jti_stale_extend_000001",
        None,
        None,
        None,
    );
    let stale_amend = h.scoped_token(
        TokenKind::SshAmend,
        "pod-123",
        "sess-reuse",
        &["node-b"],
        0,
        "jti_stale_amend_0000001",
        None,
        None,
        None,
    );

    // Advance well past the stale tokens' expiry before the new grant starts.
    h.advance(Duration::hours(2));
    let start = h.now();
    let tok_init = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-reuse",
        &["node-a"],
        30,
        "jti_fresh_init_00000001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );

    h.advance(Duration::minutes(5));
    let now = h.now();
    let child_principal = keywarden_token::derive_principal("pod-child-b");
    let parent_first = format_utc_rfc3339(start).expect("first");
    let parent_exp_30 = format_utc_rfc3339(start + Duration::minutes(30)).expect("exp 30");
    let parent_exp_60 = format_utc_rfc3339(start + Duration::minutes(60)).expect("exp 60");

    // Stale SshExtend from older grant must be rejected.
    let req_stale_extend = SignRequest {
        request_id: None,
        pod: "pod-child-b".into(),
        session: "sess-child-b".into(),
        user: child_principal.clone(),
        thread: "thr-child-b".into(),
        principal: child_principal.clone(),
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(10),
        token: None,
        attestations: vec![h.attest("node-a", now)],
        delegated_from_pod: Some("pod-123".into()),
        delegated_from_session: Some("sess-reuse".into()),
        delegated_thread_id: Some("thr-child-b".into()),
        delegated_ancestor_thread_ids: Some(vec!["thr-parent".into()]),
        delegated_approval_tokens: Some(vec![tok_init.clone(), stale_extend]),
        parent_first_grant_at: Some(parent_first.clone()),
        parent_expires_at: Some(parent_exp_60),
        expected_jti: None,
    };
    assert!(matches!(
        signer_node_b
            .sign(&req_stale_extend)
            .expect_err("stale SshExtend from older grant must fail"),
        SignerError::ClaimMismatch(_)
    ));

    // Stale SshAmend from older grant must be rejected.
    let req_stale_amend = SignRequest {
        nodes: vec!["node-b".into()],
        attestations: vec![h.attest("node-b", now)],
        delegated_approval_tokens: Some(vec![tok_init.clone(), stale_amend]),
        parent_expires_at: Some(parent_exp_30.clone()),
        ..req_stale_extend.clone()
    };
    assert!(matches!(
        signer_node_b
            .sign(&req_stale_amend)
            .expect_err("stale SshAmend from older grant must fail"),
        SignerError::ClaimMismatch(_)
    ));

    // 2. Mismatched key fingerprints across delegated_approval_tokens must be rejected.
    let fp_a = ssh_key::PublicKey::from_openssh(&h.user_pub)
        .expect("parse user_pub")
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let fp_b = ssh_key::PublicKey::from_openssh(&h.user_pub_other)
        .expect("parse user_pub_other")
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let sign_with_key = |kind: TokenKind,
                         nodes: &[&str],
                         minutes: u32,
                         jti: &str,
                         key: Option<String>,
                         grant_scope: Option<GrantScope>,
                         thread_id: Option<&str>| {
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".into(),
            aud: "keywarden:test-cluster".into(),
            kind,
            pod: "pod-123".into(),
            session: "sess-reuse".into(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: jti.into(),
            iat: format_utc_rfc3339(start).expect("iat"),
            exp: format_utc_rfc3339(start + Duration::minutes(10)).expect("exp"),
            approver: "owner-1".into(),
            version: SUPPORTED_VERSION,
            key,
            tenant: None,
            secret: None,
            account: None,
            scope: None,
            aws_account_id: None,
            aws_role: None,
            aws_region: None,
            grant_scope,
            thread_id: thread_id.map(str::to_owned),
            target_threads: None,
        };
        sign_token(&h.issuer_sk, "issuer-k1", &claims).expect("sign keyed token")
    };

    let tok_init_fp_a = sign_with_key(
        TokenKind::Ssh,
        &["node-a"],
        30,
        "jti_key_init_fp_a_00001",
        Some(fp_a.clone()),
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
    );
    let tok_amend_fp_b = sign_with_key(
        TokenKind::SshAmend,
        &["node-b"],
        0,
        "jti_key_amend_fp_b_0001",
        Some(fp_b.clone()),
        None,
        None,
    );

    let req_mismatch_init_amend = SignRequest {
        nodes: vec!["node-b".into()],
        attestations: vec![h.attest("node-b", now)],
        delegated_approval_tokens: Some(vec![tok_init_fp_a, tok_amend_fp_b]),
        parent_expires_at: Some(parent_exp_30.clone()),
        ..req_stale_extend.clone()
    };
    assert!(matches!(
        signer_node_b
            .sign(&req_mismatch_init_amend)
            .expect_err("mismatched key fingerprint between initial and amend token must fail"),
        SignerError::KeyFingerprintMismatch
    ));

    // Also reject when initial token has key: None and two follow-up tokens disagree on key.
    let tok_amend_fp_a = sign_with_key(
        TokenKind::SshAmend,
        &["node-b"],
        0,
        "jti_key_amend_fp_a_0002",
        Some(fp_a),
        None,
        None,
    );
    let tok_amend_fp_b_2 = sign_with_key(
        TokenKind::SshAmend,
        &["node-c"],
        0,
        "jti_key_amend_fp_b_0003",
        Some(fp_b),
        None,
        None,
    );
    let req_mismatch_followups = SignRequest {
        nodes: vec!["node-c".into()],
        attestations: vec![h.attest("node-c", now)],
        delegated_approval_tokens: Some(vec![tok_init, tok_amend_fp_a, tok_amend_fp_b_2]),
        parent_expires_at: Some(parent_exp_30),
        ..req_stale_extend
    };
    assert!(matches!(
        signer_node_b
            .sign(&req_mismatch_followups)
            .expect_err("mismatched key fingerprint across follow-up tokens must fail"),
        SignerError::KeyFingerprintMismatch
    ));
}

#[test]
fn signer_prunes_expired_grants_and_nonces_without_permitting_replay() {
    let h = TestHarness::new();
    let svc = h.service();

    // 1. Spend a 5-minute grant token at t0.
    let old_jti = "jti_prune_old_00000001";
    let old_tok = h.token(TokenKind::Ssh, &["node-a"], 5, old_jti, false);
    svc.sign(&h.base_req(&["node-a"], Some(5), Some(old_tok.clone())))
        .expect("initial sign");

    // 2. Advance to t0 + 10m + 30s (exact last second old_tok is verifiable under default 30s skew).
    // Even if another grant is signed now, old_jti MUST NOT be pruned yet.
    h.advance(Duration::seconds(
        keywarden_token::TOKEN_LIFETIME_SECONDS + keywarden_token::DEFAULT_CLOCK_SKEW_SECONDS,
    ));
    let mid_jti = "jti_prune_mid_00000002";
    let mid_tok = h.token(TokenKind::Ssh, &["node-b"], 30, mid_jti, false);
    svc.sign(&h.base_req(&["node-b"], Some(30), Some(mid_tok)))
        .expect("second sign at expiry boundary");

    // Replaying old_tok at the exact expiry+skew boundary MUST still fail with DuplicateJti.
    let replay_err = svc
        .sign(&h.base_req(&["node-a"], Some(5), Some(old_tok.clone())))
        .expect_err("replay at expiry+skew boundary must fail");
    assert!(
        matches!(replay_err, SignerError::DuplicateJti),
        "expected DuplicateJti, got {replay_err:?}"
    );

    // 3. Advance past old_jti's and mid_jti's nonce retention window (40m) and past
    // mid grant's full fallback retention window (240m + 10m + 1m + 5m = 256m).
    h.advance(Duration::minutes(260));
    let new_jti = "jti_prune_new_00000003";
    let new_tok = h.token(TokenKind::Ssh, &["node-a"], 15, new_jti, false);
    svc.sign(&h.base_req(&["node-a"], Some(15), Some(new_tok)))
        .expect("fresh sign triggers pruning");

    // Verify state.json on disk pruned old_jti and mid_jti while keeping new_jti.
    let state: keywarden_signer::SignerState =
        serde_json::from_slice(&fs::read(h.state_dir.join("state.json")).expect("read state"))
            .expect("parse state");
    assert!(!state.spent_jti.contains_key(old_jti));
    assert!(!state.spent_jti.contains_key(mid_jti));
    assert!(state.spent_jti.contains_key(new_jti));
    assert_eq!(state.grants.len(), 1);

    // Replaying old_tok after its nonce was pruned MUST still be rejected as expired.
    let expired_err = svc
        .sign(&h.base_req(&["node-a"], Some(5), Some(old_tok)))
        .expect_err("pruned token must be rejected as expired");
    assert!(
        matches!(
            expired_err,
            SignerError::InvalidToken(keywarden_token::TokenError::Expired)
        ),
        "expected InvalidToken(Expired), got {expired_err:?}"
    );
}

#[test]
fn delegated_resign_after_unrelated_prune_does_not_reopen_expired_grant() {
    let h = TestHarness::new();
    let svc = h.service();
    let t0 = h.now();

    let sign_parent_token = |kind: TokenKind, minutes: u32, jti: &str, at: OffsetDateTime| {
        let claims = TokenClaims {
            request_id: None,
            iss: "approval-service".into(),
            aud: "keywarden:test-cluster".into(),
            kind,
            pod: "pod-parent".into(),
            session: "sess-parent".into(),
            nodes: Some(vec!["node-a".into()]),
            minutes,
            jti: jti.into(),
            iat: format_utc_rfc3339(at).unwrap(),
            exp: format_utc_rfc3339(at + Duration::minutes(10)).unwrap(),
            approver: "owner-1".into(),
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
            thread_id: Some("thr-parent".into()),
            target_threads: None,
        };
        sign_token(&h.issuer_sk, "issuer-k1", &claims).expect("sign parent token")
    };

    // 1. Issue a 5-minute thread_and_children grant for pod-parent at t0.
    let parent_init_tok = sign_parent_token(TokenKind::Ssh, 5, "jti_del_parent_init_0001", t0);
    let parent_principal = keywarden_token::derive_principal("pod-parent");
    let parent_req = SignRequest {
        pod: "pod-parent".into(),
        session: "sess-parent".into(),
        user: parent_principal.clone(),
        thread: "thr-parent".into(),
        principal: parent_principal,
        public_key: h.user_pub.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(5),
        token: Some(parent_init_tok.clone()),
        request_id: None,
        attestations: vec![h.attest("node-a", t0)],
        delegated_from_pod: None,
        delegated_from_session: None,
        delegated_thread_id: None,
        delegated_ancestor_thread_ids: None,
        delegated_approval_tokens: None,
        parent_first_grant_at: None,
        parent_expires_at: None,
        expected_jti: None,
    };
    svc.sign(&parent_req).expect("parent initial sign");

    // 2. Advance 12 minutes: parent grant expired 7 minutes ago (past window_end + 5m margin),
    //    but its tokens would still be accepted if pruned and routed to cross-node fallback.
    //    Trigger an unrelated sign on pod-123 to run state pruning.
    h.advance(Duration::minutes(12));
    let now = h.now();
    let unrelated_tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        15,
        "jti_del_unrelated_00001",
        false,
    );
    svc.sign(&h.base_req(&["node-a"], Some(15), Some(unrelated_tok)))
        .expect("unrelated sign triggers prune");

    let child_principal = keywarden_token::derive_principal("pod-child");

    // Probe (a): delegated re-sign with shifted parent_first_grant_at = t0 + 10m (within exp + skew)
    // and parent_expires_at = t0 + 15m (> now). Must hit local expired grant and return GrantExpired.
    let probe_shifted = SignRequest {
        pod: "pod-child".into(),
        session: "sess-child".into(),
        user: child_principal.clone(),
        thread: "thr-child".into(),
        principal: child_principal.clone(),
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(3),
        token: None,
        request_id: None,
        attestations: vec![h.attest("node-a", now)],
        delegated_from_pod: Some("pod-parent".into()),
        delegated_from_session: Some("sess-parent".into()),
        delegated_thread_id: Some("thr-child".into()),
        delegated_ancestor_thread_ids: Some(vec!["thr-parent".into()]),
        delegated_approval_tokens: Some(vec![parent_init_tok.clone()]),
        parent_first_grant_at: Some(format_utc_rfc3339(t0 + Duration::minutes(10)).unwrap()),
        parent_expires_at: Some(format_utc_rfc3339(t0 + Duration::minutes(15)).unwrap()),
        expected_jti: None,
    };
    let err_a = svc
        .sign(&probe_shifted)
        .expect_err("shifted parent_first_grant_at probe must fail");
    assert!(
        matches!(err_a, SignerError::GrantExpired),
        "expected GrantExpired for probe (a), got {err_a:?}"
    );

    // Probe (b): delegated re-sign adding an ssh-extend token issued at t0 + 2m (valid within
    // parent window) to stretch parent_expires_at to t0 + 65m (> now). Must return GrantExpired.
    let extend_tok = sign_parent_token(
        TokenKind::SshExtend,
        60,
        "jti_del_parent_ext_00001",
        t0 + Duration::minutes(2),
    );
    let probe_extend = SignRequest {
        delegated_approval_tokens: Some(vec![parent_init_tok, extend_tok]),
        parent_first_grant_at: Some(format_utc_rfc3339(t0).unwrap()),
        parent_expires_at: Some(format_utc_rfc3339(t0 + Duration::minutes(65)).unwrap()),
        ..probe_shifted
    };
    let err_b = svc
        .sign(&probe_extend)
        .expect_err("extend token probe after unrelated prune must fail");
    assert!(
        matches!(err_b, SignerError::GrantExpired),
        "expected GrantExpired for probe (b), got {err_b:?}"
    );
}

#[test]
fn signer_rejects_invalid_key_id_before_spending_nonce() {
    let h = TestHarness::new();
    let svc = h.service();

    let jti = "jti_invalid_kid_000001";
    let tok = h.token(TokenKind::Ssh, &["node-a"], 15, jti, false);
    let overlong = "t".repeat(keywarden_token::MAX_KEY_ID_VALUE_LEN + 1);

    for bad_thread in ["thr/slash", "thr@host", overlong.as_str()] {
        let mut req = h.base_req(&["node-a"], Some(15), Some(tok.clone()));
        req.thread = bad_thread.to_owned();
        let err = svc
            .sign(&req)
            .expect_err("invalid key_id field must be rejected");
        assert!(
            matches!(err, SignerError::InvalidRequest(_)),
            "expected InvalidRequest for {bad_thread:?}, got {err:?}"
        );
    }

    // State must not have spent the nonce: the same token succeeds with a valid thread ID.
    let ok_req = h.base_req(&["node-a"], Some(15), Some(tok));
    let resp = svc
        .sign(&ok_req)
        .expect("token nonce must still be unspent after invalid key_id rejections");
    assert!(resp.key_id.contains(&format!("t={}", ok_req.thread)));
}

#[test]
fn f06_revoke_and_reapprove_and_idempotent_jti() {
    let h = TestHarness::new();
    let svc = h.service();

    // 1. Issue initial grant and verify identical jti retry is idempotent.
    let jti1 = "jti_f06_initial_000001";
    let tok1 = h.token(TokenKind::Ssh, &["node-a"], 30, jti1, false);
    let req1 = h.base_req(&["node-a"], Some(30), Some(tok1));
    let resp1 = svc.sign(&req1).expect("initial sign");
    let retry1 = svc.sign(&req1).expect("idempotent jti retry");
    assert_eq!(retry1.serial, resp1.serial);
    assert_eq!(retry1.certificate, resp1.certificate);

    // 2. Revoke the grant in signer state.
    let revoked = svc
        .revoke_grant(&keywarden_signer::RevokeGrantRequest {
            pod: req1.pod.clone(),
            session: Some(req1.session.clone()),
            expected_jti: None,
        })
        .expect("revoke_grant");
    assert_eq!(revoked.removed, 1);

    // Re-sign and replay of the revoked grant's jti must both fail.
    let resign_err = svc
        .sign(&h.base_req(&["node-a"], None, None))
        .expect_err("re-sign after revoke must fail");
    assert!(matches!(resign_err, SignerError::GrantNotFound));
    let replay_err = svc
        .sign(&req1)
        .expect_err("replaying revoked grant jti must fail");
    assert!(matches!(replay_err, SignerError::DuplicateJti));

    // 3. A fresh owner approval (new jti) for the same (pod, session) succeeds immediately.
    let jti2 = "jti_f06_reapprove_0002";
    let tok2 = h.token(TokenKind::Ssh, &["node-a"], 30, jti2, false);
    let req2 = h.base_req(&["node-a"], Some(30), Some(tok2));
    let resp2 = svc.sign(&req2).expect("re-approval after revoke succeeds");
    assert_ne!(resp2.serial, resp1.serial);

    // 4. Even without an explicit revoke RPC, a fresh owner approval cleanly replaces
    // an existing grant and invalidates the old jti's idempotent cache.
    let jti3 = "jti_f06_replace_000003";
    let tok3 = h.token(TokenKind::Ssh, &["node-a"], 45, jti3, false);
    let req3 = h.base_req(&["node-a"], Some(45), Some(tok3));
    let resp3 = svc
        .sign(&req3)
        .expect("fresh approval replaces prior grant");
    assert_ne!(resp3.serial, resp2.serial);
    let old_replay = svc
        .sign(&req2)
        .expect_err("replaced grant jti must not replay");
    assert!(matches!(old_replay, SignerError::DuplicateJti));
}

/// P4 (B3): revoking an expired grant must retain the revoked record through the fallback
/// retention window so cross-node delegated fallback cannot reopen an expired grant.
#[test]
fn rv_p4_revoke_must_not_reopen_expired_grant_via_fallback() {
    let h = TestHarness::new();
    let svc = h.service();
    let t0 = h.now();
    let tok = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-abc",
        &["node-a"],
        5,
        "jti_rv_p4_parent_00001",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    svc.sign(&h.base_req(&["node-a"], Some(5), Some(tok.clone())))
        .expect("parent");
    h.advance(Duration::minutes(12));
    let p = keywarden_token::derive_principal("pod-child");
    let probe = SignRequest {
        pod: "pod-child".into(),
        session: "sess-child".into(),
        user: p.clone(),
        thread: "thr-child".into(),
        principal: p,
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(3),
        token: None,
        request_id: None,
        attestations: vec![h.attest("node-a", h.now())],
        delegated_from_pod: Some("pod-123".into()),
        delegated_from_session: Some("sess-abc".into()),
        delegated_thread_id: Some("thr-child".into()),
        delegated_ancestor_thread_ids: Some(vec!["thr-parent".into()]),
        delegated_approval_tokens: Some(vec![tok]),
        parent_first_grant_at: Some(format_utc_rfc3339(t0 + Duration::minutes(10)).unwrap()),
        parent_expires_at: Some(format_utc_rfc3339(t0 + Duration::minutes(15)).unwrap()),
        expected_jti: None,
    };
    assert!(
        matches!(svc.sign(&probe), Err(SignerError::GrantExpired)),
        "control"
    );
    svc.revoke_grant(&keywarden_signer::RevokeGrantRequest {
        pod: "pod-123".into(),
        session: Some("sess-abc".into()),
        expected_jti: None,
    })
    .unwrap();
    let after = svc.sign(&probe);
    assert!(
        after.is_err(),
        "revoke reopened an EXPIRED grant: serial {:?}",
        after.map(|r| r.serial)
    );
}

/// P4b (B3): revoking a live grant must block delegated signing (including via fallback).
#[test]
fn rv_p4b_revoked_live_grant_must_not_sign_delegated() {
    let h = TestHarness::new();
    let svc = h.service();
    let t0 = h.now();
    let tok = h.scoped_token(
        TokenKind::Ssh,
        "pod-123",
        "sess-abc",
        &["node-a"],
        30,
        "jti_rv_p4_parent_00002",
        Some(GrantScope::ThreadAndChildren),
        Some("thr-parent"),
        None,
    );
    svc.sign(&h.base_req(&["node-a"], Some(30), Some(tok.clone())))
        .expect("parent");
    svc.revoke_grant(&keywarden_signer::RevokeGrantRequest {
        pod: "pod-123".into(),
        session: Some("sess-abc".into()),
        expected_jti: None,
    })
    .unwrap();
    let p = keywarden_token::derive_principal("pod-child");
    let r = svc.sign(&SignRequest {
        pod: "pod-child".into(),
        session: "sess-child".into(),
        user: p.clone(),
        thread: "thr-child".into(),
        principal: p,
        public_key: h.user_pub_other.clone(),
        nodes: vec!["node-a".into()],
        minutes: Some(3),
        token: None,
        request_id: None,
        attestations: vec![h.attest("node-a", h.now())],
        delegated_from_pod: Some("pod-123".into()),
        delegated_from_session: Some("sess-abc".into()),
        delegated_thread_id: Some("thr-child".into()),
        delegated_ancestor_thread_ids: Some(vec!["thr-parent".into()]),
        delegated_approval_tokens: Some(vec![tok]),
        parent_first_grant_at: Some(format_utc_rfc3339(t0).unwrap()),
        parent_expires_at: Some(format_utc_rfc3339(t0 + Duration::minutes(30)).unwrap()),
        expected_jti: None,
    });
    assert!(
        r.is_err(),
        "revoked grant still signs delegated certs: serial {:?}",
        r.map(|r| r.serial)
    );
}

/// N3/N5: direct verification of `expected_jti` binding on re-sign and revoke, plus
/// refusal of `SshExtend` and `SshAmend` after a grant is revoked.
#[test]
fn n5_revoked_record_refuses_extend_and_amend_and_wrong_jti() {
    let h = TestHarness::new();
    let svc = h.service();
    let t = h.token(
        TokenKind::Ssh,
        &["node-a"],
        30,
        "jti_n5_initial_pad_000001",
        false,
    );
    svc.sign(&h.base_req(&["node-a"], Some(30), Some(t)))
        .unwrap();
    // expected_jti binding on direct re-sign
    let mut r = h.base_req(&["node-a"], None, None);
    r.expected_jti = Some("jti_n5_other_pad_0000001".into());
    assert!(
        matches!(svc.sign(&r), Err(SignerError::GrantNotFound)),
        "wrong expected_jti accepted"
    );
    r.expected_jti = Some("jti_n5_initial_pad_000001".into());
    svc.sign(&r).expect("right expected_jti");
    // wrong-jti revoke is a no-op
    let rv = |j: &str| keywarden_signer::RevokeGrantRequest {
        pod: "pod-123".into(),
        session: Some("sess-abc".into()),
        expected_jti: Some(j.into()),
    };
    assert_eq!(
        svc.revoke_grant(&rv("jti_n5_other_pad_0000001"))
            .unwrap()
            .removed,
        0
    );
    svc.sign(&r).expect("still active");
    assert_eq!(
        svc.revoke_grant(&rv("jti_n5_initial_pad_000001"))
            .unwrap()
            .removed,
        1
    );
    let e = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        10,
        "jti_n5_extend_pad_0000001",
        false,
    );
    assert!(matches!(
        svc.sign(&h.base_req(&["node-a"], Some(10), Some(e))),
        Err(SignerError::GrantNotFound)
    ));
    let m = h.token(
        TokenKind::SshAmend,
        &["node-b"],
        0,
        "jti_n5_amend_pad_00000001",
        false,
    );
    assert!(matches!(
        svc.sign(&h.base_req(&["node-a", "node-b"], None, Some(m))),
        Err(SignerError::GrantNotFound)
    ));
}
