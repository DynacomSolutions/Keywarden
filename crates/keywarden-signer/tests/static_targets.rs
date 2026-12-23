//! Static target rules: targets without a node daemon.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use keywarden_signer::{
    sign_attestation, CaSigner, NodeAttestation, NodeKeyRing, SignRequest, SignerConfig,
    SignerError, SignerService, StaticTarget, StaticTargets,
};
use keywarden_token::{
    format_utc_rfc3339, sign_token, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing,
    SUPPORTED_VERSION,
};
use rand_core::OsRng;
use ssh_key::{Algorithm, Certificate, HashAlg, PrivateKey};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};

const OPS: &str = "static-ops";
const DBG: &str = "static-debug";

struct H {
    _tmp: TempDir,
    state: std::path::PathBuf,
    ca_pem: String,
    ca_fp: String,
    issuer_sk: SigningKey,
    bg_sk: SigningKey,
    node_sk: SigningKey,
    issuers: TrustedKeyRing,
    nodes: NodeKeyRing,
    user_pub: String,
    clock: Arc<Mutex<OffsetDateTime>>,
}

fn targets() -> StaticTargets {
    let mut m = BTreeMap::new();
    m.insert(
        DBG.to_owned(),
        StaticTarget {
            extra_principals: vec!["debug-user".into()],
            ..StaticTarget::default()
        },
    );
    m.insert(
        OPS.to_owned(),
        StaticTarget {
            extra_principals: vec!["ops-role".into()],
            exclusive: true,
            max_minutes: Some(15),
            allow_extension: false,
            require_owner_approval: true,
            owner_issuers: vec!["approval-service".into()],
        },
    );
    StaticTargets::new(m).expect("valid targets")
}

impl H {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tmp");
        let state = tmp.path().join("state");
        fs::create_dir(&state).expect("mkdir");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("chmod");
        let ca = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("ca");
        let ca_fp = ca.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ca_pem = ca
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("pem")
            .to_string();
        let user = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).expect("user");
        let user_pub = user.public_key().to_openssh().expect("pub");
        let issuer_sk = SigningKey::from_bytes(&[11; 32]);
        let bg_sk = SigningKey::from_bytes(&[22; 32]);
        let mut issuers = TrustedKeyRing::new();
        for (kid, iss, sk) in [
            ("issuer-k1", "approval-service", &issuer_sk),
            ("bg-k1", "break-glass", &bg_sk),
        ] {
            let k = TrustedKey::from_bytes(kid, iss, sk.verifying_key().to_bytes()).expect("k");
            issuers.insert(k).expect("insert");
        }
        let node_sk = SigningKey::from_bytes(&[31; 32]);
        let mut nodes = NodeKeyRing::new();
        nodes
            .insert_bytes("node-a", node_sk.verifying_key().to_bytes())
            .expect("node");
        let base = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("ts");
        Self {
            _tmp: tmp,
            state,
            ca_pem,
            ca_fp,
            issuer_sk,
            bg_sk,
            node_sk,
            issuers,
            nodes,
            user_pub,
            clock: Arc::new(Mutex::new(base)),
        }
    }

    fn now(&self) -> OffsetDateTime {
        *self.clock.lock().expect("clock")
    }

    fn service(&self, st: StaticTargets) -> SignerService {
        let mut cfg = SignerConfig::new(
            "test-cluster",
            &self.state,
            self.issuers.clone(),
            self.nodes.clone(),
        );
        cfg.static_targets = st;
        let ca = CaSigner::from_openssh(&self.ca_pem).expect("ca");
        let clk = Arc::clone(&self.clock);
        SignerService::with_clock(cfg, ca, Arc::new(move || *clk.lock().expect("clock")))
            .expect("service")
    }

    fn attest(&self, node: &str) -> String {
        sign_attestation(
            &self.node_sk,
            &NodeAttestation {
                node: node.into(),
                ca_fingerprint: self.ca_fp.clone(),
                timestamp: format_utc_rfc3339(self.now()).expect("ts"),
                sshd_config_ok: true,
                revoked_keys_readable: true,
                loopback_test_ok: true,
            },
        )
        .expect("att")
    }

    fn token(&self, kind: TokenKind, nodes: &[&str], minutes: u32, jti: &str, bg: bool) -> String {
        let now = self.now();
        let (sk, kid, iss) = if bg {
            (&self.bg_sk, "bg-k1", "break-glass")
        } else {
            (&self.issuer_sk, "issuer-k1", "approval-service")
        };
        let claims = TokenClaims {
            request_id: None,
            iss: iss.into(),
            aud: "keywarden:test-cluster".into(),
            kind,
            pod: "pod-1".into(),
            session: "sess-1".into(),
            nodes: Some(nodes.iter().map(|s| (*s).to_owned()).collect()),
            minutes,
            jti: format!("{jti:_<24}"),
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
        sign_token(sk, kid, &claims).expect("token")
    }

    /// Attests only the names in `attested`. Static targets send no attestation.
    fn req(
        &self,
        nodes: &[&str],
        attested: &[&str],
        minutes: Option<u32>,
        token: Option<String>,
    ) -> SignRequest {
        SignRequest {
            request_id: None,
            pod: "pod-1".into(),
            session: "sess-1".into(),
            user: pod_principal(),
            thread: "thr-1".into(),
            principal: pod_principal(),
            public_key: self.user_pub.clone(),
            nodes: nodes.iter().map(|s| (*s).to_owned()).collect(),
            minutes,
            token,
            attestations: attested.iter().map(|n| self.attest(n)).collect(),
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
}

fn principals(cert: &str) -> Vec<String> {
    Certificate::from_openssh(cert)
        .expect("cert")
        .valid_principals()
        .to_vec()
}

#[test]
fn static_target_skips_attestation_and_adds_extra_principals() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(TokenKind::Ssh, &[DBG], 30, "jti_static_debug_000001", false);
    let resp = svc
        .sign(&h.req(&[DBG], &[], Some(30), Some(tok)))
        .expect("static target signs without attestation");
    assert_eq!(resp.principal, pod_principal());
    assert_eq!(resp.principals, [pod_principal().as_str(), "debug-user"]);
    assert_eq!(principals(&resp.certificate), resp.principals);
    assert!(resp.key_id.ends_with(&format!(",n={DBG}")));
}

#[test]
fn mixed_grant_keeps_node_attestation_and_adds_only_static_extras() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a", DBG],
        30,
        "jti_mixed_000000001",
        false,
    );
    // The normal node still needs its own attestation.
    let err = svc
        .sign(&h.req(&["node-a", DBG], &[], Some(30), Some(tok.clone())))
        .expect_err("node-a needs attestation");
    assert!(matches!(&err, SignerError::Attestation { node, .. } if node == "node-a"));
    let resp = svc
        .sign(&h.req(&["node-a", DBG], &["node-a"], Some(30), Some(tok)))
        .expect("mixed grant signs");
    assert_eq!(resp.principals, [pod_principal().as_str(), "debug-user"]);
}

#[test]
fn undeclared_target_never_bypasses_attestation() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(
        TokenKind::Ssh,
        &["unlisted"],
        30,
        "jti_unlisted_00000001",
        false,
    );
    let err = svc
        .sign(&h.req(&["unlisted"], &[], Some(30), Some(tok)))
        .expect_err("undeclared target needs attestation");
    assert!(matches!(err, SignerError::Attestation { .. }));
    // An empty static set changes nothing: DBG then needs an attestation too.
    let svc = h.service(StaticTargets::default());
    let tok = h.token(TokenKind::Ssh, &[DBG], 30, "jti_no_static_0000001", false);
    let err = svc
        .sign(&h.req(&[DBG], &[], Some(30), Some(tok)))
        .expect_err("no declared targets means no bypass");
    assert!(matches!(err, SignerError::Attestation { .. }));
}

#[test]
fn normal_node_is_unaffected_by_static_targets() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        60,
        "jti_normal_00000001",
        false,
    );
    let resp = svc
        .sign(&h.req(&["node-a"], &["node-a"], Some(60), Some(tok)))
        .expect("normal node signs");
    assert_eq!(resp.principals, [pod_principal().as_str()]);
    assert_eq!(resp.valid_before - resp.valid_after, 3600);
    // Extension still works for a normal node.
    let ext = h.token(
        TokenKind::SshExtend,
        &["node-a"],
        60,
        "jti_normal_ext_0001",
        false,
    );
    svc.sign(&h.req(&["node-a"], &["node-a"], Some(60), Some(ext)))
        .expect("normal node extends");
}

#[test]
fn exclusive_target_rejected_when_combined() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a", OPS],
        15,
        "jti_excl_combined_001",
        false,
    );
    let err = svc
        .sign(&h.req(&["node-a", OPS], &["node-a"], Some(15), Some(tok)))
        .expect_err("exclusive target combined");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));
    let tok = h.token(
        TokenKind::Ssh,
        &[DBG, OPS],
        15,
        "jti_excl_combined_002",
        false,
    );
    let err = svc
        .sign(&h.req(&[DBG, OPS], &[], Some(15), Some(tok)))
        .expect_err("exclusive with another static target");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));
    // Alone it works and carries its extra principal.
    let tok = h.token(TokenKind::Ssh, &[OPS], 15, "jti_excl_alone_0000001", false);
    let resp = svc
        .sign(&h.req(&[OPS], &[], Some(15), Some(tok)))
        .expect("exclusive alone");
    assert_eq!(resp.principals, [pod_principal().as_str(), "ops-role"]);
}

#[test]
fn exclusive_target_cannot_be_amended_into_a_grant() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        30,
        "jti_amend_base_000001",
        false,
    );
    svc.sign(&h.req(&["node-a"], &["node-a"], Some(30), Some(tok)))
        .expect("base grant");
    let amend = h.token(
        TokenKind::SshAmend,
        &[OPS],
        0,
        "jti_amend_excl_000001",
        false,
    );
    let err = svc
        .sign(&h.req(&["node-a", OPS], &["node-a"], None, Some(amend)))
        .expect_err("exclusive amend refused");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));
    // A non-exclusive static target can be amended in.
    let amend = h.token(
        TokenKind::SshAmend,
        &[DBG],
        0,
        "jti_amend_dbg_0000001",
        false,
    );
    let resp = svc
        .sign(&h.req(&["node-a", DBG], &["node-a"], None, Some(amend)))
        .expect("debug amend");
    assert_eq!(resp.principals, [pod_principal().as_str(), "debug-user"]);
}

#[test]
fn ttl_cap_is_enforced_on_grant() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(TokenKind::Ssh, &[OPS], 16, "jti_ttl_over_00000001", false);
    let err = svc
        .sign(&h.req(&[OPS], &[], Some(16), Some(tok)))
        .expect_err("16 minutes exceeds the cap");
    assert!(matches!(err, SignerError::TargetPolicy(_)));
    assert_eq!(err.code(), "target_policy");
    let tok = h.token(TokenKind::Ssh, &[OPS], 15, "jti_ttl_at_cap_0000001", false);
    let resp = svc
        .sign(&h.req(&[OPS], &[], Some(15), Some(tok)))
        .expect("15 minutes is allowed");
    assert_eq!(resp.valid_before - resp.valid_after, 900);
}

#[test]
fn ttl_cap_binds_a_re_sign_of_a_grant_with_a_capped_target() {
    let h = H::new();
    // A grant made while the target had no cap, then the operator adds a cap.
    let uncapped = StaticTargets::new(BTreeMap::from([(OPS.to_owned(), StaticTarget::default())]))
        .expect("uncapped");
    let first = h.service(uncapped);
    let tok = h.token(TokenKind::Ssh, &[OPS], 60, "jti_resign_cap_0000001", false);
    first
        .sign(&h.req(&[OPS], &[], Some(60), Some(tok)))
        .expect("grant");
    let capped = h.service(targets());
    let resp = capped
        .sign(&h.req(&[OPS], &[], None, None))
        .expect("re-sign");
    assert_eq!(resp.valid_before - resp.valid_after, 900);
}

#[test]
fn extension_is_rejected_for_a_target_that_forbids_it() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(TokenKind::Ssh, &[OPS], 10, "jti_ext_base_00000001", false);
    svc.sign(&h.req(&[OPS], &[], Some(10), Some(tok)))
        .expect("grant");
    let ext = h.token(
        TokenKind::SshExtend,
        &[OPS],
        5,
        "jti_ext_refused_00001",
        false,
    );
    let err = svc
        .sign(&h.req(&[OPS], &[], Some(5), Some(ext)))
        .expect_err("extension refused");
    assert!(matches!(err, SignerError::TargetPolicy(_)));
}

#[test]
fn owner_approval_requires_a_listed_issuer() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(TokenKind::Ssh, &[OPS], 15, "jti_owner_bg_0000001", true);
    let err = svc
        .sign(&h.req(&[OPS], &[], Some(15), Some(tok)))
        .expect_err("break-glass issuer is not an owner approval here");
    assert!(matches!(err, SignerError::TargetPolicy(_)));
    // A target without the requirement accepts the same issuer.
    let tok = h.token(TokenKind::Ssh, &[DBG], 15, "jti_owner_bg_0000002", true);
    svc.sign(&h.req(&[DBG], &[], Some(15), Some(tok)))
        .expect("no owner rule on the debug target");
}

#[test]
fn configuration_is_validated() {
    let bad = |t: StaticTarget| StaticTargets::new(BTreeMap::from([("t".to_owned(), t)]));
    let with_p = |p: &str| StaticTarget {
        extra_principals: vec![p.to_owned()],
        ..StaticTarget::default()
    };
    assert!(bad(with_p("Bad Name")).is_err());
    assert!(bad(with_p("")).is_err());
    assert!(
        bad(with_p("agent-0123456789")).is_err(),
        "agent principals are reserved"
    );
    assert!(bad(StaticTarget {
        extra_principals: vec!["x".into(), "x".into()],
        ..StaticTarget::default()
    })
    .is_err());
    assert!(bad(StaticTarget {
        max_minutes: Some(0),
        ..StaticTarget::default()
    })
    .is_err());
    assert!(bad(StaticTarget {
        owner_issuers: vec!["a".into()],
        ..StaticTarget::default()
    })
    .is_err());
    assert!(
        bad(StaticTarget {
            require_owner_approval: true,
            ..StaticTarget::default()
        })
        .is_err(),
        "owner approval without owner_issuers must fail closed"
    );
    assert!(bad(StaticTarget {
        require_owner_approval: true,
        owner_issuers: vec!["a".into()],
        ..StaticTarget::default()
    })
    .is_ok());
    assert!(StaticTargets::new(BTreeMap::from([(
        "Bad Target".to_owned(),
        StaticTarget::default()
    )]))
    .is_err());
}

#[test]
fn json_file_loads_and_rejects_unknown_fields() {
    let tmp = TempDir::new().expect("tmp");
    let ok = tmp.path().join("ok.json");
    fs::write(
        &ok,
        r#"{"ops":{"extra_principals":["ops-role"],"exclusive":true,"max_minutes":15,"allow_extension":false}}"#,
    )
    .expect("write");
    let t = StaticTargets::from_json_file(&ok).expect("load");
    let ops = t.get("ops").expect("ops");
    assert!(ops.exclusive && !ops.allow_extension && ops.max_minutes == Some(15));
    let bad = tmp.path().join("bad.json");
    fs::write(&bad, r#"{"ops":{"unknown":1}}"#).expect("write");
    assert!(StaticTargets::from_json_file(&bad).is_err());
}

#[test]
fn normal_node_cannot_be_amended_onto_an_exclusive_grant() {
    let h = H::new();
    let svc = h.service(targets());
    let tok = h.token(TokenKind::Ssh, &[OPS], 10, "jti_rev_amend_base_001", false);
    svc.sign(&h.req(&[OPS], &[], Some(10), Some(tok)))
        .expect("exclusive grant");
    let amend = h.token(
        TokenKind::SshAmend,
        &["node-a"],
        0,
        "jti_rev_amend_node_001",
        false,
    );
    let err = svc
        .sign(&h.req(&[OPS, "node-a"], &["node-a"], None, Some(amend)))
        .expect_err("amend onto an exclusive grant refused");
    assert!(matches!(err, SignerError::NodeSetMismatch(_)));
}

fn capped_only() -> StaticTargets {
    StaticTargets::new(BTreeMap::from([(
        DBG.to_owned(),
        StaticTarget {
            max_minutes: Some(15),
            ..StaticTarget::default()
        },
    )]))
    .expect("capped")
}

#[test]
fn max_minutes_binds_extend_and_amend_certificates() {
    let h = H::new();
    let svc = h.service(capped_only());
    let tok = h.token(TokenKind::Ssh, &[DBG], 10, "jti_cap_ext_base_0001", false);
    svc.sign(&h.req(&[DBG], &[], Some(10), Some(tok)))
        .expect("grant");
    let ext = h.token(
        TokenKind::SshExtend,
        &[DBG],
        60,
        "jti_cap_ext_ext_00001",
        false,
    );
    let r = svc
        .sign(&h.req(&[DBG], &[], Some(60), Some(ext)))
        .expect("extend");
    assert!(r.valid_before - r.valid_after <= 900, "extend over cap");

    let h = H::new();
    let svc = h.service(capped_only());
    let tok = h.token(
        TokenKind::Ssh,
        &["node-a"],
        60,
        "jti_cap_amd_base_0001",
        false,
    );
    svc.sign(&h.req(&["node-a"], &["node-a"], Some(60), Some(tok)))
        .expect("grant");
    let amend = h.token(
        TokenKind::SshAmend,
        &[DBG],
        0,
        "jti_cap_amd_amd_00001",
        false,
    );
    let r = svc
        .sign(&h.req(&["node-a", DBG], &["node-a"], None, Some(amend)))
        .expect("amend");
    assert!(r.valid_before - r.valid_after <= 900, "amend over cap");
}

fn pod_principal() -> String {
    keywarden_token::derive_principal("pod-1")
}
