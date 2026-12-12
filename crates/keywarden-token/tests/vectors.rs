use std::path::Path;

use keywarden_token::{
    parse_utc_rfc3339, sign_raw_for_vectors, sign_token, signing_key_from_hex, verify_token,
    GwsScope, TokenClaims, TokenKind, TrustedKey, TrustedKeyRing, VerifyOptions, SUPPORTED_VERSION,
    T3_SSH_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const SEED_PRIMARY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const SEED_ROTATED: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const SEED_BREAK_GLASS: &str = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60";
const SEED_UNTRUSTED: &str = "6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct VectorFile {
    spec_version: u32,
    deployment_id: String,
    keys: Vec<VectorKey>,
    vectors: Vec<TestVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct VectorKey {
    kid: String,
    iss: String,
    public_key_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TestVector {
    name: String,
    description: String,
    token: String,
    verify_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_key_fingerprint: Option<String>,
    #[serde(default)]
    ignore_expiry: bool,
    expect_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect_error: Option<String>,
}

fn base_claims() -> TokenClaims {
    TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:cluster-test".to_owned(),
        kind: TokenKind::Ssh,
        pod: "pod-uid-00112233".to_owned(),
        session: "sess-abcdef".to_owned(),
        nodes: Some(vec!["eu3".to_owned(), "hq1".to_owned()]),
        minutes: 30,
        jti: "vec_nonce_128bits_000001".to_owned(),
        iat: "2026-12-01T12:00:00Z".to_owned(),
        exp: "2026-12-01T12:10:00Z".to_owned(),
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
        grant_scope: None,
        thread_id: None,
        target_threads: None,
    }
}

fn build_canonical_vectors() -> VectorFile {
    let sk_primary = signing_key_from_hex(SEED_PRIMARY).expect("primary seed");
    let sk_rotated = signing_key_from_hex(SEED_ROTATED).expect("rotated seed");
    let sk_bg = signing_key_from_hex(SEED_BREAK_GLASS).expect("break-glass seed");
    let sk_untrusted = signing_key_from_hex(SEED_UNTRUSTED).expect("untrusted seed");

    let keys = vec![
        VectorKey {
            kid: "approval-k1".to_owned(),
            iss: "approval-service".to_owned(),
            public_key_hex: hex::encode(sk_primary.verifying_key().to_bytes()),
        },
        VectorKey {
            kid: "approval-k2".to_owned(),
            iss: "approval-service".to_owned(),
            public_key_hex: hex::encode(sk_rotated.verifying_key().to_bytes()),
        },
        VectorKey {
            kid: "break-glass-k1".to_owned(),
            iss: "break-glass".to_owned(),
            public_key_hex: hex::encode(sk_bg.verifying_key().to_bytes()),
        },
    ];

    let ok_time = "2026-12-01T12:01:00Z".to_owned();
    let footer_k1 = br#"{"kid":"approval-k1"}"#;

    let mut vectors = Vec::new();

    // --- Valid vectors ---
    let ssh_tok = sign_token(&sk_primary, "approval-k1", &base_claims()).expect("sign ssh");
    vectors.push(TestVector {
        name: "valid-ssh".to_owned(),
        description: "Valid SSH grant token signed with primary key".to_owned(),
        token: ssh_tok.clone(),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut ssh_extend = base_claims();
    ssh_extend.kind = TokenKind::SshExtend;
    ssh_extend.minutes = 60;
    ssh_extend.jti = "vec_nonce_128bits_000002".to_owned();
    vectors.push(TestVector {
        name: "valid-ssh-extend-rotated-kid".to_owned(),
        description: "Valid ssh-extend token signed with rotated key approval-k2".to_owned(),
        token: sign_token(&sk_rotated, "approval-k2", &ssh_extend).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut ssh_amend = base_claims();
    ssh_amend.kind = TokenKind::SshAmend;
    ssh_amend.minutes = 0;
    ssh_amend.nodes = Some(vec!["eu4".to_owned()]);
    ssh_amend.jti = "vec_nonce_128bits_000003".to_owned();
    vectors.push(TestVector {
        name: "valid-ssh-amend".to_owned(),
        description: "Valid ssh-amend token with minutes == 0".to_owned(),
        token: sign_token(&sk_primary, "approval-k1", &ssh_amend).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut ssh_with_key = base_claims();
    ssh_with_key.key = Some("SHA256:testfingerprint123456".to_owned());
    ssh_with_key.jti = "vec_nonce_128bits_000004".to_owned();
    let ssh_with_key_tok = sign_token(&sk_primary, "approval-k1", &ssh_with_key).expect("sign");
    vectors.push(TestVector {
        name: "valid-ssh-bound-key".to_owned(),
        description: "Valid SSH token with matching agent public key fingerprint".to_owned(),
        token: ssh_with_key_tok.clone(),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: Some("SHA256:testfingerprint123456".to_owned()),
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut bg = base_claims();
    bg.iss = "break-glass".to_owned();
    bg.jti = "vec_nonce_128bits_000005".to_owned();
    vectors.push(TestVector {
        name: "valid-break-glass".to_owned(),
        description: "Valid token from break-glass issuer".to_owned(),
        token: sign_token(&sk_bg, "break-glass-k1", &bg).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut db_read = base_claims();
    db_read.kind = TokenKind::DbRead;
    db_read.nodes = None;
    db_read.tenant = Some("analytics".to_owned());
    db_read.minutes = 15;
    db_read.jti = "vec_nonce_128bits_000006".to_owned();
    vectors.push(TestVector {
        name: "valid-db-read".to_owned(),
        description: "Valid db-read token for a tenant database".to_owned(),
        token: sign_token(&sk_primary, "approval-k1", &db_read).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut cw_secret = base_claims();
    cw_secret.kind = TokenKind::CloudwardenSecret;
    cw_secret.nodes = None;
    cw_secret.secret = Some("deploy/signing-token".to_owned());
    cw_secret.minutes = 10;
    cw_secret.jti = "vec_nonce_128bits_000007".to_owned();
    vectors.push(TestVector {
        name: "valid-cloudwarden-secret".to_owned(),
        description: "Valid cloudwarden-secret token".to_owned(),
        token: sign_token(&sk_primary, "approval-k1", &cw_secret).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    let mut gws = base_claims();
    gws.kind = TokenKind::GwsToken;
    gws.nodes = None;
    gws.account = Some("bot@example.com".to_owned());
    gws.scope = Some(GwsScope::ReadWrite);
    gws.minutes = 20;
    gws.jti = "vec_nonce_128bits_000008".to_owned();
    vectors.push(TestVector {
        name: "valid-gws-token".to_owned(),
        description: "Valid gws-token approval for account and scope".to_owned(),
        token: sign_token(&sk_primary, "approval-k1", &gws).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    vectors.push(TestVector {
        name: "valid-clock-skew-boundary".to_owned(),
        description: "Valid token verified 30 seconds after exp (within skew)".to_owned(),
        token: ssh_tok.clone(),
        verify_at: "2026-12-01T12:10:30Z".to_owned(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: true,
        expect_error: None,
    });

    vectors.push(TestVector {
        name: "valid-resign-ignores-expiry".to_owned(),
        description: "Expired token accepted when ignore_expiry is true (signer re-sign)"
            .to_owned(),
        token: ssh_tok.clone(),
        verify_at: "2026-12-01T13:30:00Z".to_owned(),
        expected_key_fingerprint: None,
        ignore_expiry: true,
        expect_ok: true,
        expect_error: None,
    });

    // --- Invalid vectors ---
    vectors.push(TestVector {
        name: "invalid-wrong-paseto-purpose".to_owned(),
        description: "Reject non-v4.public PASETO prefix".to_owned(),
        token: ssh_tok.replacen("v4.public.", "v4.local.", 1),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_format".to_owned()),
    });

    let base_payload = serde_json::to_vec(&base_claims()).expect("json");
    vectors.push(TestVector {
        name: "invalid-missing-footer".to_owned(),
        description: "Reject token with no footer segment".to_owned(),
        token: sign_raw_for_vectors(&sk_primary, &base_payload, b""),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("missing_footer".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-footer-extra-field".to_owned(),
        description: "Reject footer with any field other than kid".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &base_payload,
            br#"{"kid":"approval-k1","alg":"ed25519"}"#,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_footer".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-unknown-kid".to_owned(),
        description: "Reject token referencing unknown kid".to_owned(),
        token: sign_raw_for_vectors(&sk_primary, &base_payload, br#"{"kid":"retired-k0"}"#),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("unknown_kid".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-signature-wrong-key".to_owned(),
        description: "Reject token signed by untrusted key claiming trusted kid".to_owned(),
        token: sign_raw_for_vectors(&sk_untrusted, &base_payload, footer_k1),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_signature".to_owned()),
    });

    let mut wrong_iss = base_claims();
    wrong_iss.iss = "break-glass".to_owned();
    vectors.push(TestVector {
        name: "invalid-issuer-mismatch".to_owned(),
        description: "Reject token whose iss does not match the kid's bound issuer".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&wrong_iss).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("issuer_mismatch".to_owned()),
    });

    let mut wrong_aud = base_claims();
    wrong_aud.aud = "keywarden:other-cluster".to_owned();
    vectors.push(TestVector {
        name: "invalid-audience-mismatch".to_owned(),
        description: "Reject token targeting a different deployment_id".to_owned(),
        token: sign_token(&sk_primary, "approval-k1", &wrong_aud).expect("sign"),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("audience_mismatch".to_owned()),
    });

    let mut wrong_ver = serde_json::to_value(base_claims()).expect("val");
    wrong_ver["version"] = json!(2);
    vectors.push(TestVector {
        name: "invalid-unsupported-version".to_owned(),
        description: "Reject unsupported token version 2".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&wrong_ver).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("unsupported_version".to_owned()),
    });

    let mut unknown_claim = serde_json::to_value(base_claims()).expect("val");
    unknown_claim["extra"] = json!("forbidden");
    vectors.push(TestVector {
        name: "invalid-unknown-claim".to_owned(),
        description: "Reject payload with unknown claim".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&unknown_claim).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_payload".to_owned()),
    });

    let mut non_utc = base_claims();
    non_utc.iat = "2026-12-01T19:00:00+07:00".to_owned();
    non_utc.exp = "2026-12-01T19:10:00+07:00".to_owned();
    vectors.push(TestVector {
        name: "invalid-non-utc-timestamp".to_owned(),
        description: "Reject non-UTC RFC 3339 timestamps".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&non_utc).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_timestamp".to_owned()),
    });

    let mut bad_exp = base_claims();
    bad_exp.exp = "2026-12-01T12:15:00Z".to_owned();
    vectors.push(TestVector {
        name: "invalid-expiry-not-10-minutes".to_owned(),
        description: "Reject token where exp is not iat + 10 minutes".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&bad_exp).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_expiry".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-issued-in-future".to_owned(),
        description: "Reject token whose iat is more than 30 seconds in the future".to_owned(),
        token: ssh_tok.clone(),
        verify_at: "2026-12-01T11:59:29Z".to_owned(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("issued_in_future".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-expired".to_owned(),
        description: "Reject token verified more than 30 seconds after exp".to_owned(),
        token: ssh_tok,
        verify_at: "2026-12-01T12:10:31Z".to_owned(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("expired".to_owned()),
    });

    vectors.push(TestVector {
        name: "invalid-key-mismatch".to_owned(),
        description: "Reject token when agent key fingerprint does not match key claim".to_owned(),
        token: ssh_with_key_tok,
        verify_at: ok_time.clone(),
        expected_key_fingerprint: Some("SHA256:otherfingerprint".to_owned()),
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("key_mismatch".to_owned()),
    });

    let mut ssh_over_60 = base_claims();
    ssh_over_60.minutes = 61;
    vectors.push(TestVector {
        name: "invalid-ssh-minutes-over-limit".to_owned(),
        description: "Reject ssh token with minutes > 60".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&ssh_over_60).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_claim".to_owned()),
    });

    let mut amend_nonzero = base_claims();
    amend_nonzero.kind = TokenKind::SshAmend;
    amend_nonzero.minutes = 5;
    vectors.push(TestVector {
        name: "invalid-ssh-amend-nonzero-minutes".to_owned(),
        description: "Reject ssh-amend token with minutes != 0".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&amend_nonzero).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_claim".to_owned()),
    });

    let mut dup_nodes = base_claims();
    dup_nodes.nodes = Some(vec!["eu3".to_owned(), "eu3".to_owned()]);
    vectors.push(TestVector {
        name: "invalid-duplicate-nodes".to_owned(),
        description: "Reject ssh token with duplicate node names".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&dup_nodes).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_claim".to_owned()),
    });

    let mut short_jti = base_claims();
    short_jti.jti = "too-short".to_owned();
    vectors.push(TestVector {
        name: "invalid-short-jti".to_owned(),
        description: "Reject token with jti shorter than 128 bits".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&short_jti).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time.clone(),
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_claim".to_owned()),
    });

    let mut cross_kind = base_claims();
    cross_kind.tenant = Some("billing".to_owned());
    vectors.push(TestVector {
        name: "invalid-cross-kind-claim".to_owned(),
        description: "Reject ssh token carrying a db-read tenant claim".to_owned(),
        token: sign_raw_for_vectors(
            &sk_primary,
            &serde_json::to_vec(&cross_kind).expect("json"),
            footer_k1,
        ),
        verify_at: ok_time,
        expected_key_fingerprint: None,
        ignore_expiry: false,
        expect_ok: false,
        expect_error: Some("invalid_claim".to_owned()),
    });

    VectorFile {
        spec_version: SUPPORTED_VERSION,
        deployment_id: "cluster-test".to_owned(),
        keys,
        vectors,
    }
}

fn build_t3_ssh_vectors() -> VectorFile {
    let sk = signing_key_from_hex(SEED_PRIMARY).unwrap();
    let kid = "approval-k1";
    let key = VectorKey {
        kid: kid.to_owned(),
        iss: "approval-service".to_owned(),
        public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
    };
    let v1 = base_claims();
    let legacy = sign_token(&sk, kid, &v1).unwrap();
    let mut v2 = v1.clone();
    v2.version = T3_SSH_VERSION;
    v2.request_id = Some("original-ssh-request".into());
    v2.thread_id = Some("worker-thread".into());
    v2.key = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let short_exp = parse_utc_rfc3339(&v2.iat, "iat").unwrap() + time::Duration::seconds(30);
    v2.exp = keywarden_token::format_utc_rfc3339(short_exp).unwrap();
    let bound = sign_token(&sk, kid, &v2).unwrap();
    let raw = |claims: &TokenClaims| {
        sign_raw_for_vectors(
            &sk,
            &serde_json::to_vec(claims).unwrap(),
            br#"{"kid":"approval-k1"}"#,
        )
    };
    let mut v1_with_binding = v2.clone();
    v1_with_binding.version = SUPPORTED_VERSION;
    v1_with_binding.exp = v1.exp.clone();
    let mut v2_without_binding = v2.clone();
    v2_without_binding.request_id = None;
    let mut future_version = v2.clone();
    future_version.version = T3_SSH_VERSION + 1;

    let verify_before_iat = keywarden_token::format_utc_rfc3339(
        parse_utc_rfc3339(&v1.iat, "iat").unwrap() - time::Duration::seconds(1),
    )
    .unwrap();
    let verify_before_exp =
        keywarden_token::format_utc_rfc3339(short_exp - time::Duration::seconds(1)).unwrap();
    let cases = [
        (
            "v1-compatibility",
            "Accept v1 within its legacy skew allowance",
            legacy,
            verify_before_iat.clone(),
            None,
        ),
        (
            "v2-valid",
            "Accept request-bound SSH approval before expiry",
            bound.clone(),
            verify_before_exp,
            None,
        ),
        (
            "v2-exact-expiry",
            "Reject request-bound SSH approval at exact expiry",
            bound.clone(),
            v2.exp.clone(),
            Some("expired"),
        ),
        (
            "v2-no-early-skew",
            "Reject request-bound SSH approval before iat",
            bound,
            verify_before_iat,
            Some("issued_in_future"),
        ),
        (
            "v1-with-request-binding",
            "Reject a request ID in v1",
            raw(&v1_with_binding),
            v1.iat.clone(),
            Some("invalid_claim"),
        ),
        (
            "v2-without-request-binding",
            "Require a request ID in v2",
            raw(&v2_without_binding),
            v1.iat.clone(),
            Some("invalid_claim"),
        ),
        (
            "unsupported-future-version",
            "Reject an unknown claim version",
            raw(&future_version),
            v1.iat,
            Some("unsupported_version"),
        ),
    ];
    let vectors = cases
        .into_iter()
        .map(|(name, description, token, verify_at, error)| TestVector {
            name: name.to_owned(),
            description: description.to_owned(),
            token,
            verify_at,
            expected_key_fingerprint: None,
            ignore_expiry: false,
            expect_ok: error.is_none(),
            expect_error: error.map(str::to_owned),
        })
        .collect();
    VectorFile {
        spec_version: T3_SSH_VERSION,
        deployment_id: "cluster-test".to_owned(),
        keys: vec![key],
        vectors,
    }
}

#[test]
fn verify_shared_json_test_vectors() {
    verify_vector_file("v1-approval-tokens.json", build_canonical_vectors());
}

#[test]
fn verify_t3_ssh_json_test_vectors() {
    verify_vector_file("v2-t3-ssh-approval-tokens.json", build_t3_ssh_vectors());
}

fn verify_vector_file(filename: &str, canonical: VectorFile) {
    let vector_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(filename);

    if std::env::var("KEYWARDEN_UPDATE_VECTORS").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&canonical).expect("serialize vectors");
        std::fs::create_dir_all(vector_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&vector_path, format!("{json}\n")).expect("write vectors");
    }

    let raw = std::fs::read_to_string(&vector_path).expect("read vector file");
    let file: VectorFile = serde_json::from_str(&raw).expect("valid vector JSON");
    assert_eq!(
        file, canonical,
        "{filename} is out of sync. Run with KEYWARDEN_UPDATE_VECTORS=1."
    );

    let mut keyring = TrustedKeyRing::new();
    for k in &file.keys {
        keyring
            .insert(TrustedKey::from_hex(&k.kid, &k.iss, &k.public_key_hex).expect("valid key"))
            .expect("insert key");
    }

    for vec in &file.vectors {
        let now = parse_utc_rfc3339(&vec.verify_at, "verify_at").expect("valid verify_at");
        let mut opts = VerifyOptions::new(&file.deployment_id, now);
        opts.expected_key_fingerprint = vec.expected_key_fingerprint.clone();
        opts.ignore_expiry = vec.ignore_expiry;

        let res = verify_token(&vec.token, &keyring, &opts);
        if vec.expect_ok {
            assert!(
                res.is_ok(),
                "vector '{}' expected ok, got {:?}",
                vec.name,
                res
            );
        } else {
            let err = res.expect_err(&format!("vector '{}' expected error, got ok", vec.name));
            let expected_code = if file.spec_version == SUPPORTED_VERSION
                && vec.name == "invalid-unsupported-version"
            {
                // The frozen v1 vector carries version 2 without a request binding.
                "invalid_claim"
            } else {
                vec.expect_error
                    .as_deref()
                    .expect("invalid vector must set expect_error")
            };
            assert_eq!(
                err.code(),
                expected_code,
                "vector '{}' returned wrong error: {err}",
                vec.name
            );
        }
    }
}
