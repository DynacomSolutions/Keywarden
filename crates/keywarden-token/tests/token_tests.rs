use keywarden_token::{
    format_utc_rfc3339, parse_utc_rfc3339, sign_raw_for_vectors, sign_token, signing_key_from_hex,
    spend_or_err, verify_token, GrantScope, GwsScope, InMemoryNonceStore, NonceStore, SpendOutcome,
    TokenClaims, TokenError, TokenKind, TrustedKey, TrustedKeyRing, VerifyOptions,
    SUPPORTED_VERSION,
};
use time::Duration;

const SEED_PRIMARY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const SEED_ROTATED: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const SEED_BREAK_GLASS: &str = "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60";

fn base_time() -> time::OffsetDateTime {
    parse_utc_rfc3339("2026-12-01T12:00:00Z", "now").expect("valid timestamp")
}

fn keyring_with_primary() -> (ed25519_dalek::SigningKey, TrustedKeyRing) {
    let sk = signing_key_from_hex(SEED_PRIMARY).expect("valid seed");
    let mut ring = TrustedKeyRing::new();
    ring.insert(
        TrustedKey::from_bytes(
            "approval-2026-12",
            "approval-service",
            sk.verifying_key().to_bytes(),
        )
        .expect("valid key"),
    )
    .expect("insert key");
    (sk, ring)
}

fn valid_ssh_claims() -> TokenClaims {
    let iat = base_time();
    let exp = iat + Duration::seconds(600);
    TokenClaims {
        request_id: None,
        iss: "approval-service".to_owned(),
        aud: "keywarden:prod-cluster".to_owned(),
        kind: TokenKind::Ssh,
        pod: "pod-uid-9f8e7d6c".to_owned(),
        session: "sess-12345".to_owned(),
        nodes: Some(vec!["node-a".to_owned(), "node-b".to_owned()]),
        minutes: 30,
        jti: "n0nc3_128bit_minimum_length_01".to_owned(),
        iat: format_utc_rfc3339(iat).expect("fmt"),
        exp: format_utc_rfc3339(exp).expect("fmt"),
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

#[test]
fn round_trip_all_supported_kinds() {
    let (sk, ring) = keyring_with_primary();
    let now = base_time() + Duration::seconds(15);
    let opts = VerifyOptions::new("prod-cluster", now);

    // 1. ssh
    let ssh = valid_ssh_claims();
    let tok = sign_token(&sk, "approval-2026-12", &ssh).expect("sign ssh");
    let verified = verify_token(&tok, &ring, &opts).expect("verify ssh");
    assert_eq!(verified.claims, ssh);
    assert_eq!(verified.kid, "approval-2026-12");

    // 2. ssh-extend
    let mut extend = valid_ssh_claims();
    extend.kind = TokenKind::SshExtend;
    extend.minutes = 60;
    let tok = sign_token(&sk, "approval-2026-12", &extend).expect("sign ssh-extend");
    let verified = verify_token(&tok, &ring, &opts).expect("verify ssh-extend");
    assert_eq!(verified.claims.kind, TokenKind::SshExtend);

    // 3. ssh-amend (minutes must be 0)
    let mut amend = valid_ssh_claims();
    amend.kind = TokenKind::SshAmend;
    amend.minutes = 0;
    amend.nodes = Some(vec!["node-c".to_owned()]);
    let tok = sign_token(&sk, "approval-2026-12", &amend).expect("sign ssh-amend");
    let verified = verify_token(&tok, &ring, &opts).expect("verify ssh-amend");
    assert_eq!(verified.claims.kind, TokenKind::SshAmend);
    assert_eq!(verified.claims.minutes, 0);

    // 4. db-read
    let mut db = valid_ssh_claims();
    db.kind = TokenKind::DbRead;
    db.nodes = None;
    db.tenant = Some("billing".to_owned());
    db.minutes = 15;
    let tok = sign_token(&sk, "approval-2026-12", &db).expect("sign db-read");
    let verified = verify_token(&tok, &ring, &opts).expect("verify db-read");
    assert_eq!(verified.claims.tenant.as_deref(), Some("billing"));

    // 5. cloudwarden-secret
    let mut secret = valid_ssh_claims();
    secret.kind = TokenKind::CloudwardenSecret;
    secret.nodes = None;
    secret.secret = Some("app/api-token".to_owned());
    secret.minutes = 10;
    let tok = sign_token(&sk, "approval-2026-12", &secret).expect("sign cloudwarden-secret");
    let verified = verify_token(&tok, &ring, &opts).expect("verify cloudwarden-secret");
    assert_eq!(verified.claims.secret.as_deref(), Some("app/api-token"));

    // 6. gws-token
    let mut gws = valid_ssh_claims();
    gws.kind = TokenKind::GwsToken;
    gws.nodes = None;
    gws.account = Some("ops@example.com".to_owned());
    gws.scope = Some(GwsScope::ReadOnly);
    gws.minutes = 20;
    let tok = sign_token(&sk, "approval-2026-12", &gws).expect("sign gws-token");
    let verified = verify_token(&tok, &ring, &opts).expect("verify gws-token");
    assert_eq!(verified.claims.scope, Some(GwsScope::ReadOnly));

    // 7. aws-sso-read
    let mut aws = valid_ssh_claims();
    aws.kind = TokenKind::AwsSsoRead;
    aws.nodes = None;
    aws.aws_account_id = Some("123456789012".to_owned());
    aws.aws_role = Some("ReadOnlyAudit".to_owned());
    aws.aws_region = Some("us-east-1".to_owned());
    aws.minutes = 30;
    let tok = sign_token(&sk, "approval-2026-12", &aws).expect("sign aws-sso-read");
    let verified = verify_token(&tok, &ring, &opts).expect("verify aws-sso-read");
    assert_eq!(verified.claims.kind, TokenKind::AwsSsoRead);
    assert_eq!(verified.claims.kind.as_str(), "aws-sso-read");
    assert_eq!(
        verified.claims.aws_account_id.as_deref(),
        Some("123456789012")
    );
    assert_eq!(verified.claims.aws_role.as_deref(), Some("ReadOnlyAudit"));
    assert_eq!(verified.claims.aws_region.as_deref(), Some("us-east-1"));
}

#[test]
fn aws_sso_read_claim_validation() {
    let (sk, ring) = keyring_with_primary();
    let opts = VerifyOptions::new("prod-cluster", base_time() + Duration::seconds(5));

    let valid_aws = || {
        let mut c = valid_ssh_claims();
        c.kind = TokenKind::AwsSsoRead;
        c.nodes = None;
        c.aws_account_id = Some("123456789012".to_owned());
        c.aws_role = Some("ReadOnlyAudit".to_owned());
        c.aws_region = None;
        c.minutes = 15;
        c
    };

    // Valid without optional aws_region.
    let tok = sign_token(&sk, "approval-2026-12", &valid_aws()).expect("sign without region");
    let verified = verify_token(&tok, &ring, &opts).expect("verify without region");
    assert_eq!(verified.claims.aws_region, None);

    // Valid with optional aws_region and permitted role punctuation.
    let mut with_region = valid_aws();
    with_region.aws_role = Some("Audit_Role+=,.@-1".to_owned());
    with_region.aws_region = Some("ap-southeast-1".to_owned());
    with_region.minutes = 60;
    let tok = sign_token(&sk, "approval-2026-12", &with_region).expect("sign with region");
    verify_token(&tok, &ring, &opts).expect("verify with region");

    // Missing or malformed aws_account_id rejected.
    for bad_id in [
        None,
        Some(""),
        Some("12345678901"),
        Some("1234567890123"),
        Some("12345678901a"),
    ] {
        let mut c = valid_aws();
        c.aws_account_id = bad_id.map(str::to_owned);
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &c)
                .expect_err("bad aws_account_id")
                .code(),
            "invalid_claim"
        );
    }

    // Missing or malformed aws_role rejected.
    let long_role = "R".repeat(65);
    for bad_role in [
        None,
        Some(""),
        Some("bad role"),
        Some("bad/role"),
        Some(long_role.as_str()),
    ] {
        let mut c = valid_aws();
        c.aws_role = bad_role.map(str::to_owned);
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &c)
                .expect_err("bad aws_role")
                .code(),
            "invalid_claim"
        );
    }

    // Malformed aws_region rejected.
    for bad_region in [
        "",
        "US-EAST-1",
        "us-east",
        "us-east-10",
        "u1-east-1",
        "us-east-a",
    ] {
        let mut c = valid_aws();
        c.aws_region = Some(bad_region.to_owned());
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &c)
                .expect_err("bad aws_region")
                .code(),
            "invalid_claim"
        );
    }

    // Minutes out of 1..=60 rejected.
    for bad_minutes in [0, 61] {
        let mut c = valid_aws();
        c.minutes = bad_minutes;
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &c)
                .expect_err("bad minutes")
                .code(),
            "invalid_claim"
        );
    }

    // Unexpected non-aws target claims on aws-sso-read rejected.
    let mut with_nodes = valid_aws();
    with_nodes.nodes = Some(vec!["node-a".to_owned()]);
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &with_nodes)
            .expect_err("nodes on aws-sso-read")
            .code(),
        "invalid_claim"
    );

    let mut with_tenant = valid_aws();
    with_tenant.tenant = Some("billing".to_owned());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &with_tenant)
            .expect_err("tenant on aws-sso-read")
            .code(),
        "invalid_claim"
    );

    // aws_* claims forbidden on other token kinds.
    let mut ssh_with_aws = valid_ssh_claims();
    ssh_with_aws.aws_account_id = Some("123456789012".to_owned());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &ssh_with_aws)
            .expect_err("aws_account_id on ssh")
            .code(),
        "invalid_claim"
    );

    let mut db_with_aws = valid_ssh_claims();
    db_with_aws.kind = TokenKind::DbRead;
    db_with_aws.nodes = None;
    db_with_aws.tenant = Some("billing".to_owned());
    db_with_aws.aws_role = Some("ReadOnlyAudit".to_owned());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &db_with_aws)
            .expect_err("aws_role on db-read")
            .code(),
        "invalid_claim"
    );

    let mut gws_with_aws = valid_ssh_claims();
    gws_with_aws.kind = TokenKind::GwsToken;
    gws_with_aws.nodes = None;
    gws_with_aws.account = Some("ops@example.com".to_owned());
    gws_with_aws.scope = Some(GwsScope::ReadOnly);
    gws_with_aws.aws_region = Some("us-east-1".to_owned());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &gws_with_aws)
            .expect_err("aws_region on gws-token")
            .code(),
        "invalid_claim"
    );
}

#[test]
fn kid_rotation_and_break_glass_issuer() {
    let (sk_old, mut ring) = keyring_with_primary();
    let sk_new = signing_key_from_hex(SEED_ROTATED).expect("valid seed");
    let sk_bg = signing_key_from_hex(SEED_BREAK_GLASS).expect("valid seed");

    ring.insert(
        TrustedKey::from_bytes(
            "approval-2027-01",
            "approval-service",
            sk_new.verifying_key().to_bytes(),
        )
        .expect("valid key"),
    )
    .expect("insert");
    ring.insert(
        TrustedKey::from_bytes(
            "break-glass-2026",
            "break-glass",
            sk_bg.verifying_key().to_bytes(),
        )
        .expect("valid key"),
    )
    .expect("insert");

    let opts = VerifyOptions::new("prod-cluster", base_time() + Duration::seconds(5));

    let tok_old = sign_token(&sk_old, "approval-2026-12", &valid_ssh_claims()).expect("sign old");
    let tok_new = sign_token(&sk_new, "approval-2027-01", &valid_ssh_claims()).expect("sign new");

    let mut bg_claims = valid_ssh_claims();
    bg_claims.iss = "break-glass".to_owned();
    let tok_bg = sign_token(&sk_bg, "break-glass-2026", &bg_claims).expect("sign bg");

    assert_eq!(
        verify_token(&tok_old, &ring, &opts).expect("old ok").kid,
        "approval-2026-12"
    );
    assert_eq!(
        verify_token(&tok_new, &ring, &opts).expect("new ok").kid,
        "approval-2027-01"
    );
    assert_eq!(
        verify_token(&tok_bg, &ring, &opts)
            .expect("bg ok")
            .claims
            .iss,
        "break-glass"
    );

    // Retire old key: old token fails, new token still passes.
    ring.remove("approval-2026-12");
    assert_eq!(
        verify_token(&tok_old, &ring, &opts)
            .expect_err("old retired")
            .code(),
        "unknown_kid"
    );
    verify_token(&tok_new, &ring, &opts).expect("new still valid");
}

#[test]
fn clock_skew_and_resign_ignore_expiry() {
    let (sk, ring) = keyring_with_primary();
    let tok = sign_token(&sk, "approval-2026-12", &valid_ssh_claims()).expect("sign");

    // 30s before iat: allowed.
    let opts_ok_early = VerifyOptions::new("prod-cluster", base_time() - Duration::seconds(30));
    verify_token(&tok, &ring, &opts_ok_early).expect("within early skew");

    // 31s before iat: rejected.
    let opts_too_early = VerifyOptions::new("prod-cluster", base_time() - Duration::seconds(31));
    assert_eq!(
        verify_token(&tok, &ring, &opts_too_early).expect_err("future"),
        TokenError::IssuedInFuture
    );

    // 30s after exp: allowed.
    let opts_ok_late = VerifyOptions::new("prod-cluster", base_time() + Duration::seconds(630));
    verify_token(&tok, &ring, &opts_ok_late).expect("within late skew");

    // 31s after exp: rejected normally.
    let mut opts_expired = VerifyOptions::new("prod-cluster", base_time() + Duration::seconds(631));
    assert_eq!(
        verify_token(&tok, &ring, &opts_expired).expect_err("expired"),
        TokenError::Expired
    );

    // Signer re-sign mode ignores exp.
    opts_expired.ignore_expiry = true;
    verify_token(&tok, &ring, &opts_expired).expect("resign ignores exp");
}

#[test]
fn key_fingerprint_binding() {
    let (sk, ring) = keyring_with_primary();
    let mut claims = valid_ssh_claims();
    claims.key = Some("SHA256:abcdef0123456789".to_owned());
    let tok = sign_token(&sk, "approval-2026-12", &claims).expect("sign");

    let mut opts = VerifyOptions::new("prod-cluster", base_time());
    opts.expected_key_fingerprint = Some("SHA256:abcdef0123456789".to_owned());
    verify_token(&tok, &ring, &opts).expect("matching key succeeds");

    opts.expected_key_fingerprint = Some("SHA256:differentkey".to_owned());
    assert_eq!(
        verify_token(&tok, &ring, &opts).expect_err("mismatch"),
        TokenError::KeyMismatch
    );
}

#[test]
fn strict_footer_and_unknown_claim_rejection() {
    let (sk, ring) = keyring_with_primary();
    let opts = VerifyOptions::new("prod-cluster", base_time());
    let payload = serde_json::to_vec(&valid_ssh_claims()).expect("json");

    // Extra field in footer is rejected.
    let bad_footer = br#"{"kid":"approval-2026-12","extra":"nope"}"#;
    let tok_bad_footer = sign_raw_for_vectors(&sk, &payload, bad_footer);
    assert_eq!(
        verify_token(&tok_bad_footer, &ring, &opts)
            .expect_err("extra footer field")
            .code(),
        "invalid_footer"
    );

    // Extra unknown claim in payload is rejected.
    let mut val = serde_json::to_value(valid_ssh_claims()).expect("value");
    val.as_object_mut()
        .expect("object")
        .insert("unexpected".to_owned(), serde_json::json!(true));
    let bad_payload = serde_json::to_vec(&val).expect("json");
    let tok_bad_payload = sign_raw_for_vectors(&sk, &bad_payload, br#"{"kid":"approval-2026-12"}"#);
    assert_eq!(
        verify_token(&tok_bad_payload, &ring, &opts)
            .expect_err("unknown claim")
            .code(),
        "invalid_payload"
    );
}

#[test]
fn single_use_nonce_spend_and_cancel_semantics() {
    let mut store = InMemoryNonceStore::new();
    let now = base_time();

    // First spend succeeds; second spend fails as AlreadySpent.
    spend_or_err(&mut store, "jti-00000000000000000001", "grant-1", now).expect("first spend");
    assert_eq!(
        spend_or_err(&mut store, "jti-00000000000000000001", "grant-2", now)
            .expect_err("replay rejected"),
        TokenError::AlreadySpent
    );

    // Pre-spend cancel blocks subsequent spend.
    store
        .cancel("jti-00000000000000000002", "owner denied", now)
        .expect("cancel");
    assert_eq!(
        store
            .spend("jti-00000000000000000002", "grant-3", now)
            .expect("spend check"),
        SpendOutcome::Cancelled
    );
    assert_eq!(
        spend_or_err(&mut store, "jti-00000000000000000002", "grant-3", now)
            .expect_err("cancelled rejected"),
        TokenError::Cancelled
    );
}

#[test]
fn grant_scope_claim_validation_and_backwards_compatibility() {
    let (sk, ring) = keyring_with_primary();
    let opts = VerifyOptions::new("prod-cluster", base_time() + Duration::seconds(5));

    // Backwards compatibility: default claims omit grant_scope, thread_id, and target_threads.
    let legacy = valid_ssh_claims();
    let legacy_json = serde_json::to_value(&legacy).expect("serialize legacy");
    assert!(legacy_json.get("grant_scope").is_none());
    assert!(legacy_json.get("thread_id").is_none());
    assert!(legacy_json.get("target_threads").is_none());
    let decoded_legacy: TokenClaims = serde_json::from_value(legacy_json).expect("decode legacy");
    assert_eq!(decoded_legacy.grant_scope, None);
    assert_eq!(decoded_legacy.thread_id, None);
    assert_eq!(decoded_legacy.target_threads, None);

    // Valid: explicit thread scope without thread_id.
    let mut thread_no_id = valid_ssh_claims();
    thread_no_id.grant_scope = Some(GrantScope::Thread);
    let tok = sign_token(&sk, "approval-2026-12", &thread_no_id).expect("sign thread no id");
    let verified = verify_token(&tok, &ring, &opts).expect("verify thread no id");
    assert_eq!(verified.claims.grant_scope, Some(GrantScope::Thread));
    assert_eq!(verified.claims.thread_id, None);

    // Valid: explicit thread scope with valid thread_id.
    let mut thread_with_id = valid_ssh_claims();
    thread_with_id.grant_scope = Some(GrantScope::Thread);
    thread_with_id.thread_id = Some("thread-alpha-01".to_owned());
    let tok = sign_token(&sk, "approval-2026-12", &thread_with_id).expect("sign thread with id");
    let verified = verify_token(&tok, &ring, &opts).expect("verify thread with id");
    assert_eq!(
        verified.claims.thread_id.as_deref(),
        Some("thread-alpha-01")
    );

    // Valid: None scope with valid thread_id.
    let mut none_with_id = valid_ssh_claims();
    none_with_id.thread_id = Some("t".repeat(128));
    let tok = sign_token(&sk, "approval-2026-12", &none_with_id).expect("sign 128-char thread_id");
    verify_token(&tok, &ring, &opts).expect("verify 128-char thread_id");

    // Valid: thread_and_children with thread_id.
    let mut children = valid_ssh_claims();
    children.grant_scope = Some(GrantScope::ThreadAndChildren);
    children.thread_id = Some("thread-parent-1".to_owned());
    let tok = sign_token(&sk, "approval-2026-12", &children).expect("sign thread_and_children");
    let verified = verify_token(&tok, &ring, &opts).expect("verify thread_and_children");
    assert_eq!(
        verified.claims.grant_scope,
        Some(GrantScope::ThreadAndChildren)
    );
    assert_eq!(
        verified.claims.thread_id.as_deref(),
        Some("thread-parent-1")
    );

    // Valid: thread_to_thread with 1..=16 unique target_threads.
    let mut t2t = valid_ssh_claims();
    t2t.grant_scope = Some(GrantScope::ThreadToThread);
    t2t.thread_id = Some("thread-source-1".to_owned());
    t2t.target_threads = Some((1..=16).map(|i| format!("thread-target-{i}")).collect());
    let tok = sign_token(&sk, "approval-2026-12", &t2t).expect("sign thread_to_thread");
    let verified = verify_token(&tok, &ring, &opts).expect("verify thread_to_thread");
    assert_eq!(
        verified.claims.grant_scope,
        Some(GrantScope::ThreadToThread)
    );
    assert_eq!(
        verified.claims.target_threads.as_ref().map(Vec::len),
        Some(16)
    );

    // Invalid: target_threads on None or Thread scope.
    for scope in [None, Some(GrantScope::Thread)] {
        let mut bad = valid_ssh_claims();
        bad.grant_scope = scope;
        bad.thread_id = Some("thread-1".to_owned());
        bad.target_threads = Some(vec!["thread-2".to_owned()]);
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &bad)
                .expect_err("target_threads rejected on thread scope")
                .code(),
            "invalid_claim"
        );
    }

    // Invalid: bad thread_id values (empty, whitespace, untrimmed, >128, non-ASCII).
    let too_long = "a".repeat(129);
    for bad_tid in [
        "",
        " ",
        " leading",
        "trailing ",
        "has space",
        "has\ttab",
        "non-ascii-\u{00e9}",
        too_long.as_str(),
    ] {
        let mut bad = valid_ssh_claims();
        bad.grant_scope = Some(GrantScope::Thread);
        bad.thread_id = Some(bad_tid.to_owned());
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &bad)
                .expect_err("invalid thread_id")
                .code(),
            "invalid_claim"
        );
    }

    // Invalid: thread_and_children missing thread_id or carrying target_threads.
    let mut missing_tid = valid_ssh_claims();
    missing_tid.grant_scope = Some(GrantScope::ThreadAndChildren);
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &missing_tid)
            .expect_err("missing thread_id")
            .code(),
        "invalid_claim"
    );

    let mut children_with_targets = valid_ssh_claims();
    children_with_targets.grant_scope = Some(GrantScope::ThreadAndChildren);
    children_with_targets.thread_id = Some("thread-parent".to_owned());
    children_with_targets.target_threads = Some(vec!["thread-child".to_owned()]);
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &children_with_targets)
            .expect_err("target_threads on thread_and_children")
            .code(),
        "invalid_claim"
    );

    // Invalid: thread_to_thread missing thread_id, missing/empty/over-limit/duplicate/wildcard target_threads.
    let mut t2t_no_tid = valid_ssh_claims();
    t2t_no_tid.grant_scope = Some(GrantScope::ThreadToThread);
    t2t_no_tid.target_threads = Some(vec!["thread-b".to_owned()]);
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &t2t_no_tid)
            .expect_err("t2t missing thread_id")
            .code(),
        "invalid_claim"
    );

    let mut t2t_no_targets = valid_ssh_claims();
    t2t_no_targets.grant_scope = Some(GrantScope::ThreadToThread);
    t2t_no_targets.thread_id = Some("thread-a".to_owned());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &t2t_no_targets)
            .expect_err("t2t missing target_threads")
            .code(),
        "invalid_claim"
    );

    let mut t2t_empty = t2t_no_targets.clone();
    t2t_empty.target_threads = Some(Vec::new());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &t2t_empty)
            .expect_err("t2t empty target_threads")
            .code(),
        "invalid_claim"
    );

    let mut t2t_too_many = t2t_no_targets.clone();
    t2t_too_many.target_threads = Some((1..=17).map(|i| format!("thread-{i}")).collect());
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &t2t_too_many)
            .expect_err("t2t >16 target_threads")
            .code(),
        "invalid_claim"
    );

    let mut t2t_dup = t2t_no_targets.clone();
    t2t_dup.target_threads = Some(vec!["thread-b".to_owned(), "thread-b".to_owned()]);
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &t2t_dup)
            .expect_err("t2t duplicate target_threads")
            .code(),
        "invalid_claim"
    );

    for wildcard in ["*", "thread-*", "thread-?", "?"] {
        let mut t2t_wild = t2t_no_targets.clone();
        t2t_wild.target_threads = Some(vec![wildcard.to_owned()]);
        assert_eq!(
            sign_token(&sk, "approval-2026-12", &t2t_wild)
                .expect_err("wildcard target rejected")
                .code(),
            "invalid_claim"
        );
    }

    // Verify wire rejection when an invalid scope payload is raw-signed.
    let mut raw_bad = valid_ssh_claims();
    raw_bad.grant_scope = Some(GrantScope::ThreadToThread);
    raw_bad.thread_id = Some("thread-a".to_owned());
    raw_bad.target_threads = Some(vec!["thread-*".to_owned()]);
    let raw_tok = sign_raw_for_vectors(
        &sk,
        &serde_json::to_vec(&raw_bad).expect("json"),
        br#"{"kid":"approval-2026-12"}"#,
    );
    assert_eq!(
        verify_token(&raw_tok, &ring, &opts)
            .expect_err("raw signed wildcard rejected on verify")
            .code(),
        "invalid_claim"
    );
}

#[test]
fn db_read_allows_unbounded_duration_rejects_zero_and_overflow_and_keeps_other_caps() {
    let (sk, ring) = keyring_with_primary();
    let opts = VerifyOptions::new("prod-cluster", base_time());

    // 12h (720m), 24h (1440m), and 7d (10080m) db-read tokens succeed.
    for minutes in [720u32, 1440, 10080] {
        let mut db = valid_ssh_claims();
        db.kind = TokenKind::DbRead;
        db.nodes = None;
        db.tenant = Some("billing".to_owned());
        db.minutes = minutes;
        let tok = sign_token(&sk, "approval-2026-12", &db).expect("sign long db-read");
        let verified = verify_token(&tok, &ring, &opts).expect("verify long db-read");
        assert_eq!(verified.claims.minutes, minutes);
    }

    // 0 minutes rejected for db-read.
    let mut db_zero = valid_ssh_claims();
    db_zero.kind = TokenKind::DbRead;
    db_zero.nodes = None;
    db_zero.tenant = Some("billing".to_owned());
    db_zero.minutes = 0;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &db_zero)
            .expect_err("0-minute db-read rejected")
            .code(),
        "invalid_claim"
    );

    // Overflow past RFC 3339 year 9999 rejected for db-read on both sign and raw verify.
    let mut db_overflow = valid_ssh_claims();
    db_overflow.kind = TokenKind::DbRead;
    db_overflow.nodes = None;
    db_overflow.tenant = Some("billing".to_owned());
    db_overflow.minutes = u32::MAX;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &db_overflow)
            .expect_err("overflow db-read rejected on sign")
            .code(),
        "invalid_claim"
    );
    let raw_overflow = sign_raw_for_vectors(
        &sk,
        &serde_json::to_vec(&db_overflow).expect("json"),
        br#"{"kid":"approval-2026-12"}"#,
    );
    assert_eq!(
        verify_token(&raw_overflow, &ring, &opts)
            .expect_err("overflow db-read rejected on verify")
            .code(),
        "invalid_claim"
    );

    // Other token kinds remain capped at 60 minutes.
    let mut ssh_over = valid_ssh_claims();
    ssh_over.minutes = 61;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &ssh_over)
            .expect_err("61m ssh rejected")
            .code(),
        "invalid_claim"
    );

    let mut secret_over = valid_ssh_claims();
    secret_over.kind = TokenKind::CloudwardenSecret;
    secret_over.nodes = None;
    secret_over.secret = Some("app/key".to_owned());
    secret_over.minutes = 61;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &secret_over)
            .expect_err("61m cloudwarden-secret rejected")
            .code(),
        "invalid_claim"
    );

    let mut gws_over = valid_ssh_claims();
    gws_over.kind = TokenKind::GwsToken;
    gws_over.nodes = None;
    gws_over.account = Some("ops@example.com".to_owned());
    gws_over.scope = Some(GwsScope::ReadOnly);
    gws_over.minutes = 61;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &gws_over)
            .expect_err("61m gws-token rejected")
            .code(),
        "invalid_claim"
    );

    let mut aws_over = valid_ssh_claims();
    aws_over.kind = TokenKind::AwsSsoRead;
    aws_over.nodes = None;
    aws_over.aws_account_id = Some("123456789012".to_owned());
    aws_over.aws_role = Some("ReadOnlyAccess".to_owned());
    aws_over.minutes = 61;
    assert_eq!(
        sign_token(&sk, "approval-2026-12", &aws_over)
            .expect_err("61m aws-sso-read rejected")
            .code(),
        "invalid_claim"
    );
}
