//! Integration tests for `keywarden-issuer` library and CLI binary.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use keywarden_issuer::{
    build_cancel_record, format_keyring_snippet, issue_token, parse_keyring_json,
    verify_with_keyring, AuditEvent, CancelRecord, EncryptedFileKey, IssueRequest, IssuerError,
    KdfParams, PublicKeyMetadata, SigningKeyBackend, DEFAULT_BREAK_GLASS_ISS,
};
use keywarden_token::{GwsScope, TokenClaims, TokenKind, MIN_JTI_LEN};
use tempfile::tempdir;
use time::OffsetDateTime;

fn fast_kdf() -> KdfParams {
    KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    }
}

#[test]
fn encrypted_key_round_trip_and_pubkey_without_passphrase() {
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("break-glass.key.json");
    let passphrase = "correct horse battery staple";

    let meta = EncryptedFileKey::generate_and_save(
        &key_path,
        "break-glass-k1",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate encrypted key");

    assert_eq!(meta.kid, "break-glass-k1");
    assert_eq!(meta.iss, "break-glass");

    // Verify file mode is 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path)
            .expect("stat key file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuse to overwrite an existing key file.
    let overwrite_err = EncryptedFileKey::generate_and_save(
        &key_path,
        "break-glass-k1",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect_err("must not overwrite existing key");
    assert!(matches!(overwrite_err, IssuerError::KeyFileExists(_)));

    // Read public metadata without needing the passphrase.
    let read_meta =
        EncryptedFileKey::read_public_metadata(&key_path).expect("read public metadata");
    assert_eq!(read_meta, meta);

    // Unlock with the right passphrase.
    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");
    assert_eq!(backend.kid(), "break-glass-k1");
    assert_eq!(backend.iss(), "break-glass");
    assert_eq!(
        hex::encode(backend.verifying_key().to_bytes()),
        meta.public_key_hex
    );

    // Debug output must redact the secret seed.
    let debug_str = format!("{backend:?}");
    assert!(debug_str.contains("[REDACTED]"));
}

#[test]
fn wrong_passphrase_and_tampered_header_fail() {
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("key.json");

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-1",
        DEFAULT_BREAK_GLASS_ISS,
        "right-passphrase",
        fast_kdf(),
    )
    .expect("generate key");

    let err = EncryptedFileKey::unlock(&key_path, "wrong-passphrase")
        .expect_err("wrong passphrase must fail");
    assert!(matches!(err, IssuerError::DecryptionFailed));

    // Tamper with `iss` in the envelope header; AAD check must fail decryption.
    let raw = fs::read_to_string(&key_path).expect("read key file");
    let tampered = raw.replace("\"break-glass\"", "\"approval-service\"");
    fs::write(&key_path, tampered).expect("write tampered key");
    let tamper_err = EncryptedFileKey::unlock(&key_path, "right-passphrase")
        .expect_err("tampered header must fail AEAD");
    assert!(matches!(tamper_err, IssuerError::DecryptionFailed));
}

#[cfg(unix)]
#[test]
fn insecure_file_mode_0644_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("loose.key.json");

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-loose",
        DEFAULT_BREAK_GLASS_ISS,
        "secret-pass",
        fast_kdf(),
    )
    .expect("generate key");

    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let err = EncryptedFileKey::unlock(&key_path, "secret-pass")
        .expect_err("0644 key file must be rejected");
    assert!(matches!(
        err,
        IssuerError::InsecureKeyFilePermissions { mode: 0o644, .. }
    ));
}

#[test]
fn issue_and_verify_all_six_token_kinds_with_monotonic_audit() {
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("issuer.key.json");
    let audit_path = dir.path().join("audit.jsonl");
    let passphrase = "owner-only-passphrase";

    let meta = EncryptedFileKey::generate_and_save(
        &key_path,
        "break-glass-2026",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");

    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");
    let keyring_json = format_keyring_snippet(&meta).expect("format keyring snippet");
    let keyring = parse_keyring_json(&keyring_json).expect("parse keyring snippet");

    let aud = "keywarden:staging-test";
    let now = OffsetDateTime::now_utc();

    let mut requests = Vec::new();

    // 1. ssh (with optional key fingerprint)
    let mut ssh_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-001".to_owned(),
        "sess-001".to_owned(),
        TokenKind::Ssh,
        30,
    );
    ssh_req.nodes = Some(vec!["node-a".to_owned(), "node-b".to_owned()]);
    ssh_req.key_fp = Some("SHA256:examplefingerprint123456".to_owned());
    ssh_req.now = Some(now);
    requests.push(ssh_req);

    // 2. ssh-extend
    let mut extend_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-001".to_owned(),
        "sess-001".to_owned(),
        TokenKind::SshExtend,
        45,
    );
    extend_req.nodes = Some(vec!["node-a".to_owned(), "node-b".to_owned()]);
    extend_req.now = Some(now);
    requests.push(extend_req);

    // 3. ssh-amend (minutes == 0)
    let mut amend_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-001".to_owned(),
        "sess-001".to_owned(),
        TokenKind::SshAmend,
        0,
    );
    amend_req.nodes = Some(vec!["node-c".to_owned()]);
    amend_req.now = Some(now);
    requests.push(amend_req);

    // 4. db-read
    let mut db_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-002".to_owned(),
        "sess-002".to_owned(),
        TokenKind::DbRead,
        15,
    );
    db_req.tenant = Some("analytics".to_owned());
    db_req.now = Some(now);
    requests.push(db_req);

    // 5. cloudwarden-secret
    let mut secret_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-003".to_owned(),
        "sess-003".to_owned(),
        TokenKind::CloudwardenSecret,
        10,
    );
    secret_req.secret = Some("app/api-key".to_owned());
    secret_req.now = Some(now);
    requests.push(secret_req);

    // 6. gws-token
    let mut gws_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-004".to_owned(),
        "sess-004".to_owned(),
        TokenKind::GwsToken,
        20,
    );
    gws_req.account = Some("ops@example.com".to_owned());
    gws_req.scope = Some(GwsScope::ReadOnly);
    gws_req.now = Some(now);
    requests.push(gws_req);

    for (idx, req) in requests.iter().enumerate() {
        let expected_counter = (idx + 1) as u64;
        let issued = issue_token(&backend, req, Some(&audit_path)).expect("issue token");

        assert_eq!(issued.audit.counter, expected_counter);
        assert_eq!(issued.audit.kid, "break-glass-2026");
        assert_eq!(issued.audit.iss, "break-glass");
        assert_eq!(issued.audit.kind, req.kind);
        assert!(issued.claims.jti.len() >= MIN_JTI_LEN);

        let verified =
            verify_with_keyring(&issued.token, &keyring, aud, now).expect("verify token");
        assert_eq!(verified.kid, "break-glass-2026");
        assert_eq!(verified.claims, issued.claims);
    }

    // Check the JSONL audit file has 6 lines with counters 1..=6 and no passphrase.
    let audit_content = fs::read_to_string(&audit_path).expect("read audit log");
    assert!(!audit_content.contains(passphrase));
    let events: Vec<AuditEvent> = audit_content
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse audit event"))
        .collect();
    assert_eq!(events.len(), 6);
    for (idx, event) in events.iter().enumerate() {
        assert_eq!(event.counter, (idx + 1) as u64);
    }
}

#[test]
fn cancel_record_validates_and_formats() {
    let now = OffsetDateTime::now_utc();
    let rec = build_cancel_record("valid_nonce_128bits_00001", "owner cancelled", now)
        .expect("build cancel record");
    assert_eq!(rec.jti, "valid_nonce_128bits_00001");
    assert_eq!(rec.reason, "owner cancelled");
    assert!(rec.cancelled_at.ends_with('Z'));

    assert!(build_cancel_record("short", "reason", now).is_err());
    assert!(build_cancel_record("valid_nonce_128bits_00001", "", now).is_err());
}

#[test]
fn cli_end_to_end_keygen_pubkey_issue_verify_and_cancel() {
    let bin = env!("CARGO_BIN_EXE_keywarden-issuer");
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("cli-key.json");
    let keyring_path = dir.path().join("keyring.json");
    let audit_path = dir.path().join("cli-audit.jsonl");
    let passphrase = "cli-test-passphrase";

    // 1. keygen
    let mut keygen_child = Command::new(bin)
        .args([
            "keygen",
            "--out",
            key_path.to_str().expect("utf8 path"),
            "--kid",
            "cli-bg-1",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keygen");
    keygen_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{passphrase}\n").as_bytes())
        .expect("write passphrase");
    let keygen_out = keygen_child.wait_with_output().expect("wait keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );

    let keygen_json: serde_json::Value =
        serde_json::from_slice(&keygen_out.stdout).expect("parse keygen stdout");
    assert_eq!(keygen_json["kid"], "cli-bg-1");
    assert_eq!(keygen_json["iss"], "break-glass");
    fs::write(
        &keyring_path,
        serde_json::to_string_pretty(&keygen_json["keyring"]).expect("serialise keyring"),
    )
    .expect("write keyring");

    // 2. pubkey (no passphrase needed)
    let pubkey_out = Command::new(bin)
        .args([
            "pubkey",
            "--key-file",
            key_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run pubkey");
    assert!(pubkey_out.status.success());
    let pubkey_meta: PublicKeyMetadata =
        serde_json::from_slice(&pubkey_out.stdout).expect("parse pubkey stdout");
    assert_eq!(pubkey_meta.kid, "cli-bg-1");
    assert_eq!(pubkey_meta.iss, "break-glass");

    // 3. issue
    let mut issue_child = Command::new(bin)
        .args([
            "issue",
            "--key-file",
            key_path.to_str().expect("utf8 path"),
            "--aud",
            "keywarden:cli-test",
            "--approver",
            "owner-cli",
            "--pod",
            "pod-cli-1",
            "--session",
            "sess-cli-1",
            "--kind",
            "ssh",
            "--nodes",
            "node-1,node-2",
            "--minutes",
            "25",
            "--audit-file",
            audit_path.to_str().expect("utf8 path"),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn issue");
    issue_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{passphrase}\n").as_bytes())
        .expect("write passphrase");
    let issue_out = issue_child.wait_with_output().expect("wait issue");
    assert!(
        issue_out.status.success(),
        "issue failed: {}",
        String::from_utf8_lossy(&issue_out.stderr)
    );

    let token = String::from_utf8(issue_out.stdout)
        .expect("utf8 token")
        .trim()
        .to_owned();
    assert!(token.starts_with("v4.public."));

    let stderr_str = String::from_utf8(issue_out.stderr).expect("utf8 stderr");
    assert!(!stderr_str.contains(passphrase));
    let audit_event: AuditEvent =
        serde_json::from_str(stderr_str.trim()).expect("parse stderr audit json");
    assert_eq!(audit_event.counter, 1);
    assert_eq!(audit_event.kid, "cli-bg-1");
    assert_eq!(audit_event.iss, "break-glass");

    // 4. verify
    let verify_out = Command::new(bin)
        .args([
            "verify",
            "--token",
            &token,
            "--keyring",
            keyring_path.to_str().expect("utf8 path"),
            "--aud",
            "keywarden:cli-test",
        ])
        .output()
        .expect("run verify");
    assert!(
        verify_out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let claims: TokenClaims =
        serde_json::from_slice(&verify_out.stdout).expect("parse verify stdout");
    assert_eq!(claims.jti, audit_event.jti);
    assert_eq!(claims.kind, TokenKind::Ssh);
    assert_eq!(
        claims.nodes,
        Some(vec!["node-1".to_owned(), "node-2".to_owned()])
    );
    assert_eq!(claims.minutes, 25);

    // 5. cancel-record
    let cancel_out = Command::new(bin)
        .args([
            "cancel-record",
            "--jti",
            &claims.jti,
            "--reason",
            "emergency grant no longer needed",
        ])
        .output()
        .expect("run cancel-record");
    assert!(cancel_out.status.success());
    let cancel_rec: CancelRecord =
        serde_json::from_slice(&cancel_out.stdout).expect("parse cancel-record stdout");
    assert_eq!(cancel_rec.jti, claims.jti);
    assert_eq!(cancel_rec.reason, "emergency grant no longer needed");
}
