//! Integration tests for `keywarden-issuer` library and CLI binary.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use keywarden_issuer::{
    build_cancel_record, format_keyring_snippet, issue_token, parse_keyring_json,
    verify_with_keyring, AuditEvent, CancelRecord, EncryptedFileKey, IssueRequest, IssuerError,
    KdfParams, PublicKeyMetadata, SigningKeyBackend, DEFAULT_BREAK_GLASS_ISS,
};
use keywarden_token::{GrantScope, GwsScope, TokenClaims, TokenKind, MIN_JTI_LEN};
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
fn cli_t3_ssh_reads_evidence_after_the_passphrase() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use keywarden_token::format_utc_rfc3339;
    use serde_json::json;
    use time::Duration;

    let dir = tempdir().unwrap();
    let key_path = dir.path().join("issuer.key");
    let evidence_key_path = dir.path().join("agent-resource.pub");
    let passphrase = "fixture-only-passphrase";
    let meta = EncryptedFileKey::generate_and_save(
        &key_path,
        "fixture-key",
        "fixture-issuer",
        passphrase,
        fast_kdf(),
    )
    .unwrap();
    let evidence_signer = SigningKey::from_bytes(&[18; 32]);
    fs::write(
        &evidence_key_path,
        hex::encode(evidence_signer.verifying_key().to_bytes()),
    )
    .unwrap();
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let mut payload = json!({
        "aud": "keywarden:cli-fixture",
        "decision_id": "original-decision-id",
        "command_id": "8bc864b2-595f-4e31-8a77-e9498fc03ac4",
        "decision": "allow",
        "approver": "fixture-owner",
        "pod": "worker-pod",
        "session": "worker-session",
        "thread_id": "worker-thread",
        "request_id": "ssh-request",
        "kind": "ssh",
        "nodes": ["node-a"],
        "minutes": 5,
        "key_fp": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "decided_at": format_utc_rfc3339(now).unwrap(),
        "expires_at": format_utc_rfc3339(now + Duration::minutes(10)).unwrap(),
    });
    let invoke = |payload: &serde_json::Value| {
        let payload = serde_json::to_vec(payload).unwrap();
        let signature =
            evidence_signer.sign(&[b"keywarden:t3-ssh-decision:v1\0", &payload[..]].concat());
        let envelope = json!({
            "payload": URL_SAFE_NO_PAD.encode(payload),
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_keywarden-issuer"))
            .arg("issue-t3-ssh")
            .arg("--key-file")
            .arg(&key_path)
            .arg("--evidence-key-file")
            .arg(&evidence_key_path)
            .args(["--aud", "keywarden:cli-fixture", "--passphrase-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{passphrase}\n{envelope}").unwrap();
        child.wait_with_output().unwrap()
    };

    let output = invoke(&payload);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let keyring = parse_keyring_json(&format_keyring_snippet(&meta).unwrap()).unwrap();
    let token = String::from_utf8(output.stdout).unwrap();
    let verified =
        verify_with_keyring(token.trim(), &keyring, "keywarden:cli-fixture", now).unwrap();
    assert_eq!(verified.claims.request_id.as_deref(), Some("ssh-request"));

    payload["decision"] = json!("deny");
    let denied = invoke(&payload);
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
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

    // 7. aws-sso-read
    let mut aws_req = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-005".to_owned(),
        "sess-005".to_owned(),
        TokenKind::AwsSsoRead,
        30,
    );
    aws_req.aws_account_id = Some("123456789012".to_owned());
    aws_req.aws_role = Some("ReadOnlyAudit".to_owned());
    aws_req.aws_region = Some("us-east-1".to_owned());
    aws_req.now = Some(now);
    requests.push(aws_req);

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

    // Check the JSONL audit file has 7 lines with counters 1..=7 and no passphrase.
    let audit_content = fs::read_to_string(&audit_path).expect("read audit log");
    assert!(!audit_content.contains(passphrase));
    let events: Vec<AuditEvent> = audit_content
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse audit event"))
        .collect();
    assert_eq!(events.len(), 7);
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

#[cfg(unix)]
#[test]
fn symlink_key_mode_0700_and_dangling_symlink_are_rejected() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("real.key.json");
    let link_path = dir.path().join("link.key.json");
    let dangling_path = dir.path().join("dangling.key.json");
    let passphrase = "symlink-test-passphrase";

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-sym",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");

    // Symlink to a valid key file must be rejected on both unlock and pubkey.
    symlink(&key_path, &link_path).expect("create symlink");
    let unlock_sym_err = EncryptedFileKey::unlock(&link_path, passphrase)
        .expect_err("symlink key file must be rejected on unlock");
    assert!(matches!(unlock_sym_err, IssuerError::InvalidKeyFile(_)));

    let pubkey_sym_err = EncryptedFileKey::read_public_metadata(&link_path)
        .expect_err("symlink key file must be rejected on read_public_metadata");
    assert!(matches!(pubkey_sym_err, IssuerError::InvalidKeyFile(_)));

    // Mode 0o700 (owner-execute bit set) must be rejected on both unlock and pubkey.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let unlock_700_err = EncryptedFileKey::unlock(&key_path, passphrase)
        .expect_err("0700 key file must be rejected on unlock");
    assert!(matches!(
        unlock_700_err,
        IssuerError::InsecureKeyFilePermissions { mode: 0o700, .. }
    ));
    let pubkey_700_err = EncryptedFileKey::read_public_metadata(&key_path)
        .expect_err("0700 key file must be rejected on read_public_metadata");
    assert!(matches!(
        pubkey_700_err,
        IssuerError::InsecureKeyFilePermissions { mode: 0o700, .. }
    ));

    // Dangling symlink must be rejected by generate_and_save without creating its target.
    let nonexistent_target = dir.path().join("never-created.json");
    symlink(&nonexistent_target, &dangling_path).expect("create dangling symlink");
    let dangling_err = EncryptedFileKey::generate_and_save(
        &dangling_path,
        "bg-dangling",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect_err("dangling symlink must be rejected by generate_and_save");
    assert!(matches!(dangling_err, IssuerError::KeyFileExists(_)));
    assert!(
        !nonexistent_target.exists(),
        "dangling symlink target must not be created"
    );
}

#[test]
fn aad_boundary_collision_between_kid_and_iss_fails_decryption() {
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("aad-collision.key.json");
    let passphrase = "aad-boundary-passphrase";

    EncryptedFileKey::generate_and_save(&key_path, "a:b", "c", passphrase, fast_kdf())
        .expect("generate key");

    // Verify original envelope unlocks cleanly.
    let unlocked = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock original");
    assert_eq!(unlocked.kid(), "a:b");
    assert_eq!(unlocked.iss(), "c");

    // Shift the colon boundary from kid="a:b", iss="c" to kid="a", iss="b:c".
    let raw = fs::read_to_string(&key_path).expect("read key file");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("parse envelope json");
    doc["kid"] = serde_json::Value::String("a".to_owned());
    doc["iss"] = serde_json::Value::String("b:c".to_owned());
    fs::write(
        &key_path,
        serde_json::to_vec_pretty(&doc).expect("serialise tampered envelope"),
    )
    .expect("write tampered envelope");

    let err = EncryptedFileKey::unlock(&key_path, passphrase)
        .expect_err("AAD boundary shift must fail AEAD decryption");
    assert!(matches!(err, IssuerError::DecryptionFailed));
}

#[test]
fn concurrent_audit_writers_produce_strictly_monotonic_counters() {
    use std::sync::Arc;
    use std::thread;

    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("concurrent.key.json");
    let audit_path = Arc::new(dir.path().join("concurrent-audit.jsonl"));
    let passphrase = "concurrent-test-passphrase";

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-conc",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");

    let backend = Arc::new(EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key"));
    let threads = 6usize;
    let per_thread = 5usize;
    let total = threads * per_thread;

    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let backend = Arc::clone(&backend);
        let audit_path = Arc::clone(&audit_path);
        handles.push(thread::spawn(move || {
            let mut counters = Vec::with_capacity(per_thread);
            for i in 0..per_thread {
                let mut req = IssueRequest::new(
                    "keywarden:conc-test".to_owned(),
                    "owner-1".to_owned(),
                    format!("pod-{t}-{i}"),
                    format!("sess-{t}-{i}"),
                    TokenKind::DbRead,
                    15,
                );
                req.tenant = Some("analytics".to_owned());
                let issued =
                    issue_token(backend.as_ref(), &req, Some(audit_path.as_path())).expect("issue");
                counters.push(issued.audit.counter);
            }
            counters
        }));
    }

    let mut returned_counters = Vec::with_capacity(total);
    for handle in handles {
        returned_counters.extend(handle.join().expect("join writer thread"));
    }
    returned_counters.sort_unstable();
    let expected: Vec<u64> = (1..=(total as u64)).collect();
    assert_eq!(returned_counters, expected);

    // Every line on disk must parse cleanly and hold strictly monotonic 1..=total counters.
    let content = fs::read_to_string(audit_path.as_path()).expect("read audit log");
    let events: Vec<AuditEvent> = content
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse audit line"))
        .collect();
    assert_eq!(events.len(), total);
    let disk_counters: Vec<u64> = events.iter().map(|e| e.counter).collect();
    assert_eq!(disk_counters, expected);
}

#[test]
fn corrupt_earlier_audit_line_and_non_monotonic_counter_are_rejected() {
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("audit-check.key.json");
    let audit_path = dir.path().join("corrupt-audit.jsonl");
    let passphrase = "audit-check-passphrase";

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-audit",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");
    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");

    let mut req = IssueRequest::new(
        "keywarden:audit-test".to_owned(),
        "owner-1".to_owned(),
        "pod-1".to_owned(),
        "sess-1".to_owned(),
        TokenKind::DbRead,
        15,
    );
    req.tenant = Some("analytics".to_owned());

    // Write two valid events first.
    issue_token(&backend, &req, Some(&audit_path)).expect("issue 1");
    issue_token(&backend, &req, Some(&audit_path)).expect("issue 2");

    let original = fs::read_to_string(&audit_path).expect("read audit");
    let lines: Vec<&str> = original.lines().collect();
    assert_eq!(lines.len(), 2);

    // Corrupt line 1 while keeping line 2 valid JSON.
    let corrupted = format!("not-valid-json\n{}\n", lines[1]);
    fs::write(&audit_path, corrupted).expect("write corrupt audit");
    let err = issue_token(&backend, &req, Some(&audit_path))
        .expect_err("corrupt earlier audit line must be rejected");
    assert!(matches!(err, IssuerError::AuditLog(_)));

    // Non-monotonic counter (2 followed by 1).
    let non_monotonic = format!("{}\n{}\n", lines[1], lines[0]);
    fs::write(&audit_path, non_monotonic).expect("write non-monotonic audit");
    let err = issue_token(&backend, &req, Some(&audit_path))
        .expect_err("non-monotonic audit counters must be rejected");
    assert!(matches!(err, IssuerError::AuditLog(_)));
}

#[cfg(unix)]
#[test]
fn symlink_audit_file_is_rejected() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("sym-audit.key.json");
    let real_audit = dir.path().join("real-audit.jsonl");
    let link_audit = dir.path().join("link-audit.jsonl");
    let passphrase = "sym-audit-passphrase";

    EncryptedFileKey::generate_and_save(
        &key_path,
        "bg-sym-audit",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");
    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");

    fs::write(&real_audit, "").expect("create real audit file");
    symlink(&real_audit, &link_audit).expect("create audit symlink");

    let mut req = IssueRequest::new(
        "keywarden:audit-sym".to_owned(),
        "owner-1".to_owned(),
        "pod-1".to_owned(),
        "sess-1".to_owned(),
        TokenKind::DbRead,
        15,
    );
    req.tenant = Some("analytics".to_owned());

    let err = issue_token(&backend, &req, Some(&link_audit))
        .expect_err("symlink audit file must be rejected");
    assert!(matches!(err, IssuerError::AuditLog(_)));
}

#[test]
fn keyring_rejects_conflicting_encodings_and_duplicate_kid() {
    let dir = tempdir().expect("create temp dir");
    let key1_path = dir.path().join("k1.json");
    let key2_path = dir.path().join("k2.json");

    let meta1 = EncryptedFileKey::generate_and_save(
        &key1_path,
        "kid-1",
        DEFAULT_BREAK_GLASS_ISS,
        "pass-1",
        fast_kdf(),
    )
    .expect("generate key 1");
    let meta2 = EncryptedFileKey::generate_and_save(
        &key2_path,
        "kid-2",
        DEFAULT_BREAK_GLASS_ISS,
        "pass-2",
        fast_kdf(),
    )
    .expect("generate key 2");

    // Matching hex and base64url on the same entry succeeds.
    let matching_json = serde_json::json!({
        "keys": [{
            "kid": meta1.kid,
            "iss": meta1.iss,
            "public_key_hex": meta1.public_key_hex,
            "public_key_base64url": meta1.public_key_base64url
        }]
    })
    .to_string();
    assert!(parse_keyring_json(&matching_json).is_ok());

    // Conflicting hex and base64url on the same entry fails.
    let conflicting_json = serde_json::json!({
        "keys": [{
            "kid": meta1.kid,
            "iss": meta1.iss,
            "public_key_hex": meta1.public_key_hex,
            "public_key_base64url": meta2.public_key_base64url
        }]
    })
    .to_string();
    let conflict_err = parse_keyring_json(&conflicting_json)
        .expect_err("conflicting hex and base64url must be rejected");
    assert!(matches!(conflict_err, IssuerError::InvalidKeyRing(_)));

    // Duplicate kid entries fail instead of silently overwriting.
    let duplicate_json = serde_json::json!({
        "keys": [
            {
                "kid": "dup-kid",
                "iss": meta1.iss,
                "public_key_hex": meta1.public_key_hex
            },
            {
                "kid": "dup-kid",
                "iss": meta2.iss,
                "public_key_hex": meta2.public_key_hex
            }
        ]
    })
    .to_string();
    let dup_err = parse_keyring_json(&duplicate_json).expect_err("duplicate kid must be rejected");
    assert!(matches!(dup_err, IssuerError::InvalidKeyRing(_)));
}

#[test]
fn cli_verify_supports_token_stdin() {
    let bin = env!("CARGO_BIN_EXE_keywarden-issuer");
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("stdin-verify.key.json");
    let keyring_path = dir.path().join("stdin-keyring.json");
    let passphrase = "stdin-verify-passphrase";

    let meta = EncryptedFileKey::generate_and_save(
        &key_path,
        "cli-stdin-1",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");
    let keyring_json = format_keyring_snippet(&meta).expect("format keyring");
    fs::write(&keyring_path, keyring_json).expect("write keyring");

    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");
    let mut req = IssueRequest::new(
        "keywarden:stdin-test".to_owned(),
        "owner-1".to_owned(),
        "pod-stdin".to_owned(),
        "sess-stdin".to_owned(),
        TokenKind::DbRead,
        15,
    );
    req.tenant = Some("analytics".to_owned());
    let issued = issue_token(&backend, &req, None).expect("issue token");

    let mut verify_child = Command::new(bin)
        .args([
            "verify",
            "--token-stdin",
            "--keyring",
            keyring_path.to_str().expect("utf8 path"),
            "--aud",
            "keywarden:stdin-test",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify --token-stdin");
    verify_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{}\n", issued.token).as_bytes())
        .expect("write token to stdin");
    let verify_out = verify_child.wait_with_output().expect("wait verify");
    assert!(
        verify_out.status.success(),
        "verify --token-stdin failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let claims: TokenClaims =
        serde_json::from_slice(&verify_out.stdout).expect("parse verify stdout");
    assert_eq!(claims.jti, issued.claims.jti);
    assert_eq!(claims.tenant.as_deref(), Some("analytics"));
}

#[test]
fn issue_and_verify_all_three_grant_scopes_via_lib_and_cli() {
    let bin = env!("CARGO_BIN_EXE_keywarden-issuer");
    let dir = tempdir().expect("create temp dir");
    let key_path = dir.path().join("scope-key.json");
    let keyring_path = dir.path().join("scope-keyring.json");
    let passphrase = "scope-test-passphrase";

    let meta = EncryptedFileKey::generate_and_save(
        &key_path,
        "cli-scope-1",
        DEFAULT_BREAK_GLASS_ISS,
        passphrase,
        fast_kdf(),
    )
    .expect("generate key");
    let keyring_json = format_keyring_snippet(&meta).expect("format keyring");
    fs::write(&keyring_path, &keyring_json).expect("write keyring");
    let keyring = parse_keyring_json(&keyring_json).expect("parse keyring");
    let backend = EncryptedFileKey::unlock(&key_path, passphrase).expect("unlock key");
    let now = OffsetDateTime::now_utc();
    let aud = "keywarden:scope-test";

    // Library round-trip for all 3 scopes.
    let mut r_thread = IssueRequest::new(
        aud.to_owned(),
        "owner-1".to_owned(),
        "pod-1".to_owned(),
        "sess-1".to_owned(),
        TokenKind::Ssh,
        20,
    );
    r_thread.nodes = Some(vec!["node-a".to_owned()]);
    r_thread.grant_scope = Some(GrantScope::Thread);
    r_thread.thread_id = Some("thread-1".to_owned());
    r_thread.now = Some(now);
    let issued_thread = issue_token(&backend, &r_thread, None).expect("issue thread scope");
    let verified = verify_with_keyring(&issued_thread.token, &keyring, aud, now).expect("verify");
    assert_eq!(verified.claims.grant_scope, Some(GrantScope::Thread));
    assert_eq!(verified.claims.thread_id.as_deref(), Some("thread-1"));
    assert_eq!(verified.claims.target_threads, None);

    let mut r_children = r_thread.clone();
    r_children.grant_scope = Some(GrantScope::ThreadAndChildren);
    r_children.thread_id = Some("thread-parent".to_owned());
    let issued_children =
        issue_token(&backend, &r_children, None).expect("issue thread_and_children");
    let verified = verify_with_keyring(&issued_children.token, &keyring, aud, now).expect("verify");
    assert_eq!(
        verified.claims.grant_scope,
        Some(GrantScope::ThreadAndChildren)
    );
    assert_eq!(verified.claims.thread_id.as_deref(), Some("thread-parent"));

    let mut r_t2t = r_thread.clone();
    r_t2t.grant_scope = Some(GrantScope::ThreadToThread);
    r_t2t.thread_id = Some("thread-src".to_owned());
    r_t2t.target_threads = Some(vec!["thread-dst-1".to_owned(), "thread-dst-2".to_owned()]);
    let issued_t2t = issue_token(&backend, &r_t2t, None).expect("issue thread_to_thread");
    let verified = verify_with_keyring(&issued_t2t.token, &keyring, aud, now).expect("verify");
    assert_eq!(
        verified.claims.grant_scope,
        Some(GrantScope::ThreadToThread)
    );
    assert_eq!(verified.claims.thread_id.as_deref(), Some("thread-src"));
    assert_eq!(
        verified.claims.target_threads,
        Some(vec!["thread-dst-1".to_owned(), "thread-dst-2".to_owned()])
    );

    let run_cli_issue = |extra_args: &[&str]| {
        let mut args = vec![
            "issue",
            "--key-file",
            key_path.to_str().expect("utf8 path"),
            "--aud",
            aud,
            "--approver",
            "owner-cli",
            "--pod",
            "pod-cli",
            "--session",
            "sess-cli",
            "--kind",
            "ssh",
            "--nodes",
            "node-1",
            "--minutes",
            "15",
            "--passphrase-stdin",
        ];
        args.extend_from_slice(extra_args);
        let mut child = Command::new(bin)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn issue");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{passphrase}\n").as_bytes())
            .expect("write passphrase");
        child.wait_with_output().expect("wait issue")
    };

    let run_cli_verify = |token: &str| -> TokenClaims {
        let out = Command::new(bin)
            .args([
                "verify",
                "--token",
                token,
                "--keyring",
                keyring_path.to_str().expect("utf8 path"),
                "--aud",
                aud,
            ])
            .output()
            .expect("run verify");
        assert!(
            out.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("parse claims")
    };

    // CLI 1: --grant-scope thread (with optional --thread-id)
    let out = run_cli_issue(&["--grant-scope", "thread", "--thread-id", "t-only"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tok = String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let claims = run_cli_verify(&tok);
    assert_eq!(claims.grant_scope, Some(GrantScope::Thread));
    assert_eq!(claims.thread_id.as_deref(), Some("t-only"));
    assert_eq!(claims.target_threads, None);

    // CLI 2: --grant-scope thread-and-children
    let out = run_cli_issue(&[
        "--grant-scope",
        "thread-and-children",
        "--thread-id",
        "t-parent",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tok = String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let claims = run_cli_verify(&tok);
    assert_eq!(claims.grant_scope, Some(GrantScope::ThreadAndChildren));
    assert_eq!(claims.thread_id.as_deref(), Some("t-parent"));
    assert_eq!(claims.target_threads, None);

    // CLI 3: --grant-scope thread-to-thread with repeatable --target-thread
    let out = run_cli_issue(&[
        "--grant-scope",
        "thread-to-thread",
        "--thread-id",
        "t-src",
        "--target-thread",
        "t-dst-a",
        "--target-thread",
        "t-dst-b",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tok = String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    let claims = run_cli_verify(&tok);
    assert_eq!(claims.grant_scope, Some(GrantScope::ThreadToThread));
    assert_eq!(claims.thread_id.as_deref(), Some("t-src"));
    assert_eq!(
        claims.target_threads,
        Some(vec!["t-dst-a".to_owned(), "t-dst-b".to_owned()])
    );

    // Negative CLI cases: rejected before signing.
    let bad_missing_tid = run_cli_issue(&["--grant-scope", "thread-and-children"]);
    assert!(!bad_missing_tid.status.success());

    let bad_target_on_thread = run_cli_issue(&[
        "--grant-scope",
        "thread",
        "--thread-id",
        "t-1",
        "--target-thread",
        "t-2",
    ]);
    assert!(!bad_target_on_thread.status.success());

    let bad_target_on_children = run_cli_issue(&[
        "--grant-scope",
        "thread-and-children",
        "--thread-id",
        "t-1",
        "--target-thread",
        "t-2",
    ]);
    assert!(!bad_target_on_children.status.success());

    let bad_t2t_missing_target =
        run_cli_issue(&["--grant-scope", "thread-to-thread", "--thread-id", "t-1"]);
    assert!(!bad_t2t_missing_target.status.success());
}
