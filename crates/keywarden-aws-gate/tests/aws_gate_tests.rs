use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use keywarden_aws_gate::{
    AwsCredentials, AwsCredentialsBackend, AwsGateConfig, AwsGateError, AwsGateRequest,
    AwsGateResponse, AwsGateServer, AwsGateService, AwsProfileConfig, AwsSecretValue,
    FailureInjection, GetCredentialsRequest, HttpAwsSsoBackend, HttpAwsSsoConfig,
    InMemoryAwsBackend, SsoAccessToken, SsoTokenSource, DEFAULT_RATE_LIMIT_PER_MIN, MAX_REQ_BYTES,
};
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::watch;

fn sample_profile() -> AwsProfileConfig {
    AwsProfileConfig {
        name: "audit_ro".to_owned(),
        account_id: "123456789012".to_owned(),
        role_name: "ReadOnlyAudit".to_owned(),
        region: "us-east-1".to_owned(),
        read_only: true,
    }
}

fn current_uid() -> u32 {
    let meta = fs::metadata("/proc/self").expect("stat /proc/self");
    std::os::unix::fs::MetadataExt::uid(&meta)
}

async fn send_rpc(stream: &mut UnixStream, line: &str) -> AwsGateResponse {
    stream.write_all(line.as_bytes()).await.expect("write req");
    stream.write_all(b"\n").await.expect("write nl");
    stream.flush().await.expect("flush");
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.expect("read resp");
    assert!(n > 0, "expected non-empty JSON line response");
    serde_json::from_str(resp_line.trim()).expect("parse AwsGateResponse")
}

#[test]
fn startup_rejects_non_readonly_and_invalid_profiles() {
    let backend = Arc::new(InMemoryAwsBackend::new());

    // Fail-closed: read_only == false MUST be rejected at startup.
    let mut rw_profile = sample_profile();
    rw_profile.read_only = false;
    let err = AwsGateService::new(AwsGateConfig::new(vec![rw_profile]), backend.clone())
        .expect_err("read_only = false must fail at startup");
    assert_eq!(err.code(), "config_error");

    // Bad profile name.
    let mut bad_name = sample_profile();
    bad_name.name = "BadUpper".to_owned();
    assert_eq!(
        AwsGateService::new(AwsGateConfig::new(vec![bad_name]), backend.clone())
            .expect_err("bad name")
            .code(),
        "config_error"
    );

    // Bad account ID.
    let mut bad_acct = sample_profile();
    bad_acct.account_id = "12345".to_owned();
    assert_eq!(
        AwsGateService::new(AwsGateConfig::new(vec![bad_acct]), backend.clone())
            .expect_err("bad account_id")
            .code(),
        "config_error"
    );

    // Bad region.
    let mut bad_region = sample_profile();
    bad_region.region = "US-EAST-1".to_owned();
    assert_eq!(
        AwsGateService::new(AwsGateConfig::new(vec![bad_region]), backend.clone())
            .expect_err("bad region")
            .code(),
        "config_error"
    );

    // Duplicate (account_id, role_name).
    let p1 = sample_profile();
    let mut p2 = sample_profile();
    p2.name = "audit_ro_dup".to_owned();
    assert_eq!(
        AwsGateService::new(AwsGateConfig::new(vec![p1, p2]), backend)
            .expect_err("duplicate account/role")
            .code(),
        "config_error"
    );
}

#[tokio::test]
async fn rejects_unknown_profile_and_region_mismatch() {
    let backend = Arc::new(InMemoryAwsBackend::new());
    let service = AwsGateService::new(AwsGateConfig::new(vec![sample_profile()]), backend.clone())
        .expect("service");

    // Unknown account/role pair.
    let err = service
        .get_credentials(GetCredentialsRequest {
            account_id: "999999999999".to_owned(),
            role_name: "ReadOnlyAudit".to_owned(),
            region: None,
        })
        .await
        .expect_err("unknown account");
    assert_eq!(err.code(), "unknown_profile");

    // Unknown role in known account.
    let err = service
        .get_credentials(GetCredentialsRequest {
            account_id: "123456789012".to_owned(),
            role_name: "PowerUserAccess".to_owned(),
            region: None,
        })
        .await
        .expect_err("unknown role");
    assert_eq!(err.code(), "unknown_profile");

    // Region mismatch against allowlisted profile.
    let err = service
        .get_credentials(GetCredentialsRequest {
            account_id: "123456789012".to_owned(),
            role_name: "ReadOnlyAudit".to_owned(),
            region: Some("eu-west-1".to_owned()),
        })
        .await
        .expect_err("region mismatch");
    assert_eq!(err.code(), "invalid_request");

    // Backend must never have been called for rejected requests.
    assert!(backend.recorded_calls().is_empty());
}

#[test]
fn redacts_secrets_in_debug_and_errors() {
    let secret_key = "SUPER_SECRET_ACCESS_KEY_DO_NOT_LEAK";
    let session_tok = "SUPER_SECRET_SESSION_TOKEN_DO_NOT_LEAK";
    let sso_tok_raw = "SUPER_SECRET_SSO_BEARER_TOKEN_DO_NOT_LEAK";

    let creds = AwsCredentials {
        access_key_id: "ASIAIOSFODNN7EXAMPLE".to_owned(),
        secret_access_key: AwsSecretValue::new(secret_key),
        session_token: AwsSecretValue::new(session_tok),
        expires_at: OffsetDateTime::UNIX_EPOCH + Duration::hours(1),
        region: "us-east-1".to_owned(),
    };
    let creds_dbg = format!("{creds:?}");
    assert!(!creds_dbg.contains(secret_key));
    assert!(!creds_dbg.contains(session_tok));
    assert!(creds_dbg.contains("[REDACTED]"));

    let secret_dbg = format!("{:?}", creds.secret_access_key);
    assert!(!secret_dbg.contains(secret_key));
    assert!(secret_dbg.contains("[REDACTED]"));

    let sso_tok = SsoAccessToken::new(sso_tok_raw).expect("valid token");
    let sso_dbg = format!("{sso_tok:?}");
    assert!(!sso_dbg.contains(sso_tok_raw));
    assert!(sso_dbg.contains("[REDACTED]"));

    let src = SsoTokenSource::from_token(sso_tok);
    let src_dbg = format!("{src:?}");
    assert!(!src_dbg.contains(sso_tok_raw));
    assert!(src_dbg.contains("[REDACTED]"));

    // Invalid SSO token with embedded control char must not echo token in error.
    let bad_raw = format!("{sso_tok_raw}\r\nX-Injected: 1");
    let err = SsoAccessToken::new(bad_raw).expect_err("header injection rejected");
    assert!(!err.to_string().contains(sso_tok_raw));
}

#[test]
fn sso_token_source_caches_and_reloads_on_change() {
    let dir = TempDir::new().expect("tempdir");
    let token_path = dir.path().join("sso-token");
    fs::write(&token_path, "token-version-1\n").expect("write v1");

    let source = SsoTokenSource::from_file(&token_path);
    assert_eq!(source.load().expect("load v1").as_str(), "token-version-1");
    assert_eq!(
        source.load().expect("cached v1").as_str(),
        "token-version-1"
    );

    // Rotate token file with a different length so cache invalidates deterministically.
    fs::write(&token_path, "token-version-2-rotated\n").expect("write v2");
    assert_eq!(
        source.load().expect("load v2").as_str(),
        "token-version-2-rotated"
    );
}

#[tokio::test]
async fn enforces_30_per_minute_sliding_window_rate_limit() {
    let now_secs = Arc::new(AtomicI64::new(1_765_000_000));
    let clock_secs = Arc::clone(&now_secs);
    let clock = Arc::new(move || {
        OffsetDateTime::from_unix_timestamp(clock_secs.load(Ordering::Relaxed))
            .expect("valid timestamp")
    });

    let backend = Arc::new(InMemoryAwsBackend::new());
    let service = AwsGateService::with_clock(
        AwsGateConfig::new(vec![sample_profile()]),
        backend.clone(),
        clock,
    )
    .expect("service");

    let req = GetCredentialsRequest {
        account_id: "123456789012".to_owned(),
        role_name: "ReadOnlyAudit".to_owned(),
        region: Some("us-east-1".to_owned()),
    };

    for _ in 0..DEFAULT_RATE_LIMIT_PER_MIN {
        service
            .get_credentials(req.clone())
            .await
            .expect("within 30/min limit");
    }

    let err = service
        .get_credentials(req.clone())
        .await
        .expect_err("31st request must be rate limited");
    assert_eq!(err.code(), "rate_limited");
    assert!(err.is_retryable());
    assert_eq!(backend.recorded_calls().len(), DEFAULT_RATE_LIMIT_PER_MIN);

    // Advance 61 seconds so the sliding window clears.
    now_secs.fetch_add(61, Ordering::Relaxed);
    service
        .get_credentials(req)
        .await
        .expect("allowed after window slides");
    assert_eq!(
        backend.recorded_calls().len(),
        DEFAULT_RATE_LIMIT_PER_MIN + 1
    );
}

#[tokio::test]
async fn http_aws_sso_backend_fetches_credentials_and_redacts_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local addr");
    let sso_secret = "sso-bearer-token-do-not-leak";

    let server_task = tokio::spawn(async move {
        // Request 1: happy path returning valid roleCredentials.
        let (mut sock, _) = listener.accept().await.expect("accept 1");
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.expect("read req 1");
        let req_text = String::from_utf8_lossy(&buf[..n]);
        assert!(req_text.starts_with(
            "GET /federation/credentials?role_name=ReadOnlyAudit&account_id=123456789012 HTTP/1.1\r\n"
        ));
        assert!(req_text.contains(&format!("x-amz-sso_bearer_token: {sso_secret}\r\n")));

        let body = r#"{"roleCredentials":{"accessKeyId":"ASIAEXAMPLE123456789","secretAccessKey":"SECRET_KEY_VALUE_1","sessionToken":"SESSION_TOKEN_VALUE_1","expiration":1765003600000}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        sock.write_all(resp.as_bytes()).await.expect("write resp 1");

        // Request 2: upstream 401 containing a sensitive string that must not leak.
        let (mut sock2, _) = listener.accept().await.expect("accept 2");
        let _ = sock2.read(&mut buf).await.expect("read req 2");
        let err_body = r#"{"message":"expired token sso-bearer-token-do-not-leak"}"#;
        let resp2 = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        sock2
            .write_all(resp2.as_bytes())
            .await
            .expect("write resp 2");
    });

    let backend = HttpAwsSsoBackend::new(
        HttpAwsSsoConfig::without_tls(format!("http://{addr}")),
        SsoTokenSource::from_token(SsoAccessToken::new(sso_secret).expect("token")),
    )
    .expect("http backend");

    backend.healthz().await.expect("healthz ok");

    let creds = backend
        .get_role_credentials(&sample_profile())
        .await
        .expect("get_role_credentials");
    assert_eq!(creds.access_key_id, "ASIAEXAMPLE123456789");
    assert_eq!(creds.secret_access_key.as_str(), "SECRET_KEY_VALUE_1");
    assert_eq!(creds.session_token.as_str(), "SESSION_TOKEN_VALUE_1");
    assert_eq!(creds.expires_at.unix_timestamp(), 1_765_003_600);
    assert_eq!(creds.region, "us-east-1");

    let err = backend
        .get_role_credentials(&sample_profile())
        .await
        .expect_err("401 must fail");
    assert!(matches!(err, AwsGateError::Backend(_)));
    assert!(!err.to_string().contains(sso_secret));

    server_task.await.expect("server task");
}

#[tokio::test]
async fn unix_socket_server_end_to_end_and_security_controls() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("aws-gate.sock");
    let uid = current_uid();

    let backend = Arc::new(InMemoryAwsBackend::new());
    let service = Arc::new(
        AwsGateService::new(AwsGateConfig::new(vec![sample_profile()]), backend.clone())
            .expect("service"),
    );

    let server = AwsGateServer::bind(&sock_path, uid, Arc::clone(&service)).expect("bind server");
    let mode = fs::symlink_metadata(&sock_path)
        .expect("stat sock")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660);

    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(rx).await });

    // 1. healthz and get_credentials over Unix socket.
    let mut stream = UnixStream::connect(&sock_path).await.expect("connect");
    let health_resp = send_rpc(
        &mut stream,
        &serde_json::to_string(&AwsGateRequest::Healthz).expect("ser"),
    )
    .await;
    assert!(matches!(
        health_resp,
        AwsGateResponse::Healthz { ok: true, ref status } if status == "ok"
    ));

    let cred_req = AwsGateRequest::GetCredentials(GetCredentialsRequest {
        account_id: "123456789012".to_owned(),
        role_name: "ReadOnlyAudit".to_owned(),
        region: Some("us-east-1".to_owned()),
    });
    let cred_resp = send_rpc(&mut stream, &serde_json::to_string(&cred_req).expect("ser")).await;
    match cred_resp {
        AwsGateResponse::GetCredentials {
            ok: true,
            credentials,
        } => {
            assert_eq!(credentials.access_key_id, "ASIAIOSFODNN7EXAMPLE");
            assert_eq!(credentials.region, "us-east-1");
        }
        other => panic!("unexpected response: {other:?}"),
    }

    // 2. Backend failure propagates cleanly via healthz.
    backend.set_failures(FailureInjection {
        healthz_unavailable: Some("sso token missing".to_owned()),
        ..Default::default()
    });
    let health_err = send_rpc(
        &mut stream,
        &serde_json::to_string(&AwsGateRequest::Healthz).expect("ser"),
    )
    .await;
    assert!(matches!(
        health_err,
        AwsGateResponse::Error {
            ok: false,
            ref code,
            retryable: true,
            ..
        } if code == "backend_unavailable"
    ));
    drop(stream);

    // 3. Oversized line (> 8 KiB) rejected.
    let mut big_stream = UnixStream::connect(&sock_path).await.expect("connect big");
    let oversized = "x".repeat((MAX_REQ_BYTES as usize) + 64);
    let big_resp = send_rpc(&mut big_stream, &oversized).await;
    assert!(matches!(
        big_resp,
        AwsGateResponse::Error {
            ok: false,
            ref code,
            retryable: false,
            ..
        } if code == "invalid_request"
    ));
    drop(big_stream);

    tx.send(true).expect("shutdown");
    tokio::time::timeout(StdDuration::from_secs(5), handle)
        .await
        .expect("shutdown timely")
        .expect("join")
        .expect("serve ok");
    assert!(!sock_path.exists(), "socket unlinked on drop");
}

#[tokio::test]
async fn unix_socket_server_rejects_wrong_uid_and_preserves_replaced_inode() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("aws-gate-uid.sock");
    let wrong_uid = current_uid().wrapping_add(1);

    let backend = Arc::new(InMemoryAwsBackend::new());
    let service = Arc::new(
        AwsGateService::new(AwsGateConfig::new(vec![sample_profile()]), backend).expect("service"),
    );

    let server = AwsGateServer::bind(&sock_path, wrong_uid, service).expect("bind");
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(rx).await });

    let mut stream = UnixStream::connect(&sock_path).await.expect("connect");
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read auth err");
    assert!(n > 0);
    let resp: AwsGateResponse = serde_json::from_str(line.trim()).expect("parse err");
    assert!(matches!(
        resp,
        AwsGateResponse::Error {
            ok: false,
            ref code,
            retryable: false,
            ..
        } if code == "unauthorized_peer"
    ));
    drop(stream);

    // Replace the socket file at sock_path with a new socket before shutting down.
    // Dropping the first server must NOT unlink the replacement socket (inode check).
    let replacement_tmp = dir.path().join("replacement.sock");
    let _replacement = UnixListener::bind(&replacement_tmp).expect("bind replacement");
    fs::rename(&replacement_tmp, &sock_path).expect("replace socket");

    tx.send(true).expect("shutdown");
    handle.await.expect("join").expect("serve ok");
    assert!(
        sock_path.exists(),
        "drop must not unlink socket belonging to a newer inode"
    );
}
