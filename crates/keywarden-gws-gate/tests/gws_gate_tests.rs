//! Unit and end-to-end integration tests for `keywarden-gws-gate`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration as StdDuration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keywarden_gws_gate::{
    validate_account_name, AccessToken, ClockFn, FailureInjection, GwsAccessLevel,
    GwsAccountConfig, GwsGateConfig, GwsGateError, GwsGateServer, GwsGateService, GwsTokenExchange,
    GwsTokenResponse, HttpGwsConfig, HttpGwsTokenExchange, InMemoryGwsTokenExchange, JwtClaims,
    JwtHeader, MintTokenRequest, PrivateKeyPem, RsaSigner, ServiceAccountKeyFile,
    DEFAULT_JWT_TTL_SECS, DEFAULT_RATE_LIMIT_PER_MIN, DEFAULT_TOKEN_URI, MAX_REQ_BYTES,
};
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use serde_json::json;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::watch;

fn test_rsa_2048_pem() -> &'static str {
    static PEM: OnceLock<String> = OnceLock::new();
    PEM.get_or_init(|| {
        let mut rng = rand::thread_rng();
        let key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA-2048 key");
        key.to_pkcs8_pem(LineEnding::LF)
            .expect("encode PKCS#8 PEM")
            .to_string()
    })
}

fn test_clock(fixed: OffsetDateTime) -> (Arc<Mutex<OffsetDateTime>>, ClockFn) {
    let cell = Arc::new(Mutex::new(fixed));
    let cloned = Arc::clone(&cell);
    let clock = Arc::new(move || *cloned.lock().expect("clock lock"));
    (cell, clock)
}

fn current_uid() -> u32 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next();
            if let Some(eff) = fields.next() {
                return eff.parse::<u32>().expect("parse euid");
            }
        }
    }
    panic!("Uid line not found in /proc/self/status");
}

fn sample_account(name: &str) -> GwsAccountConfig {
    GwsAccountConfig {
        name: name.to_owned(),
        email: "alice@example.com".to_owned(),
        client_email: "svc-gws@example-project.iam.gserviceaccount.com".to_owned(),
        private_key_pem: PrivateKeyPem::new(test_rsa_2048_pem()).expect("valid PEM"),
        token_uri: DEFAULT_TOKEN_URI.to_owned(),
        readonly_scopes: vec![
            "https://www.googleapis.com/auth/gmail.readonly".to_owned(),
            "https://www.googleapis.com/auth/calendar.readonly".to_owned(),
        ],
        readwrite_scopes: vec![
            "https://www.googleapis.com/auth/gmail.modify".to_owned(),
            "https://www.googleapis.com/auth/calendar".to_owned(),
        ],
    }
}

async fn send_rpc(stream: &mut UnixStream, req: &serde_json::Value) -> serde_json::Value {
    let mut payload = serde_json::to_vec(req).expect("serialise request");
    payload.push(b'\n');
    stream.write_all(&payload).await.expect("write request");
    stream.flush().await.expect("flush request");

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read response");
    assert!(n > 0, "expected non-empty JSON response");
    serde_json::from_str(&line).expect("parse response JSON")
}

// ---------------------------------------------------------------------------
// 1. Account name validation, unknown account, empty scopes, JSON key loading
// ---------------------------------------------------------------------------

#[test]
fn account_name_validation_rules() {
    assert!(validate_account_name("a").is_ok());
    assert!(validate_account_name("work-mail_01").is_ok());
    assert!(validate_account_name(&format!("a{}", "b".repeat(31))).is_ok());

    assert!(validate_account_name("").is_err());
    assert!(validate_account_name(&format!("a{}", "b".repeat(32))).is_err());
    assert!(validate_account_name("Uppercase").is_err());
    assert!(validate_account_name("0leading-digit").is_err());
    assert!(validate_account_name("-leading-dash").is_err());
    assert!(validate_account_name("_leading_underscore").is_err());
    assert!(validate_account_name("has.dot").is_err());
    assert!(validate_account_name("has space").is_err());
    assert!(validate_account_name("has/slash").is_err());
}

#[tokio::test]
async fn unknown_account_and_empty_scope_list_fail_closed() {
    let mut readonly_only = sample_account("ro_only");
    readonly_only.readwrite_scopes.clear();

    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    let svc = GwsGateService::new(GwsGateConfig::new(vec![readonly_only]), exchange.clone())
        .expect("build service");

    let unknown_err = svc
        .mint_token(MintTokenRequest {
            account: "missing".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect_err("unknown account must fail");
    assert!(matches!(unknown_err, GwsGateError::UnknownAccount(_)));
    assert_eq!(unknown_err.code(), "unknown_account");
    assert!(!unknown_err.is_retryable());

    let scope_err = svc
        .mint_token(MintTokenRequest {
            account: "ro_only".to_owned(),
            access: GwsAccessLevel::ReadWrite,
        })
        .await
        .expect_err("empty scope list must fail");
    assert!(matches!(scope_err, GwsGateError::ScopeDenied(_)));
    assert_eq!(scope_err.code(), "scope_denied");
    assert!(!scope_err.is_retryable());

    assert!(
        exchange.captured_assertions().is_empty(),
        "failed checks must not call token exchange"
    );
}

#[test]
fn service_account_json_key_file_loading() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("sa.json");

    let payload = json!({
        "type": "service_account",
        "project_id": "example-project",
        "client_email": "sa-test@example-project.iam.gserviceaccount.com",
        "private_key": test_rsa_2048_pem(),
    });
    fs::write(&key_path, serde_json::to_vec(&payload).expect("json")).expect("write key file");

    let acct = GwsAccountConfig::from_service_account_file(
        "primary",
        "user@example.com",
        &key_path,
        vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
        vec![],
    )
    .expect("load service account file");

    assert_eq!(acct.name, "primary");
    assert_eq!(acct.email, "user@example.com");
    assert_eq!(
        acct.client_email,
        "sa-test@example-project.iam.gserviceaccount.com"
    );
    assert_eq!(acct.token_uri, DEFAULT_TOKEN_URI);

    let custom_json = json!({
        "client_email": "sa-custom@example-project.iam.gserviceaccount.com",
        "private_key": test_rsa_2048_pem(),
        "token_uri": "https://oauth2.example.org/token"
    })
    .to_string();
    let parsed = ServiceAccountKeyFile::from_json_str(&custom_json).expect("parse custom JSON");
    assert_eq!(
        parsed.resolved_token_uri(),
        "https://oauth2.example.org/token"
    );
}

#[test]
fn duplicate_account_names_rejected() {
    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    let err = GwsGateService::new(
        GwsGateConfig::new(vec![sample_account("dup"), sample_account("dup")]),
        exchange,
    )
    .expect_err("duplicate account names must fail");
    assert!(matches!(err, GwsGateError::Config(_)));
}

// ---------------------------------------------------------------------------
// 2. Real RSA-2048 RS256 JWT signing and verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_rsa_2048_rs256_jwt_signing_and_verification() {
    let fixed_now = OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("timestamp");
    let (_cell, clock) = test_clock(fixed_now);

    let acct = sample_account("work");
    let signer = RsaSigner::from_pkcs8_pem(&acct.private_key_pem).expect("parse signer");
    let public_key_der = signer.public_key_der().to_vec();

    let exchange = Arc::new(InMemoryGwsTokenExchange::with_response(
        "ya29.real-minted-token",
        3599,
    ));
    let svc = GwsGateService::with_clock(
        GwsGateConfig::new(vec![acct.clone()]),
        exchange.clone(),
        clock,
    )
    .expect("build service");

    let resp = svc
        .mint_token(MintTokenRequest {
            account: "work".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect("mint token");

    assert_eq!(resp.access_token.as_str(), "ya29.real-minted-token");
    assert_eq!(resp.expires_at, fixed_now + Duration::seconds(3599));
    assert_eq!(resp.scopes, acct.readonly_scopes);

    let captured = exchange.captured_assertions();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].token_uri, DEFAULT_TOKEN_URI);

    let parts: Vec<&str> = captured[0].assertion.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");

    let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("decode header");
    let header: JwtHeader = serde_json::from_slice(&header_bytes).expect("parse header JSON");
    assert_eq!(header.alg, "RS256");
    assert_eq!(header.typ, "JWT");

    let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("decode claims");
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes).expect("parse claims JSON");
    assert_eq!(claims.iss, acct.client_email);
    assert_eq!(claims.sub, acct.email);
    assert_eq!(claims.scope, acct.readonly_scopes.join(" "));
    assert_eq!(claims.aud, DEFAULT_TOKEN_URI);
    assert_eq!(claims.iat, fixed_now.unix_timestamp());
    assert_eq!(
        claims.exp,
        fixed_now.unix_timestamp() + DEFAULT_JWT_TTL_SECS
    );

    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("decode signature");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &public_key_der);
    verifier
        .verify(signing_input.as_bytes(), &sig_bytes)
        .expect("RS256 signature must verify against RSA-2048 public key");
}

// ---------------------------------------------------------------------------
// 3. Redaction of PrivateKeyPem and AccessToken in Debug and error strings
// ---------------------------------------------------------------------------

#[test]
fn private_key_and_access_token_redacted_in_debug_and_errors() {
    let pem_str = test_rsa_2048_pem();
    let pem_snippet = &pem_str[28..64];
    let pem = PrivateKeyPem::new(pem_str).expect("valid PEM");
    let pem_dbg = format!("{pem:?}");
    assert_eq!(pem_dbg, "PrivateKeyPem([REDACTED])");
    assert!(!pem_dbg.contains(pem_snippet));

    let signer = RsaSigner::from_pkcs8_pem(&pem).expect("parse signer");
    let signer_dbg = format!("{signer:?}");
    assert_eq!(signer_dbg, "RsaSigner([REDACTED])");
    assert!(!signer_dbg.contains(pem_snippet));

    let acct = sample_account("redaction");
    let acct_dbg = format!("{acct:?}");
    assert!(!acct_dbg.contains(pem_snippet));
    assert!(acct_dbg.contains("[REDACTED]"));

    let secret_token = "ya29.super-secret-oauth-access-token-12345";
    let token = AccessToken::new(secret_token);
    let token_dbg = format!("{token:?}");
    assert_eq!(token_dbg, "AccessToken([REDACTED])");
    assert!(!token_dbg.contains(secret_token));

    let resp = GwsTokenResponse {
        access_token: token,
        expires_at: OffsetDateTime::from_unix_timestamp(1_750_003_600).expect("ts"),
        scopes: vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
    };
    let resp_dbg = format!("{resp:?}");
    assert!(!resp_dbg.contains(secret_token));
    assert!(resp_dbg.contains("[REDACTED]"));

    let bad_pem_marker = "TOP-SECRET-KEY-MATERIAL-NEVER-LEAK";
    let bad_pem = PrivateKeyPem::new(format!(
        "-----BEGIN PRIVATE KEY-----\n{bad_pem_marker}\n-----END PRIVATE KEY-----\n"
    ))
    .expect("wrap bad PEM");
    let err = RsaSigner::from_pkcs8_pem(&bad_pem).expect_err("invalid PEM must fail");
    let err_str = format!("{err} / {err:?}");
    assert!(!err_str.contains(bad_pem_marker));

    let bad_json_marker = "PRIVATE-KEY-JSON-LEAK-CHECK";
    let json_err =
        ServiceAccountKeyFile::from_json_str(bad_json_marker).expect_err("invalid JSON must fail");
    let json_err_str = format!("{json_err} / {json_err:?}");
    assert!(!json_err_str.contains(bad_json_marker));
}

// ---------------------------------------------------------------------------
// 4. Rate limit enforcement (30/min rejects 31st request)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rate_limit_allows_30_and_rejects_31st_within_minute() {
    let start = OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("timestamp");
    let (clock_cell, clock) = test_clock(start);

    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    let svc = GwsGateService::with_clock(
        GwsGateConfig::new(vec![sample_account("work")]),
        exchange.clone(),
        clock,
    )
    .expect("build service");

    for _ in 0..DEFAULT_RATE_LIMIT_PER_MIN {
        svc.mint_token(MintTokenRequest {
            account: "work".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect("within rate limit");
    }

    let err = svc
        .mint_token(MintTokenRequest {
            account: "work".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect_err("31st request must be rate limited");
    assert!(matches!(err, GwsGateError::RateLimited(_)));
    assert_eq!(err.code(), "rate_limited");
    assert!(err.is_retryable());
    assert_eq!(
        exchange.captured_assertions().len(),
        DEFAULT_RATE_LIMIT_PER_MIN
    );

    // Advance clock past the 60-second sliding window.
    *clock_cell.lock().expect("clock lock") = start + Duration::seconds(61);
    svc.mint_token(MintTokenRequest {
        account: "work".to_owned(),
        access: GwsAccessLevel::ReadOnly,
    })
    .await
    .expect("request after window expiry must succeed");
}

// ---------------------------------------------------------------------------
// 5. Failure injection and HttpGwsTokenExchange against local mock server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn in_memory_exchange_failure_injection() {
    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    exchange.set_failures(FailureInjection {
        unavailable: Some("simulated outage".to_owned()),
        exchange_error: None,
    });
    let svc = GwsGateService::new(
        GwsGateConfig::new(vec![sample_account("work")]),
        exchange.clone(),
    )
    .expect("build service");

    let err = svc
        .mint_token(MintTokenRequest {
            account: "work".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect_err("unavailable failure expected");
    assert!(matches!(err, GwsGateError::ExchangeUnavailable(_)));
    assert!(err.is_retryable());

    exchange.set_failures(FailureInjection {
        unavailable: None,
        exchange_error: Some("invalid_grant".to_owned()),
    });
    let err = svc
        .mint_token(MintTokenRequest {
            account: "work".to_owned(),
            access: GwsAccessLevel::ReadOnly,
        })
        .await
        .expect_err("non-retryable failure expected");
    assert!(matches!(err, GwsGateError::Exchange(_)));
    assert!(!err.is_retryable());
}

#[tokio::test]
async fn http_token_exchange_success_and_redacted_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");
    let received = Arc::new(Mutex::new(String::new()));
    let received_clone = Arc::clone(&received);

    let server_task = tokio::spawn(async move {
        // Request 1: HTTP 200 valid token JSON.
        let (mut sock, _) = listener.accept().await.expect("accept 1");
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.expect("read 1");
        *received_clone.lock().expect("lock") = String::from_utf8_lossy(&buf[..n]).to_string();

        let body =
            r#"{"access_token":"ya29.http-minted-tok","expires_in":3599,"token_type":"Bearer"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.expect("write 1");

        // Request 2: HTTP 400 with sensitive body that must be redacted.
        let (mut sock, _) = listener.accept().await.expect("accept 2");
        let mut buf2 = vec![0u8; 4096];
        let _ = sock.read(&mut buf2).await.expect("read 2");
        let err_body = r#"{"error":"invalid_grant","error_description":"SECRET-UPSTREAM-DETAIL"}"#;
        let resp2 = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
            err_body.len()
        );
        sock.write_all(resp2.as_bytes()).await.expect("write 2");
    });

    let exchange =
        HttpGwsTokenExchange::new(HttpGwsConfig::without_tls()).expect("build http exchange");
    let uri = format!("http://{addr}/token");
    let assertion = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.sig_part-123";

    let token = exchange
        .exchange_jwt(&uri, assertion)
        .await
        .expect("http exchange should succeed");
    assert_eq!(token.access_token.as_str(), "ya29.http-minted-tok");
    assert_eq!(token.expires_in, 3599);
    assert_eq!(token.token_type.as_deref(), Some("Bearer"));

    let raw_req = received.lock().expect("lock").clone();
    assert!(raw_req.starts_with("POST /token HTTP/1.1\r\n"));
    assert!(raw_req.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
    assert!(raw_req.contains(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.sig_part-123"
    ));

    let err = exchange
        .exchange_jwt(&uri, assertion)
        .await
        .expect_err("HTTP 400 must fail");
    assert!(matches!(err, GwsGateError::Exchange(_)));
    let err_text = err.to_string();
    assert!(err_text.contains("HTTP 400"));
    assert!(!err_text.contains("SECRET-UPSTREAM-DETAIL"));
    assert!(!err_text.contains(assertion));

    server_task.await.expect("server task");
}

#[tokio::test]
async fn http_token_exchange_enforces_response_size_cap_and_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        // Request 1: oversized Content-Length.
        let (mut sock, _) = listener.accept().await.expect("accept 1");
        let mut buf = vec![0u8; 4096];
        let _ = sock.read(&mut buf).await.expect("read 1");
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n";
        sock.write_all(resp.as_bytes()).await.expect("write 1");

        // Request 2: stall until client times out.
        let (_sock, _) = listener.accept().await.expect("accept 2");
        tokio::time::sleep(StdDuration::from_millis(250)).await;
    });

    let mut cfg = HttpGwsConfig::without_tls();
    cfg.max_response_bytes = 256;
    cfg.timeout = StdDuration::from_millis(80);
    let exchange = HttpGwsTokenExchange::new(cfg).expect("build http exchange");
    let uri = format!("http://{addr}/token");

    let size_err = exchange
        .exchange_jwt(&uri, "aaa.bbb.ccc")
        .await
        .expect_err("oversized response must fail");
    assert!(matches!(size_err, GwsGateError::Exchange(_)));

    let timeout_err = exchange
        .exchange_jwt(&uri, "aaa.bbb.ccc")
        .await
        .expect_err("stalled server must time out");
    assert!(matches!(timeout_err, GwsGateError::ExchangeUnavailable(_)));
    assert!(timeout_err.is_retryable());

    server_task.await.expect("server task");
}

// ---------------------------------------------------------------------------
// 6. End-to-end GwsGateServer over Unix domain socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unix_socket_rpc_healthz_and_mint_token_readonly_and_readwrite() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("gws-gate.sock");
    let uid = current_uid();

    let fixed_now = OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("timestamp");
    let (_cell, clock) = test_clock(fixed_now);
    let acct = sample_account("work");
    let exchange = Arc::new(InMemoryGwsTokenExchange::with_response(
        "ya29.rpc-token-value",
        3600,
    ));
    let svc = Arc::new(
        GwsGateService::with_clock(
            GwsGateConfig::new(vec![acct.clone()]),
            exchange.clone(),
            clock,
        )
        .expect("build service"),
    );

    let server = GwsGateServer::bind(&sock_path, uid, svc).expect("bind server");
    let mode = fs::symlink_metadata(&sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "socket must have 0660 permissions");

    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(rx).await });

    let mut stream = UnixStream::connect(&sock_path).await.expect("connect");

    // 1. healthz
    let health = send_rpc(&mut stream, &json!({ "op": "healthz" })).await;
    assert_eq!(health, json!({ "ok": true, "status": "ok" }));

    // 2. mint_token readonly
    let ro = send_rpc(
        &mut stream,
        &json!({ "op": "mint_token", "account": "work", "access": "readonly" }),
    )
    .await;
    assert_eq!(ro["ok"], json!(true));
    assert_eq!(ro["token"]["access_token"], json!("ya29.rpc-token-value"));
    assert_eq!(ro["token"]["scopes"], json!(acct.readonly_scopes));
    assert!(ro["token"]["expires_at"].as_str().is_some());

    // 3. mint_token readwrite
    let rw = send_rpc(
        &mut stream,
        &json!({ "op": "mint_token", "account": "work", "access": "readwrite" }),
    )
    .await;
    assert_eq!(rw["ok"], json!(true));
    assert_eq!(rw["token"]["access_token"], json!("ya29.rpc-token-value"));
    assert_eq!(rw["token"]["scopes"], json!(acct.readwrite_scopes));

    // 4. unknown account error
    let unknown = send_rpc(
        &mut stream,
        &json!({ "op": "mint_token", "account": "nope", "access": "readonly" }),
    )
    .await;
    assert_eq!(unknown["ok"], json!(false));
    assert_eq!(unknown["code"], json!("unknown_account"));

    // 5. malformed JSON error
    stream
        .write_all(b"{not-valid-json\n")
        .await
        .expect("write bad json");
    stream.flush().await.expect("flush");
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read bad json");
    let bad: serde_json::Value = serde_json::from_str(&line).expect("parse err json");
    assert_eq!(bad["ok"], json!(false));
    assert_eq!(bad["code"], json!("invalid_request"));

    drop(stream);
    tx.send(true).expect("send shutdown");
    handle
        .await
        .expect("join server")
        .expect("server clean shutdown");
    assert!(
        !sock_path.exists(),
        "socket must be unlinked after clean server drop"
    );
}

#[tokio::test]
async fn unix_socket_rejects_wrong_uid_and_oversized_line() {
    let tmp = TempDir::new().expect("tempdir");
    let uid = current_uid();
    let wrong_uid = uid.wrapping_add(1);

    // Part A: wrong allowed_uid rejected by SO_PEERCRED.
    let sock_uid = tmp.path().join("wrong-uid.sock");
    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    let svc = Arc::new(
        GwsGateService::new(GwsGateConfig::new(vec![sample_account("work")]), exchange)
            .expect("build service"),
    );
    let server_uid = GwsGateServer::bind(&sock_uid, wrong_uid, Arc::clone(&svc)).expect("bind");
    let (tx1, rx1) = watch::channel(false);
    let h1 = tokio::spawn(async move { server_uid.serve(rx1).await });

    let mut s1 = UnixStream::connect(&sock_uid).await.expect("connect");
    let mut reader = BufReader::new(&mut s1);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read auth error");
    assert!(n > 0);
    let resp: serde_json::Value = serde_json::from_str(&line).expect("parse auth error");
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["code"], json!("unauthorized_peer"));
    drop(s1);
    tx1.send(true).expect("shutdown 1");
    h1.await.expect("join 1").expect("serve 1");

    // Part B: oversized request line (> 8 KiB) rejected.
    let sock_big = tmp.path().join("oversized.sock");
    let server_big = GwsGateServer::bind(&sock_big, uid, svc).expect("bind big");
    let (tx2, rx2) = watch::channel(false);
    let h2 = tokio::spawn(async move { server_big.serve(rx2).await });

    let mut s2 = UnixStream::connect(&sock_big).await.expect("connect big");
    let oversized = format!(
        "{{\"op\":\"mint_token\",\"account\":\"{}\",\"access\":\"readonly\"}}\n",
        "a".repeat((MAX_REQ_BYTES as usize) + 128)
    );
    s2.write_all(oversized.as_bytes())
        .await
        .expect("write oversized");
    s2.flush().await.expect("flush oversized");

    let mut reader2 = BufReader::new(&mut s2);
    let mut line2 = String::new();
    let n2 = reader2
        .read_line(&mut line2)
        .await
        .expect("read oversized error");
    assert!(n2 > 0);
    let resp2: serde_json::Value = serde_json::from_str(&line2).expect("parse oversized error");
    assert_eq!(resp2["ok"], json!(false));
    assert_eq!(resp2["code"], json!("invalid_request"));

    drop(s2);
    tx2.send(true).expect("shutdown 2");
    h2.await.expect("join 2").expect("serve 2");
}

#[tokio::test]
async fn unix_socket_drop_preserves_replaced_inode() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("inode-test.sock");
    let uid = current_uid();

    let exchange = Arc::new(InMemoryGwsTokenExchange::new());
    let svc = Arc::new(
        GwsGateService::new(GwsGateConfig::new(vec![sample_account("work")]), exchange)
            .expect("build service"),
    );

    let server = GwsGateServer::bind(&sock_path, uid, svc).expect("bind server");

    // Replace the socket path with a newer listener at a different inode.
    let replacement_tmp = tmp.path().join("replacement.sock");
    let _replacement = UnixListener::bind(&replacement_tmp).expect("bind replacement");
    fs::rename(&replacement_tmp, &sock_path).expect("replace socket path");

    // Dropping the original server must not unlink the replacement socket.
    drop(server);
    assert!(
        sock_path.exists(),
        "inode-checked drop must preserve a newer socket at the same path"
    );
}
