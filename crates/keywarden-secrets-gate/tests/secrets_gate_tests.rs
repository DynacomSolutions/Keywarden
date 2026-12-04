//! Unit and end-to-end integration tests for `keywarden-secrets-gate`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use keywarden_secrets_gate::{
    validate_key, validate_keys, validate_pod_token, validate_project, validate_request,
    FailureInjection, GateToken, GateTokenSource, HttpSecretsBackend, HttpSecretsConfig,
    InMemorySecretsBackend, PodToken, SecretAction, SecretRelayRequest, SecretRelayResponse,
    SecretValue, SecretsBackend, SecretsGateConfig, SecretsGateError, SecretsGateServer,
    SecretsGateService, DEFAULT_RATE_LIMIT_PER_MIN, MAX_KEYS, MAX_REQ_BYTES,
    MAX_WRITE_PAYLOAD_BYTES,
};
use serde_json::json;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::watch;

fn test_clock(
    fixed: OffsetDateTime,
) -> (Arc<Mutex<OffsetDateTime>>, keywarden_secrets_gate::ClockFn) {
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

fn read_req(project: &str, keys: &[&str], pod_token: &str) -> SecretRelayRequest {
    SecretRelayRequest {
        action: SecretAction::Read,
        project: project.to_owned(),
        keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        pod_token: PodToken::new(pod_token),
        values: BTreeMap::new(),
    }
}

fn write_req(project: &str, entries: &[(&str, &str)], pod_token: &str) -> SecretRelayRequest {
    let mut keys = Vec::with_capacity(entries.len());
    let mut values = BTreeMap::new();
    for (k, v) in entries {
        keys.push((*k).to_owned());
        values.insert((*k).to_owned(), SecretValue::new(*v));
    }
    SecretRelayRequest {
        action: SecretAction::Write,
        project: project.to_owned(),
        keys,
        pod_token: PodToken::new(pod_token),
        values,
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
// 1. Validation rules
// ---------------------------------------------------------------------------

#[test]
fn project_and_key_validation_rules() {
    assert!(validate_project("app-prod_1.0").is_ok());
    assert!(validate_project(&"a".repeat(64)).is_ok());
    assert!(validate_project(&"a".repeat(65)).is_err());
    assert!(validate_project("").is_err());
    assert!(validate_project(".").is_err());
    assert!(validate_project("..").is_err());
    assert!(validate_project("app/prod").is_err());
    assert!(validate_project("app prod").is_err());

    assert!(validate_key("API_KEY").is_ok());
    assert!(validate_key("0_TOKEN.V1-PROD").is_ok());
    assert!(validate_key(&format!("A{}", "B".repeat(127))).is_ok());
    assert!(validate_key(&format!("A{}", "B".repeat(128))).is_err());
    assert!(validate_key("").is_err());
    assert!(validate_key("lowercase").is_err());
    assert!(validate_key("-LEADING_DASH").is_err());
    assert!(validate_key(".LEADING_DOT").is_err());
    assert!(validate_key("BAD/KEY").is_err());

    assert!(validate_keys(&[]).is_err());
    let dup = vec!["DUP_KEY".to_owned(), "DUP_KEY".to_owned()];
    assert!(validate_keys(&dup).is_err());

    let exact_max: Vec<String> = (0..MAX_KEYS).map(|i| format!("KEY_{i}")).collect();
    assert!(validate_keys(&exact_max).is_ok());
    let too_many: Vec<String> = (0..=MAX_KEYS).map(|i| format!("KEY_{i}")).collect();
    assert!(validate_keys(&too_many).is_err());
}

#[test]
fn pod_token_and_payload_validation_rules() {
    assert!(validate_pod_token(&PodToken::new("eyJhbGciOiJSUzI1NiJ9.payload.sig")).is_ok());
    assert!(validate_pod_token(&PodToken::new("")).is_err());
    assert!(validate_pod_token(&PodToken::new("bad\r\nX-Injected: 1")).is_err());
    assert!(validate_pod_token(&PodToken::new("has space")).is_err());

    // Action aliases deserialize cleanly.
    let get_action: SecretAction = serde_json::from_str("\"get\"").expect("parse get");
    let set_action: SecretAction = serde_json::from_str("\"set\"").expect("parse set");
    assert_eq!(get_action, SecretAction::Read);
    assert_eq!(set_action, SecretAction::Write);

    // Read request with values must fail closed.
    let mut bad_read = read_req("demo", &["API_KEY"], "pod-jwt-token");
    bad_read
        .values
        .insert("API_KEY".to_owned(), SecretValue::new("unexpected"));
    assert!(validate_request(bad_read).is_err());

    // Write request with missing values or mismatched keys must fail closed.
    let empty_write = SecretRelayRequest {
        action: SecretAction::Write,
        project: "demo".to_owned(),
        keys: vec!["API_KEY".to_owned()],
        pod_token: PodToken::new("pod-jwt-token"),
        values: BTreeMap::new(),
    };
    assert!(validate_request(empty_write).is_err());

    let mut mismatch_write = write_req("demo", &[("API_KEY", "v1")], "pod-jwt-token");
    mismatch_write.keys = vec!["OTHER_KEY".to_owned()];
    assert!(validate_request(mismatch_write).is_err());

    // Oversized write payload (> 64 KiB) must be rejected; exact 64 KiB is accepted.
    let exact = "x".repeat(MAX_WRITE_PAYLOAD_BYTES);
    assert!(validate_request(write_req("demo", &[("BIG", &exact)], "pod-jwt-token")).is_ok());

    let oversized = "x".repeat(MAX_WRITE_PAYLOAD_BYTES + 1);
    assert!(validate_request(write_req("demo", &[("BIG", &oversized)], "pod-jwt-token")).is_err());
}

// ---------------------------------------------------------------------------
// 2. Redaction and file-backed gate token caching
// ---------------------------------------------------------------------------

#[test]
fn secrets_and_tokens_never_leak_in_debug_or_errors() {
    let gate_secret = "super-sensitive-gate-bearer-9999";
    let pod_secret = "super-sensitive-pod-jwt-8888";
    let val_secret = "super-sensitive-db-password-7777";

    let gate_token = GateToken::new(gate_secret).expect("valid gate token");
    let token_source = GateTokenSource::from_token(gate_token.clone());
    let pod_token = PodToken::new(pod_secret);
    let secret_val = SecretValue::new(val_secret);

    let req = write_req("demo", &[("DB_PASS", val_secret)], pod_secret);
    let validated = validate_request(req.clone()).expect("valid request");

    let mut resp_secrets = BTreeMap::new();
    resp_secrets.insert("DB_PASS".to_owned(), secret_val.clone());
    let resp = SecretRelayResponse {
        action: SecretAction::Read,
        project: "demo".to_owned(),
        secrets: resp_secrets,
        written: Vec::new(),
    };

    let mem_backend = InMemorySecretsBackend::new();
    mem_backend.seed_secret("demo", "DB_PASS", val_secret);

    let http_cfg = HttpSecretsConfig::without_tls("http://127.0.0.1:18080", token_source);
    let http_cfg_dbg = format!("{http_cfg:?}");
    let http_backend = HttpSecretsBackend::new(http_cfg).expect("build http backend");

    let debug_outputs = [
        format!("{gate_token:?}"),
        format!("{pod_token:?}"),
        format!("{secret_val:?}"),
        format!("{req:?}"),
        format!("{validated:?}"),
        format!("{resp:?}"),
        format!("{mem_backend:?}"),
        http_cfg_dbg,
        format!("{http_backend:?}"),
    ];

    for output in &debug_outputs {
        assert!(!output.contains(gate_secret), "gate token leaked: {output}");
        assert!(!output.contains(pod_secret), "pod token leaked: {output}");
        assert!(
            !output.contains(val_secret),
            "secret value leaked: {output}"
        );
    }

    // Invalid gate token error must not echo the token material.
    let bad_gate_secret = "leaked-bad-token\nwith-newline-and-extra";
    let err = GateToken::new(bad_gate_secret).unwrap_err();
    assert!(!err.to_string().contains("leaked-bad-token"));
}

#[test]
fn file_token_source_caches_and_reloads_on_change() {
    let dir = TempDir::new().expect("tempdir");
    let token_path = dir.path().join("gate-token");
    fs::write(&token_path, "first-gate-token\n").expect("write initial token");

    let source = GateTokenSource::from_file(&token_path);
    assert_eq!(
        source.load().expect("first load").as_str(),
        "first-gate-token"
    );
    // Second load hits cache.
    assert_eq!(
        source.load().expect("cached load").as_str(),
        "first-gate-token"
    );

    // Rotate token file with a different length to guarantee immediate cache invalidation.
    fs::write(&token_path, "rotated-gate-token-v2\n").expect("rotate token");
    assert_eq!(
        source.load().expect("reloaded token").as_str(),
        "rotated-gate-token-v2"
    );
}

// ---------------------------------------------------------------------------
// 3. Sliding-window rate limiter enforcement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rate_limiter_enforces_30_per_minute_cap_and_recovers_after_window() {
    let start = OffsetDateTime::from_unix_timestamp(1_750_000_000).expect("valid timestamp");
    let (clock_cell, clock) = test_clock(start);

    let backend = Arc::new(InMemorySecretsBackend::new());
    backend.seed_secret("demo", "API_KEY", "secret-val");

    let svc = SecretsGateService::with_clock(
        SecretsGateConfig::default(),
        Arc::clone(&backend) as Arc<dyn SecretsBackend>,
        clock,
    )
    .expect("create service");

    for _ in 0..DEFAULT_RATE_LIMIT_PER_MIN {
        let resp = svc
            .relay(read_req("demo", &["API_KEY"], "pod-jwt"))
            .await
            .expect("request within rate limit should succeed");
        assert_eq!(
            resp.secrets.get("API_KEY").map(SecretValue::as_str),
            Some("secret-val")
        );
    }

    // 31st request within the same minute must be rejected.
    let err = svc
        .relay(read_req("demo", &["API_KEY"], "pod-jwt"))
        .await
        .expect_err("31st request must be rate limited");
    assert!(matches!(err, SecretsGateError::RateLimited(_)));
    assert_eq!(err.code(), "rate_limited");
    assert!(err.is_retryable());

    // healthz must remain unaffected by relay rate limiting.
    let health = svc.healthz().await.expect("healthz should succeed");
    assert_eq!(health.status, "ok");

    // Advance clock past the 60-second window; next request succeeds.
    *clock_cell.lock().expect("clock lock") = start + Duration::seconds(61);
    svc.relay(read_req("demo", &["API_KEY"], "pod-jwt"))
        .await
        .expect("request after window expiry should succeed");
}

// ---------------------------------------------------------------------------
// 4. HttpSecretsBackend against local loopback HTTP server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_backend_relays_headers_handles_chunked_and_redacts_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("local addr");

    let gate_token = "gate-bearer-secret-42";
    let pod_token = "pod-projected-jwt-99";
    let secret_val = "upstream-secret-value-xyz";

    let server_task = tokio::spawn(async move {
        // 1. Healthz request
        let (mut sock, _) = listener.accept().await.expect("accept healthz");
        let raw = read_http_request(&mut sock).await;
        assert!(raw.starts_with("GET /healthz HTTP/1.1\r\n"));
        assert!(raw.contains(&format!("Authorization: Bearer {gate_token}\r\n")));
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .expect("write healthz");

        // 2. Chunked relay read request
        let (mut sock, _) = listener.accept().await.expect("accept relay");
        let raw = read_http_request(&mut sock).await;
        assert!(raw.starts_with("POST /v1/secrets/relay HTTP/1.1\r\n"));
        assert!(raw.contains(&format!("Authorization: Bearer {gate_token}\r\n")));
        assert!(raw.contains(&format!("X-Pod-Token: {pod_token}\r\n")));
        let body = json!({
            "action": "read",
            "project": "demo",
            "secrets": { "DB_PASS": secret_val }
        })
        .to_string();
        let chunk = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        sock.write_all(chunk.as_bytes())
            .await
            .expect("write chunked relay");

        // 3. Upstream 503 with sensitive text that must never leak in error message
        let (mut sock, _) = listener.accept().await.expect("accept 503");
        let _ = read_http_request(&mut sock).await;
        let err_body = "internal-secret-leak-do-not-expose";
        let resp = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        sock.write_all(resp.as_bytes()).await.expect("write 503");

        // 4. Oversized response exceeding configured cap
        let (mut sock, _) = listener.accept().await.expect("accept oversized");
        let _ = read_http_request(&mut sock).await;
        let big = "a".repeat(2048);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            big.len(),
            big
        );
        sock.write_all(resp.as_bytes())
            .await
            .expect("write oversized");
    });

    let mut cfg = HttpSecretsConfig::without_tls(
        format!("http://{addr}"),
        GateTokenSource::from_token(GateToken::new(gate_token).expect("gate token")),
    );
    cfg.max_response_bytes = 1024;
    cfg.timeout = StdDuration::from_secs(5);

    let backend = HttpSecretsBackend::new(cfg).expect("create http backend");
    backend.healthz().await.expect("healthz ok");

    let validated = validate_request(read_req("demo", &["DB_PASS"], pod_token)).expect("valid req");
    let resp = backend.execute(&validated).await.expect("relay ok");
    assert_eq!(
        resp.secrets.get("DB_PASS").map(SecretValue::as_str),
        Some(secret_val)
    );

    let err_503 = backend
        .execute(&validated)
        .await
        .expect_err("503 should fail");
    assert!(matches!(err_503, SecretsGateError::BackendUnavailable(_)));
    assert!(!err_503.to_string().contains("internal-secret-leak"));
    assert!(!err_503.to_string().contains(gate_token));
    assert!(!err_503.to_string().contains(pod_token));

    let err_big = backend
        .execute(&validated)
        .await
        .expect_err("oversized body should fail");
    assert!(matches!(err_big, SecretsGateError::Backend(_)));

    server_task.await.expect("mock server completed");
}

#[test]
fn http_backend_rejects_mismatched_tls_configuration() {
    let token = GateTokenSource::from_token(GateToken::new("tok").expect("tok"));
    let bad_https = HttpSecretsConfig::without_tls("https://secrets.example.test", token);
    assert!(HttpSecretsBackend::new(bad_https).is_err());

    let token2 = GateTokenSource::from_token(GateToken::new("tok").expect("tok"));
    let bad_http =
        HttpSecretsConfig::verify_full("http://127.0.0.1:8080", token2, "/nonexistent/ca.pem");
    assert!(HttpSecretsBackend::new(bad_http).is_err());
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 4096];
    let n = sock.read(&mut buf).await.expect("read http req");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

// ---------------------------------------------------------------------------
// 5. End-to-end SecretsGateServer over Unix domain socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unix_rpc_server_healthz_read_write_and_failure_injection() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("secrets-gate.sock");
    let uid = current_uid();

    let backend = Arc::new(InMemorySecretsBackend::new());
    let service = Arc::new(
        SecretsGateService::new(
            SecretsGateConfig::default(),
            Arc::clone(&backend) as Arc<dyn SecretsBackend>,
        )
        .expect("create service"),
    );

    let server = SecretsGateServer::bind(&sock_path, uid, service).expect("bind server");
    let mode = fs::symlink_metadata(&sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "socket must have 0660 permissions");

    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(rx).await });

    let mut stream = UnixStream::connect(&sock_path)
        .await
        .expect("connect to socket");

    // Healthz
    let resp = send_rpc(&mut stream, &json!({ "op": "healthz" })).await;
    assert_eq!(resp, json!({ "ok": true, "status": "ok" }));

    // Write via "set" alias
    let write_resp = send_rpc(
        &mut stream,
        &json!({
            "op": "relay",
            "action": "set",
            "project": "payments",
            "keys": ["STRIPE_KEY"],
            "pod_token": "pod-jwt-token-1",
            "values": { "STRIPE_KEY": "sk_test_12345" }
        }),
    )
    .await;
    assert_eq!(write_resp["ok"], true);
    assert_eq!(write_resp["relay"]["action"], "write");
    assert_eq!(write_resp["relay"]["written"], json!(["STRIPE_KEY"]));

    // Read via "get" alias
    let read_resp = send_rpc(
        &mut stream,
        &json!({
            "op": "relay",
            "action": "get",
            "project": "payments",
            "keys": ["STRIPE_KEY"],
            "pod_token": "pod-jwt-token-1"
        }),
    )
    .await;
    assert_eq!(read_resp["ok"], true);
    assert_eq!(read_resp["relay"]["action"], "read");
    assert_eq!(read_resp["relay"]["secrets"]["STRIPE_KEY"], "sk_test_12345");

    // Backend failure injection surfaces retryable backend_unavailable
    backend.set_failures(FailureInjection {
        healthz: Some("upstream down".to_owned()),
        execute: None,
    });
    let err_resp = send_rpc(&mut stream, &json!({ "op": "healthz" })).await;
    assert_eq!(err_resp["ok"], false);
    assert_eq!(err_resp["code"], "backend_unavailable");
    assert_eq!(err_resp["retryable"], true);

    // Oversized line (> 128 KiB) is rejected
    let huge = "a".repeat((MAX_REQ_BYTES as usize) + 64);
    stream
        .write_all(format!("{huge}\n").as_bytes())
        .await
        .expect("write oversized line");
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read error line");
    assert!(n > 0);
    let oversized_resp: serde_json::Value = serde_json::from_str(&line).expect("parse error");
    assert_eq!(oversized_resp["ok"], false);
    assert_eq!(oversized_resp["code"], "invalid_request");

    drop(stream);
    tx.send(true).expect("signal shutdown");
    handle.await.expect("server join").expect("clean shutdown");
    assert!(!sock_path.exists(), "socket must be unlinked on drop");
}

#[tokio::test]
async fn unix_rpc_server_rejects_wrong_allowed_uid() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("wrong-uid.sock");
    let wrong_uid = current_uid().wrapping_add(1);

    let backend = Arc::new(InMemorySecretsBackend::new());
    let service = Arc::new(
        SecretsGateService::new(SecretsGateConfig::default(), backend).expect("create service"),
    );

    let server = SecretsGateServer::bind(&sock_path, wrong_uid, service).expect("bind server");
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.serve(rx).await });

    let mut stream = UnixStream::connect(&sock_path)
        .await
        .expect("connect to socket");
    let mut reader = BufReader::new(&mut stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .expect("read unauthorized error");
    assert!(n > 0);
    let resp: serde_json::Value = serde_json::from_str(&line).expect("parse error json");
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["code"], "unauthorized_peer");
    assert_eq!(resp["retryable"], false);

    drop(stream);
    tx.send(true).expect("signal shutdown");
    handle.await.expect("server join").expect("clean shutdown");
}

#[tokio::test]
async fn unix_rpc_server_drop_preserves_replaced_socket_inode() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("replace.sock");
    let uid = current_uid();

    let backend = Arc::new(InMemorySecretsBackend::new());
    let service = Arc::new(
        SecretsGateService::new(SecretsGateConfig::default(), backend).expect("create service"),
    );

    let server = SecretsGateServer::bind(&sock_path, uid, service).expect("bind server");

    // Replace the socket path with a newer listener at a different inode.
    let replacement_tmp = dir.path().join("replacement.sock");
    let _replacement_listener = UnixListener::bind(&replacement_tmp).expect("bind replacement");
    fs::rename(&replacement_tmp, &sock_path).expect("replace socket path");

    // Dropping the old server must NOT delete the replacement socket.
    drop(server);
    assert!(
        sock_path.exists(),
        "inode-checked drop must preserve a newer socket at the same path"
    );
}
