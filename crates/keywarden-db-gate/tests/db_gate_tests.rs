//! Unit and end-to-end integration tests for `keywarden-db-gate`.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use keywarden_db_gate::{
    group_name, parse_ro_addr, parse_role_name, role_name, validate_pod_hash,
    validate_read_only_sql, validate_tenant, DbBackend, DbGateConfig, DbGateError, DbGateRequest,
    DbGateResponse, DbGateServer, DbGateService, FailureInjection, GateKey, InMemoryDbBackend,
    PgDbBackend, PgDbConfig, MAX_REQ_BYTES, MAX_SQL_BYTES,
};
use serde_json::json;
use tempfile::TempDir;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

fn test_clock(fixed: OffsetDateTime) -> (Arc<Mutex<OffsetDateTime>>, keywarden_db_gate::ClockFn) {
    let cell = Arc::new(Mutex::new(fixed));
    let cloned = Arc::clone(&cell);
    let clock = Arc::new(move || *cloned.lock().expect("clock lock"));
    (cell, clock)
}

fn allowed_tenants(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

fn current_uid() -> u32 {
    // Read effective UID from `/proc/self/status` without unsafe code.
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
// 1. Role/tenant validation, HMAC determinism, and non-leakage
// ---------------------------------------------------------------------------

#[test]
fn role_and_tenant_validation_rules() {
    assert!(validate_pod_hash("0123456789").is_ok());
    assert!(validate_pod_hash("deadbeef01").is_ok());
    assert!(validate_pod_hash("DEADBEEF01").is_err()); // uppercase rejected
    assert!(validate_pod_hash("deadbeef0").is_err()); // too short
    assert!(validate_pod_hash("deadbeef012").is_err()); // too long
    assert!(validate_pod_hash("deadbeef0g").is_err()); // non-hex

    assert!(validate_tenant("a").is_ok());
    assert!(validate_tenant("app_prod_1").is_ok());
    assert!(validate_tenant(&format!("a{}", "b".repeat(30))).is_ok()); // 31 chars
    assert!(validate_tenant(&format!("a{}", "b".repeat(31))).is_err()); // 32 chars
    assert!(validate_tenant("").is_err());
    assert!(validate_tenant("1abc").is_err()); // starts with digit
    assert!(validate_tenant("_abc").is_err()); // starts with underscore
    assert!(validate_tenant("App").is_err()); // uppercase
    assert!(validate_tenant("app-prod").is_err()); // hyphen

    assert_eq!(
        role_name("a1b2c3d4e5", "orders").unwrap(),
        "agro_a1b2c3d4e5_orders"
    );
    assert_eq!(group_name("orders").unwrap(), "agent_ro_orders");

    assert_eq!(
        parse_role_name("agro_a1b2c3d4e5_orders_v2"),
        Some(("a1b2c3d4e5", "orders_v2"))
    );
    assert_eq!(parse_role_name("postgres"), None);
    assert_eq!(parse_role_name("agro_short_orders"), None);
    assert_eq!(parse_role_name("agro_a1b2c3d4e5_"), None);
    assert_eq!(parse_role_name("agro_a1b2c3d4e5_Bad"), None);
}

#[test]
fn hmac_password_is_deterministic_and_never_leaks_in_debug() {
    let secret = b"super-secret-gate-key-material-12345";
    let key1 = GateKey::new(secret.to_vec()).unwrap();
    let key2 = GateKey::new(secret.to_vec()).unwrap();
    let other_key = GateKey::new(b"different-secret-key".to_vec()).unwrap();

    assert!(GateKey::new(Vec::new()).is_err());

    let ts1 = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let ts2 = OffsetDateTime::from_unix_timestamp(1_750_000_001).unwrap();

    let pw1 = key1.derive_password("agro_0123456789_orders", ts1);
    let pw2 = key2.derive_password("agro_0123456789_orders", ts1);
    let pw_diff_ts = key1.derive_password("agro_0123456789_orders", ts2);
    let pw_diff_role = key1.derive_password("agro_0123456789_billing", ts1);
    let pw_diff_key = other_key.derive_password("agro_0123456789_orders", ts1);

    assert_eq!(pw1.as_str(), pw2.as_str());
    assert_ne!(pw1.as_str(), pw_diff_ts.as_str());
    assert_ne!(pw1.as_str(), pw_diff_role.as_str());
    assert_ne!(pw1.as_str(), pw_diff_key.as_str());
    // base64url no-pad of 32-byte SHA-256 MAC is always 43 characters.
    assert_eq!(pw1.as_str().len(), 43);
    assert!(!pw1.as_str().contains('='));

    let key_dbg = format!("{key1:?}");
    assert!(!key_dbg.contains("super-secret"));
    assert!(key_dbg.contains("REDACTED"));

    let pw_dbg = format!("{pw1:?}");
    assert!(!pw_dbg.contains(pw1.as_str()));
    assert!(pw_dbg.contains("REDACTED"));
}

// ---------------------------------------------------------------------------
// 2. SQL read-only guard
// ---------------------------------------------------------------------------

#[test]
fn sql_guard_allows_valid_read_only_statements() {
    let allowed = [
        "SELECT 1",
        "select id, name from users where active = true;",
        "  \n\t SELECT 1 -- trailing comment\n",
        "-- leading comment\nSELECT 1",
        "/* block comment */ SELECT 1",
        "/* outer /* nested */ comment */ WITH cte AS (SELECT 1) SELECT * FROM cte",
        "VALUES (1, 'a;b'), (2, 'c;d')",
        "TABLE public.orders;",
        "SELECT ';' AS semi, E'\\';DROP TABLE x' AS escaped, \"col;name\" FROM t",
        "SELECT $$;DROP TABLE x;$$, $tag$foo;bar$tag$ FROM t; /* trailing */",
    ];
    for sql in allowed {
        assert!(
            validate_read_only_sql(sql).is_ok(),
            "expected SQL to be allowed: {sql}"
        );
    }
}

#[test]
fn sql_guard_rejects_disallowed_and_unsafe_statements() {
    let rejected = [
        "",
        "   \n\t  ",
        "-- only a comment",
        "/* only a block comment */",
        "INSERT INTO users VALUES (1)",
        "UPDATE users SET active = false",
        "DELETE FROM users",
        "DROP TABLE users",
        "ALTER TABLE users ADD COLUMN x int",
        "CREATE TABLE evil (id int)",
        "SET statement_timeout = 0",
        "RESET ALL",
        "COPY users TO STDOUT",
        "CALL my_proc()",
        "DO $$ BEGIN PERFORM 1; END $$",
        "LISTEN chan",
        "EXPLAIN SELECT 1",
        "/* comment */ DELETE FROM users",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP TABLE users",
        "SELECT 1;;",
        "SELECT 'unclosed",
        "SELECT \"unclosed",
        "SELECT /* unclosed",
        "SELECT $$unclosed",
        "SELECT 1\0",
    ];
    for sql in rejected {
        let err = validate_read_only_sql(sql).expect_err(&format!("expected SQL to fail: {sql}"));
        assert!(
            matches!(err, DbGateError::SqlRejected(_)),
            "expected SqlRejected for {sql}, got {err:?}"
        );
    }

    let oversized = format!("SELECT '{}'", "a".repeat(MAX_SQL_BYTES));
    assert!(matches!(
        validate_read_only_sql(&oversized),
        Err(DbGateError::SqlRejected(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. DbGateService unit tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn service_mint_query_caps_and_non_leakage() {
    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let (_clock_cell, clock) = test_clock(now);

    let backend = Arc::new(InMemoryDbBackend::new());
    backend.set_tenant_rows(
        "orders",
        vec!["id".to_owned(), "payload".to_owned()],
        vec![
            json!({"id": 1, "payload": "alpha"}),
            json!({"id": 2, "payload": "beta"}),
            json!({"id": 3, "payload": "gamma"}),
        ],
    );

    let key = GateKey::new(b"service-test-key".to_vec()).unwrap();
    let mut cfg = DbGateConfig::new(allowed_tenants(&["orders"]));
    cfg.max_rows = 2;

    let svc = DbGateService::with_clock(cfg, key.clone(), backend.clone(), clock).unwrap();

    // Healthz succeeds.
    assert_eq!(svc.healthz().await.unwrap().status, "ok");

    // Mint succeeds and response/Debug do not leak password.
    let not_after = now + Duration::minutes(15);
    let mint = svc.mint("a1b2c3d4e5", "orders", not_after).await.unwrap();
    assert_eq!(mint.role, "agro_a1b2c3d4e5_orders");
    assert_eq!(mint.group, "agent_ro_orders");
    assert_eq!(mint.not_after, not_after);

    let derived_pw = key.derive_password(&mint.role, not_after);
    let mint_json = serde_json::to_string(&mint).unwrap();
    assert!(!mint_json.contains(derived_pw.as_str()));
    assert!(!format!("{svc:?}").contains(derived_pw.as_str()));
    assert!(!format!("{backend:?}").contains(derived_pw.as_str()));

    // Query hits row cap (max_rows = 2 out of 3 rows).
    let res = svc
        .query(
            "a1b2c3d4e5",
            "orders",
            not_after,
            "SELECT id, payload FROM orders",
        )
        .await
        .unwrap();
    assert_eq!(res.row_count, 2);
    assert!(res.truncated);
    assert_eq!(res.columns, vec!["id", "payload"]);

    // Byte cap truncation test.
    let mut byte_cfg = DbGateConfig::new(allowed_tenants(&["orders"]));
    byte_cfg.max_rows = 100;
    byte_cfg.max_bytes = 40; // Fits 1 row (~28 bytes), truncates before row 2.
    let byte_svc =
        DbGateService::with_clock(byte_cfg, key, backend, Arc::new(move || now)).unwrap();
    let byte_res = byte_svc
        .query(
            "a1b2c3d4e5",
            "orders",
            not_after,
            "SELECT id, payload FROM orders",
        )
        .await
        .unwrap();
    assert_eq!(byte_res.row_count, 1);
    assert!(byte_res.truncated);
}

#[tokio::test]
async fn service_enforces_allowlist_ttl_and_expiry() {
    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let (clock_cell, clock) = test_clock(now);
    let backend = Arc::new(InMemoryDbBackend::new());
    let key = GateKey::new(b"policy-test-key".to_vec()).unwrap();
    let svc = DbGateService::with_clock(
        DbGateConfig::new(allowed_tenants(&["orders"])),
        key,
        backend.clone(),
        clock,
    )
    .unwrap();

    // Disallowed tenant rejected on mint and query.
    let err = svc
        .mint("0123456789", "secrets", now + Duration::minutes(5))
        .await
        .unwrap_err();
    assert!(matches!(err, DbGateError::TenantNotAllowed(_)));

    let err = svc
        .query(
            "0123456789",
            "secrets",
            now + Duration::minutes(5),
            "SELECT 1",
        )
        .await
        .unwrap_err();
    assert!(matches!(err, DbGateError::TenantNotAllowed(_)));

    // Mint TTL bounds: < 1s and RFC 3339 overflow rejected; 1s, 61m, 12h, 24h, and 7d allowed by default.
    assert!(matches!(
        svc.mint("0123456789", "orders", now).await,
        Err(DbGateError::InvalidRequest(_))
    ));
    assert!(svc
        .mint("0123456789", "orders", now + Duration::seconds(1))
        .await
        .is_ok());
    let max_exp = now + Duration::minutes(61);
    assert!(svc.mint("0123456789", "orders", max_exp).await.is_ok());
    for minutes in [720i64, 1440, 10080] {
        assert!(svc
            .mint("0123456789", "orders", now + Duration::minutes(minutes))
            .await
            .is_ok());
    }
    let far_future =
        OffsetDateTime::from_unix_timestamp(253_402_300_799).expect("max RFC 3339 year");
    assert!(svc.mint("0123456789", "orders", far_future).await.is_ok());

    // Optional explicit max_mint_ttl enforces a cap when configured.
    let mut capped_cfg = DbGateConfig::new(BTreeSet::from(["orders".to_owned()]));
    capped_cfg.max_mint_ttl = Some(Duration::minutes(61));
    let capped_svc = DbGateService::with_clock(
        capped_cfg,
        GateKey::new(vec![0x42; 32]).unwrap(),
        Arc::clone(&backend) as Arc<dyn DbBackend>,
        Arc::new({
            let c = Arc::clone(&clock_cell);
            move || *c.lock().unwrap()
        }),
    )
    .unwrap();
    assert!(matches!(
        capped_svc
            .mint("0123456789", "orders", now + Duration::seconds(61 * 60 + 1))
            .await,
        Err(DbGateError::InvalidRequest(_))
    ));
    assert!(capped_svc
        .mint("0123456789", "orders", max_exp)
        .await
        .is_ok());

    // Query rejected when SQL fails guard (backend never called).
    assert!(matches!(
        svc.query("0123456789", "orders", max_exp, "DELETE FROM orders")
            .await,
        Err(DbGateError::SqlRejected(_))
    ));
    assert!(backend.executed_queries().is_empty());

    // Advance clock to expiry; query must be rejected as expired.
    *clock_cell.lock().unwrap() = max_exp;
    assert!(matches!(
        svc.query("0123456789", "orders", max_exp, "SELECT 1").await,
        Err(DbGateError::Expired(_))
    ));

    // Failure injection surfaces as BackendUnavailable.
    backend.set_failures(FailureInjection {
        ping: Some("primary down".to_owned()),
        ..FailureInjection::default()
    });
    let err = svc.healthz().await.unwrap_err();
    assert!(matches!(err, DbGateError::BackendUnavailable(_)));
    assert!(err.is_retryable());
}

#[tokio::test]
async fn service_drop_and_sweep_respect_grace_window_and_active_pods() {
    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let (_clock_cell, clock) = test_clock(now);
    let backend = Arc::new(InMemoryDbBackend::new());

    // Seed roles:
    // - pod aaaaaaaaaa: 2 tenants (active, not expired)
    // - pod bbbbbbbbbb: expired 4m59s ago (inside 5m grace -> keep when active_pod_hashes is None)
    // - pod cccccccccc: expired 5m01s ago (past 5m grace -> drop)
    // - pod dddddddddd: not expired, but will be absent from active_pod_hashes
    // - non-agro role: must never be touched
    backend.seed_role(
        "agro_aaaaaaaaaa_orders",
        "agent_ro_orders",
        "pw",
        Some(now + Duration::minutes(10)),
    );
    backend.seed_role(
        "agro_aaaaaaaaaa_billing",
        "agent_ro_billing",
        "pw",
        Some(now + Duration::minutes(10)),
    );
    backend.seed_role(
        "agro_bbbbbbbbbb_orders",
        "agent_ro_orders",
        "pw",
        Some(now - Duration::seconds(299)),
    );
    backend.seed_role(
        "agro_cccccccccc_orders",
        "agent_ro_orders",
        "pw",
        Some(now - Duration::seconds(301)),
    );
    backend.seed_role(
        "agro_dddddddddd_orders",
        "agent_ro_orders",
        "pw",
        Some(now + Duration::minutes(20)),
    );
    backend.seed_role(
        "postgres_admin",
        "superuser",
        "pw",
        Some(now - Duration::hours(24)),
    );

    let svc = DbGateService::with_clock(
        DbGateConfig::new(allowed_tenants(&["orders", "billing"])),
        GateKey::new(b"sweep-test-key".to_vec()).unwrap(),
        backend.clone(),
        clock,
    )
    .unwrap();

    // Sweep without active_pod_hashes: drops only roles expired > 5 minutes ago.
    let sweep1 = svc.sweep(None).await.unwrap();
    assert_eq!(sweep1.dropped, vec!["agro_cccccccccc_orders"]);
    assert!(backend.has_role("agro_bbbbbbbbbb_orders"));
    assert!(backend.has_role("postgres_admin"));

    // Sweep with active_pod_hashes = {aaaaaaaaaa}: drops bbbbbbbbbb and dddddddddd, keeps aaaaaaaaaa + non-agro.
    let mut active = BTreeSet::new();
    active.insert("aaaaaaaaaa".to_owned());
    let sweep2 = svc.sweep(Some(&active)).await.unwrap();
    assert_eq!(
        sweep2.dropped,
        vec!["agro_bbbbbbbbbb_orders", "agro_dddddddddd_orders"]
    );
    assert!(backend.has_role("agro_aaaaaaaaaa_orders"));
    assert!(backend.has_role("agro_aaaaaaaaaa_billing"));
    assert!(backend.has_role("postgres_admin"));

    // Drop pod aaaaaaaaaa removes both of its tenant roles.
    let dropped = svc.drop("aaaaaaaaaa").await.unwrap();
    assert_eq!(
        dropped.dropped,
        vec!["agro_aaaaaaaaaa_billing", "agro_aaaaaaaaaa_orders"]
    );
    assert!(!backend.has_role("agro_aaaaaaaaaa_orders"));
    assert!(!backend.has_role("agro_aaaaaaaaaa_billing"));
    assert!(backend.has_role("postgres_admin"));
}

// ---------------------------------------------------------------------------
// 4. PgDbConfig and ro_addr parsing tests
// ---------------------------------------------------------------------------

#[test]
fn pg_config_validation_and_ro_addr_parsing() {
    assert_eq!(
        parse_ro_addr("127.0.0.1:5433").unwrap(),
        ("127.0.0.1".to_owned(), 5433)
    );
    assert_eq!(
        parse_ro_addr("pg-ro.example.test").unwrap(),
        ("pg-ro.example.test".to_owned(), 5432)
    );
    assert_eq!(
        parse_ro_addr("[::1]:5434").unwrap(),
        ("::1".to_owned(), 5434)
    );
    assert!(parse_ro_addr("").is_err());
    assert!(parse_ro_addr(":5432").is_err());
    assert!(parse_ro_addr("host:notaport").is_err());
    assert!(parse_ro_addr("[::1").is_err());

    let cfg = PgDbConfig::without_tls(
        "postgres://minter:super-secret-pass@127.0.0.1:5432/postgres",
        "127.0.0.1:5432",
    );
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-pass"));
    assert!(dbg.contains("REDACTED"));
    assert!(dbg.contains("lock_timeout"));
    assert_eq!(cfg.lock_timeout, keywarden_db_gate::DEFAULT_LOCK_TIMEOUT);

    // sslmode=disable rejected when VerifyFull is requested.
    let bad_tls_cfg = PgDbConfig::verify_full(
        "postgres://minter:pw@127.0.0.1:5432/postgres?sslmode=disable",
        "127.0.0.1:5432",
        "/nonexistent/ca.pem",
    );
    assert!(matches!(
        PgDbBackend::new(bad_tls_cfg),
        Err(DbGateError::Config(_))
    ));
}

// ---------------------------------------------------------------------------
// 5. End-to-end DbGateServer over Unix domain socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unix_socket_server_end_to_end_happy_paths_and_shutdown() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("db-gate.sock");
    let uid = current_uid();

    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let (_clock_cell, clock) = test_clock(now);

    let backend = Arc::new(InMemoryDbBackend::new());
    backend.set_tenant_rows("orders", vec!["id".to_owned()], vec![json!({"id": 42})]);
    backend.seed_role(
        "agro_deadbeef00_orders",
        "agent_ro_orders",
        "pw",
        Some(now - Duration::minutes(10)),
    );

    let key = GateKey::new(b"rpc-e2e-secret-key".to_vec()).unwrap();
    let svc = Arc::new(
        DbGateService::with_clock(
            DbGateConfig::new(allowed_tenants(&["orders"])),
            key.clone(),
            backend.clone(),
            clock,
        )
        .unwrap(),
    );

    let server = DbGateServer::bind(&sock_path, uid, svc).unwrap();
    let mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "socket permissions must be 0660");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let mut client = UnixStream::connect(&sock_path).await.unwrap();

    // 1. healthz
    let resp = send_rpc(&mut client, &json!({"op": "healthz"})).await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["status"], "ok");

    // 2. mint
    let not_after = now + Duration::minutes(10);
    let mint_req = DbGateRequest::Mint {
        pod_hash: "0123456789".to_owned(),
        tenant: "orders".to_owned(),
        not_after,
    };
    let mint_val = serde_json::to_value(&mint_req).unwrap();
    let resp = send_rpc(&mut client, &mint_val).await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["mint"]["role"], "agro_0123456789_orders");
    assert_eq!(resp["mint"]["group"], "agent_ro_orders");
    let derived_pw = key.derive_password("agro_0123456789_orders", not_after);
    assert!(!resp.to_string().contains(derived_pw.as_str()));

    // 3. query
    let query_req = DbGateRequest::Query {
        pod_hash: "0123456789".to_owned(),
        tenant: "orders".to_owned(),
        not_after,
        sql: "SELECT id FROM orders".to_owned(),
    };
    let resp = send_rpc(&mut client, &serde_json::to_value(&query_req).unwrap()).await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["query"]["row_count"], 1);
    assert_eq!(resp["query"]["truncated"], false);
    assert_eq!(resp["query"]["rows"][0]["id"], 42);

    // 4. sweep (drops expired deadbeef00, keeps 0123456789)
    let resp = send_rpc(&mut client, &json!({"op": "sweep"})).await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["sweep"]["dropped"], json!(["agro_deadbeef00_orders"]));

    // 5. drop
    let resp = send_rpc(
        &mut client,
        &json!({"op": "drop", "pod_hash": "0123456789"}),
    )
    .await;
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["drop"]["dropped"], json!(["agro_0123456789_orders"]));

    // 6. invalid JSON returns structured error
    client.write_all(b"{not-json\n").await.unwrap();
    client.flush().await.unwrap();
    let mut reader = BufReader::new(&mut client);
    let mut err_line = String::new();
    reader.read_line(&mut err_line).await.unwrap();
    let parsed: DbGateResponse = serde_json::from_str(&err_line).unwrap();
    match parsed {
        DbGateResponse::Error { ok, code, .. } => {
            assert!(!ok);
            assert_eq!(code, "invalid_request");
        }
        other => panic!("expected Error response, got {other:?}"),
    }

    drop(client);
    shutdown_tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();

    // Socket file is unlinked on clean shutdown / drop.
    assert!(!sock_path.exists());
}

#[tokio::test]
async fn unix_socket_server_rejects_wrong_uid_and_oversized_request() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("db-gate-auth.sock");
    let uid = current_uid();
    let wrong_uid = uid.wrapping_add(1);

    let backend = Arc::new(InMemoryDbBackend::new());
    let svc = Arc::new(
        DbGateService::new(
            DbGateConfig::new(allowed_tenants(&["orders"])),
            GateKey::new(b"auth-test-key".to_vec()).unwrap(),
            backend,
        )
        .unwrap(),
    );

    // Server expects `wrong_uid`, so our process UID must be rejected.
    let server = DbGateServer::bind(&sock_path, wrong_uid, Arc::clone(&svc)).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0);
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["code"], "unauthorized_peer");

    shutdown_tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();

    // Now test oversized (> 64 KiB) request line rejection with valid UID.
    let sock_path2 = tmp.path().join("db-gate-size.sock");
    let server2 = DbGateServer::bind(&sock_path2, uid, svc).unwrap();
    let (shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let server_task2 = tokio::spawn(async move { server2.serve(shutdown_rx2).await });

    let mut stream2 = UnixStream::connect(&sock_path2).await.unwrap();
    let huge = format!(
        "{{\"op\":\"healthz\",\"pad\":\"{}\"}}\n",
        "x".repeat(MAX_REQ_BYTES as usize + 64)
    );
    stream2.write_all(huge.as_bytes()).await.unwrap();
    stream2.flush().await.unwrap();
    let mut reader2 = BufReader::new(stream2);
    let mut line2 = String::new();
    let n2 = reader2.read_line(&mut line2).await.unwrap();
    assert!(n2 > 0);
    let resp2: serde_json::Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["ok"], false);
    assert_eq!(resp2["code"], "invalid_request");

    shutdown_tx2.send(true).unwrap();
    server_task2.await.unwrap().unwrap();
}

#[tokio::test]
async fn server_drop_preserves_replaced_socket_inode() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("db-gate-inode.sock");
    let uid = current_uid();

    let svc = Arc::new(
        DbGateService::new(
            DbGateConfig::new(allowed_tenants(&["orders"])),
            GateKey::new(b"inode-test-key".to_vec()).unwrap(),
            Arc::new(InMemoryDbBackend::new()),
        )
        .unwrap(),
    );

    let server = DbGateServer::bind(&sock_path, uid, svc).unwrap();

    // Simulate a rolling update replacing the socket path with a newer listener.
    let replacement_tmp = tmp.path().join("replacement.sock");
    let _replacement_listener = UnixListener::bind(&replacement_tmp).unwrap();
    fs::rename(&replacement_tmp, &sock_path).unwrap();

    // Dropping the old server must NOT unlink the replacement socket.
    drop(server);
    assert!(
        sock_path.exists(),
        "dropping old server must keep replacement socket inode"
    );
}

#[tokio::test]
async fn server_periodically_sweeps_expired_roles_and_exposes_metrics() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("db-gate-sweep.sock");
    let uid = current_uid();

    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let (_clock_cell, clock) = test_clock(now);

    let backend = Arc::new(InMemoryDbBackend::new());
    backend.seed_role(
        "agro_deadbeef00_orders",
        "agent_ro_orders",
        "stale",
        Some(now - Duration::minutes(10)),
    );
    backend.seed_role(
        "agro_0123456789_orders",
        "agent_ro_orders",
        "fresh",
        Some(now + Duration::minutes(10)),
    );

    let svc = Arc::new(
        DbGateService::with_clock(
            DbGateConfig::new(allowed_tenants(&["orders"])),
            GateKey::new(b"sweep-loop-key".to_vec()).unwrap(),
            Arc::clone(&backend) as Arc<dyn DbBackend>,
            clock,
        )
        .unwrap(),
    );

    let server = DbGateServer::bind(&sock_path, uid, Arc::clone(&svc))
        .unwrap()
        .with_sweep_interval(std::time::Duration::from_millis(25));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.serve(shutdown_rx).await });

    // Wait for at least one automatic periodic sweep tick to complete.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if svc.metrics_snapshot().sweep_runs_total >= 1
            && svc.metrics_snapshot().sweep_roles_dropped_total >= 1
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "periodic sweep did not drop expired role in time: {:?}",
            svc.metrics_snapshot()
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let roles = backend.list_roles().await.unwrap();
    assert!(!roles.contains_key("agro_deadbeef00_orders"));
    assert!(roles.contains_key("agro_0123456789_orders"));

    // Verify metrics RPC and Prometheus exposition output.
    let mut client = UnixStream::connect(&sock_path).await.unwrap();
    let resp = send_rpc(&mut client, &json!({"op": "metrics"})).await;
    assert_eq!(resp["ok"], true);
    assert!(resp["metrics"]["sweep_runs_total"].as_u64().unwrap() >= 1);
    assert_eq!(resp["metrics"]["sweep_roles_dropped_total"], 1);
    assert_eq!(resp["metrics"]["sweep_errors_total"], 0);
    let prom = resp["prometheus"].as_str().unwrap();
    assert!(prom.contains("keywarden_db_gate_sweep_runs_total"));
    assert!(prom.contains("keywarden_db_gate_sweep_roles_dropped_total 1"));
    assert!(prom.contains("keywarden_db_gate_sweep_errors_total 0"));

    // Inject a sweep failure and confirm sweep_errors_total increments.
    backend.set_failures(FailureInjection {
        list_roles: Some("injected list_roles failure".to_owned()),
        ..FailureInjection::default()
    });
    let err = svc.sweep(None).await.expect_err("injected failure");
    assert!(matches!(err, DbGateError::BackendUnavailable(_)));
    let snap = svc.metrics_snapshot();
    assert!(snap.sweep_errors_total >= 1);
    assert!(svc.render_prometheus_metrics().contains(&format!(
        "keywarden_db_gate_sweep_errors_total {}",
        snap.sweep_errors_total
    )));

    drop(client);
    shutdown_tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn postgres_backend_live_query_limits_and_cancellation_when_env_configured() {
    let dsn = match std::env::var("KEYWARDEN_TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(url) => url,
        None => return,
    };

    let parsed: tokio_postgres::Config = dsn.parse().expect("parse test DATABASE_URL");
    let host = match parsed.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(h)) => h.clone(),
        _ => "localhost".to_owned(),
    };
    let port = parsed.get_ports().first().copied().unwrap_or(5432);
    let tenant = parsed.get_dbname().unwrap_or("postgres").to_owned();
    let ro_addr = format!("{host}:{port}");

    // Bootstrap read-only group role and fixture table via admin connection.
    let (admin, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .expect("connect admin postgres");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let group = group_name(&tenant).expect("valid group name");
    admin
        .batch_execute(&format!(
            "DO $$ BEGIN \
                 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{group}') THEN \
                     CREATE ROLE \"{group}\" NOLOGIN; \
                 END IF; \
             END $$; \
             GRANT CONNECT ON DATABASE \"{tenant}\" TO \"{group}\"; \
             GRANT USAGE ON SCHEMA public TO \"{group}\"; \
             DROP TABLE IF EXISTS kw_db_gate_test; \
             CREATE TABLE kw_db_gate_test (id INT PRIMARY KEY, payload TEXT NOT NULL); \
             INSERT INTO kw_db_gate_test (id, payload) \
             SELECT g, 'row-' || g::text FROM generate_series(1, 200) AS g; \
             GRANT SELECT ON TABLE kw_db_gate_test TO \"{group}\";"
        ))
        .await
        .expect("bootstrap fixture schema");

    let backend = PgDbBackend::new(PgDbConfig::without_tls(dsn.clone(), ro_addr.clone()))
        .expect("construct PgDbBackend");
    backend.ping().await.expect("pg ping");

    let role = role_name("a1b2c3d4e5", &tenant).expect("valid role name");
    let password = "ephemeral-live-test-password-0123456789";
    let not_after = OffsetDateTime::now_utc() + Duration::minutes(10);

    backend
        .mint(&role, &group, password, not_after)
        .await
        .expect("mint ephemeral role");

    let listed = backend.list_roles().await.expect("list roles");
    assert!(
        listed.contains_key(&role),
        "minted role must appear in list_roles"
    );

    // 1. Bounded normal query (with trailing semicolon).
    let res = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT id, payload FROM kw_db_gate_test ORDER BY id LIMIT 3;",
            100,
            64 * 1024,
        )
        .await
        .expect("normal query");
    assert_eq!(res.columns, vec!["id", "payload"]);
    assert_eq!(res.row_count, 3);
    assert!(!res.truncated);
    assert_eq!(res.rows[0]["id"], 1);
    assert_eq!(res.rows[2]["payload"], "row-3");

    // 2. Row-limit truncation via server-side portal.
    let row_trunc = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT id, payload FROM kw_db_gate_test ORDER BY id",
            5,
            64 * 1024,
        )
        .await
        .expect("row-truncated query");
    assert_eq!(row_trunc.row_count, 5);
    assert!(row_trunc.truncated);

    // 3. Oversized single-row byte cap enforced server-side (F-13).
    let big_row = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT repeat('x', 200000) AS big",
            10,
            4096,
        )
        .await
        .expect("oversized single-row query must truncate cleanly");
    assert_eq!(big_row.columns, vec!["big"]);
    assert_eq!(big_row.row_count, 0);
    assert!(big_row.truncated);

    // 4. Cumulative byte-limit truncation across multiple rows.
    let byte_trunc = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT id, repeat('a', 300) AS pad FROM kw_db_gate_test ORDER BY id",
            100,
            1000,
        )
        .await
        .expect("byte-truncated query");
    assert!(byte_trunc.truncated);
    assert!(byte_trunc.row_count >= 1 && byte_trunc.row_count <= 3);

    // 5. H2 regression: caller column named `_kw_q` must not collide with internal alias or panic.
    let alias_res = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT NULL::pg_catalog.pg_class AS _kw_q",
            10,
            4096,
        )
        .await
        .expect("_kw_q alias query must succeed without panicking");
    assert_eq!(alias_res.columns, vec!["_kw_q"]);
    assert_eq!(alias_res.row_count, 1);
    assert!(!alias_res.truncated);
    assert_eq!(alias_res.rows[0]["_kw_q"], serde_json::Value::Null);

    // 6. L6 regression: parameterized SQL ($1) must be rejected before wrapping.
    let param_err = backend
        .query(&role, password, &tenant, "SELECT $1::bigint", 10, 4096)
        .await
        .expect_err("parameterized SQL must be rejected");
    assert!(matches!(param_err, DbGateError::SqlRejected(_)));

    // 7. H3 & N3 regression: oversized PostgreSQL error payload must be bounded,
    // never OOM, and surface as a non-retryable query limit/rejection error.
    let huge_err = backend
        .query(
            &role,
            password,
            &tenant,
            "SELECT repeat('x', 5000000)::int",
            10,
            4096,
        )
        .await
        .expect_err("oversized error message must fail cleanly");
    assert!(
        !huge_err.is_retryable(),
        "wire-cap exceeded error must not be retryable, got {huge_err:?}"
    );
    assert!(
        matches!(
            huge_err,
            DbGateError::SqlRejected(_) | DbGateError::Backend(_)
        ),
        "expected non-retryable query limit error, got {huge_err:?}"
    );
    assert!(
        huge_err.to_string().len() <= 1024,
        "error message must remain bounded, got {} bytes",
        huge_err.to_string().len()
    );

    // 8. M4 regression: VALID UNTIL 'infinity' must not panic list_roles.
    let inf_role = role_name("fffffffffe", &tenant).expect("valid infinity role name");
    admin
        .batch_execute(&format!(
            "DROP ROLE IF EXISTS \"{inf_role}\"; \
             CREATE ROLE \"{inf_role}\" WITH LOGIN VALID UNTIL 'infinity';"
        ))
        .await
        .expect("create infinity role");
    let listed_with_inf = backend
        .list_roles()
        .await
        .expect("list_roles must handle VALID UNTIL 'infinity'");
    assert_eq!(listed_with_inf.get(&inf_role), Some(&None));
    backend
        .drop_role(&inf_role)
        .await
        .expect("drop infinity role");

    // 9. Outer timeout triggers query cancellation (F-13) and leaves no lingering backend.
    let mut fast_timeout_cfg = PgDbConfig::without_tls(dsn, ro_addr);
    fast_timeout_cfg.query_timeout = std::time::Duration::from_millis(250);
    fast_timeout_cfg.statement_timeout = std::time::Duration::from_secs(10);
    let timeout_backend = PgDbBackend::new(fast_timeout_cfg).expect("construct timeout backend");
    let started = std::time::Instant::now();
    let err = timeout_backend
        .query(&role, password, &tenant, "SELECT pg_sleep(5)", 10, 4096)
        .await
        .expect_err("slow query must time out");
    assert!(matches!(err, DbGateError::BackendUnavailable(_)));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "timed-out query must return promptly after cancellation"
    );

    // Verify no lingering active query backend remains in pg_stat_activity.
    let activity_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let active_count: i64 = admin
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE usename = $1 AND state = 'active'",
                &[&role],
            )
            .await
            .expect("query pg_stat_activity")
            .get(0);
        if active_count == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < activity_deadline,
            "lingering active backend for {role} in pg_stat_activity after cancellation"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // 10. Drop ephemeral role and clean up fixture table.
    backend.drop_role(&role).await.expect("drop role");
    let after_drop = backend.list_roles().await.expect("list roles after drop");
    assert!(!after_drop.contains_key(&role));

    admin
        .batch_execute("DROP TABLE IF EXISTS kw_db_gate_test")
        .await
        .expect("cleanup fixture table");
}

#[tokio::test]
async fn sweep_continues_past_drop_failure_and_honours_shutdown() {
    #[derive(Debug)]
    struct FailOneDropBackend {
        inner: InMemoryDbBackend,
        fail_role: String,
    }

    #[async_trait::async_trait]
    impl DbBackend for FailOneDropBackend {
        async fn mint(
            &self,
            role: &str,
            group: &str,
            password: &str,
            not_after: OffsetDateTime,
        ) -> Result<(), DbGateError> {
            self.inner.mint(role, group, password, not_after).await
        }

        async fn query(
            &self,
            role: &str,
            password: &str,
            tenant: &str,
            sql: &str,
            max_rows: usize,
            max_bytes: usize,
        ) -> Result<keywarden_db_gate::DbQueryResult, DbGateError> {
            self.inner
                .query(role, password, tenant, sql, max_rows, max_bytes)
                .await
        }

        async fn list_roles(
            &self,
        ) -> Result<std::collections::BTreeMap<String, Option<OffsetDateTime>>, DbGateError>
        {
            self.inner.list_roles().await
        }

        async fn drop_role(&self, role: &str) -> Result<(), DbGateError> {
            if role == self.fail_role {
                return Err(DbGateError::Backend("role owns objects".to_owned()));
            }
            self.inner.drop_role(role).await
        }

        async fn ping(&self) -> Result<(), DbGateError> {
            self.inner.ping().await
        }
    }

    let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
    let (_clock_cell, clock) = test_clock(now);

    let inner = InMemoryDbBackend::new();
    inner.seed_role(
        "agro_0000000001_orders",
        "agent_ro_orders",
        "pw1",
        Some(now - Duration::minutes(10)),
    );
    inner.seed_role(
        "agro_0000000002_orders",
        "agent_ro_orders",
        "pw2",
        Some(now - Duration::minutes(10)),
    );

    let backend = Arc::new(FailOneDropBackend {
        inner,
        fail_role: "agro_0000000001_orders".to_owned(),
    });
    let svc = DbGateService::with_clock(
        DbGateConfig::new(allowed_tenants(&["orders"])),
        GateKey::new(b"m2-test-key".to_vec()).unwrap(),
        Arc::clone(&backend) as Arc<dyn DbBackend>,
        clock,
    )
    .unwrap();

    // Even though agro_0000000001_orders fails to drop, agro_0000000002_orders must still be dropped.
    let res = svc
        .sweep(None)
        .await
        .expect("sweep must continue past drop failure");
    assert_eq!(res.dropped, vec!["agro_0000000002_orders"]);
    let snap = svc.metrics_snapshot();
    assert_eq!(snap.sweep_runs_total, 1);
    assert_eq!(snap.sweep_roles_dropped_total, 1);
    assert_eq!(snap.sweep_errors_total, 1);

    // Shutdown signal stops sweep before attempting drops.
    let (_tx, rx) = watch::channel(true);
    let res2 = svc
        .sweep_with_cancel(None, Some(&rx))
        .await
        .expect("cancelled sweep returns ok");
    assert!(res2.dropped.is_empty());
    assert_eq!(svc.metrics_snapshot().sweep_errors_total, 1);
}
