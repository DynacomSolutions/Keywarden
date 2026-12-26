use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::thread;

use keywarden_mcp::{
    acp_manifest, escape_html, AccessKind, AccessRequest, AccessTarget, ActiveGrant, ApprovalCard,
    ApprovalStatus, ApprovePendingRequest, BrokerClient, GrantScope, GrantView,
    InMemoryBrokerClient, McpConfig, McpServer, Metrics, PendingRequest, RequestCard, RevokeCard,
    RevokeRequest, SpoolStatus, StatusCard, UnixSocketBrokerClient, WebAuthConfig, WebConfig,
    WebServer, CARD_VERSION, MCP_PROTOCOL_VERSION,
};
use keywarden_token::GwsScope;
use serde_json::{json, Value};

const TEST_WEB_TOKEN: &str = "kw-test-owner-token-0123456789abcdef";
const TEST_WEB_AUTH_HEADER: &str = "Bearer kw-test-owner-token-0123456789abcdef";
const TEST_WEB_OWNER: &str = "thomas@example.test";

fn test_web_config() -> WebConfig {
    WebConfig {
        listen_addr: "127.0.0.1:0".to_owned(),
        base_url: None,
        auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER)),
        allowed_hosts: Vec::new(),
        allowed_origins: Vec::new(),
    }
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test web server");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    ));
    stream
        .write_all(req.as_bytes())
        .expect("write request head");
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).expect("write request body");
    }
    stream.flush().expect("flush request");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read HTTP response");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .expect("HTTP response contains header separator");
    let status_line = head.lines().next().expect("status line present");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code present")
        .parse()
        .expect("numeric status code");
    (status, head.to_owned(), resp_body.to_owned())
}

#[test]
fn mcp_stdio_round_trip_all_tools_and_access_kinds() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig {
            base_url: Some("https://approvals.example".to_owned()),
        },
    );

    let input_lines = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        // 1. ssh (pending RequestCard)
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "ssh",
                    "nodes": ["node-a"],
                    "minutes": 20,
                    "reason": "Inspect host journal",
                    "ssh_public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"
                }
            }
        }),
        // 2. metrics-scrape (pending RequestCard)
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "metrics-scrape",
                    "namespace": "observability",
                    "minutes": 15,
                    "reason": "Verify exporter labels"
                }
            }
        }),
        // 3. db-read (pending RequestCard)
        json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "db-read",
                    "tenant": "billing",
                    "minutes": 10,
                    "reason": "Check migration row count"
                }
            }
        }),
        // 4. cloudwarden-secret (pending RequestCard)
        json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "cloudwarden-secret",
                    "secret": "app/signing-key",
                    "minutes": 5,
                    "reason": "Rotate webhook secret"
                }
            }
        }),
        // 5. gws-token (granted immediately via approval_token -> StatusCard)
        json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "gws-token",
                    "account": "ops@example.org",
                    "scope": "readonly",
                    "minutes": 15,
                    "reason": "Read audit sheet",
                    "approval_token": "v4.public.signed-token-placeholder"
                }
            }
        }),
        // Inspect ApprovalCard for req-0001
        json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {
                "name": "keywarden_approval_card",
                "arguments": { "request_id": "req-0001" }
            }
        }),
        // Live status
        json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "name": "keywarden_status", "arguments": {} }
        }),
        // Revoke all
        json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": { "name": "keywarden_revoke", "arguments": { "grant_id": "all" } }
        }),
        // Invalid input (missing tenant for db-read)
        json!({
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "db-read",
                    "minutes": 10,
                    "reason": "Missing tenant"
                }
            }
        }),
        // Invalid input (unknown field)
        json!({
            "jsonrpc": "2.0", "id": 13, "method": "tools/call",
            "params": {
                "name": "keywarden_status",
                "arguments": { "unexpected": true }
            }
        }),
    ];

    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize request"));
        wire_in.push('\n');
    }

    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8 output")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid response JSON"))
        .collect();

    // 14 input lines, 1 notification -> 13 responses.
    assert_eq!(responses.len(), 13);

    // initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION
    );

    // ping
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));

    // tools/list
    let tools = responses[2]["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 11);

    // ssh -> RequestCard with deep link
    let ssh_card = &responses[3]["result"]["structuredContent"];
    assert_eq!(ssh_card["card_version"], CARD_VERSION);
    assert_eq!(ssh_card["card_type"], "keywarden.request");
    assert_eq!(ssh_card["kind"], "ssh");
    assert_eq!(
        ssh_card["approval_url"],
        "https://approvals.example/#request-req-0001"
    );

    // metrics-scrape, db-read, cloudwarden-secret -> RequestCard
    assert_eq!(
        responses[4]["result"]["structuredContent"]["kind"],
        "metrics-scrape"
    );
    assert_eq!(
        responses[5]["result"]["structuredContent"]["kind"],
        "db-read"
    );
    assert_eq!(
        responses[6]["result"]["structuredContent"]["kind"],
        "cloudwarden-secret"
    );

    // gws-token with approval_token -> StatusCard with minted grant
    let gws_card = &responses[7]["result"]["structuredContent"];
    assert_eq!(gws_card["card_type"], "keywarden.status");
    assert_eq!(gws_card["grants"].as_array().expect("grants").len(), 1);
    assert_eq!(gws_card["grants"][0]["kind"], "gws-token");

    // approval_card for req-0001
    let approval_card = &responses[8]["result"]["structuredContent"];
    assert_eq!(approval_card["card_type"], "keywarden.approval");
    assert_eq!(approval_card["status"], "pending");
    assert_eq!(
        approval_card["actions"].as_array().expect("actions").len(),
        2
    );

    // status
    assert_eq!(
        responses[9]["result"]["structuredContent"]["card_type"],
        "keywarden.status"
    );

    // revoke
    let revoke_card = &responses[10]["result"]["structuredContent"];
    assert_eq!(revoke_card["card_type"], "keywarden.revoke");
    assert_eq!(revoke_card["local_revoked"], true);
    assert_eq!(revoke_card["revoked_grant_ids"], json!(["grant-0001"]));

    // invalid inputs return isError: true
    assert_eq!(responses[11]["result"]["isError"], true);
    assert_eq!(responses[12]["result"]["isError"], true);

    // Prometheus metrics recorded MCP calls and histogram
    let prom = metrics.render_prometheus();
    assert!(prom.contains("keywarden_mcp_tool_calls_total{tool=\"keywarden_request\",kind=\"ssh\",result=\"pending\"} 1"));
    assert!(prom.contains("keywarden_mcp_tool_calls_total{tool=\"keywarden_request\",kind=\"gws-token\",result=\"granted\"} 1"));
    assert!(prom.contains("keywarden_mcp_tool_duration_seconds_count{tool=\"keywarden_request\"}"));
}

#[test]
fn acp_manifest_is_valid_and_complete() {
    let manifest = acp_manifest();
    assert_eq!(manifest["acp_schema_version"], 1);
    assert_eq!(manifest["card_version"], CARD_VERSION);
    assert_eq!(manifest["name"], "keywarden-mcp");

    let kinds: Vec<&str> = manifest["access_kinds"]
        .as_array()
        .expect("access_kinds array")
        .iter()
        .map(|v| v.as_str().expect("kind string"))
        .collect();
    assert_eq!(
        kinds,
        vec![
            "ssh",
            "metrics-scrape",
            "db-read",
            "cloudwarden-secret",
            "gws-token",
            "aws-sso-read",
        ]
    );

    let tools = manifest["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "keywarden_request",
            "keywarden_status",
            "keywarden_revoke",
            "keywarden_approval_card",
            "keywarden_request_metrics_scrape",
            "keywarden_request_db_read",
            "keywarden_query_db_read",
            "keywarden_revoke_access",
            "keywarden_request_cloudwarden_secret",
            "keywarden_request_gws_token",
            "keywarden_request_aws_sso_read",
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    let revoke_access = tools
        .iter()
        .find(|t| t["name"] == "keywarden_revoke_access")
        .expect("keywarden_revoke_access tool");
    let revoke_kinds: Vec<&str> = revoke_access["inputSchema"]["properties"]["kind"]["enum"]
        .as_array()
        .expect("kind enum")
        .iter()
        .map(|v| v.as_str().expect("kind string"))
        .collect();
    assert!(revoke_kinds.contains(&"aws-sso-read"));

    let req_tool = tools
        .iter()
        .find(|t| t["name"] == "keywarden_request")
        .expect("keywarden_request tool");
    assert!(req_tool["description"]
        .as_str()
        .expect("description")
        .contains("does not support the approval queue"));
    let card_tool = tools
        .iter()
        .find(|t| t["name"] == "keywarden_approval_card")
        .expect("keywarden_approval_card tool");
    assert!(card_tool["description"]
        .as_str()
        .expect("description")
        .contains("does not support the approval queue"));
}

#[test]
fn card_schemas_and_html_escaping_prevent_xss() {
    let broker = InMemoryBrokerClient::new();
    let outcome = broker
        .request_access(&AccessRequest {
            kind: AccessKind::CloudwardenSecret,
            pod: Some("agent-<script>alert(1)</script>".to_owned()),
            session: Some("sess-\"quoted\"".to_owned()),
            target: AccessTarget {
                secret: Some("app/secret'&<>".to_owned()),
                ..AccessTarget::default()
            },
            minutes: 10,
            reason: "Rotate <img src=x onerror=alert(1)> key".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("request succeeds");

    let pending = match outcome {
        keywarden_mcp::AccessRequestOutcome::Pending { request } => request,
        keywarden_mcp::AccessRequestOutcome::Granted { .. } => panic!("expected pending"),
    };

    let req_card = RequestCard::from_pending(&pending, None);
    let app_card = ApprovalCard::from_pending(&pending, None);
    assert_eq!(req_card.card_version, CARD_VERSION);
    assert_eq!(app_card.card_version, CARD_VERSION);
    assert_eq!(app_card.status, ApprovalStatus::Pending);
    assert!(req_card.render_markdown().contains("cloudwarden-secret"));
    assert!(app_card.render_markdown().contains("Allow / Deny"));

    // HTML escaping neutralizes all active characters.
    let escaped = escape_html("<script>alert(\"x\" & 'y')</script>");
    assert_eq!(
        escaped,
        "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
    );

    // Offline revocation works even when database is down.
    broker.set_auto_approve(true);
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::GwsToken,
            pod: None,
            session: None,
            target: AccessTarget {
                account: Some("ops@example.org".to_owned()),
                scope: Some(GwsScope::ReadOnly),
                ..AccessTarget::default()
            },
            minutes: 10,
            reason: "Read sheet".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("auto-approved grant succeeds");
    broker.set_db_down(true);

    let revoke_res = broker
        .revoke(&RevokeRequest::default())
        .expect("revoke succeeds while DB is down");
    let revoke_card = RevokeCard::from_revoke_result(&revoke_res);
    assert_eq!(revoke_card.card_version, CARD_VERSION);
    assert!(revoke_card.local_revoked);
    assert_eq!(revoke_card.spool_status, SpoolStatus::SpooledOffline);
    assert_eq!(revoke_card.revoked_grant_ids.len(), 1);
    assert!(revoke_card.render_markdown().contains("spooled_offline"));

    let status_card = StatusCard::from_broker_status(&broker.status(None).expect("status ok"));
    assert!(status_card.grants.is_empty());
}

#[test]
fn web_server_serves_ui_api_actions_metrics_and_blocks_cross_origin() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());

    // Seed two pending requests: one to approve, one to deny.
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 30,
            reason: "Check disk usage".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0001");
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::DbRead,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                tenant: Some("analytics".to_owned()),
                ..AccessTarget::default()
            },
            minutes: 15,
            reason: "Run read query".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0002");

    let server = WebServer::bind(
        test_web_config(),
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
    )
    .expect("bind ephemeral port");
    let handle = server.spawn();
    let addr = handle.local_addr();

    // 1. GET / returns embedded HTML with security headers and no external CDN references.
    let (status, head, html) = send_http(addr, "GET", "/", &[], None);
    assert_eq!(status, 200);
    assert!(head.contains("Content-Security-Policy:"));
    assert!(head.contains("X-Frame-Options: DENY"));
    assert!(head.contains("X-Content-Type-Options: nosniff"));
    assert!(html.contains("Keywarden Access Cards"));
    assert!(!html.contains("https://"));

    // 1b. GET /app.js reflects approval_queue_supported and pod-scoped revoke messaging.
    let (status, _, app_js) = send_http(addr, "GET", "/app.js", &[], None);
    assert_eq!(status, 200);
    assert!(app_js.contains("Approval queue not supported by this broker."));
    assert!(app_js.contains("Revoked active grants owned by this pod."));

    // 2. GET /healthz
    let (status, _, health_body) = send_http(addr, "GET", "/healthz", &[], None);
    assert_eq!(status, 200);
    let health_json: Value = serde_json::from_str(&health_body).expect("healthz JSON");
    assert_eq!(health_json["status"], "ok");

    // 3. GET /api/cards requires authentication and returns cards when authenticated.
    let (status, head, _) = send_http(addr, "GET", "/api/cards", &[], None);
    assert_eq!(status, 401);
    assert!(head.contains("WWW-Authenticate: Bearer realm=\"keywarden\""));

    let (status, _, cards_body) = send_http(
        addr,
        "GET",
        "/api/cards",
        &[("Authorization", TEST_WEB_AUTH_HEADER)],
        None,
    );
    assert_eq!(status, 200);
    let cards_json: Value = serde_json::from_str(&cards_body).expect("cards JSON");
    assert_eq!(cards_json["card_version"], CARD_VERSION);
    assert_eq!(
        cards_json["approvals"].as_array().expect("approvals").len(),
        2
    );

    // 4. Cross-origin POST is rejected with 403 Forbidden (Origin mismatch).
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", "https://attacker.example"),
        ],
        Some(r#"{"minutes":10}"#),
    );
    assert_eq!(status, 403);

    // 5. Cross-site POST is rejected with 403 Forbidden (Sec-Fetch-Site).
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/deny",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        Some(r#"{}"#),
    );
    assert_eq!(status, 403);

    // 6. Same-origin POST approve succeeds with capped duration and server-derived approver.
    let same_origin = format!("http://{addr}");
    let (status, _, approve_body) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        Some(r#"{"minutes":15}"#),
    );
    assert_eq!(status, 200);
    let approve_json: Value = serde_json::from_str(&approve_body).expect("approve JSON");
    assert_eq!(approve_json["card"]["status"], "approved");
    assert_eq!(approve_json["card"]["duration_cap_minutes"], 15);
    assert_eq!(approve_json["grant"]["approver"], TEST_WEB_OWNER);
    let grant_id = approve_json["grant"]["grant_id"]
        .as_str()
        .expect("minted grant_id")
        .to_owned();

    // 7. Same-origin POST deny succeeds.
    let (status, _, deny_body) = send_http(
        addr,
        "POST",
        "/api/requests/req-0002/deny",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"reason":"not needed"}"#),
    );
    assert_eq!(status, 200);
    let deny_json: Value = serde_json::from_str(&deny_body).expect("deny JSON");
    assert_eq!(deny_json["card"]["status"], "denied");

    // 8. Same-origin POST revoke succeeds.
    let revoke_path = format!("/api/grants/{grant_id}/revoke");
    let (status, _, revoke_body) = send_http(
        addr,
        "POST",
        &revoke_path,
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 200);
    let revoke_json: Value = serde_json::from_str(&revoke_body).expect("revoke JSON");
    assert_eq!(revoke_json["card"]["local_revoked"], true);
    assert_eq!(revoke_json["card"]["revoked_grant_ids"], json!([grant_id]));

    // 9. GET /metrics exports Prometheus counters.
    let (status, _, metrics_body) = send_http(addr, "GET", "/metrics", &[], None);
    assert_eq!(status, 200);
    assert!(metrics_body.contains("keywarden_web_requests_total{route=\"/\",status=\"200\"} 1"));
    assert!(metrics_body
        .contains("keywarden_web_card_actions_total{action=\"approve\",result=\"forbidden\"} 1"));
    assert!(metrics_body
        .contains("keywarden_web_card_actions_total{action=\"approve\",result=\"ok\"} 1"));
    assert!(
        metrics_body.contains("keywarden_web_card_actions_total{action=\"deny\",result=\"ok\"} 1")
    );
    assert!(metrics_body
        .contains("keywarden_web_card_actions_total{action=\"revoke\",result=\"ok\"} 1"));

    handle.shutdown();
}

#[test]
fn unix_socket_broker_client_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("keywarden.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        for expected_op in ["status", "revoke", "revoke", "revoke"] {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            reader.read_line(&mut line).expect("read rpc line");
            let req: Value = serde_json::from_str(&line).expect("parse rpc request");
            assert_eq!(req["op"], expected_op);
            assert!(
                req.get("params").is_none(),
                "broker protocol uses flat JSON, never nested params"
            );

            let resp = match expected_op {
                "status" => {
                    assert_eq!(req["sa_token"], "sa-jwt-default");
                    json!({
                        "ok": true,
                        "status": {
                            "pod_uid": "pod-uid-1",
                            "ca_fingerprint": "SHA256:test-ca",
                            "spool_depth": 0,
                            "active_grants": [
                                {
                                    "id": "grant-1",
                                    "kind": "ssh",
                                    "session": "sess-unix",
                                    "nodes": ["node-a"],
                                    "expires_at": "2099-01-01T00:00:00Z"
                                },
                                {
                                    "id": "grant-other",
                                    "kind": "db-read",
                                    "session": "sess-other",
                                    "nodes": ["billing"],
                                    "expires_at": "2099-01-01T00:00:00Z"
                                },
                                {
                                    "id": "grant-aws",
                                    "kind": "aws-sso-read",
                                    "session": "sess-unix",
                                    "nodes": ["123456789012:ReadOnlyRole"],
                                    "expires_at": "2099-01-01T00:00:00Z"
                                },
                                {
                                    "id": "grant-future",
                                    "kind": "future-custom-kind",
                                    "session": "sess-unix",
                                    "nodes": ["custom-target-1"],
                                    "expires_at": "2099-01-01T00:00:00Z"
                                }
                            ],
                            "attested_nodes": [
                                {
                                    "node": "node-a",
                                    "ca_fingerprint": "SHA256:test-ca",
                                    "attested_at": "2026-12-23T00:00:00Z",
                                    "expires_at": "2099-01-01T00:00:00Z",
                                    "fresh": true
                                },
                                {
                                    "node": "node-stale",
                                    "ca_fingerprint": "SHA256:test-ca",
                                    "attested_at": "2025-01-01T00:00:00Z",
                                    "expires_at": "2025-01-02T00:00:00Z",
                                    "fresh": false
                                }
                            ]
                        }
                    })
                }
                "revoke" => {
                    if req.get("grant_id").and_then(Value::as_str) == Some("grant-1") {
                        assert_eq!(req["sa_token"], "sa-jwt-override");
                        json!({
                            "ok": true,
                            "revoke": {
                                "tombstone_id": "tomb-1",
                                "flushed": true,
                                "spool_depth": 0
                            }
                        })
                    } else if req.get("grant_id").and_then(Value::as_str) == Some("grant-confirmed")
                    {
                        assert_eq!(req["sa_token"], "sa-jwt-default");
                        json!({
                            "ok": true,
                            "revoke": {
                                "tombstone_id": "tomb-3",
                                "flushed": true,
                                "spool_depth": 0,
                                "revoked_grant_ids": ["grant-confirmed"]
                            }
                        })
                    } else {
                        // grant_id: Some("all") must be normalized to absent grant_id on the wire.
                        assert_eq!(req["sa_token"], "sa-jwt-default");
                        json!({
                            "ok": true,
                            "revoke": {
                                "tombstone_id": "tomb-2",
                                "flushed": false,
                                "spool_depth": 1
                            }
                        })
                    }
                }
                _ => unreachable!(),
            };
            let encoded = serde_json::to_string(&resp).expect("serialize rpc response");
            writeln!(stream, "{encoded}").expect("write rpc response");
            stream.flush().expect("flush rpc response");
        }
    });

    let client = UnixSocketBrokerClient::new(&sock_path).with_sa_token("sa-jwt-default");
    let status = client
        .status(Some("sess-unix"))
        .expect("status over unix socket");
    assert!(status.broker_health.healthy);
    assert!(status.signer_health.healthy);
    assert!(status.signer_health.detail.contains("SHA256:test-ca"));
    assert_eq!(status.attested_nodes, vec!["node-a"]);
    // All 3 matching-session grants (ssh, aws-sso-read, and unknown kind) must be surfaced.
    assert_eq!(status.grants.len(), 3);
    assert_eq!(status.grants[0].grant_id, "grant-1");
    assert_eq!(status.grants[0].kind, AccessKind::Ssh);
    assert_eq!(
        status.grants[0].target.nodes,
        Some(vec!["node-a".to_owned()])
    );
    assert!(status.grants[0].remaining_seconds > 0);
    assert_eq!(status.grants[0].grant_scope, None);
    assert_eq!(status.grants[0].issuer, None);
    assert_eq!(status.grants[0].approver, None);

    assert_eq!(status.grants[1].grant_id, "grant-aws");
    assert_eq!(status.grants[1].kind, AccessKind::AwsSsoRead);
    assert_eq!(
        status.grants[1].target.account.as_deref(),
        Some("123456789012:ReadOnlyRole")
    );
    assert_eq!(status.grants[1].grant_scope, None);

    assert_eq!(status.grants[2].grant_id, "grant-future");
    assert_eq!(
        status.grants[2].kind,
        AccessKind::Unknown("future-custom-kind".to_owned())
    );
    assert_eq!(
        status.grants[2].target.nodes,
        Some(vec!["custom-target-1".to_owned()])
    );

    let status_md = StatusCard::from_broker_status(&status).render_markdown();
    assert!(status_md.contains("scope `unknown`"));
    assert!(status_md.contains("issuer `unknown`"));
    assert!(!status_md.contains("scope `thread`"));
    assert!(!status_md.contains("keywarden-broker"));

    let revoked_one = client
        .revoke(&keywarden_mcp::RevokeRequest {
            grant_id: Some("grant-1".to_owned()),
            session: Some("sess-unix".to_owned()),
            reason: Some("done".to_owned()),
            sa_token: Some("sa-jwt-override".to_owned()),
            ..keywarden_mcp::RevokeRequest::default()
        })
        .expect("revoke specific grant");
    assert!(!revoked_one.local_revoked);
    assert_eq!(revoked_one.spool_status, keywarden_mcp::SpoolStatus::Synced);
    assert!(revoked_one.revoked_grant_ids.is_empty());
    assert!(revoked_one.message.contains("tomb-1"));
    assert!(revoked_one.message.contains("did not confirm"));

    let revoked_all = client
        .revoke(&keywarden_mcp::RevokeRequest {
            grant_id: Some("all".to_owned()),
            ..keywarden_mcp::RevokeRequest::default()
        })
        .expect("revoke all grants");
    assert!(!revoked_all.local_revoked);
    assert_eq!(
        revoked_all.spool_status,
        keywarden_mcp::SpoolStatus::SpooledOffline
    );
    assert!(revoked_all.revoked_grant_ids.is_empty());
    assert!(revoked_all.message.contains("tomb-2"));

    let revoked_confirmed = client
        .revoke(&keywarden_mcp::RevokeRequest {
            grant_id: Some("grant-confirmed".to_owned()),
            ..keywarden_mcp::RevokeRequest::default()
        })
        .expect("revoke with explicit broker confirmation");
    assert!(revoked_confirmed.local_revoked);
    assert_eq!(
        revoked_confirmed.revoked_grant_ids,
        vec!["grant-confirmed".to_owned()]
    );
    assert!(revoked_confirmed.message.contains("tomb-3"));

    server_thread.join().expect("server thread exits cleanly");
}

fn send_raw_http_bytes(addr: SocketAddr, raw_request: &[u8]) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to test web server");
    let _ = stream.write_all(raw_request);
    let _ = stream.flush();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read HTTP response");
    let (head, resp_body) = raw
        .split_once("\r\n\r\n")
        .expect("HTTP response contains header separator");
    let status_line = head.lines().next().expect("status line present");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code present")
        .parse()
        .expect("numeric status code");
    (status, head.to_owned(), resp_body.to_owned())
}

#[test]
fn web_csrf_content_type_authority_and_id_validation() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());

    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 20,
            reason: "Test CSRF and validation".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0001");

    let server = WebServer::bind(
        test_web_config(),
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
    )
    .expect("bind ephemeral port");
    let handle = server.spawn();
    let addr = handle.local_addr();
    let same_origin = format!("http://{addr}");

    // 1. POST without Origin or Referer fails closed with 403 Forbidden.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[("Authorization", TEST_WEB_AUTH_HEADER)],
        Some(r#"{}"#),
    );
    assert_eq!(status, 403);

    // 2. POST with Sec-Fetch-Site: none (even with valid Origin) fails with 403.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
            ("Sec-Fetch-Site", "none"),
        ],
        Some(r#"{}"#),
    );
    assert_eq!(status, 403);

    // 3. POST without Content-Type: application/json returns 415 Unsupported Media Type.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        None,
    );
    assert_eq!(status, 415);

    let text_plain_req = format!(
        "POST /api/grants/all/revoke HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {TEST_WEB_AUTH_HEADER}\r\nOrigin: {same_origin}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (status, _, _) = send_raw_http_bytes(addr, text_plain_req.as_bytes());
    assert_eq!(status, 415);

    // 4. Referer with user@host authority trick is rejected with 403.
    let userinfo_referer = format!("http://attacker.example@{addr}/");
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Referer", &userinfo_referer),
        ],
        Some(r#"{}"#),
    );
    assert_eq!(status, 403);

    // 5. Referer with ? authority trick (attacker.example?<host>) is rejected with 403.
    let query_trick_referer = format!("http://attacker.example?{addr}");
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Referer", &query_trick_referer),
        ],
        Some(r#"{}"#),
    );
    assert_eq!(status, 403);

    // 6. Content-Type: application/json; charset=utf-8 is accepted.
    let charset_req = format!(
        "POST /api/requests/req-0001/approve HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {TEST_WEB_AUTH_HEADER}\r\nOrigin: {same_origin}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (status, _, _) = send_raw_http_bytes(addr, charset_req.as_bytes());
    assert_eq!(status, 200);

    // 7. Invalid grant_id on revoke (percent-encoded slash or traversal) returns 400 Bad Request.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/grants/grant%2F0001/revoke",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/grants/../revoke",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 400);

    // 8. Valid percent-encoded grant_id succeeds.
    let (status, _, revoke_body) = send_http(
        addr,
        "POST",
        "/api/grants/grant%2D0001/revoke",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 200);
    let revoke_json: Value = serde_json::from_str(&revoke_body).expect("revoke JSON");
    assert_eq!(
        revoke_json["card"]["revoked_grant_ids"],
        json!(["grant-0001"])
    );

    handle.shutdown();
}

#[test]
fn web_rejects_oversized_header_line_without_newline() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());

    let server = WebServer::bind(
        test_web_config(),
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
    )
    .expect("bind ephemeral port");
    let handle = server.spawn();
    let addr = handle.local_addr();

    // Send a valid request line followed by a >16 KiB header line with NO newline.
    let mut payload = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nX-Huge: ").into_bytes();
    payload.resize(payload.len() + 20 * 1024, b'A');

    let (status, _, _) = send_raw_http_bytes(addr, &payload);
    assert_eq!(status, 431);

    handle.shutdown();
}

#[test]
fn mcp_bounded_stdio_jsonrpc_errors_null_id_and_bounded_metrics() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig::default(),
    );

    // 1. Oversized MCP stdio line (>1 MiB) is rejected cleanly with -32600 without OOM.
    let mut huge_line = vec![b'a'; (1024 * 1024) + 64];
    huge_line.push(b'\n');
    let mut huge_out = Vec::new();
    server
        .serve_io(Cursor::new(huge_line), &mut huge_out)
        .expect("serve_io handles oversized line cleanly");
    let huge_resp: Value = serde_json::from_str(
        String::from_utf8(huge_out)
            .expect("UTF-8 output")
            .lines()
            .next()
            .expect("error response emitted"),
    )
    .expect("valid JSON-RPC error response");
    assert_eq!(huge_resp["id"], Value::Null);
    assert_eq!(huge_resp["error"]["code"], -32600);

    // 2. JSON syntax error -> -32700 with id: null.
    // 3. Invalid JSON-RPC structure -> -32600 preserving valid id.
    // 4. Explicit "id": null receives a response with "id": null.
    // 5. Unknown tool and invalid kind map to bounded Prometheus labels ("unknown" / "invalid").
    let wire_in = [
        "{not valid json",
        r#"{"jsonrpc":"2.0","id":42,"method":123}"#,
        r#"{"jsonrpc":"1.0","id":"req-bad-ver","method":"ping"}"#,
        r#"[1,2,3]"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"attacker_dynamic_tool_999","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"keywarden_request","arguments":{"kind":"attacker_dynamic_kind_999","minutes":5,"reason":"test"}}}"#,
    ]
    .join("\n")
        + "\n";

    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8 output")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 7);

    // Syntax error -> -32700, id: null
    assert_eq!(responses[0]["id"], Value::Null);
    assert_eq!(responses[0]["error"]["code"], -32700);

    // Non-string method -> -32600, id preserved as 42
    assert_eq!(responses[1]["id"], 42);
    assert_eq!(responses[1]["error"]["code"], -32600);

    // Wrong jsonrpc version -> -32600, id preserved as "req-bad-ver"
    assert_eq!(responses[2]["id"], "req-bad-ver");
    assert_eq!(responses[2]["error"]["code"], -32600);

    // Non-object JSON -> -32600, id: null
    assert_eq!(responses[3]["id"], Value::Null);
    assert_eq!(responses[3]["error"]["code"], -32600);

    // Explicit "id": null -> valid ping response with "id": null
    assert_eq!(responses[4]["id"], Value::Null);
    assert_eq!(responses[4]["result"], json!({}));

    // Unknown tool -> -32602
    assert_eq!(responses[5]["id"], 7);
    assert_eq!(responses[5]["error"]["code"], -32602);

    // Invalid kind -> isError: true
    assert_eq!(responses[6]["id"], 8);
    assert_eq!(responses[6]["result"]["isError"], true);

    // Verify bounded Prometheus labels (no untrusted strings in /metrics output).
    let prom = metrics.render_prometheus();
    assert!(prom.contains(
        "keywarden_mcp_tool_calls_total{tool=\"unknown\",kind=\"none\",result=\"unknown_tool\"} 1"
    ));
    assert!(prom.contains(
        "keywarden_mcp_tool_calls_total{tool=\"keywarden_request\",kind=\"invalid\",result=\"invalid_input\"} 1"
    ));
    assert!(!prom.contains("attacker_dynamic_tool_999"));
    assert!(!prom.contains("attacker_dynamic_kind_999"));
}

#[test]
fn mcp_tools_for_metrics_scrape_db_read_query_and_revoke_access() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig::default(),
    );

    let input_lines = vec![
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "keywarden_request_metrics_scrape",
                "arguments": {
                    "target": "app",
                    "minutes": 10,
                    "reason": "Inspect exporter latency"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "keywarden_query_db_read",
                "arguments": {
                    "tenant": "billing",
                    "sql": "SELECT 1"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "keywarden_request_db_read",
                "arguments": {
                    "session": "sess-1",
                    "tenant": "billing",
                    "token": "v4.public.test-token"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "keywarden_query_db_read",
                "arguments": {
                    "tenant": "billing",
                    "sql": "SELECT 1"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "keywarden_revoke_access",
                "arguments": {
                    "kind": "db-read",
                    "target": "billing"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "keywarden_query_db_read",
                "arguments": {
                    "tenant": "billing",
                    "sql": "SELECT 1"
                }
            }
        }),
    ];

    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize"));
        wire_in.push('\n');
    }
    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 6);

    // 1. metrics-scrape granted
    assert_eq!(responses[0]["result"]["isError"], false);
    assert_eq!(responses[0]["result"]["structuredContent"]["target"], "app");
    assert_eq!(
        responses[0]["result"]["structuredContent"]["label_key"],
        "keywarden.io/access-metrics-app"
    );

    // 2. query_db_read before grant fails
    assert_eq!(responses[1]["result"]["isError"], true);

    // 3. request_db_read succeeds
    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["tenant"],
        "billing"
    );
    assert_eq!(
        responses[2]["result"]["structuredContent"]["group"],
        "agent_ro_billing"
    );

    // 4. query_db_read after grant succeeds
    assert_eq!(responses[3]["result"]["isError"], false);
    assert_eq!(
        responses[3]["result"]["structuredContent"]["rows"]
            .as_array()
            .expect("rows")
            .len(),
        1
    );
    assert_eq!(
        responses[3]["result"]["structuredContent"]["truncated"],
        false
    );

    // 5. revoke_access removes grant
    assert_eq!(responses[4]["result"]["isError"], false);
    assert_eq!(
        responses[4]["result"]["structuredContent"]["revoked_count"],
        1
    );

    // 6. query_db_read after revoke fails
    assert_eq!(responses[5]["result"]["isError"], true);
}

#[test]
fn unix_socket_broker_client_forwards_new_access_ops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("keywarden.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            reader.read_line(&mut line).expect("read rpc line");
            let req: Value = serde_json::from_str(&line).expect("parse rpc request");

            let resp = match req["op"].as_str().expect("op field") {
                "request_metrics_scrape" => {
                    assert_eq!(req["target"], "app");
                    json!({
                        "ok": true,
                        "metrics_scrape": {
                            "grant_id": "grt-m1",
                            "target": "app",
                            "ports": [9090],
                            "expires_at": "2027-01-01T00:15:00Z",
                            "label_key": "keywarden.io/access-metrics-app"
                        }
                    })
                }
                "request_db_read" => {
                    assert_eq!(req["tenant"], "billing");
                    assert_eq!(req["session"], "sess-1");
                    json!({
                        "ok": true,
                        "db_read": {
                            "grant_id": "grt-d1",
                            "tenant": "billing",
                            "role": "agro_0123456789_billing",
                            "group": "agent_ro_billing",
                            "expires_at": "2027-01-01T00:15:00Z"
                        }
                    })
                }
                "query_db_read" => {
                    assert_eq!(req["tenant"], "billing");
                    assert_eq!(req["sql"], "SELECT 1");
                    json!({
                        "ok": true,
                        "query": {
                            "columns": ["one"],
                            "rows": [{"one": 1}],
                            "truncated": false,
                            "bytes": 11
                        }
                    })
                }
                "revoke_access" => {
                    assert_eq!(req["kind"], "db-read");
                    assert_eq!(req["target"], "billing");
                    json!({
                        "ok": true,
                        "revoke_access": {
                            "revoked_count": 1
                        }
                    })
                }
                other => panic!("unexpected op '{other}'"),
            };

            let encoded = serde_json::to_string(&resp).expect("serialize rpc response");
            writeln!(stream, "{encoded}").expect("write rpc response");
            stream.flush().expect("flush rpc response");
        }
    });

    let client = UnixSocketBrokerClient::new(&sock_path);
    let ms = client
        .request_metrics_scrape(&keywarden_mcp::MetricsScrapeRequest {
            target: "app".to_owned(),
            minutes: Some(15),
            reason: "check metrics".to_owned(),
            sa_token: None,
        })
        .expect("request_metrics_scrape");
    assert_eq!(ms.grant_id, "grt-m1");

    let db = client
        .request_db_read(&keywarden_mcp::DbReadRequest {
            session: "sess-1".to_owned(),
            tenant: "billing".to_owned(),
            token: "v4.public.tok".to_owned(),
            sa_token: None,
        })
        .expect("request_db_read");
    assert_eq!(db.role, "agro_0123456789_billing");

    let q = client
        .query_db_read(&keywarden_mcp::DbReadQueryRequest {
            tenant: "billing".to_owned(),
            sql: "SELECT 1".to_owned(),
            sa_token: None,
        })
        .expect("query_db_read");
    assert_eq!(q.rows.len(), 1);
    assert_eq!(q.bytes, 11);

    let rev = client
        .revoke_access(&keywarden_mcp::RevokeAccessRequest {
            kind: "db-read".to_owned(),
            target: Some("billing".to_owned()),
            sa_token: None,
        })
        .expect("revoke_access");
    assert_eq!(rev.revoked_count, 1);

    server_thread.join().expect("server thread exits cleanly");
}

#[test]
fn mcp_tools_for_cloudwarden_secret_and_gws_token() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig::default(),
    );

    let input_lines = vec![
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "keywarden_request_cloudwarden_secret",
                "arguments": {
                    "session": "sess-1",
                    "action": "read",
                    "project": "billing",
                    "keys": ["API_KEY"],
                    "pod_token": "pod-jwt-123",
                    "token": "v4.public.secret-token"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "keywarden_request_gws_token",
                "arguments": {
                    "session": "sess-1",
                    "account": "ops-mail",
                    "access": "readonly",
                    "token": "v4.public.gws-token"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "keywarden_request_cloudwarden_secret",
                "arguments": {
                    "session": "sess-1",
                    "action": "invalid",
                    "project": "billing",
                    "keys": ["API_KEY"],
                    "pod_token": "pod-jwt-123",
                    "token": "v4.public.secret-token"
                }
            }
        }),
    ];

    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize"));
        wire_in.push('\n');
    }
    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 4);

    // 1. tools/list includes both new tools.
    let tool_names: Vec<&str> = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"keywarden_request_cloudwarden_secret"));
    assert!(tool_names.contains(&"keywarden_request_gws_token"));

    // 2. cloudwarden_secret succeeds and keeps secret value out of markdown summary.
    assert_eq!(responses[1]["result"]["isError"], false);
    assert_eq!(
        responses[1]["result"]["structuredContent"]["secrets"]["API_KEY"],
        "mock-secret-API_KEY"
    );
    let md_sec = responses[1]["result"]["content"][0]["text"]
        .as_str()
        .expect("markdown text");
    assert!(!md_sec.contains("mock-secret-API_KEY"));

    // 3. gws_token succeeds and keeps access_token out of markdown summary.
    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["account"],
        "ops-mail"
    );
    assert_eq!(
        responses[2]["result"]["structuredContent"]["access_token"],
        "ya29.mock-ops-mail"
    );
    let md_gws = responses[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("markdown text");
    assert!(!md_gws.contains("ya29.mock-ops-mail"));

    // 4. invalid action returns tool error.
    assert_eq!(responses[3]["result"]["isError"], true);
}

#[test]
fn unix_socket_broker_client_forwards_cloudwarden_secret_and_gws_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("keywarden.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            reader.read_line(&mut line).expect("read rpc line");
            let req: Value = serde_json::from_str(&line).expect("parse rpc request");

            let resp = match req["op"].as_str().expect("op field") {
                "request_cloudwarden_secret" => {
                    assert_eq!(req["project"], "billing");
                    assert_eq!(req["keys"], json!(["API_KEY"]));
                    json!({
                        "ok": true,
                        "cloudwarden_secret": {
                            "action": "read",
                            "project": "billing",
                            "secrets": { "API_KEY": "val-123" }
                        }
                    })
                }
                "request_gws_token" => {
                    assert_eq!(req["account"], "ops-mail");
                    assert_eq!(req["access"], "readonly");
                    json!({
                        "ok": true,
                        "gws_token": {
                            "account": "ops-mail",
                            "access": "readonly",
                            "access_token": "ya29.test-token",
                            "expires_at": "2027-01-01T01:00:00Z",
                            "scopes": ["https://www.googleapis.com/auth/gmail.readonly"]
                        }
                    })
                }
                other => panic!("unexpected op '{other}'"),
            };

            let encoded = serde_json::to_string(&resp).expect("serialize rpc response");
            writeln!(stream, "{encoded}").expect("write rpc response");
            stream.flush().expect("flush rpc response");
        }
    });

    let client = UnixSocketBrokerClient::new(&sock_path);
    let sec = client
        .request_cloudwarden_secret(&keywarden_mcp::CloudwardenSecretRequest {
            session: "sess-1".to_owned(),
            action: "read".to_owned(),
            project: "billing".to_owned(),
            keys: vec!["API_KEY".to_owned()],
            pod_token: "pod-jwt".to_owned(),
            values: std::collections::BTreeMap::new(),
            token: "v4.public.tok".to_owned(),
            sa_token: None,
        })
        .expect("request_cloudwarden_secret");
    assert_eq!(
        sec.secrets.get("API_KEY").map(String::as_str),
        Some("val-123")
    );

    let gws = client
        .request_gws_token(&keywarden_mcp::GwsTokenRequest {
            session: "sess-1".to_owned(),
            account: "ops-mail".to_owned(),
            access: GwsScope::ReadOnly,
            token: "v4.public.tok".to_owned(),
            sa_token: None,
        })
        .expect("request_gws_token");
    assert_eq!(gws.access_token, "ya29.test-token");
    assert_eq!(gws.account, "ops-mail");

    server_thread.join().expect("server thread exits cleanly");
}

#[test]
fn mcp_tool_for_aws_sso_read() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig::default(),
    );

    let input_lines = vec![
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list"
        }),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "keywarden_request_aws_sso_read",
                "arguments": {
                    "session": "sess-1",
                    "account_id": "123456789012",
                    "role_name": "ReadOnlyAudit",
                    "region": "us-east-1",
                    "token": "v4.public.aws-token"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "keywarden_request_aws_sso_read",
                "arguments": {
                    "session": "sess-1",
                    "account_id": "not-12-digits",
                    "role_name": "ReadOnlyAudit",
                    "token": "v4.public.aws-token"
                }
            }
        }),
    ];

    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize"));
        wire_in.push('\n');
    }
    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 3);

    // 1. tools/list includes keywarden_request_aws_sso_read.
    let tool_names: Vec<&str> = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(tool_names.contains(&"keywarden_request_aws_sso_read"));

    // 2. Valid aws_sso_read succeeds and keeps secret_access_key / session_token out of markdown.
    assert_eq!(responses[1]["result"]["isError"], false);
    assert_eq!(
        responses[1]["result"]["structuredContent"]["account_id"],
        "123456789012"
    );
    assert_eq!(
        responses[1]["result"]["structuredContent"]["role_name"],
        "ReadOnlyAudit"
    );
    assert_eq!(
        responses[1]["result"]["structuredContent"]["region"],
        "us-east-1"
    );
    assert_eq!(
        responses[1]["result"]["structuredContent"]["secret_access_key"],
        "mock-aws-secret-access-key"
    );
    assert_eq!(
        responses[1]["result"]["structuredContent"]["session_token"],
        "mock-aws-session-token"
    );
    let md = responses[1]["result"]["content"][0]["text"]
        .as_str()
        .expect("markdown text");
    assert!(!md.contains("mock-aws-secret-access-key"));
    assert!(!md.contains("mock-aws-session-token"));

    // 3. Invalid account_id returns tool error.
    assert_eq!(responses[2]["result"]["isError"], true);
}

#[test]
fn unix_socket_broker_client_forwards_aws_sso_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock_path = dir.path().join("keywarden.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut line = String::new();
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        reader.read_line(&mut line).expect("read rpc line");
        let req: Value = serde_json::from_str(&line).expect("parse rpc request");

        assert_eq!(req["op"], "request_aws_sso_read");
        assert_eq!(req["account_id"], "123456789012");
        assert_eq!(req["role_name"], "ReadOnlyAudit");
        assert_eq!(req["region"], "us-east-1");

        let resp = json!({
            "ok": true,
            "aws_sso_read": {
                "access_key_id": "ASIAEXAMPLE000000001",
                "secret_access_key": "test-secret-access-key",
                "session_token": "test-session-token",
                "expires_at": "2027-01-01T01:00:00Z",
                "region": "us-east-1",
                "account_id": "123456789012",
                "role_name": "ReadOnlyAudit"
            }
        });
        let encoded = serde_json::to_string(&resp).expect("serialize rpc response");
        writeln!(stream, "{encoded}").expect("write rpc response");
        stream.flush().expect("flush rpc response");
    });

    let client = UnixSocketBrokerClient::new(&sock_path);
    let res = client
        .request_aws_sso_read(&keywarden_mcp::AwsSsoReadRequest {
            session: "sess-1".to_owned(),
            account_id: "123456789012".to_owned(),
            role_name: "ReadOnlyAudit".to_owned(),
            region: Some("us-east-1".to_owned()),
            token: "v4.public.tok".to_owned(),
            sa_token: None,
        })
        .expect("request_aws_sso_read");
    assert_eq!(res.access_key_id, "ASIAEXAMPLE000000001");
    assert_eq!(res.secret_access_key, "test-secret-access-key");
    assert_eq!(res.session_token, "test-session-token");
    assert_eq!(res.region, "us-east-1");
    assert_eq!(res.account_id, "123456789012");
    assert_eq!(res.role_name, "ReadOnlyAudit");

    server_thread.join().expect("server thread exits cleanly");
}

#[test]
fn web_approval_grant_scope_selection_and_validation() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());

    // Seed pending requests with and without thread_id.
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 20,
            reason: "Inspect child pods".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: Some("thread-parent-1".to_owned()),
            target_threads: Vec::new(),
        })
        .expect("seed req-0001");
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::DbRead,
            pod: Some("agent-2".to_owned()),
            session: Some("sess-2".to_owned()),
            target: AccessTarget {
                tenant: Some("billing".to_owned()),
                ..AccessTarget::default()
            },
            minutes: 15,
            reason: "Share query with peer thread".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: Some("thread-source-2".to_owned()),
            target_threads: Vec::new(),
        })
        .expect("seed req-0002");
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-3".to_owned()),
            session: Some("sess-3".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-b".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 10,
            reason: "Default backwards-compatible approval".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0003");

    let server = WebServer::bind(
        test_web_config(),
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
    )
    .expect("bind ephemeral port");
    let handle = server.spawn();
    let addr = handle.local_addr();
    let same_origin = format!("http://{addr}");

    // 1. GET /app.js contains all scope selector options and avoids innerHTML.
    let (status, _, js_body) = send_http(addr, "GET", "/app.js", &[], None);
    assert_eq!(status, 200);
    assert!(js_body.contains("\"thread\""));
    assert!(js_body.contains("\"thread_and_children\""));
    assert!(js_body.contains("\"thread_to_thread\""));
    assert!(js_body.contains("This thread only"));
    assert!(js_body.contains("This thread and all child threads"));
    assert!(js_body.contains("Specific target thread(s)"));
    assert!(!js_body.contains("innerHTML"));

    // 2. Reject invalid grant_scope string with HTTP 400.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"cluster_wide"}"#),
    );
    assert_eq!(status, 400);

    // 3. Reject thread scope with non-empty target_threads with HTTP 400.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread","target_threads":["thread-peer-1"]}"#),
    );
    assert_eq!(status, 400);

    // 4. Reject thread_and_children with non-empty target_threads with HTTP 400.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_and_children","target_threads":["thread-peer-1"]}"#),
    );
    assert_eq!(status, 400);

    // 5. Reject thread_and_children and thread_to_thread when thread_id is missing on both pending request and approval.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0003/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_and_children"}"#),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0003/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread","target_threads":["thread-peer-a"]}"#),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0003/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread","target_threads":["thread-peer-a"]}"#),
    );
    assert_eq!(status, 400);

    // 6. Approve req-0001 via /api/approvals/{id}/approve with thread_and_children.
    let (status, _, approve1_body) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"minutes":15,"grant_scope":"thread_and_children"}"#),
    );
    assert_eq!(status, 200);
    let approve1: Value = serde_json::from_str(&approve1_body).expect("approve1 JSON");
    assert_eq!(approve1["card"]["status"], "approved");
    assert_eq!(approve1["card"]["grant_scope"], "thread_and_children");
    assert_eq!(approve1["card"]["thread_id"], "thread-parent-1");
    assert_eq!(approve1["grant"]["grant_scope"], "thread_and_children");
    assert_eq!(approve1["grant"]["thread_id"], "thread-parent-1");
    assert_eq!(approve1["grant"]["approver"], TEST_WEB_OWNER);

    // 7. Reject thread_to_thread without target_threads, with empty list, with wildcard *, or >16 entries.
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread"}"#),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread","target_threads":[]}"#),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread","target_threads":["thread-*"]}"#),
    );
    assert_eq!(status, 400);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"grant_scope":"thread_to_thread","target_threads":["thread-?"]}"#),
    );
    assert_eq!(status, 400);

    let too_many: Vec<String> = (0..17).map(|i| format!("thread-{i}")).collect();
    let too_many_body = json!({
        "grant_scope": "thread_to_thread",
        "target_threads": too_many
    })
    .to_string();
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(&too_many_body),
    );
    assert_eq!(status, 400);

    // 8. Approve req-0002 with valid thread_to_thread target_threads.
    let (status, _, approve2_body) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0002/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(
            r#"{"grant_scope":"thread_to_thread","target_threads":["thread-peer-a","thread-peer-b"]}"#,
        ),
    );
    assert_eq!(status, 200);
    let approve2: Value = serde_json::from_str(&approve2_body).expect("approve2 JSON");
    assert_eq!(approve2["card"]["grant_scope"], "thread_to_thread");
    assert_eq!(
        approve2["card"]["target_threads"],
        json!(["thread-peer-a", "thread-peer-b"])
    );
    assert_eq!(approve2["grant"]["grant_scope"], "thread_to_thread");
    assert_eq!(
        approve2["grant"]["target_threads"],
        json!(["thread-peer-a", "thread-peer-b"])
    );

    // 9. Backwards-compatible approval of req-0003 without grant_scope defaults to "thread".
    let (status, _, approve3_body) = send_http(
        addr,
        "POST",
        "/api/approvals/req-0003/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{}"#),
    );
    assert_eq!(status, 200);
    let approve3: Value = serde_json::from_str(&approve3_body).expect("approve3 JSON");
    assert_eq!(approve3["grant"]["grant_scope"], "thread");
    assert!(approve3["grant"].get("target_threads").is_none());

    // 10. GET /api/cards reflects grant_scope, thread_id, and target_threads on StatusCard grants.
    let (status, _, cards_body) = send_http(
        addr,
        "GET",
        "/api/cards",
        &[("Authorization", TEST_WEB_AUTH_HEADER)],
        None,
    );
    assert_eq!(status, 200);
    let cards: Value = serde_json::from_str(&cards_body).expect("cards JSON");
    let grants = cards["status"]["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 3);
    assert_eq!(grants[0]["grant_scope"], "thread_and_children");
    assert_eq!(grants[0]["thread_id"], "thread-parent-1");
    assert_eq!(grants[1]["grant_scope"], "thread_to_thread");
    assert_eq!(
        grants[1]["target_threads"],
        json!(["thread-peer-a", "thread-peer-b"])
    );
    assert_eq!(grants[2]["grant_scope"], "thread");

    handle.shutdown();
}

#[test]
fn mcp_request_and_cards_support_grant_scope_and_backwards_compat() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig::default(),
    );

    let input_lines = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        // Valid thread_and_children request
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "ssh",
                    "nodes": ["node-a"],
                    "minutes": 15,
                    "reason": "Delegate to child workers",
                    "grant_scope": "thread_and_children",
                    "thread_id": "thread-root-1"
                }
            }
        }),
        // Valid thread_to_thread request
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "db-read",
                    "tenant": "billing",
                    "minutes": 10,
                    "reason": "Cross-thread read",
                    "grant_scope": "thread_to_thread",
                    "thread_id": "thread-root-2",
                    "target_threads": ["thread-worker-a"]
                }
            }
        }),
        // Inspect approval card for req-0002
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "keywarden_approval_card",
                "arguments": { "request_id": "req-0002" }
            }
        }),
        // Invalid: thread_and_children without thread_id
        json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "ssh",
                    "nodes": ["node-a"],
                    "minutes": 10,
                    "reason": "Missing thread_id",
                    "grant_scope": "thread_and_children"
                }
            }
        }),
        // Invalid: thread_to_thread with wildcard target
        json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "ssh",
                    "nodes": ["node-a"],
                    "minutes": 10,
                    "reason": "Wildcard rejected",
                    "grant_scope": "thread_to_thread",
                    "thread_id": "thread-root-3",
                    "target_threads": ["thread-*"]
                }
            }
        }),
        // Invalid: thread_to_thread without thread_id
        json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {
                "name": "keywarden_request",
                "arguments": {
                    "kind": "ssh",
                    "nodes": ["node-a"],
                    "minutes": 10,
                    "reason": "Missing thread_id for thread_to_thread",
                    "grant_scope": "thread_to_thread",
                    "target_threads": ["thread-worker-a"]
                }
            }
        }),
    ];

    let mut wire_in = String::new();
    for line in &input_lines {
        wire_in.push_str(&serde_json::to_string(line).expect("serialize"));
        wire_in.push('\n');
    }
    let mut wire_out = Vec::new();
    server
        .serve_io(Cursor::new(wire_in.as_bytes()), &mut wire_out)
        .expect("serve_io succeeds");

    let responses: Vec<Value> = String::from_utf8(wire_out)
        .expect("UTF-8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(responses.len(), 7);

    // 1. keywarden_request schema advertises grant_scope, thread_id, and target_threads.
    let req_tool = responses[0]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .find(|t| t["name"] == "keywarden_request")
        .expect("keywarden_request tool");
    let props = &req_tool["inputSchema"]["properties"];
    assert_eq!(
        props["grant_scope"]["enum"],
        json!(["thread", "thread_and_children", "thread_to_thread"])
    );
    assert_eq!(props["grant_scope"]["default"], "thread");
    assert_eq!(props["target_threads"]["type"], "array");
    assert_eq!(props["thread_id"]["type"], "string");

    // 2. RequestCard carries thread_and_children and thread_id.
    assert_eq!(responses[1]["result"]["isError"], false);
    assert_eq!(
        responses[1]["result"]["structuredContent"]["grant_scope"],
        "thread_and_children"
    );
    assert_eq!(
        responses[1]["result"]["structuredContent"]["thread_id"],
        "thread-root-1"
    );

    // 3. RequestCard carries thread_to_thread and target_threads.
    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["grant_scope"],
        "thread_to_thread"
    );
    assert_eq!(
        responses[2]["result"]["structuredContent"]["target_threads"],
        json!(["thread-worker-a"])
    );

    // 4. ApprovalCard includes grant_scope, thread_id, and target_threads.
    assert_eq!(responses[3]["result"]["isError"], false);
    assert_eq!(
        responses[3]["result"]["structuredContent"]["grant_scope"],
        "thread_to_thread"
    );
    assert_eq!(
        responses[3]["result"]["structuredContent"]["thread_id"],
        "thread-root-2"
    );
    assert_eq!(
        responses[3]["result"]["structuredContent"]["target_threads"],
        json!(["thread-worker-a"])
    );

    // 5, 6 & 7. Invalid scope inputs return tool errors.
    assert_eq!(responses[4]["result"]["isError"], true);
    assert_eq!(responses[5]["result"]["isError"], true);
    assert_eq!(responses[6]["result"]["isError"], true);

    // Backwards compatibility: legacy JSON payloads without scope fields deserialize cleanly.
    let legacy_pending: PendingRequest = serde_json::from_value(json!({
        "request_id": "req-legacy",
        "kind": "ssh",
        "pod": "pod-1",
        "session": "sess-1",
        "target": { "nodes": ["node-a"] },
        "requested_minutes": 15,
        "duration_cap_minutes": 15,
        "reason": "legacy",
        "risk_summary": "risk",
        "status": "pending",
        "created_at": "2026-12-08T00:00:00Z",
        "expires_at": "2026-12-08T00:10:00Z"
    }))
    .expect("legacy PendingRequest deserializes");
    assert_eq!(legacy_pending.grant_scope, GrantScope::Thread);
    assert!(legacy_pending.thread_id.is_none());
    assert!(legacy_pending.target_threads.is_empty());

    let legacy_grant: ActiveGrant = serde_json::from_value(json!({
        "grant_id": "grant-legacy",
        "kind": "ssh",
        "pod": "pod-1",
        "session": "sess-1",
        "target": { "nodes": ["node-a"] },
        "issued_at": "2026-12-08T00:00:00Z",
        "expires_at": "2026-12-08T00:15:00Z",
        "remaining_seconds": 900,
        "issuer": "approval-card",
        "approver": "owner"
    }))
    .expect("legacy ActiveGrant deserializes");
    assert_eq!(legacy_grant.grant_scope, None);
    let view = GrantView::from(&legacy_grant);
    assert_eq!(view.grant_scope, None);
    assert!(view.target_threads.is_empty());

    let legacy_approve: ApprovePendingRequest = serde_json::from_value(json!({
        "request_id": "req-legacy",
        "approver": "owner"
    }))
    .expect("legacy ApprovePendingRequest deserializes");
    assert_eq!(legacy_approve.grant_scope, GrantScope::Thread);
    assert!(legacy_approve.thread_id.is_none());
    assert!(legacy_approve.target_threads.is_empty());
}

#[test]
fn unix_socket_broker_client_rejects_unsupported_approval_queue_ops_without_dialing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing_sock = dir.path().join("never-dialed.sock");
    let client = UnixSocketBrokerClient::new(&missing_sock);

    assert!(matches!(
        client.request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: None,
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 10,
            reason: "test".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(keywarden_mcp::BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.list_pending(),
        Err(keywarden_mcp::BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.get_pending("req-0001"),
        Err(keywarden_mcp::BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.approve_pending(&ApprovePendingRequest {
            request_id: "req-0001".to_owned(),
            approver: "owner".to_owned(),
            minutes: Some(15),
            grant_scope: GrantScope::ThreadToThread,
            thread_id: Some("thread-src".to_owned()),
            target_threads: vec!["thread-dst".to_owned()],
        }),
        Err(keywarden_mcp::BrokerError::Unsupported(_))
    ));
    assert!(matches!(
        client.deny_pending(&keywarden_mcp::DenyPendingRequest {
            request_id: "req-0001".to_owned(),
            approver: "owner".to_owned(),
            reason: None,
        }),
        Err(keywarden_mcp::BrokerError::Unsupported(_))
    ));
}

#[test]
fn web_bind_fails_closed_when_auth_or_allowlists_unconfigured() {
    let broker = Arc::new(InMemoryBrokerClient::new()) as Arc<dyn BrokerClient>;
    let metrics = Arc::new(Metrics::new());

    // 1. Default config (auth: None) fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            ..WebConfig::default()
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("unauthenticated web config must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 2. Blank bearer token fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new("", TEST_WEB_OWNER)),
            ..WebConfig::default()
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("empty bearer token must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 3. Bearer token with whitespace or fewer than 32 characters fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new(
                "token with space that is long enough 12345",
                TEST_WEB_OWNER,
            )),
            ..WebConfig::default()
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("token with whitespace must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    let short_token = "a".repeat(31);
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new(&short_token, TEST_WEB_OWNER)),
            ..WebConfig::default()
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("short bearer token (< 32 chars) must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 4. Empty owner principal fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, "   ")),
            ..WebConfig::default()
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("blank owner principal must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 5. Wildcard allowed_hosts fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER)),
            allowed_hosts: vec!["*.example.test".to_owned()],
            allowed_origins: vec!["https://approvals.example.test".to_owned()],
            base_url: None,
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("wildcard host allowlist must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 6. Explicit allowed_hosts without allowed_origins or base_url fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER)),
            allowed_hosts: vec!["approvals.example.test".to_owned()],
            allowed_origins: Vec::new(),
            base_url: None,
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("allowed_hosts without allowed_origins or base_url must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 7. Non-loopback bind without explicit allowlists or base_url fails closed.
    let err = WebServer::bind(
        WebConfig {
            listen_addr: "0.0.0.0:0".to_owned(),
            auth: Some(WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER)),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            base_url: None,
        },
        Arc::clone(&broker),
        Arc::clone(&metrics),
    )
    .expect_err("non-loopback bind without allowlists must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    // 8. Debug formatting redacts bearer token.
    let auth = WebAuthConfig::new(TEST_WEB_TOKEN, TEST_WEB_OWNER);
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains(TEST_WEB_TOKEN));
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn web_blocks_unauth_dns_rebinding_origin_mismatch_and_forged_approver() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());

    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 20,
            reason: "Security test request".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0001");
    let _ = broker
        .request_access(&AccessRequest {
            kind: AccessKind::DbRead,
            pod: Some("agent-1".to_owned()),
            session: Some("sess-1".to_owned()),
            target: AccessTarget {
                tenant: Some("billing".to_owned()),
                ..AccessTarget::default()
            },
            minutes: 10,
            reason: "Second security test request".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("seed req-0002");

    let server = WebServer::bind(
        test_web_config(),
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
    )
    .expect("bind ephemeral port");
    let handle = server.spawn();
    let addr = handle.local_addr();
    let same_origin = format!("http://{addr}");

    // 1. Unauthenticated requests to all API endpoints return 401 Unauthorized.
    for (method, path, body) in [
        ("GET", "/api/cards", None),
        ("GET", "/api/nonexistent", None),
        ("POST", "/api/requests/req-0001/approve", Some("{}")),
        ("POST", "/api/requests/req-0001/deny", Some("{}")),
        ("POST", "/api/grants/all/revoke", Some("{}")),
    ] {
        let (status, head, _) = send_http(addr, method, path, &[("Origin", &same_origin)], body);
        assert_eq!(status, 401, "expected 401 for unauth {method} {path}");
        assert!(head.contains("WWW-Authenticate: Bearer realm=\"keywarden\""));
    }

    // 2. Wrong bearer token returns 401 Unauthorized.
    let (status, _, _) = send_http(
        addr,
        "GET",
        "/api/cards",
        &[("Authorization", "Bearer wrong-token-value")],
        None,
    );
    assert_eq!(status, 401);

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", "Bearer wrong-token-value"),
            ("Origin", &same_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 401);

    // 3. DNS rebinding: attacker binds evil.example to 127.0.0.1 and sends matching Host + Origin
    // + Sec-Fetch-Site: same-origin (and even a valid Bearer token). Must be rejected with 403.
    let rebind_host = format!("evil.example:{}", addr.port());
    let rebind_origin = format!("http://{rebind_host}");
    let rebind_get = format!("GET / HTTP/1.1\r\nHost: {rebind_host}\r\nConnection: close\r\n\r\n");
    let (status, _, _) = send_raw_http_bytes(addr, rebind_get.as_bytes());
    assert_eq!(status, 403);

    let rebind_metrics =
        format!("GET /metrics HTTP/1.1\r\nHost: {rebind_host}\r\nConnection: close\r\n\r\n");
    let (status, _, _) = send_raw_http_bytes(addr, rebind_metrics.as_bytes());
    assert_eq!(status, 403);

    let (status, _, _) = send_http(addr, "GET", "/metrics", &[], None);
    assert_eq!(status, 200);

    let rebind_cards = format!(
        "GET /api/cards HTTP/1.1\r\nHost: {rebind_host}\r\nAuthorization: {TEST_WEB_AUTH_HEADER}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = send_raw_http_bytes(addr, rebind_cards.as_bytes());
    assert_eq!(status, 403);

    let rebind_post = format!(
        "POST /api/requests/req-0001/approve HTTP/1.1\r\n\
         Host: {rebind_host}\r\n\
         Authorization: {TEST_WEB_AUTH_HEADER}\r\n\
         Origin: {rebind_origin}\r\n\
         Sec-Fetch-Site: same-origin\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let (status, _, _) = send_raw_http_bytes(addr, rebind_post.as_bytes());
    assert_eq!(status, 403);

    // 4. Cross-host Origin mismatch between two allowlisted loopback hosts (127.0.0.1 vs localhost)
    // is rejected with 403.
    let localhost_origin = format!("http://localhost:{}", addr.port());
    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &localhost_origin),
        ],
        Some("{}"),
    );
    assert_eq!(status, 403);

    // 5. Duplicate security-critical Host or Authorization headers are rejected with 400.
    let dup_host_req = format!(
        "GET /api/cards HTTP/1.1\r\nHost: {addr}\r\nHost: evil.example\r\nAuthorization: {TEST_WEB_AUTH_HEADER}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = send_raw_http_bytes(addr, dup_host_req.as_bytes());
    assert_eq!(status, 400);

    let dup_auth_req = format!(
        "GET /api/cards HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong\r\nAuthorization: {TEST_WEB_AUTH_HEADER}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = send_raw_http_bytes(addr, dup_auth_req.as_bytes());
    assert_eq!(status, 400);

    // 6. Forged client-supplied `approver` field is rejected with 400 on both approve and deny.
    let (status, _, err_body) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"approver":"forged-admin","minutes":10}"#),
    );
    assert_eq!(status, 400);
    assert!(err_body.contains("unknown field"));

    let (status, _, err_body) = send_http(
        addr,
        "POST",
        "/api/requests/req-0002/deny",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"approver":"forged-admin"}"#),
    );
    assert_eq!(status, 400);
    assert!(err_body.contains("unknown field"));

    // 7. Authenticated approve & deny derive `approver` strictly from server config.
    let (status, _, approve_body) = send_http(
        addr,
        "POST",
        "/api/requests/req-0001/approve",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"minutes":10}"#),
    );
    assert_eq!(status, 200);
    let approve_json: Value = serde_json::from_str(&approve_body).expect("approve JSON");
    assert_eq!(approve_json["grant"]["approver"], TEST_WEB_OWNER);
    let stored_req1 = broker
        .get_pending("req-0001")
        .expect("get_pending")
        .expect("req-0001 present");
    assert_eq!(stored_req1.approver.as_deref(), Some(TEST_WEB_OWNER));

    let (status, _, _) = send_http(
        addr,
        "POST",
        "/api/requests/req-0002/deny",
        &[
            ("Authorization", TEST_WEB_AUTH_HEADER),
            ("Origin", &same_origin),
        ],
        Some(r#"{"reason":"nope"}"#),
    );
    assert_eq!(status, 200);
    let stored_req2 = broker
        .get_pending("req-0002")
        .expect("get_pending")
        .expect("req-0002 present");
    assert_eq!(stored_req2.approver.as_deref(), Some(TEST_WEB_OWNER));

    handle.shutdown();
}

#[test]
fn db_read_request_and_approval_allow_unbounded_duration_and_card_omits_max() {
    let broker = Arc::new(InMemoryBrokerClient::new());
    let metrics = Arc::new(Metrics::new());
    let server = McpServer::new(
        Arc::clone(&broker) as Arc<dyn BrokerClient>,
        Arc::clone(&metrics),
        McpConfig {
            base_url: Some("https://kw.example".to_owned()),
        },
    );

    // 1. keywarden_request tool schema has no maximum on minutes; metrics-scrape still caps at 60.
    let tools_json = server
        .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#)
        .expect("tools/list response");
    let tools = tools_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    let req_tool = tools
        .iter()
        .find(|t| t["name"] == "keywarden_request")
        .expect("keywarden_request tool");
    assert!(
        req_tool["inputSchema"]["properties"]["minutes"]
            .get("maximum")
            .is_none(),
        "keywarden_request minutes must not have a hardcoded maximum"
    );
    let metrics_tool = tools
        .iter()
        .find(|t| t["name"] == "keywarden_request_metrics_scrape")
        .expect("keywarden_request_metrics_scrape tool");
    assert_eq!(
        metrics_tool["inputSchema"]["properties"]["minutes"]["maximum"],
        60
    );

    // 2. db-read requests for 12h (720m), 24h (1440m), and 7d (10080m) are accepted unclamped.
    let mut last_req_id = String::new();
    for minutes in [720u32, 1440, 10080] {
        let outcome = broker
            .request_access(&AccessRequest {
                kind: AccessKind::DbRead,
                pod: Some("agent-cf".to_owned()),
                session: Some("sess-cf".to_owned()),
                target: AccessTarget {
                    tenant: Some("contracts".to_owned()),
                    ..AccessTarget::default()
                },
                minutes,
                reason: format!("Long analysis {minutes}m"),
                approval_token: None,
                ssh_public_key: None,
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            })
            .expect("long db-read request succeeds");
        let pending = match outcome {
            keywarden_mcp::AccessRequestOutcome::Pending { request } => request,
            other => panic!("expected pending db-read request, got {other:?}"),
        };
        assert_eq!(pending.requested_minutes, minutes);
        assert_eq!(pending.duration_cap_minutes, minutes);

        let card = ApprovalCard::from_pending(&pending, Some("https://kw.example"));
        assert_eq!(card.max_duration_minutes, None);
        let card_json = serde_json::to_value(&card).expect("serialize card");
        assert!(card_json.get("max_duration_minutes").is_none());
        assert!(card.render_markdown().contains("no upper limit"));
        last_req_id = pending.request_id;
    }

    // 3. Owner can approve and adjust a db-read request to 2880 minutes (48h).
    let approved = broker
        .approve_pending(&ApprovePendingRequest {
            request_id: last_req_id,
            approver: "thomas".to_owned(),
            minutes: Some(2880),
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("approve db-read with 2880m succeeds");
    assert_eq!(approved.request.duration_cap_minutes, 2880);
    assert_eq!(
        approved.grant.expect("grant issued").remaining_seconds,
        2880 * 60
    );

    // 4. Zero-minute and overflow db-read requests fail cleanly.
    assert!(matches!(
        broker.request_access(&AccessRequest {
            kind: AccessKind::DbRead,
            pod: Some("agent-cf".to_owned()),
            session: Some("sess-cf".to_owned()),
            target: AccessTarget {
                tenant: Some("contracts".to_owned()),
                ..AccessTarget::default()
            },
            minutes: 0,
            reason: "Zero minutes".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(keywarden_mcp::BrokerError::InvalidRequest(_))
    ));

    let overflow_pending = match broker
        .request_access(&AccessRequest {
            kind: AccessKind::DbRead,
            pod: Some("agent-cf".to_owned()),
            session: Some("sess-cf".to_owned()),
            target: AccessTarget {
                tenant: Some("contracts".to_owned()),
                ..AccessTarget::default()
            },
            minutes: u32::MAX,
            reason: "Overflow minutes".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("pending created before mint")
    {
        keywarden_mcp::AccessRequestOutcome::Pending { request } => request,
        other => panic!("expected pending, got {other:?}"),
    };
    assert!(matches!(
        broker.approve_pending(&ApprovePendingRequest {
            request_id: overflow_pending.request_id,
            approver: "thomas".to_owned(),
            minutes: Some(u32::MAX),
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(keywarden_mcp::BrokerError::InvalidRequest(_))
    ));

    // 5. SSH remains capped at 60 minutes on request, card, and approval.
    assert!(matches!(
        broker.request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-cf".to_owned()),
            session: Some("sess-cf".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 61,
            reason: "Over cap ssh".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(keywarden_mcp::BrokerError::InvalidRequest(_))
    ));
    let ssh_pending = match broker
        .request_access(&AccessRequest {
            kind: AccessKind::Ssh,
            pod: Some("agent-cf".to_owned()),
            session: Some("sess-cf".to_owned()),
            target: AccessTarget {
                nodes: Some(vec!["node-a".to_owned()]),
                ..AccessTarget::default()
            },
            minutes: 30,
            reason: "Valid ssh".to_owned(),
            approval_token: None,
            ssh_public_key: None,
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        })
        .expect("valid ssh request")
    {
        keywarden_mcp::AccessRequestOutcome::Pending { request } => request,
        other => panic!("expected pending ssh, got {other:?}"),
    };
    let ssh_card = ApprovalCard::from_pending(&ssh_pending, Some("https://kw.example"));
    assert_eq!(ssh_card.max_duration_minutes, Some(60));
    assert!(ssh_card.render_markdown().contains("max 60 min"));
    assert!(matches!(
        broker.approve_pending(&ApprovePendingRequest {
            request_id: ssh_pending.request_id,
            approver: "thomas".to_owned(),
            minutes: Some(61),
            grant_scope: GrantScope::Thread,
            thread_id: None,
            target_threads: Vec::new(),
        }),
        Err(keywarden_mcp::BrokerError::InvalidRequest(_))
    ));
}
