//! Integration tests for `keywarden-node` local primary -> peer HTTP relay failover (`mo-zywl24`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};
use keywarden_node::{
    parse_peer_broker_list, BrokerClient, FailoverBrokerClient, NodeConfig, NodeError,
    PeerHttpBrokerClient, UnixBrokerClient,
};
use keywarden_signer::{
    ed25519_verifying_key_from_openssh, sign_peer_response_with_ca, verify_peer_request, CaSigner,
    NodeKeyRing, DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS, DEFAULT_PEER_REQUEST_SKEW_SECONDS,
};
use ssh_key::{Algorithm, PrivateKey};
use tempfile::TempDir;
use time::OffsetDateTime;

fn test_ca() -> (Arc<CaSigner>, VerifyingKey) {
    let ca_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("gen ca");
    let pub_openssh = ca_key.public_key().to_openssh().expect("ca pub");
    let vk = ed25519_verifying_key_from_openssh(&pub_openssh).expect("ca vk");
    (
        Arc::new(CaSigner::from_private_key(ca_key).expect("ca")),
        vk,
    )
}

#[test]
fn parse_and_validate_peer_broker_urls() {
    assert_eq!(
        parse_peer_broker_list(" http://100.64.0.1:9120, ,http://100.64.0.2:9120 "),
        vec!["http://100.64.0.1:9120", "http://100.64.0.2:9120"]
    );

    let cfg = NodeConfig::from_json_str(
        r#"{
            "node": "hq1",
            "peerBrokerUrls": ["http://100.64.0.1:9120"]
        }"#,
    )
    .expect("valid config");
    assert_eq!(cfg.peer_broker_urls, vec!["http://100.64.0.1:9120"]);

    assert!(NodeConfig::from_json_str(
        r#"{
            "node": "hq1",
            "peerBrokerUrls": ["ftp://100.64.0.1:9120"]
        }"#
    )
    .is_err());

    // Hardening: IPv6 URL validation.
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (_, ca_vk) = test_ca();
    assert!(PeerHttpBrokerClient::new("http://[::1]:9120", "node-a", sk.clone(), ca_vk).is_ok());
    assert!(PeerHttpBrokerClient::new("http://[::1]", "node-a", sk.clone(), ca_vk).is_ok());
    assert!(PeerHttpBrokerClient::new("http://::1:9120", "node-a", sk.clone(), ca_vk).is_err());
    assert!(PeerHttpBrokerClient::new("http://[::1:9120", "node-a", sk.clone(), ca_vk).is_err());
    assert!(
        PeerHttpBrokerClient::new("http://[not-an-ip]:80", "node-a", sk.clone(), ca_vk).is_err()
    );
    assert!(PeerHttpBrokerClient::new("http://[not-an-ip]", "node-a", sk, ca_vk).is_err());
}

enum MockPeerMode {
    Valid,
    Unsigned,
    WrongNonce,
    WrongOp,
    WrongNode,
    EvilErrorBody,
}

fn spawn_mock_peer_http(
    node_keys: NodeKeyRing,
    ca: Arc<CaSigner>,
    mode: MockPeerMode,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
    let addr = listener.local_addr().expect("local addr");
    let expected_aud = addr.to_string();
    listener.set_nonblocking(true).expect("nonblocking");

    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).expect("peer json");
                    let token = parsed["token"].as_str().expect("signed token");

                    if matches!(mode, MockPeerMode::EvilErrorBody) {
                        let err_body = format!("bad\nkeywarden-node: forged {}", "z".repeat(200));
                        let resp = format!(
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                            err_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        continue;
                    }

                    let (op, verified, payload) = match path {
                        "/v1/peer/attestation" => {
                            let v = verify_peer_request::<serde_json::Value>(
                                token,
                                "submit_attestation",
                                &expected_aud,
                                &node_keys,
                                OffsetDateTime::now_utc(),
                                DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                                DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                            )
                            .expect("valid peer attestation auth");
                            assert_eq!(v.node, "node-a");
                            hits.fetch_add(1, Ordering::Relaxed);
                            (
                                "submit_attestation",
                                v,
                                serde_json::json!({"ok":true,"attestation":{"node":"node-a","expires_at":"2099-01-01T00:00:00Z"}}),
                            )
                        }
                        "/v1/peer/revocations" => {
                            let v = verify_peer_request::<serde_json::Value>(
                                token,
                                "list_revocations",
                                &expected_aud,
                                &node_keys,
                                OffsetDateTime::now_utc(),
                                DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                                DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                            )
                            .expect("valid peer revocations auth");
                            assert_eq!(v.node, "node-a");
                            hits.fetch_add(1, Ordering::Relaxed);
                            (
                                "list_revocations",
                                v,
                                serde_json::json!({"ok":true,"revocations":[{"id":7,"serial":777}],"has_more":false,"next_cursor":7,"incomplete":false}),
                            )
                        }
                        _ => continue,
                    };

                    let resp_body = match mode {
                        MockPeerMode::Unsigned => payload.to_string(),
                        MockPeerMode::WrongNonce => {
                            let signed = sign_peer_response_with_ca(
                                &ca,
                                "00000000000000000000000000000000",
                                op,
                                &verified.node,
                                &payload,
                            )
                            .expect("sign");
                            serde_json::to_string(&signed).expect("json")
                        }
                        MockPeerMode::WrongOp => {
                            let signed = sign_peer_response_with_ca(
                                &ca,
                                &verified.nonce,
                                "wrong_op",
                                &verified.node,
                                &payload,
                            )
                            .expect("sign");
                            serde_json::to_string(&signed).expect("json")
                        }
                        MockPeerMode::WrongNode => {
                            let signed = sign_peer_response_with_ca(
                                &ca,
                                &verified.nonce,
                                op,
                                "node-evil",
                                &payload,
                            )
                            .expect("sign");
                            serde_json::to_string(&signed).expect("json")
                        }
                        MockPeerMode::Valid => {
                            let signed = sign_peer_response_with_ca(
                                &ca,
                                &verified.nonce,
                                op,
                                &verified.node,
                                &payload,
                            )
                            .expect("sign");
                            serde_json::to_string(&signed).expect("json")
                        }
                        MockPeerMode::EvilErrorBody => unreachable!(),
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    format!("http://{addr}")
}

fn spawn_hung_peer_http(stop: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind hung peer");
    let addr = listener.local_addr().expect("local addr");
    listener.set_nonblocking(true).expect("nonblocking");
    thread::spawn(move || {
        let mut held = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => held.push(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

fn spawn_slow_drip_peer_http(stop: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind slow-drip peer");
    let addr = listener.local_addr().expect("local addr");
    listener.set_nonblocking(true).expect("nonblocking");
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let stop_c = Arc::clone(&stop);
                    thread::spawn(move || {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
                        let _ = stream.flush();
                        for _ in 0..100 {
                            if stop_c.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(120));
                            if stream.write_all(b"x").is_err() {
                                break;
                            }
                            let _ = stream.flush();
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

fn spawn_mock_unix_broker(
    sock_path: std::path::PathBuf,
    response_fn: impl Fn(&str) -> &'static str + Send + 'static,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let listener = UnixListener::bind(&sock_path).expect("bind unix");
    listener.set_nonblocking(true).expect("nonblocking");
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    hits.fetch_add(1, Ordering::Relaxed);
                    let resp = response_fn(&line);
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
}

#[test]
fn failover_prefers_local_socket_and_falls_back_to_signed_peer_relay() {
    let dir = TempDir::new().expect("tempdir");
    let sock_path = dir.path().join("node.sock");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let peer_hits = Arc::new(AtomicUsize::new(0));
    let unix_hits = Arc::new(AtomicUsize::new(0));

    let peer_url = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::Valid,
        Arc::clone(&peer_hits),
        Arc::clone(&stop),
    );
    let peer =
        PeerHttpBrokerClient::new(peer_url.clone(), "node-a", sk, ca_vk).expect("peer client");

    // Case 1: Local Unix socket is absent (k3s stopped) -> fails over to peer HTTP relay.
    let client_no_local = FailoverBrokerClient::new(
        UnixBrokerClient::new(dir.path().join("missing.sock")),
        vec![peer.clone()],
    );
    client_no_local
        .submit_attestation("v4.public.fake.fake")
        .expect("peer attestation succeeds");
    assert_eq!(
        client_no_local.active_transport(),
        ("peer", Some(peer_url.clone()))
    );
    let feed = client_no_local
        .list_revocations(0, Some("node-a"))
        .expect("peer revocations succeed");
    assert_eq!(feed.entries.len(), 1);
    assert_eq!(feed.entries[0].serial, Some(777));
    assert_eq!(peer_hits.load(Ordering::Relaxed), 2);

    // Case 2: Local Unix socket is present -> primary local socket is used, zero peer calls.
    spawn_mock_unix_broker(
        sock_path.clone(),
        |line| {
            if line.contains("submit_attestation") {
                "{\"ok\":true,\"attestation\":{\"node\":\"node-a\",\"expires_at\":\"2099-01-01T00:00:00Z\"}}\n"
            } else {
                "{\"ok\":true,\"revocations\":[{\"id\":3,\"serial\":333}],\"has_more\":false,\"next_cursor\":3,\"incomplete\":false}\n"
            }
        },
        Arc::clone(&unix_hits),
        Arc::clone(&stop),
    );
    let client_with_local =
        FailoverBrokerClient::new(UnixBrokerClient::new(&sock_path), vec![peer]);
    client_with_local
        .submit_attestation("v4.public.fake.fake")
        .expect("local attestation succeeds");
    assert_eq!(client_with_local.active_transport(), ("local", None));
    let local_feed = client_with_local
        .list_revocations(0, Some("node-a"))
        .expect("local revocations succeed");
    assert_eq!(local_feed.entries[0].serial, Some(333));
    assert_eq!(unix_hits.load(Ordering::Relaxed), 2);
    assert_eq!(peer_hits.load(Ordering::Relaxed), 2);

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn peer_client_rejects_unauthenticated_and_mismatched_responses() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    for mode in [
        MockPeerMode::Unsigned,
        MockPeerMode::WrongNonce,
        MockPeerMode::WrongOp,
        MockPeerMode::WrongNode,
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let url = spawn_mock_peer_http(
            node_keys.clone(),
            Arc::clone(&ca),
            mode,
            hits,
            Arc::clone(&stop),
        );
        let client =
            PeerHttpBrokerClient::new(url, "node-a", sk.clone(), ca_vk).expect("peer client");
        assert!(
            client.list_revocations(0, Some("node-a")).is_err(),
            "unauthenticated/mismatched response must be rejected"
        );
    }

    // Error response bodies with newlines/control chars are escaped and truncated.
    let hits = Arc::new(AtomicUsize::new(0));
    let evil_url = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::EvilErrorBody,
        hits,
        Arc::clone(&stop),
    );
    let evil_client = PeerHttpBrokerClient::new(evil_url, "node-a", sk, ca_vk).expect("client");
    let err = evil_client
        .list_revocations(0, Some("node-a"))
        .expect_err("500 error")
        .to_string();
    assert!(!err.contains('\n'), "error must escape newline: {err}");
    assert!(err.len() < 200, "error must be truncated: {err}");

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn failover_does_not_retry_local_policy_refusal_but_retries_retryable() {
    let dir = TempDir::new().expect("tempdir");
    let refuse_sock = dir.path().join("refuse.sock");
    let retry_sock = dir.path().join("retry.sock");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let peer_hits = Arc::new(AtomicUsize::new(0));
    let unix_hits = Arc::new(AtomicUsize::new(0));
    let peer_url = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::Valid,
        Arc::clone(&peer_hits),
        Arc::clone(&stop),
    );
    let peer = PeerHttpBrokerClient::new(peer_url, "node-a", sk, ca_vk).expect("peer");

    // 1. Deterministic local refusal (retryable: false) must NOT fail over to peer.
    spawn_mock_unix_broker(
        refuse_sock.clone(),
        |_| "{\"ok\":false,\"retryable\":false,\"error\":\"untrusted node key\"}\n",
        Arc::clone(&unix_hits),
        Arc::clone(&stop),
    );
    let refuse_client =
        FailoverBrokerClient::new(UnixBrokerClient::new(&refuse_sock), vec![peer.clone()]);
    let err = refuse_client
        .submit_attestation("v4.public.fake.fake")
        .expect_err("refusal must fail");
    assert!(matches!(err, NodeError::BrokerRefused(_)), "got: {err:?}");
    assert_eq!(peer_hits.load(Ordering::Relaxed), 0);

    // 2. Retryable local failure (retryable: true) MUST fail over to peer.
    spawn_mock_unix_broker(
        retry_sock.clone(),
        |_| "{\"ok\":false,\"retryable\":true,\"error\":\"store unavailable\"}\n",
        Arc::clone(&unix_hits),
        Arc::clone(&stop),
    );
    let retry_client = FailoverBrokerClient::new(UnixBrokerClient::new(&retry_sock), vec![peer]);
    retry_client
        .submit_attestation("v4.public.fake.fake")
        .expect("retryable local error should fail over to peer");
    assert_eq!(peer_hits.load(Ordering::Relaxed), 1);

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn dead_hung_and_slow_drip_peers_stay_bounded_and_remember_good_peer() {
    let dir = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let good_hits = Arc::new(AtomicUsize::new(0));

    let hung1 = spawn_hung_peer_http(Arc::clone(&stop));
    let hung2 = spawn_hung_peer_http(Arc::clone(&stop));
    let slow = spawn_slow_drip_peer_http(Arc::clone(&stop));
    let good = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::Valid,
        Arc::clone(&good_hits),
        Arc::clone(&stop),
    );

    let call_deadline = Duration::from_millis(250);
    let peers = vec![
        PeerHttpBrokerClient::new(hung1, "node-a", sk.clone(), ca_vk)
            .expect("hung1")
            .with_connect_timeout(Duration::from_millis(150))
            .with_call_deadline(call_deadline),
        PeerHttpBrokerClient::new(hung2, "node-a", sk.clone(), ca_vk)
            .expect("hung2")
            .with_connect_timeout(Duration::from_millis(150))
            .with_call_deadline(call_deadline),
        PeerHttpBrokerClient::new(slow, "node-a", sk.clone(), ca_vk)
            .expect("slow")
            .with_connect_timeout(Duration::from_millis(150))
            .with_call_deadline(call_deadline),
        PeerHttpBrokerClient::new(good.clone(), "node-a", sk, ca_vk)
            .expect("good")
            .with_connect_timeout(Duration::from_millis(150))
            .with_call_deadline(Duration::from_secs(2)),
    ];

    let client = FailoverBrokerClient::new(
        UnixBrokerClient::new(dir.path().join("missing.sock")),
        peers,
    )
    .with_peer_budget(Duration::from_secs(5));

    // First call hits hung1, hung2, slow (each bounded by 250ms wall-clock deadline), then good.
    let t1 = Instant::now();
    client
        .submit_attestation("v4.public.fake.fake")
        .expect("first failover succeeds via good peer");
    let first_elapsed = t1.elapsed();
    assert!(
        first_elapsed < Duration::from_secs(2),
        "2 hung + 1 slow-drip peer should finish quickly via deadline, took {first_elapsed:?}"
    );
    assert_eq!(client.active_transport(), ("peer", Some(good)));

    // Second call goes straight to the remembered good peer without retrying backed-off dead peers.
    let t2 = Instant::now();
    client
        .list_revocations(0, Some("node-a"))
        .expect("second call uses remembered good peer");
    let second_elapsed = t2.elapsed();
    assert!(
        second_elapsed < Duration::from_millis(200),
        "remembered good peer should be hit immediately, took {second_elapsed:?}"
    );
    assert_eq!(good_hits.load(Ordering::Relaxed), 2);

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn slow_multi_page_peer_stays_bounded_by_shared_deadline() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let pages_served = Arc::new(AtomicUsize::new(0));
    let pages_c = Arc::clone(&pages_served);
    let stop_c = Arc::clone(&stop);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind paging peer");
    let addr = listener.local_addr().expect("local addr");
    let expected_aud = addr.to_string();
    listener.set_nonblocking(true).expect("nonblocking");

    thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).expect("peer json");
                    let token = parsed["token"].as_str().expect("signed token");
                    let verified = verify_peer_request::<serde_json::Value>(
                        token,
                        "list_revocations",
                        &expected_aud,
                        &node_keys,
                        OffsetDateTime::now_utc(),
                        DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                        DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                    )
                    .expect("valid request");
                    let page = pages_c.fetch_add(1, Ordering::Relaxed) as u64 + 1;
                    // Sleep 150ms per page; 64 pages without a shared deadline would take ~9.6s.
                    thread::sleep(Duration::from_millis(150));
                    let payload = serde_json::json!({
                        "ok": true,
                        "revocations": [{ "id": page, "serial": page }],
                        "has_more": true,
                        "next_cursor": page,
                        "incomplete": false
                    });
                    let signed = sign_peer_response_with_ca(
                        &ca,
                        &verified.nonce,
                        "list_revocations",
                        &verified.node,
                        &payload,
                    )
                    .expect("sign");
                    let resp_body = serde_json::to_string(&signed).expect("json");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let client = PeerHttpBrokerClient::new(format!("http://{addr}"), "node-a", sk, ca_vk)
        .expect("peer client")
        .with_connect_timeout(Duration::from_millis(150))
        .with_call_deadline(Duration::from_millis(400));

    let t0 = Instant::now();
    let err = client
        .list_revocations(0, Some("node-a"))
        .expect_err("slow multi-page peer must time out under shared deadline");
    let elapsed = t0.elapsed();
    let pages = pages_served.load(Ordering::Relaxed);
    assert!(
        err.to_string().contains("timed out") || err.to_string().contains("deadline"),
        "expected timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "shared deadline should stop paging quickly, took {elapsed:?} ({pages} pages)"
    );
    assert!(
        pages < 10,
        "shared deadline should prevent fetching all 64 pages, fetched {pages}"
    );

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn three_hung_peers_do_not_starve_healthy_fourth_peer() {
    let dir = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let good_hits = Arc::new(AtomicUsize::new(0));

    let hung1 = spawn_hung_peer_http(Arc::clone(&stop));
    let hung2 = spawn_hung_peer_http(Arc::clone(&stop));
    let hung3 = spawn_hung_peer_http(Arc::clone(&stop));
    let good = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::Valid,
        Arc::clone(&good_hits),
        Arc::clone(&stop),
    );

    // Deliberately leave call_deadline large (5s each) to prove FailoverBrokerClient's per-peer
    // fair-share budget prevents 3 hung peers from consuming the entire 2s failover budget.
    let peers = vec![
        PeerHttpBrokerClient::new(hung1, "node-a", sk.clone(), ca_vk)
            .expect("hung1")
            .with_call_deadline(Duration::from_secs(5)),
        PeerHttpBrokerClient::new(hung2, "node-a", sk.clone(), ca_vk)
            .expect("hung2")
            .with_call_deadline(Duration::from_secs(5)),
        PeerHttpBrokerClient::new(hung3, "node-a", sk.clone(), ca_vk)
            .expect("hung3")
            .with_call_deadline(Duration::from_secs(5)),
        PeerHttpBrokerClient::new(good.clone(), "node-a", sk, ca_vk)
            .expect("good")
            .with_call_deadline(Duration::from_secs(5)),
    ];

    let client = FailoverBrokerClient::new(
        UnixBrokerClient::new(dir.path().join("missing.sock")),
        peers,
    )
    .with_peer_budget(Duration::from_secs(2))
    .with_peer_attempt_cap(Duration::from_secs(1));

    let t0 = Instant::now();
    client
        .submit_attestation("v4.public.fake.fake")
        .expect("4th healthy peer must be reached and succeed");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(2500),
        "3 hung peers must not starve 4th healthy peer, took {elapsed:?}"
    );
    assert_eq!(client.active_transport(), ("peer", Some(good)));
    assert_eq!(good_hits.load(Ordering::Relaxed), 1);

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn peer_policy_refusal_is_not_retried_or_backed_off() {
    let dir = TempDir::new().expect("tempdir");
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let (ca, ca_vk) = test_ca();
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let refusal_hits = Arc::new(AtomicUsize::new(0));
    let backup_hits = Arc::new(AtomicUsize::new(0));

    let refusal_hits_c = Arc::clone(&refusal_hits);
    let stop_c = Arc::clone(&stop);
    let node_keys_c = node_keys.clone();
    let ca_c = Arc::clone(&ca);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind refusal peer");
    let addr = listener.local_addr().expect("local addr");
    let expected_aud = addr.to_string();
    listener.set_nonblocking(true).expect("nonblocking");
    thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0
                            || line == "\r\n"
                            || line == "\n"
                        {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).expect("peer json");
                    let token = parsed["token"].as_str().expect("signed token");
                    let verified = verify_peer_request::<serde_json::Value>(
                        token,
                        "submit_attestation",
                        &expected_aud,
                        &node_keys_c,
                        OffsetDateTime::now_utc(),
                        DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                        DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                    )
                    .expect("valid request");
                    refusal_hits_c.fetch_add(1, Ordering::Relaxed);
                    let payload = serde_json::json!({
                        "ok": false,
                        "retryable": false,
                        "error": "untrusted node key"
                    });
                    let signed = sign_peer_response_with_ca(
                        &ca_c,
                        &verified.nonce,
                        "submit_attestation",
                        &verified.node,
                        &payload,
                    )
                    .expect("sign");
                    let resp_body = serde_json::to_string(&signed).expect("json");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let backup_url = spawn_mock_peer_http(
        node_keys,
        ca,
        MockPeerMode::Valid,
        Arc::clone(&backup_hits),
        Arc::clone(&stop),
    );
    let client = FailoverBrokerClient::new(
        UnixBrokerClient::new(dir.path().join("missing.sock")),
        vec![
            PeerHttpBrokerClient::new(format!("http://{addr}"), "node-a", sk.clone(), ca_vk)
                .expect("refusal peer"),
            PeerHttpBrokerClient::new(backup_url, "node-a", sk, ca_vk).expect("backup peer"),
        ],
    );

    // First call: refusal peer returns non-retryable BrokerRefused; backup peer must NOT be hit.
    let err1 = client
        .submit_attestation("v4.public.fake.fake")
        .expect_err("peer refusal must fail");
    assert!(matches!(err1, NodeError::BrokerRefused(_)), "got: {err1:?}");
    assert_eq!(refusal_hits.load(Ordering::Relaxed), 1);
    assert_eq!(backup_hits.load(Ordering::Relaxed), 0);

    // Second call: refusal peer must NOT be backed off, so it is hit again (not skipped to backup).
    let err2 = client
        .submit_attestation("v4.public.fake.fake")
        .expect_err("peer refusal must still hit primary peer");
    assert!(matches!(err2, NodeError::BrokerRefused(_)), "got: {err2:?}");
    assert_eq!(refusal_hits.load(Ordering::Relaxed), 2);
    assert_eq!(backup_hits.load(Ordering::Relaxed), 0);

    stop.store(true, Ordering::Relaxed);
}
