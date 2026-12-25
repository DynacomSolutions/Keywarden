//! Integration tests for `keywarden-node` local primary -> peer HTTP relay failover (`mo-zywl24`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use ed25519_dalek::SigningKey;
use keywarden_node::{
    parse_peer_broker_list, BrokerClient, FailoverBrokerClient, NodeConfig, PeerHttpBrokerClient,
    UnixBrokerClient,
};
use keywarden_signer::{
    verify_peer_request, NodeKeyRing, DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
    DEFAULT_PEER_REQUEST_SKEW_SECONDS,
};
use tempfile::TempDir;
use time::OffsetDateTime;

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
}

fn spawn_mock_peer_http(
    node_keys: NodeKeyRing,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
    let addr = listener.local_addr().expect("local addr");
    listener.set_nonblocking(true).expect("nonblocking");

    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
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

                    let resp_body = match path {
                        "/v1/peer/attestation" => {
                            let verified = verify_peer_request::<serde_json::Value>(
                                token,
                                "submit_attestation",
                                &node_keys,
                                OffsetDateTime::now_utc(),
                                DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                                DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                            )
                            .expect("valid peer attestation auth");
                            assert_eq!(verified.node, "node-a");
                            hits.fetch_add(1, Ordering::Relaxed);
                            r#"{"ok":true,"attestation":{"node":"node-a","expires_at":"2099-01-01T00:00:00Z"}}"#
                        }
                        "/v1/peer/revocations" => {
                            let verified = verify_peer_request::<serde_json::Value>(
                                token,
                                "list_revocations",
                                &node_keys,
                                OffsetDateTime::now_utc(),
                                DEFAULT_PEER_REQUEST_MAX_AGE_SECONDS,
                                DEFAULT_PEER_REQUEST_SKEW_SECONDS,
                            )
                            .expect("valid peer revocations auth");
                            assert_eq!(verified.node, "node-a");
                            hits.fetch_add(1, Ordering::Relaxed);
                            r#"{"ok":true,"revocations":[{"id":7,"serial":777}],"has_more":false,"next_cursor":7,"incomplete":false}"#
                        }
                        _ => r#"{"ok":false,"error":"not found"}"#,
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    format!("http://{addr}")
}

fn spawn_mock_unix_broker(
    sock_path: std::path::PathBuf,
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
                    let resp = if line.contains("submit_attestation") {
                        "{\"ok\":true,\"attestation\":{\"node\":\"node-a\",\"expires_at\":\"2099-01-01T00:00:00Z\"}}\n"
                    } else {
                        "{\"ok\":true,\"revocations\":[{\"id\":3,\"serial\":333}],\"has_more\":false,\"next_cursor\":3,\"incomplete\":false}\n"
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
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
    let mut node_keys = NodeKeyRing::new();
    node_keys
        .insert_bytes("node-a", sk.verifying_key().to_bytes())
        .expect("insert key");

    let stop = Arc::new(AtomicBool::new(false));
    let peer_hits = Arc::new(AtomicUsize::new(0));
    let unix_hits = Arc::new(AtomicUsize::new(0));

    let peer_url = spawn_mock_peer_http(node_keys, Arc::clone(&peer_hits), Arc::clone(&stop));
    let peer = PeerHttpBrokerClient::new(peer_url.clone(), "node-a", sk).expect("peer client");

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
    spawn_mock_unix_broker(sock_path.clone(), Arc::clone(&unix_hits), Arc::clone(&stop));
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
