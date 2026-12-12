use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, VerifyingKey};
use keywarden_broker::{PeerIdentity, T3SshCheckClient, ThreadLineage, ThreadLineageResolver};
use keywarden_issuer::{agent_resource::issue_t3_ssh, SigningKeyBackend};
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};
use std::sync::Mutex;

use super::*;

struct FixtureIssuer(SigningKey);

impl SigningKeyBackend for FixtureIssuer {
    fn kid(&self) -> &str {
        "issuer-1"
    }

    fn iss(&self) -> &str {
        "approval-service"
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    fn sign_claims(
        &self,
        claims: &TokenClaims,
        max_grant_minutes: u32,
    ) -> Result<String, keywarden_issuer::IssuerError> {
        Ok(keywarden_token::sign_token_with_max_minutes(
            &self.0,
            self.kid(),
            claims,
            max_grant_minutes,
        )?)
    }
}

fn envelope(payload: &Value, producer: &SigningKey) -> Vec<u8> {
    let payload = serde_json::to_vec(payload).unwrap();
    let signature = producer.sign(&[b"keywarden:t3-ssh-decision:v1\0", &payload[..]].concat());
    serde_json::to_vec(&json!({
        "payload": URL_SAFE_NO_PAD.encode(payload),
        "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    }))
    .unwrap()
}

fn public_key(seed: u8) -> String {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let public = ssh_key::public::Ed25519PublicKey(key.verifying_key().to_bytes());
    ssh_key::PublicKey::new(public.into(), "")
        .to_openssh()
        .unwrap()
}

#[derive(Debug)]
struct FixtureAnnotations(Mutex<Option<ThreadLineage>>);

#[async_trait::async_trait]
impl ThreadLineageResolver for FixtureAnnotations {
    async fn resolve_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        Ok((peer.pod_uid == "agent-pod-uid-1")
            .then(|| self.0.lock().unwrap().clone())
            .flatten())
    }
}

async fn cancellation_rpc(socket: &std::path::Path, request: Value) -> Value {
    cancellation_on_stream(UnixStream::connect(socket).await.unwrap(), request).await
}

async fn cancellation_on_stream(mut stream: UnixStream, request: Value) -> Value {
    let mut bytes = serde_json::to_vec(&request).unwrap();
    bytes.push(b'\n');
    let _ = stream.write_all(&bytes).await;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).await.unwrap();
    serde_json::from_str(&line).unwrap()
}

#[tokio::test]
async fn t3_owner_ssh_decision_to_certificate_and_revocation() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let fixture_time = Arc::new(AtomicI64::new(now.unix_timestamp()));
    let clock_time = fixture_time.clone();
    let clock = Arc::new(move || {
        OffsetDateTime::from_unix_timestamp(clock_time.load(AtomicOrdering::SeqCst)).unwrap()
    });
    let signer = TestSignerHarness::with_clock("fixture", &["node-a", "node-b"], clock.clone());
    let work = TempDir::new().unwrap();
    let check_path = work.path().join("check.sock");
    let check_listener = tokio::net::UnixListener::bind(&check_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured_requests = captured.clone();
    let response = Arc::new(Mutex::new(("{\"ok\":true,\"allowed\":true}\n", None)));
    let check_response = response.clone();
    let check_time = fixture_time.clone();
    let check_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = check_listener.accept().await {
            let mut line = String::new();
            if BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap()
                == 0
            {
                continue;
            }
            captured_requests
                .lock()
                .unwrap()
                .push(serde_json::from_str(&line).unwrap());
            let (body, advance_to) = *check_response.lock().unwrap();
            if let Some(timestamp) = advance_to {
                check_time.store(timestamp, AtomicOrdering::SeqCst);
            }
            stream.write_all(body.as_bytes()).await.unwrap();
        }
    });
    let store = Arc::new(InMemoryStore::new());
    let producer = SigningKey::from_bytes(&[17; 32]);
    let annotations = Arc::new(FixtureAnnotations(Mutex::new(None)));
    let mut cfg = BrokerConfig::new(
        "fixture",
        signer.issuer_keys.clone(),
        signer.node_keys.clone(),
    );
    cfg.t3_ssh_evidence_key = Some(producer.verifying_key());
    cfg.t3_ssh_check = Some(T3SshCheckClient::new(&check_path, current_uid()));
    cfg.lineage_resolver = Some(annotations.clone());
    let broker = Arc::new(
        BrokerService::with_clock(
            cfg,
            store.clone(),
            SignerClient::new(&signer.socket_path, current_uid()),
            RevokeSpool::open(work.path()).unwrap(),
            clock,
        )
        .unwrap(),
    );
    for node in ["node-a", "node-b"] {
        broker
            .submit_attestation(&signer.sign_node_attestation(node, now))
            .await
            .unwrap();
    }
    let peer = PeerIdentity {
        pid: 1,
        uid: 1000,
        gid: 1000,
        pod_uid: "agent-pod-uid-1".to_owned(),
        namespace: None,
        pod_name: None,
        lineage: Some(ThreadLineage {
            thread_id: "worker-thread".to_owned(),
            parent_thread_id: Some("coordinator-thread".to_owned()),
            root_thread_id: None,
            ancestor_thread_ids: Vec::new(),
        }),
    };
    *annotations.0.lock().unwrap() = peer.lineage.clone();
    let worker_key = public_key(42);
    let (_, key_fp) = keywarden_signer::parse_ed25519_public_key(&worker_key).unwrap();
    let expires = now + Duration::seconds(30);
    let evidence = json!({
        "aud": "keywarden:fixture",
        "decision_id": "t3-original-decision-123",
        "command_id": "8bc864b2-595f-4e31-8a77-e9498fc03ac4",
        "decision": "allow",
        "approver": "fixture-owner",
        "pod": peer.pod_uid,
        "session": "worker-session",
        "thread_id": "worker-thread",
        "request_id": "original-request",
        "kind": "ssh",
        "nodes": ["node-a"],
        "minutes": 5,
        "key_fp": key_fp,
        "decided_at": format_utc_rfc3339(now - Duration::seconds(2)).unwrap(),
        "expires_at": format_utc_rfc3339(expires).unwrap(),
    });
    let issuer = FixtureIssuer(signer.issuer_sk.clone());
    let mint = |value: &Value, key: &SigningKey, when| {
        issue_t3_ssh(
            &issuer,
            &producer.verifying_key(),
            &envelope(value, key),
            "keywarden:fixture",
            when,
            None,
        )
    };
    let tampered = SigningKey::from_bytes(&[18; 32]);
    assert!(mint(&evidence, &tampered, now).is_err());
    assert!(mint(&evidence, &producer, expires).is_err());
    let mut deny = evidence.clone();
    deny["decision"] = json!("deny");
    deny["decision_id"] = json!("later-original-deny");
    deny["command_id"] = json!("9bc864b2-595f-4e31-8a77-e9498fc03ac4");
    deny["decided_at"] = json!(format_utc_rfc3339(now - Duration::seconds(1)).unwrap());
    assert!(mint(&deny, &producer, now).is_err());
    let mut agent_answer = evidence.clone();
    agent_answer["command_id"] = json!("mcp:8bc864b2-595f-4e31-8a77-e9498fc03ac4");
    assert!(mint(&agent_answer, &producer, now).is_err());

    let issued = mint(&evidence, &producer, now).unwrap();
    let replay = mint(&evidence, &producer, now + Duration::seconds(1)).unwrap();
    assert_eq!(issued.token, replay.token);
    assert_eq!(issued.claims.exp, format_utc_rfc3339(expires).unwrap());
    let opts = keywarden_token::VerifyOptions::new("fixture", expires);
    assert!(matches!(
        keywarden_token::verify_token(&issued.token, &signer.issuer_keys, &opts),
        Err(keywarden_token::TokenError::Expired)
    ));

    let mut req = SshAccessRequest {
        request_id: Some("original-request".to_owned()),
        session: "worker-session".to_owned(),
        user: pod_principal(),
        thread: "worker-thread".to_owned(),
        principal: pod_principal(),
        public_key: worker_key,
        nodes: vec!["node-a".to_owned()],
        minutes: Some(5),
        token: Some(issued.token),
        sa_token: None,
    };
    for (field, value) in [
        ("public_key", json!(public_key(43))),
        ("request_id", json!(null)),
        ("request_id", json!("another-request")),
        ("session", json!("other-session")),
        ("thread", json!("coordinator-thread")),
        ("nodes", json!(["node-b"])),
        ("nodes", json!(["node-a", "node-a"])),
        ("minutes", json!(null)),
        ("minutes", json!(10)),
    ] {
        let mut modified = serde_json::to_value(&req).unwrap();
        modified[field] = value;
        let modified = serde_json::from_value(modified).unwrap();
        assert!(
            broker.request_ssh(peer.clone(), modified).await.is_err(),
            "{field}"
        );
    }
    let mut other_worker = peer.clone();
    other_worker.pod_uid = "other-pod".to_owned();
    let mut other_req = req.clone();
    other_req.principal = keywarden_token::derive_principal(&other_worker.pod_uid);
    other_req.user = other_req.principal.clone();
    assert!(broker
        .request_ssh(other_worker.clone(), other_req.clone())
        .await
        .is_err());
    *annotations.0.lock().unwrap() = None;
    assert!(broker.request_ssh(peer.clone(), req.clone()).await.is_err());
    *annotations.0.lock().unwrap() = peer.lineage.clone();

    assert!(captured.lock().unwrap().is_empty());
    let jti = &issued.claims.jti;
    let wrong_check = T3SshCheckClient::new(&check_path, current_uid() ^ 1);
    let missing_check = T3SshCheckClient::new(work.path().join("missing.sock"), current_uid());
    for checker in [wrong_check, missing_check] {
        assert!(matches!(
            checker.check(&peer.pod_uid, "original-request", jti).await,
            Err(BrokerError::T3SshCheckUnavailable(_))
        ));
    }
    assert!(captured.lock().unwrap().is_empty());

    *response.lock().unwrap() = ("{\"ok\":true,\"allowed\":false}\n", None);
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::TokenCancelled)
    ));
    assert_eq!(
        captured.lock().unwrap()[0],
        json!({
            "op":"check_t3_ssh", "pod":peer.pod_uid, "request_id":"original-request", "jti":jti,
        })
    );
    *response.lock().unwrap() = ("{\"ok\":true,\"allowed\":true,\"extra\":true}\n", None);
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::T3SshCheckUnavailable(_))
    ));
    *response.lock().unwrap() = (
        "{\"ok\":true,\"allowed\":true}\n",
        Some(expires.unix_timestamp()),
    );
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::InvalidToken(
            keywarden_token::TokenError::Expired
        ))
    ));
    fixture_time.store(now.unix_timestamp(), AtomicOrdering::SeqCst);
    *response.lock().unwrap() = ("{\"ok\":true,\"allowed\":true}\n", None);

    let endpoint_dir = TempDir::new().unwrap();
    let gid = if current_uid() == 0 {
        let gid = rustix::process::Gid::from_raw(10902);
        rustix::fs::chown(endpoint_dir.path(), None, Some(gid)).unwrap();
        gid.as_raw()
    } else {
        rustix::process::getegid().as_raw()
    };
    std::fs::set_permissions(endpoint_dir.path(), std::fs::Permissions::from_mode(0o2750)).unwrap();
    let stable = endpoint_dir.path().join("cancel.sock");
    let old_path = NodeServer::t3_ssh_pod_socket_path(&stable, "old-pod").unwrap();
    let next_path = NodeServer::t3_ssh_pod_socket_path(&stable, "next-pod").unwrap();
    let old =
        NodeServer::bind_t3_ssh_cancellation(&old_path, current_uid(), broker.clone()).unwrap();
    let next =
        NodeServer::bind_t3_ssh_cancellation(&next_path, current_uid(), broker.clone()).unwrap();
    let meta = std::fs::metadata(&next_path).unwrap();
    assert_eq!(meta.gid(), gid);
    assert_eq!(meta.mode() & 0o777, 0o660);
    let agent_dir = TempDir::new().unwrap();
    let old_ready = Arc::new(AtomicBool::new(false));
    let old_agent = AgentServer::bind(
        &AgentServerConfig::new(agent_dir.path(), "old"),
        broker.clone(),
        StaticPeerIdentityResolver::new(&peer.pod_uid).into_arc(),
        old_ready.clone(),
    )
    .unwrap();
    let stable_agent = old_agent.stable_link_path().to_path_buf();
    old_agent
        .publish_endpoints_after_warm_readiness(Some((&stable, &old)))
        .await
        .unwrap();
    assert!(old_ready.load(AtomicOrdering::Acquire));
    let (stop_old_agent, old_agent_rx) = tokio::sync::watch::channel(false);
    let old_agent_task = tokio::spawn(old_agent.serve(old_agent_rx));

    let next_ready = Arc::new(AtomicBool::new(false));
    let next_agent = AgentServer::bind(
        &AgentServerConfig::new(agent_dir.path(), "next"),
        broker.clone(),
        StaticPeerIdentityResolver::new(&peer.pod_uid).into_arc(),
        next_ready.clone(),
    )
    .unwrap();
    let blocked = endpoint_dir.path().join("blocked.sock");
    std::fs::create_dir(&blocked).unwrap();
    assert!(next_agent
        .publish_endpoints_after_warm_readiness(Some((&blocked, &next)))
        .await
        .is_err());
    assert!(!next_ready.load(AtomicOrdering::Acquire));
    assert!(matches!(
        agent_rpc(&stable_agent, &AgentRequest::Healthz).await,
        AgentResponse::Healthz { ok: true, .. }
    ));
    assert_eq!(
        std::fs::read_link(&stable).unwrap(),
        std::path::Path::new(old_path.file_name().unwrap())
    );

    let cancel = |value: &Value, key: &SigningKey| json!({"op":"cancel_t3_ssh", "evidence": serde_json::from_slice::<Value>(&envelope(value, key)).unwrap()});
    let deny_rpc = cancel(&deny, &producer);
    let wrong_path = endpoint_dir.path().join("wrong.sock");
    let wrong =
        NodeServer::bind_t3_ssh_cancellation(&wrong_path, current_uid() ^ 1, broker.clone())
            .unwrap();
    let (stop_wrong, wrong_rx) = tokio::sync::watch::channel(false);
    let wrong_task = tokio::spawn(wrong.serve(wrong_rx));
    assert_eq!(
        cancellation_rpc(&wrong_path, deny_rpc.clone()).await["code"],
        "unauthorized_peer"
    );
    stop_wrong.send(true).unwrap();
    wrong_task.await.unwrap().unwrap();

    // The old listener is bound but has never accepted, so this connection is queued.
    let queued = UnixStream::connect(&stable).await.unwrap();
    next_agent
        .publish_endpoints_after_warm_readiness(Some((&stable, &next)))
        .await
        .unwrap();
    assert!(next_ready.load(AtomicOrdering::Acquire));
    let (stop_next_agent, next_agent_rx) = tokio::sync::watch::channel(false);
    let next_agent_task = tokio::spawn(next_agent.serve(next_agent_rx));
    let (stop_next, next_rx) = tokio::sync::watch::channel(false);
    let next_task = tokio::spawn(next.serve(next_rx));
    let (stop_old, old_rx) = tokio::sync::watch::channel(false);
    stop_old.send(true).unwrap();
    let old_task = tokio::spawn(old.serve(old_rx));

    let mut queued_deny = deny.clone();
    queued_deny["request_id"] = json!("queued-before-handover");
    queued_deny["decision_id"] = json!("queued-original-deny");
    queued_deny["command_id"] = json!("dbc864b2-595f-4e31-8a77-e9498fc03ac4");
    assert_eq!(
        cancellation_on_stream(queued, cancel(&queued_deny, &producer)).await,
        json!({"ok":true,"cancelled":true})
    );
    old_task.await.unwrap().unwrap();
    stop_old_agent.send(true).unwrap();
    old_agent_task.await.unwrap().unwrap();
    assert!(!old_path.exists());
    assert_eq!(
        std::fs::read_link(&stable).unwrap(),
        std::path::Path::new(next_path.file_name().unwrap())
    );
    assert!(matches!(
        agent_rpc(&stable_agent, &AgentRequest::Healthz).await,
        AgentResponse::Healthz { ok: true, .. }
    ));

    assert_eq!(
        cancellation_rpc(&stable, json!({"op":"list_revocations","since_id":0})).await["ok"],
        false
    );
    assert_eq!(
        cancellation_rpc(&stable, cancel(&deny, &tampered)).await["ok"],
        false
    );
    assert_eq!(
        cancellation_rpc(&stable, cancel(&evidence, &producer)).await["ok"],
        false
    );
    let mut agent_deny = deny.clone();
    agent_deny["command_id"] = agent_answer["command_id"].clone();
    assert_eq!(
        cancellation_rpc(&stable, cancel(&agent_deny, &producer)).await["ok"],
        false
    );
    store.fail_next(1);
    assert_eq!(
        cancellation_rpc(&stable, deny_rpc.clone()).await["retryable"],
        true
    );
    for _ in 0..2 {
        assert_eq!(
            cancellation_rpc(&stable, deny_rpc.clone()).await,
            json!({"ok":true,"cancelled":true})
        );
        assert!(matches!(
            broker.request_ssh(peer.clone(), req.clone()).await,
            Err(BrokerError::TokenCancelled)
        ));
    }

    let mut later_allow = evidence.clone();
    later_allow["decision_id"] = json!("new-original-allow");
    later_allow["command_id"] = json!("abc864b2-595f-4e31-8a77-e9498fc03ac4");
    later_allow["decided_at"] = json!(format_utc_rfc3339(now).unwrap());
    // A valid Deny for a different scope cannot cancel the matching Allow.
    let mut different_scope = deny.clone();
    different_scope["decision_id"] = json!("other-scope-deny");
    different_scope["command_id"] = json!("bbc864b2-595f-4e31-8a77-e9498fc03ac4");
    different_scope["nodes"] = json!(["node-b"]);
    different_scope["decided_at"] = later_allow["decided_at"].clone();
    assert_eq!(
        cancellation_rpc(&stable, cancel(&different_scope, &producer)).await["cancelled"],
        true
    );
    let later = mint(&later_allow, &producer, now).unwrap().token;
    req.token = Some(later.clone());
    let mut replay_req = req.clone();
    replay_req.token = Some(later);
    let (a, b) = tokio::join!(
        broker.request_ssh(peer.clone(), req.clone()),
        broker.request_ssh(peer.clone(), replay_req),
    );
    let grant = match (a, b) {
        (Ok(grant), Err(BrokerError::TokenSpent)) | (Err(BrokerError::TokenSpent), Ok(grant)) => {
            grant
        }
        other => panic!("a decision must authorise exactly one grant: {other:?}"),
    };
    assert_eq!(grant.sign.approved_nodes, req.nodes);
    assert_eq!(
        grant.sign.valid_before as i64,
        (now + Duration::minutes(5)).unix_timestamp()
    );
    assert!(grant
        .sign
        .certificate
        .starts_with("ssh-ed25519-cert-v01@openssh.com "));
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::TokenSpent)
    ));
    other_req.request_id = None;
    other_req.token = None;
    assert!(broker.request_ssh(other_worker, other_req).await.is_err());

    let mut after_spend = deny;
    after_spend["decision_id"] = json!("deny-after-redemption");
    after_spend["command_id"] = json!("cbc864b2-595f-4e31-8a77-e9498fc03ac4");
    after_spend["decided_at"] = later_allow["decided_at"].clone();
    assert_eq!(
        cancellation_rpc(&stable, cancel(&after_spend, &producer)).await,
        json!({"ok":true,"cancelled":true})
    );
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::TokenSpent)
    ));

    let mut resign = req.clone();
    resign.request_id = None;
    resign.token = None;
    assert_eq!(
        broker
            .request_ssh(peer.clone(), resign.clone())
            .await
            .unwrap()
            .grant_id,
        grant.grant_id
    );

    let mut extension = evidence;
    extension["decision_id"] = json!("original-extension-decision");
    extension["request_id"] = json!("extension-request");
    extension["kind"] = json!("ssh-extend");
    extension["minutes"] = json!(2);
    let mut extend_req = req.clone();
    extend_req.request_id = Some("extension-request".to_owned());
    extend_req.minutes = Some(2);
    extend_req.token = Some(mint(&extension, &producer, now).unwrap().token);
    let mut changed = peer.lineage.clone().unwrap();
    changed.thread_id = "changed-annotation".to_owned();
    for lineage in [None, Some(changed)] {
        *annotations.0.lock().unwrap() = lineage;
        assert!(broker
            .request_ssh(peer.clone(), resign.clone())
            .await
            .is_err());
        assert!(broker
            .request_ssh(peer.clone(), extend_req.clone())
            .await
            .is_err());
    }
    *annotations.0.lock().unwrap() = peer.lineage.clone();
    let extended = broker.request_ssh(peer.clone(), extend_req).await.unwrap();
    let record = store
        .get_active_grant(&peer.pod_uid, &req.session, GrantKind::Ssh, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.metadata["t3_ssh_owner_thread"], "worker-thread");
    assert_eq!(extended.grant_id, grant.grant_id);
    assert_eq!(extended.sign.valid_before, grant.sign.valid_before + 120);

    let revoke = revoke_req(
        Some(&req.session),
        Some(&grant.grant_id),
        Some(grant.sign.serial),
    );
    assert!(broker.revoke(peer.clone(), revoke).await.unwrap().flushed);
    let tombstones = broker.list_revocations(0, Some("node-a")).await.unwrap();
    for serial in [grant.sign.serial, extended.sign.serial] {
        assert!(tombstones.iter().any(|entry| entry.serial == Some(serial)));
    }
    assert!(matches!(
        broker.request_ssh(peer.clone(), req.clone()).await,
        Err(BrokerError::TokenSpent)
    ));
    let mut resign = req;
    resign.token = None;
    assert!(matches!(
        broker.request_ssh(peer.clone(), resign.clone()).await,
        Err(BrokerError::InvalidRequest(_))
    ));
    resign.request_id = None;
    assert!(broker.request_ssh(peer, resign).await.is_err());
    stop_next_agent.send(true).unwrap();
    next_agent_task.await.unwrap().unwrap();
    stop_next.send(true).unwrap();
    next_task.await.unwrap().unwrap();
    check_task.abort();
    assert!(check_task.await.unwrap_err().is_cancelled());
}
