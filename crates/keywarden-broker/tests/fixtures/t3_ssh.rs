use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, VerifyingKey};
use keywarden_broker::{PeerIdentity, ThreadLineage};
use keywarden_issuer::{agent_resource::issue_t3_ssh, SigningKeyBackend};
use serde_json::{json, Value};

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

#[tokio::test]
async fn t3_owner_ssh_decision_to_certificate_and_revocation() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = Arc::new(move || now);
    let signer = TestSignerHarness::with_clock("fixture", &["node-a", "node-b"], clock.clone());
    let work = TempDir::new().unwrap();
    let store = Arc::new(InMemoryStore::new());
    let broker = BrokerService::with_clock(
        BrokerConfig::new(
            "fixture",
            signer.issuer_keys.clone(),
            signer.node_keys.clone(),
        ),
        store.clone(),
        SignerClient::new(&signer.socket_path, current_uid()),
        RevokeSpool::open(work.path()).unwrap(),
        clock,
    )
    .unwrap();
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
        "decided_at": format_utc_rfc3339(now - Duration::seconds(1)).unwrap(),
        "expires_at": format_utc_rfc3339(expires).unwrap(),
    });
    let producer = SigningKey::from_bytes(&[17; 32]);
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

    let req = SshAccessRequest {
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
    let mut no_lineage = peer.clone();
    no_lineage.lineage = None;
    assert!(broker.request_ssh(no_lineage, req.clone()).await.is_err());

    let mut cancelled = evidence.clone();
    cancelled["decision_id"] = json!("cancelled-original-decision");
    let cancelled = mint(&cancelled, &producer, now).unwrap();
    store
        .cancel_nonce(&cancelled.claims.jti, "fixture cancellation", now)
        .await
        .unwrap();
    let mut cancelled_req = req.clone();
    cancelled_req.token = Some(cancelled.token);
    assert!(matches!(
        broker.request_ssh(peer.clone(), cancelled_req).await,
        Err(BrokerError::TokenCancelled)
    ));

    let mut replay_req = req.clone();
    replay_req.token = Some(replay.token);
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

    let mut extension = evidence;
    extension["decision_id"] = json!("original-extension-decision");
    extension["request_id"] = json!("extension-request");
    extension["kind"] = json!("ssh-extend");
    extension["minutes"] = json!(2);
    let mut extend_req = req.clone();
    extend_req.request_id = Some("extension-request".to_owned());
    extend_req.minutes = Some(2);
    extend_req.token = Some(mint(&extension, &producer, now).unwrap().token);
    let extended = broker.request_ssh(peer.clone(), extend_req).await.unwrap();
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
}
