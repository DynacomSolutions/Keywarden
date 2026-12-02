//! Reusable [`Store`] contract test suite runnable against any driver.

use std::sync::Arc;

use keywarden_token::SpendOutcome;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::store::{
    GrantKind, GrantRecord, GrantState, NewAuditRecord, NewGrantEvent, NewRevocation,
    NodeAttestationRecord, Store,
};

/// Runs the full [`Store`] contract suite against `store`.
///
/// The `reopen` closure returns a fresh handle to the same backing store to verify
/// restart-replay durability of spent nonces, grants, revocations and attestations.
/// Pass a unique `prefix` per test invocation so repeated runs against a shared
/// PostgreSQL instance do not collide.
pub async fn run_store_contract_suite<S, F, Fut>(store: Arc<S>, reopen: F, prefix: &str)
where
    S: Store + 'static,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Arc<S>>,
{
    let now = OffsetDateTime::now_utc();

    // 1. Ping succeeds.
    store.ping().await.expect("store ping succeeds");

    // 2. Concurrent unique-insert jti race: exactly one Spent, one AlreadySpent.
    let race_jti = format!("{prefix}-race-jti-0123456789abcdef");
    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let j1 = race_jti.clone();
    let j2 = race_jti.clone();
    let g1 = format!("{prefix}-grant-1");
    let g2 = format!("{prefix}-grant-2");
    let (r1, r2) = tokio::join!(
        tokio::spawn(async move { s1.spend_nonce(&j1, &g1, now).await }),
        tokio::spawn(async move { s2.spend_nonce(&j2, &g2, now).await }),
    );
    let o1 = r1.expect("task 1 join").expect("task 1 spend");
    let o2 = r2.expect("task 2 join").expect("task 2 spend");
    let outcomes = [o1, o2];
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == SpendOutcome::Spent)
            .count(),
        1,
        "exactly one concurrent caller must spend the jti"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == SpendOutcome::AlreadySpent)
            .count(),
        1,
        "the second concurrent caller must observe AlreadySpent"
    );

    // 3. Cancel-before-spend rejects with Cancelled.
    let cancel_before_jti = format!("{prefix}-cancel-before-0123456789");
    store
        .cancel_nonce(&cancel_before_jti, "owner denied", now)
        .await
        .expect("cancel before spend succeeds");
    let outcome = store
        .spend_nonce(&cancel_before_jti, &format!("{prefix}-grant-cb"), now)
        .await
        .expect("spend after cancel returns outcome");
    assert_eq!(outcome, SpendOutcome::Cancelled);

    // 4. Shadow spend does not spend the real nonce, and respects approval_cancel.
    let shadow_jti = format!("{prefix}-shadow-jti-0123456789abc");
    assert_eq!(
        store
            .spend_shadow_nonce(&shadow_jti, &format!("{prefix}-shadow-g"), now)
            .await
            .expect("first shadow spend"),
        SpendOutcome::Spent
    );
    assert_eq!(
        store
            .spend_shadow_nonce(&shadow_jti, &format!("{prefix}-shadow-g"), now)
            .await
            .expect("second shadow spend"),
        SpendOutcome::AlreadySpent
    );
    // Real spend of the same jti must still succeed.
    assert_eq!(
        store
            .spend_nonce(&shadow_jti, &format!("{prefix}-real-g"), now)
            .await
            .expect("real spend after shadow spend"),
        SpendOutcome::Spent
    );
    // Shadow spend of a cancelled jti must return Cancelled.
    assert_eq!(
        store
            .spend_shadow_nonce(&cancel_before_jti, &format!("{prefix}-shadow-cb"), now)
            .await
            .expect("shadow spend of cancelled jti"),
        SpendOutcome::Cancelled
    );

    // 5. Grant lifecycle + cancel-after-spend does not affect existing grant.
    let grant_id = format!("{prefix}-grant-main");
    let pod = format!("{prefix}-pod-1");
    let session = format!("{prefix}-sess-1");
    let grant = GrantRecord {
        id: grant_id.clone(),
        kind: GrantKind::Ssh,
        pod: pod.clone(),
        session: session.clone(),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: now,
        expires_at: now + Duration::minutes(30),
        state: GrantState::Active,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![42],
        metadata: json!({"source": "contract-test"}),
        created_at: now,
        updated_at: now,
    };
    store.insert_grant(&grant).await.expect("insert grant");
    store
        .cancel_nonce(&race_jti, "too late", now + Duration::seconds(5))
        .await
        .expect("cancel after spend succeeds");
    let active = store
        .get_active_grant(&pod, &session, GrantKind::Ssh, now + Duration::seconds(10))
        .await
        .expect("get active grant")
        .expect("grant must remain active after late cancel");
    assert_eq!(active.id, grant_id);

    // Append grant event and audit.
    let ev = store
        .append_grant_event(&NewGrantEvent {
            grant_id: grant_id.clone(),
            event_type: "created".to_owned(),
            actor: "broker".to_owned(),
            details: json!({"nodes": ["node-a"]}),
            created_at: now,
        })
        .await
        .expect("append grant event");
    assert!(ev.id > 0);
    let events = store
        .list_grant_events(&grant_id)
        .await
        .expect("list grant events");
    assert_eq!(events.len(), 1);

    let audit = store
        .append_audit(&NewAuditRecord {
            kind: "ssh".to_owned(),
            action: "issue".to_owned(),
            pod: Some(pod.clone()),
            session: Some(session.clone()),
            issuer: Some("approval-service".to_owned()),
            approver: Some("owner-1".to_owned()),
            result: "ok".to_owned(),
            details: json!({}),
            created_at: now,
        })
        .await
        .expect("append audit");
    assert!(audit.id > 0);

    // 6. Revocations ordering and idempotent tombstone_id.
    let rev1 = store
        .record_revocation(&NewRevocation {
            tombstone_id: Some(format!("{prefix}-tomb-1")),
            serial: Some(42),
            grant_id: grant_id.clone(),
            pod: pod.clone(),
            nodes: vec!["node-a".to_owned()],
            reason: "user revoke".to_owned(),
            created_at: now,
        })
        .await
        .expect("record revocation 1");
    let rev1_dup = store
        .record_revocation(&NewRevocation {
            tombstone_id: Some(format!("{prefix}-tomb-1")),
            serial: Some(42),
            grant_id: grant_id.clone(),
            pod: pod.clone(),
            nodes: vec!["node-a".to_owned()],
            reason: "user revoke".to_owned(),
            created_at: now,
        })
        .await
        .expect("idempotent duplicate revocation");
    assert_eq!(rev1.id, rev1_dup.id);

    let rev2 = store
        .record_revocation(&NewRevocation {
            tombstone_id: Some(format!("{prefix}-tomb-2")),
            serial: Some(43),
            grant_id: grant_id.clone(),
            pod: pod.clone(),
            nodes: vec!["node-a".to_owned()],
            reason: "second revoke".to_owned(),
            created_at: now + Duration::seconds(1),
        })
        .await
        .expect("record revocation 2");
    assert!(rev2.id > rev1.id);

    let after_rev1 = store
        .list_revocations_after(rev1.id)
        .await
        .expect("list revocations after rev1");
    assert!(after_rev1.iter().any(|r| r.id == rev2.id));
    assert!(!after_rev1.iter().any(|r| r.id == rev1.id));

    // 7. Node attestation upsert and read.
    let node_name = format!("{prefix}-node-a");
    let att = NodeAttestationRecord {
        node: node_name.clone(),
        token: "v4.public.fake-token".to_owned(),
        ca_fingerprint: "SHA256:cafp".to_owned(),
        attested_at: now,
        expires_at: now + Duration::minutes(2),
        sshd_config_ok: true,
        revoked_keys_readable: true,
        loopback_test_ok: true,
        updated_at: now,
    };
    store
        .upsert_node_attestation(&att)
        .await
        .expect("upsert attestation");

    // 8. Restart replay: re-opening store preserves spent nonces, grants, revocations, attestations.
    let reopened = reopen().await;
    assert_eq!(
        reopened
            .spend_nonce(&race_jti, &format!("{prefix}-after-restart"), now)
            .await
            .expect("reopened spend check"),
        SpendOutcome::AlreadySpent
    );
    let reopened_grant = reopened
        .get_active_grant(&pod, &session, GrantKind::Ssh, now + Duration::seconds(10))
        .await
        .expect("reopened active grant");
    assert!(reopened_grant.is_some());
    let reopened_revs = reopened
        .list_revocations_after(rev1.id - 1)
        .await
        .expect("reopened revocations");
    assert!(reopened_revs.iter().any(|r| r.id == rev1.id));
    assert!(reopened_revs.iter().any(|r| r.id == rev2.id));
    let reopened_att = reopened
        .get_node_attestation(&node_name)
        .await
        .expect("reopened attestation")
        .expect("attestation persists across restart");
    assert_eq!(reopened_att.ca_fingerprint, "SHA256:cafp");
}
