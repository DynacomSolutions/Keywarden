//! Reusable [`Store`] contract test suite runnable against any driver.

use std::collections::BTreeMap;
use std::sync::Arc;

use keywarden_token::SpendOutcome;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::error::BrokerError;
use crate::store::{
    GrantChange, GrantKind, GrantRecord, GrantState, GrantWrite, NewAuditRecord, NewGrantEvent,
    NewRevocation, NodeAttestationRecord, Store,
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

    let t3_scope = format!("{prefix}-t3-request");
    let t3_grant = format!("{prefix}-t3-grant");
    let prior = format!("{prefix}-t3-already-spent");
    let old = format!("{prefix}-t3-unspent");
    let later = format!("{prefix}-t3-later-allow");
    let expires = now + Duration::minutes(5);
    let before_denial = now - Duration::seconds(1);
    assert_eq!(
        store
            .spend_t3_ssh_nonce(&t3_scope, before_denial, expires, &prior, &t3_grant, now)
            .await
            .unwrap(),
        SpendOutcome::Spent
    );
    store.deny_t3_ssh(&t3_scope, now).await.unwrap();
    let reopened = reopen().await;
    reopened
        .deny_t3_ssh(&t3_scope, before_denial)
        .await
        .unwrap();
    for timestamp in [before_denial, now] {
        assert_eq!(
            reopened
                .spend_t3_ssh_nonce(&t3_scope, timestamp, expires, &old, &t3_grant, now)
                .await
                .unwrap(),
            SpendOutcome::Cancelled
        );
    }
    assert_eq!(
        reopened
            .spend_t3_ssh_nonce(&t3_scope, before_denial, expires, &prior, &t3_grant, now)
            .await
            .unwrap(),
        SpendOutcome::AlreadySpent
    );
    assert_eq!(
        reopened
            .spend_t3_ssh_nonce(
                &t3_scope,
                now + Duration::seconds(1),
                expires,
                &later,
                &t3_grant,
                now
            )
            .await
            .unwrap(),
        SpendOutcome::Spent
    );

    assert!(matches!(
        reopened
            .spend_t3_ssh_nonce(&t3_scope, before_denial, now, &old, &t3_grant, now)
            .await,
        Err(BrokerError::InvalidToken(
            keywarden_token::TokenError::Expired
        ))
    ));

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

    // 9. Batch and single-transaction paths give the same results as the per-record calls.
    let node_b = format!("{prefix}-node-b");
    let missing = format!("{prefix}-node-none");
    store
        .upsert_node_attestation(&NodeAttestationRecord {
            node: node_b.clone(),
            ..att.clone()
        })
        .await
        .expect("upsert attestation b");
    let mut batch = store
        .get_node_attestations(&[
            node_name.clone(),
            missing.clone(),
            node_b.clone(),
            node_name.clone(),
        ])
        .await
        .expect("batch attestation read");
    batch.sort_by(|a, b| a.node.cmp(&b.node));
    assert_eq!(
        batch.len(),
        2,
        "missing nodes are absent, duplicates collapse"
    );
    assert_eq!(batch[0].node, node_name);
    assert_eq!(batch[1].node, node_b);
    assert!(store
        .get_node_attestations(&[])
        .await
        .expect("empty batch")
        .is_empty());

    let tx_grant_id = format!("{prefix}-grant-tx");
    let tx_grant = GrantRecord {
        id: tx_grant_id.clone(),
        session: format!("{prefix}-sess-tx"),
        ..grant.clone()
    };
    let tx_event = NewGrantEvent {
        grant_id: tx_grant_id.clone(),
        event_type: "issue".to_owned(),
        actor: "owner-1".to_owned(),
        details: json!({"serial": 42}),
        created_at: now,
    };
    let tx_audit = NewAuditRecord {
        kind: "ssh".to_owned(),
        action: "issue".to_owned(),
        pod: Some(pod.clone()),
        session: Some(tx_grant.session.clone()),
        issuer: Some("approval-service".to_owned()),
        approver: Some("owner-1".to_owned()),
        result: "ok".to_owned(),
        details: json!({"grant_id": tx_grant_id}),
        created_at: now,
    };
    let audits_before = store.list_audits().await.expect("audits before").len();
    store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Insert,
            grant: tx_grant.clone(),
            event: Some(tx_event.clone()),
            audit: Some(tx_audit.clone()),
        })
        .await
        .expect("write grant change insert");
    assert_eq!(
        store
            .list_grant_events(&tx_grant_id)
            .await
            .expect("tx events")
            .len(),
        1
    );
    assert_eq!(
        store.list_audits().await.expect("audits after").len(),
        audits_before + 1
    );
    // A duplicate insert fails as a whole: no second event or audit row.
    assert!(store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Insert,
            grant: tx_grant.clone(),
            event: Some(tx_event.clone()),
            audit: Some(tx_audit.clone()),
        })
        .await
        .is_err());
    assert_eq!(
        store
            .list_grant_events(&tx_grant_id)
            .await
            .expect("tx events")
            .len(),
        1
    );
    assert_eq!(
        store.list_audits().await.expect("audits after").len(),
        audits_before + 1
    );
    // Update with event only (the re-sign shape).
    let mut updated = tx_grant.clone();
    updated.serials.push(43);
    updated.updated_at = now + Duration::seconds(1);
    store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Update,
            grant: updated.clone(),
            event: Some(NewGrantEvent {
                event_type: "resign".to_owned(),
                ..tx_event.clone()
            }),
            audit: None,
        })
        .await
        .expect("write grant change update");
    let stored = store
        .get_active_grant(
            &pod,
            &tx_grant.session,
            GrantKind::Ssh,
            now + Duration::seconds(10),
        )
        .await
        .expect("get tx grant")
        .expect("tx grant active");
    assert_eq!(stored.serials, vec![42, 43]);
    assert_eq!(
        store
            .list_grant_events(&tx_grant_id)
            .await
            .expect("tx events")
            .len(),
        2
    );
    // Update of a missing grant fails and leaves no event or audit row behind, even when
    // the change carries both.
    let ghost = GrantRecord {
        id: format!("{prefix}-grant-ghost"),
        ..tx_grant.clone()
    };
    let ghost_session = format!("{prefix}-ghost-session");
    let audits_before_ghost = store.list_audits().await.expect("audits before ghost");
    assert!(store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Update,
            grant: ghost.clone(),
            event: Some(NewGrantEvent {
                grant_id: ghost.id.clone(),
                ..tx_event.clone()
            }),
            audit: Some(NewAuditRecord {
                session: Some(ghost_session.clone()),
                ..tx_audit.clone()
            }),
        })
        .await
        .is_err());
    // The same with an audit row alone: no foreign key stops it, so the store must.
    assert!(store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Update,
            grant: ghost.clone(),
            event: None,
            audit: Some(NewAuditRecord {
                session: Some(ghost_session.clone()),
                ..tx_audit.clone()
            }),
        })
        .await
        .is_err());
    assert!(
        store
            .list_grant_events(&ghost.id)
            .await
            .expect("ghost events")
            .is_empty(),
        "a failed update must leave no grant event"
    );
    let audits_after_ghost = store.list_audits().await.expect("audits after ghost");
    assert_eq!(audits_after_ghost.len(), audits_before_ghost.len());
    assert!(
        audits_after_ghost
            .iter()
            .all(|a| a.session.as_deref() != Some(ghost_session.as_str())),
        "a failed update must leave no audit row"
    );

    // apply_revocation revokes the session grants and records one idempotent tombstone.
    let tombstone = format!("{prefix}-tomb-apply");
    let rev = NewRevocation {
        tombstone_id: Some(tombstone.clone()),
        serial: Some(43),
        grant_id: tx_grant_id.clone(),
        pod: pod.clone(),
        nodes: vec!["node-a".to_owned()],
        reason: "contract".to_owned(),
        created_at: now + Duration::seconds(2),
    };
    let first = store
        .apply_revocation(&pod, Some(&tx_grant.session), &rev)
        .await
        .expect("apply revocation");
    let again = store
        .apply_revocation(&pod, Some(&tx_grant.session), &rev)
        .await
        .expect("apply revocation twice");
    assert_eq!(first.id, again.id, "tombstone id makes the call idempotent");
    assert_eq!(first.serial, Some(43));
    // Two sessions flush the same tombstone at the same time: both succeed and see one row.
    let other = reopen().await;
    for i in 0..8 {
        let racing = NewRevocation {
            tombstone_id: Some(format!("{prefix}-tomb-race-{i}")),
            ..rev.clone()
        };
        let a = Arc::clone(&store);
        let b = Arc::clone(&other);
        let (pa, pb) = (pod.clone(), pod.clone());
        let (sa, sb) = (tx_grant.session.clone(), tx_grant.session.clone());
        let (ra, rb) = (racing.clone(), racing.clone());
        let (x, y) = tokio::join!(
            tokio::spawn(async move { a.apply_revocation(&pa, Some(&sa), &ra).await }),
            tokio::spawn(async move { b.apply_revocation(&pb, Some(&sb), &rb).await }),
        );
        let x = x.expect("join a").expect("concurrent flush a succeeds");
        let y = y.expect("join b").expect("concurrent flush b succeeds");
        assert_eq!(x.id, y.id, "concurrent flushes share one tombstone row");
    }
    assert!(store
        .get_active_grant(
            &pod,
            &tx_grant.session,
            GrantKind::Ssh,
            now + Duration::seconds(10)
        )
        .await
        .expect("get after revoke")
        .is_none());
    // The other session of the same pod stays active when a session is given.
    assert!(store
        .get_active_grant(&pod, &session, GrantKind::Ssh, now + Duration::seconds(10))
        .await
        .expect("other session")
        .is_some());

    // 8. Stale update after a concurrent revoke: two sessions. Session A reads the active
    // grant, session B revokes it, then session A writes its stale copy back. The write must
    // fail with `grant_conflict` and the grant must stay revoked. A revoke write still lands.
    let race_pod = format!("{prefix}-race-pod");
    let race_session = format!("{prefix}-race-sess");
    let race_grant = GrantRecord {
        id: format!("{prefix}-grant-stale"),
        pod: race_pod.clone(),
        session: race_session.clone(),
        serials: vec![70],
        ..grant.clone()
    };
    store
        .insert_grant(&race_grant)
        .await
        .expect("insert race grant");
    let session_b = reopen().await;
    let read_by_a = store
        .get_active_grant(
            &race_pod,
            &race_session,
            GrantKind::Ssh,
            now + Duration::seconds(10),
        )
        .await
        .expect("session A read")
        .expect("session A sees active grant");
    session_b
        .mark_grants_revoked(&race_pod, Some(&race_session), now + Duration::seconds(11))
        .await
        .expect("session B revoke");
    // An in-memory `reopen` handle is a detached snapshot, so repeat the revoke on `store`.
    // On PostgreSQL both handles share one database and this second call changes nothing.
    store
        .mark_grants_revoked(&race_pod, Some(&race_session), now + Duration::seconds(11))
        .await
        .expect("repeat revoke on session A handle");
    let mut stale = read_by_a;
    stale.serials.push(71);
    stale.updated_at = now + Duration::seconds(12);
    let err = store
        .update_grant(&stale)
        .await
        .expect_err("stale update_grant must fail");
    assert_eq!(err.code(), "grant_conflict", "update_grant: {err}");
    let err = store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Update,
            grant: stale.clone(),
            event: Some(NewGrantEvent {
                grant_id: stale.id.clone(),
                event_type: "extend".to_owned(),
                actor: "owner-1".to_owned(),
                details: json!({}),
                created_at: now,
            }),
            audit: None,
        })
        .await
        .expect_err("stale write_grant_change must fail");
    assert_eq!(err.code(), "grant_conflict", "write_grant_change: {err}");
    assert!(store
        .get_active_grant(
            &race_pod,
            &race_session,
            GrantKind::Ssh,
            now + Duration::seconds(10)
        )
        .await
        .expect("get after stale write")
        .is_none());
    assert!(
        store
            .list_grant_events(&stale.id)
            .await
            .expect("events")
            .is_empty(),
        "a rejected stale write must not append its event"
    );
    let mut revoke_write = stale;
    revoke_write.state = GrantState::Revoked;
    store
        .update_grant(&revoke_write)
        .await
        .expect("revoke write lands on a revoked grant");
    let missing = GrantRecord {
        id: format!("{prefix}-grant-never-existed"),
        ..race_grant
    };
    let err = store
        .update_grant(&missing)
        .await
        .expect_err("update of a missing grant fails");
    assert_eq!(err.code(), "store_error", "missing grant: {err}");

    // 9. A serial added by a re-sign before the revoke must get a tombstone, even when the
    // revoke names only the old serial. Session B re-signs (adds serial 81), then session A
    // applies a revoke that carries serial 80 only.
    let tomb_pod = format!("{prefix}-tomb-pod");
    let tomb_session = format!("{prefix}-tomb-sess");
    let tomb_grant = GrantRecord {
        id: format!("{prefix}-grant-tomb"),
        pod: tomb_pod.clone(),
        session: tomb_session.clone(),
        serials: vec![80],
        ..grant.clone()
    };
    store
        .insert_grant(&tomb_grant)
        .await
        .expect("insert tombstone grant");
    let mut resigned = tomb_grant.clone();
    resigned.serials.push(81);
    resigned.updated_at = now + Duration::seconds(20);
    reopen()
        .await
        .update_grant(&resigned)
        .await
        .expect("session B re-sign");
    // An in-memory `reopen` handle is detached, so repeat the write on `store`. On PostgreSQL
    // it writes the same serials again.
    store
        .update_grant(&resigned)
        .await
        .expect("repeat re-sign on session A handle");
    let revoke_old = |tid: &str, serial: u64| NewRevocation {
        tombstone_id: Some(format!("{prefix}-{tid}")),
        serial: Some(serial),
        grant_id: tomb_grant.id.clone(),
        pod: tomb_pod.clone(),
        nodes: vec!["node-a".to_owned()],
        reason: "contract".to_owned(),
        created_at: now + Duration::seconds(21),
    };
    store
        .apply_revocation(&tomb_pod, Some(&tomb_session), &revoke_old("tomb-old", 80))
        .await
        .expect("revoke with the old serial");
    let covered = |recs: &[crate::store::RevocationRecord], serial: u64| {
        recs.iter()
            .any(|r| r.grant_id == tomb_grant.id && r.serial == Some(serial))
    };
    let recs = store.list_revocations_after(0).await.expect("list");
    assert!(covered(&recs, 80), "old serial has a tombstone");
    assert!(covered(&recs, 81), "re-signed serial has a tombstone");
    // A repeat flush stays idempotent: no duplicate tombstone per serial.
    store
        .apply_revocation(&tomb_pod, Some(&tomb_session), &revoke_old("tomb-old", 80))
        .await
        .expect("repeat revoke");
    let again = store.list_revocations_after(0).await.expect("list again");
    assert_eq!(
        again
            .iter()
            .filter(|r| r.grant_id == tomb_grant.id && r.serial == Some(81))
            .count(),
        1,
        "one tombstone per serial"
    );

    // Concurrent: a re-sign write races a revoke. Each outcome keeps the invariant that a
    // serial stored on the grant is either tombstoned or its write was refused.
    for i in 0..8u64 {
        let race = GrantRecord {
            id: format!("{prefix}-grant-tomb-race-{i}"),
            pod: format!("{prefix}-tomb-race-pod-{i}"),
            session: format!("{prefix}-tomb-race-sess-{i}"),
            serials: vec![90 + i * 10],
            ..grant.clone()
        };
        store.insert_grant(&race).await.expect("insert race grant");
        let late = 91 + i * 10;
        let mut resign = race.clone();
        resign.serials.push(late);
        resign.updated_at = now + Duration::seconds(30);
        let writer = Arc::clone(&store);
        let revoker = Arc::clone(&store);
        let rev = NewRevocation {
            tombstone_id: Some(format!("{prefix}-tomb-race-rev-{i}")),
            serial: Some(race.serials[0]),
            grant_id: race.id.clone(),
            pod: race.pod.clone(),
            nodes: vec!["node-a".to_owned()],
            reason: "contract".to_owned(),
            created_at: now + Duration::seconds(31),
        };
        let (rp, rs) = (race.pod.clone(), race.session.clone());
        let (write, revoke) = tokio::join!(
            tokio::spawn(async move { writer.update_grant(&resign).await }),
            tokio::spawn(async move { revoker.apply_revocation(&rp, Some(&rs), &rev).await }),
        );
        let write = write.expect("join write");
        revoke.expect("join revoke").expect("revoke succeeds");
        let recs = store.list_revocations_after(0).await.expect("list race");
        let tombstoned = recs
            .iter()
            .any(|r| r.grant_id == race.id && r.serial == Some(late));
        assert!(
            write.is_err() || tombstoned,
            "serial {late} was written but has no tombstone"
        );
        if let Err(err) = write {
            assert_eq!(err.code(), "grant_conflict", "{err}");
        }
    }

    // 10. `list_ended_label_grants` respects `[since ..= now]`, `after_id` pagination,
    // `limit`, and filters to label-bearing grants only.
    let sweep_now = now + Duration::hours(12);
    let sweep_since = sweep_now - Duration::hours(6);
    let mk_sweep_grant = |suffix: &str,
                          kind: GrantKind,
                          state: GrantState,
                          expires_at: OffsetDateTime,
                          updated_at: OffsetDateTime,
                          metadata: serde_json::Value| GrantRecord {
        id: format!("{prefix}-sweep-{suffix}"),
        kind,
        pod: format!("{prefix}-sweep-pod-{suffix}"),
        session: "app".to_owned(),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["app".to_owned()],
        first_grant_at: sweep_since - Duration::days(1),
        expires_at,
        state,
        approver: "auto".to_owned(),
        issuer: "broker".to_owned(),
        serials: Vec::new(),
        metadata,
        created_at: sweep_since - Duration::days(1),
        updated_at,
    };
    let g_at_since = mk_sweep_grant(
        "01-at-since",
        GrantKind::MetricsScrape,
        GrantState::Active,
        sweep_since,
        sweep_since,
        json!({"label_key": "keywarden.io/access-metrics-app", "namespace": "agents", "pod_name": "w"}),
    );
    let g_at_now = mk_sweep_grant(
        "02-at-now",
        GrantKind::MetricsScrape,
        GrantState::Active,
        sweep_now,
        sweep_now,
        json!({"label_key": "keywarden.io/access-metrics-app", "namespace": "agents", "pod_name": "w"}),
    );
    let g_old = mk_sweep_grant(
        "03-too-old",
        GrantKind::MetricsScrape,
        GrantState::Revoked,
        sweep_since - Duration::seconds(1),
        sweep_since - Duration::seconds(1),
        json!({"label_key": "keywarden.io/access-metrics-app", "namespace": "agents", "pod_name": "w"}),
    );
    let g_no_label = mk_sweep_grant(
        "04-ssh-no-label",
        GrantKind::Ssh,
        GrantState::Revoked,
        sweep_now,
        sweep_now,
        json!({}),
    );
    let g_still_active = mk_sweep_grant(
        "05-still-active",
        GrantKind::MetricsScrape,
        GrantState::Active,
        sweep_now + Duration::minutes(5),
        sweep_now,
        json!({"label_key": "keywarden.io/access-metrics-app", "namespace": "agents", "pod_name": "w"}),
    );
    for rec in [&g_at_since, &g_at_now, &g_old, &g_no_label, &g_still_active] {
        store
            .insert_grant(rec)
            .await
            .expect("insert sweep contract grant");
    }
    let after_before = format!("{prefix}-sweep-00");
    let listed = store
        .list_ended_label_grants(sweep_now, sweep_since, &after_before, 10)
        .await
        .expect("list_ended_label_grants");
    let own: Vec<&str> = listed
        .iter()
        .filter(|g| g.id.starts_with(&format!("{prefix}-sweep-")))
        .map(|g| g.id.as_str())
        .collect();
    assert_eq!(
        own,
        vec![g_at_since.id.as_str(), g_at_now.id.as_str()],
        "must include [since ..= now] boundaries and exclude old, active, and non-label grants"
    );
    let page2 = store
        .list_ended_label_grants(sweep_now, sweep_since, &g_at_since.id, 1)
        .await
        .expect("list_ended_label_grants page 2");
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].id, g_at_now.id);

    // 10b. `list_ended_db_read_grants` returns only non-active `db-read` grants whose
    // `expires_at >= min_expires_at`, ordered by `id` with `after_id` pagination.
    let db_min_exp = sweep_now - Duration::minutes(5);
    let db_after_prefix = format!("{prefix}-dbend-");
    let mk_db_sweep_grant = |suffix: &str,
                             kind: GrantKind,
                             state: GrantState,
                             expires_at: OffsetDateTime| GrantRecord {
        id: format!("{db_after_prefix}{suffix}"),
        kind,
        pod: format!("{prefix}-dbend-pod-{suffix}"),
        session: format!("{prefix}-dbend-sess-{suffix}"),
        principal: None,
        key_fingerprint: None,
        nodes: vec!["billing".to_owned()],
        first_grant_at: sweep_now - Duration::minutes(10),
        expires_at,
        state,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![],
        metadata: json!({"tenant": "billing"}),
        created_at: sweep_now - Duration::minutes(10),
        updated_at: sweep_now - Duration::minutes(1),
    };
    let db_too_old = mk_db_sweep_grant(
        "01-old-revoked",
        GrantKind::DbRead,
        GrantState::Revoked,
        db_min_exp - Duration::seconds(1),
    );
    let db_at_boundary = mk_db_sweep_grant(
        "02-boundary-revoked",
        GrantKind::DbRead,
        GrantState::Revoked,
        db_min_exp,
    );
    let db_future_revoked = mk_db_sweep_grant(
        "03-future-revoked",
        GrantKind::DbRead,
        GrantState::Revoked,
        sweep_now + Duration::hours(1),
    );
    let db_active_expired = mk_db_sweep_grant(
        "04-active-expired",
        GrantKind::DbRead,
        GrantState::Active,
        sweep_now - Duration::minutes(1),
    );
    let db_active_future = mk_db_sweep_grant(
        "05-active-future",
        GrantKind::DbRead,
        GrantState::Active,
        sweep_now + Duration::hours(1),
    );
    let db_wrong_kind = mk_db_sweep_grant(
        "06-ssh-revoked",
        GrantKind::Ssh,
        GrantState::Revoked,
        sweep_now + Duration::hours(1),
    );
    for g in [
        &db_too_old,
        &db_at_boundary,
        &db_future_revoked,
        &db_active_expired,
        &db_active_future,
        &db_wrong_kind,
    ] {
        store
            .insert_grant(g)
            .await
            .expect("insert db sweep test grant");
    }
    let db_listed = store
        .list_ended_db_read_grants(db_min_exp, &db_after_prefix, 10)
        .await
        .expect("list_ended_db_read_grants");
    let db_ids: Vec<&str> = db_listed
        .iter()
        .filter(|g| g.id.starts_with(&db_after_prefix))
        .map(|g| g.id.as_str())
        .collect();
    assert_eq!(
        db_ids,
        vec![db_at_boundary.id.as_str(), db_future_revoked.id.as_str()],
        "must include only revoked db-read grants with expires_at >= min_expires_at"
    );
    let db_page2 = store
        .list_ended_db_read_grants(db_min_exp, &db_at_boundary.id, 1)
        .await
        .expect("list_ended_db_read_grants page 2");
    assert_eq!(db_page2.len(), 1);
    assert_eq!(db_page2[0].id, db_future_revoked.id);

    // 11. `list_active_scoped_grants` returns only active, unexpired grants of the requested kind
    // carrying `grant_scope` metadata, and concurrent updates preserve both `serials` and `child_pods`.
    let scope_now = now + Duration::hours(24);
    let mk_scoped_grant = |suffix: &str,
                           kind: GrantKind,
                           state: GrantState,
                           expires_at: OffsetDateTime,
                           metadata: serde_json::Value| GrantRecord {
        id: format!("{prefix}-scoped-{suffix}"),
        kind,
        pod: format!("{prefix}-scoped-pod-{suffix}"),
        session: format!("{prefix}-scoped-sess-{suffix}"),
        principal: Some("agent-0123456789".to_owned()),
        key_fingerprint: Some("SHA256:testfp".to_owned()),
        nodes: vec!["node-a".to_owned()],
        first_grant_at: scope_now - Duration::minutes(1),
        expires_at,
        state,
        approver: "owner-1".to_owned(),
        issuer: "approval-service".to_owned(),
        serials: vec![300],
        metadata,
        created_at: scope_now - Duration::minutes(1),
        updated_at: scope_now - Duration::minutes(1),
    };
    let s_active_ssh = mk_scoped_grant(
        "01-active-ssh",
        GrantKind::Ssh,
        GrantState::Active,
        scope_now + Duration::minutes(30),
        json!({"grant_scope": "thread_and_children", "owner_thread_id": "t-root"}),
    );
    let s_unscoped_ssh = mk_scoped_grant(
        "02-unscoped-ssh",
        GrantKind::Ssh,
        GrantState::Active,
        scope_now + Duration::minutes(30),
        json!({"user": "agent-1"}),
    );
    let s_expired_ssh = mk_scoped_grant(
        "03-expired-ssh",
        GrantKind::Ssh,
        GrantState::Active,
        scope_now - Duration::seconds(1),
        json!({"grant_scope": "thread_and_children", "owner_thread_id": "t-root"}),
    );
    let s_revoked_ssh = mk_scoped_grant(
        "04-revoked-ssh",
        GrantKind::Ssh,
        GrantState::Revoked,
        scope_now + Duration::minutes(30),
        json!({"grant_scope": "thread_and_children", "owner_thread_id": "t-root"}),
    );
    let s_active_db = mk_scoped_grant(
        "05-active-db",
        GrantKind::DbRead,
        GrantState::Active,
        scope_now + Duration::minutes(30),
        json!({"grant_scope": "thread_to_thread", "owner_thread_id": "t-root", "target_threads": ["t-peer"]}),
    );
    let s_active_aws = mk_scoped_grant(
        "06-active-aws",
        GrantKind::AwsSsoRead,
        GrantState::Active,
        scope_now + Duration::minutes(30),
        json!({
            "grant_scope": "thread_and_children",
            "owner_thread_id": "t-root",
            "account_id": "123456789012",
            "role_name": "ReadOnlyAudit"
        }),
    );
    for rec in [
        &s_active_ssh,
        &s_unscoped_ssh,
        &s_expired_ssh,
        &s_revoked_ssh,
        &s_active_db,
        &s_active_aws,
    ] {
        store
            .insert_grant(rec)
            .await
            .expect("insert scoped contract grant");
    }
    let scoped_ssh = store
        .list_active_scoped_grants(GrantKind::Ssh, scope_now)
        .await
        .expect("list_active_scoped_grants ssh");
    let own_ssh: Vec<&str> = scoped_ssh
        .iter()
        .filter(|g| g.id.starts_with(&format!("{prefix}-scoped-")))
        .map(|g| g.id.as_str())
        .collect();
    assert_eq!(own_ssh, vec![s_active_ssh.id.as_str()]);

    let scoped_db = store
        .list_active_scoped_grants(GrantKind::DbRead, scope_now)
        .await
        .expect("list_active_scoped_grants db");
    let own_db: Vec<&str> = scoped_db
        .iter()
        .filter(|g| g.id.starts_with(&format!("{prefix}-scoped-")))
        .map(|g| g.id.as_str())
        .collect();
    assert_eq!(own_db, vec![s_active_db.id.as_str()]);

    let scoped_aws = store
        .list_active_scoped_grants(GrantKind::AwsSsoRead, scope_now)
        .await
        .expect("list_active_scoped_grants aws-sso-read");
    let own_aws: Vec<&str> = scoped_aws
        .iter()
        .filter(|g| g.id.starts_with(&format!("{prefix}-scoped-")))
        .map(|g| g.id.as_str())
        .collect();
    assert_eq!(own_aws, vec![s_active_aws.id.as_str()]);

    // Updating the active scoped grant from two copies preserves both serials and child_pods.
    let mut upd_a = s_active_ssh.clone();
    upd_a.serials.push(301);
    upd_a.metadata["child_pods"] = json!([{"pod": "child-pod-1", "principal": "agent-c1"}]);
    upd_a.metadata["label_key"] = json!(["ssh-node-a", "ssh-node-b"]);
    upd_a.updated_at = scope_now;
    store.update_grant(&upd_a).await.expect("update child 1");

    let mut upd_b = s_active_ssh.clone();
    upd_b.serials.push(302);
    upd_b.metadata["child_pods"] = json!([{"pod": "child-pod-2", "principal": "agent-c2"}]);
    upd_b.metadata["label_key"] = json!(["ssh-node-a", "ssh-node-c"]);
    upd_b.updated_at = scope_now + Duration::seconds(1);
    store.update_grant(&upd_b).await.expect("update child 2");

    let merged = store
        .list_active_scoped_grants(GrantKind::Ssh, scope_now)
        .await
        .expect("list merged scoped grant")
        .into_iter()
        .find(|g| g.id == s_active_ssh.id)
        .expect("merged scoped grant exists");
    assert_eq!(merged.serials, vec![300, 301, 302]);
    let child_pods = merged
        .metadata
        .get("child_pods")
        .and_then(serde_json::Value::as_array)
        .expect("child_pods array");
    assert_eq!(
        child_pods.len(),
        2,
        "both child pods preserved: {child_pods:?}"
    );
    // The clean-up finds the labels of the pod through this list, so no copy may drop a key.
    let all_labels = json!(["ssh-node-a", "ssh-node-b", "ssh-node-c"]);
    assert_eq!(merged.metadata["label_key"], all_labels);
    let mut without_labels = s_active_ssh.clone();
    without_labels.updated_at = scope_now + Duration::seconds(2);
    store
        .write_grant_change(&GrantChange {
            write: GrantWrite::Update,
            grant: without_labels,
            event: None,
            audit: None,
        })
        .await
        .expect("update from a copy without labels");

    // `list_active_label_grants` lists the active grants of a kind that name labels, and no others.
    for (rec, serial) in [(&s_unscoped_ssh, 401), (&s_active_db, 402)] {
        let mut labelled = rec.clone();
        labelled.serials.push(serial);
        labelled.metadata["label_key"] = json!(["ssh-node-a"]);
        store.update_grant(&labelled).await.expect("add labels");
    }
    let labelled = store
        .list_active_label_grants(GrantKind::Ssh, scope_now)
        .await
        .expect("list_active_label_grants");
    let own_labelled: Vec<(&str, &serde_json::Value)> = labelled
        .iter()
        .filter(|g| g.id.starts_with(&format!("{prefix}-scoped-")))
        .map(|g| (g.id.as_str(), &g.metadata["label_key"]))
        .collect();
    assert_eq!(
        own_labelled.into_iter().collect::<BTreeMap<_, _>>(),
        BTreeMap::from([
            (s_active_ssh.id.as_str(), &all_labels),
            (s_unscoped_ssh.id.as_str(), &json!(["ssh-node-a"])),
        ])
    );
    let later = scope_now + Duration::minutes(31);
    let expired = store
        .list_active_label_grants(GrantKind::Ssh, later)
        .await
        .expect("list_active_label_grants after the end");
    assert!(!expired
        .iter()
        .any(|g| g.id.starts_with(&format!("{prefix}-scoped-"))));

    // Revoking via `revoke_grant` atomically emits child-pod tombstones from `metadata->child_pods`.
    let revoked_scoped = store
        .revoke_grant(
            &s_active_ssh.id,
            &s_active_ssh.pod,
            scope_now + Duration::seconds(5),
            "contract child revoke",
            None,
            None,
        )
        .await
        .expect("revoke_grant scoped ssh")
        .expect("scoped ssh grant was active");
    assert_eq!(revoked_scoped.state, GrantState::Revoked);
    let recs = store
        .list_revocations_after(0)
        .await
        .expect("list revocations after revoke_grant");
    for child_pod in ["child-pod-1", "child-pod-2"] {
        let expected_tid = format!("grant:{}:child-pod:{child_pod}", s_active_ssh.id);
        assert!(
            recs.iter().any(|r| {
                r.tombstone_id.as_deref() == Some(expected_tid.as_str())
                    && r.pod == child_pod
                    && r.serial.is_none()
            }),
            "revoke_grant must atomically emit child-pod tombstone {expected_tid}"
        );
    }

    // Revoking via `apply_revocation` also atomically emits child-pod tombstones for SSH grants
    // from `metadata->child_pods` under the row lock.
    let s_apply_ssh = mk_scoped_grant(
        "07-apply-ssh",
        GrantKind::Ssh,
        GrantState::Active,
        scope_now + Duration::minutes(30),
        json!({
            "grant_scope": "thread_and_children",
            "owner_thread_id": "t-root",
            "child_pods": [
                {"pod": "apply-child-1", "principal": "agent-ac1"},
                "apply-child-2"
            ]
        }),
    );
    store
        .insert_grant(&s_apply_ssh)
        .await
        .expect("insert apply_revocation scoped grant");
    store
        .apply_revocation(
            &s_apply_ssh.pod,
            Some(&s_apply_ssh.session),
            &NewRevocation {
                tombstone_id: Some(format!("{prefix}-apply-parent-tomb")),
                serial: Some(300),
                grant_id: s_apply_ssh.id.clone(),
                pod: s_apply_ssh.pod.clone(),
                nodes: vec!["node-a".to_owned()],
                reason: "contract apply revoke".to_owned(),
                created_at: scope_now + Duration::seconds(6),
            },
        )
        .await
        .expect("apply_revocation on scoped ssh grant");
    let recs_after_apply = store
        .list_revocations_after(0)
        .await
        .expect("list revocations after apply_revocation");
    for child_pod in ["apply-child-1", "apply-child-2"] {
        let expected_tid = format!("grant:{}:child-pod:{child_pod}", s_apply_ssh.id);
        assert!(
            recs_after_apply.iter().any(|r| {
                r.tombstone_id.as_deref() == Some(expected_tid.as_str())
                    && r.pod == child_pod
                    && r.serial.is_none()
            }),
            "apply_revocation must atomically emit child-pod tombstone {expected_tid}"
        );
    }
}

async fn resign<S: Store + ?Sized>(
    store: &S,
    grant: &GrantRecord,
    via_change: bool,
) -> Result<(), BrokerError> {
    if via_change {
        store
            .write_grant_change(&GrantChange {
                write: GrantWrite::Update,
                grant: grant.clone(),
                event: None,
                audit: None,
            })
            .await
    } else {
        store.update_grant(grant).await
    }
}

/// Two handles to one store re-sign the same grant at the same time, then a revoke runs.
/// Every serial a re-sign returned to a client must end up tombstoned. `a` and `b` must be
/// separate handles (separate connections on PostgreSQL) so the row lock really waits.
/// With `via_change` the two re-signs use `write_grant_change` instead of `update_grant`.
pub async fn run_concurrent_resign_revoke_check<S: Store + 'static>(
    a: Arc<S>,
    b: Arc<S>,
    prefix: &str,
    via_change: bool,
) {
    let prefix = &format!("{prefix}{}", if via_change { "-chg" } else { "" });
    let now = OffsetDateTime::now_utc();
    for i in 0..8u64 {
        let base = 1000 + i * 10;
        let grant = GrantRecord {
            id: format!("{prefix}-resign-grant-{i}"),
            kind: GrantKind::Ssh,
            pod: format!("{prefix}-resign-pod-{i}"),
            session: format!("{prefix}-resign-sess-{i}"),
            principal: Some("agent-0123456789".to_owned()),
            key_fingerprint: Some("SHA256:testfp".to_owned()),
            nodes: vec!["node-a".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::hours(1),
            state: GrantState::Active,
            approver: "owner-1".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: vec![base],
            metadata: json!({}),
            created_at: now,
            updated_at: now,
        };
        a.insert_grant(&grant).await.expect("insert resign grant");
        // Both writers read serials [base] and add one serial each.
        let mut one = grant.clone();
        one.serials.push(base + 1);
        one.updated_at = now + Duration::seconds(1);
        let mut two = grant.clone();
        two.serials.push(base + 2);
        two.updated_at = now + Duration::seconds(1);
        let (wa, wb) = (Arc::clone(&a), Arc::clone(&b));
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { resign(&*wa, &one, via_change).await }),
            tokio::spawn(async move { resign(&*wb, &two, via_change).await }),
        );
        r1.expect("join one").expect("re-sign one lands");
        r2.expect("join two").expect("re-sign two lands");
        let rev = NewRevocation {
            tombstone_id: Some(format!("{prefix}-resign-rev-{i}")),
            serial: Some(base),
            grant_id: grant.id.clone(),
            pod: grant.pod.clone(),
            nodes: vec!["node-a".to_owned()],
            reason: "contract".to_owned(),
            created_at: now + Duration::seconds(2),
        };
        a.apply_revocation(&grant.pod, Some(&grant.session), &rev)
            .await
            .expect("revoke after the race");
        let recs = a.list_revocations_after(0).await.expect("list revocations");
        for serial in [base, base + 1, base + 2] {
            assert!(
                recs.iter()
                    .any(|r| r.grant_id == grant.id && r.serial == Some(serial)),
                "serial {serial} returned to a client has no tombstone"
            );
        }
    }
}

/// `revoke_grant` tombstones every serial stored on the row and never rewrites the serial
/// list. A re-sign on handle `b` races the revoke on handle `a` (separate connections on
/// PostgreSQL). Either the re-sign fails with `grant_conflict`, or its serial has a tombstone.
pub async fn run_revoke_grant_check<S: Store + 'static>(a: Arc<S>, b: Arc<S>, prefix: &str) {
    let now = OffsetDateTime::now_utc();
    for i in 0..8u64 {
        let base = 2000 + i * 10;
        let grant = GrantRecord {
            id: format!("{prefix}-rg-grant-{i}"),
            kind: GrantKind::Ssh,
            pod: format!("{prefix}-rg-pod-{i}"),
            session: format!("{prefix}-rg-sess-{i}"),
            principal: Some("agent-0123456789".to_owned()),
            key_fingerprint: Some("SHA256:testfp".to_owned()),
            nodes: vec!["node-a".to_owned()],
            first_grant_at: now,
            expires_at: now + Duration::hours(1),
            state: GrantState::Active,
            approver: "owner-1".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: vec![base, base + 1],
            metadata: json!({}),
            created_at: now,
            updated_at: now,
        };
        a.insert_grant(&grant).await.expect("insert grant");
        let mut resigned = grant.clone();
        resigned.serials.push(base + 2);
        resigned.updated_at = now + Duration::seconds(1);
        let writer = Arc::clone(&b);
        let id = grant.id.clone();
        let pod = grant.pod.clone();
        let revoker = Arc::clone(&a);
        let ev = NewGrantEvent {
            grant_id: grant.id.clone(),
            event_type: "revoke".to_owned(),
            actor: "contract".to_owned(),
            details: json!({}),
            created_at: now + Duration::seconds(2),
        };
        let repeat_ev = ev.clone();
        // A different pod must not revoke the grant.
        assert!(a
            .revoke_grant(&id, "other-pod", now, "wrong pod", Some(&ev), None)
            .await
            .expect("wrong pod revoke")
            .is_none());
        let (write, revoked) = tokio::join!(
            tokio::spawn(async move { writer.update_grant(&resigned).await }),
            tokio::spawn(async move {
                revoker
                    .revoke_grant(
                        &id,
                        &pod,
                        now + Duration::seconds(2),
                        "contract",
                        Some(&ev),
                        None,
                    )
                    .await
            }),
        );
        let write = write.expect("join write");
        let revoked = revoked.expect("join revoke").expect("revoke succeeds");
        let revoked = revoked.expect("the grant was active");
        assert_eq!(revoked.state, GrantState::Revoked);
        let recs = a.list_revocations_after(0).await.expect("list revocations");
        let has = |serial: u64| {
            recs.iter()
                .any(|r| r.grant_id == grant.id && r.serial == Some(serial))
        };
        assert!(has(base) && has(base + 1), "stored serials need tombstones");
        assert!(
            write.is_err() || has(base + 2),
            "re-signed serial {} has no tombstone",
            base + 2
        );
        // The revoke is idempotent and a second call finds no active grant.
        assert!(a
            .revoke_grant(
                &grant.id,
                &grant.pod,
                now + Duration::seconds(3),
                "again",
                Some(&repeat_ev),
                None,
            )
            .await
            .expect("repeat revoke")
            .is_none());
        assert_eq!(
            a.list_grant_events(&grant.id).await.expect("events").len(),
            1,
            "only the revoke that landed writes its event"
        );
        // A stale writer must not bring the grant back or replace the serial list.
        let mut stale = grant.clone();
        stale.serials = vec![base];
        stale.updated_at = now + Duration::seconds(4);
        assert!(b.update_grant(&stale).await.is_err(), "stale write refused");
    }
    assert!(a
        .revoke_grant("missing-grant", "no-pod", now, "none", None, None)
        .await
        .expect("missing grant")
        .is_none());
}
