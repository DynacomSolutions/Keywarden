//! Thread-safe in-memory [`Store`] implementation for fast unit and contract tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use keywarden_token::SpendOutcome;
use time::OffsetDateTime;

use crate::error::BrokerError;
use crate::store::{
    AuditRecord, GrantChange, GrantEvent, GrantKind, GrantRecord, GrantState, GrantWrite,
    NewAuditRecord, NewGrantEvent, NewRevocation, NodeAttestationRecord, RevocationRecord, Store,
};

#[derive(Debug, Default, Clone)]
struct Inner {
    approval_spent: BTreeMap<String, (String, OffsetDateTime)>,
    shadow_approval_spent: BTreeMap<String, (String, OffsetDateTime)>,
    approval_cancel: BTreeMap<String, (OffsetDateTime, String)>,
    t3_ssh_denied_at: BTreeMap<String, OffsetDateTime>,
    grants: BTreeMap<String, GrantRecord>,
    grant_events: Vec<GrantEvent>,
    revocations: Vec<RevocationRecord>,
    node_attestations: BTreeMap<String, NodeAttestationRecord>,
    audits: Vec<AuditRecord>,
    next_event_id: i64,
    next_revocation_id: i64,
    next_audit_id: i64,
}

/// Persisted snapshot of an [`InMemoryStore`] for restart-replay testing.
#[derive(Debug, Default, Clone)]
pub struct InMemorySnapshot {
    inner: Inner,
}

/// In-memory [`Store`] with fault-injection hooks for outage and failover tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryStore {
    inner: Arc<Mutex<Inner>>,
    offline: Arc<AtomicBool>,
    transient_failures: Arc<AtomicUsize>,
}

impl InMemoryStore {
    /// Creates an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Re-opens a store from a previously taken [`InMemorySnapshot`].
    #[must_use]
    pub fn from_snapshot(snapshot: InMemorySnapshot) -> Self {
        Self {
            inner: Arc::new(Mutex::new(snapshot.inner)),
            offline: Arc::new(AtomicBool::new(false)),
            transient_failures: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Captures the current store state for restart-replay tests.
    #[must_use]
    pub fn snapshot(&self) -> InMemorySnapshot {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        InMemorySnapshot {
            inner: guard.clone(),
        }
    }

    /// Simulates a complete database outage when `offline` is `true`.
    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Release);
    }

    /// Forces the next `count` store calls to fail with [`BrokerError::StoreUnavailable`].
    pub fn fail_next(&self, count: usize) {
        self.transient_failures.store(count, Ordering::Release);
    }

    /// The active grants of `kind` with `key` in their metadata, oldest first.
    fn active_grants_with(
        &self,
        key: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let mut out: Vec<GrantRecord> = self
            .lock()
            .grants
            .values()
            .filter(|rec| {
                rec.kind == kind
                    && rec.state == GrantState::Active
                    && rec.expires_at > now
                    && rec.metadata.get(key).is_some()
            })
            .cloned()
            .collect();
        out.sort_by_key(|rec| rec.created_at);
        Ok(out)
    }

    fn check_available(&self) -> Result<(), BrokerError> {
        if self.offline.load(Ordering::Acquire) {
            return Err(BrokerError::StoreUnavailable(
                "in-memory store simulated offline".to_owned(),
            ));
        }
        loop {
            let current = self.transient_failures.load(Ordering::Acquire);
            if current == 0 {
                break;
            }
            if self
                .transient_failures
                .compare_exchange(current, current - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Err(BrokerError::StoreUnavailable(
                    "simulated transient store failure".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Refuses a non-revoke update when the stored grant is no longer active.
///
/// A revoke write (`state = revoked`) always lands. Any other write came from an earlier read,
/// so it must not turn a revoked or expired grant back into a usable one.
fn check_update_allowed(g: &Inner, grant: &GrantRecord) -> Result<(), BrokerError> {
    match g.grants.get(&grant.id) {
        None => Err(BrokerError::Store(format!(
            "grant '{}' not found",
            grant.id
        ))),
        Some(stored)
            if stored.state != GrantState::Active && grant.state != GrantState::Revoked =>
        {
            Err(BrokerError::GrantConflict(format!(
                "grant '{}' is {} and cannot be updated",
                grant.id,
                stored.state.as_str()
            )))
        }
        Some(_) => Ok(()),
    }
}

/// Merges `stored.metadata` and `incoming` object keys, deduplicating append-only arrays
/// (`child_pods`, `child_serials`, `approval_tokens`) and keeping `cert_expires_at` monotonic.
fn merge_grant_metadata(
    stored: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let Some(incoming_obj) = incoming.as_object() else {
        return incoming.clone();
    };
    let mut merged = match stored.as_object() {
        Some(stored_obj) => stored_obj.clone(),
        None => serde_json::Map::new(),
    };
    for (k, v) in incoming_obj {
        merged.insert(k.clone(), v.clone());
    }
    for array_key in [
        "child_pods",
        "child_serials",
        "approval_tokens",
        "label_key",
    ] {
        if let Some(stored_items) = stored.get(array_key).and_then(serde_json::Value::as_array) {
            let mut combined = stored_items.clone();
            if let Some(new_items) = incoming_obj
                .get(array_key)
                .and_then(serde_json::Value::as_array)
            {
                for item in new_items {
                    if !combined.contains(item) {
                        combined.push(item.clone());
                    }
                }
            }
            merged.insert(array_key.to_owned(), serde_json::Value::Array(combined));
        }
    }
    if let (Some(old_exp), Some(new_exp)) = (
        stored
            .get("cert_expires_at")
            .and_then(serde_json::Value::as_u64),
        incoming_obj
            .get("cert_expires_at")
            .and_then(serde_json::Value::as_u64),
    ) {
        merged.insert(
            "cert_expires_at".to_owned(),
            serde_json::Value::from(old_exp.max(new_exp)),
        );
    }
    if let Some(old_map) = stored
        .get("node_cert_expires_at")
        .and_then(serde_json::Value::as_object)
    {
        let mut combined_nodes = old_map.clone();
        if let Some(new_map) = incoming_obj
            .get("node_cert_expires_at")
            .and_then(serde_json::Value::as_object)
        {
            for (node, val) in new_map {
                let merged_val = match (
                    combined_nodes.get(node).and_then(serde_json::Value::as_u64),
                    val.as_u64(),
                ) {
                    (Some(old_v), Some(new_v)) => serde_json::Value::from(old_v.max(new_v)),
                    _ => val.clone(),
                };
                combined_nodes.insert(node.clone(), merged_val);
            }
        }
        merged.insert(
            "node_cert_expires_at".to_owned(),
            serde_json::Value::Object(combined_nodes),
        );
    }
    serde_json::Value::Object(merged)
}

/// Returns `grant` with the serials, `child_pods`, `child_serials`, and `approval_tokens`
/// already stored on the row preserved first, so an update never drops a serial, child pod,
/// or approval token that a concurrent re-sign, extend, amend, or delegated grant wrote
/// (the Postgres store does the same in SQL).
fn with_stored_serials(g: &Inner, grant: &GrantRecord) -> GrantRecord {
    let mut merged = grant.clone();
    if let Some(stored) = g.grants.get(&grant.id) {
        let mut serials = stored.serials.clone();
        for s in &grant.serials {
            if !serials.contains(s) {
                serials.push(*s);
            }
        }
        merged.serials = serials;
        merged.expires_at = stored.expires_at.max(grant.expires_at);
        merged.metadata = merge_grant_metadata(&stored.metadata, &grant.metadata);
    }
    merged
}

/// Append-only re-sign update: preserves `nodes`, `expires_at`, `principal`, `key_fingerprint`,
/// and `state` from the stored row while merging `serials`, `metadata`, and `updated_at` (F-10).
fn with_resign_append(g: &Inner, grant: &GrantRecord) -> GrantRecord {
    if let Some(stored) = g.grants.get(&grant.id) {
        let mut merged = stored.clone();
        for s in &grant.serials {
            if !merged.serials.contains(s) {
                merged.serials.push(*s);
            }
        }
        merged.metadata = merge_grant_metadata(&stored.metadata, &grant.metadata);
        merged.updated_at = stored.updated_at.max(grant.updated_at);
        merged
    } else {
        grant.clone()
    }
}

/// Applies a [`GrantChange`] to `g`. The caller restores `g` when this returns an error.
fn apply_grant_change(g: &mut Inner, change: &GrantChange) -> Result<(), BrokerError> {
    let grant = &change.grant;
    match change.write {
        GrantWrite::Insert => {
            if g.grants.contains_key(&grant.id) {
                return Err(BrokerError::Store(format!(
                    "grant '{}' already exists",
                    grant.id
                )));
            }
            // B2 + N1 (F-06): A new active SSH grant for (pod, session) atomically supersedes any
            // prior active SSH grant for the same (pod, session) and writes revocation tombstones
            // for all of its serials and child_serials so superseded certs cannot remain live.
            if grant.kind == GrantKind::Ssh && grant.state == GrantState::Active {
                let mut superseded_tombstones: Vec<NewRevocation> = Vec::new();
                for existing in g.grants.values_mut() {
                    if existing.kind == GrantKind::Ssh
                        && existing.pod == grant.pod
                        && existing.session == grant.session
                        && existing.state == GrantState::Active
                        && existing.id != grant.id
                    {
                        existing.state = GrantState::Revoked;
                        existing.updated_at = existing.updated_at.max(grant.updated_at);
                        let mut wrote_any = false;
                        for &serial in &existing.serials {
                            superseded_tombstones.push(NewRevocation {
                                tombstone_id: Some(format!("grant:{}:{serial}", existing.id)),
                                serial: Some(serial),
                                grant_id: existing.id.clone(),
                                pod: existing.pod.clone(),
                                nodes: existing.nodes.clone(),
                                reason: "superseded by new SSH approval".to_owned(),
                                created_at: grant.updated_at,
                            });
                            wrote_any = true;
                        }
                        if let Some(child_serials) = existing
                            .metadata
                            .get("child_serials")
                            .and_then(serde_json::Value::as_array)
                        {
                            for cs in child_serials {
                                if let Some(serial) =
                                    cs.get("serial").and_then(serde_json::Value::as_u64)
                                {
                                    let child_pod = cs
                                        .get("pod")
                                        .and_then(serde_json::Value::as_str)
                                        .filter(|p| !p.is_empty())
                                        .unwrap_or(&existing.pod)
                                        .to_owned();
                                    superseded_tombstones.push(NewRevocation {
                                        tombstone_id: Some(format!(
                                            "grant:{}:{serial}",
                                            existing.id
                                        )),
                                        serial: Some(serial),
                                        grant_id: existing.id.clone(),
                                        pod: child_pod,
                                        nodes: existing.nodes.clone(),
                                        reason: "superseded by new SSH approval".to_owned(),
                                        created_at: grant.updated_at,
                                    });
                                    wrote_any = true;
                                }
                            }
                        }
                        if !wrote_any {
                            superseded_tombstones.push(NewRevocation {
                                tombstone_id: Some(format!("grant:{}:superseded", existing.id)),
                                serial: None,
                                grant_id: existing.id.clone(),
                                pod: existing.pod.clone(),
                                nodes: existing.nodes.clone(),
                                reason: "superseded by new SSH approval".to_owned(),
                                created_at: grant.updated_at,
                            });
                        }
                    }
                }
                for rev in superseded_tombstones {
                    if let Some(ref tid) = rev.tombstone_id {
                        if g.revocations
                            .iter()
                            .any(|r| r.tombstone_id.as_deref() == Some(tid.as_str()))
                        {
                            continue;
                        }
                    }
                    g.next_revocation_id += 1;
                    g.revocations.push(RevocationRecord {
                        user: None,
                        id: g.next_revocation_id,
                        tombstone_id: rev.tombstone_id,
                        serial: rev.serial,
                        grant_id: rev.grant_id,
                        pod: rev.pod,
                        nodes: rev.nodes,
                        reason: rev.reason,
                        created_at: rev.created_at,
                    });
                }
            }
        }
        GrantWrite::Update => check_update_allowed(g, grant)?,
        GrantWrite::AppendResign => match g.grants.get(&grant.id) {
            None => {
                return Err(BrokerError::Store(format!(
                    "grant '{}' not found",
                    grant.id
                )));
            }
            Some(stored) if stored.state != GrantState::Active => {
                return Err(BrokerError::GrantConflict(format!(
                    "grant '{}' is {} and cannot be updated",
                    grant.id,
                    stored.state.as_str()
                )));
            }
            Some(_) => {}
        },
    }
    let merged = match change.write {
        GrantWrite::Insert => grant.clone(),
        GrantWrite::Update => with_stored_serials(g, grant),
        GrantWrite::AppendResign => with_resign_append(g, grant),
    };
    g.grants.insert(grant.id.clone(), merged);
    if let Some(ref event) = change.event {
        if !g.grants.contains_key(&event.grant_id) {
            return Err(BrokerError::Store(format!(
                "grant '{}' not found for grant_event",
                event.grant_id
            )));
        }
        g.next_event_id += 1;
        let rec = GrantEvent {
            id: g.next_event_id,
            grant_id: event.grant_id.clone(),
            event_type: event.event_type.clone(),
            actor: event.actor.clone(),
            details: event.details.clone(),
            created_at: event.created_at,
        };
        g.grant_events.push(rec);
    }
    if let Some(ref audit) = change.audit {
        g.next_audit_id += 1;
        let rec = AuditRecord {
            id: g.next_audit_id,
            kind: audit.kind.clone(),
            action: audit.action.clone(),
            pod: audit.pod.clone(),
            session: audit.session.clone(),
            issuer: audit.issuer.clone(),
            approver: audit.approver.clone(),
            result: audit.result.clone(),
            details: audit.details.clone(),
            created_at: audit.created_at,
        };
        g.audits.push(rec);
    }
    Ok(())
}

#[async_trait]
impl Store for InMemoryStore {
    async fn ping(&self) -> Result<(), BrokerError> {
        self.check_available()
    }

    async fn spend_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        if g.approval_spent.contains_key(jti) {
            return Ok(SpendOutcome::AlreadySpent);
        }
        if g.approval_cancel.contains_key(jti) {
            return Ok(SpendOutcome::Cancelled);
        }
        g.approval_spent
            .insert(jti.to_owned(), (grant_id.to_owned(), at));
        Ok(SpendOutcome::Spent)
    }

    async fn spend_shadow_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        if g.shadow_approval_spent.contains_key(jti) {
            return Ok(SpendOutcome::AlreadySpent);
        }
        if g.approval_cancel.contains_key(jti) {
            return Ok(SpendOutcome::Cancelled);
        }
        g.shadow_approval_spent
            .insert(jti.to_owned(), (grant_id.to_owned(), at));
        Ok(SpendOutcome::Spent)
    }

    async fn spend_t3_ssh_nonce(
        &self,
        scope: &str,
        decided_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        if at >= expires_at {
            return Err(keywarden_token::TokenError::Expired.into());
        }
        self.check_available()?;
        let mut g = self.lock();
        if g.approval_spent.contains_key(jti) {
            return Ok(SpendOutcome::AlreadySpent);
        }
        if g.approval_cancel.contains_key(jti)
            || g.t3_ssh_denied_at
                .get(scope)
                .is_some_and(|denied| *denied >= decided_at)
        {
            return Ok(SpendOutcome::Cancelled);
        }
        g.approval_spent
            .insert(jti.to_owned(), (grant_id.to_owned(), at));
        Ok(SpendOutcome::Spent)
    }

    async fn deny_t3_ssh(
        &self,
        scope: &str,
        decided_at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        self.check_available()?;
        self.lock()
            .t3_ssh_denied_at
            .entry(scope.to_owned())
            .and_modify(|denied| *denied = (*denied).max(decided_at))
            .or_insert(decided_at);
        Ok(())
    }

    async fn cancel_nonce(
        &self,
        jti: &str,
        reason: &str,
        at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        g.approval_cancel
            .entry(jti.to_owned())
            .or_insert_with(|| (at, reason.to_owned()));
        Ok(())
    }

    async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        if g.grants.contains_key(&grant.id) {
            return Err(BrokerError::Store(format!(
                "grant '{}' already exists",
                grant.id
            )));
        }
        g.grants.insert(grant.id.clone(), grant.clone());
        Ok(())
    }

    async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        check_update_allowed(&g, grant)?;
        let merged = with_stored_serials(&g, grant);
        g.grants.insert(grant.id.clone(), merged);
        Ok(())
    }

    async fn get_active_grant(
        &self,
        pod: &str,
        session: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let found = g
            .grants
            .values()
            .filter(|rec| {
                rec.pod == pod
                    && rec.session == session
                    && rec.kind == kind
                    && rec.state == GrantState::Active
                    && rec.expires_at > now
            })
            .max_by_key(|rec| rec.created_at)
            .cloned();
        Ok(found)
    }

    async fn get_grant(&self, grant_id: &str) -> Result<Option<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.grants.get(grant_id).cloned())
    }

    async fn list_active_grants_for_pod(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut out: Vec<GrantRecord> = g
            .grants
            .values()
            .filter(|rec| rec.pod == pod && rec.state == GrantState::Active && rec.expires_at > now)
            .cloned()
            .collect();
        out.sort_by_key(|rec| rec.created_at);
        Ok(out)
    }

    async fn list_active_grants(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut out: Vec<GrantRecord> = g
            .grants
            .values()
            .filter(|rec| rec.state == GrantState::Active && rec.expires_at > now)
            .cloned()
            .collect();
        out.sort_by_key(|rec| rec.created_at);
        Ok(out)
    }

    async fn list_active_db_read_grants_for_target(
        &self,
        pod: &str,
        tenant: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut out: Vec<GrantRecord> = g
            .grants
            .values()
            .filter(|rec| {
                rec.kind == GrantKind::DbRead
                    && rec.state == GrantState::Active
                    && rec.expires_at > now
                    && rec.nodes.iter().any(|t| t == tenant)
                    && (rec.pod == pod
                        || crate::store::extract_child_pod_uids(&rec.metadata)
                            .iter()
                            .any(|cp| cp == pod))
            })
            .cloned()
            .collect();
        out.sort_by_key(|rec| rec.created_at);
        Ok(out)
    }

    async fn list_active_scoped_grants(
        &self,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.active_grants_with("grant_scope", kind, now)
    }

    async fn list_active_label_grants(
        &self,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.active_grants_with("label_key", kind, now)
    }

    async fn list_ended_label_grants(
        &self,
        now: OffsetDateTime,
        since: OffsetDateTime,
        after_id: &str,
        limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut out: Vec<GrantRecord> = g
            .grants
            .values()
            .filter(|rec| {
                rec.id.as_str() > after_id
                    && (rec.kind == GrantKind::MetricsScrape
                        || rec.metadata.get("label_key").is_some())
                    && if rec.state == GrantState::Active {
                        rec.expires_at <= now && rec.expires_at >= since
                    } else {
                        rec.updated_at >= since
                    }
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out.truncate(limit);
        Ok(out)
    }

    async fn list_ended_db_read_grants(
        &self,
        min_expires_at: OffsetDateTime,
        after_id: &str,
        limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut out: Vec<GrantRecord> = g
            .grants
            .values()
            .filter(|rec| {
                rec.id.as_str() > after_id
                    && rec.kind == GrantKind::DbRead
                    && rec.state != GrantState::Active
                    && rec.expires_at >= min_expires_at
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out.truncate(limit);
        Ok(out)
    }

    async fn count_active_grants_by_kind(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut counts: BTreeMap<GrantKind, u64> = BTreeMap::new();
        for rec in g.grants.values() {
            if rec.state == GrantState::Active && rec.expires_at > now {
                *counts.entry(rec.kind).or_insert(0) += 1;
            }
        }
        Ok(counts.into_iter().collect())
    }

    async fn mark_grants_revoked(
        &self,
        pod: &str,
        session: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let mut revoked = Vec::new();
        for rec in g.grants.values_mut() {
            let session_match = session.is_none_or(|s| rec.session == s);
            if rec.pod == pod && session_match && rec.state == GrantState::Active {
                rec.state = GrantState::Revoked;
                rec.updated_at = at;
                revoked.push(rec.clone());
            }
        }
        Ok(revoked)
    }

    async fn mark_grants_revoked_by_ids(
        &self,
        grant_ids: &[String],
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let mut revoked = Vec::new();
        for id in grant_ids {
            if let Some(rec) = g.grants.get_mut(id) {
                if rec.state == GrantState::Active {
                    rec.state = GrantState::Revoked;
                    rec.updated_at = at;
                    revoked.push(rec.clone());
                }
            }
        }
        Ok(revoked)
    }

    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        if !g.grants.contains_key(&event.grant_id) {
            return Err(BrokerError::Store(format!(
                "grant '{}' not found for grant_event",
                event.grant_id
            )));
        }
        g.next_event_id += 1;
        let rec = GrantEvent {
            id: g.next_event_id,
            grant_id: event.grant_id.clone(),
            event_type: event.event_type.clone(),
            actor: event.actor.clone(),
            details: event.details.clone(),
            created_at: event.created_at,
        };
        g.grant_events.push(rec.clone());
        Ok(rec)
    }

    async fn list_grant_events(&self, grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.grant_events
            .iter()
            .filter(|e| e.grant_id == grant_id)
            .cloned()
            .collect())
    }

    async fn record_revocation(
        &self,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        if let Some(ref tid) = revocation.tombstone_id {
            if let Some(existing) = g
                .revocations
                .iter()
                .find(|r| r.tombstone_id.as_deref() == Some(tid.as_str()))
            {
                return Ok(existing.clone());
            }
        }
        g.next_revocation_id += 1;
        let rec = RevocationRecord {
            user: None,
            id: g.next_revocation_id,
            tombstone_id: revocation.tombstone_id.clone(),
            serial: revocation.serial,
            grant_id: revocation.grant_id.clone(),
            pod: revocation.pod.clone(),
            nodes: revocation.nodes.clone(),
            reason: revocation.reason.clone(),
            created_at: revocation.created_at,
        };
        g.revocations.push(rec.clone());
        Ok(rec)
    }

    async fn list_revocations_after(
        &self,
        last_id: i64,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.revocations
            .iter()
            .filter(|r| r.id > last_id)
            .cloned()
            .collect())
    }

    async fn list_revocations_after_limited(
        &self,
        last_id: i64,
        limit: usize,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.revocations
            .iter()
            .filter(|r| r.id > last_id)
            .take(limit)
            .cloned()
            .collect())
    }

    async fn prune_revocations_before(&self, cutoff: OffsetDateTime) -> Result<u64, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let before = g.revocations.len();
        g.revocations.retain(|r| r.created_at >= cutoff);
        let removed = before.saturating_sub(g.revocations.len());
        Ok(u64::try_from(removed).unwrap_or(u64::MAX))
    }

    async fn upsert_node_attestation(
        &self,
        attestation: &NodeAttestationRecord,
    ) -> Result<(), BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        g.node_attestations
            .insert(attestation.node.clone(), attestation.clone());
        Ok(())
    }

    async fn get_node_attestation(
        &self,
        node: &str,
    ) -> Result<Option<NodeAttestationRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.node_attestations.get(node).cloned())
    }

    async fn get_node_attestations(
        &self,
        nodes: &[String],
    ) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        let mut seen = std::collections::BTreeSet::new();
        Ok(nodes
            .iter()
            .filter(|n| seen.insert(n.as_str()))
            .filter_map(|n| g.node_attestations.get(n).cloned())
            .collect())
    }

    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let backup = g.clone();
        let res = apply_grant_change(&mut g, change);
        if res.is_err() {
            *g = backup;
        }
        res
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        pod: &str,
        at: OffsetDateTime,
        reason: &str,
        event: Option<&NewGrantEvent>,
        audit: Option<&NewAuditRecord>,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let revoked = match g.grants.get_mut(grant_id) {
            Some(rec) if rec.state == GrantState::Active && rec.pod == pod => {
                rec.state = GrantState::Revoked;
                rec.updated_at = at;
                rec.clone()
            }
            _ => return Ok(None),
        };
        for serial in &revoked.serials {
            let tid = Some(format!("grant:{}:{serial}", revoked.id));
            if g.revocations.iter().any(|r| r.tombstone_id == tid) {
                continue;
            }
            g.next_revocation_id += 1;
            let id = g.next_revocation_id;
            g.revocations.push(RevocationRecord {
                user: None,
                id,
                tombstone_id: tid,
                serial: Some(*serial),
                grant_id: revoked.id.clone(),
                pod: revoked.pod.clone(),
                nodes: revoked.nodes.clone(),
                reason: reason.to_owned(),
                created_at: at,
            });
        }
        for child in super::child_pod_tombstones(std::slice::from_ref(&revoked), at, None, reason) {
            let tid = child.tombstone_id.clone();
            if g.revocations.iter().any(|r| r.tombstone_id == tid) {
                continue;
            }
            g.next_revocation_id += 1;
            let id = g.next_revocation_id;
            g.revocations.push(RevocationRecord {
                user: None,
                id,
                tombstone_id: tid,
                serial: child.serial,
                grant_id: child.grant_id,
                pod: child.pod,
                nodes: child.nodes,
                reason: child.reason,
                created_at: child.created_at,
            });
        }
        if let Some(event) = event {
            g.next_event_id += 1;
            let id = g.next_event_id;
            g.grant_events.push(GrantEvent {
                id,
                grant_id: event.grant_id.clone(),
                event_type: event.event_type.clone(),
                actor: event.actor.clone(),
                details: event.details.clone(),
                created_at: event.created_at,
            });
        }
        if let Some(audit) = audit {
            g.next_audit_id += 1;
            let id = g.next_audit_id;
            g.audits.push(AuditRecord {
                id,
                kind: audit.kind.clone(),
                action: audit.action.clone(),
                pod: audit.pod.clone(),
                session: audit.session.clone(),
                issuer: audit.issuer.clone(),
                approver: audit.approver.clone(),
                result: audit.result.clone(),
                details: audit.details.clone(),
                created_at: audit.created_at,
            });
        }
        Ok(Some(revoked))
    }

    async fn apply_revocation(
        &self,
        pod: &str,
        session: Option<&str>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.apply_revocation_for_grants(pod, session, None, revocation)
            .await
    }

    async fn apply_revocation_for_grants(
        &self,
        pod: &str,
        session: Option<&str>,
        grant_ids: Option<&[String]>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        let mut revoked = Vec::new();
        match grant_ids {
            Some(ids) if !ids.is_empty() => {
                for id in ids {
                    if let Some(rec) = g.grants.get_mut(id) {
                        if rec.state == GrantState::Active {
                            rec.state = GrantState::Revoked;
                            rec.updated_at = revocation.created_at;
                            revoked.push(rec.clone());
                        }
                    }
                }
            }
            _ => {
                for rec in g.grants.values_mut() {
                    let session_match = session.is_none_or(|s| rec.session == s);
                    if rec.pod == pod && session_match && rec.state == GrantState::Active {
                        rec.state = GrantState::Revoked;
                        rec.updated_at = revocation.created_at;
                        revoked.push(rec.clone());
                    }
                }
            }
        }
        // Tombstone every serial stored on the revoked rows, not only the requested one.
        for extra in super::extra_serial_tombstones(&revoked, revocation) {
            let tid = extra.tombstone_id.clone();
            if g.revocations.iter().any(|r| r.tombstone_id == tid) {
                continue;
            }
            g.next_revocation_id += 1;
            let id = g.next_revocation_id;
            g.revocations.push(RevocationRecord {
                user: None,
                id,
                tombstone_id: tid,
                serial: extra.serial,
                grant_id: extra.grant_id,
                pod: extra.pod,
                nodes: extra.nodes,
                reason: extra.reason,
                created_at: extra.created_at,
            });
        }
        // Tombstone every child pod recorded on revoked SSH grants atomically under the lock.
        for child in super::child_pod_tombstones(
            &revoked,
            revocation.created_at,
            Some(&revocation.nodes),
            &revocation.reason,
        ) {
            let tid = child.tombstone_id.clone();
            if g.revocations.iter().any(|r| r.tombstone_id == tid) {
                continue;
            }
            g.next_revocation_id += 1;
            let id = g.next_revocation_id;
            g.revocations.push(RevocationRecord {
                user: None,
                id,
                tombstone_id: tid,
                serial: child.serial,
                grant_id: child.grant_id,
                pod: child.pod,
                nodes: child.nodes,
                reason: child.reason,
                created_at: child.created_at,
            });
        }
        if let Some(ref tid) = revocation.tombstone_id {
            if let Some(existing) = g
                .revocations
                .iter()
                .find(|r| r.tombstone_id.as_deref() == Some(tid.as_str()))
            {
                return Ok(existing.clone());
            }
        }
        g.next_revocation_id += 1;
        let rec = RevocationRecord {
            user: None,
            id: g.next_revocation_id,
            tombstone_id: revocation.tombstone_id.clone(),
            serial: revocation.serial,
            grant_id: revocation.grant_id.clone(),
            pod: revocation.pod.clone(),
            nodes: revocation.nodes.clone(),
            reason: revocation.reason.clone(),
            created_at: revocation.created_at,
        };
        g.revocations.push(rec.clone());
        Ok(rec)
    }

    async fn list_node_attestations(&self) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.node_attestations.values().cloned().collect())
    }

    async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError> {
        self.check_available()?;
        let mut g = self.lock();
        g.next_audit_id += 1;
        let rec = AuditRecord {
            id: g.next_audit_id,
            kind: audit.kind.clone(),
            action: audit.action.clone(),
            pod: audit.pod.clone(),
            session: audit.session.clone(),
            issuer: audit.issuer.clone(),
            approver: audit.approver.clone(),
            result: audit.result.clone(),
            details: audit.details.clone(),
            created_at: audit.created_at,
        };
        g.audits.push(rec.clone());
        Ok(rec)
    }

    async fn list_audits(&self) -> Result<Vec<AuditRecord>, BrokerError> {
        self.check_available()?;
        let g = self.lock();
        Ok(g.audits.clone())
    }
}
