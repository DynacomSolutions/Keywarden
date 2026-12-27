//! Async `Store` trait, domain models and drivers for Keywarden state.

pub mod contract;
pub mod memory;
pub mod postgres;

use async_trait::async_trait;
use keywarden_token::SpendOutcome;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::BrokerError;

/// Versioned SQL migration that creates all Keywarden tables.
pub const INIT_MIGRATION_SQL: &str = include_str!("../../migrations/001_init.sql");

/// Versioned SQL migration that adds the partial index for the stale pod label sweep.
pub const LABEL_SWEEP_INDEX_MIGRATION_SQL: &str =
    include_str!("../../migrations/002_label_sweep_index.sql");

/// Versioned SQL migration that adds the partial index for active thread-scoped grants.
pub const THREAD_SCOPE_INDEX_MIGRATION_SQL: &str =
    include_str!("../../migrations/003_thread_scope_index.sql");

/// Versioned SQL migration that indexes `revocation(created_at)` for bounded retention pruning.
pub const REVOCATION_RETENTION_INDEX_MIGRATION_SQL: &str =
    include_str!("../../migrations/005_revocation_created_at_index.sql");

/// All bundled idempotent schema migrations in execution order.
pub const MIGRATIONS_SQL: &[&str] = &[
    INIT_MIGRATION_SQL,
    LABEL_SWEEP_INDEX_MIGRATION_SQL,
    THREAD_SCOPE_INDEX_MIGRATION_SQL,
    include_str!("../../migrations/004_t3_ssh_denials.sql"),
    REVOCATION_RETENTION_INDEX_MIGRATION_SQL,
];

/// Grant kind stored in the `grant` and `audit` tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GrantKind {
    #[serde(rename = "ssh")]
    Ssh,
    #[serde(rename = "metrics-scrape")]
    MetricsScrape,
    #[serde(rename = "db-read")]
    DbRead,
    #[serde(rename = "cloudwarden-secret")]
    CloudwardenSecret,
    #[serde(rename = "gws-token")]
    GwsToken,
    #[serde(rename = "aws-sso-read")]
    AwsSsoRead,
}

impl GrantKind {
    /// Every grant kind, used to reset gauges for kinds with zero active grants.
    pub const ALL: [GrantKind; 6] = [
        Self::Ssh,
        Self::MetricsScrape,
        Self::DbRead,
        Self::CloudwardenSecret,
        Self::GwsToken,
        Self::AwsSsoRead,
    ];

    /// Returns the database and metric string label for this grant kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::MetricsScrape => "metrics-scrape",
            Self::DbRead => "db-read",
            Self::CloudwardenSecret => "cloudwarden-secret",
            Self::GwsToken => "gws-token",
            Self::AwsSsoRead => "aws-sso-read",
        }
    }

    /// Parses a grant kind from its database string representation.
    pub fn parse(raw: &str) -> Result<Self, BrokerError> {
        match raw {
            "ssh" => Ok(Self::Ssh),
            "metrics-scrape" => Ok(Self::MetricsScrape),
            "db-read" => Ok(Self::DbRead),
            "cloudwarden-secret" => Ok(Self::CloudwardenSecret),
            "gws-token" => Ok(Self::GwsToken),
            "aws-sso-read" => Ok(Self::AwsSsoRead),
            other => Err(BrokerError::Store(format!("unknown grant kind '{other}'"))),
        }
    }
}

/// Lifecycle state of a stored grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Active,
    Revoked,
    Expired,
}

impl GrantState {
    /// Returns the string stored in `grant.state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    /// Parses a grant state from its stored string.
    pub fn parse(raw: &str) -> Result<Self, BrokerError> {
        match raw {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            other => Err(BrokerError::Store(format!("unknown grant state '{other}'"))),
        }
    }
}

/// Stored grant record (`grant` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub id: String,
    pub kind: GrantKind,
    pub pod: String,
    pub session: String,
    pub principal: Option<String>,
    pub key_fingerprint: Option<String>,
    pub nodes: Vec<String>,
    #[serde(with = "crate::rfc3339_utc")]
    pub first_grant_at: OffsetDateTime,
    #[serde(with = "crate::rfc3339_utc")]
    pub expires_at: OffsetDateTime,
    pub state: GrantState,
    pub approver: String,
    pub issuer: String,
    pub serials: Vec<u64>,
    pub metadata: serde_json::Value,
    #[serde(with = "crate::rfc3339_utc")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::rfc3339_utc")]
    pub updated_at: OffsetDateTime,
}

/// Append-only lifecycle event for a grant (`grant_event` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantEvent {
    pub id: i64,
    pub grant_id: String,
    pub event_type: String,
    pub actor: String,
    pub details: serde_json::Value,
    #[serde(with = "crate::rfc3339_utc")]
    pub created_at: OffsetDateTime,
}

/// New grant event input before database ID assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrantEvent {
    pub grant_id: String,
    pub event_type: String,
    pub actor: String,
    pub details: serde_json::Value,
    pub created_at: OffsetDateTime,
}

/// Revocation tombstone stored in the `revocation` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub id: i64,
    pub tombstone_id: Option<String>,
    pub serial: Option<u64>,
    pub grant_id: String,
    pub pod: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(with = "crate::rfc3339_utc")]
    pub created_at: OffsetDateTime,
    /// SSH principal of `pod` for a tombstone with no serial. The broker fills it from its own
    /// record of the pod, never from a request. It is not stored. Nodes use it to end sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// New revocation tombstone before database ID assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewRevocation {
    pub tombstone_id: Option<String>,
    pub serial: Option<u64>,
    pub grant_id: String,
    pub pod: String,
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(with = "crate::rfc3339_utc")]
    pub created_at: OffsetDateTime,
}

/// Latest signed node attestation persisted in the `node_attest` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttestationRecord {
    pub node: String,
    pub token: String,
    pub ca_fingerprint: String,
    #[serde(with = "crate::rfc3339_utc")]
    pub attested_at: OffsetDateTime,
    #[serde(with = "crate::rfc3339_utc")]
    pub expires_at: OffsetDateTime,
    pub sshd_config_ok: bool,
    pub revoked_keys_readable: bool,
    pub loopback_test_ok: bool,
    #[serde(with = "crate::rfc3339_utc")]
    pub updated_at: OffsetDateTime,
}

/// Append-only audit entry stored in the `audit` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub kind: String,
    pub action: String,
    pub pod: Option<String>,
    pub session: Option<String>,
    pub issuer: Option<String>,
    pub approver: Option<String>,
    pub result: String,
    pub details: serde_json::Value,
    #[serde(with = "crate::rfc3339_utc")]
    pub created_at: OffsetDateTime,
}

/// New audit entry before database ID assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAuditRecord {
    pub kind: String,
    pub action: String,
    pub pod: Option<String>,
    pub session: Option<String>,
    pub issuer: Option<String>,
    pub approver: Option<String>,
    pub result: String,
    pub details: serde_json::Value,
    pub created_at: OffsetDateTime,
}

/// How [`GrantChange::grant`] reaches the `grant` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantWrite {
    /// Insert a new grant row.
    Insert,
    /// Update an existing grant row (extend, amend, or state change).
    Update,
    /// Append-only re-sign / delegated-sign update: merges `serials`, `metadata`
    /// (`child_pods`, `child_serials`, `approval_tokens`, monotonic `cert_expires_at`),
    /// and `updated_at` without overwriting `nodes`, `expires_at`, `principal`,
    /// `key_fingerprint`, or `state` (F-10).
    AppendResign,
}

/// One grant write with its lifecycle event and audit entry.
///
/// A driver may apply the three parts in one transaction (one round trip on PostgreSQL).
/// [`Store::write_grant_change`] applies them all or none for drivers that support it.
#[derive(Debug, Clone)]
pub struct GrantChange {
    pub write: GrantWrite,
    pub grant: GrantRecord,
    pub event: Option<NewGrantEvent>,
    pub audit: Option<NewAuditRecord>,
}

/// Applies a [`GrantChange`] as separate store calls (one round trip each).
///
/// Used as the default for drivers without a native single-transaction path.
pub async fn write_grant_change_stepwise<S: Store + ?Sized>(
    store: &S,
    change: &GrantChange,
) -> Result<(), BrokerError> {
    match change.write {
        GrantWrite::Insert => store.insert_grant(&change.grant).await?,
        GrantWrite::Update | GrantWrite::AppendResign => store.update_grant(&change.grant).await?,
    }
    if let Some(ref event) = change.event {
        store.append_grant_event(event).await?;
    }
    if let Some(ref audit) = change.audit {
        store.append_audit(audit).await?;
    }
    Ok(())
}

/// Marks grants revoked and records a tombstone as separate store calls.
pub async fn apply_revocation_stepwise<S: Store + ?Sized>(
    store: &S,
    pod: &str,
    session: Option<&str>,
    revocation: &NewRevocation,
) -> Result<RevocationRecord, BrokerError> {
    apply_revocation_for_grants_stepwise(store, pod, session, None, revocation).await
}

/// Marks selected grants (or all grants for `pod`/`session`) revoked and records a tombstone
/// as separate store calls.
pub async fn apply_revocation_for_grants_stepwise<S: Store + ?Sized>(
    store: &S,
    pod: &str,
    session: Option<&str>,
    grant_ids: Option<&[String]>,
    revocation: &NewRevocation,
) -> Result<RevocationRecord, BrokerError> {
    let revoked = match grant_ids {
        Some(ids) if !ids.is_empty() => {
            store
                .mark_grants_revoked_by_ids(ids, revocation.created_at)
                .await?
        }
        _ => {
            store
                .mark_grants_revoked(pod, session, revocation.created_at)
                .await?
        }
    };
    let primary = store.record_revocation(revocation).await?;
    for extra in extra_serial_tombstones(&revoked, revocation) {
        store.record_revocation(&extra).await?;
    }
    for child in child_pod_tombstones(
        &revoked,
        revocation.created_at,
        Some(&revocation.nodes),
        &revocation.reason,
    ) {
        store.record_revocation(&child).await?;
    }
    Ok(primary)
}

/// Extracts unique, non-empty child pod UIDs from `metadata["child_pods"]`.
#[must_use]
pub fn extract_child_pod_uids(metadata: &serde_json::Value) -> Vec<String> {
    let Some(arr) = metadata
        .get("child_pods")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let pod = item
            .as_str()
            .or_else(|| item.get("pod").and_then(serde_json::Value::as_str))
            .filter(|s| !s.is_empty());
        if let Some(pod) = pod {
            if !out.iter().any(|existing: &String| existing == pod) {
                out.push(pod.to_owned());
            }
        }
    }
    out
}

/// Builds `grant:<id>:child-pod:<child_pod>` tombstones for every child pod recorded on
/// revoked SSH grants.
#[must_use]
pub fn child_pod_tombstones(
    revoked: &[GrantRecord],
    at: OffsetDateTime,
    nodes_override: Option<&[String]>,
    reason: &str,
) -> Vec<NewRevocation> {
    revoked
        .iter()
        .filter(|grant| grant.kind == GrantKind::Ssh)
        .flat_map(|grant| {
            let nodes = match nodes_override {
                Some(override_nodes) if !override_nodes.is_empty() => override_nodes.to_vec(),
                _ => grant.nodes.clone(),
            };
            extract_child_pod_uids(&grant.metadata)
                .into_iter()
                .map(move |child_pod| NewRevocation {
                    tombstone_id: Some(format!("grant:{}:child-pod:{child_pod}", grant.id)),
                    serial: None,
                    grant_id: grant.id.clone(),
                    pod: child_pod,
                    nodes: nodes.clone(),
                    reason: reason.to_owned(),
                    created_at: at,
                })
        })
        .collect()
}

/// Builds tombstones for every serial of the revoked grants except `revocation.serial`.
///
/// A re-sign can add a serial to a grant after the caller listed its serials. The revoke must
/// cover the serials stored on the row it revokes. Each extra tombstone has the stable ID
/// `grant:<grant id>:<serial>`, so a repeated flush stays idempotent.
#[must_use]
pub fn extra_serial_tombstones(
    revoked: &[GrantRecord],
    revocation: &NewRevocation,
) -> Vec<NewRevocation> {
    revoked
        .iter()
        .flat_map(|grant| {
            grant
                .serials
                .iter()
                .filter(|serial| Some(**serial) != revocation.serial)
                .map(|serial| NewRevocation {
                    tombstone_id: Some(format!("grant:{}:{serial}", grant.id)),
                    serial: Some(*serial),
                    grant_id: grant.id.clone(),
                    pod: grant.pod.clone(),
                    nodes: revocation.nodes.clone(),
                    reason: revocation.reason.clone(),
                    created_at: revocation.created_at,
                })
        })
        .collect()
}

/// Reads attestations for `nodes` as one store call per node.
pub async fn get_node_attestations_stepwise<S: Store + ?Sized>(
    store: &S,
    nodes: &[String],
) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        if let Some(rec) = store.get_node_attestation(node).await? {
            out.push(rec);
        }
    }
    Ok(out)
}

/// Asynchronous persistence contract for the Keywarden broker.
///
/// Implementations must execute nonce spend and cancel checks inside a single
/// atomic transaction (see `docs/approval-token.md`, Section 6).
#[async_trait]
pub trait Store: Send + Sync + std::fmt::Debug {
    /// Checks store connectivity for readiness probes.
    async fn ping(&self) -> Result<(), BrokerError>;

    /// Atomically spends `jti` into `approval_spent` and checks `approval_cancel`.
    ///
    /// Commits only when `jti` was not previously spent and is not cancelled.
    async fn spend_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError>;

    /// Atomically spends a T3 SSH approval unless an equal or later Deny is recorded.
    async fn spend_t3_ssh_nonce(
        &self,
        _scope: &str,
        _decided_at: OffsetDateTime,
        _expires_at: OffsetDateTime,
        _jti: &str,
        _grant_id: &str,
        _at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        Err(BrokerError::Store(
            "T3 SSH decision persistence is unavailable".into(),
        ))
    }

    /// Records a denial and blocks redemption of earlier approvals for the same scope.
    async fn deny_t3_ssh(
        &self,
        _scope: &str,
        _decided_at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        Err(BrokerError::Store(
            "T3 SSH decision persistence is unavailable".into(),
        ))
    }

    /// Atomically spends `jti` into `shadow_approval_spent` and checks `approval_cancel`.
    ///
    /// Never writes to `approval_spent`, so Phase A shadow runs cannot spend real nonces.
    async fn spend_shadow_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError>;

    /// Inserts a pre-spend cancellation into `approval_cancel`.
    ///
    /// Cancelling after a spend does not revoke an existing grant.
    async fn cancel_nonce(
        &self,
        jti: &str,
        reason: &str,
        at: OffsetDateTime,
    ) -> Result<(), BrokerError>;

    /// Inserts a new grant record.
    async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError>;

    /// Updates an existing grant record.
    async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError>;

    /// Fetches the latest active grant for `(pod, session, kind)`.
    async fn get_active_grant(
        &self,
        pod: &str,
        session: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Option<GrantRecord>, BrokerError>;

    /// Fetches one grant record by ID regardless of state.
    async fn get_grant(&self, _grant_id: &str) -> Result<Option<GrantRecord>, BrokerError> {
        Ok(None)
    }

    /// Lists all active grants for a pod at `now`.
    async fn list_active_grants_for_pod(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError>;

    /// Lists all active, non-expired grants across all pods at `now`.
    async fn list_active_grants(
        &self,
        _now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Lists active, non-expired `db-read` grants that authorize `(pod, tenant)` either as the
    /// owning pod or via `metadata.child_pods`.
    async fn list_active_db_read_grants_for_target(
        &self,
        pod: &str,
        tenant: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        let grants = self.list_active_grants(now).await?;
        Ok(grants
            .into_iter()
            .filter(|rec| {
                rec.kind == GrantKind::DbRead
                    && rec.state == GrantState::Active
                    && rec.expires_at > now
                    && rec.nodes.iter().any(|t| t == tenant)
                    && (rec.pod == pod
                        || extract_child_pod_uids(&rec.metadata)
                            .iter()
                            .any(|cp| cp == pod))
            })
            .collect())
    }

    /// Lists all active, non-expired grants of `kind` that carry `grant_scope` metadata.
    async fn list_active_scoped_grants(
        &self,
        _kind: GrantKind,
        _now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Lists the active grants of `kind` that name pod labels (`label_key` in their metadata),
    /// so that the label sweep can set them again. The default returns no rows, so a driver that
    /// does not override it never repairs a label.
    async fn list_active_label_grants(
        &self,
        _kind: GrantKind,
        _now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Lists grants that carry a pod access label and are no longer active, for the label sweep.
    ///
    /// A grant is listed when it ended at or after `since` and its `id` sorts after `after_id`:
    /// either its state is not active and `updated_at >= since`, or it is still marked active
    /// but `expires_at` is in `[since ..= now]`. Only grants of kind `metrics-scrape` or with a
    /// `label_key` in their metadata are listed. The result is ordered by `id` and holds at most
    /// `limit` rows. The read takes no row lock. The default returns no rows, so a driver that
    /// does not override it never triggers a removal.
    async fn list_ended_label_grants(
        &self,
        _now: OffsetDateTime,
        _since: OffsetDateTime,
        _after_id: &str,
        _limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Lists revoked (non-active) `db-read` grants whose `expires_at` is at or after
    /// `min_expires_at`, for the stale role sweep.
    ///
    /// Naturally expired grants are handled safely by `db_gate.sweep(None)` via
    /// `drop_role_if_expired`, so the broker sweep only needs to retry cleanup for revoked grants
    /// whose expiry has not yet elapsed (plus a short grace window). The result is ordered by `id`
    /// after `after_id` and holds at most `limit` rows. The read takes no row lock. The default
    /// returns no rows, so a driver that does not override it never triggers a role drop from the
    /// sweep.
    async fn list_ended_db_read_grants(
        &self,
        _min_expires_at: OffsetDateTime,
        _after_id: &str,
        _limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Counts active grants grouped by `GrantKind` at `now`.
    async fn count_active_grants_by_kind(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<(GrantKind, u64)>, BrokerError>;

    /// Marks active grants for a pod (and optional session) as revoked.
    async fn mark_grants_revoked(
        &self,
        pod: &str,
        session: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError>;

    /// Marks specific active grants by ID as revoked without touching unrelated grants.
    async fn mark_grants_revoked_by_ids(
        &self,
        _grant_ids: &[String],
        _at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        Ok(Vec::new())
    }

    /// Appends a lifecycle event to `grant_event`.
    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError>;

    /// Lists lifecycle events for a grant ordered by monotonic `id`.
    async fn list_grant_events(&self, grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError>;

    /// Records a revocation tombstone and returns its monotonic `id`.
    ///
    /// When `tombstone_id` is set and already exists, returns the existing row
    /// so spool flushes are idempotent.
    async fn record_revocation(
        &self,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError>;

    /// Lists revocations with `id > last_id`, ordered by ascending `id`.
    async fn list_revocations_after(
        &self,
        last_id: i64,
    ) -> Result<Vec<RevocationRecord>, BrokerError>;

    /// Lists at most `limit` revocations with `id > last_id`, ordered by ascending `id`.
    async fn list_revocations_after_limited(
        &self,
        last_id: i64,
        limit: usize,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        let mut records = self.list_revocations_after(last_id).await?;
        records.truncate(limit);
        Ok(records)
    }

    /// Deletes expired revocation tombstones created strictly before `cutoff`.
    ///
    /// Returns the number of rows deleted.
    async fn prune_revocations_before(&self, _cutoff: OffsetDateTime) -> Result<u64, BrokerError> {
        Ok(0)
    }

    /// Upserts the latest signed attestation for a node.
    async fn upsert_node_attestation(
        &self,
        attestation: &NodeAttestationRecord,
    ) -> Result<(), BrokerError>;

    /// Fetches the latest attestation for one node.
    async fn get_node_attestation(
        &self,
        node: &str,
    ) -> Result<Option<NodeAttestationRecord>, BrokerError>;

    /// Fetches the latest attestations for several nodes in one call.
    ///
    /// Returns the records that exist, in no particular order. A node with no record is
    /// absent from the result. Any store error fails the whole call.
    async fn get_node_attestations(
        &self,
        nodes: &[String],
    ) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        get_node_attestations_stepwise(self, nodes).await
    }

    /// Writes a grant row, its lifecycle event and its audit entry.
    ///
    /// Drivers should override this to apply all parts in one transaction. The default
    /// applies them one by one.
    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        write_grant_change_stepwise(self, change).await
    }

    /// Revokes one active grant by ID and pod and tombstones every serial stored on its row.
    ///
    /// The serial list is read under the row lock, so a racing re-sign serial is covered.
    /// The write never replaces the stored serial list. Each tombstone has the stable ID
    /// `grant:<grant id>:<serial>` and carries the nodes of the row. Returns the revoked row,
    /// or `None` when the grant is missing or no longer active. A driver must apply the state
    /// change, the tombstones and the optional event and audit rows in one transaction. The
    /// event and audit rows are written only when this call revokes the grant.
    async fn revoke_grant(
        &self,
        grant_id: &str,
        pod: &str,
        at: OffsetDateTime,
        reason: &str,
        event: Option<&NewGrantEvent>,
        audit: Option<&NewAuditRecord>,
    ) -> Result<Option<GrantRecord>, BrokerError>;

    /// Marks active grants revoked and records a revocation tombstone.
    ///
    /// Drivers should override this to apply both parts in one transaction. Idempotent per
    /// `revocation.tombstone_id`, like [`Store::record_revocation`].
    async fn apply_revocation(
        &self,
        pod: &str,
        session: Option<&str>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        apply_revocation_stepwise(self, pod, session, revocation).await
    }

    /// Marks either specific `grant_ids` (when `Some` and non-empty) or all active grants
    /// for `(pod, session)` revoked and records a revocation tombstone in one transaction.
    async fn apply_revocation_for_grants(
        &self,
        pod: &str,
        session: Option<&str>,
        grant_ids: Option<&[String]>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        match grant_ids {
            Some(ids) if !ids.is_empty() => {
                apply_revocation_for_grants_stepwise(self, pod, session, Some(ids), revocation)
                    .await
            }
            _ => self.apply_revocation(pod, session, revocation).await,
        }
    }

    /// Lists all stored node attestations.
    async fn list_node_attestations(&self) -> Result<Vec<NodeAttestationRecord>, BrokerError>;

    /// Appends an entry to the `audit` table.
    async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError>;

    /// Lists audit entries ordered by ascending `id`.
    async fn list_audits(&self) -> Result<Vec<AuditRecord>, BrokerError>;
}

/// Retries a store operation on retryable `BrokerError::StoreUnavailable` errors.
pub async fn retry_on_unavailable<T, F, Fut>(
    max_attempts: usize,
    base_delay: std::time::Duration,
    mut op: F,
) -> Result<T, BrokerError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, BrokerError>>,
{
    let attempts = max_attempts.max(1);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) if err.is_retryable() && attempt < attempts => {
                let shift = u32::try_from(attempt.saturating_sub(1)).unwrap_or(5).min(5);
                let delay = base_delay.saturating_mul(1u32 << shift);
                tokio::time::sleep(delay).await;
            }
            Err(err) => return Err(err),
        }
    }
}
