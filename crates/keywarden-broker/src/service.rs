//! Core Keywarden broker service handling agent RPCs, node RPCs and spool flushes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use ed25519_dalek::VerifyingKey;
use keywarden_aws_gate::{AwsSecretValue, GetCredentialsRequest};
use keywarden_gws_gate::{AccessToken, GwsAccessLevel, MintTokenRequest};
use keywarden_secrets_gate::{PodToken, SecretAction, SecretRelayRequest, SecretValue};
use keywarden_signer::{
    parse_ed25519_public_key, verify_attestation, NodeKeyRing, SignPeerResponseRequest,
    SignRequest, SignResponse, SignedPeerResponse, StaticTargets,
    DEFAULT_ATTESTATION_MAX_AGE_SECONDS, DEFAULT_ATTESTATION_SKEW_SECONDS,
};
use keywarden_token::t3_ssh::{
    approval_request_scope, verify_evidence, SignedT3SshEvidence, T3SshDecision,
};
use keywarden_token::{
    derive_principal, verify_token, GrantScope, GwsScope, SpendOutcome, TokenClaims, TokenError,
    TokenKind, TrustedKeyRing, VerifyOptions, AGENT_PRINCIPAL_PREFIX, DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_GRANT_MINUTES, DEFAULT_MAX_WINDOW_MINUTES,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime, UtcOffset};
use tokio::sync::broadcast;

use crate::aws_gate_client::AwsGateTransport;
use crate::db_gate_client::DbGateTransport;
use crate::error::BrokerError;
use crate::gws_gate_client::GwsGateTransport;
use crate::identity::{
    verify_secondary_sa_token, PeerIdentity, ServiceAccountVerifier, ThreadLineage,
    ThreadLineageResolver,
};
use crate::metrics::BrokerMetrics;
use crate::pod_labeler::{validate_label_key, validate_label_value, NoopPodLabeler, PodLabeler};
use crate::secrets_gate_client::SecretsGateTransport;
use crate::signer_client::SignerClient;
use crate::spool::{RevokeSpool, SpooledRevocation};
use crate::store::{
    GrantChange, GrantKind, GrantRecord, GrantState, GrantWrite, NewAuditRecord, NewGrantEvent,
    NewRevocation, NodeAttestationRecord, RevocationRecord, Store,
};

/// Maximum number of distinct child pods tracked on a single scoped grant.
const MAX_CHILD_PODS_PER_GRANT: usize = 256;

/// How far back the stale label sweep looks for ended grants.
const LABEL_SWEEP_LOOKBACK: Duration = Duration::hours(6);
/// Most ended grants the stale label sweep reads in one run.
const LABEL_SWEEP_BATCH: usize = 50;
/// Failed runs after which the sweep goes past a grant, so that it does not hold up the others.
/// The next round over the ended grants tries it again.
const LABEL_SWEEP_MAX_ATTEMPTS: u32 = 5;
/// Size at which the sweep forgets its per-grant memory.
const LABEL_SWEEP_MEMORY_LIMIT: usize = 10_000;
/// Grace window past `expires_at` during which revoked `db-read` grants are still retried by
/// the broker sweep. Naturally expired roles are dropped safely by `db-gate`'s own sweep.
const DB_SWEEP_EXPIRED_GRACE: Duration = Duration::minutes(5);
/// Maximum number of ended db-read grants fetched per sweep page.
const DB_SWEEP_BATCH: usize = 50;
/// Maximum number of ended db-read grant pages scanned in one sweep tick.
const DB_SWEEP_MAX_PAGES: usize = 20;
/// Maximum wall-clock budget for inline db-gate role cleanup during `owner_revoke`.
const DB_REVOKE_CLEANUP_BUDGET: StdDuration = StdDuration::from_millis(500);

/// In-memory progress of the stale label sweep. It is only an optimisation: losing it repeats
/// idempotent removals.
#[derive(Debug, Default)]
struct LabelSweepState {
    /// Last grant ID read. Empty means start from the beginning.
    cursor: String,
    /// Grants whose labels the sweep has dealt with.
    done: BTreeSet<String>,
    /// Failed removal attempts per grant.
    attempts: BTreeMap<String, u32>,
    /// Label targets `(pod_uid, namespace, pod_name, label_key)` whose post-removal race check
    /// or label restore failed, so the next run restores the label if an active grant needs it.
    pending_restore: BTreeSet<(String, String, String, String)>,
}

/// The network labels of one SSH grant on one pod.
#[derive(Debug, Clone)]
struct SshLabelWrite {
    pod_uid: String,
    namespace: String,
    pod_name: String,
    keys: BTreeSet<String>,
}

impl SshLabelWrite {
    /// Writes the pod and its label keys into the metadata of the pod's own grant. The clean-up
    /// reads them from there.
    fn record_owner(&self, metadata: &mut serde_json::Value) {
        metadata["label_key"] = json!(self.keys);
        metadata["namespace"] = json!(self.namespace);
        metadata["pod_name"] = json!(self.pod_name);
    }
}

/// Default duration in minutes for an auto-approved `metrics-scrape` grant.
pub const DEFAULT_METRICS_DEFAULT_MINUTES: u32 = 15;
/// Default maximum duration in minutes for a `metrics-scrape` grant.
pub const DEFAULT_METRICS_MAX_MINUTES: u32 = 60;
/// Default maximum concurrent `metrics-scrape` targets per pod UID.
pub const DEFAULT_METRICS_MAX_TARGETS: usize = 4;
/// Default maximum `metrics-scrape` grants per hour per pod UID.
pub const DEFAULT_METRICS_PER_HOUR: usize = 20;
/// Longest time that `request_ssh` spends on the network labels of a grant. The caller waits with
/// a spent approval, so the certificate must reach it in time. The label sweep does the rest.
const SSH_LABEL_BUDGET: StdDuration = StdDuration::from_secs(10);
/// Longest time for the check that follows the label write. Both limits together stay well below
/// the 30 seconds that a client waits.
const SSH_LABEL_CHECK_BUDGET: StdDuration = StdDuration::from_secs(5);
/// Pause before the one retry of a failed label write inside [`SSH_LABEL_BUDGET`].
const SSH_LABEL_RETRY_PAUSE: StdDuration = StdDuration::from_millis(500);
/// Default Kubernetes label prefix for per-grant access labels.
pub const DEFAULT_ACCESS_LABEL_PREFIX: &str = "keywarden.io/access";
/// Default time in seconds that a ready node attestation stays in the broker cache.
///
/// The effective value never exceeds `attestation_max_age_seconds`. Zero disables the cache.
pub const DEFAULT_ATTESTATION_CACHE_SECONDS: i64 = 15;
/// Maximum allowed character length for a `metrics-scrape` reason.
const MAX_METRICS_REASON_CHARS: usize = 256;
/// Maximum allowed character length for a `revoke` reason.
pub const MAX_REVOKE_REASON_CHARS: usize = 256;
/// Maximum allowed UTF-8 byte length for a `revoke` reason.
pub const MAX_REVOKE_REASON_BYTES: usize = 512;
/// Maximum allowed character length for a `revoke` session filter.
pub const MAX_REVOKE_SESSION_CHARS: usize = 128;
/// Maximum allowed character length for a `revoke` grant ID filter.
pub const MAX_REVOKE_GRANT_ID_CHARS: usize = 128;
/// Maximum number of node names accepted in a `revoke` request.
pub const MAX_REVOKE_NODES: usize = 64;
/// Maximum allowed character length for each node name in a `revoke` request.
pub const MAX_REVOKE_NODE_NAME_CHARS: usize = 128;
/// Maximum allowed character length for `owner_revoke` actor/pod/thread fields.
pub const MAX_OWNER_FIELD_CHARS: usize = 128;
/// Default maximum `revoke` calls per minute per pod UID.
pub const DEFAULT_REVOKE_PER_MINUTE: usize = 30;
/// Default retention window in hours for expired revocation tombstones.
pub const DEFAULT_REVOCATION_RETENTION_HOURS: i64 = 24;
/// Default timeout in milliseconds for pod lineage lookups during `revoke`.
pub const DEFAULT_LINEAGE_LOOKUP_TIMEOUT_MS: u64 = 1_000;
/// Default row limit for one paged node revocation feed response.
pub const DEFAULT_REVOCATION_PAGE_ROWS: usize = 256;
/// Upper bound on rows returned in one paged node revocation feed response.
pub const MAX_REVOCATION_PAGE_ROWS: usize = 512;
/// Default serialized byte budget for one paged node revocation feed response
/// (kept well below the node daemon's 1 MiB response frame cap).
pub const DEFAULT_REVOCATION_PAGE_BYTES: usize = 256 * 1024;
/// Upper bound on serialized bytes returned in one paged node revocation feed response.
pub const MAX_REVOCATION_PAGE_BYTES: usize = 512 * 1024;
/// Minimum allowed byte budget when a caller requests a smaller page.
const MIN_REVOCATION_PAGE_BYTES: usize = 512;
/// Reserved bytes for the JSON response envelope around the `revocations` array.
const REVOCATION_FEED_ENVELOPE_OVERHEAD: usize = 256;

/// Total budget for the inline store work (grant lookup plus flush) in `revoke`.
const REVOKE_STORE_BUDGET: StdDuration = StdDuration::from_millis(500);
/// Share of the budget for the grant ownership lookup.
const REVOKE_LOOKUP_TIMEOUT: StdDuration = StdDuration::from_millis(250);
/// Total shared wall-clock budget for best-effort store audit writes in `owner_revoke`,
/// preventing large grant batches from exceeding the CLI socket timeout during a hanging store.
const OWNER_REVOKE_AUDIT_BUDGET: StdDuration = StdDuration::from_millis(500);
/// Total shared wall-clock budget for best-effort signer revoke notifications (B4).
const SIGNER_REVOKE_BUDGET: StdDuration = StdDuration::from_millis(500);

/// Grant issued by this broker, remembered per pod so `revoke` never trusts
/// caller-supplied serials or grant identifiers.
#[derive(Debug, Clone)]
struct LocalGrant {
    grant_id: String,
    kind: GrantKind,
    owner_pod: String,
    session: String,
    owner_thread_id: Option<String>,
    origin_jti: Option<String>,
    serials: Vec<u64>,
    child_pods: Vec<String>,
    expires_at: OffsetDateTime,
}

/// Delegated certificate serial issued to a child or cross-thread pod under a parent grant.
#[derive(Debug, Clone)]
struct DelegatedSerial {
    grant_id: String,
    session: String,
    serial: u64,
    expires_at: OffsetDateTime,
}

/// Resolved revocation scope for an agent-socket `revoke` caller.
struct CallerRevokeScope {
    owned: Vec<LocalGrant>,
    delegated: Vec<DelegatedSerial>,
    caller_grant_sessions: BTreeSet<(String, String)>,
    caller_thread_id: Option<String>,
    store_error: Option<BrokerError>,
    lineage_error: Option<String>,
    lineage_ambiguous_grants: BTreeSet<String>,
    has_unverified_scoped_grants: bool,
}

/// A ready node attestation held in the short-lived broker cache.
#[derive(Debug, Clone)]
struct CachedAttestation {
    record: NodeAttestationRecord,
    fetched_at: OffsetDateTime,
}

/// Returns `true` when an attestation passes the readiness checks at `now`.
fn attestation_ready(rec: &NodeAttestationRecord, now: OffsetDateTime) -> bool {
    rec.expires_at >= now && rec.sshd_config_ok && rec.revoked_keys_readable && rec.loopback_test_ok
}

/// Puts `rec` in the cache unless the cache already holds a record with a newer `attested_at`.
///
/// A slow reader may fetch an old record, then a newer one is cached after
/// `submit_attestation` invalidated. The older record must not overwrite the newer one.
/// Returns the record the caller must use: the newer cached one, or `rec`.
fn cache_fill(
    cache: &mut BTreeMap<String, CachedAttestation>,
    node: &str,
    rec: NodeAttestationRecord,
    now: OffsetDateTime,
) -> NodeAttestationRecord {
    if let Some(c) = cache.get(node) {
        if c.record.attested_at > rec.attested_at {
            return c.record.clone();
        }
    }
    cache.insert(
        node.to_owned(),
        CachedAttestation {
            record: rec.clone(),
            fetched_at: now,
        },
    );
    rec
}

type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Pod labels that a network policy reads to open SSH to exactly the nodes of a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshLabels {
    node_prefix: String,
    owner: Option<(String, String)>,
}

impl SshLabels {
    /// A grant for node `n` sets the label `<node_prefix>-n=granted`. `owner` is an optional label
    /// (key and value) that marks every pod with such a grant.
    pub fn new(
        node_prefix: impl Into<String>,
        owner: Option<(String, String)>,
    ) -> Result<Self, BrokerError> {
        let labels = Self {
            node_prefix: node_prefix.into(),
            owner,
        };
        labels.node_key("node")?;
        if let Some((key, value)) = &labels.owner {
            validate_label_key(key)?;
            validate_label_value(value)?;
        }
        Ok(labels)
    }

    fn node_key(&self, node: &str) -> Result<String, BrokerError> {
        let key = format!("{}-{node}", self.node_prefix);
        validate_label_key(&key)?;
        if self.owner.as_ref().is_some_and(|(owner, _)| *owner == key) {
            return Err(BrokerError::TargetPolicy(format!(
                "the label of node '{node}' is the owner label"
            )));
        }
        Ok(key)
    }
}

/// Static configuration for [`BrokerService`].
#[derive(Clone)]
pub struct BrokerConfig {
    pub deployment_id: String,
    pub issuer_keys: TrustedKeyRing,
    pub node_keys: NodeKeyRing,
    pub max_grant_minutes: u32,
    /// Optional maximum duration in minutes for `db-read` grants (`None` means unbounded).
    pub max_db_read_minutes: Option<u32>,
    pub max_window_minutes: u32,
    pub token_clock_skew_seconds: i64,
    pub attestation_max_age_seconds: i64,
    pub attestation_clock_skew_seconds: i64,
    /// Seconds a ready node attestation stays cached. Clamped to `attestation_max_age_seconds`.
    /// Zero disables the cache. Only ready, unexpired records are cached.
    pub attestation_cache_seconds: i64,
    pub sa_verifier: Option<Arc<dyn ServiceAccountVerifier>>,
    /// This broker pod's own Kubernetes UID (`POD_UID`), used exclusively to allow the
    /// in-process self-canary `status` probe without a secondary SA token.
    pub self_pod_uid: Option<String>,
    /// Optional verifier resolving trusted pod thread lineage annotations.
    pub lineage_resolver: Option<Arc<dyn ThreadLineageResolver>>,
    /// Pinned agent-resource key for the private T3 SSH denial listener.
    pub t3_ssh_evidence_key: Option<VerifyingKey>,
    /// Private producer client for the current T3 owner decision.
    pub t3_ssh_check: Option<crate::T3SshCheckClient>,
    /// Declared targets without a node daemon. Empty by default: every target needs attestation.
    pub static_targets: StaticTargets,
    /// Allowed `metrics-scrape` targets mapped to their permitted TCP ports.
    pub metrics_targets: BTreeMap<String, Vec<u16>>,
    /// Default grant duration in minutes for `metrics-scrape`.
    pub metrics_default_minutes: u32,
    /// Maximum grant duration in minutes for `metrics-scrape`.
    pub metrics_max_minutes: u32,
    /// Maximum concurrent active `metrics-scrape` targets per pod UID.
    pub metrics_max_targets: usize,
    /// Maximum `metrics-scrape` grants per hour per pod UID.
    pub metrics_per_hour: usize,
    /// Maximum `revoke` calls per minute per pod UID.
    pub revoke_per_minute: usize,
    /// Retention window in hours before expired revocation tombstones are pruned.
    pub revocation_retention_hours: i64,
    /// Timeout in milliseconds for pod lineage resolution during `revoke`.
    pub lineage_lookup_timeout_ms: u64,
    /// Prefix used to construct per-grant Kubernetes pod access labels.
    pub access_label_prefix: String,
    /// Pod labeler hook that applies and removes per-grant access labels.
    pub pod_labeler: Arc<dyn PodLabeler>,
    /// Labels that open the network for an SSH grant. `None` (the default) sets no label.
    pub ssh_labels: Option<SshLabels>,
    /// Optional client for the isolated `keywarden-db-gate` role.
    pub db_gate: Option<Arc<dyn DbGateTransport>>,
    /// Optional client for the isolated `keywarden-secrets-gate` role.
    pub secrets_gate: Option<Arc<dyn SecretsGateTransport>>,
    /// Optional client for the isolated `keywarden-gws-gate` role.
    pub gws_gate: Option<Arc<dyn GwsGateTransport>>,
    /// Optional client for the isolated `keywarden-aws-gate` role.
    pub aws_gate: Option<Arc<dyn AwsGateTransport>>,
}

impl fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerConfig")
            .field("deployment_id", &self.deployment_id)
            .field("max_grant_minutes", &self.max_grant_minutes)
            .field("max_db_read_minutes", &self.max_db_read_minutes)
            .field("max_window_minutes", &self.max_window_minutes)
            .field("has_sa_verifier", &self.sa_verifier.is_some())
            .field("has_self_pod_uid", &self.self_pod_uid.is_some())
            .field("has_lineage_resolver", &self.lineage_resolver.is_some())
            .field("has_db_gate", &self.db_gate.is_some())
            .field("has_secrets_gate", &self.secrets_gate.is_some())
            .field("has_gws_gate", &self.gws_gate.is_some())
            .field("has_aws_gate", &self.aws_gate.is_some())
            .field("metrics_targets", &self.metrics_targets)
            .field("metrics_default_minutes", &self.metrics_default_minutes)
            .field("metrics_max_minutes", &self.metrics_max_minutes)
            .field("metrics_max_targets", &self.metrics_max_targets)
            .field("metrics_per_hour", &self.metrics_per_hour)
            .field("revoke_per_minute", &self.revoke_per_minute)
            .field(
                "revocation_retention_hours",
                &self.revocation_retention_hours,
            )
            .field("access_label_prefix", &self.access_label_prefix)
            .field("ssh_labels", &self.ssh_labels)
            .finish()
    }
}

impl BrokerConfig {
    /// Creates a broker configuration with specification defaults.
    #[must_use]
    pub fn new(
        deployment_id: impl Into<String>,
        issuer_keys: TrustedKeyRing,
        node_keys: NodeKeyRing,
    ) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            issuer_keys,
            node_keys,
            max_grant_minutes: DEFAULT_MAX_GRANT_MINUTES,
            max_db_read_minutes: None,
            max_window_minutes: DEFAULT_MAX_WINDOW_MINUTES,
            token_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            attestation_max_age_seconds: DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
            attestation_clock_skew_seconds: DEFAULT_ATTESTATION_SKEW_SECONDS,
            attestation_cache_seconds: DEFAULT_ATTESTATION_CACHE_SECONDS,
            sa_verifier: None,
            self_pod_uid: None,
            lineage_resolver: None,
            t3_ssh_evidence_key: None,
            t3_ssh_check: None,
            static_targets: StaticTargets::default(),
            metrics_targets: BTreeMap::new(),
            metrics_default_minutes: DEFAULT_METRICS_DEFAULT_MINUTES,
            metrics_max_minutes: DEFAULT_METRICS_MAX_MINUTES,
            metrics_max_targets: DEFAULT_METRICS_MAX_TARGETS,
            metrics_per_hour: DEFAULT_METRICS_PER_HOUR,
            revoke_per_minute: DEFAULT_REVOKE_PER_MINUTE,
            revocation_retention_hours: DEFAULT_REVOCATION_RETENTION_HOURS,
            lineage_lookup_timeout_ms: DEFAULT_LINEAGE_LOOKUP_TIMEOUT_MS,
            access_label_prefix: DEFAULT_ACCESS_LABEL_PREFIX.to_owned(),
            pod_labeler: Arc::new(NoopPodLabeler),
            ssh_labels: None,
            db_gate: None,
            secrets_gate: None,
            gws_gate: None,
            aws_gate: None,
        }
    }
}

/// Request payload for `request_ssh`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAccessRequest {
    pub session: String,
    pub user: String,
    pub thread: String,
    pub principal: String,
    pub public_key: String,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub minutes: Option<u32>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `request_ssh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAccessResponse {
    pub grant_id: String,
    pub sign: SignResponse,
}

/// Request payload for `revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub serial: Option<u64>,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub tombstone_id: String,
    pub flushed: bool,
    pub spool_depth: usize,
    /// Confirmed grant IDs revoked by this call (owned grants only; empty for
    /// child-only delegated certificate revokes or offline pod-wide fallbacks).
    #[serde(default)]
    pub revoked_grant_ids: Vec<String>,
    /// Set to `true` when lineage resolution failed and could have hidden an additional
    /// same-thread grant while revoking the caller's directly owned grant(s).
    #[serde(default)]
    pub incomplete: bool,
    /// Diagnostic detail explaining why `incomplete` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

/// Request payload for root/owner-authenticated `owner_revoke` on the node socket.
///
/// Allows an authenticated owner or operator to revoke a single grant, all active grants of
/// a pod, or a thread and (when `include_descendants` is set) its descendant thread tree.
///
/// Trust model: the caller's Unix peer UID is verified by the root-only node socket; `actor`
/// is a self-reported operator identifier recorded alongside `auth_source: "root_node_socket_uid"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRevokeRequest {
    pub actor: String,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub pod: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub include_descendants: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response payload for `owner_revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerRevokeResponse {
    pub revoked_grant_ids: Vec<String>,
    pub tombstone_ids: Vec<String>,
    pub flushed: bool,
    pub spool_depth: usize,
    /// Set to `true` when one or more backing-store lookups failed during `owner_revoke`,
    /// meaning additional matching grants may exist in the store and the caller should retry.
    #[serde(default)]
    pub incomplete: bool,
    /// Diagnostic detail explaining why `incomplete` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

/// Paged revocation feed response for the node socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationFeedPage {
    pub revocations: Vec<RevocationRecord>,
    pub has_more: bool,
    pub next_cursor: i64,
    pub incomplete: bool,
    /// Continuation cursor for locally spooled revocations when spooled entries span
    /// multiple pages (for example during a backing-store outage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_spool_cursor: Option<String>,
}

/// Request payload for auto-approved `metrics-scrape` access.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsScrapeRequest {
    pub target: String,
    #[serde(default)]
    pub minutes: Option<u32>,
    pub reason: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `metrics-scrape` access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsScrapeResponse {
    pub grant_id: String,
    pub target: String,
    pub ports: Vec<u16>,
    pub expires_at: String,
    pub label_key: String,
}

/// Request payload for owner-approved `db-read` access.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbReadRequest {
    pub session: String,
    pub tenant: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `db-read` access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbReadResponse {
    pub grant_id: String,
    pub tenant: String,
    pub role: String,
    pub group: String,
    pub expires_at: String,
}

/// Request payload for executing a read-only SQL query under an active `db-read` grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbReadQueryRequest {
    pub tenant: String,
    pub sql: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `query_db_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbReadQueryResponse {
    #[serde(default)]
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
    pub bytes: usize,
}

/// Request payload for owner-approved `cloudwarden-secret` delivery.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudwardenSecretRequest {
    pub session: String,
    pub action: SecretAction,
    pub project: String,
    pub keys: Vec<String>,
    pub pod_token: PodToken,
    #[serde(default)]
    pub values: BTreeMap<String, SecretValue>,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

impl fmt::Debug for CloudwardenSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudwardenSecretRequest")
            .field("session", &self.session)
            .field("action", &self.action)
            .field("project", &self.project)
            .field("keys", &self.keys)
            .field("pod_token", &"[REDACTED]")
            .field("value_count", &self.values.len())
            .field("token", &"[REDACTED]")
            .field("has_sa_token", &self.sa_token.is_some())
            .finish()
    }
}

/// Response payload for owner-approved `cloudwarden-secret` delivery.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudwardenSecretResponse {
    pub action: SecretAction,
    pub project: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, SecretValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written: Vec<String>,
}

impl fmt::Debug for CloudwardenSecretResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        f.debug_struct("CloudwardenSecretResponse")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("secret_keys", &keys)
            .field("secrets", &"[REDACTED]")
            .field("written", &self.written)
            .finish()
    }
}

/// Request payload for owner-approved `gws-token` minting.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GwsTokenRequest {
    pub session: String,
    pub account: String,
    pub access: GwsAccessLevel,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

impl fmt::Debug for GwsTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GwsTokenRequest")
            .field("session", &self.session)
            .field("account", &self.account)
            .field("access", &self.access)
            .field("token", &"[REDACTED]")
            .field("has_sa_token", &self.sa_token.is_some())
            .finish()
    }
}

/// Response payload for owner-approved `gws-token` minting.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GwsTokenResponse {
    pub account: String,
    pub access: GwsAccessLevel,
    pub access_token: AccessToken,
    pub expires_at: String,
    pub scopes: Vec<String>,
}

impl fmt::Debug for GwsTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GwsTokenResponse")
            .field("account", &self.account)
            .field("access", &self.access)
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Request payload for owner-approved read-only `aws-sso-read` credential minting.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsSsoReadRequest {
    pub session: String,
    pub account_id: String,
    pub role_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub sa_token: Option<String>,
}

impl fmt::Debug for AwsSsoReadRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSsoReadRequest")
            .field("session", &self.session)
            .field("account_id", &self.account_id)
            .field("role_name", &self.role_name)
            .field("region", &self.region)
            .field("token", &"[REDACTED]")
            .field("has_sa_token", &self.sa_token.is_some())
            .finish()
    }
}

/// Response payload for owner-approved read-only `aws-sso-read` credential minting.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsSsoReadResponse {
    pub access_key_id: String,
    pub secret_access_key: AwsSecretValue,
    pub session_token: AwsSecretValue,
    pub expires_at: String,
    pub region: String,
    pub account_id: String,
    pub role_name: String,
}

impl fmt::Debug for AwsSsoReadResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSsoReadResponse")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("region", &self.region)
            .field("account_id", &self.account_id)
            .field("role_name", &self.role_name)
            .finish()
    }
}

/// Request payload for `revoke_access`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAccessRequest {
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for `revoke_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeAccessResponse {
    pub revoked_count: usize,
}

/// Summary of an attested node returned by `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedNodeStatus {
    pub node: String,
    pub ca_fingerprint: String,
    pub attested_at: String,
    pub expires_at: String,
    pub fresh: bool,
}

/// Summary of an active grant returned by `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrantSummary {
    pub id: String,
    pub kind: GrantKind,
    pub session: String,
    pub nodes: Vec<String>,
    pub expires_at: String,
}

/// Response payload for `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub pod_uid: String,
    pub ca_fingerprint: String,
    pub spool_depth: usize,
    pub active_grants: Vec<ActiveGrantSummary>,
    pub attested_nodes: Vec<AttestedNodeStatus>,
}

/// Request payload for Phase A `shadow_compare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCompareRequest {
    pub observed_pod: String,
    pub observed_nodes: Vec<String>,
    pub observed_minutes: u32,
    #[serde(default)]
    pub observed_first_grant_epoch: Option<i64>,
    #[serde(default)]
    pub observed_allowed: bool,
    #[serde(default)]
    pub observed_revoke_ok: Option<bool>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub sa_token: Option<String>,
}

/// Response payload for Phase A `shadow_compare`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowCompareResponse {
    pub matched: bool,
    pub mismatches: Vec<String>,
    pub shadow_token_spent: bool,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Active SSH grant expiry renewal entry returned to a node daemon (F-07 Option a).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeGrantExpiry {
    pub user: String,
    pub pod: String,
    pub session: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
}

/// Pod identity fields from a shadow tee payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeeShadowPod {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub thread: Option<String>,
    #[serde(default)]
    pub node: Option<String>,
}

/// Effective limits reported in a shadow tee payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeeShadowLimits {
    #[serde(default)]
    pub max_minutes: Option<u32>,
    #[serde(default)]
    pub extend_cap_minutes: Option<u32>,
    #[serde(default)]
    pub per_hour: Option<u32>,
}

/// Observed decision reported in a shadow tee payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeeShadowDecision {
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub granted: bool,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub nodes: Option<Vec<String>>,
    #[serde(default)]
    pub serial: Option<u64>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub revoked: Option<bool>,
}

/// Phase A shadow tee payload matching the external issuer JSON schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeeShadowPayload {
    pub version: u32,
    pub time: String,
    pub source: String,
    pub action: String,
    pub pod: TeeShadowPod,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub minutes: u32,
    #[serde(default)]
    pub limits: Option<TeeShadowLimits>,
    pub decision: TeeShadowDecision,
}

/// Response payload for `submit_attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitAttestationResponse {
    pub node: String,
    pub expires_at: String,
}

/// Core Keywarden broker coordinating store, signer, spool and metrics.
pub struct BrokerService {
    cfg: BrokerConfig,
    store: Arc<dyn Store>,
    signer: SignerClient,
    spool: RevokeSpool,
    metrics: Arc<BrokerMetrics>,
    revoke_tx: broadcast::Sender<SpooledRevocation>,
    clock: ClockFn,
    local_grants: Mutex<BTreeMap<String, Vec<LocalGrant>>>,
    delegated_serials: Mutex<BTreeMap<String, Vec<DelegatedSerial>>>,
    revoked_delegated_serials: Mutex<BTreeMap<(String, u64), OffsetDateTime>>,
    metrics_rate: Mutex<BTreeMap<String, Vec<OffsetDateTime>>>,
    revoke_rate: Mutex<BTreeMap<String, Vec<OffsetDateTime>>>,
    attestation_cache: Mutex<BTreeMap<String, CachedAttestation>>,
    label_sweep: Mutex<LabelSweepState>,
    db_sweep_cursor: Mutex<String>,
    in_flight_db_mints: Mutex<BTreeMap<String, usize>>,
    pending_db_resyncs: Mutex<PendingDbResyncQueue>,
    db_startup_resync_seeded: AtomicBool,
}

#[derive(Debug, Clone, Copy)]
struct PendingDbResync {
    cutoff: OffsetDateTime,
    generation: u64,
}

#[derive(Debug, Default)]
struct PendingDbResyncQueue {
    next_gen: u64,
    entries: BTreeMap<(String, String), PendingDbResync>,
}

impl PendingDbResyncQueue {
    fn enqueue(&mut self, pod_uid: String, tenant: String, cutoff: OffsetDateTime) {
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        self.entries
            .entry((pod_uid, tenant))
            .and_modify(|entry| {
                if cutoff > entry.cutoff {
                    entry.cutoff = cutoff;
                }
                entry.generation = generation;
            })
            .or_insert(PendingDbResync { cutoff, generation });
    }

    fn snapshot(&self) -> Vec<((String, String), PendingDbResync)> {
        self.entries.iter().map(|(k, &v)| (k.clone(), v)).collect()
    }

    fn remove_if_gen(&mut self, key: &(String, String), generation: u64) {
        if self
            .entries
            .get(key)
            .is_some_and(|stored| stored.generation == generation)
        {
            self.entries.remove(key);
        }
    }
}

struct InFlightDbMintGuard<'a> {
    map: &'a Mutex<BTreeMap<String, usize>>,
    pod_hash: String,
}

impl Drop for InFlightDbMintGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            if let Some(count) = map.get_mut(&self.pod_hash) {
                if *count <= 1 {
                    map.remove(&self.pod_hash);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl fmt::Debug for BrokerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerService")
            .field("cfg", &self.cfg)
            .field("signer", &self.signer)
            .field("spool", &self.spool)
            .finish()
    }
}

impl BrokerService {
    /// Creates a new [`BrokerService`] using wall-clock UTC time.
    pub fn new(
        cfg: BrokerConfig,
        store: Arc<dyn Store>,
        signer: SignerClient,
        spool: RevokeSpool,
    ) -> Result<Self, BrokerError> {
        Self::with_clock(cfg, store, signer, spool, Arc::new(OffsetDateTime::now_utc))
    }

    /// Creates a new [`BrokerService`] with an injectable UTC clock.
    pub fn with_clock(
        cfg: BrokerConfig,
        store: Arc<dyn Store>,
        signer: SignerClient,
        spool: RevokeSpool,
        clock: ClockFn,
    ) -> Result<Self, BrokerError> {
        if cfg.deployment_id.is_empty() || cfg.deployment_id.trim() != cfg.deployment_id {
            return Err(BrokerError::Config("empty deployment_id".to_owned()));
        }
        if cfg.access_label_prefix.is_empty()
            || cfg.access_label_prefix.trim() != cfg.access_label_prefix
        {
            return Err(BrokerError::Config(
                "empty or untrimmed access_label_prefix".to_owned(),
            ));
        }
        let metrics = Arc::new(BrokerMetrics::new());
        if let Ok(depth) = spool.depth() {
            metrics.set_revoke_spool_depth(depth);
        }
        metrics.set_spool_quarantined(spool.quarantined_total());
        let (revoke_tx, _) = broadcast::channel(256);
        Ok(Self {
            cfg,
            store,
            signer,
            spool,
            metrics,
            revoke_tx,
            clock,
            local_grants: Mutex::new(BTreeMap::new()),
            delegated_serials: Mutex::new(BTreeMap::new()),
            revoked_delegated_serials: Mutex::new(BTreeMap::new()),
            metrics_rate: Mutex::new(BTreeMap::new()),
            revoke_rate: Mutex::new(BTreeMap::new()),
            attestation_cache: Mutex::new(BTreeMap::new()),
            label_sweep: Mutex::new(LabelSweepState::default()),
            db_sweep_cursor: Mutex::new(String::new()),
            in_flight_db_mints: Mutex::new(BTreeMap::new()),
            pending_db_resyncs: Mutex::new(PendingDbResyncQueue::default()),
            db_startup_resync_seeded: AtomicBool::new(false),
        })
    }

    /// Returns the shared metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<BrokerMetrics> {
        &self.metrics
    }

    /// Returns the configured trusted node verifying key ring (`node-keys.json`).
    #[must_use]
    pub fn node_keys(&self) -> &NodeKeyRing {
        &self.cfg.node_keys
    }

    /// Returns the broker's current UTC timestamp (respecting any injected test clock).
    #[must_use]
    pub fn current_time(&self) -> OffsetDateTime {
        self.now()
    }

    /// Returns the maximum accepted age in seconds for node attestations and peer-relay requests.
    #[must_use]
    pub const fn attestation_max_age_seconds(&self) -> i64 {
        self.cfg.attestation_max_age_seconds
    }

    /// Returns the allowed future clock skew in seconds for node attestations and peer-relay requests.
    #[must_use]
    pub const fn attestation_clock_skew_seconds(&self) -> i64 {
        self.cfg.attestation_clock_skew_seconds
    }

    /// Signs a peer-relay response payload via `keywarden-signer` using domain separation
    /// `keywarden-peer-relay-resp-v1`.
    pub async fn sign_peer_response(
        &self,
        nonce: &str,
        op: &str,
        node: &str,
        payload: serde_json::Value,
    ) -> Result<SignedPeerResponse, BrokerError> {
        let req = SignPeerResponseRequest {
            nonce: nonce.to_owned(),
            peer_op: op.to_owned(),
            node: node.to_owned(),
            payload,
        };
        let res = self.signer.sign_peer_response(req).await;
        self.metrics.record_signer_call(
            "sign_peer_response",
            if res.is_ok() { "ok" } else { "error" },
        );
        res
    }

    /// Subscribes to immediate local revocation notifications.
    #[must_use]
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<SpooledRevocation> {
        self.revoke_tx.subscribe()
    }

    /// Records a serial issued to `pod` so a later `revoke` can verify ownership.
    #[allow(clippy::too_many_arguments)]
    fn remember_grant(
        &self,
        pod: &str,
        grant_id: &str,
        session: &str,
        serial: u64,
        expires_at: OffsetDateTime,
        owner_thread_id: Option<&str>,
        origin_jti: Option<&str>,
    ) {
        let now = self.now();
        let Ok(mut map) = self.local_grants.lock() else {
            return;
        };
        let grants = map.entry(pod.to_owned()).or_default();
        grants.retain(|g| g.expires_at >= now || g.grant_id == grant_id);
        if let Some(existing) = grants.iter_mut().find(|g| g.grant_id == grant_id) {
            if !existing.serials.contains(&serial) {
                existing.serials.push(serial);
            }
            if existing.owner_thread_id.is_none() {
                existing.owner_thread_id = owner_thread_id.map(str::to_owned);
            }
            if existing.origin_jti.is_none() {
                existing.origin_jti = origin_jti.map(str::to_owned);
            }
            existing.expires_at = existing.expires_at.max(expires_at);
        } else {
            grants.push(LocalGrant {
                grant_id: grant_id.to_owned(),
                kind: GrantKind::Ssh,
                owner_pod: pod.to_owned(),
                session: session.to_owned(),
                owner_thread_id: owner_thread_id.map(str::to_owned),
                origin_jti: origin_jti.map(str::to_owned),
                serials: vec![serial],
                child_pods: Vec::new(),
                expires_at,
            });
        }
    }

    /// Drops stale local cache entries for any prior SSH grant superseded by `new_grant_id`
    /// on the same `(pod, session)` (N1).
    fn forget_superseded_ssh_grants(&self, pod: &str, session: &str, new_grant_id: &str) {
        let mut removed_ids = BTreeSet::new();
        if let Ok(mut map) = self.local_grants.lock() {
            if let Some(grants) = map.get_mut(pod) {
                grants.retain(|g| {
                    let superseded = g.kind == GrantKind::Ssh
                        && g.session == session
                        && g.grant_id != new_grant_id;
                    if superseded {
                        removed_ids.insert(g.grant_id.clone());
                    }
                    !superseded
                });
            }
        }
        if !removed_ids.is_empty() {
            self.forget_delegated_for_grants(&removed_ids);
        }
    }

    /// Best-effort notifies `keywarden-signer` for revoked SSH grants under ONE shared
    /// short wall-clock budget so a hung signer never stalls revocation or store flush (B1, B4).
    async fn notify_signer_revocations(&self, targets: &[(String, String, Option<String>)]) {
        if targets.is_empty() {
            return;
        }
        let deadline = tokio::time::Instant::now() + SIGNER_REVOKE_BUDGET;
        let mut notified = BTreeSet::new();
        for (pod, session, expected_jti) in targets {
            if !notified.insert((pod.clone(), session.clone(), expected_jti.clone())) {
                continue;
            }
            if tokio::time::timeout_at(
                deadline,
                self.signer
                    .revoke(pod, Some(session), expected_jti.as_deref()),
            )
            .await
            .is_err()
            {
                break;
            }
        }
    }

    fn remember_child_pod(&self, parent_pod: &str, grant_id: &str, child_pod: &str) {
        let Ok(mut map) = self.local_grants.lock() else {
            return;
        };
        if let Some(grants) = map.get_mut(parent_pod) {
            if let Some(existing) = grants.iter_mut().find(|g| g.grant_id == grant_id) {
                if !existing.child_pods.iter().any(|p| p == child_pod) {
                    existing.child_pods.push(child_pod.to_owned());
                }
            }
        }
    }

    fn remember_delegated_serial(
        &self,
        child_pod: &str,
        grant_id: &str,
        session: &str,
        serial: u64,
        expires_at: OffsetDateTime,
    ) {
        let now = self.now();
        let Ok(mut map) = self.delegated_serials.lock() else {
            return;
        };
        let entries = map.entry(child_pod.to_owned()).or_default();
        entries.retain(|d| d.expires_at >= now || d.serial == serial);
        if !entries
            .iter()
            .any(|d| d.grant_id == grant_id && d.serial == serial)
        {
            entries.push(DelegatedSerial {
                grant_id: grant_id.to_owned(),
                session: session.to_owned(),
                serial,
                expires_at,
            });
        }
    }

    fn forget_delegated_serials(&self, child_pod: &str, serials: &BTreeSet<u64>) {
        if let Ok(mut map) = self.delegated_serials.lock() {
            if let Some(entries) = map.get_mut(child_pod) {
                entries.retain(|d| !serials.contains(&d.serial));
                if entries.is_empty() {
                    map.remove(child_pod);
                }
            }
        }
    }

    fn forget_delegated_for_grants(&self, grant_ids: &BTreeSet<String>) {
        if let Ok(mut map) = self.delegated_serials.lock() {
            map.retain(|_, entries| {
                entries.retain(|d| !grant_ids.contains(&d.grant_id));
                !entries.is_empty()
            });
        }
        if let Ok(mut revoked) = self.revoked_delegated_serials.lock() {
            revoked.retain(|(gid, _), _| !grant_ids.contains(gid));
        }
    }

    fn is_delegated_serial_revoked(
        &self,
        grant_id: &str,
        serial: u64,
        now: OffsetDateTime,
    ) -> bool {
        if let Ok(mut revoked) = self.revoked_delegated_serials.lock() {
            revoked.retain(|_, exp| *exp >= now);
            return revoked.contains_key(&(grant_id.to_owned(), serial));
        }
        false
    }

    fn mark_delegated_serial_revoked(
        &self,
        grant_id: &str,
        serial: u64,
        expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) {
        if let Ok(mut revoked) = self.revoked_delegated_serials.lock() {
            revoked.retain(|_, exp| *exp >= now);
            revoked.insert((grant_id.to_owned(), serial), expires_at);
        }
    }

    fn check_revoke_rate_limit(&self, pod: &str, now: OffsetDateTime) -> Result<(), BrokerError> {
        let limit = self.cfg.revoke_per_minute;
        if limit == 0 {
            return Ok(());
        }
        let cutoff = now - Duration::minutes(1);
        let mut map = self.revoke_rate.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, times| {
            times.retain(|t| *t > cutoff);
            !times.is_empty()
        });
        let entries = map.entry(pod.to_owned()).or_default();
        if entries.len() >= limit {
            return Err(BrokerError::RateLimited(format!(
                "revoke rate limit ({limit} per minute) exceeded for pod"
            )));
        }
        entries.push(now);
        Ok(())
    }

    /// Effective attestation cache lifetime: never longer than the attestation freshness window.
    fn attestation_cache_ttl(&self) -> Duration {
        let secs = self
            .cfg
            .attestation_cache_seconds
            .min(self.cfg.attestation_max_age_seconds)
            .max(0);
        Duration::seconds(secs)
    }

    /// Loads attestations for `nodes` with one store round trip for all cache misses.
    ///
    /// Returns one entry per distinct node (`None` when the store has no record). A cache entry
    /// is used only while it is younger than the effective cache lifetime and still passes the
    /// readiness checks at `now`. Records that are not ready are never cached, so a denial is
    /// always re-read from the store.
    async fn load_attestations(
        &self,
        nodes: &[String],
        now: OffsetDateTime,
    ) -> Result<BTreeMap<String, Option<NodeAttestationRecord>>, BrokerError> {
        let ttl = self.attestation_cache_ttl();
        let mut found: BTreeMap<String, Option<NodeAttestationRecord>> = BTreeMap::new();
        let mut misses: Vec<String> = Vec::new();
        {
            let cache = self
                .attestation_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for node in nodes {
                if found.contains_key(node) || misses.contains(node) {
                    continue;
                }
                match cache.get(node) {
                    Some(c)
                        if ttl > Duration::ZERO
                            && c.fetched_at <= now
                            && now - c.fetched_at < ttl
                            && attestation_ready(&c.record, now) =>
                    {
                        found.insert(node.clone(), Some(c.record.clone()));
                    }
                    _ => misses.push(node.clone()),
                }
            }
        }
        if misses.is_empty() {
            return Ok(found);
        }
        let fetched = self.store.get_node_attestations(&misses).await?;
        let mut cache = self
            .attestation_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for node in &misses {
            let rec = fetched.iter().find(|r| &r.node == node).cloned();
            match rec {
                Some(r) if ttl > Duration::ZERO && attestation_ready(&r, now) => {
                    let used = cache_fill(&mut cache, node, r, now);
                    found.insert(node.clone(), Some(used));
                }
                other => {
                    cache.remove(node);
                    found.insert(node.clone(), other);
                }
            }
        }
        Ok(found)
    }

    fn invalidate_attestation(&self, node: &str) {
        self.attestation_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(node);
    }

    /// Returns grants owned by `peer` (directly owned plus same-verified-thread grants for a
    /// resumed pod) and delegated certificate serials issued to `peer` as a child or cross-thread
    /// grantee, while keeping store and lineage lookup errors distinct from empty results.
    async fn resolve_caller_revoke_scope(
        &self,
        peer: &PeerIdentity,
        now: OffsetDateTime,
    ) -> CallerRevokeScope {
        let pod = peer.pod_uid.as_str();
        let mut owned: BTreeMap<String, LocalGrant> = BTreeMap::new();
        let mut delegated: BTreeMap<(String, u64), DelegatedSerial> = BTreeMap::new();
        // Tracks `(grant_id, session)` pairs where this caller pod received a delegated cert
        // so a resumed pod filtering by its own session can still match its thread's grant.
        let mut caller_grant_sessions: BTreeSet<(String, String)> = BTreeSet::new();
        let mut store_error: Option<BrokerError> = None;
        let mut lineage_error: Option<String> = None;
        let mut lineage_ambiguous_grants: BTreeSet<String> = BTreeSet::new();
        let mut has_unverified_scoped_grants = false;

        if let Ok(map) = self.local_grants.lock() {
            for g in map.get(pod).into_iter().flatten() {
                if g.expires_at >= now {
                    owned.insert(g.grant_id.clone(), g.clone());
                }
            }
        }
        if let Ok(map) = self.delegated_serials.lock() {
            for d in map.get(pod).into_iter().flatten() {
                if d.expires_at >= now {
                    delegated.insert((d.grant_id.clone(), d.serial), d.clone());
                    caller_grant_sessions.insert((d.grant_id.clone(), d.session.clone()));
                }
            }
        }

        let stored = tokio::time::timeout(
            REVOKE_LOOKUP_TIMEOUT,
            self.store.list_active_grants_for_pod(pod, now),
        )
        .await;
        match stored {
            Ok(Ok(grants)) => {
                for g in grants.into_iter().filter(|g| g.pod == pod) {
                    let owner_thread_id = parse_scope_metadata(&g.metadata)
                        .map(|m| m.owner_thread_id)
                        .or_else(|| t3_ssh_owner_thread(&g).map(str::to_owned));
                    let origin_jti = g
                        .metadata
                        .get("jti")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let entry = owned.entry(g.id.clone()).or_insert_with(|| LocalGrant {
                        grant_id: g.id.clone(),
                        kind: g.kind,
                        owner_pod: g.pod.clone(),
                        session: g.session.clone(),
                        owner_thread_id,
                        origin_jti: origin_jti.clone(),
                        serials: Vec::new(),
                        child_pods: Vec::new(),
                        expires_at: g.expires_at,
                    });
                    entry.kind = g.kind;
                    if entry.origin_jti.is_none() {
                        entry.origin_jti = origin_jti;
                    }
                    for serial in g.serials {
                        if !entry.serials.contains(&serial) {
                            entry.serials.push(serial);
                        }
                    }
                    for child in extract_child_pods(&g.metadata) {
                        if !entry.child_pods.contains(&child.pod) {
                            entry.child_pods.push(child.pod);
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                self.metrics.record_store_error("list_active_grants");
                store_error = Some(e);
            }
            Err(_) => {
                self.metrics.record_store_error("list_active_grants");
                store_error = Some(BrokerError::StoreUnavailable(
                    "store lookup for pod grants timed out".to_owned(),
                ));
            }
        }

        // Resolve verified thread lineage to support:
        // 1. Resumed pod on the same verified thread revoking its thread's grants (all kinds).
        // 2. Child / cross-thread pod revoking ONLY its own delegated certificates.
        // Never silently downgrade a lineage failure to non-member when lineage is needed.
        let lineage_timeout = StdDuration::from_millis(self.cfg.lineage_lookup_timeout_ms.max(1));
        let caller_lineage =
            match tokio::time::timeout(lineage_timeout, self.resolve_peer_lineage(peer)).await {
                Ok(Ok(lineage)) => lineage,
                Ok(Err(e)) => {
                    lineage_error = Some(e.to_string());
                    None
                }
                Err(_) => {
                    lineage_error = Some("pod lineage lookup timed out".to_owned());
                    None
                }
            };

        if let Some(ref lineage) = caller_lineage {
            if let Ok(map) = self.local_grants.lock() {
                for grants in map.values() {
                    for g in grants {
                        if g.expires_at >= now
                            && g.owner_thread_id.as_deref() == Some(lineage.thread_id.as_str())
                        {
                            owned.entry(g.grant_id.clone()).or_insert_with(|| g.clone());
                        }
                    }
                }
            }
        } else if lineage_error.is_some() {
            if let Ok(map) = self.local_grants.lock() {
                for grants in map.values() {
                    if grants.iter().any(|g| {
                        g.expires_at >= now && g.owner_pod != pod && g.owner_thread_id.is_some()
                    }) {
                        has_unverified_scoped_grants = true;
                        break;
                    }
                }
            }
        }

        // Query all active grants across all kinds (SSH, db-read, aws-sso-read, etc.) so a
        // resumed pod on the same verified thread can revoke non-SSH scoped grants too (M2).
        let active_stored =
            tokio::time::timeout(REVOKE_LOOKUP_TIMEOUT, self.store.list_active_grants(now)).await;
        match active_stored {
            Ok(Ok(all_active)) => {
                for g in all_active {
                    if g.state != GrantState::Active || g.expires_at <= now {
                        continue;
                    }
                    let scoped_meta = parse_scope_metadata(&g.metadata);
                    let owner_tid = scoped_meta
                        .as_ref()
                        .map(|m| m.owner_thread_id.as_str())
                        .or_else(|| t3_ssh_owner_thread(&g));
                    let Some(owner_tid) = owner_tid else {
                        continue;
                    };
                    let same_owner_thread = caller_lineage
                        .as_ref()
                        .is_some_and(|l| l.thread_id == owner_tid);
                    if same_owner_thread {
                        let origin_jti = g
                            .metadata
                            .get("jti")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned);
                        let entry = owned.entry(g.id.clone()).or_insert_with(|| LocalGrant {
                            grant_id: g.id.clone(),
                            kind: g.kind,
                            owner_pod: g.pod.clone(),
                            session: g.session.clone(),
                            owner_thread_id: Some(owner_tid.to_owned()),
                            origin_jti: origin_jti.clone(),
                            serials: Vec::new(),
                            child_pods: Vec::new(),
                            expires_at: g.expires_at,
                        });
                        entry.kind = g.kind;
                        if entry.origin_jti.is_none() {
                            entry.origin_jti = origin_jti;
                        }
                        for serial in &g.serials {
                            if !entry.serials.contains(serial) {
                                entry.serials.push(*serial);
                            }
                        }
                        for child in extract_child_pods(&g.metadata) {
                            if !entry.child_pods.contains(&child.pod) {
                                entry.child_pods.push(child.pod);
                            }
                        }
                        for cs in extract_child_serials(&g.metadata) {
                            if cs.pod == pod {
                                caller_grant_sessions.insert((g.id.clone(), cs.session));
                            }
                        }
                    } else {
                        if lineage_error.is_some() && g.pod != pod {
                            has_unverified_scoped_grants = true;
                        }
                        // Child pod or cross-thread grantee: only expose its own issued serials,
                        // never ownership of the parent grant. When lineage resolution failed,
                        // check broker-recorded `cs.thread_id`: if it matches `owner_tid` (or is
                        // missing), refuse to downgrade a resumed pod to child-only revoke.
                        for cs in extract_child_serials(&g.metadata) {
                            if cs.pod != pod {
                                continue;
                            }
                            if lineage_error.is_some()
                                && (cs.thread_id.is_empty() || cs.thread_id == owner_tid)
                            {
                                lineage_ambiguous_grants.insert(g.id.clone());
                                continue;
                            }
                            caller_grant_sessions.insert((g.id.clone(), cs.session.clone()));
                            delegated
                                .entry((g.id.clone(), cs.serial))
                                .or_insert(DelegatedSerial {
                                    grant_id: g.id.clone(),
                                    session: cs.session,
                                    serial: cs.serial,
                                    expires_at: g.expires_at,
                                });
                        }
                    }
                }
            }
            Ok(Err(e)) => {
                self.metrics.record_store_error("list_active_grants");
                if store_error.is_none() {
                    store_error = Some(e);
                }
            }
            Err(_) => {
                self.metrics.record_store_error("list_active_grants");
                if store_error.is_none() {
                    store_error = Some(BrokerError::StoreUnavailable(
                        "store lookup for active grants timed out".to_owned(),
                    ));
                }
            }
        }

        // Remove any delegated entries that belong to grants the caller actually owns
        // (same verified thread), so owned-grant revocation handles them uniformly.
        delegated.retain(|(gid, _), _| !owned.contains_key(gid));

        if lineage_error.is_some() && store_error.is_some() {
            has_unverified_scoped_grants = true;
        }

        CallerRevokeScope {
            owned: owned.into_values().collect(),
            delegated: delegated.into_values().collect(),
            caller_grant_sessions,
            caller_thread_id: caller_lineage.map(|l| l.thread_id),
            store_error,
            lineage_error,
            lineage_ambiguous_grants,
            has_unverified_scoped_grants,
        }
    }

    fn forget_grants(&self, pod: &str, grant_ids: &BTreeSet<String>) {
        if let Ok(mut map) = self.local_grants.lock() {
            if let Some(grants) = map.get_mut(pod) {
                grants.retain(|g| !grant_ids.contains(&g.grant_id));
                if grants.is_empty() {
                    map.remove(pod);
                }
            }
        }
    }

    fn now(&self) -> OffsetDateTime {
        (self.clock)().to_offset(UtcOffset::UTC)
    }

    async fn resolve_peer_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        if let Some(ref resolver) = self.cfg.lineage_resolver {
            return resolver.resolve_lineage(peer).await;
        }
        Ok(peer.lineage.clone())
    }

    async fn require_verified_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<ThreadLineage, BrokerError> {
        self.resolve_peer_lineage(peer).await?.ok_or_else(|| {
            BrokerError::UnauthorizedPeer(
                "verified thread lineage is required to inherit a scoped grant".to_owned(),
            )
        })
    }

    async fn require_t3_ssh_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<ThreadLineage, BrokerError> {
        if self.cfg.lineage_resolver.is_none() {
            return Err(BrokerError::Config(
                "T3 SSH requires a trusted lineage resolver".into(),
            ));
        }
        self.require_verified_lineage(peer).await
    }

    async fn verify_token_thread_scope(
        &self,
        peer: &PeerIdentity,
        claims: &TokenClaims,
    ) -> Result<Option<ScopedGrantMeta>, BrokerError> {
        if claims.grant_scope.is_none() && claims.thread_id.is_none() {
            return Ok(None);
        }
        let scope = claims.grant_scope.unwrap_or(GrantScope::Thread);
        let Some(ref expected_tid) = claims.thread_id else {
            return Ok(None);
        };
        if claims.request_id.is_some() && scope != GrantScope::Thread {
            return Err(BrokerError::ClaimMismatch(
                "T3 SSH approvals support thread scope only".to_owned(),
            ));
        }
        let lineage = if claims.request_id.is_some() {
            self.require_t3_ssh_lineage(peer).await?
        } else {
            self.resolve_peer_lineage(peer).await?.ok_or_else(|| {
                BrokerError::UnauthorizedPeer(
                    "verified thread lineage is required for thread-scoped approval tokens"
                        .to_owned(),
                )
            })?
        };
        if lineage.thread_id != *expected_tid {
            return Err(BrokerError::ClaimMismatch(format!(
                "token thread_id '{expected_tid}' does not match caller verified thread_id '{}'",
                lineage.thread_id
            )));
        }
        Ok(Some(ScopedGrantMeta {
            scope,
            owner_thread_id: expected_tid.clone(),
            target_threads: claims.target_threads.clone().unwrap_or_default(),
            owner_ancestor_thread_ids: lineage.all_ancestors(),
        }))
    }

    /// Commits a verified owner Deny before the private RPC acknowledges it.
    pub async fn cancel_t3_ssh(&self, envelope: &SignedT3SshEvidence) -> Result<(), BrokerError> {
        let key = self
            .cfg
            .t3_ssh_evidence_key
            .as_ref()
            .ok_or_else(|| BrokerError::Config("T3 SSH approval is disabled".into()))?;
        let aud = format!("keywarden:{}", self.cfg.deployment_id);
        let (decision, decided_at, _) = verify_evidence(key, envelope, &aud, self.now())?;
        if decision.decision != T3SshDecision::Deny {
            return Err(BrokerError::InvalidRequest(
                "cancellation requires a T3 owner Deny".into(),
            ));
        }
        self.store
            .deny_t3_ssh(&decision.request_scope(), decided_at)
            .await
    }

    async fn find_scoped_grant<P>(
        &self,
        kind: GrantKind,
        lineage: &ThreadLineage,
        now: OffsetDateTime,
        mut matches_target: P,
    ) -> Result<Option<(GrantRecord, ScopedGrantMeta)>, BrokerError>
    where
        P: FnMut(&GrantRecord) -> bool,
    {
        let grants = self
            .store
            .list_active_scoped_grants(kind, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("list_active_scoped_grants");
            })?;
        let mut best: Option<(GrantRecord, ScopedGrantMeta)> = None;
        for grant in grants {
            if grant.state != GrantState::Active || grant.expires_at <= now {
                continue;
            }
            let Some(meta) = parse_scope_metadata(&grant.metadata) else {
                continue;
            };
            if !meta.authorizes(lineage) {
                continue;
            }
            if !matches_target(&grant) {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|(prev, _)| grant.expires_at > prev.expires_at)
            {
                best = Some((grant, meta));
            }
        }
        Ok(best)
    }

    /// Runs a warm readiness check against both the store and the signer.
    pub async fn warm_readiness_check(&self) -> Result<String, BrokerError> {
        self.store.ping().await.inspect_err(|_| {
            self.metrics.record_store_error("ping");
        })?;
        let healthz = match self.signer.healthz().await {
            Ok(h) => {
                self.metrics.record_signer_call("healthz", "ok");
                h
            }
            Err(e) => {
                self.metrics.record_signer_call("healthz", "error");
                return Err(e);
            }
        };
        Ok(healthz.ca_fingerprint)
    }

    /// Calls only the signer `healthz` RPC. Never touches the store.
    pub async fn signer_health_check(&self) -> Result<String, BrokerError> {
        match self.signer.healthz().await {
            Ok(h) => {
                self.metrics.record_signer_call("healthz", "ok");
                Ok(h.ca_fingerprint)
            }
            Err(e) => {
                self.metrics.record_signer_call("healthz", "error");
                Err(e)
            }
        }
    }

    /// Renders combined broker and scraped signer Prometheus metrics.
    pub async fn render_metrics(&self) -> String {
        let now = self.now();
        if let Ok(depth) = self.spool.depth_async().await {
            self.metrics.set_revoke_spool_depth(depth);
        }
        if let Ok(counts) = self.store.count_active_grants_by_kind(now).await {
            // Kinds without active grants are absent from the store result:
            // reset them explicitly so the gauge never keeps a stale value.
            for kind in GrantKind::ALL {
                let count = counts
                    .iter()
                    .find(|(k, _)| *k == kind)
                    .map_or(0, |(_, c)| *c);
                self.metrics.set_grants_active(kind.as_str(), count);
            }
        }
        if let Ok(attestations) = self.store.list_node_attestations().await {
            for att in attestations {
                let age = (now - att.attested_at).as_seconds_f64();
                self.metrics.set_node_attestation_age(&att.node, age);
            }
        }
        let signer_text = match self.signer.metrics().await {
            Ok(text) => {
                self.metrics.record_signer_call("metrics", "ok");
                Some(text)
            }
            Err(_) => {
                self.metrics.record_signer_call("metrics", "error");
                None
            }
        };
        let mut rendered = self.metrics.render_prometheus(signer_text.as_deref());
        // M3 (WS-E1 carry-over): scrape and append keywarden-db-gate Prometheus metrics
        // when db-gate is configured, gracefully ignoring errors or timeouts.
        if let Some(ref db_gate) = self.cfg.db_gate {
            if let Ok(Ok(db_text)) =
                tokio::time::timeout(std::time::Duration::from_secs(2), db_gate.metrics()).await
            {
                let trimmed = db_text.trim();
                if !trimmed.is_empty() {
                    if !rendered.ends_with('\n') {
                        rendered.push('\n');
                    }
                    rendered.push_str(trimmed);
                    rendered.push('\n');
                }
            }
        }
        rendered
    }

    /// Returns `true` only when the kernel-verified peer credentials match this
    /// broker process itself (PID, EUID, and configured `self_pod_uid`).
    fn is_self_canary_peer(&self, peer: &PeerIdentity) -> bool {
        #[cfg(unix)]
        let same_euid = peer.uid == rustix::process::geteuid().as_raw();
        #[cfg(not(unix))]
        let same_euid = false;

        peer.pid == std::process::id()
            && same_euid
            && !peer.pod_uid.is_empty()
            && self.cfg.self_pod_uid.as_deref().is_some_and(|configured| {
                !configured.is_empty() && configured.eq_ignore_ascii_case(&peer.pod_uid)
            })
    }

    /// Handles `status` for a caller pod.
    pub async fn status(
        &self,
        mut peer: PeerIdentity,
        sa_token: Option<&str>,
    ) -> Result<StatusResponse, BrokerError> {
        let t0 = Instant::now();
        // Only `status` may bypass secondary SA token verification, and only for
        // the broker's own in-process self-canary probe verified by kernel creds.
        let is_self_canary = sa_token.is_none() && self.is_self_canary_peer(&peer);
        if !is_self_canary {
            verify_secondary_sa_token(self.cfg.sa_verifier.as_deref(), sa_token, &mut peer)?;
        }
        let res = self.status_inner(&peer).await;
        self.metrics
            .observe_request("broker", "status", t0.elapsed().as_secs_f64());
        res
    }

    async fn status_inner(&self, peer: &PeerIdentity) -> Result<StatusResponse, BrokerError> {
        let now = self.now();
        let ca_fingerprint = self.warm_readiness_check().await?;
        let mut grants = self
            .store
            .list_active_grants_for_pod(&peer.pod_uid, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("list_active_grants");
            })?;
        // Include active grants inherited by this pod's verified thread lineage (for example,
        // after pod eviction or restart + agent-run resume onto a new pod UID).
        if let Some(caller_lineage) = self.resolve_peer_lineage(peer).await? {
            let mut seen_ids: BTreeSet<String> = grants.iter().map(|g| g.id.clone()).collect();
            for kind in GrantKind::ALL {
                let scoped = self
                    .store
                    .list_active_scoped_grants(kind, now)
                    .await
                    .inspect_err(|_| {
                        self.metrics.record_store_error("list_active_scoped_grants");
                    })?;
                for grant in scoped {
                    if grant.state != GrantState::Active || grant.expires_at <= now {
                        continue;
                    }
                    let Some(meta) = parse_scope_metadata(&grant.metadata) else {
                        continue;
                    };
                    if meta.authorizes(&caller_lineage) && seen_ids.insert(grant.id.clone()) {
                        grants.push(grant);
                    }
                }
            }
        }
        let attestations = self.store.list_node_attestations().await.inspect_err(|_| {
            self.metrics.record_store_error("list_node_attestations");
        })?;
        let spool_depth = self.spool.depth_async().await.unwrap_or(0);
        self.metrics.set_revoke_spool_depth(spool_depth);
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());

        let active_grants = grants
            .into_iter()
            .map(|g| ActiveGrantSummary {
                id: g.id,
                kind: g.kind,
                session: g.session,
                nodes: g.nodes,
                expires_at: keywarden_token::format_utc_rfc3339(g.expires_at).unwrap_or_default(),
            })
            .collect();

        let attested_nodes = attestations
            .into_iter()
            .map(|a| {
                let age = (now - a.attested_at).as_seconds_f64();
                self.metrics.set_node_attestation_age(&a.node, age);
                let fresh = a.expires_at >= now
                    && a.ca_fingerprint == ca_fingerprint
                    && a.sshd_config_ok
                    && a.revoked_keys_readable
                    && a.loopback_test_ok;
                AttestedNodeStatus {
                    node: a.node,
                    ca_fingerprint: a.ca_fingerprint,
                    attested_at: keywarden_token::format_utc_rfc3339(a.attested_at)
                        .unwrap_or_default(),
                    expires_at: keywarden_token::format_utc_rfc3339(a.expires_at)
                        .unwrap_or_default(),
                    fresh,
                }
            })
            .collect();

        Ok(StatusResponse {
            pod_uid: peer.pod_uid.clone(),
            ca_fingerprint,
            spool_depth,
            active_grants,
            attested_nodes,
        })
    }

    /// Handles `request_ssh` (first sign, extend, amend, or re-sign).
    pub async fn request_ssh(
        &self,
        mut peer: PeerIdentity,
        req: SshAccessRequest,
    ) -> Result<SshAccessResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_ssh_inner(&peer, req).await;
        self.metrics
            .observe_request("ssh", "request_ssh", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_ssh_inner(
        &self,
        peer: &PeerIdentity,
        req: SshAccessRequest,
    ) -> Result<SshAccessResponse, BrokerError> {
        let expected = derive_principal(&peer.pod_uid);
        if req.principal != expected || req.user != expected {
            return Err(BrokerError::UnauthorizedPeer(
                "principal and user must match the principal derived from the peer pod UID"
                    .to_owned(),
            ));
        }
        let now = self.now();
        if req.nodes.is_empty() {
            return Err(BrokerError::InvalidRequest(
                "nodes must not be empty".to_owned(),
            ));
        }
        // F-17 (broker side): validate SSH certificate key ID fields before spending
        // the central approval nonce so malformed fields cannot burn owner approvals.
        keywarden_signer::validate_request_key_id_fields(
            &req.user,
            &req.thread,
            &peer.pod_uid,
            &req.session,
            &req.nodes,
        )
        .map_err(|e| BrokerError::InvalidRequest(format!("invalid SSH key ID field: {e}")))?;
        if req.request_id.is_some() && req.token.as_deref().is_none_or(str::is_empty) {
            return Err(BrokerError::InvalidRequest(
                "a request ID requires its signed SSH approval token".to_owned(),
            ));
        }
        // A revoke that waits in the spool has not reached the store yet, so the store still
        // shows the grant as active. Refuse to sign until the spool flushes, or the new serial
        // would sit outside the tombstone for as long as the store stays slow.
        if self
            .has_pending_revoke(&peer.pod_uid, &req.session, None)
            .await?
        {
            return Err(BrokerError::GrantError(
                "a revoke for this pod or session is waiting to flush".to_owned(),
            ));
        }
        let (_, key_fp) = parse_ed25519_public_key(&req.public_key)?;
        let req_set: BTreeSet<String> = req.nodes.iter().cloned().collect();
        self.cfg
            .static_targets
            .check_grant(&req_set, req.minutes)
            .map_err(|e| BrokerError::TargetPolicy(e.to_string()))?;

        // Fetch attestations for all requested nodes in one batch (cache first). A declared
        // static target has no node daemon and is the only kind that skips this step. The
        // active grant read is independent, so it overlaps the attestation read. Its result
        // is used, and its error reported, only after the attestation and token checks pass.
        let attested_nodes: Vec<String> = req
            .nodes
            .iter()
            .filter(|n| !self.cfg.static_targets.contains(n))
            .cloned()
            .collect();
        let (loaded, existing_read) = tokio::join!(
            self.load_attestations(&attested_nodes, now),
            self.store
                .get_active_grant(&peer.pod_uid, &req.session, GrantKind::Ssh, now)
        );
        let loaded = loaded.inspect_err(|_| {
            self.metrics.record_store_error("get_node_attestation");
        })?;
        let mut att_tokens = Vec::with_capacity(req.nodes.len());
        for node in &req.nodes {
            if self.cfg.static_targets.contains(node) {
                continue;
            }
            let rec = loaded.get(node).and_then(Option::as_ref).ok_or_else(|| {
                BrokerError::NodeError(format!("node '{node}' has no attestation"))
            })?;
            if !attestation_ready(rec, now) {
                return Err(BrokerError::NodeError(format!(
                    "node '{node}' attestation is stale or failed readiness checks"
                )));
            }
            att_tokens.push(rec.token.clone());
        }

        if let Some(raw_token) = req.token.as_deref().filter(|t| !t.is_empty()) {
            // Verify token offline.
            let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
            opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
            opts.max_grant_minutes = self.cfg.max_grant_minutes;
            opts.expected_key_fingerprint = Some(key_fp.clone());

            let verified = match verify_token(raw_token, &self.cfg.issuer_keys, &opts) {
                Ok(v) => v,
                Err(err) => {
                    let iss = match &err {
                        TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                        _ => "unknown",
                    };
                    self.metrics.record_approval_token(iss, "invalid");
                    return Err(BrokerError::InvalidToken(err));
                }
            };

            let claims = &verified.claims;
            if claims.request_id.is_some() && self.cfg.t3_ssh_evidence_key.is_none() {
                return Err(BrokerError::Config("T3 SSH approval is disabled".into()));
            }
            if !claims.kind.is_ssh() {
                self.metrics
                    .record_approval_token(&claims.iss, "invalid_kind");
                return Err(BrokerError::ClaimMismatch(format!(
                    "expected ssh token kind, got '{}'",
                    claims.kind.as_str()
                )));
            }
            if claims.pod != peer.pod_uid {
                self.metrics
                    .record_approval_token(&claims.iss, "pod_mismatch");
                return Err(BrokerError::ClaimMismatch(format!(
                    "token pod '{}' does not match caller pod '{}'",
                    claims.pod, peer.pod_uid
                )));
            }
            if claims.session != req.session {
                self.metrics
                    .record_approval_token(&claims.iss, "session_mismatch");
                return Err(BrokerError::ClaimMismatch(
                    "token session does not match request session".to_owned(),
                ));
            }
            let scoped_meta = self.verify_token_thread_scope(peer, claims).await?;
            if req.request_id != claims.request_id {
                return Err(BrokerError::ClaimMismatch(
                    "SSH request ID does not match the approval token".to_owned(),
                ));
            }
            if claims.request_id.is_some()
                && (claims.thread_id.as_deref() != Some(req.thread.as_str())
                    || req.minutes != Some(claims.minutes)
                    || req.nodes.len() != req_set.len()
                    || !claims.nodes.as_ref().is_some_and(|nodes| {
                        nodes.len() == req_set.len()
                            && nodes.iter().all(|node| req_set.contains(node))
                    }))
            {
                return Err(BrokerError::ClaimMismatch(
                    "SSH thread, duration or nodes do not match the T3 approval".to_owned(),
                ));
            }

            // Look up existing active grant when extending or amending.
            let existing = existing_read.inspect_err(|_| {
                self.metrics.record_store_error("get_active_grant");
            })?;
            if claims.kind != TokenKind::Ssh {
                let owner = existing.as_ref().and_then(t3_ssh_owner_thread);
                let t3_thread = claims.request_id.as_ref().and_then(|_| {
                    scoped_meta
                        .as_ref()
                        .map(|meta| meta.owner_thread_id.as_str())
                });
                if owner != t3_thread {
                    return Err(BrokerError::ClaimMismatch(
                        "T3 SSH update must match the verified owner thread of a T3 grant".into(),
                    ));
                }
            }

            if claims.request_id.is_some() && claims.kind == TokenKind::SshExtend {
                let grant = existing.as_ref().ok_or_else(|| {
                    BrokerError::GrantError("no active grant found for T3 SSH extension".into())
                })?;
                if grant.nodes.iter().cloned().collect::<BTreeSet<_>>() != req_set
                    || grant.key_fingerprint.as_deref() != Some(&key_fp)
                {
                    return Err(BrokerError::ClaimMismatch(
                        "T3 SSH extension must match the original grant scope".into(),
                    ));
                }
            }

            let approved_set: BTreeSet<String> = match (&existing, claims.kind) {
                (Some(g), TokenKind::SshAmend) => {
                    let added = claims.nodes.iter().flatten();
                    g.nodes.iter().chain(added).cloned().collect()
                }
                (Some(g), TokenKind::SshExtend) => g.nodes.iter().cloned().collect(),
                _ => req_set.clone(),
            };
            // Refuse before the nonce is spent, so a refused request does not burn the token.
            self.cfg
                .static_targets
                .check_token(&approved_set, claims)
                .map_err(|e| BrokerError::TargetPolicy(e.to_string()))?;
            let labels = self.ssh_label_write(peer, &approved_set)?;

            let grant_id = match claims.kind {
                TokenKind::Ssh => generate_grant_id(),
                TokenKind::SshExtend | TokenKind::SshAmend => {
                    existing.as_ref().map(|g| g.id.clone()).ok_or_else(|| {
                        BrokerError::GrantError(
                            "no active grant found for ssh-extend or ssh-amend".to_owned(),
                        )
                    })?
                }
                _ => unreachable!("checked is_ssh above"),
            };

            // Atomically spend jti and check approval_cancel in one transaction.
            let spend = if let Some(request_id) = &claims.request_id {
                let scope = approval_request_scope(claims)
                    .ok_or_else(|| BrokerError::ClaimMismatch("incomplete T3 SSH scope".into()))?;
                let checker =
                    self.cfg.t3_ssh_check.as_ref().ok_or_else(|| {
                        BrokerError::Config("T3 SSH owner check is disabled".into())
                    })?;
                checker.check(&claims.pod, request_id, &claims.jti).await?;
                let spend_at = self.now();
                if spend_at >= verified.exp {
                    return Err(TokenError::Expired.into());
                }
                self.store
                    .spend_t3_ssh_nonce(
                        &scope,
                        verified.iat,
                        verified.exp,
                        &claims.jti,
                        &grant_id,
                        spend_at,
                    )
                    .await
            } else {
                self.store.spend_nonce(&claims.jti, &grant_id, now).await
            }
            .inspect_err(|_| {
                self.metrics.record_store_error("spend_nonce");
            })?;
            match spend {
                SpendOutcome::Spent => {
                    self.metrics.record_approval_token(&claims.iss, "valid");
                }
                SpendOutcome::AlreadySpent => {
                    self.metrics.record_approval_token(&claims.iss, "spent");
                    return Err(BrokerError::TokenSpent);
                }
                SpendOutcome::Cancelled => {
                    self.metrics.record_approval_token(&claims.iss, "cancelled");
                    return Err(BrokerError::TokenCancelled);
                }
            }

            // Call signer over Unix domain socket.
            let sign_req = SignRequest {
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                user: req.user.clone(),
                thread: req.thread.clone(),
                principal: req.principal.clone(),
                public_key: req.public_key.clone(),
                nodes: req.nodes.clone(),
                minutes: req.minutes,
                token: Some(raw_token.to_owned()),
                request_id: req.request_id.clone(),
                attestations: att_tokens,
                delegated_from_pod: None,
                delegated_from_session: None,
                delegated_thread_id: None,
                delegated_ancestor_thread_ids: None,
                delegated_approval_tokens: None,
                parent_first_grant_at: None,
                parent_expires_at: None,
                expected_jti: None,
            };
            let sign_resp = match self.signer.sign(sign_req).await {
                Ok(resp) => {
                    self.metrics.record_signer_call("sign", "ok");
                    resp
                }
                Err(e) => {
                    self.metrics.record_signer_call("sign", "error");
                    return Err(e);
                }
            };

            let valid_after = OffsetDateTime::from_unix_timestamp(
                i64::try_from(sign_resp.valid_after).unwrap_or(0),
            )
            .unwrap_or(now);
            let valid_before = OffsetDateTime::from_unix_timestamp(
                i64::try_from(sign_resp.valid_before).unwrap_or(i64::MAX),
            )
            .unwrap_or(now + Duration::minutes(i64::from(claims.minutes)));
            // F-07 Option (a): track the overall grant window separately from the
            // per-certificate TTL cap (60m) so extended grants keep their full window.
            let grant_expires_at = sign_resp
                .grant_expires_at
                .and_then(|ts| {
                    OffsetDateTime::from_unix_timestamp(i64::try_from(ts).unwrap_or(i64::MAX)).ok()
                })
                .unwrap_or(valid_before);
            let remembered_jti = if claims.kind == TokenKind::Ssh {
                Some(claims.jti.as_str())
            } else {
                existing
                    .as_ref()
                    .and_then(|e| e.metadata.get("jti").and_then(serde_json::Value::as_str))
            };
            self.remember_grant(
                &peer.pod_uid,
                &grant_id,
                &req.session,
                sign_resp.serial,
                grant_expires_at,
                scoped_meta
                    .as_ref()
                    .map(|m| m.owner_thread_id.as_str())
                    .or_else(|| claims.request_id.as_ref().and(claims.thread_id.as_deref())),
                remembered_jti,
            );

            // The grant row, its lifecycle event and its audit entry commit in one transaction.
            let (action, write, mut grant) = match claims.kind {
                TokenKind::Ssh => {
                    let mut metadata = json!({
                        "user": req.user,
                        "thread": req.thread,
                        "jti": claims.jti,
                        "public_key": req.public_key,
                        "cert_expires_at": sign_resp.valid_before,
                        "node_cert_expires_at": node_cert_expires_map(&sign_resp.approved_nodes, sign_resp.valid_before),
                        "approval_tokens": [raw_token],
                    });
                    if let Some(ref scoped) = scoped_meta {
                        apply_scope_metadata(&mut metadata, scoped);
                    }
                    if claims.request_id.is_some() {
                        metadata["t3_ssh_owner_thread"] = json!(claims.thread_id);
                    }
                    let record = GrantRecord {
                        id: grant_id.clone(),
                        kind: GrantKind::Ssh,
                        pod: peer.pod_uid.clone(),
                        session: req.session.clone(),
                        principal: Some(sign_resp.principal.clone()),
                        key_fingerprint: Some(key_fp),
                        nodes: sign_resp.approved_nodes.clone(),
                        first_grant_at: valid_after,
                        expires_at: grant_expires_at,
                        state: GrantState::Active,
                        approver: claims.approver.clone(),
                        issuer: claims.iss.clone(),
                        serials: vec![sign_resp.serial],
                        metadata,
                        created_at: now,
                        updated_at: now,
                    };
                    ("issue", GrantWrite::Insert, record)
                }
                TokenKind::SshExtend | TokenKind::SshAmend => {
                    let mut record = existing.ok_or_else(|| {
                        BrokerError::GrantError("grant vanished during update".to_owned())
                    })?;
                    let updated_node_exp = updated_node_cert_expires_map(
                        &record.metadata,
                        &record.nodes,
                        u64::try_from(record.expires_at.unix_timestamp()).ok(),
                        &req.nodes,
                        sign_resp.valid_before,
                    );
                    record.nodes = sign_resp.approved_nodes.clone();
                    record.expires_at = grant_expires_at;
                    record.serials.push(sign_resp.serial);
                    if let Some(obj) = record.metadata.as_object_mut() {
                        obj.insert("cert_expires_at".to_owned(), json!(sign_resp.valid_before));
                        obj.insert("node_cert_expires_at".to_owned(), updated_node_exp);
                    }
                    record_approval_token(&mut record.metadata, raw_token);
                    record.updated_at = now;
                    let action = if claims.kind == TokenKind::SshExtend {
                        "extend"
                    } else {
                        "amend"
                    };
                    (action, GrantWrite::Update, record)
                }
                _ => unreachable!(),
            };
            if let Some(labels) = &labels {
                labels.record_owner(&mut grant.metadata);
            }
            let change = GrantChange {
                write,
                grant,
                event: Some(NewGrantEvent {
                    grant_id: grant_id.clone(),
                    event_type: action.to_owned(),
                    actor: claims.approver.clone(),
                    details: json!({
                        "serial": sign_resp.serial,
                        "nodes": sign_resp.approved_nodes,
                        "issuer": claims.iss,
                    }),
                    created_at: now,
                }),
                audit: Some(NewAuditRecord {
                    kind: GrantKind::Ssh.as_str().to_owned(),
                    action: action.to_owned(),
                    pod: Some(peer.pod_uid.clone()),
                    session: Some(req.session.clone()),
                    issuer: Some(claims.iss.clone()),
                    approver: Some(claims.approver.clone()),
                    result: "ok".to_owned(),
                    details: json!({
                        "grant_id": grant_id,
                        "serial": sign_resp.serial,
                        "break_glass": claims.iss == "break-glass",
                    }),
                    created_at: now,
                }),
            };
            self.store
                .write_grant_change(&change)
                .await
                .inspect_err(|e| {
                    self.record_grant_write_error(
                        e,
                        match write {
                            GrantWrite::Insert => "insert_grant",
                            GrantWrite::Update | GrantWrite::AppendResign => "update_grant",
                        },
                    );
                })?;

            if claims.kind == TokenKind::Ssh {
                self.forget_superseded_ssh_grants(&peer.pod_uid, &req.session, &grant_id);
            }

            self.metrics.record_grant(GrantKind::Ssh.as_str(), action);
            self.open_ssh_network(&grant_id, labels).await?;
            Ok(SshAccessResponse {
                grant_id,
                sign: sign_resp,
            })
        } else if let Some(mut record) = existing_read.inspect_err(|_| {
            self.metrics.record_store_error("get_active_grant");
        })? {
            if let Some(owner_thread) = t3_ssh_owner_thread(&record) {
                let lineage = self.require_t3_ssh_lineage(peer).await?;
                if lineage.thread_id != owner_thread || req.thread != owner_thread {
                    return Err(BrokerError::ClaimMismatch(
                        "T3 SSH re-sign must match the verified owner thread".into(),
                    ));
                }
            }
            // B2 (F-06): Verify requested nodes against the active store grant row and bind
            // the signer re-sign to the active grant's origin `jti` so a stale local signer
            // record from a revoked replacement grant can never mint unauthorized nodes.
            if !req
                .nodes
                .iter()
                .all(|n| record.nodes.iter().any(|g| g == n))
            {
                return Err(BrokerError::GrantError(
                    "requested nodes are outside the active grant".to_owned(),
                ));
            }
            let expected_jti = record
                .metadata
                .get("jti")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let labels = self.ssh_label_write(peer, &record.nodes)?;
            if let Some(labels) = &labels {
                labels.record_owner(&mut record.metadata);
            }
            // Re-sign without a new approval token within the active grant window.
            let sign_req = SignRequest {
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                user: req.user.clone(),
                thread: req.thread.clone(),
                principal: req.principal.clone(),
                public_key: req.public_key.clone(),
                nodes: req.nodes.clone(),
                minutes: req.minutes,
                token: None,
                request_id: None,
                attestations: att_tokens,
                delegated_from_pod: None,
                delegated_from_session: None,
                delegated_thread_id: None,
                delegated_ancestor_thread_ids: None,
                delegated_approval_tokens: None,
                parent_first_grant_at: None,
                parent_expires_at: None,
                expected_jti: expected_jti.clone(),
            };
            let sign_resp = match self.signer.sign(sign_req).await {
                Ok(resp) => {
                    self.metrics.record_signer_call("sign", "ok");
                    resp
                }
                Err(e) => {
                    self.metrics.record_signer_call("sign", "error");
                    return Err(e);
                }
            };

            let sign_expiry = OffsetDateTime::from_unix_timestamp(
                i64::try_from(sign_resp.valid_before).unwrap_or(i64::MAX),
            )
            .unwrap_or(record.expires_at);
            self.remember_grant(
                &peer.pod_uid,
                &record.id,
                &req.session,
                sign_resp.serial,
                sign_expiry,
                parse_scope_metadata(&record.metadata)
                    .map(|m| m.owner_thread_id)
                    .or_else(|| t3_ssh_owner_thread(&record).map(str::to_owned))
                    .as_deref(),
                expected_jti.as_deref(),
            );
            let updated_node_exp = updated_node_cert_expires_map(
                &record.metadata,
                &record.nodes,
                u64::try_from(record.expires_at.unix_timestamp()).ok(),
                &req.nodes,
                sign_resp.valid_before,
            );
            record.serials.push(sign_resp.serial);
            if let Some(obj) = record.metadata.as_object_mut() {
                obj.insert("cert_expires_at".to_owned(), json!(sign_resp.valid_before));
                obj.insert("node_cert_expires_at".to_owned(), updated_node_exp);
            }
            record.updated_at = now;
            let event = NewGrantEvent {
                grant_id: record.id.clone(),
                event_type: "resign".to_owned(),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "serial": sign_resp.serial,
                    "nodes": req.nodes,
                }),
                created_at: now,
            };
            self.store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::AppendResign,
                    grant: record.clone(),
                    event: Some(event),
                    audit: None,
                })
                .await
                .inspect_err(|e| self.record_grant_write_error(e, "update_grant"))?;
            self.metrics.record_grant(GrantKind::Ssh.as_str(), "resign");
            self.open_ssh_network(&record.id, labels).await?;
            Ok(SshAccessResponse {
                grant_id: record.id,
                sign: sign_resp,
            })
        } else {
            // Scoped-grant inheritance path: no direct (pod, session) grant exists.
            let caller_lineage = match self.resolve_peer_lineage(peer).await? {
                Some(lineage) => lineage,
                None => {
                    if self.cfg.lineage_resolver.is_some() {
                        return Err(BrokerError::UnauthorizedPeer(
                            "verified thread lineage is required to inherit a scoped grant"
                                .to_owned(),
                        ));
                    }
                    let any_scoped = self
                        .store
                        .list_active_scoped_grants(GrantKind::Ssh, now)
                        .await
                        .inspect_err(|_| {
                            self.metrics.record_store_error("list_active_scoped_grants");
                        })?;
                    if !any_scoped.is_empty() {
                        return Err(BrokerError::UnauthorizedPeer(
                            "verified thread lineage is required to inherit a scoped grant"
                                .to_owned(),
                        ));
                    }
                    return Err(BrokerError::GrantError(
                        "no active grant found for re-sign".to_owned(),
                    ));
                }
            };
            if req.minutes == Some(0) {
                return Err(BrokerError::InvalidRequest(
                    "minutes must be at least 1".to_owned(),
                ));
            }
            let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::Ssh, &caller_lineage, now, |g| {
                    req.nodes.iter().all(|n| g.nodes.contains(n))
                })
                .await?
            else {
                return Err(BrokerError::GrantError(
                    "no active scoped ssh grant authorizes this thread for the requested nodes"
                        .to_owned(),
                ));
            };
            if let Some(owner_thread) = t3_ssh_owner_thread(&parent) {
                let verified = self.require_t3_ssh_lineage(peer).await?;
                if verified.thread_id != owner_thread || req.thread != owner_thread {
                    return Err(BrokerError::ClaimMismatch(
                        "T3 SSH recovery must match the verified owner thread".into(),
                    ));
                }
            }
            if self
                .has_pending_revoke(&parent.pod, &parent.session, Some(&parent.id))
                .await?
            {
                return Err(BrokerError::GrantError(
                    "a revoke for the owning grant is waiting to flush".to_owned(),
                ));
            }

            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: req.principal.clone(),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            record_child_pod(&mut parent.metadata, &child_entry)?;
            let labels = self.ssh_label_write(peer, &parent.nodes)?;
            if let Some(labels) = &labels {
                parent.metadata["label_key"] = json!(labels.keys);
            }

            let approval_tokens = extract_approval_tokens(&parent.metadata);
            let sign_req = SignRequest {
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                user: req.user.clone(),
                thread: req.thread.clone(),
                principal: req.principal.clone(),
                public_key: req.public_key.clone(),
                nodes: req.nodes.clone(),
                minutes: req.minutes,
                token: None,
                request_id: None,
                attestations: att_tokens,
                delegated_from_pod: Some(parent.pod.clone()),
                delegated_from_session: Some(parent.session.clone()),
                delegated_thread_id: Some(caller_lineage.thread_id.clone()),
                delegated_ancestor_thread_ids: Some(caller_lineage.all_ancestors()),
                delegated_approval_tokens: (!approval_tokens.is_empty()).then_some(approval_tokens),
                parent_first_grant_at: keywarden_token::format_utc_rfc3339(parent.first_grant_at)
                    .ok(),
                parent_expires_at: keywarden_token::format_utc_rfc3339(parent.expires_at).ok(),
                expected_jti: None,
            };
            let sign_resp = match self.signer.sign(sign_req).await {
                Ok(resp) => {
                    self.metrics.record_signer_call("sign", "ok");
                    resp
                }
                Err(e) => {
                    self.metrics.record_signer_call("sign", "error");
                    return Err(e);
                }
            };

            let sign_expiry = OffsetDateTime::from_unix_timestamp(
                i64::try_from(sign_resp.valid_before).unwrap_or(i64::MAX),
            )
            .unwrap_or(parent.expires_at);
            parent.serials.push(sign_resp.serial);
            record_child_serial(
                &mut parent.metadata,
                &ChildSerialEntry {
                    pod: peer.pod_uid.clone(),
                    serial: sign_resp.serial,
                    thread_id: caller_lineage.thread_id.clone(),
                    session: req.session.clone(),
                },
            )?;
            if let Some(obj) = parent.metadata.as_object_mut() {
                obj.insert("cert_expires_at".to_owned(), json!(sign_resp.valid_before));
            }
            parent.updated_at = now;

            let event = NewGrantEvent {
                grant_id: parent.id.clone(),
                event_type: "delegate_sign".to_owned(),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "serial": sign_resp.serial,
                    "nodes": req.nodes,
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::Ssh.as_str().to_owned(),
                action: "delegate_sign".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session.clone()),
                issuer: Some(parent.issuer.clone()),
                approver: Some(parent.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "serial": sign_resp.serial,
                    "nodes": req.nodes,
                }),
                created_at: now,
            };
            if let Err(err) = self
                .store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::AppendResign,
                    grant: parent.clone(),
                    event: Some(event),
                    audit: Some(audit),
                })
                .await
            {
                self.record_grant_write_error(&err, "update_grant");
                if matches!(err, BrokerError::GrantConflict(_)) {
                    let _ = self
                        .store
                        .record_revocation(&NewRevocation {
                            tombstone_id: Some(format!("grant:{}:{}", parent.id, sign_resp.serial)),
                            serial: Some(sign_resp.serial),
                            grant_id: parent.id.clone(),
                            pod: peer.pod_uid.clone(),
                            nodes: req.nodes.clone(),
                            reason: "parent grant revoked during delegated sign".to_owned(),
                            created_at: now,
                        })
                        .await;
                }
                return Err(err);
            }

            let parent_jti = parent
                .metadata
                .get("jti")
                .and_then(serde_json::Value::as_str);
            self.remember_grant(
                &parent.pod,
                &parent.id,
                &parent.session,
                sign_resp.serial,
                sign_expiry,
                Some(scoped_meta.owner_thread_id.as_str()),
                parent_jti,
            );
            self.remember_child_pod(&parent.pod, &parent.id, &peer.pod_uid);
            if caller_lineage.thread_id != scoped_meta.owner_thread_id {
                self.remember_delegated_serial(
                    &peer.pod_uid,
                    &parent.id,
                    &req.session,
                    sign_resp.serial,
                    sign_expiry,
                );
            }
            self.metrics
                .record_grant(GrantKind::Ssh.as_str(), "delegate_sign");
            self.open_ssh_network(&parent.id, labels).await?;
            Ok(SshAccessResponse {
                grant_id: parent.id,
                sign: sign_resp,
            })
        }
    }

    /// Handles auto-approved `metrics-scrape` access requests.
    ///
    /// No PASETO approval token is required, but target allowlist, reason,
    /// duration cap, concurrent target cap, and hourly rate limit are strictly
    /// enforced before persisting the grant and applying its per-target pod label.
    pub async fn request_metrics_scrape(
        &self,
        mut peer: PeerIdentity,
        req: MetricsScrapeRequest,
    ) -> Result<MetricsScrapeResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_metrics_scrape_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "metrics_scrape", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_metrics_scrape_inner(
        &self,
        peer: &PeerIdentity,
        req: MetricsScrapeRequest,
    ) -> Result<MetricsScrapeResponse, BrokerError> {
        let ports = self
            .cfg
            .metrics_targets
            .get(&req.target)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                BrokerError::InvalidRequest(format!("unknown metrics target '{}'", req.target))
            })?
            .clone();

        let reason = req.reason.trim();
        if reason.is_empty() {
            return Err(BrokerError::InvalidRequest(
                "reason must not be empty".to_owned(),
            ));
        }
        if reason.chars().count() > MAX_METRICS_REASON_CHARS {
            return Err(BrokerError::InvalidRequest(format!(
                "reason must not exceed {MAX_METRICS_REASON_CHARS} characters"
            )));
        }

        let minutes = req.minutes.unwrap_or(self.cfg.metrics_default_minutes);
        if minutes < 1 || minutes > self.cfg.metrics_max_minutes {
            return Err(BrokerError::InvalidRequest(format!(
                "minutes must be between 1 and {}",
                self.cfg.metrics_max_minutes
            )));
        }

        let now = self.now();
        // Scoped-grant inheritance: when the caller carries a verified lineage matching an
        // active scoped metrics-scrape grant for the exact target, inherit its remaining window.
        let caller_lineage = self.resolve_peer_lineage(peer).await?;
        if let Some(ref caller_lineage) = caller_lineage {
            if let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::MetricsScrape, caller_lineage, now, |g| {
                    g.nodes.iter().any(|t| t == &req.target)
                        || g.metadata.get("target").and_then(serde_json::Value::as_str)
                            == Some(req.target.as_str())
                })
                .await?
            {
                let expires_at =
                    (now + Duration::minutes(i64::from(minutes))).min(parent.expires_at);
                let label_key = self.metrics_label_key(&req.target);
                let namespace = peer.namespace.as_deref().unwrap_or("default");
                let child_entry = ChildPodEntry {
                    pod: peer.pod_uid.clone(),
                    principal: derive_principal(&peer.pod_uid),
                    thread_id: caller_lineage.thread_id.clone(),
                    namespace: Some(namespace.to_owned()),
                    pod_name: peer.pod_name.clone(),
                };
                record_child_pod(&mut parent.metadata, &child_entry)?;
                parent.updated_at = now;
                // Confirm the parent grant is still active and record the child pod BEFORE
                // applying the pod label so a concurrently revoked parent never labels a child pod.
                self.store
                    .write_grant_change(&GrantChange {
                        write: GrantWrite::Update,
                        grant: parent.clone(),
                        event: None,
                        audit: None,
                    })
                    .await
                    .inspect_err(|e| {
                        self.record_grant_write_error_for(
                            GrantKind::MetricsScrape,
                            e,
                            "update_grant",
                        );
                    })?;
                self.cfg
                    .pod_labeler
                    .apply_access_label(
                        namespace,
                        &peer.pod_uid,
                        peer.pod_name.as_deref(),
                        &label_key,
                        "granted",
                    )
                    .await?;
                let event = NewGrantEvent {
                    grant_id: parent.id.clone(),
                    event_type: "delegate_issue".to_owned(),
                    actor: peer.pod_uid.clone(),
                    details: json!({
                        "delegated_from_grant_id": parent.id,
                        "grant_scope": scoped_meta.scope.as_str(),
                        "owner_thread_id": scoped_meta.owner_thread_id,
                        "caller_thread_id": caller_lineage.thread_id,
                        "caller_pod": peer.pod_uid,
                        "target": req.target,
                        "label_key": label_key,
                    }),
                    created_at: now,
                };
                let audit = NewAuditRecord {
                    kind: GrantKind::MetricsScrape.as_str().to_owned(),
                    action: "delegate_issue".to_owned(),
                    pod: Some(peer.pod_uid.clone()),
                    session: Some(req.target.clone()),
                    issuer: Some(parent.issuer.clone()),
                    approver: Some(parent.approver.clone()),
                    result: "ok".to_owned(),
                    details: json!({
                        "delegated_from_grant_id": parent.id,
                        "grant_scope": scoped_meta.scope.as_str(),
                        "owner_thread_id": scoped_meta.owner_thread_id,
                        "caller_thread_id": caller_lineage.thread_id,
                        "caller_pod": peer.pod_uid,
                        "target": req.target,
                        "ports": ports,
                        "label_key": label_key,
                    }),
                    created_at: now,
                };
                if let Err(err) = self
                    .store
                    .write_grant_change(&GrantChange {
                        write: GrantWrite::Update,
                        grant: parent.clone(),
                        event: Some(event),
                        audit: Some(audit),
                    })
                    .await
                {
                    let keep_label = self
                        .active_label_keys(&peer.pod_uid, now)
                        .await
                        .map_or(true, |keys| keys.contains(&label_key));
                    if !keep_label {
                        if let Err(rm_err) = self
                            .cfg
                            .pod_labeler
                            .remove_access_label(
                                namespace,
                                &peer.pod_uid,
                                peer.pod_name.as_deref(),
                                &label_key,
                            )
                            .await
                        {
                            eprintln!(
                                "warning: rollback label removal failed for child pod '{}': {rm_err}",
                                peer.pod_uid
                            );
                        }
                    }
                    return Err(err);
                }
                self.metrics
                    .record_grant(GrantKind::MetricsScrape.as_str(), "delegate_issue");
                return Ok(MetricsScrapeResponse {
                    grant_id: parent.id,
                    target: req.target,
                    ports,
                    expires_at: keywarden_token::format_utc_rfc3339(expires_at).unwrap_or_default(),
                    label_key,
                });
            }
        }

        let active_grants = self
            .store
            .list_active_grants_for_pod(&peer.pod_uid, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("list_active_grants");
            })?;
        let active_targets: BTreeSet<&str> = active_grants
            .iter()
            .filter(|g| g.kind == GrantKind::MetricsScrape)
            .flat_map(|g| g.nodes.iter().map(String::as_str))
            .collect();
        if self.cfg.metrics_max_targets == 0
            || (!active_targets.contains(req.target.as_str())
                && active_targets.len() >= self.cfg.metrics_max_targets)
        {
            return Err(BrokerError::GrantError(format!(
                "metrics-scrape concurrent target limit ({}) reached for pod",
                self.cfg.metrics_max_targets
            )));
        }

        let cutoff = now - Duration::hours(1);
        {
            let mut rates = self.metrics_rate.lock().unwrap_or_else(|e| e.into_inner());
            let entry = rates.entry(peer.pod_uid.clone()).or_default();
            entry.retain(|ts| *ts > cutoff);
            if entry.len() >= self.cfg.metrics_per_hour {
                return Err(BrokerError::GrantError(format!(
                    "metrics-scrape hourly limit ({}) reached for pod",
                    self.cfg.metrics_per_hour
                )));
            }
        }

        let grant_id = generate_grant_id();
        let expires_at = now + Duration::minutes(i64::from(minutes));
        let label_key = self.metrics_label_key(&req.target);
        let namespace = peer.namespace.as_deref().unwrap_or("default");

        let mut metadata = json!({
            "target": req.target,
            "ports": ports,
            "reason": reason,
            "label_key": label_key,
            "namespace": namespace,
            "pod_name": peer.pod_name,
        });
        if let Some(ref lineage) = caller_lineage {
            apply_scope_metadata(
                &mut metadata,
                &ScopedGrantMeta {
                    scope: GrantScope::Thread,
                    owner_thread_id: lineage.thread_id.clone(),
                    target_threads: Vec::new(),
                    owner_ancestor_thread_ids: lineage.all_ancestors(),
                },
            );
        }

        let mut record = GrantRecord {
            id: grant_id.clone(),
            kind: GrantKind::MetricsScrape,
            pod: peer.pod_uid.clone(),
            session: req.target.clone(),
            principal: None,
            key_fingerprint: None,
            nodes: vec![req.target.clone()],
            first_grant_at: now,
            expires_at,
            state: GrantState::Active,
            approver: "auto".to_owned(),
            issuer: "broker".to_owned(),
            serials: Vec::new(),
            metadata,
            created_at: now,
            updated_at: now,
        };

        self.store.insert_grant(&record).await.inspect_err(|_| {
            self.metrics.record_store_error("insert_grant");
        })?;

        if let Err(err) = self
            .cfg
            .pod_labeler
            .apply_access_label(
                namespace,
                &peer.pod_uid,
                peer.pod_name.as_deref(),
                &label_key,
                "granted",
            )
            .await
        {
            record.state = GrantState::Revoked;
            record.updated_at = self.now();
            let _ = self.store.update_grant(&record).await;
            return Err(err);
        }

        {
            let mut rates = self.metrics_rate.lock().unwrap_or_else(|e| e.into_inner());
            let entry = rates.entry(peer.pod_uid.clone()).or_default();
            entry.retain(|ts| *ts > cutoff);
            entry.push(now);
        }

        let _ = self
            .store
            .append_grant_event(&NewGrantEvent {
                grant_id: grant_id.clone(),
                event_type: "issue".to_owned(),
                actor: "auto".to_owned(),
                details: json!({
                    "target": req.target,
                    "ports": ports,
                    "minutes": minutes,
                    "reason": reason,
                    "label_key": label_key,
                }),
                created_at: now,
            })
            .await;

        let _ = self
            .store
            .append_audit(&NewAuditRecord {
                kind: GrantKind::MetricsScrape.as_str().to_owned(),
                action: "issue".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.target.clone()),
                issuer: Some("broker".to_owned()),
                approver: Some("auto".to_owned()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": grant_id,
                    "target": req.target,
                    "ports": ports,
                    "minutes": minutes,
                    "reason": reason,
                    "label_key": label_key,
                }),
                created_at: now,
            })
            .await;

        self.metrics
            .record_grant(GrantKind::MetricsScrape.as_str(), "issue");

        Ok(MetricsScrapeResponse {
            grant_id,
            target: req.target,
            ports,
            expires_at: keywarden_token::format_utc_rfc3339(expires_at).unwrap_or_default(),
            label_key,
        })
    }

    /// Handles owner-approved `db-read` access requests.
    ///
    /// Verifies the PASETO v4.public `db-read` approval token, spends its
    /// single-use nonce, mints an ephemeral PostgreSQL read-only role via
    /// `db-gate`, persists the grant, and writes an audit record.
    pub async fn request_db_read(
        &self,
        mut peer: PeerIdentity,
        req: DbReadRequest,
    ) -> Result<DbReadResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_db_read_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "db_read_grant", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_db_read_inner(
        &self,
        peer: &PeerIdentity,
        req: DbReadRequest,
    ) -> Result<DbReadResponse, BrokerError> {
        let db_gate = self.cfg.db_gate.as_ref().ok_or_else(|| {
            BrokerError::Config("db-gate is not configured on this broker".to_owned())
        })?;

        if req.session.is_empty() || req.session.trim() != req.session {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.tenant.is_empty() || req.tenant.trim() != req.tenant {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }

        let now = self.now();
        if req.token.is_empty() {
            let caller_lineage = self.require_verified_lineage(peer).await?;
            let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::DbRead, &caller_lineage, now, |g| {
                    g.nodes.iter().any(|t| t == &req.tenant)
                })
                .await?
            else {
                return Err(BrokerError::GrantError(format!(
                    "no active scoped db-read grant authorizes this thread for tenant '{}'",
                    req.tenant
                )));
            };
            // Confirm the parent grant is still active BEFORE minting (without adding the child
            // pod yet) so a concurrently revoked parent never mints a database role, and a failed
            // mint never leaves a phantom `child_pods` entry on the parent.
            parent.updated_at = now;
            self.store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::Update,
                    grant: parent.clone(),
                    event: None,
                    audit: None,
                })
                .await
                .inspect_err(|e| {
                    self.record_grant_write_error_for(GrantKind::DbRead, e, "update_grant");
                })?;
            let pod_hash = derive_pod_hash(&peer.pod_uid);
            let mut exclude_parent = BTreeSet::new();
            exclude_parent.insert(parent.id.clone());
            let other_max_exp = self
                .effective_db_read_grant(&peer.pod_uid, &req.tenant, &exclude_parent, now)
                .await?
                .map(|g| g.expires_at);
            let mint_not_after = truncate_to_micros(
                other_max_exp.map_or(parent.expires_at, |exp| exp.max(parent.expires_at)),
            );
            let _mint_guard = self.begin_db_mint(&pod_hash);
            let mint = db_gate.mint(&pod_hash, &req.tenant, mint_not_after).await?;
            // Record the child pod only after the DB mint succeeds so a failed mint (or a failed
            // update when the parent is concurrently revoked) never leaves a phantom `child_pods`
            // entry whose expiry poisons the child pod's own active grant password.
            // Remember whether the child was already recorded so a rollback on a transient store
            // error does not exclude a parent grant that already authorizes this child (L4).
            let child_already_recorded = extract_child_pods(&parent.metadata)
                .iter()
                .any(|c| c.pod == peer.pod_uid);
            let rollback_exclude = if child_already_recorded {
                BTreeSet::new()
            } else {
                exclude_parent.clone()
            };
            let rollback_fallback = if child_already_recorded {
                Some(other_max_exp.map_or(parent.expires_at, |exp| exp.max(parent.expires_at)))
            } else {
                other_max_exp
            };
            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: derive_principal(&peer.pod_uid),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            if let Err(err) = record_child_pod(&mut parent.metadata, &child_entry) {
                self.rollback_delegated_db_mint(
                    db_gate.as_ref(),
                    &peer.pod_uid,
                    &req.tenant,
                    &rollback_exclude,
                    rollback_fallback,
                    mint_not_after,
                    now,
                )
                .await;
                return Err(err);
            }
            parent.updated_at = now;
            let event = NewGrantEvent {
                grant_id: parent.id.clone(),
                event_type: "delegate_issue".to_owned(),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "tenant": req.tenant,
                    "role": mint.role,
                    "group": mint.group,
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::DbRead.as_str().to_owned(),
                action: "delegate_issue".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(parent.issuer.clone()),
                approver: Some(parent.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "tenant": req.tenant,
                    "role": mint.role,
                    "group": mint.group,
                }),
                created_at: now,
            };
            if let Err(err) = self
                .store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::Update,
                    grant: parent.clone(),
                    event: Some(event),
                    audit: Some(audit),
                })
                .await
            {
                self.record_grant_write_error_for(GrantKind::DbRead, &err, "update_grant");
                self.rollback_delegated_db_mint(
                    db_gate.as_ref(),
                    &peer.pod_uid,
                    &req.tenant,
                    &rollback_exclude,
                    rollback_fallback,
                    mint_not_after,
                    now,
                )
                .await;
                return Err(err);
            }
            self.resync_db_role_after_write(
                db_gate.as_ref(),
                &peer.pod_uid,
                &req.tenant,
                mint_not_after,
                now,
                "post-update",
            )
            .await?;
            self.metrics
                .record_grant(GrantKind::DbRead.as_str(), "delegate_issue");
            return Ok(DbReadResponse {
                grant_id: parent.id,
                tenant: req.tenant,
                role: mint.role,
                group: mint.group,
                expires_at: keywarden_token::format_utc_rfc3339(parent.expires_at)
                    .unwrap_or_default(),
            });
        }

        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        opts.max_grant_minutes = self.cfg.max_grant_minutes;

        let verified = match verify_token(&req.token, &self.cfg.issuer_keys, &opts) {
            Ok(v) => v,
            Err(err) => {
                let iss = match &err {
                    TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                    _ => "unknown",
                };
                self.metrics.record_approval_token(iss, "invalid");
                return Err(BrokerError::InvalidToken(err));
            }
        };

        let claims = &verified.claims;
        if claims.kind != TokenKind::DbRead {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_kind");
            return Err(BrokerError::ClaimMismatch(format!(
                "expected db-read token kind, got '{}'",
                claims.kind.as_str()
            )));
        }
        if claims.pod != peer.pod_uid {
            self.metrics
                .record_approval_token(&claims.iss, "pod_mismatch");
            return Err(BrokerError::ClaimMismatch(format!(
                "token pod '{}' does not match caller pod '{}'",
                claims.pod, peer.pod_uid
            )));
        }
        if claims.session != req.session {
            self.metrics
                .record_approval_token(&claims.iss, "session_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token session does not match request session".to_owned(),
            ));
        }
        if claims.tenant.as_deref() != Some(req.tenant.as_str()) {
            self.metrics
                .record_approval_token(&claims.iss, "tenant_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token tenant does not match request tenant".to_owned(),
            ));
        }
        if claims.minutes == 0 {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_minutes");
            return Err(BrokerError::ClaimMismatch(
                "token minutes must be at least 1".to_owned(),
            ));
        }
        if let Some(max_minutes) = self.cfg.max_db_read_minutes {
            if claims.minutes > max_minutes {
                self.metrics
                    .record_approval_token(&claims.iss, "invalid_minutes");
                return Err(BrokerError::ClaimMismatch(format!(
                    "token minutes must be between 1 and {max_minutes}"
                )));
            }
        }
        let expires_at = truncate_to_micros(
            now.checked_add(Duration::minutes(i64::from(claims.minutes)))
                .ok_or_else(|| {
                    self.metrics
                        .record_approval_token(&claims.iss, "invalid_minutes");
                    BrokerError::ClaimMismatch(
                        "token minutes overflows grant expiry timestamp".to_owned(),
                    )
                })?,
        );
        if keywarden_token::format_utc_rfc3339(expires_at).is_err() {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_minutes");
            return Err(BrokerError::ClaimMismatch(
                "token minutes overflows RFC 3339 grant expiry timestamp".to_owned(),
            ));
        }
        let scoped_meta = self.verify_token_thread_scope(peer, claims).await?;

        let grant_id = generate_grant_id();
        let spend = self
            .store
            .spend_nonce(&claims.jti, &grant_id, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("spend_nonce");
            })?;
        match spend {
            SpendOutcome::Spent => {
                self.metrics.record_approval_token(&claims.iss, "valid");
            }
            SpendOutcome::AlreadySpent => {
                self.metrics.record_approval_token(&claims.iss, "spent");
                return Err(BrokerError::TokenSpent);
            }
            SpendOutcome::Cancelled => {
                self.metrics.record_approval_token(&claims.iss, "cancelled");
                return Err(BrokerError::TokenCancelled);
            }
        }

        let pod_hash = derive_pod_hash(&peer.pod_uid);
        let empty_exclude = BTreeSet::new();
        let existing_max_exp = self
            .effective_db_read_grant(&peer.pod_uid, &req.tenant, &empty_exclude, now)
            .await?
            .map(|g| g.expires_at);
        let mint_not_after =
            truncate_to_micros(existing_max_exp.map_or(expires_at, |exp| exp.max(expires_at)));
        let _mint_guard = self.begin_db_mint(&pod_hash);
        let mint = db_gate.mint(&pod_hash, &req.tenant, mint_not_after).await?;

        let mut metadata = json!({
            "tenant": req.tenant,
            "role": mint.role,
            "group": mint.group,
            "jti": claims.jti,
        });
        if let Some(ref scoped) = scoped_meta {
            apply_scope_metadata(&mut metadata, scoped);
        }
        let record = GrantRecord {
            id: grant_id.clone(),
            kind: GrantKind::DbRead,
            pod: peer.pod_uid.clone(),
            session: req.session.clone(),
            principal: Some(mint.role.clone()),
            key_fingerprint: None,
            nodes: vec![req.tenant.clone()],
            first_grant_at: now,
            expires_at,
            state: GrantState::Active,
            approver: claims.approver.clone(),
            issuer: claims.iss.clone(),
            serials: Vec::new(),
            metadata,
            created_at: now,
            updated_at: now,
        };
        if let Err(err) = self.store.insert_grant(&record).await {
            self.metrics.record_store_error("insert_grant");
            let mut exclude_self = BTreeSet::new();
            exclude_self.insert(record.id.clone());
            if let Err(reconcile_err) = self
                .reconcile_db_role(
                    db_gate.as_ref(),
                    &peer.pod_uid,
                    &req.tenant,
                    &exclude_self,
                    mint_not_after,
                    Some(existing_max_exp),
                    now,
                    true,
                )
                .await
            {
                eprintln!(
                    "warning: rollback db-gate reconcile failed for pod '{}' tenant '{}': {reconcile_err}",
                    peer.pod_uid, req.tenant
                );
            }
            return Err(err);
        }
        let resync_res = self
            .resync_db_role_after_write(
                db_gate.as_ref(),
                &peer.pod_uid,
                &req.tenant,
                mint_not_after,
                now,
                "post-insert",
            )
            .await;

        let _ = self
            .store
            .append_grant_event(&NewGrantEvent {
                grant_id: grant_id.clone(),
                event_type: "issue".to_owned(),
                actor: claims.approver.clone(),
                details: json!({
                    "tenant": req.tenant,
                    "role": mint.role,
                    "group": mint.group,
                    "minutes": claims.minutes,
                    "issuer": claims.iss,
                }),
                created_at: now,
            })
            .await;

        let _ = self
            .store
            .append_audit(&NewAuditRecord {
                kind: GrantKind::DbRead.as_str().to_owned(),
                action: "issue".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session.clone()),
                issuer: Some(claims.iss.clone()),
                approver: Some(claims.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": grant_id,
                    "tenant": req.tenant,
                    "role": mint.role,
                    "group": mint.group,
                    "minutes": claims.minutes,
                }),
                created_at: now,
            })
            .await;

        self.metrics
            .record_grant(GrantKind::DbRead.as_str(), "issue");

        resync_res?;

        Ok(DbReadResponse {
            grant_id,
            tenant: req.tenant,
            role: mint.role,
            group: mint.group,
            expires_at: keywarden_token::format_utc_rfc3339(expires_at).unwrap_or_default(),
        })
    }

    /// Executes a read-only SQL query via `db-gate` when the calling pod holds
    /// an active, non-expired `db-read` grant for `req.tenant`.
    pub async fn query_db_read(
        &self,
        mut peer: PeerIdentity,
        req: DbReadQueryRequest,
    ) -> Result<DbReadQueryResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.query_db_read_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "db_read_query", t0.elapsed().as_secs_f64());
        res
    }

    async fn query_db_read_inner(
        &self,
        peer: &PeerIdentity,
        req: DbReadQueryRequest,
    ) -> Result<DbReadQueryResponse, BrokerError> {
        let db_gate = self.cfg.db_gate.as_ref().ok_or_else(|| {
            BrokerError::Config("db-gate is not configured on this broker".to_owned())
        })?;

        if req.tenant.is_empty() || req.tenant.trim() != req.tenant {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.sql.trim().is_empty() {
            return Err(BrokerError::InvalidRequest(
                "sql must not be empty".to_owned(),
            ));
        }

        let now = self.now();
        let active_grants = self.store.list_active_grants(now).await.inspect_err(|_| {
            self.metrics.record_store_error("list_active_grants");
        })?;

        let own_grant = active_grants
            .iter()
            .filter(|g| {
                g.kind == GrantKind::DbRead
                    && g.state == GrantState::Active
                    && g.expires_at > now
                    && g.pod == peer.pod_uid
                    && g.nodes.iter().any(|t| t == &req.tenant)
            })
            .max_by_key(|g| g.expires_at);

        let delegated_grants: Vec<&GrantRecord> = active_grants
            .iter()
            .filter(|g| {
                g.kind == GrantKind::DbRead
                    && g.state == GrantState::Active
                    && g.expires_at > now
                    && g.pod != peer.pod_uid
                    && g.nodes.iter().any(|t| t == &req.tenant)
                    && extract_child_pods(&g.metadata)
                        .iter()
                        .any(|c| c.pod == peer.pod_uid)
            })
            .collect();

        let best_expiry = if let Some(own) = own_grant {
            // Caller holds its own active grant: authorise without requiring a Kubernetes lineage
            // lookup. Only include recorded delegated grants when deriving the role password, never
            // an unrecorded scoped grant.
            let delegated_max = delegated_grants.iter().map(|g| g.expires_at).max();
            Some(delegated_max.map_or(own.expires_at, |d| own.expires_at.max(d)))
        } else if !delegated_grants.is_empty() {
            // Caller relies on a recorded delegated grant: verify current thread lineage against
            // any recorded grant, then derive the password/expiry from the longest recorded active
            // delegated grant (matching what the PostgreSQL role was minted with).
            let lineage = self.resolve_peer_lineage(peer).await?;
            lineage.and_then(|lin| {
                let authorized = delegated_grants.iter().any(|g| {
                    parse_scope_metadata(&g.metadata).is_some_and(|meta| meta.authorizes(&lin))
                });
                if authorized {
                    delegated_grants.iter().map(|g| g.expires_at).max()
                } else {
                    None
                }
            })
        } else {
            None
        };

        let not_after = best_expiry.ok_or_else(|| {
            BrokerError::GrantError(format!(
                "no active db-read grant for tenant '{}'",
                req.tenant
            ))
        })?;

        let pod_hash = derive_pod_hash(&peer.pod_uid);
        let result = db_gate
            .query(&pod_hash, &req.tenant, not_after, &req.sql)
            .await?;
        let bytes = serde_json::to_vec(&result.rows)
            .map(|v| v.len())
            .unwrap_or(0);

        Ok(DbReadQueryResponse {
            columns: result.columns,
            rows: result.rows,
            truncated: result.truncated,
            bytes,
        })
    }

    /// Handles owner-approved `cloudwarden-secret` delivery requests.
    ///
    /// Verifies the secondary ServiceAccount token when configured, validates
    /// the PASETO v4.public `cloudwarden-secret` approval token against the
    /// caller pod and requested project, keys, and action, spends its
    /// single-use nonce, relays the request to `secrets-gate`, and writes an
    /// audit record without storing secret values or pod tokens.
    pub async fn request_cloudwarden_secret(
        &self,
        mut peer: PeerIdentity,
        req: CloudwardenSecretRequest,
    ) -> Result<CloudwardenSecretResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_cloudwarden_secret_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "cloudwarden_secret", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_cloudwarden_secret_inner(
        &self,
        peer: &PeerIdentity,
        req: CloudwardenSecretRequest,
    ) -> Result<CloudwardenSecretResponse, BrokerError> {
        let secrets_gate = self.cfg.secrets_gate.as_ref().ok_or_else(|| {
            BrokerError::Config("secrets-gate is not configured on this broker".to_owned())
        })?;

        if req.session.is_empty() || req.session.trim() != req.session {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.project.is_empty() || req.project.trim() != req.project {
            return Err(BrokerError::InvalidRequest(
                "project must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.keys.is_empty() {
            return Err(BrokerError::InvalidRequest(
                "keys must not be empty".to_owned(),
            ));
        }
        if req.pod_token.is_empty() {
            return Err(BrokerError::InvalidRequest(
                "pod_token must not be empty".to_owned(),
            ));
        }

        let now = self.now();
        if req.token.is_empty() {
            let caller_lineage = self.require_verified_lineage(peer).await?;
            let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::CloudwardenSecret, &caller_lineage, now, |g| {
                    g.metadata
                        .get("secret_claim")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|claim| {
                            verify_cloudwarden_secret_claim(
                                claim,
                                req.action,
                                &req.project,
                                &req.keys,
                            )
                            .is_ok()
                        })
                })
                .await?
            else {
                return Err(BrokerError::GrantError(
                    "no active scoped cloudwarden-secret grant authorizes this thread for the requested secret"
                        .to_owned(),
                ));
            };
            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: derive_principal(&peer.pod_uid),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            record_child_pod(&mut parent.metadata, &child_entry)?;
            parent.updated_at = now;
            // Confirm the parent grant is still active BEFORE executing any secret read or write.
            self.store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::Update,
                    grant: parent.clone(),
                    event: None,
                    audit: None,
                })
                .await
                .inspect_err(|e| {
                    self.record_grant_write_error_for(
                        GrantKind::CloudwardenSecret,
                        e,
                        "update_grant",
                    );
                })?;
            let relay_req = SecretRelayRequest {
                action: req.action,
                project: req.project.clone(),
                keys: req.keys.clone(),
                pod_token: req.pod_token,
                values: req.values,
            };
            let relay = secrets_gate.relay(&relay_req).await?;
            let action_label = match req.action {
                SecretAction::Read => "read",
                SecretAction::Write => "write",
            };
            let event = NewGrantEvent {
                grant_id: parent.id.clone(),
                event_type: format!("delegate_{action_label}"),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "project": req.project,
                    "keys": req.keys,
                    "written": relay.written,
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::CloudwardenSecret.as_str().to_owned(),
                action: format!("delegate_{action_label}"),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(parent.issuer.clone()),
                approver: Some(parent.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "project": req.project,
                    "keys": req.keys,
                    "written": relay.written,
                }),
                created_at: now,
            };
            if self.store.append_grant_event(&event).await.is_err() {
                self.metrics.record_audit_write_failure("grant_event");
            }
            if self.store.append_audit(&audit).await.is_err() {
                self.metrics.record_audit_write_failure("audit");
            }
            self.metrics
                .record_grant(GrantKind::CloudwardenSecret.as_str(), action_label);
            return Ok(CloudwardenSecretResponse {
                action: relay.action,
                project: relay.project,
                secrets: relay.secrets,
                written: relay.written,
            });
        }

        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        opts.max_grant_minutes = self.cfg.max_grant_minutes;

        let verified = match verify_token(&req.token, &self.cfg.issuer_keys, &opts) {
            Ok(v) => v,
            Err(err) => {
                let iss = match &err {
                    TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                    _ => "unknown",
                };
                self.metrics.record_approval_token(iss, "invalid");
                return Err(BrokerError::InvalidToken(err));
            }
        };

        let claims = &verified.claims;
        if claims.kind != TokenKind::CloudwardenSecret {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_kind");
            return Err(BrokerError::ClaimMismatch(format!(
                "expected cloudwarden-secret token kind, got '{}'",
                claims.kind.as_str()
            )));
        }
        if claims.pod != peer.pod_uid {
            self.metrics
                .record_approval_token(&claims.iss, "pod_mismatch");
            return Err(BrokerError::ClaimMismatch(format!(
                "token pod '{}' does not match caller pod '{}'",
                claims.pod, peer.pod_uid
            )));
        }
        if claims.session != req.session {
            self.metrics
                .record_approval_token(&claims.iss, "session_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token session does not match request session".to_owned(),
            ));
        }
        if claims.minutes == 0 || claims.minutes > self.cfg.max_grant_minutes {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_minutes");
            return Err(BrokerError::ClaimMismatch(format!(
                "token minutes must be between 1 and {}",
                self.cfg.max_grant_minutes
            )));
        }

        let secret_claim = claims.secret.as_deref().ok_or_else(|| {
            self.metrics
                .record_approval_token(&claims.iss, "secret_mismatch");
            BrokerError::ClaimMismatch("cloudwarden-secret token missing secret claim".to_owned())
        })?;
        if let Err(err) =
            verify_cloudwarden_secret_claim(secret_claim, req.action, &req.project, &req.keys)
        {
            self.metrics
                .record_approval_token(&claims.iss, "secret_mismatch");
            return Err(err);
        }
        let scoped_meta = self.verify_token_thread_scope(peer, claims).await?;

        let grant_id = generate_grant_id();
        let spend = self
            .store
            .spend_nonce(&claims.jti, &grant_id, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("spend_nonce");
            })?;
        match spend {
            SpendOutcome::Spent => {
                self.metrics.record_approval_token(&claims.iss, "valid");
            }
            SpendOutcome::AlreadySpent => {
                self.metrics.record_approval_token(&claims.iss, "spent");
                return Err(BrokerError::TokenSpent);
            }
            SpendOutcome::Cancelled => {
                self.metrics.record_approval_token(&claims.iss, "cancelled");
                return Err(BrokerError::TokenCancelled);
            }
        }

        let relay_req = SecretRelayRequest {
            action: req.action,
            project: req.project.clone(),
            keys: req.keys.clone(),
            pod_token: req.pod_token,
            values: req.values,
        };
        let relay = secrets_gate.relay(&relay_req).await?;

        let action_label = match req.action {
            SecretAction::Read => "read",
            SecretAction::Write => "write",
        };
        if let Some(ref scoped) = scoped_meta {
            let expires_at = now + Duration::minutes(i64::from(claims.minutes));
            let mut metadata = json!({
                "secret_claim": secret_claim,
                "action": action_label,
                "project": req.project,
                "keys": req.keys,
                "jti": claims.jti,
            });
            apply_scope_metadata(&mut metadata, scoped);
            let record = GrantRecord {
                id: grant_id.clone(),
                kind: GrantKind::CloudwardenSecret,
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                principal: None,
                key_fingerprint: None,
                nodes: vec![secret_claim.to_owned()],
                first_grant_at: now,
                expires_at,
                state: GrantState::Active,
                approver: claims.approver.clone(),
                issuer: claims.iss.clone(),
                serials: Vec::new(),
                metadata,
                created_at: now,
                updated_at: now,
            };
            self.store.insert_grant(&record).await.inspect_err(|_| {
                self.metrics.record_store_error("insert_grant");
            })?;
        }
        let _ = self
            .store
            .append_audit(&NewAuditRecord {
                kind: GrantKind::CloudwardenSecret.as_str().to_owned(),
                action: action_label.to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(claims.iss.clone()),
                approver: Some(claims.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": grant_id,
                    "project": req.project,
                    "keys": req.keys,
                    "written": relay.written,
                    "jti": claims.jti,
                }),
                created_at: now,
            })
            .await;

        self.metrics
            .record_grant(GrantKind::CloudwardenSecret.as_str(), action_label);

        Ok(CloudwardenSecretResponse {
            action: relay.action,
            project: relay.project,
            secrets: relay.secrets,
            written: relay.written,
        })
    }

    /// Handles owner-approved `gws-token` minting requests.
    ///
    /// Verifies the secondary ServiceAccount token when configured, validates
    /// the PASETO v4.public `gws-token` approval token against the caller pod,
    /// account, and scope, spends its single-use nonce, mints a short-lived
    /// Google Workspace access token via `gws-gate`, and writes an audit record
    /// without storing the access token.
    pub async fn request_gws_token(
        &self,
        mut peer: PeerIdentity,
        req: GwsTokenRequest,
    ) -> Result<GwsTokenResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_gws_token_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "gws_token", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_gws_token_inner(
        &self,
        peer: &PeerIdentity,
        req: GwsTokenRequest,
    ) -> Result<GwsTokenResponse, BrokerError> {
        let gws_gate = self.cfg.gws_gate.as_ref().ok_or_else(|| {
            BrokerError::Config("gws-gate is not configured on this broker".to_owned())
        })?;

        if req.session.is_empty() || req.session.trim() != req.session {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.account.is_empty() || req.account.trim() != req.account {
            return Err(BrokerError::InvalidRequest(
                "account must be non-empty and trimmed".to_owned(),
            ));
        }

        let now = self.now();
        if req.token.is_empty() {
            let caller_lineage = self.require_verified_lineage(peer).await?;
            let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::GwsToken, &caller_lineage, now, |g| {
                    g.metadata
                        .get("account")
                        .and_then(serde_json::Value::as_str)
                        == Some(req.account.as_str())
                        && g.metadata.get("access").and_then(serde_json::Value::as_str)
                            == Some(req.access.as_str())
                })
                .await?
            else {
                return Err(BrokerError::GrantError(format!(
                    "no active scoped gws-token grant authorizes this thread for account '{}' with access '{}'",
                    req.account,
                    req.access.as_str()
                )));
            };
            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: derive_principal(&peer.pod_uid),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            record_child_pod(&mut parent.metadata, &child_entry)?;
            parent.updated_at = now;
            // Confirm the parent grant is still active BEFORE minting a GWS token.
            self.store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::Update,
                    grant: parent.clone(),
                    event: None,
                    audit: None,
                })
                .await
                .inspect_err(|e| {
                    self.record_grant_write_error_for(GrantKind::GwsToken, e, "update_grant");
                })?;
            let mint_req = MintTokenRequest {
                account: req.account.clone(),
                access: req.access,
            };
            let minted = gws_gate.mint_token(&mint_req).await?;
            let expires_at =
                keywarden_token::format_utc_rfc3339(minted.expires_at).unwrap_or_default();
            let event = NewGrantEvent {
                grant_id: parent.id.clone(),
                event_type: "delegate_mint".to_owned(),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "account": req.account,
                    "access": req.access.as_str(),
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::GwsToken.as_str().to_owned(),
                action: "delegate_mint".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(parent.issuer.clone()),
                approver: Some(parent.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "account": req.account,
                    "access": req.access.as_str(),
                    "scopes": minted.scopes,
                    "expires_at": expires_at,
                }),
                created_at: now,
            };
            if self.store.append_grant_event(&event).await.is_err() {
                self.metrics.record_audit_write_failure("grant_event");
            }
            if self.store.append_audit(&audit).await.is_err() {
                self.metrics.record_audit_write_failure("audit");
            }
            self.metrics
                .record_grant(GrantKind::GwsToken.as_str(), "delegate_mint");
            return Ok(GwsTokenResponse {
                account: req.account,
                access: req.access,
                access_token: minted.access_token,
                expires_at,
                scopes: minted.scopes,
            });
        }

        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        opts.max_grant_minutes = self.cfg.max_grant_minutes;

        let verified = match verify_token(&req.token, &self.cfg.issuer_keys, &opts) {
            Ok(v) => v,
            Err(err) => {
                let iss = match &err {
                    TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                    _ => "unknown",
                };
                self.metrics.record_approval_token(iss, "invalid");
                return Err(BrokerError::InvalidToken(err));
            }
        };

        let claims = &verified.claims;
        if claims.kind != TokenKind::GwsToken {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_kind");
            return Err(BrokerError::ClaimMismatch(format!(
                "expected gws-token kind, got '{}'",
                claims.kind.as_str()
            )));
        }
        if claims.pod != peer.pod_uid {
            self.metrics
                .record_approval_token(&claims.iss, "pod_mismatch");
            return Err(BrokerError::ClaimMismatch(format!(
                "token pod '{}' does not match caller pod '{}'",
                claims.pod, peer.pod_uid
            )));
        }
        if claims.session != req.session {
            self.metrics
                .record_approval_token(&claims.iss, "session_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token session does not match request session".to_owned(),
            ));
        }
        if claims.account.as_deref() != Some(req.account.as_str()) {
            self.metrics
                .record_approval_token(&claims.iss, "account_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token account does not match request account".to_owned(),
            ));
        }
        let scope_matches = matches!(
            (claims.scope, req.access),
            (Some(GwsScope::ReadOnly), GwsAccessLevel::ReadOnly)
                | (Some(GwsScope::ReadWrite), GwsAccessLevel::ReadWrite)
        );
        if !scope_matches {
            self.metrics
                .record_approval_token(&claims.iss, "scope_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token scope does not match request access level".to_owned(),
            ));
        }
        if claims.minutes == 0 || claims.minutes > self.cfg.max_grant_minutes {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_minutes");
            return Err(BrokerError::ClaimMismatch(format!(
                "token minutes must be between 1 and {}",
                self.cfg.max_grant_minutes
            )));
        }
        let scoped_meta = self.verify_token_thread_scope(peer, claims).await?;

        let grant_id = generate_grant_id();
        let spend = self
            .store
            .spend_nonce(&claims.jti, &grant_id, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("spend_nonce");
            })?;
        match spend {
            SpendOutcome::Spent => {
                self.metrics.record_approval_token(&claims.iss, "valid");
            }
            SpendOutcome::AlreadySpent => {
                self.metrics.record_approval_token(&claims.iss, "spent");
                return Err(BrokerError::TokenSpent);
            }
            SpendOutcome::Cancelled => {
                self.metrics.record_approval_token(&claims.iss, "cancelled");
                return Err(BrokerError::TokenCancelled);
            }
        }

        let mint_req = MintTokenRequest {
            account: req.account.clone(),
            access: req.access,
        };
        let minted = gws_gate.mint_token(&mint_req).await?;
        let expires_at = keywarden_token::format_utc_rfc3339(minted.expires_at).unwrap_or_default();

        if let Some(ref scoped) = scoped_meta {
            let grant_expires_at = now + Duration::minutes(i64::from(claims.minutes));
            let mut metadata = json!({
                "account": req.account,
                "access": req.access.as_str(),
                "jti": claims.jti,
            });
            apply_scope_metadata(&mut metadata, scoped);
            let record = GrantRecord {
                id: grant_id.clone(),
                kind: GrantKind::GwsToken,
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                principal: None,
                key_fingerprint: None,
                nodes: vec![req.account.clone()],
                first_grant_at: now,
                expires_at: grant_expires_at,
                state: GrantState::Active,
                approver: claims.approver.clone(),
                issuer: claims.iss.clone(),
                serials: Vec::new(),
                metadata,
                created_at: now,
                updated_at: now,
            };
            self.store.insert_grant(&record).await.inspect_err(|_| {
                self.metrics.record_store_error("insert_grant");
            })?;
        }

        let _ = self
            .store
            .append_audit(&NewAuditRecord {
                kind: GrantKind::GwsToken.as_str().to_owned(),
                action: "mint".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(claims.iss.clone()),
                approver: Some(claims.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": grant_id,
                    "account": req.account,
                    "access": req.access.as_str(),
                    "scopes": minted.scopes,
                    "expires_at": expires_at,
                    "jti": claims.jti,
                }),
                created_at: now,
            })
            .await;

        self.metrics
            .record_grant(GrantKind::GwsToken.as_str(), "mint");

        Ok(GwsTokenResponse {
            account: req.account,
            access: req.access,
            access_token: minted.access_token,
            expires_at,
            scopes: minted.scopes,
        })
    }

    /// Verifies an owner-approved `aws-sso-read` PASETO token, spends its single-use
    /// nonce, fetches short-lived read-only AWS SSO temporary credentials through
    /// `keywarden-aws-gate`, and writes an audit record without storing secret values.
    pub async fn request_aws_sso_read(
        &self,
        mut peer: PeerIdentity,
        req: AwsSsoReadRequest,
    ) -> Result<AwsSsoReadResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.request_aws_sso_read_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "aws_sso_read", t0.elapsed().as_secs_f64());
        res
    }

    async fn request_aws_sso_read_inner(
        &self,
        peer: &PeerIdentity,
        req: AwsSsoReadRequest,
    ) -> Result<AwsSsoReadResponse, BrokerError> {
        let aws_gate = self.cfg.aws_gate.as_ref().ok_or_else(|| {
            BrokerError::Config("aws-gate is not configured on this broker".to_owned())
        })?;

        if req.session.is_empty() || req.session.trim() != req.session {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.account_id.is_empty() || req.account_id.trim() != req.account_id {
            return Err(BrokerError::InvalidRequest(
                "account_id must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.role_name.is_empty() || req.role_name.trim() != req.role_name {
            return Err(BrokerError::InvalidRequest(
                "role_name must be non-empty and trimmed".to_owned(),
            ));
        }
        if let Some(ref region) = req.region {
            if region.is_empty() || region.trim() != region {
                return Err(BrokerError::InvalidRequest(
                    "region must be non-empty and trimmed".to_owned(),
                ));
            }
        }

        let now = self.now();
        if req.token.is_empty() {
            let caller_lineage = self.require_verified_lineage(peer).await?;
            let Some((mut parent, scoped_meta)) = self
                .find_scoped_grant(GrantKind::AwsSsoRead, &caller_lineage, now, |g| {
                    let acct_ok = g
                        .metadata
                        .get("account_id")
                        .and_then(serde_json::Value::as_str)
                        == Some(req.account_id.as_str());
                    let role_ok = g
                        .metadata
                        .get("role_name")
                        .and_then(serde_json::Value::as_str)
                        == Some(req.role_name.as_str());
                    let region_ok = match (
                        g.metadata.get("region").and_then(serde_json::Value::as_str),
                        req.region.as_deref(),
                    ) {
                        (Some(grant_region), Some(req_region)) => grant_region == req_region,
                        _ => true,
                    };
                    acct_ok && role_ok && region_ok
                })
                .await?
            else {
                return Err(BrokerError::GrantError(format!(
                    "no active scoped aws-sso-read grant authorizes this thread for account '{}' role '{}'",
                    req.account_id, req.role_name
                )));
            };
            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: derive_principal(&peer.pod_uid),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            record_child_pod(&mut parent.metadata, &child_entry)?;
            parent.updated_at = now;
            // Confirm the parent grant is still active BEFORE minting AWS credentials.
            self.store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::Update,
                    grant: parent.clone(),
                    event: None,
                    audit: None,
                })
                .await
                .inspect_err(|e| {
                    self.record_grant_write_error_for(GrantKind::AwsSsoRead, e, "update_grant");
                })?;
            let effective_region = req.region.clone().or_else(|| {
                parent
                    .metadata
                    .get("region")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            });
            let cred_req = GetCredentialsRequest {
                account_id: req.account_id.clone(),
                role_name: req.role_name.clone(),
                region: effective_region,
            };
            let creds = aws_gate.get_credentials(&cred_req).await?;
            let expires_at =
                keywarden_token::format_utc_rfc3339(creds.expires_at).unwrap_or_default();
            let event = NewGrantEvent {
                grant_id: parent.id.clone(),
                event_type: "delegate_mint".to_owned(),
                actor: peer.pod_uid.clone(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "account_id": req.account_id,
                    "role_name": req.role_name,
                    "region": creds.region,
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::AwsSsoRead.as_str().to_owned(),
                action: "delegate_mint".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(parent.issuer.clone()),
                approver: Some(parent.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "delegated_from_grant_id": parent.id,
                    "grant_scope": scoped_meta.scope.as_str(),
                    "owner_thread_id": scoped_meta.owner_thread_id,
                    "caller_thread_id": caller_lineage.thread_id,
                    "caller_pod": peer.pod_uid,
                    "account_id": req.account_id,
                    "role_name": req.role_name,
                    "region": creds.region,
                    "access_key_id": creds.access_key_id,
                    "expires_at": expires_at,
                }),
                created_at: now,
            };
            if self.store.append_grant_event(&event).await.is_err() {
                self.metrics.record_audit_write_failure("grant_event");
            }
            if self.store.append_audit(&audit).await.is_err() {
                self.metrics.record_audit_write_failure("audit");
            }
            self.metrics
                .record_grant(GrantKind::AwsSsoRead.as_str(), "delegate_mint");
            return Ok(AwsSsoReadResponse {
                access_key_id: creds.access_key_id,
                secret_access_key: creds.secret_access_key,
                session_token: creds.session_token,
                expires_at,
                region: creds.region,
                account_id: req.account_id,
                role_name: req.role_name,
            });
        }

        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        opts.max_grant_minutes = self.cfg.max_grant_minutes;

        let verified = match verify_token(&req.token, &self.cfg.issuer_keys, &opts) {
            Ok(v) => v,
            Err(err) => {
                let iss = match &err {
                    TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                    _ => "unknown",
                };
                self.metrics.record_approval_token(iss, "invalid");
                return Err(BrokerError::InvalidToken(err));
            }
        };

        let claims = &verified.claims;
        if claims.kind != TokenKind::AwsSsoRead {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_kind");
            return Err(BrokerError::ClaimMismatch(format!(
                "expected aws-sso-read kind, got '{}'",
                claims.kind.as_str()
            )));
        }
        if claims.pod != peer.pod_uid {
            self.metrics
                .record_approval_token(&claims.iss, "pod_mismatch");
            return Err(BrokerError::ClaimMismatch(format!(
                "token pod '{}' does not match caller pod '{}'",
                claims.pod, peer.pod_uid
            )));
        }
        if claims.session != req.session {
            self.metrics
                .record_approval_token(&claims.iss, "session_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token session does not match request session".to_owned(),
            ));
        }
        if claims.aws_account_id.as_deref() != Some(req.account_id.as_str()) {
            self.metrics
                .record_approval_token(&claims.iss, "account_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token aws_account_id does not match request account_id".to_owned(),
            ));
        }
        if claims.aws_role.as_deref() != Some(req.role_name.as_str()) {
            self.metrics
                .record_approval_token(&claims.iss, "role_mismatch");
            return Err(BrokerError::ClaimMismatch(
                "token aws_role does not match request role_name".to_owned(),
            ));
        }
        if let Some(ref token_region) = claims.aws_region {
            if let Some(ref req_region) = req.region {
                if req_region != token_region {
                    self.metrics
                        .record_approval_token(&claims.iss, "region_mismatch");
                    return Err(BrokerError::ClaimMismatch(
                        "token aws_region does not match request region".to_owned(),
                    ));
                }
            }
        }
        if claims.minutes == 0 || claims.minutes > self.cfg.max_grant_minutes {
            self.metrics
                .record_approval_token(&claims.iss, "invalid_minutes");
            return Err(BrokerError::ClaimMismatch(format!(
                "token minutes must be between 1 and {}",
                self.cfg.max_grant_minutes
            )));
        }
        let scoped_meta = self.verify_token_thread_scope(peer, claims).await?;

        let grant_id = generate_grant_id();
        let spend = self
            .store
            .spend_nonce(&claims.jti, &grant_id, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("spend_nonce");
            })?;
        match spend {
            SpendOutcome::Spent => {
                self.metrics.record_approval_token(&claims.iss, "valid");
            }
            SpendOutcome::AlreadySpent => {
                self.metrics.record_approval_token(&claims.iss, "spent");
                return Err(BrokerError::TokenSpent);
            }
            SpendOutcome::Cancelled => {
                self.metrics.record_approval_token(&claims.iss, "cancelled");
                return Err(BrokerError::TokenCancelled);
            }
        }

        let effective_region = req.region.clone().or_else(|| claims.aws_region.clone());
        let cred_req = GetCredentialsRequest {
            account_id: req.account_id.clone(),
            role_name: req.role_name.clone(),
            region: effective_region,
        };
        let creds = aws_gate.get_credentials(&cred_req).await?;
        let expires_at = keywarden_token::format_utc_rfc3339(creds.expires_at).unwrap_or_default();

        if let Some(ref scoped) = scoped_meta {
            let grant_expires_at = now + Duration::minutes(i64::from(claims.minutes));
            let mut metadata = json!({
                "account_id": req.account_id,
                "role_name": req.role_name,
                "jti": claims.jti,
            });
            if let Some(ref reg) = claims.aws_region {
                metadata["region"] = json!(reg);
            }
            apply_scope_metadata(&mut metadata, scoped);
            let record = GrantRecord {
                id: grant_id.clone(),
                kind: GrantKind::AwsSsoRead,
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                principal: None,
                key_fingerprint: None,
                nodes: vec![format!("{}:{}", req.account_id, req.role_name)],
                first_grant_at: now,
                expires_at: grant_expires_at,
                state: GrantState::Active,
                approver: claims.approver.clone(),
                issuer: claims.iss.clone(),
                serials: Vec::new(),
                metadata,
                created_at: now,
                updated_at: now,
            };
            self.store.insert_grant(&record).await.inspect_err(|_| {
                self.metrics.record_store_error("insert_grant");
            })?;
        }

        let _ = self
            .store
            .append_audit(&NewAuditRecord {
                kind: GrantKind::AwsSsoRead.as_str().to_owned(),
                action: "mint".to_owned(),
                pod: Some(peer.pod_uid.clone()),
                session: Some(req.session),
                issuer: Some(claims.iss.clone()),
                approver: Some(claims.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": grant_id,
                    "account_id": req.account_id,
                    "role_name": req.role_name,
                    "region": creds.region,
                    "access_key_id": creds.access_key_id,
                    "expires_at": expires_at,
                    "jti": claims.jti,
                }),
                created_at: now,
            })
            .await;

        self.metrics
            .record_grant(GrantKind::AwsSsoRead.as_str(), "mint");

        Ok(AwsSsoReadResponse {
            access_key_id: creds.access_key_id,
            secret_access_key: creds.secret_access_key,
            session_token: creds.session_token,
            expires_at,
            region: creds.region,
            account_id: req.account_id,
            role_name: req.role_name,
        })
    }

    /// Revokes active access grants of `req.kind` (optionally filtered by `req.target`)
    /// for the calling pod and removes only the specific access labels owned by those grants.
    pub async fn revoke_access(
        &self,
        mut peer: PeerIdentity,
        req: RevokeAccessRequest,
    ) -> Result<RevokeAccessResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let res = self.revoke_access_inner(&peer, req).await;
        self.metrics
            .observe_request("broker", "revoke_access", t0.elapsed().as_secs_f64());
        res
    }

    async fn revoke_access_inner(
        &self,
        peer: &PeerIdentity,
        req: RevokeAccessRequest,
    ) -> Result<RevokeAccessResponse, BrokerError> {
        let kind = GrantKind::parse(&req.kind).map_err(|_| {
            BrokerError::InvalidRequest(format!("unknown access kind '{}'", req.kind))
        })?;
        let now = self.now();
        let active_grants = self
            .store
            .list_active_grants_for_pod(&peer.pod_uid, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("list_active_grants");
            })?;

        let mut to_revoke = Vec::new();
        let mut still_needed_labels = BTreeSet::new();
        for grant in active_grants {
            let matches_kind = grant.kind == kind;
            let matches_target = req
                .target
                .as_deref()
                .is_none_or(|t| grant.nodes.iter().any(|n| n == t));
            if matches_kind && matches_target {
                to_revoke.push(grant);
            } else {
                for key in self.label_keys_for_grant(&grant) {
                    still_needed_labels.insert(key);
                }
            }
        }

        match self.inherited_ssh_label_keys(&peer.pod_uid, now).await {
            Ok(keys) => still_needed_labels.extend(keys),
            // Less access is the safe side: the revoke goes on and removes the labels.
            Err(_) => self.metrics.record_store_error("list_active_scoped_grants"),
        }

        let namespace = peer.namespace.as_deref().unwrap_or("default");
        let mut labels_to_remove = BTreeSet::new();
        let mut child_pods_revoked: Vec<(ChildPodEntry, Vec<String>)> = Vec::new();
        let mut revoked_db_grants: Vec<GrantRecord> = Vec::new();
        let mut revoked_db_ids: BTreeSet<String> = BTreeSet::new();
        let mut revoked_count = 0usize;
        let mut started = 0usize;

        let loop_result: Result<(), BrokerError> = async {
            for listed in &to_revoke {
                started += 1;
                // Revoke by ID so the store reads the serials under the row lock and tombstones
                // every one. Never write back the listed copy: its serial list can be stale.
                let event = NewGrantEvent {
                    grant_id: listed.id.clone(),
                    event_type: "revoke".to_owned(),
                    actor: peer.pod_uid.clone(),
                    details: json!({
                        "targets": listed.nodes,
                    }),
                    created_at: now,
                };
                let audit = NewAuditRecord {
                    kind: kind.as_str().to_owned(),
                    action: "revoke".to_owned(),
                    pod: Some(peer.pod_uid.clone()),
                    session: Some(listed.session.clone()),
                    issuer: Some("broker".to_owned()),
                    approver: Some(peer.pod_uid.clone()),
                    result: "ok".to_owned(),
                    details: json!({
                        "grant_id": listed.id,
                        "targets": listed.nodes,
                    }),
                    created_at: now,
                };
                const REASON: &str = "caller requested revoke";
                let combined = self
                    .store
                    .revoke_grant(
                        &listed.id,
                        &peer.pod_uid,
                        now,
                        REASON,
                        Some(&event),
                        Some(&audit),
                    )
                    .await;
                let revoked = match combined {
                    Ok(revoked) => revoked,
                    Err(err) => {
                        self.record_grant_write_error_for(kind, &err, "revoke_grant");
                        if err.is_retryable() {
                            return Err(err);
                        }
                        // Fail closed toward less access: the revoke must land even when the
                        // event or audit part fails. Revoke alone, then try the audit trail on
                        // a best-effort basis.
                        let revoked = self
                            .store
                            .revoke_grant(&listed.id, &peer.pod_uid, now, REASON, None, None)
                            .await
                            .inspect_err(|e| {
                                self.record_grant_write_error_for(kind, e, "revoke_grant");
                            })?;
                        if revoked.is_some() {
                            if self.store.append_grant_event(&event).await.is_err() {
                                self.metrics.record_audit_write_failure("grant_event");
                            }
                            if self.store.append_audit(&audit).await.is_err() {
                                self.metrics.record_audit_write_failure("audit");
                            }
                        }
                        revoked
                    }
                };
                let Some(grant) = revoked else {
                    // Another path revoked this grant first and wrote its tombstones, or a retry
                    // repeated a committed statement. That path never removes labels, so remove
                    // them here (for both the owning pod and any recorded child pods). Do not
                    // count the grant and write no event or audit.
                    let listed_labels = self.label_keys_for_grant(listed);
                    for key in &listed_labels {
                        labels_to_remove.insert(key.clone());
                    }
                    for child in extract_child_pods(&listed.metadata) {
                        child_pods_revoked.push((child, listed_labels.clone()));
                    }
                    if kind == GrantKind::DbRead {
                        revoked_db_ids.insert(listed.id.clone());
                        revoked_db_grants.push(listed.clone());
                    }
                    continue;
                };
                let grant_labels = self.label_keys_for_grant(&grant);
                for key in &grant_labels {
                    labels_to_remove.insert(key.clone());
                }
                // `Store::revoke_grant` atomically emits `grant:<id>:child-pod:<child_pod>`
                // tombstones for SSH grants under the row lock; collect children here for
                // label removal and DB role drop cleanup.
                for child in extract_child_pods(&grant.metadata) {
                    child_pods_revoked.push((child, grant_labels.clone()));
                }
                if kind == GrantKind::DbRead {
                    revoked_db_ids.insert(grant.id.clone());
                    revoked_db_grants.push(grant);
                }
                self.metrics.record_grant(kind.as_str(), "revoke");
                revoked_count += 1;
            }
            Ok(())
        }
        .await;

        if let Err(err) = loop_result {
            // The failed grant and every grant after it can still be active. Keep their labels,
            // even when an earlier grant shares the same label key.
            let mut keep = still_needed_labels.clone();
            for pending in to_revoke.iter().skip(started.saturating_sub(1)) {
                keep.extend(self.label_keys_for_grant(pending));
            }
            // A later grant failed. The earlier grants stay revoked and a retry will not list
            // them again, so remove their labels now, best effort. Return the error so the
            // caller retries the rest.
            for label_key in labels_to_remove {
                if !keep.contains(&label_key) {
                    if let Err(label_err) = self
                        .cfg
                        .pod_labeler
                        .remove_access_label(
                            namespace,
                            &peer.pod_uid,
                            peer.pod_name.as_deref(),
                            &label_key,
                        )
                        .await
                    {
                        // The crate has no logging framework: use stderr, as spool.rs does.
                        eprintln!(
                            "warning: label removal failed after a failed revoke_access \
                             (label {label_key}): {label_err}"
                        );
                    }
                }
            }
            if let Err(child_err) = self
                .remove_revoked_child_labels(&child_pods_revoked, namespace, now)
                .await
            {
                eprintln!(
                    "warning: child label removal failed after a failed revoke_access: {child_err}"
                );
            }
            return Err(err);
        }

        let mut first_cleanup_err: Option<BrokerError> = None;
        for label_key in labels_to_remove {
            if !still_needed_labels.contains(&label_key) {
                if let Err(err) = self
                    .cfg
                    .pod_labeler
                    .remove_access_label(
                        namespace,
                        &peer.pod_uid,
                        peer.pod_name.as_deref(),
                        &label_key,
                    )
                    .await
                {
                    if first_cleanup_err.is_none() {
                        first_cleanup_err = Some(err);
                    } else {
                        eprintln!(
                            "warning: additional parent label removal failed (label {label_key}): {err}"
                        );
                    }
                }
            }
        }

        if let Err(err) = self
            .remove_revoked_child_labels(&child_pods_revoked, namespace, now)
            .await
        {
            if first_cleanup_err.is_none() {
                first_cleanup_err = Some(err);
            } else {
                eprintln!("warning: additional child label removal failed: {err}");
            }
        }

        if kind == GrantKind::DbRead && !revoked_db_grants.is_empty() {
            match tokio::time::timeout(
                DB_REVOKE_CLEANUP_BUDGET,
                self.cleanup_db_roles_for_revoked_grants(&revoked_db_grants, &revoked_db_ids, now),
            )
            .await
            {
                Ok(None) => {}
                Ok(Some(err)) => {
                    if first_cleanup_err.is_none() {
                        first_cleanup_err = Some(err);
                    } else {
                        eprintln!("warning: additional db-gate role cleanup failed: {err}");
                    }
                }
                Err(_) => {
                    eprintln!(
                        "warning: db-gate role cleanup after revoke_access exceeded {}ms budget; sweep will retry",
                        DB_REVOKE_CLEANUP_BUDGET.as_millis()
                    );
                }
            }
        }

        if let Some(err) = first_cleanup_err {
            return Err(err);
        }

        Ok(RevokeAccessResponse { revoked_count })
    }

    /// Removes access labels from child pods of revoked grants after verifying each child pod
    /// does not hold its own active grant requiring the same label key.
    async fn remove_revoked_child_labels(
        &self,
        child_pods_revoked: &[(ChildPodEntry, Vec<String>)],
        default_namespace: &str,
        now: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        let mut by_child: BTreeMap<&str, (&ChildPodEntry, BTreeSet<&str>)> = BTreeMap::new();
        for (child, labels) in child_pods_revoked {
            if labels.is_empty() {
                continue;
            }
            let entry = by_child
                .entry(child.pod.as_str())
                .or_insert_with(|| (child, BTreeSet::new()));
            for label in labels {
                entry.1.insert(label.as_str());
            }
        }

        let mut first_err: Option<BrokerError> = None;
        for (child_pod, (child, labels)) in by_child {
            let child_needed = match self.active_label_keys(child_pod, now).await {
                Ok(keys) => keys,
                Err(err) => {
                    self.metrics.record_store_error("list_active_grants");
                    if first_err.is_none() {
                        first_err = Some(err);
                    } else {
                        eprintln!(
                            "warning: failed to check active labels for child pod '{child_pod}': {err}"
                        );
                    }
                    continue;
                }
            };
            let child_ns = child.namespace.as_deref().unwrap_or(default_namespace);
            for label_key in labels {
                if child_needed.contains(label_key) {
                    continue;
                }
                match self
                    .cfg
                    .pod_labeler
                    .remove_access_label(child_ns, child_pod, child.pod_name.as_deref(), label_key)
                    .await
                {
                    Ok(()) | Err(BrokerError::ClaimMismatch(_)) => {}
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        } else {
                            eprintln!(
                                "warning: failed to remove label '{label_key}' from child pod '{child_pod}': {err}"
                            );
                        }
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Sets the network labels of the active SSH grants again, then removes pod access labels that
    /// no active grant of the pod needs any more.
    ///
    /// The removal repairs two cases that `revoke_access` cannot: the commit reply of a revoke was lost,
    /// and a label removal failed on the success path so a retry does not list the grant again.
    /// Each run reads at most [`LABEL_SWEEP_BATCH`] grants that ended in the last
    /// [`LABEL_SWEEP_LOOKBACK`], continuing after the last grant of the previous run. For each
    /// pod it reads the active grants and removes only label keys that none of them needs.
    /// After a removal it reads again and puts the label back if a new grant needs it. A store
    /// error or labeler error leaves the grant retryable, is counted, and does not advance the
    /// cursor past that grant. The sweep takes no lock beyond the short reads of the store.
    /// Returns the number of removal calls made (a call for an absent label is a no-op on the pod).
    pub async fn sweep_stale_labels(&self) -> Result<usize, BrokerError> {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        self.sweep_stale_labels_with_shutdown(rx).await
    }

    async fn effective_db_read_grant(
        &self,
        pod_uid: &str,
        tenant: &str,
        exclude_ids: &BTreeSet<String>,
        now: OffsetDateTime,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        let grants = self
            .store
            .list_active_db_read_grants_for_target(pod_uid, tenant, now)
            .await
            .inspect_err(|_| {
                self.metrics
                    .record_store_error("list_active_db_read_grants_for_target");
            })?;
        Ok(select_effective_db_read_grant(&grants, pod_uid, tenant, exclude_ids, now).cloned())
    }

    /// Re-syncs the PostgreSQL role immediately after a direct `insert_grant` or delegated
    /// `child_pods` update commits.
    ///
    /// Runs `reconcile_db_role` unconditionally (`skip_mint_if_cutoff_lte_active = false`) so
    /// that even if another concurrent mint overwrote the role between our pre-write mint and our
    /// store commit (e.g., 10h and 1h approvals racing, or `owner_revoke` racing with renewal),
    /// the database role is re-minted to the current effective active expiry or dropped if no
    /// active grant remains.
    ///
    /// Retries transient failures briefly; if all attempts fail, queues `(pod_uid, tenant)` for
    /// unconditional repair on the next `sweep_stale_db_roles` pass and returns the error so the
    /// caller never silently succeeds with a mismatched PostgreSQL role password.
    async fn resync_db_role_after_write(
        &self,
        db_gate: &dyn DbGateTransport,
        pod_uid: &str,
        tenant: &str,
        mint_not_after: OffsetDateTime,
        now: OffsetDateTime,
        phase: &str,
    ) -> Result<(), BrokerError> {
        const RETRY_DELAYS_MS: [u64; 2] = [20, 50];
        let empty_exclude = BTreeSet::new();
        let mut attempt = 0usize;
        loop {
            let check_now = self.now().max(now);
            match self
                .reconcile_db_role(
                    db_gate,
                    pod_uid,
                    tenant,
                    &empty_exclude,
                    mint_not_after,
                    None,
                    check_now,
                    false,
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(reconcile_err) => {
                    if let Some(&delay_ms) = RETRY_DELAYS_MS.get(attempt) {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    eprintln!(
                        "warning: {phase} db-gate re-sync failed for pod '{pod_uid}' tenant '{tenant}' after {} attempts (queued for sweep repair): {reconcile_err}",
                        attempt + 1
                    );
                    let mut pending = self
                        .pending_db_resyncs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    pending.enqueue(pod_uid.to_owned(), tenant.to_owned(), mint_not_after);
                    return Err(reconcile_err);
                }
            }
        }
    }

    fn begin_db_mint(&self, pod_hash: &str) -> InFlightDbMintGuard<'_> {
        if let Ok(mut map) = self.in_flight_db_mints.lock() {
            *map.entry(pod_hash.to_owned()).or_insert(0) += 1;
        }
        InFlightDbMintGuard {
            map: &self.in_flight_db_mints,
            pod_hash: pod_hash.to_owned(),
        }
    }

    /// Reconciles a single `(pod_uid, tenant)` PostgreSQL role against fresh store state.
    ///
    /// Iterates up to `MAX_RECONCILE_ROUNDS` times: reads active grants, performs either a
    /// re-mint or a conditional drop (using `drop_cutoff`), and immediately re-reads active
    /// grants to verify convergence. Store errors during verification are never swallowed, and
    /// if concurrent writes prevent convergence within the bounded rounds, returns an error so
    /// callers retry or queue a sweep repair.
    #[allow(clippy::too_many_arguments)]
    async fn reconcile_db_role(
        &self,
        db_gate: &dyn DbGateTransport,
        pod_uid: &str,
        tenant: &str,
        exclude_ids: &BTreeSet<String>,
        drop_cutoff: OffsetDateTime,
        store_err_fallback: Option<Option<OffsetDateTime>>,
        now: OffsetDateTime,
        skip_mint_if_cutoff_lte_active: bool,
    ) -> Result<usize, BrokerError> {
        const MAX_RECONCILE_ROUNDS: usize = 4;
        let pod_hash = derive_pod_hash(pod_uid);
        let mut current_cutoff = truncate_to_micros(drop_cutoff);
        let mut allow_skip = skip_mint_if_cutoff_lte_active;
        let mut dropped = 0usize;

        for round in 0..MAX_RECONCILE_ROUNDS {
            let read_now = self.now().max(now);
            let desired = match self
                .effective_db_read_grant(pod_uid, tenant, exclude_ids, read_now)
                .await
            {
                Ok(grant) => grant.map(|g| truncate_to_micros(g.expires_at)),
                Err(err) => {
                    if round == 0 {
                        if let Some(fallback) = store_err_fallback {
                            fallback.map(truncate_to_micros)
                        } else {
                            return Err(err);
                        }
                    } else {
                        return Err(err);
                    }
                }
            };

            let applied = match desired {
                Some(target_exp) => {
                    if allow_skip && current_cutoff <= target_exp {
                        return Ok(dropped);
                    }
                    db_gate.mint(&pod_hash, tenant, target_exp).await?;
                    dropped = 0;
                    current_cutoff = current_cutoff.max(target_exp);
                    Some(target_exp)
                }
                None => {
                    let resp = db_gate
                        .drop_tenant_if_valid_until(&pod_hash, tenant, current_cutoff)
                        .await?;
                    dropped += resp.dropped.len();
                    None
                }
            };
            // After the first action, always enforce exact convergence on corrective rounds.
            allow_skip = false;

            let check_now = self.now().max(read_now);
            let observed = self
                .effective_db_read_grant(pod_uid, tenant, exclude_ids, check_now)
                .await?
                .map(|g| truncate_to_micros(g.expires_at));
            if observed == applied {
                return Ok(dropped);
            }
        }

        Err(BrokerError::DbGateUnavailable(format!(
            "db-gate role reconciliation for pod '{pod_uid}' tenant '{tenant}' did not converge after {MAX_RECONCILE_ROUNDS} rounds"
        )))
    }

    /// Rolls back a freshly minted delegated role when recording the child pod fails.
    #[allow(clippy::too_many_arguments)]
    async fn rollback_delegated_db_mint(
        &self,
        db_gate: &dyn DbGateTransport,
        child_pod: &str,
        tenant: &str,
        exclude_parent: &BTreeSet<String>,
        other_max_exp: Option<OffsetDateTime>,
        mint_not_after: OffsetDateTime,
        now: OffsetDateTime,
    ) {
        if let Err(err) = self
            .reconcile_db_role(
                db_gate,
                child_pod,
                tenant,
                exclude_parent,
                mint_not_after,
                Some(other_max_exp),
                now,
                true,
            )
            .await
        {
            eprintln!(
                "warning: rollback db-gate reconcile failed for child pod '{child_pod}' tenant '{tenant}': {err}"
            );
        }
    }

    /// Drops or re-syncs PostgreSQL roles for revoked `db-read` grants (both owning and child
    /// pods) without dropping unrelated tenants on the same pod or newer concurrent renewals.
    async fn cleanup_db_roles_for_revoked_grants(
        &self,
        revoked_db_grants: &[GrantRecord],
        revoked_ids: &BTreeSet<String>,
        now: OffsetDateTime,
    ) -> Option<BrokerError> {
        let db_gate = self.cfg.db_gate.as_ref()?;
        let mut targets: BTreeMap<(String, String), OffsetDateTime> = BTreeMap::new();
        for grant in revoked_db_grants {
            if grant.kind != GrantKind::DbRead {
                continue;
            }
            for tenant in &grant.nodes {
                targets
                    .entry((grant.pod.clone(), tenant.clone()))
                    .and_modify(|exp| {
                        if grant.expires_at > *exp {
                            *exp = grant.expires_at;
                        }
                    })
                    .or_insert(grant.expires_at);
                for child in extract_child_pods(&grant.metadata) {
                    targets
                        .entry((child.pod, tenant.clone()))
                        .and_modify(|exp| {
                            if grant.expires_at > *exp {
                                *exp = grant.expires_at;
                            }
                        })
                        .or_insert(grant.expires_at);
                }
            }
        }
        if targets.is_empty() {
            return None;
        }

        let mut first_err: Option<BrokerError> = None;
        for ((pod_uid, tenant), revoked_max_exp) in targets {
            if let Err(err) = self
                .reconcile_db_role(
                    db_gate.as_ref(),
                    &pod_uid,
                    &tenant,
                    revoked_ids,
                    revoked_max_exp,
                    None,
                    now,
                    false,
                )
                .await
            {
                if first_err.is_none() {
                    first_err = Some(err);
                } else {
                    eprintln!(
                        "warning: additional db-gate role cleanup failed for pod '{pod_uid}' tenant '{tenant}': {err}"
                    );
                }
            }
        }
        first_err
    }

    /// Sweeps expired PostgreSQL roles and retries cleanup for revoked `db-read` grants whose
    /// expiry has not yet passed (plus a short grace window).
    ///
    /// Never passes an active-pod snapshot to `db-gate`, so roles minted concurrently (on this
    /// broker or another node) or belonging to another broker sharing the same PostgreSQL server
    /// are never dropped by snapshot absence. Conditional `drop_tenant_if_valid_until` ensures a
    /// concurrent renewal with a later `VALID UNTIL` is never dropped.
    pub async fn sweep_stale_db_roles(&self) -> Result<usize, BrokerError> {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        self.sweep_stale_db_roles_with_shutdown(rx).await
    }

    /// Runs [`Self::sweep_stale_db_roles`] and stops cleanly between pages and targets when
    /// `shutdown` transitions to `true`.
    pub async fn sweep_stale_db_roles_with_shutdown(
        &self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<usize, BrokerError> {
        let Some(ref db_gate) = self.cfg.db_gate else {
            return Ok(0);
        };
        if *shutdown.borrow() {
            return Ok(0);
        }
        let mut dropped = db_gate.sweep(None).await?.dropped.len();
        if *shutdown.borrow() {
            return Ok(dropped);
        }

        let now = self.now();
        let min_expires_at = now - DB_SWEEP_EXPIRED_GRACE;
        let mut after_id = self
            .db_sweep_cursor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut targets: BTreeMap<(String, String), OffsetDateTime> = BTreeMap::new();
        let mut wrapped = false;

        for _ in 0..DB_SWEEP_MAX_PAGES {
            if *shutdown.borrow() {
                break;
            }
            let batch = self
                .store
                .list_ended_db_read_grants(min_expires_at, &after_id, DB_SWEEP_BATCH)
                .await
                .inspect_err(|_| {
                    self.metrics.record_store_error("list_ended_db_read_grants");
                })?;
            if batch.is_empty() {
                wrapped = true;
                break;
            }
            let batch_len = batch.len();
            for grant in batch {
                after_id = grant.id.clone();
                if grant.kind != GrantKind::DbRead {
                    continue;
                }
                for tenant in &grant.nodes {
                    targets
                        .entry((grant.pod.clone(), tenant.clone()))
                        .and_modify(|exp| {
                            if grant.expires_at > *exp {
                                *exp = grant.expires_at;
                            }
                        })
                        .or_insert(grant.expires_at);
                    for child in extract_child_pods(&grant.metadata) {
                        targets
                            .entry((child.pod, tenant.clone()))
                            .and_modify(|exp| {
                                if grant.expires_at > *exp {
                                    *exp = grant.expires_at;
                                }
                            })
                            .or_insert(grant.expires_at);
                    }
                }
            }
            if batch_len < DB_SWEEP_BATCH {
                wrapped = true;
                break;
            }
        }

        {
            let mut cursor = self
                .db_sweep_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if wrapped {
                cursor.clear();
            } else {
                *cursor = after_id;
            }
        }

        let empty_exclude = BTreeSet::new();
        // On the first sweep after startup (or broker restart), seed `pending_db_resyncs`
        // once from durable active `db-read` grants so any active role mismatch left behind
        // before a restart is repaired without re-scanning all active grants on every sweep.
        if !self.db_startup_resync_seeded.load(Ordering::Acquire) && !*shutdown.borrow() {
            let active = self.store.list_active_grants(now).await.inspect_err(|_| {
                self.metrics.record_store_error("list_active_grants");
            })?;
            {
                let mut queue = self
                    .pending_db_resyncs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for grant in active {
                    if grant.kind != GrantKind::DbRead
                        || grant.state != GrantState::Active
                        || grant.expires_at <= now
                    {
                        continue;
                    }
                    for tenant in &grant.nodes {
                        queue.enqueue(grant.pod.clone(), tenant.clone(), grant.expires_at);
                        for child in extract_child_pods(&grant.metadata) {
                            queue.enqueue(child.pod, tenant.clone(), grant.expires_at);
                        }
                    }
                }
            }
            self.db_startup_resync_seeded.store(true, Ordering::Release);
        }

        // Snapshot pending resyncs without removing them first so cancelling this future
        // mid-await never drops un-reconciled entries; remove each entry only after
        // `reconcile_db_role` succeeds and only if its generation matches the snapshot.
        let pending_resyncs: Vec<((String, String), PendingDbResync)> = {
            let queue = self
                .pending_db_resyncs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            queue.snapshot()
        };
        for ((pod_uid, tenant), entry) in pending_resyncs {
            if *shutdown.borrow() {
                break;
            }
            let pod_hash = derive_pod_hash(&pod_uid);
            let is_in_flight = self
                .in_flight_db_mints
                .lock()
                .is_ok_and(|m| m.contains_key(&pod_hash));
            if is_in_flight {
                continue;
            }
            let check_now = self.now().max(now);
            match self
                .reconcile_db_role(
                    db_gate.as_ref(),
                    &pod_uid,
                    &tenant,
                    &empty_exclude,
                    entry.cutoff,
                    None,
                    check_now,
                    false,
                )
                .await
            {
                Ok(n) => {
                    dropped += n;
                    let mut queue = self
                        .pending_db_resyncs
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let key = (pod_uid, tenant);
                    queue.remove_if_gen(&key, entry.generation);
                }
                Err(err) => {
                    eprintln!(
                        "warning: sweep pending db-gate resync failed for pod '{pod_uid}' tenant '{tenant}': {err}"
                    );
                }
            }
        }

        if targets.is_empty() || *shutdown.borrow() {
            return Ok(dropped);
        }

        for ((pod_uid, tenant), ended_max_exp) in targets {
            if *shutdown.borrow() {
                break;
            }
            let pod_hash = derive_pod_hash(&pod_uid);
            let is_in_flight = self
                .in_flight_db_mints
                .lock()
                .is_ok_and(|m| m.contains_key(&pod_hash));
            if is_in_flight {
                continue;
            }
            let check_now = self.now().max(now);
            match self
                .reconcile_db_role(
                    db_gate.as_ref(),
                    &pod_uid,
                    &tenant,
                    &empty_exclude,
                    ended_max_exp,
                    None,
                    check_now,
                    true,
                )
                .await
            {
                Ok(n) => {
                    dropped += n;
                }
                Err(err) => {
                    eprintln!(
                        "warning: sweep db-gate reconcile failed for pod '{pod_uid}' tenant '{tenant}': {err}"
                    );
                }
            }
        }

        Ok(dropped)
    }

    /// Runs [`Self::sweep_stale_labels`] and stops cleanly between grants when `shutdown`
    /// transitions to `true`.
    ///
    /// Read-only store calls (`list_ended_label_grants` and the pre-removal active grant check)
    /// cancel immediately on shutdown. Once a label removal starts, its post-removal race check
    /// and label re-apply always finish before the sweep stops.
    pub async fn sweep_stale_labels_with_shutdown(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<usize, BrokerError> {
        if *shutdown.borrow() {
            return Ok(0);
        }

        self.repair_ssh_labels(&shutdown).await;

        let now = self.now();
        let since = now - LABEL_SWEEP_LOOKBACK;
        let cursor = {
            let mut state = self.label_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if state.done.len() > LABEL_SWEEP_MEMORY_LIMIT
                || state.attempts.len() > LABEL_SWEEP_MEMORY_LIMIT
                || state.pending_restore.len() > LABEL_SWEEP_MEMORY_LIMIT
            {
                state.done.clear();
                state.attempts.clear();
                state.pending_restore.clear();
            }
            state.cursor.clone()
        };

        let batch = tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => return Ok(0),
            res = self.store.list_ended_label_grants(now, since, &cursor, LABEL_SWEEP_BATCH) => {
                match res {
                    Ok(batch) => batch,
                    Err(err) => {
                        self.metrics.record_label_sweep_error("store");
                        eprintln!("warning: label sweep could not list ended grants: {err}");
                        return Err(err);
                    }
                }
            }
        };

        /// `(pod_uid, namespace, pod_name, label_key)`
        type LabelTarget = (String, String, String, String);
        type PodSweepGroup = (String, Vec<(GrantRecord, Vec<LabelTarget>)>);

        let batch_ids: Vec<String> = batch.iter().map(|g| g.id.clone()).collect();
        let batch_full = batch.len() >= LABEL_SWEEP_BATCH;
        let mut completed: BTreeSet<String> = BTreeSet::new();
        let mut pod_index: BTreeMap<String, usize> = BTreeMap::new();
        let mut pods: Vec<PodSweepGroup> = Vec::new();
        {
            let mut state = self.label_sweep.lock().unwrap_or_else(|e| e.into_inner());
            for grant in batch {
                if state.done.contains(&grant.id) {
                    completed.insert(grant.id);
                    continue;
                }
                let keys = self.label_keys_for_grant(&grant);
                let targets: Vec<LabelTarget> = labelled_pods(&grant)
                    .into_iter()
                    .flat_map(|(pod, namespace, name)| {
                        keys.iter().map(move |key| {
                            (pod.clone(), namespace.clone(), name.clone(), key.clone())
                        })
                    })
                    .collect();
                if targets.is_empty() {
                    // An older grant has no pod reference (nor any child pod reference).
                    state.done.insert(grant.id.clone());
                    state.attempts.remove(&grant.id);
                    completed.insert(grant.id);
                    continue;
                }
                if let Some(&idx) = pod_index.get(&grant.pod) {
                    pods[idx].1.push((grant, targets));
                } else {
                    let idx = pods.len();
                    pod_index.insert(grant.pod.clone(), idx);
                    pods.push((grant.pod.clone(), vec![(grant, targets)]));
                }
            }
        }

        let mut removed = 0usize;
        let mut first_error: Option<String> = None;
        // Cache `active_label_keys` per target pod across this run; `None` records a store error
        // so labels on that pod are skipped rather than removed on doubt.
        let mut pod_needed: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
        // Deduplicate `(pod, namespace, pod_name, key)` across this run so each label key on a
        // pod is acted on at most once per run.
        let mut target_outcomes: BTreeMap<(String, String, String, String), bool> = BTreeMap::new();

        'pods: for (_owner_pod, grants) in pods {
            if *shutdown.borrow() {
                break;
            }

            for (grant, targets) in grants {
                if *shutdown.borrow() {
                    break 'pods;
                }

                let mut grant_ok = true;
                let mut grant_interrupted = false;
                for target in targets {
                    if let Some(&prev_ok) = target_outcomes.get(&target) {
                        if !prev_ok {
                            grant_ok = false;
                        }
                        continue;
                    }
                    if *shutdown.borrow() {
                        grant_interrupted = true;
                        break;
                    }

                    let (target_pod, namespace, pod_name, key) = &target;
                    if !pod_needed.contains_key(target_pod) {
                        let fetched = tokio::select! {
                            biased;
                            () = wait_for_shutdown(&mut shutdown) => {
                                grant_interrupted = true;
                                break;
                            }
                            res = self.active_label_keys(target_pod, now) => res,
                        };
                        match fetched {
                            Ok(keys) => {
                                pod_needed.insert(target_pod.clone(), Some(keys));
                            }
                            Err(err) => {
                                // Never remove on doubt.
                                self.metrics.record_label_sweep_error("store");
                                first_error
                                    .get_or_insert_with(|| format!("store read failed: {err}"));
                                pod_needed.insert(target_pod.clone(), None);
                            }
                        }
                    }

                    let Some(needed) = pod_needed.get(target_pod).and_then(Option::as_ref) else {
                        grant_ok = false;
                        continue;
                    };

                    let restore_key = target.clone();
                    let was_pending_restore = self
                        .label_sweep
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending_restore
                        .contains(&restore_key);

                    let key_ok = if needed.contains(key) {
                        if was_pending_restore {
                            match self
                                .cfg
                                .pod_labeler
                                .apply_access_label(
                                    namespace,
                                    target_pod,
                                    Some(pod_name.as_str()),
                                    key,
                                    self.label_value(key),
                                )
                                .await
                            {
                                Ok(()) | Err(BrokerError::ClaimMismatch(_)) => {
                                    self.label_sweep
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .pending_restore
                                        .remove(&restore_key);
                                    true
                                }
                                Err(err) => {
                                    self.metrics.record_label_sweep_error("labeler");
                                    first_error.get_or_insert_with(|| {
                                        format!("label restore failed (label {key}): {err}")
                                    });
                                    false
                                }
                            }
                        } else {
                            true
                        }
                    } else {
                        if was_pending_restore {
                            self.label_sweep
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .pending_restore
                                .remove(&restore_key);
                        }
                        // Once remove_access_label starts, complete both the removal and any
                        // post-removal race recovery without cancelling on shutdown.
                        let result = self
                            .cfg
                            .pod_labeler
                            .remove_access_label(
                                namespace,
                                target_pod,
                                Some(pod_name.as_str()),
                                key,
                            )
                            .await;
                        match result {
                            Ok(()) => {
                                removed += 1;
                                self.metrics.record_label_sweep_removed(1);
                                // A grant can start between the read and the removal. Read again,
                                // refresh `pod_needed`, and put the label back when a grant needs it.
                                match self.active_label_keys(target_pod, self.now()).await {
                                    Ok(now_needed) => {
                                        let needs_restore = now_needed.contains(key);
                                        pod_needed.insert(target_pod.clone(), Some(now_needed));
                                        if needs_restore {
                                            match self
                                                .cfg
                                                .pod_labeler
                                                .apply_access_label(
                                                    namespace,
                                                    target_pod,
                                                    Some(pod_name.as_str()),
                                                    key,
                                                    self.label_value(key),
                                                )
                                                .await
                                            {
                                                Ok(()) | Err(BrokerError::ClaimMismatch(_)) => true,
                                                Err(err) => {
                                                    self.label_sweep
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner())
                                                        .pending_restore
                                                        .insert(restore_key);
                                                    self.metrics
                                                        .record_label_sweep_error("labeler");
                                                    first_error.get_or_insert_with(|| {
                                                        format!(
                                                            "label restore failed after concurrent grant (label {key}): {err}"
                                                        )
                                                    });
                                                    false
                                                }
                                            }
                                        } else {
                                            true
                                        }
                                    }
                                    Err(err) => {
                                        self.label_sweep
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .pending_restore
                                            .insert(restore_key);
                                        self.metrics.record_label_sweep_error("store");
                                        first_error.get_or_insert_with(|| {
                                            format!(
                                                "post-removal active grant check failed (label {key}): {err}"
                                            )
                                        });
                                        false
                                    }
                                }
                            }
                            // The pod was replaced: the new pod never had this label.
                            Err(BrokerError::ClaimMismatch(_)) => true,
                            Err(err) => {
                                self.metrics.record_label_sweep_error("labeler");
                                first_error.get_or_insert_with(|| {
                                    format!("label removal failed (label {key}): {err}")
                                });
                                false
                            }
                        }
                    };
                    target_outcomes.insert(target, key_ok);
                    if !key_ok {
                        grant_ok = false;
                    }
                }

                if grant_interrupted {
                    break 'pods;
                }
                if grant_ok {
                    self.mark_sweep_done(&grant.id);
                    completed.insert(grant.id);
                } else {
                    let mut state = self.label_sweep.lock().unwrap_or_else(|e| e.into_inner());
                    let tries = state.attempts.entry(grant.id.clone()).or_insert(0);
                    *tries += 1;
                    if *tries >= LABEL_SWEEP_MAX_ATTEMPTS {
                        state.attempts.remove(&grant.id);
                        completed.insert(grant.id);
                    }
                }
            }
        }

        // Advance cursor only past grants that completed so failed or shutdown-interrupted
        // grants retry on the next run instead of waiting for a full wrap.
        {
            let mut state = self.label_sweep.lock().unwrap_or_else(|e| e.into_inner());
            let first_incomplete = batch_ids.iter().position(|id| !completed.contains(id));
            match first_incomplete {
                Some(0) => {}
                Some(idx) => {
                    state.cursor.clone_from(&batch_ids[idx - 1]);
                }
                None => {
                    if batch_full {
                        if let Some(last) = batch_ids.last() {
                            state.cursor.clone_from(last);
                        }
                    } else {
                        state.cursor.clear();
                    }
                }
            }
        }

        if let Some(msg) = first_error {
            eprintln!("warning: label sweep: {msg} (retry on the next run)");
        }
        Ok(removed)
    }

    fn mark_sweep_done(&self, grant_id: &str) {
        let mut state = self.label_sweep.lock().unwrap_or_else(|e| e.into_inner());
        state.done.insert(grant_id.to_owned());
        state.attempts.remove(grant_id);
    }

    /// Label keys that the active grants of `pod` need at `now`.
    async fn active_label_keys(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<BTreeSet<String>, BrokerError> {
        let grants = self.store.list_active_grants_for_pod(pod, now).await?;
        let mut keys = self.inherited_ssh_label_keys(pod, now).await?;
        keys.extend(
            grants
                .iter()
                .flat_map(|grant| self.label_keys_for_grant(grant)),
        );
        Ok(keys)
    }

    /// Label keys of the active SSH grants of other pods that `pod` uses through its thread.
    async fn inherited_ssh_label_keys(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<BTreeSet<String>, BrokerError> {
        if self.cfg.ssh_labels.is_none() {
            return Ok(BTreeSet::new());
        }
        let grants = self
            .store
            .list_active_scoped_grants(GrantKind::Ssh, now)
            .await?;
        Ok(grants
            .iter()
            .filter(|grant| {
                extract_child_pods(&grant.metadata)
                    .iter()
                    .any(|child| child.pod == pod)
            })
            .flat_map(|grant| self.label_keys_for_grant(grant))
            .collect())
    }

    /// Keys of the network labels for an SSH grant on `nodes`: one for each node with a node
    /// daemon, plus the owner label. Empty when SSH labels are off or only static targets are left.
    fn ssh_label_keys<'a>(
        &self,
        nodes: impl IntoIterator<Item = &'a String>,
    ) -> Result<BTreeSet<String>, BrokerError> {
        let Some(labels) = &self.cfg.ssh_labels else {
            return Ok(BTreeSet::new());
        };
        let mut keys = nodes
            .into_iter()
            .filter(|node| !self.cfg.static_targets.contains(node))
            .map(|node| labels.node_key(node))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if let (false, Some((owner, _))) = (keys.is_empty(), &labels.owner) {
            keys.insert(owner.clone());
        }
        Ok(keys)
    }

    /// The labels that open the network from the pod of `peer` to `nodes`, or `None` when there is
    /// nothing to set. Fails for a pod that cannot be labelled, so call it before an approval is
    /// spent.
    fn ssh_label_write<'a>(
        &self,
        peer: &PeerIdentity,
        nodes: impl IntoIterator<Item = &'a String>,
    ) -> Result<Option<SshLabelWrite>, BrokerError> {
        let keys = self.ssh_label_keys(nodes)?;
        if keys.is_empty() {
            return Ok(None);
        }
        let (Some(namespace), Some(pod_name)) = (&peer.namespace, &peer.pod_name) else {
            return Err(BrokerError::UnauthorizedPeer(
                "a verified pod name and namespace are required to open the network for SSH"
                    .to_owned(),
            ));
        };
        Ok(Some(SshLabelWrite {
            pod_uid: peer.pod_uid.clone(),
            namespace: namespace.clone(),
            pod_name: pod_name.clone(),
            keys,
        }))
    }

    /// Opens the network for an SSH grant that is already stored.
    ///
    /// The row comes first because the clean-up finds the labels through it. A label that cannot
    /// be set does not fail the request: the approval is spent and the certificate is good, so the
    /// caller gets it and the label sweep tries again. Fails only when the grant ended meanwhile.
    async fn open_ssh_network(
        &self,
        grant_id: &str,
        labels: Option<SshLabelWrite>,
    ) -> Result<(), BrokerError> {
        let Some(labels) = labels else {
            return Ok(());
        };
        let write = async {
            match self.set_ssh_labels(&labels).await {
                Err(BrokerError::Io(_)) => {
                    tokio::time::sleep(SSH_LABEL_RETRY_PAUSE).await;
                    self.set_ssh_labels(&labels).await
                }
                other => other,
            }
        };
        let result = tokio::time::timeout(SSH_LABEL_BUDGET, write)
            .await
            .unwrap_or_else(|_| Err(BrokerError::Io("the label write timed out".to_owned())));
        self.metrics
            .record_ssh_labels(if result.is_ok() { "ok" } else { "error" });
        // A sweep may have finished with this grant before the labels existed. A write that failed
        // for us can still have reached the pod. Either way the next sweep must look again.
        self.label_sweep
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .done
            .remove(grant_id);
        if let Err(err) = result {
            eprintln!(
                "warning: the network labels of SSH grant {grant_id} are not set yet: {err} \
                 (the label sweep tries again)"
            );
            return Ok(());
        }
        let check = self.take_back_ssh_labels(&labels);
        match tokio::time::timeout(SSH_LABEL_CHECK_BUDGET, check).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(BrokerError::GrantError(
                "the grant ended while its network was opened".to_owned(),
            )),
            Err(_) => {
                eprintln!(
                    "warning: the check of SSH grant {grant_id} after its label write timed out \
                     (the label sweep checks again)"
                );
                Ok(())
            }
        }
    }

    async fn set_ssh_labels(&self, labels: &SshLabelWrite) -> Result<(), BrokerError> {
        let values = labels
            .keys
            .iter()
            .map(|key| (key.clone(), self.label_value(key).to_owned()))
            .collect();
        self.cfg
            .pod_labeler
            .apply_access_labels(
                &labels.namespace,
                &labels.pod_uid,
                Some(&labels.pod_name),
                &values,
            )
            .await
    }

    /// Removes the labels in `labels` that no active grant of the pod needs.
    ///
    /// A revoke can land between the grant write and the label write. Its clean-up then ran before
    /// the labels existed. Returns `true` when a label had to go.
    async fn take_back_ssh_labels(&self, labels: &SshLabelWrite) -> bool {
        let needed = match self.active_label_keys(&labels.pod_uid, self.now()).await {
            Ok(needed) => needed,
            Err(err) => {
                self.metrics.record_store_error("list_active_grants");
                eprintln!(
                    "warning: cannot check the SSH grant after its label write: {err} \
                     (the label sweep checks again)"
                );
                return false;
            }
        };
        let mut ended = false;
        for key in labels.keys.difference(&needed) {
            ended = true;
            if let Err(err) = self
                .cfg
                .pod_labeler
                .remove_access_label(
                    &labels.namespace,
                    &labels.pod_uid,
                    Some(&labels.pod_name),
                    key,
                )
                .await
            {
                eprintln!(
                    "warning: removal of label {key} from an ended SSH grant failed: {err} \
                     (the label sweep tries again)"
                );
            }
        }
        if ended {
            self.metrics.record_ssh_labels("withdrawn");
        }
        ended
    }

    /// Sets the network labels of every active SSH grant again, on each pod that uses it.
    ///
    /// This brings back a label that could not be set with its grant, also after a restart of the
    /// broker, and one that somebody else removed. A patch that changes nothing costs little.
    async fn repair_ssh_labels(&self, shutdown: &tokio::sync::watch::Receiver<bool>) {
        if self.cfg.ssh_labels.is_none() {
            return;
        }
        let grants = match self
            .store
            .list_active_label_grants(GrantKind::Ssh, self.now())
            .await
        {
            Ok(grants) => grants,
            Err(err) => {
                self.metrics.record_label_sweep_error("store");
                eprintln!("warning: label sweep could not list the active SSH grants: {err}");
                return;
            }
        };
        for grant in grants {
            // The store does not know yet about a revoke that waits in the spool.
            if self
                .has_pending_revoke(&grant.pod, &grant.session, Some(&grant.id))
                .await
                .unwrap_or(true)
            {
                continue;
            }
            let keys: BTreeSet<String> = self.label_keys_for_grant(&grant).into_iter().collect();
            for (pod_uid, namespace, pod_name) in labelled_pods(&grant) {
                if *shutdown.borrow() {
                    return;
                }
                let labels = SshLabelWrite {
                    pod_uid,
                    namespace,
                    pod_name,
                    keys: keys.clone(),
                };
                match self.set_ssh_labels(&labels).await {
                    Ok(()) => {
                        self.take_back_ssh_labels(&labels).await;
                    }
                    // The pod ended. A new pod asks for its own labels.
                    Err(BrokerError::ClaimMismatch(_)) => {}
                    Err(err) => {
                        self.metrics.record_label_sweep_error("labeler");
                        eprintln!(
                            "warning: the network labels of SSH grant {} are not set: {err} \
                             (retry on the next run)",
                            grant.id
                        );
                    }
                }
            }
        }
    }

    /// The value of an access label: that of the owner label, or `granted`.
    fn label_value(&self, key: &str) -> &str {
        match self.cfg.ssh_labels.as_ref().and_then(|l| l.owner.as_ref()) {
            Some((owner, value)) if owner == key => value,
            _ => "granted",
        }
    }

    fn metrics_label_key(&self, target: &str) -> String {
        format!("{}-metrics-{target}", self.cfg.access_label_prefix)
    }

    fn label_keys_for_grant(&self, grant: &GrantRecord) -> Vec<String> {
        // One label for `metrics-scrape`, a list for SSH.
        match grant.metadata.get("label_key") {
            Some(serde_json::Value::String(key)) => return vec![key.clone()],
            Some(serde_json::Value::Array(keys)) => {
                return keys
                    .iter()
                    .filter_map(|key| key.as_str().map(str::to_owned))
                    .collect();
            }
            _ => {}
        }
        if grant.kind == GrantKind::MetricsScrape {
            return grant
                .nodes
                .iter()
                .map(|target| self.metrics_label_key(target))
                .collect();
        }
        Vec::new()
    }

    /// Counts a failed SSH grant write. A lost race with a revoke is a conflict outcome, not a
    /// store error.
    fn record_grant_write_error(&self, err: &BrokerError, op: &str) {
        self.record_grant_write_error_for(GrantKind::Ssh, err, op);
    }

    /// Same as [`Self::record_grant_write_error`] for a grant of any kind.
    fn record_grant_write_error_for(&self, kind: GrantKind, err: &BrokerError, op: &str) {
        if matches!(err, BrokerError::GrantConflict(_)) {
            self.metrics.record_grant(kind.as_str(), "conflict");
        } else {
            self.metrics.record_store_error(op);
        }
    }

    /// Returns `true` when a spooled revoke covers `pod`/`session` or `grant_id`.
    async fn has_pending_revoke(
        &self,
        pod: &str,
        session: &str,
        grant_id: Option<&str>,
    ) -> Result<bool, BrokerError> {
        let pending = self.spool.list_async().await;
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        Ok(pending?.iter().any(|(_, item)| {
            if item.record_only {
                return false;
            }
            if !item.grant_ids.is_empty() {
                if let Some(gid) = grant_id {
                    return item.grant_ids.iter().any(|id| id == gid);
                }
            }
            item.pod == pod && item.session.as_deref().is_none_or(|s| s == session)
        }))
    }

    /// Handles `revoke` without requiring PostgreSQL or an approval token.
    ///
    /// Writes the tombstone to the durable local spool first, notifies local
    /// listeners immediately, and attempts a best-effort flush to the store.
    pub async fn revoke(
        &self,
        mut peer: PeerIdentity,
        req: RevokeRequest,
    ) -> Result<RevokeResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        validate_revoke_request(&req)?;
        let now = self.now();
        self.check_revoke_rate_limit(&peer.pod_uid, now)?;
        let budget_start = Instant::now();
        let reason = req
            .reason
            .clone()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "caller requested revoke".to_owned());

        // Never trust caller-supplied serials or grant ids: resolve ownership from
        // grants this broker issued to the caller pod or its verified thread, plus any
        // delegated certificates issued directly to this caller pod as a child grantee.
        let scope = self.resolve_caller_revoke_scope(&peer, now).await;

        let selected_owned: Vec<&LocalGrant> = scope
            .owned
            .iter()
            .filter(|g| {
                req.session.as_deref().is_none_or(|s| {
                    g.session == s
                        || (g.owner_pod != peer.pod_uid
                            && scope
                                .caller_grant_sessions
                                .contains(&(g.grant_id.clone(), s.to_owned())))
                })
            })
            .filter(|g| req.grant_id.as_deref().is_none_or(|id| g.grant_id == id))
            .filter(|g| req.serial.is_none_or(|s| g.serials.contains(&s)))
            .collect();

        let selected_delegated: Vec<&DelegatedSerial> = scope
            .delegated
            .iter()
            .filter(|d| req.session.as_deref().is_none_or(|s| d.session == s))
            .filter(|d| req.grant_id.as_deref().is_none_or(|id| d.grant_id == id))
            .filter(|d| req.serial.is_none_or(|s| d.serial == s))
            .collect();

        let filtered = req.grant_id.is_some() || req.serial.is_some();

        // H4 + B3: Never silently downgrade a lineage resolver failure to a child-only revoke or
        // non-retryable "no match" when lineage is needed to determine whether the caller is
        // a resumed same-thread pod. During a double outage (store AND lineage both down) on an
        // unfiltered or session revoke, durably spool the pod-scoped fallback FIRST so the pod's
        // own grants still revoke once the store recovers, then return the retryable error.
        if let Some(ref lineage_err) = scope.lineage_error {
            let ambiguous_targeted = !scope.lineage_ambiguous_grants.is_empty()
                && (!filtered
                    || req
                        .grant_id
                        .as_deref()
                        .is_some_and(|id| scope.lineage_ambiguous_grants.contains(id))
                    || selected_owned.is_empty());
            if ambiguous_targeted || (selected_owned.is_empty() && selected_delegated.is_empty()) {
                if !filtered && scope.store_error.is_some() {
                    let tombstone_id =
                        fallback_pod_tombstone_id(&peer.pod_uid, req.session.as_deref());
                    let item = SpooledRevocation {
                        tombstone_id,
                        serial: None,
                        grant_id: format!("pod:{}", peer.pod_uid),
                        pod: peer.pod_uid.clone(),
                        session: req.session.clone(),
                        nodes: req.nodes.clone(),
                        reason: reason.clone(),
                        created_at: now,
                        record_only: false,
                        grant_ids: Vec::new(),
                        thread_id: None,
                    };
                    self.spool.enqueue_async(item.clone()).await?;
                    let _ = self.revoke_tx.send(item);
                    let depth = self.spool.depth_async().await.unwrap_or(1);
                    self.metrics.set_revoke_spool_depth(depth);
                    self.metrics.record_revoke("spooled");
                }
                return Err(BrokerError::LineageUnavailable(lineage_err.clone()));
            }
        }

        // B2 + PR #44 follow-up: When a store lookup failed during a filtered revoke and
        // the target was not found in local owned grants, spool any known in-memory delegated
        // certificate tombstones FIRST so the child pod's certificate is revoked immediately
        // on local nodes, then return a retryable StoreUnavailable error.
        if let Some(ref store_err) = scope.store_error {
            if filtered && selected_owned.is_empty() {
                if !selected_delegated.is_empty() {
                    let mut revoked_serials = BTreeSet::new();
                    for d in &selected_delegated {
                        let tombstone_id = format!("grant:{}:{}", d.grant_id, d.serial);
                        if self.is_delegated_serial_revoked(&d.grant_id, d.serial, now) {
                            revoked_serials.insert(d.serial);
                            continue;
                        }
                        let item = SpooledRevocation {
                            tombstone_id,
                            serial: Some(d.serial),
                            grant_id: d.grant_id.clone(),
                            pod: peer.pod_uid.clone(),
                            session: Some(d.session.clone()),
                            nodes: req.nodes.clone(),
                            reason: reason.clone(),
                            created_at: now,
                            record_only: true,
                            grant_ids: Vec::new(),
                            thread_id: None,
                        };
                        self.spool.enqueue_async(item.clone()).await?;
                        let _ = self.revoke_tx.send(item);
                        self.mark_delegated_serial_revoked(
                            &d.grant_id,
                            d.serial,
                            d.expires_at,
                            now,
                        );
                        revoked_serials.insert(d.serial);
                    }
                    self.forget_delegated_serials(&peer.pod_uid, &revoked_serials);
                    let depth = self.spool.depth_async().await.unwrap_or(1);
                    self.metrics.set_revoke_spool_depth(depth);
                    self.metrics.record_revoke("spooled");
                }
                return Err(BrokerError::StoreUnavailable(format!(
                    "cannot verify grant ownership while store is unavailable: {store_err}"
                )));
            }
        }

        let mut first_id: Option<String> = None;
        let mut confirmed_revoked_grant_ids: BTreeSet<String> = BTreeSet::new();
        let mut enqueued_any = false;

        if selected_owned.is_empty() && selected_delegated.is_empty() && scope.store_error.is_none()
        {
            if filtered {
                return Err(BrokerError::InvalidRequest(
                    "grant_id or serial is not owned by the calling pod".to_owned(),
                ));
            }
            return Err(BrokerError::GrantError(
                "no matching active grant or certificate to revoke".to_owned(),
            ));
        }

        // B1 + B2 + B4: Whenever a store lookup failed on an unfiltered or session-scoped revoke,
        // ALWAYS guarantee a pod-scoped fallback (carrying the caller's verified `thread_id` if
        // available) is spooled even if local or delegated matches were also found. When
        // `selected_owned` already contains a grant directly owned by `peer.pod_uid`, its
        // pod-wide (`grant_ids: []`) spooled tombstone already serves as that fallback, avoiding
        // a redundant second spool file per revoke.
        let already_spools_pod_wide_fallback =
            !filtered && selected_owned.iter().any(|g| g.owner_pod == peer.pod_uid);
        if !filtered && scope.store_error.is_some() && !already_spools_pod_wide_fallback {
            let tombstone_id = fallback_pod_tombstone_id(&peer.pod_uid, req.session.as_deref());
            let item = SpooledRevocation {
                tombstone_id: tombstone_id.clone(),
                serial: None,
                grant_id: format!("pod:{}", peer.pod_uid),
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                nodes: req.nodes.clone(),
                reason: reason.clone(),
                created_at: now,
                record_only: false,
                grant_ids: Vec::new(),
                thread_id: scope.caller_thread_id.clone(),
            };
            self.spool.enqueue_async(item.clone()).await?;
            let _ = self.revoke_tx.send(item);
            first_id.get_or_insert(tombstone_id);
            enqueued_any = true;
        }

        if !selected_owned.is_empty() {
            // Caller owns these grants (directly or as a resumed pod on the same verified thread).
            // When filtering by grant_id/serial or revoking a resumed-thread grant whose stored
            // owner pod differs from the caller pod, pass explicit `grant_ids` so unrelated grants
            // of the pod remain active (F-09, F-01).
            let mut revoked_by_owner: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            let mut all_revoked_ids: BTreeSet<String> = BTreeSet::new();

            for g in &selected_owned {
                let target_by_grant_id = filtered || g.owner_pod != peer.pod_uid;
                let grant_ids = if target_by_grant_id {
                    vec![g.grant_id.clone()]
                } else {
                    Vec::new()
                };
                let item_session = if target_by_grant_id {
                    Some(g.session.clone())
                } else {
                    req.session.clone()
                };
                let serials: Vec<Option<u64>> = match req.serial {
                    Some(s) => vec![Some(s)],
                    None if g.serials.is_empty() => vec![None],
                    None => g.serials.iter().copied().map(Some).collect(),
                };
                for serial in serials {
                    let tombstone_id = RevokeSpool::new_tombstone_id();
                    let item = SpooledRevocation {
                        tombstone_id: tombstone_id.clone(),
                        serial,
                        grant_id: g.grant_id.clone(),
                        pod: g.owner_pod.clone(),
                        session: item_session.clone(),
                        nodes: req.nodes.clone(),
                        reason: reason.clone(),
                        created_at: now,
                        record_only: false,
                        grant_ids: grant_ids.clone(),
                        thread_id: if !target_by_grant_id && scope.store_error.is_some() {
                            scope.caller_thread_id.clone()
                        } else {
                            None
                        },
                    };
                    self.spool.enqueue_async(item.clone()).await?;
                    let _ = self.revoke_tx.send(item);
                    first_id.get_or_insert(tombstone_id);
                    enqueued_any = true;
                }
                revoked_by_owner
                    .entry(g.owner_pod.clone())
                    .or_default()
                    .insert(g.grant_id.clone());
                all_revoked_ids.insert(g.grant_id.clone());
            }

            // Emit pod-wide tombstones for any recorded child pods of the revoked grants so active
            // child SSH sessions terminate immediately even while the store is unreachable.
            // `record_only: true` guarantees flushing never revokes unrelated grants owned directly
            // by `child_pod`.
            let mut seen_child_pods = BTreeSet::new();
            for g in &selected_owned {
                for child_pod in &g.child_pods {
                    if !seen_child_pods.insert((g.grant_id.clone(), child_pod.clone())) {
                        continue;
                    }
                    let item = SpooledRevocation {
                        tombstone_id: format!("grant:{}:child-pod:{child_pod}", g.grant_id),
                        serial: None,
                        grant_id: g.grant_id.clone(),
                        pod: child_pod.clone(),
                        session: None,
                        nodes: req.nodes.clone(),
                        reason: reason.clone(),
                        created_at: now,
                        record_only: true,
                        grant_ids: Vec::new(),
                        thread_id: None,
                    };
                    self.spool.enqueue_async(item.clone()).await?;
                    let _ = self.revoke_tx.send(item);
                    enqueued_any = true;
                }
            }

            for (owner_pod, ids) in &revoked_by_owner {
                self.forget_grants(owner_pod, ids);
            }
            self.forget_delegated_for_grants(&all_revoked_ids);
            confirmed_revoked_grant_ids.extend(all_revoked_ids);
        }

        // H5: Process delegated certificates independently of `selected_owned` so a pod holding
        // both its own grant(s) and delegated certificate(s) revokes both sets.
        if !selected_delegated.is_empty() {
            // Child pod or cross-thread grantee: revoke ONLY its own delegated certificate
            // serials (`record_only: true`) and never revoke the parent grant.
            // H2: Deterministic tombstone ID `grant:<grant_id>:<serial>` plus already-revoked
            // tracking ensures repeated child revokes are idempotent and cannot flood the feed.
            let mut revoked_serials = BTreeSet::new();
            for d in &selected_delegated {
                let tombstone_id = format!("grant:{}:{}", d.grant_id, d.serial);
                first_id.get_or_insert_with(|| tombstone_id.clone());
                if self.is_delegated_serial_revoked(&d.grant_id, d.serial, now) {
                    revoked_serials.insert(d.serial);
                    continue;
                }
                let item = SpooledRevocation {
                    tombstone_id: tombstone_id.clone(),
                    serial: Some(d.serial),
                    grant_id: d.grant_id.clone(),
                    pod: peer.pod_uid.clone(),
                    session: Some(d.session.clone()),
                    nodes: req.nodes.clone(),
                    reason: reason.clone(),
                    created_at: now,
                    record_only: true,
                    grant_ids: Vec::new(),
                    thread_id: None,
                };
                self.spool.enqueue_async(item.clone()).await?;
                let _ = self.revoke_tx.send(item);
                enqueued_any = true;
                self.mark_delegated_serial_revoked(&d.grant_id, d.serial, d.expires_at, now);
                revoked_serials.insert(d.serial);
            }
            self.forget_delegated_serials(&peer.pod_uid, &revoked_serials);
        }

        let tombstone_id = first_id.unwrap_or_else(RevokeSpool::new_tombstone_id);

        // Bounded best-effort flush; failure or timeout leaves tombstones durably spooled.
        let flush = tokio::time::timeout(
            REVOKE_STORE_BUDGET.saturating_sub(budget_start.elapsed()),
            self.spool.flush_to_store(self.store.as_ref()),
        )
        .await;
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        let (flushed, spool_depth) = match flush {
            Ok(Ok((count, remaining))) => {
                self.metrics.set_revoke_spool_depth(remaining);
                self.metrics.record_revoke("ok");
                let is_flushed = remaining == 0 && (count > 0 || !enqueued_any);
                (is_flushed, remaining)
            }
            Ok(Err(_)) | Err(_) => {
                self.metrics.record_store_error("flush_revocation");
                let depth = self.spool.depth_async().await.unwrap_or(1);
                self.metrics.set_revoke_spool_depth(depth);
                self.metrics.record_revoke("spooled");
                (false, depth)
            }
        };

        // B1 + B4 (F-06): After store flush, best-effort notify signer ONLY for SSH grants
        // (with exact origin_jti) under one short shared wall-clock budget.
        let signer_targets: Vec<(String, String, Option<String>)> = selected_owned
            .iter()
            .filter(|g| g.kind == GrantKind::Ssh)
            .map(|g| (g.owner_pod.clone(), g.session.clone(), g.origin_jti.clone()))
            .collect();
        self.notify_signer_revocations(&signer_targets).await;

        if self.cfg.db_gate.is_some() {
            let db_grant_ids: BTreeSet<String> = selected_owned
                .iter()
                .filter(|g| g.kind == GrantKind::DbRead)
                .map(|g| g.grant_id.clone())
                .collect();
            if !db_grant_ids.is_empty() {
                let mut revoked_db_grants = Vec::new();
                for gid in &db_grant_ids {
                    if let Ok(Some(record)) = self.store.get_grant(gid).await {
                        revoked_db_grants.push(record);
                    }
                }
                if !revoked_db_grants.is_empty() {
                    match tokio::time::timeout(
                        DB_REVOKE_CLEANUP_BUDGET,
                        self.cleanup_db_roles_for_revoked_grants(
                            &revoked_db_grants,
                            &db_grant_ids,
                            now,
                        ),
                    )
                    .await
                    {
                        Ok(None) => {}
                        Ok(Some(err)) => {
                            eprintln!("warning: db-gate role cleanup after revoke failed: {err}");
                        }
                        Err(_) => {
                            eprintln!(
                                "warning: db-gate role cleanup after revoke exceeded {}ms budget; sweep will retry",
                                DB_REVOKE_CLEANUP_BUDGET.as_millis()
                            );
                        }
                    }
                }
            }
        }

        self.metrics
            .observe_request("ssh", "revoke", t0.elapsed().as_secs_f64());

        let (incomplete, incomplete_reason) = if let Some(ref lineage_err) = scope.lineage_error {
            if scope.has_unverified_scoped_grants && (!filtered || selected_owned.is_empty()) {
                (
                    true,
                    Some(format!(
                        "pod lineage lookup failed; same-thread grants could not be verified: {lineage_err}"
                    )),
                )
            } else {
                (false, None)
            }
        } else {
            (false, None)
        };

        Ok(RevokeResponse {
            tombstone_id,
            flushed,
            spool_depth,
            revoked_grant_ids: confirmed_revoked_grant_ids.into_iter().collect(),
            incomplete,
            incomplete_reason,
        })
    }

    /// Handles root/owner-authenticated `owner_revoke` on the node socket.
    ///
    /// Revokes a specific grant, all active grants of a pod, or a thread and (when
    /// `include_descendants` is set) its full descendant thread tree.
    pub async fn owner_revoke(
        &self,
        req: OwnerRevokeRequest,
    ) -> Result<OwnerRevokeResponse, BrokerError> {
        let t0 = Instant::now();
        validate_owner_revoke_request(&req)?;
        let now = self.now();
        let budget_start = Instant::now();
        let reason = req
            .reason
            .clone()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| format!("owner '{}' requested revoke", req.actor));
        let attributed_actor = format!("root_socket:{}", req.actor);

        let mut matched: BTreeMap<String, GrantRecord> = BTreeMap::new();
        let mut target_threads: BTreeSet<String> = BTreeSet::new();
        if let Some(ref tid) = req.thread_id {
            target_threads.insert(tid.clone());
        }

        let mut store_error: Option<BrokerError> = None;

        // L4: Bound all owner_revoke store reads with REVOKE_LOOKUP_TIMEOUT so local fallback
        // and spooling never stall through full database retry loops during an outage.
        if let Some(ref gid) = req.grant_id {
            match tokio::time::timeout(REVOKE_LOOKUP_TIMEOUT, self.store.get_grant(gid)).await {
                Ok(Ok(Some(g))) if g.state == GrantState::Active => {
                    if req.include_descendants {
                        if let Some(owner_tid) = grant_owner_thread(&g) {
                            target_threads.insert(owner_tid);
                        }
                    }
                    matched.insert(g.id.clone(), g);
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    self.metrics.record_store_error("get_grant");
                    store_error = Some(e);
                }
                Err(_) => {
                    self.metrics.record_store_error("get_grant");
                    store_error = Some(BrokerError::StoreUnavailable(
                        "owner_revoke get_grant timed out".to_owned(),
                    ));
                }
            }
        }

        if let Some(ref pod) = req.pod {
            match tokio::time::timeout(
                REVOKE_LOOKUP_TIMEOUT,
                self.store.list_active_grants_for_pod(pod, now),
            )
            .await
            {
                Ok(Ok(grants)) => {
                    for g in grants {
                        if req.include_descendants {
                            if let Some(owner_tid) = grant_owner_thread(&g) {
                                target_threads.insert(owner_tid);
                            }
                        }
                        matched.insert(g.id.clone(), g);
                    }
                }
                Ok(Err(e)) => {
                    self.metrics.record_store_error("list_active_grants");
                    if store_error.is_none() {
                        store_error = Some(e);
                    }
                }
                Err(_) => {
                    self.metrics.record_store_error("list_active_grants");
                    if store_error.is_none() {
                        store_error = Some(BrokerError::StoreUnavailable(
                            "owner_revoke pod grant lookup timed out".to_owned(),
                        ));
                    }
                }
            }
        }

        if !target_threads.is_empty() {
            match tokio::time::timeout(REVOKE_LOOKUP_TIMEOUT, self.store.list_active_grants(now))
                .await
            {
                Ok(Ok(all_active)) => {
                    // Seed directly matching threads.
                    for g in &all_active {
                        if grant_owner_thread(g).is_some_and(|t| target_threads.contains(&t)) {
                            matched.insert(g.id.clone(), g.clone());
                        }
                    }
                    if req.include_descendants {
                        // Fixed-point expansion across verified parent->child ancestry only.
                        // M3: Never expand `child_pods` for `ThreadToThread` grants because
                        // cross-thread grantees are peers, not descendants of the owner thread.
                        loop {
                            let before_threads = target_threads.len();
                            let before_grants = matched.len();
                            for g in matched.values() {
                                let is_descendant_scope = parse_scope_metadata(&g.metadata)
                                    .is_some_and(|m| m.scope == GrantScope::ThreadAndChildren);
                                if is_descendant_scope {
                                    for child in extract_child_pods(&g.metadata) {
                                        if !child.thread_id.is_empty() {
                                            target_threads.insert(child.thread_id);
                                        }
                                    }
                                }
                            }
                            for g in &all_active {
                                if matched.contains_key(&g.id) {
                                    continue;
                                }
                                let owned_by_target = grant_owner_thread(g)
                                    .is_some_and(|t| target_threads.contains(&t));
                                let descendant_of_target = parse_scope_metadata(&g.metadata)
                                    .is_some_and(|m| {
                                        m.owner_ancestor_thread_ids
                                            .iter()
                                            .any(|anc| target_threads.contains(anc))
                                    });
                                if owned_by_target || descendant_of_target {
                                    if let Some(tid) = grant_owner_thread(g) {
                                        target_threads.insert(tid);
                                    }
                                    matched.insert(g.id.clone(), g.clone());
                                }
                            }
                            if target_threads.len() == before_threads
                                && matched.len() == before_grants
                            {
                                break;
                            }
                        }
                    }
                }
                Ok(Err(e)) => {
                    self.metrics.record_store_error("list_active_grants");
                    if store_error.is_none() {
                        store_error = Some(e);
                    }
                }
                Err(_) => {
                    self.metrics.record_store_error("list_active_grants");
                    if store_error.is_none() {
                        store_error = Some(BrokerError::StoreUnavailable(
                            "owner_revoke active grant listing timed out".to_owned(),
                        ));
                    }
                }
            }
        }

        // H6: Whenever any store read failed (even if another query matched some grants),
        // supplement with in-memory `local_grants` for any grant not already in `matched`,
        // revoke everything matched, and surface `incomplete: true` + `incomplete_reason`.
        let mut local_targets: Vec<LocalGrant> = Vec::new();
        let (incomplete, incomplete_reason) = if let Some(err) = store_error {
            if let Ok(map) = self.local_grants.lock() {
                for grants in map.values() {
                    for g in grants {
                        if g.expires_at < now || matched.contains_key(&g.grant_id) {
                            continue;
                        }
                        let id_match = req.grant_id.as_deref().is_some_and(|id| g.grant_id == id);
                        let pod_match = req.pod.as_deref().is_some_and(|p| g.owner_pod == p);
                        let thread_match = g
                            .owner_thread_id
                            .as_deref()
                            .is_some_and(|t| target_threads.contains(t));
                        if id_match || pod_match || thread_match {
                            local_targets.push(g.clone());
                        }
                    }
                }
            }
            if matched.is_empty() && local_targets.is_empty() {
                return Err(err);
            }
            (true, Some(err.to_string()))
        } else {
            (false, None)
        };

        if matched.is_empty() && local_targets.is_empty() {
            return Err(BrokerError::GrantError(
                "no matching active grant found for owner revoke".to_owned(),
            ));
        }

        let mut revoked_grant_ids: Vec<String> = Vec::new();
        let mut tombstone_ids: Vec<String> = Vec::new();
        let mut revoked_by_owner: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut all_revoked_ids: BTreeSet<String> = BTreeSet::new();

        for g in matched.values() {
            let serials: Vec<Option<u64>> = if g.serials.is_empty() {
                vec![None]
            } else {
                g.serials.iter().copied().map(Some).collect()
            };
            for serial in serials {
                let tid = RevokeSpool::new_tombstone_id();
                let item = SpooledRevocation {
                    tombstone_id: tid.clone(),
                    serial,
                    grant_id: g.id.clone(),
                    pod: g.pod.clone(),
                    session: Some(g.session.clone()),
                    nodes: g.nodes.clone(),
                    reason: reason.clone(),
                    created_at: now,
                    record_only: false,
                    grant_ids: vec![g.id.clone()],
                    thread_id: None,
                };
                self.spool.enqueue_async(item.clone()).await?;
                let _ = self.revoke_tx.send(item);
                tombstone_ids.push(tid);
            }
            for child in extract_child_pods(&g.metadata) {
                let tid = format!("grant:{}:child-pod:{}", g.id, child.pod);
                let item = SpooledRevocation {
                    tombstone_id: tid.clone(),
                    serial: None,
                    grant_id: g.id.clone(),
                    pod: child.pod,
                    session: None,
                    nodes: g.nodes.clone(),
                    reason: reason.clone(),
                    created_at: now,
                    record_only: true,
                    grant_ids: Vec::new(),
                    thread_id: None,
                };
                self.spool.enqueue_async(item.clone()).await?;
                let _ = self.revoke_tx.send(item);
                tombstone_ids.push(tid);
            }
            revoked_grant_ids.push(g.id.clone());
            revoked_by_owner
                .entry(g.pod.clone())
                .or_default()
                .insert(g.id.clone());
            all_revoked_ids.insert(g.id.clone());
        }

        for g in &local_targets {
            let serials: Vec<Option<u64>> = if g.serials.is_empty() {
                vec![None]
            } else {
                g.serials.iter().copied().map(Some).collect()
            };
            for serial in serials {
                let tid = RevokeSpool::new_tombstone_id();
                let item = SpooledRevocation {
                    tombstone_id: tid.clone(),
                    serial,
                    grant_id: g.grant_id.clone(),
                    pod: g.owner_pod.clone(),
                    session: Some(g.session.clone()),
                    nodes: Vec::new(),
                    reason: reason.clone(),
                    created_at: now,
                    record_only: false,
                    grant_ids: vec![g.grant_id.clone()],
                    thread_id: None,
                };
                self.spool.enqueue_async(item.clone()).await?;
                let _ = self.revoke_tx.send(item);
                tombstone_ids.push(tid);
            }
            for child_pod in &g.child_pods {
                let tid = format!("grant:{}:child-pod:{child_pod}", g.grant_id);
                let item = SpooledRevocation {
                    tombstone_id: tid.clone(),
                    serial: None,
                    grant_id: g.grant_id.clone(),
                    pod: child_pod.clone(),
                    session: None,
                    nodes: Vec::new(),
                    reason: reason.clone(),
                    created_at: now,
                    record_only: true,
                    grant_ids: Vec::new(),
                    thread_id: None,
                };
                self.spool.enqueue_async(item.clone()).await?;
                let _ = self.revoke_tx.send(item);
                tombstone_ids.push(tid);
            }
            revoked_grant_ids.push(g.grant_id.clone());
            revoked_by_owner
                .entry(g.owner_pod.clone())
                .or_default()
                .insert(g.grant_id.clone());
            all_revoked_ids.insert(g.grant_id.clone());
        }

        for (owner_pod, ids) in &revoked_by_owner {
            self.forget_grants(owner_pod, ids);
        }
        self.forget_delegated_for_grants(&all_revoked_ids);

        let flush = tokio::time::timeout(
            REVOKE_STORE_BUDGET.saturating_sub(budget_start.elapsed()),
            self.spool.flush_to_store(self.store.as_ref()),
        )
        .await;
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        let (flushed, spool_depth) = match flush {
            Ok(Ok((count, remaining))) => {
                self.metrics.set_revoke_spool_depth(remaining);
                self.metrics.record_revoke("ok");
                (count > 0 && remaining == 0, remaining)
            }
            Ok(Err(_)) | Err(_) => {
                self.metrics.record_store_error("flush_revocation");
                let depth = self.spool.depth_async().await.unwrap_or(1);
                self.metrics.set_revoke_spool_depth(depth);
                self.metrics.record_revoke("spooled");
                (false, depth)
            }
        };

        // B1 + B4 (F-06): Flush tombstones to the store FIRST, then best-effort notify signer
        // ONLY for SSH grants (with exact origin_jti) under one short shared wall-clock budget.
        let signer_targets: Vec<(String, String, Option<String>)> = matched
            .values()
            .filter(|g| g.kind == GrantKind::Ssh)
            .map(|g| {
                let origin_jti = g
                    .metadata
                    .get("jti")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                (g.pod.clone(), g.session.clone(), origin_jti)
            })
            .chain(
                local_targets
                    .iter()
                    .filter(|g| g.kind == GrantKind::Ssh)
                    .map(|g| (g.owner_pod.clone(), g.session.clone(), g.origin_jti.clone())),
            )
            .collect();
        self.notify_signer_revocations(&signer_targets).await;

        // M4: Always record lifecycle event and audit records for every owner-revoked grant
        // (even when `flushed` is false during a store outage), clearly distinguishing the
        // root-socket UID auth source from the self-reported `actor`. Fall back to structured
        // stderr logging and increment `audit_write_failure` if the store rejects the write.
        let audit_result = if flushed && !incomplete {
            "ok"
        } else {
            "spooled_or_incomplete"
        };
        let audit_targets: Vec<(String, String, String, String)> = matched
            .values()
            .map(|g| {
                (
                    g.id.clone(),
                    g.kind.as_str().to_owned(),
                    g.pod.clone(),
                    g.session.clone(),
                )
            })
            .chain(local_targets.iter().map(|g| {
                (
                    g.grant_id.clone(),
                    "unknown".to_owned(),
                    g.owner_pod.clone(),
                    g.session.clone(),
                )
            }))
            .collect();

        let audit_deadline = Instant::now() + OWNER_REVOKE_AUDIT_BUDGET;
        let store_degraded = !flushed || incomplete;
        let mut store_audit_unhealthy = false;
        for (gid, kind, pod, session) in audit_targets {
            let details = json!({
                "grant_id": gid,
                "reason": reason,
                "include_descendants": req.include_descendants,
                "self_reported_actor": req.actor,
                "auth_source": "root_node_socket_uid",
                "flushed": flushed,
                "incomplete": incomplete,
            });
            let event = NewGrantEvent {
                grant_id: gid.clone(),
                event_type: "owner_revoke".to_owned(),
                actor: attributed_actor.clone(),
                details: details.clone(),
                created_at: now,
            };
            // PR #44 follow-up: only enforce the 500 ms total audit budget when the store is
            // already degraded or after an audit write error/timeout; never drop audit records
            // while a healthy store is succeeding.
            let remaining = audit_deadline.saturating_duration_since(Instant::now());
            let budget_exhausted = store_degraded && remaining.is_zero();
            let event_timeout = if store_degraded {
                remaining.min(REVOKE_LOOKUP_TIMEOUT)
            } else {
                REVOKE_LOOKUP_TIMEOUT
            };
            let event_ok = if store_audit_unhealthy || budget_exhausted {
                false
            } else {
                match tokio::time::timeout(event_timeout, self.store.append_grant_event(&event))
                    .await
                {
                    Ok(Ok(_)) => true,
                    Ok(Err(BrokerError::StoreUnavailable(_))) | Err(_) => {
                        store_audit_unhealthy = true;
                        false
                    }
                    Ok(Err(_)) => false,
                }
            };
            if !event_ok {
                self.metrics.record_audit_write_failure("grant_event");
            }
            let audit = NewAuditRecord {
                kind,
                action: "owner_revoke".to_owned(),
                pod: Some(pod.clone()),
                session: Some(session),
                issuer: Some("root_node_socket".to_owned()),
                approver: Some(attributed_actor.clone()),
                result: audit_result.to_owned(),
                details: details.clone(),
                created_at: now,
            };
            let remaining = audit_deadline.saturating_duration_since(Instant::now());
            let budget_exhausted = store_degraded && remaining.is_zero();
            let audit_timeout = if store_degraded {
                remaining.min(REVOKE_LOOKUP_TIMEOUT)
            } else {
                REVOKE_LOOKUP_TIMEOUT
            };
            let audit_ok = if store_audit_unhealthy || budget_exhausted {
                false
            } else {
                match tokio::time::timeout(audit_timeout, self.store.append_audit(&audit)).await {
                    Ok(Ok(_)) => true,
                    Ok(Err(_)) | Err(_) => {
                        store_audit_unhealthy = true;
                        false
                    }
                }
            };
            if !audit_ok {
                self.metrics.record_audit_write_failure("audit");
                eprintln!(
                    "keywarden-broker: owner_revoke audit fallback: {}",
                    json!({
                        "action": "owner_revoke",
                        "grant_id": gid,
                        "pod": pod,
                        "approver": attributed_actor,
                        "self_reported_actor": req.actor,
                        "auth_source": "root_node_socket_uid",
                        "reason": reason,
                        "flushed": flushed,
                        "incomplete": incomplete,
                    })
                );
            }
        }

        // Best-effort db-gate role cleanup after audit records are written, bounded by a short
        // shared deadline so a slow db-gate never stalls owner_revoke. The periodic sweep retries
        // any remaining revoked (pod, tenant) roles.
        if self.cfg.db_gate.is_some() {
            let revoked_db_grants: Vec<GrantRecord> = matched
                .values()
                .filter(|g| g.kind == GrantKind::DbRead)
                .cloned()
                .collect();
            if !revoked_db_grants.is_empty() {
                let revoked_db_ids: BTreeSet<String> =
                    revoked_db_grants.iter().map(|g| g.id.clone()).collect();
                match tokio::time::timeout(
                    DB_REVOKE_CLEANUP_BUDGET,
                    self.cleanup_db_roles_for_revoked_grants(
                        &revoked_db_grants,
                        &revoked_db_ids,
                        now,
                    ),
                )
                .await
                {
                    Ok(None) => {}
                    Ok(Some(err)) => {
                        eprintln!("warning: db-gate role cleanup after owner_revoke failed: {err}");
                    }
                    Err(_) => {
                        eprintln!(
                            "warning: db-gate role cleanup after owner_revoke exceeded {}ms budget; sweep will retry",
                            DB_REVOKE_CLEANUP_BUDGET.as_millis()
                        );
                    }
                }
            }
        }

        self.metrics
            .observe_request("node", "owner_revoke", t0.elapsed().as_secs_f64());

        Ok(OwnerRevokeResponse {
            revoked_grant_ids,
            tombstone_ids,
            flushed,
            spool_depth,
            incomplete,
            incomplete_reason,
        })
    }

    /// Prunes expired revocation tombstones older than the configured retention window.
    ///
    /// Retention is clamped to at least twice `max_window_minutes` (minimum 1 hour) so active
    /// certificates can never outlive their revocation tombstones.
    pub async fn prune_expired_revocations(&self) -> Result<u64, BrokerError> {
        let min_hours = (i64::from(self.cfg.max_window_minutes) * 2 + 59) / 60;
        let retention_hours = self.cfg.revocation_retention_hours.max(min_hours).max(1);
        let cutoff = self.now() - Duration::hours(retention_hours);
        self.store
            .prune_revocations_before(cutoff)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("prune_revocations");
            })
    }

    /// Flushes any pending spooled revocations to the store.
    pub async fn flush_spool(&self) -> Result<(usize, usize), BrokerError> {
        let res = self.spool.flush_to_store(self.store.as_ref()).await;
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        match &res {
            Ok((_, remaining)) => self.metrics.set_revoke_spool_depth(*remaining),
            Err(_) => {
                self.metrics.record_store_error("flush_revocation");
                if let Ok(depth) = self.spool.depth_async().await {
                    self.metrics.set_revoke_spool_depth(depth);
                }
            }
        }
        res
    }

    /// Handles Phase A `shadow_compare` without signing or writing real grants.
    pub async fn shadow_compare(
        &self,
        mut peer: PeerIdentity,
        req: ShadowCompareRequest,
    ) -> Result<ShadowCompareResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(
            self.cfg.sa_verifier.as_deref(),
            req.sa_token.as_deref(),
            &mut peer,
        )?;
        let now = self.now();
        let mut mismatches = Vec::new();
        let mut shadow_token_spent = false;

        // 1. Pod identity comparison.
        if req.observed_pod != peer.pod_uid {
            self.metrics.record_shadow_mismatch("pod");
            mismatches.push("pod".to_owned());
        }

        // 2. Duration limits comparison.
        let limits_ok =
            req.observed_minutes >= 1 && req.observed_minutes <= self.cfg.max_grant_minutes;
        if req.observed_allowed && !limits_ok {
            self.metrics.record_shadow_mismatch("limits");
            mismatches.push("limits".to_owned());
        }

        // 3. Extension window cap comparison.
        if let Some(first_epoch) = req.observed_first_grant_epoch {
            if let Ok(first_at) = OffsetDateTime::from_unix_timestamp(first_epoch) {
                let candidate_end = now + Duration::minutes(i64::from(req.observed_minutes));
                let max_end = first_at + Duration::minutes(i64::from(self.cfg.max_window_minutes));
                if req.observed_allowed && candidate_end > max_end {
                    self.metrics.record_shadow_mismatch("extension_cap");
                    mismatches.push("extension_cap".to_owned());
                }
            }
        }

        // 4. Attestation check for observed nodes.
        let mut all_attested = !req.observed_nodes.is_empty();
        match self.load_attestations(&req.observed_nodes, now).await {
            Ok(loaded) => {
                for node in &req.observed_nodes {
                    if !matches!(loaded.get(node), Some(Some(att)) if attestation_ready(att, now)) {
                        all_attested = false;
                    }
                }
            }
            Err(_) => all_attested = false,
        }
        if req.observed_allowed && !all_attested {
            self.metrics.record_shadow_mismatch("attestation");
            mismatches.push("attestation".to_owned());
        }

        // 5. Optional token verification + shadow-only nonce spend.
        if let Some(ref raw_token) = req.token {
            let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
            opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
            opts.max_grant_minutes = self.cfg.max_grant_minutes;
            match verify_token(raw_token, &self.cfg.issuer_keys, &opts) {
                Ok(verified) => {
                    let tok_nodes: BTreeSet<&str> = verified
                        .claims
                        .nodes
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(String::as_str)
                        .collect();
                    let obs_nodes: BTreeSet<&str> =
                        req.observed_nodes.iter().map(String::as_str).collect();
                    if tok_nodes != obs_nodes {
                        self.metrics.record_shadow_mismatch("nodes");
                        mismatches.push("nodes".to_owned());
                    }
                    let outcome = self
                        .store
                        .spend_shadow_nonce(
                            &verified.claims.jti,
                            &format!("shadow:{}", peer.pod_uid),
                            now,
                        )
                        .await
                        .inspect_err(|_| {
                            self.metrics.record_store_error("spend_shadow_nonce");
                        })?;
                    shadow_token_spent = outcome == SpendOutcome::Spent;
                }
                Err(_) => {
                    if req.observed_allowed {
                        self.metrics.record_shadow_mismatch("nodes");
                        mismatches.push("nodes".to_owned());
                    }
                }
            }
        }

        // 6. Optional revoke result comparison (Keywarden revoke always succeeds locally).
        if req.observed_revoke_ok == Some(false) {
            self.metrics.record_shadow_mismatch("revoke");
            mismatches.push("revoke".to_owned());
        }

        self.metrics
            .observe_request("shadow", "shadow_compare", t0.elapsed().as_secs_f64());

        Ok(ShadowCompareResponse {
            matched: mismatches.is_empty(),
            mismatches,
            shadow_token_spent,
        })
    }

    /// Handles Phase A shadow tee payloads without signing certificates or writing grants.
    pub async fn shadow_compare_tee(
        &self,
        payload: TeeShadowPayload,
    ) -> Result<ShadowCompareResponse, BrokerError> {
        let t0 = Instant::now();
        let now = self.now();
        let mut mismatches = Vec::new();

        if payload.pod.uid.trim().is_empty() {
            self.metrics.record_shadow_mismatch("pod");
            mismatches.push("pod".to_owned());
        }

        match payload.action.as_str() {
            "ssh" | "ssh-extend" => {
                let limits_ok =
                    payload.minutes >= 1 && payload.minutes <= self.cfg.max_grant_minutes;
                if payload.decision.granted && !limits_ok {
                    self.metrics.record_shadow_mismatch("limits");
                    mismatches.push("limits".to_owned());
                }

                let mut all_attested = !payload.nodes.is_empty();
                let mut to_check: Vec<String> = Vec::new();
                for node in &payload.nodes {
                    if self.cfg.static_targets.contains(node) {
                        continue;
                    }
                    // Go-only nodes (no attestation key here) are out of scope.
                    if self.cfg.node_keys.get(node).is_none() {
                        // Watch this during the gate: an empty key ring skips every node.
                        if payload.decision.granted {
                            self.metrics.record_shadow_node_skipped(node);
                        }
                        continue;
                    }
                    to_check.push(node.clone());
                }
                if !to_check.is_empty() {
                    match self.load_attestations(&to_check, now).await {
                        Ok(loaded) => {
                            for node in &to_check {
                                if !matches!(
                                    loaded.get(node),
                                    Some(Some(att)) if attestation_ready(att, now)
                                ) {
                                    all_attested = false;
                                }
                            }
                        }
                        Err(_) => {
                            self.metrics.record_store_error("get_node_attestation");
                            all_attested = false;
                        }
                    }
                }
                if payload.decision.granted && !all_attested {
                    self.metrics.record_shadow_mismatch("attestation");
                    mismatches.push("attestation".to_owned());
                }
            }
            // `revoked:false` with HTTP 200 means no grant existed: a normal no-op.
            "ssh-revoke" if !payload.decision.granted => {
                self.metrics.record_shadow_mismatch("revoke");
                mismatches.push("revoke".to_owned());
            }
            _ => {}
        }

        self.metrics
            .observe_request("shadow", "shadow_compare", t0.elapsed().as_secs_f64());

        Ok(ShadowCompareResponse {
            matched: mismatches.is_empty(),
            mismatches,
            shadow_token_spent: false,
        })
    }

    /// Handles node-socket `submit_attestation` (root-only).
    pub async fn submit_attestation(
        &self,
        raw_token: &str,
    ) -> Result<SubmitAttestationResponse, BrokerError> {
        let t0 = Instant::now();
        let now = self.now();
        let healthz = match self.signer.healthz().await {
            Ok(h) => {
                self.metrics.record_signer_call("healthz", "ok");
                h
            }
            Err(e) => {
                self.metrics.record_signer_call("healthz", "error");
                return Err(e);
            }
        };

        let verified = verify_attestation(
            raw_token,
            &self.cfg.node_keys,
            &healthz.ca_fingerprint,
            now,
            self.cfg.attestation_max_age_seconds,
            self.cfg.attestation_clock_skew_seconds,
        )?;

        let expires_at =
            verified.timestamp + Duration::seconds(self.cfg.attestation_max_age_seconds);
        let record = NodeAttestationRecord {
            node: verified.payload.node.clone(),
            token: raw_token.to_owned(),
            ca_fingerprint: verified.payload.ca_fingerprint,
            attested_at: verified.timestamp,
            expires_at,
            sshd_config_ok: verified.payload.sshd_config_ok,
            revoked_keys_readable: verified.payload.revoked_keys_readable,
            loopback_test_ok: verified.payload.loopback_test_ok,
            updated_at: now,
        };
        self.store
            .upsert_node_attestation(&record)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("upsert_node_attestation");
            })?;
        // Drop the cached copy so a new (possibly failed) attestation takes effect at once.
        self.invalidate_attestation(&record.node);

        let age = (now - verified.timestamp).as_seconds_f64();
        self.metrics.set_node_attestation_age(&record.node, age);
        self.metrics
            .observe_request("node", "submit_attestation", t0.elapsed().as_secs_f64());

        Ok(SubmitAttestationResponse {
            node: record.node,
            expires_at: keywarden_token::format_utc_rfc3339(expires_at).unwrap_or_default(),
        })
    }

    /// Handles node-socket `list_revocations` (root-only), returning the first page of
    /// revocations using default row and byte limits.
    pub async fn list_revocations(
        &self,
        after_id: i64,
        node: Option<&str>,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.list_revocations_page(after_id, node, None, None)
            .await
            .map(|page| page.revocations)
    }

    /// Handles node-socket `list_revocations` (root-only) with row and byte paging, omitted
    /// free-text `reason` and `nodes`, and an explicit `incomplete` degraded flag when the
    /// backing store or spool read fails.
    pub async fn list_revocations_page(
        &self,
        after_id: i64,
        node: Option<&str>,
        limit: Option<usize>,
        max_bytes: Option<usize>,
    ) -> Result<RevocationFeedPage, BrokerError> {
        self.list_revocations_page_with_spool(after_id, node, limit, max_bytes, None)
            .await
    }

    /// Paged `list_revocations` supporting continuation across locally spooled entries via
    /// `spool_cursor` (M1) so clients never loop when spooled entries exceed one page.
    pub async fn list_revocations_page_with_spool(
        &self,
        after_id: i64,
        node: Option<&str>,
        limit: Option<usize>,
        max_bytes: Option<usize>,
        spool_cursor: Option<&str>,
    ) -> Result<RevocationFeedPage, BrokerError> {
        let t0 = Instant::now();
        let now = self.now();
        let row_limit = limit
            .unwrap_or(DEFAULT_REVOCATION_PAGE_ROWS)
            .clamp(1, MAX_REVOCATION_PAGE_ROWS);
        let byte_budget = max_bytes
            .unwrap_or(DEFAULT_REVOCATION_PAGE_BYTES)
            .clamp(MIN_REVOCATION_PAGE_BYTES, MAX_REVOCATION_PAGE_BYTES)
            .saturating_sub(REVOCATION_FEED_ENVELOPE_OVERHEAD);

        let mut incomplete = false;
        let mut has_more = false;
        let mut db_records = match self
            .store
            .list_revocations_after_limited(after_id, row_limit.saturating_add(1))
            .await
        {
            Ok(mut recs) => {
                if recs.len() > row_limit {
                    has_more = true;
                    recs.truncate(row_limit);
                }
                recs
            }
            Err(_) => {
                self.metrics.record_store_error("list_revocations");
                incomplete = true;
                Vec::new()
            }
        };

        // Populate the derived SSH principal for stored child-pod tombstones so nodes
        // terminate active child SSH sessions immediately, and omit free-text `reason`
        // and `nodes` from the node feed (F-02, H2).
        for rec in &mut db_records {
            rec.reason.clear();
            rec.nodes.clear();
            if rec.serial.is_none()
                && rec.user.is_none()
                && !rec.pod.is_empty()
                && rec
                    .tombstone_id
                    .as_deref()
                    .is_some_and(|tid| tid.starts_with("grant:") && tid.contains(":child-pod:"))
            {
                rec.user = Some(derive_principal(&rec.pod));
            }
        }

        let mut page: Vec<RevocationRecord> = Vec::with_capacity(db_records.len());
        let mut used_bytes = 0usize;
        let mut next_cursor = after_id;
        let mut seen_tids: BTreeSet<String> = BTreeSet::new();

        for rec in db_records {
            let rec_bytes = serde_json::to_vec(&rec).map(|b| b.len() + 1).unwrap_or(512);
            if !page.is_empty() && used_bytes.saturating_add(rec_bytes) > byte_budget {
                has_more = true;
                break;
            }
            if let Some(ref tid) = rec.tombstone_id {
                seen_tids.insert(tid.clone());
            }
            next_cursor = next_cursor.max(rec.id);
            used_bytes = used_bytes.saturating_add(rec_bytes);
            page.push(rec);
        }

        // Include locally spooled tombstones not yet flushed to PostgreSQL so the local node
        // applies revocations even while PostgreSQL is down, still respecting the page budget
        // and advancing `next_spool_cursor` cleanly across pages (M1).
        // Preserve any incoming `spool_cursor` when DB rows alone fill the page so the caller
        // never restarts spool pagination from the beginning.
        let mut last_spool_cursor: Option<String> = spool_cursor.map(str::to_owned);
        let mut spool_truncated = false;
        let spooled = self.spool.list_async().await;
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        match spooled {
            Ok(pending) => {
                for (path, item) in pending {
                    let file_key = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(item.tombstone_id.as_str())
                        .to_owned();
                    if spool_cursor.is_some_and(|cursor| file_key.as_str() <= cursor) {
                        continue;
                    }
                    if seen_tids.contains(item.tombstone_id.as_str()) {
                        continue;
                    }
                    // Name the pod principal only for a spooled pod-wide tombstone: no serial
                    // and no session scope. A node then ends the sessions of that user. A
                    // session-scoped revoke with no serial has no node effect, so a revoke
                    // for one session never ends another healthy session of the pod. The
                    // pod comes from the broker's own record, never from a request body.
                    let user =
                        (item.serial.is_none() && item.session.is_none() && !item.pod.is_empty())
                            .then(|| derive_principal(&item.pod));
                    let rec = RevocationRecord {
                        id: 0,
                        tombstone_id: Some(item.tombstone_id),
                        serial: item.serial,
                        grant_id: item.grant_id,
                        pod: item.pod,
                        nodes: Vec::new(),
                        reason: String::new(),
                        created_at: item.created_at,
                        user,
                    };
                    let rec_bytes = serde_json::to_vec(&rec).map(|b| b.len() + 1).unwrap_or(512);
                    if !page.is_empty()
                        && (page.len() >= row_limit
                            || used_bytes.saturating_add(rec_bytes) > byte_budget)
                    {
                        has_more = true;
                        spool_truncated = true;
                        break;
                    }
                    if let Some(ref tid) = rec.tombstone_id {
                        seen_tids.insert(tid.clone());
                    }
                    last_spool_cursor = Some(file_key);
                    used_bytes = used_bytes.saturating_add(rec_bytes);
                    page.push(rec);
                }
            }
            Err(_) => {
                incomplete = true;
            }
        }
        let next_spool_cursor = if spool_truncated || (has_more && spool_cursor.is_some()) {
            last_spool_cursor
        } else {
            None
        };

        if let Some(node_name) = node.map(str::trim).filter(|n| !n.is_empty()) {
            if !incomplete || !page.is_empty() {
                let lag = page
                    .iter()
                    .map(|r| (now - r.created_at).as_seconds_f64().max(0.0))
                    .fold(0.0_f64, f64::max);
                self.metrics.set_tombstone_lag(node_name, lag);
            }
        }

        self.metrics
            .observe_request("node", "list_revocations", t0.elapsed().as_secs_f64());
        Ok(RevocationFeedPage {
            revocations: page,
            has_more,
            next_cursor,
            incomplete,
            next_spool_cursor,
        })
    }

    /// Automatically re-signs active SSH grants whose current certificate is approaching
    /// expiry while the overall approved grant window remains active (F-07 Option a).
    pub async fn resign_expiring_ssh_grants(
        &self,
        lead_time: std::time::Duration,
    ) -> Result<usize, BrokerError> {
        let now = self.now();
        let grants = self.store.list_active_grants(now).await.inspect_err(|_| {
            self.metrics.record_store_error("list_active_grants");
        })?;
        let lead_secs = i64::try_from(lead_time.as_secs()).unwrap_or(i64::MAX);
        let renew_cutoff = u64::try_from((now + Duration::seconds(lead_secs)).unix_timestamp())
            .unwrap_or(u64::MAX);
        let mut resigned = 0usize;

        for mut g in grants {
            if g.kind != GrantKind::Ssh || g.state != GrantState::Active || g.expires_at <= now {
                continue;
            }
            let grant_expires_epoch = u64::try_from(g.expires_at.unix_timestamp()).unwrap_or(0);
            let fallback_cert_exp = g
                .metadata
                .get("cert_expires_at")
                .and_then(serde_json::Value::as_u64);
            let min_node_cert_exp = g
                .nodes
                .iter()
                .filter_map(|n| node_cert_expiry(&g.metadata, n, fallback_cert_exp))
                .min()
                .or(fallback_cert_exp);
            let Some(cert_expires_at) = min_node_cert_exp else {
                continue;
            };
            if cert_expires_at >= grant_expires_epoch || cert_expires_at > renew_cutoff {
                continue;
            }
            let Some(public_key) = g
                .metadata
                .get("public_key")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            if self
                .has_pending_revoke(&g.pod, &g.session, Some(&g.id))
                .await
                .unwrap_or(true)
            {
                continue;
            }

            let attested_nodes: Vec<String> = g
                .nodes
                .iter()
                .filter(|n| !self.cfg.static_targets.contains(n))
                .cloned()
                .collect();
            let loaded = match self.load_attestations(&attested_nodes, now).await {
                Ok(l) => l,
                Err(_) => {
                    self.metrics.record_store_error("get_node_attestation");
                    continue;
                }
            };
            // B5 + N2 (F-07): Filter to the ready subset of nodes whose certificate actually
            // needs renewal (static targets plus nodes with fresh healthy attestations) so one
            // unready node never blocks renewal for healthy nodes, and unready nodes never receive
            // a renewed expiry.
            let mut ready_nodes = Vec::with_capacity(g.nodes.len());
            let mut att_tokens = Vec::with_capacity(attested_nodes.len());
            for node in &g.nodes {
                let node_exp = node_cert_expiry(&g.metadata, node, fallback_cert_exp)
                    .unwrap_or(cert_expires_at);
                if node_exp >= grant_expires_epoch || node_exp > renew_cutoff {
                    continue;
                }
                if self.cfg.static_targets.contains(node) {
                    ready_nodes.push(node.clone());
                    continue;
                }
                if let Some(rec) = loaded.get(node).and_then(Option::as_ref) {
                    if attestation_ready(rec, now) {
                        ready_nodes.push(node.clone());
                        att_tokens.push(rec.token.clone());
                    }
                }
            }
            if ready_nodes.is_empty() {
                continue;
            }

            let user = g
                .metadata
                .get("user")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| g.approver.clone());
            let thread = g
                .metadata
                .get("thread")
                .or_else(|| g.metadata.get("owner_thread_id"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("auto-resign")
                .to_owned();
            let principal = g
                .principal
                .clone()
                .unwrap_or_else(|| derive_principal(&g.pod));
            let expected_jti = g
                .metadata
                .get("jti")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);

            let sign_req = SignRequest {
                pod: g.pod.clone(),
                session: g.session.clone(),
                user,
                thread,
                principal,
                public_key,
                nodes: ready_nodes.clone(),
                minutes: None,
                token: None,
                request_id: None,
                attestations: att_tokens,
                delegated_from_pod: None,
                delegated_from_session: None,
                delegated_thread_id: None,
                delegated_ancestor_thread_ids: None,
                delegated_approval_tokens: None,
                parent_first_grant_at: None,
                parent_expires_at: None,
                expected_jti: expected_jti.clone(),
            };
            let sign_resp = match self.signer.sign(sign_req).await {
                Ok(resp) => {
                    self.metrics.record_signer_call("sign", "ok");
                    resp
                }
                Err(_) => {
                    self.metrics.record_signer_call("sign", "error");
                    continue;
                }
            };

            // R3: Backfill missing grant nodes with the pre-renewal `cert_expires_at` before
            // raising `cert_expires_at`, so pre-upgrade grants without `node_cert_expires_at`
            // never accidentally extend unready nodes during a partial renewal.
            let updated_node_exp = updated_node_cert_expires_map(
                &g.metadata,
                &g.nodes,
                Some(cert_expires_at),
                &ready_nodes,
                sign_resp.valid_before,
            );
            g.serials.push(sign_resp.serial);
            if let Some(obj) = g.metadata.as_object_mut() {
                obj.insert("cert_expires_at".to_owned(), json!(sign_resp.valid_before));
                obj.insert("node_cert_expires_at".to_owned(), updated_node_exp);
            }
            g.updated_at = now;

            let event = NewGrantEvent {
                grant_id: g.id.clone(),
                event_type: "auto_resign".to_owned(),
                actor: "broker".to_owned(),
                details: json!({
                    "serial": sign_resp.serial,
                    "valid_before": sign_resp.valid_before,
                    "grant_expires_at": grant_expires_epoch,
                    "nodes": ready_nodes,
                }),
                created_at: now,
            };
            let audit = NewAuditRecord {
                kind: GrantKind::Ssh.as_str().to_owned(),
                action: "auto_resign".to_owned(),
                pod: Some(g.pod.clone()),
                session: Some(g.session.clone()),
                issuer: Some(g.issuer.clone()),
                approver: Some(g.approver.clone()),
                result: "ok".to_owned(),
                details: json!({
                    "grant_id": g.id,
                    "serial": sign_resp.serial,
                    "valid_before": sign_resp.valid_before,
                    "grant_expires_at": grant_expires_epoch,
                }),
                created_at: now,
            };
            if let Err(err) = self
                .store
                .write_grant_change(&GrantChange {
                    write: GrantWrite::AppendResign,
                    grant: g.clone(),
                    event: Some(event),
                    audit: Some(audit),
                })
                .await
            {
                self.record_grant_write_error(&err, "update_grant");
                if matches!(err, BrokerError::GrantConflict(_)) {
                    let _ = self
                        .store
                        .record_revocation(&NewRevocation {
                            tombstone_id: Some(format!("grant:{}:{}", g.id, sign_resp.serial)),
                            serial: Some(sign_resp.serial),
                            grant_id: g.id.clone(),
                            pod: g.pod.clone(),
                            nodes: g.nodes.clone(),
                            reason: "grant revoked during auto-resign".to_owned(),
                            created_at: now,
                        })
                        .await;
                }
                continue;
            }

            let owner_thread = g
                .metadata
                .get("owner_thread_id")
                .or_else(|| g.metadata.get("t3_ssh_owner_thread"))
                .and_then(serde_json::Value::as_str);
            self.remember_grant(
                &g.pod,
                &g.id,
                &g.session,
                sign_resp.serial,
                g.expires_at,
                owner_thread,
                expected_jti.as_deref(),
            );
            self.metrics
                .record_grant(GrantKind::Ssh.as_str(), "auto_resign");
            resigned += 1;
        }

        Ok(resigned)
    }

    /// Returns active SSH grant expiry renewal records for `node` so the node daemon
    /// can renew on-disk session expiry records when certificates are re-signed within
    /// a multi-hour grant window (F-07 Option a).
    pub async fn list_grant_expiries(
        &self,
        node: &str,
    ) -> Result<Vec<NodeGrantExpiry>, BrokerError> {
        let t0 = Instant::now();
        let node = node.trim();
        if node.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.now();
        let grants = self.store.list_active_grants(now).await.inspect_err(|_| {
            self.metrics.record_store_error("list_active_grants");
        })?;
        let mut out = Vec::new();
        for g in grants {
            if g.kind != GrantKind::Ssh || g.state != GrantState::Active || g.expires_at <= now {
                continue;
            }
            if !g.nodes.iter().any(|n| n == node) {
                continue;
            }
            if self
                .has_pending_revoke(&g.pod, &g.session, Some(&g.id))
                .await
                .unwrap_or(true)
            {
                continue;
            }
            let grant_expires = u64::try_from(g.expires_at.unix_timestamp()).unwrap_or(0);
            let fallback_cert_exp = g
                .metadata
                .get("cert_expires_at")
                .and_then(serde_json::Value::as_u64);
            let expires_at = node_cert_expiry(&g.metadata, node, fallback_cert_exp)
                .map(|c| c.min(grant_expires))
                .unwrap_or(grant_expires);

            out.push(NodeGrantExpiry {
                user: g
                    .principal
                    .clone()
                    .unwrap_or_else(|| derive_principal(&g.pod)),
                pod: g.pod.clone(),
                session: g.session.clone(),
                expires_at,
                serial: g.serials.last().copied(),
            });

            let mut child_latest: BTreeMap<(String, String), u64> = BTreeMap::new();
            for cs in extract_child_serials(&g.metadata) {
                child_latest.insert((cs.pod, cs.session), cs.serial);
            }
            for ((pod, session), serial) in child_latest {
                out.push(NodeGrantExpiry {
                    user: derive_principal(&pod),
                    pod,
                    session,
                    expires_at,
                    serial: Some(serial),
                });
            }
        }
        self.metrics
            .observe_request("node", "list_grant_expiries", t0.elapsed().as_secs_f64());
        Ok(out)
    }
}

fn truncate_to_micros(dt: OffsetDateTime) -> OffsetDateTime {
    let nanos = (dt.nanosecond() / 1_000) * 1_000;
    dt.replace_nanosecond(nanos).unwrap_or(dt)
}

fn select_effective_db_read_grant<'a>(
    active_grants: &'a [GrantRecord],
    pod_uid: &str,
    tenant: &str,
    exclude_ids: &BTreeSet<String>,
    now: OffsetDateTime,
) -> Option<&'a GrantRecord> {
    active_grants
        .iter()
        .filter(|g| {
            g.kind == GrantKind::DbRead
                && g.state == GrantState::Active
                && g.expires_at > now
                && !exclude_ids.contains(&g.id)
                && g.nodes.iter().any(|t| t == tenant)
                && (g.pod == pod_uid
                    || extract_child_pods(&g.metadata)
                        .iter()
                        .any(|c| c.pod == pod_uid))
        })
        .max_by_key(|g| g.expires_at)
}

fn derive_pod_hash(pod_uid: &str) -> String {
    let principal = derive_principal(pod_uid);
    principal
        .strip_prefix(AGENT_PRINCIPAL_PREFIX)
        .unwrap_or(&principal)
        .to_owned()
}

/// Builds a deterministic, filename-safe tombstone identifier for pod-scoped outage fallback
/// revocations so repeated calls from the same pod (and optional session) deduplicate cleanly
/// inside [`RevokeSpool::enqueue`].
fn fallback_pod_tombstone_id(pod_uid: &str, session: Option<&str>) -> String {
    let safe_pod = if !pod_uid.is_empty()
        && !pod_uid.contains("..")
        && pod_uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        pod_uid.to_owned()
    } else {
        format!("h{}", derive_pod_hash(pod_uid))
    };
    match session {
        Some(sess) => {
            let h1 = derive_pod_hash(sess);
            let h2 = derive_pod_hash(&format!("sess-salt:{sess}"));
            format!("pod:{safe_pod}:sess:{h1}{h2}")
        }
        None => format!("pod:{safe_pod}"),
    }
}

fn verify_cloudwarden_secret_claim(
    secret_claim: &str,
    action: SecretAction,
    project: &str,
    keys: &[String],
) -> Result<(), BrokerError> {
    let (approved_action, target) = match secret_claim.split_once(':') {
        Some(("read" | "get", rest)) => (SecretAction::Read, rest),
        Some(("write" | "set", rest)) => (SecretAction::Write, rest),
        Some((other, _)) => {
            return Err(BrokerError::ClaimMismatch(format!(
                "unsupported action prefix '{other}' in secret claim"
            )));
        }
        None => (SecretAction::Read, secret_claim),
    };

    if approved_action != action {
        return Err(BrokerError::ClaimMismatch(
            "token secret action does not match request action".to_owned(),
        ));
    }

    let Some((claim_project, keys_part)) = target.split_once('/') else {
        return Err(BrokerError::ClaimMismatch(
            "token secret claim must have format '[action:]<project>/<key>[,<key>...]'".to_owned(),
        ));
    };

    if claim_project != project {
        return Err(BrokerError::ClaimMismatch(
            "token secret project does not match request project".to_owned(),
        ));
    }

    let mut approved_keys = BTreeSet::new();
    for raw_key in keys_part.split(',') {
        if raw_key.is_empty() || raw_key.trim() != raw_key {
            return Err(BrokerError::ClaimMismatch(
                "token secret claim contains an empty or untrimmed key".to_owned(),
            ));
        }
        approved_keys.insert(raw_key);
    }
    if approved_keys.is_empty() {
        return Err(BrokerError::ClaimMismatch(
            "token secret claim must list at least one key".to_owned(),
        ));
    }

    let mut requested_keys = BTreeSet::new();
    for key in keys {
        if !requested_keys.insert(key.as_str()) {
            return Err(BrokerError::InvalidRequest(
                "keys must not contain duplicates".to_owned(),
            ));
        }
    }

    if requested_keys != approved_keys {
        return Err(BrokerError::ClaimMismatch(
            "token secret keys do not match request keys".to_owned(),
        ));
    }

    Ok(())
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn generate_grant_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!("grt-{}", hex::encode(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScopedGrantMeta {
    scope: GrantScope,
    owner_thread_id: String,
    target_threads: Vec<String>,
    owner_ancestor_thread_ids: Vec<String>,
}

fn validate_bounded_text(
    field: &str,
    value: &str,
    max_chars: usize,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<(), BrokerError> {
    if !allow_empty && value.trim().is_empty() {
        return Err(BrokerError::InvalidRequest(format!(
            "{field} must not be empty"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(BrokerError::InvalidRequest(format!(
            "{field} must not contain NUL or control characters"
        )));
    }
    if value.chars().count() > max_chars || value.len() > max_bytes {
        return Err(BrokerError::InvalidRequest(format!(
            "{field} exceeds maximum length ({max_chars} chars / {max_bytes} bytes)"
        )));
    }
    Ok(())
}

fn validate_revoke_request(req: &RevokeRequest) -> Result<(), BrokerError> {
    if let Some(ref reason) = req.reason {
        validate_bounded_text(
            "reason",
            reason,
            MAX_REVOKE_REASON_CHARS,
            MAX_REVOKE_REASON_BYTES,
            true,
        )?;
    }
    if let Some(ref session) = req.session {
        validate_bounded_text(
            "session",
            session,
            MAX_REVOKE_SESSION_CHARS,
            MAX_REVOKE_SESSION_CHARS,
            false,
        )?;
    }
    if let Some(ref grant_id) = req.grant_id {
        validate_bounded_text(
            "grant_id",
            grant_id,
            MAX_REVOKE_GRANT_ID_CHARS,
            MAX_REVOKE_GRANT_ID_CHARS,
            false,
        )?;
    }
    if req.nodes.len() > MAX_REVOKE_NODES {
        return Err(BrokerError::InvalidRequest(format!(
            "nodes count exceeds maximum of {MAX_REVOKE_NODES}"
        )));
    }
    for node in &req.nodes {
        validate_bounded_text(
            "node",
            node,
            MAX_REVOKE_NODE_NAME_CHARS,
            MAX_REVOKE_NODE_NAME_CHARS,
            false,
        )?;
    }
    Ok(())
}

fn validate_owner_revoke_request(req: &OwnerRevokeRequest) -> Result<(), BrokerError> {
    validate_bounded_text(
        "actor",
        &req.actor,
        MAX_OWNER_FIELD_CHARS,
        MAX_OWNER_FIELD_CHARS,
        false,
    )?;
    if req.grant_id.is_none() && req.pod.is_none() && req.thread_id.is_none() {
        return Err(BrokerError::InvalidRequest(
            "owner_revoke requires at least one of grant_id, pod, or thread_id".to_owned(),
        ));
    }
    if let Some(ref grant_id) = req.grant_id {
        validate_bounded_text(
            "grant_id",
            grant_id,
            MAX_REVOKE_GRANT_ID_CHARS,
            MAX_REVOKE_GRANT_ID_CHARS,
            false,
        )?;
    }
    if let Some(ref pod) = req.pod {
        validate_bounded_text(
            "pod",
            pod,
            MAX_OWNER_FIELD_CHARS,
            MAX_OWNER_FIELD_CHARS,
            false,
        )?;
    }
    if let Some(ref thread_id) = req.thread_id {
        validate_bounded_text(
            "thread_id",
            thread_id,
            MAX_OWNER_FIELD_CHARS,
            MAX_OWNER_FIELD_CHARS,
            false,
        )?;
    }
    if let Some(ref reason) = req.reason {
        validate_bounded_text(
            "reason",
            reason,
            MAX_REVOKE_REASON_CHARS,
            MAX_REVOKE_REASON_BYTES,
            true,
        )?;
    }
    Ok(())
}

fn grant_owner_thread(grant: &GrantRecord) -> Option<String> {
    parse_scope_metadata(&grant.metadata)
        .map(|m| m.owner_thread_id)
        .or_else(|| t3_ssh_owner_thread(grant).map(str::to_owned))
        .or_else(|| {
            grant
                .metadata
                .get("thread")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
}

fn t3_ssh_owner_thread(grant: &GrantRecord) -> Option<&str> {
    grant
        .metadata
        .get("t3_ssh_owner_thread")
        .and_then(serde_json::Value::as_str)
}

impl ScopedGrantMeta {
    fn authorizes(&self, lineage: &ThreadLineage) -> bool {
        match self.scope {
            GrantScope::Thread => lineage.thread_id == self.owner_thread_id,
            GrantScope::ThreadAndChildren => lineage.matches_ancestor(&self.owner_thread_id),
            GrantScope::ThreadToThread => self
                .target_threads
                .iter()
                .any(|target| target == &lineage.thread_id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChildPodEntry {
    pod: String,
    principal: String,
    thread_id: String,
    namespace: Option<String>,
    pod_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChildSerialEntry {
    pub(crate) pod: String,
    pub(crate) serial: u64,
    pub(crate) thread_id: String,
    pub(crate) session: String,
}

pub(crate) fn grant_owner_thread_for_spool(grant: &GrantRecord) -> Option<String> {
    parse_scope_metadata(&grant.metadata)
        .map(|m| m.owner_thread_id)
        .or_else(|| t3_ssh_owner_thread(grant).map(str::to_owned))
}

pub(crate) fn extract_child_serials_for_spool(meta: &serde_json::Value) -> Vec<ChildSerialEntry> {
    extract_child_serials(meta)
}

fn apply_scope_metadata(meta: &mut serde_json::Value, scoped: &ScopedGrantMeta) {
    let Some(obj) = meta.as_object_mut() else {
        return;
    };
    obj.insert("grant_scope".to_owned(), json!(scoped.scope.as_str()));
    obj.insert(
        "owner_thread_id".to_owned(),
        json!(scoped.owner_thread_id.as_str()),
    );
    if scoped.scope == GrantScope::ThreadToThread {
        obj.insert("target_threads".to_owned(), json!(scoped.target_threads));
    }
    if !scoped.owner_ancestor_thread_ids.is_empty() {
        obj.insert(
            "owner_ancestor_thread_ids".to_owned(),
            json!(scoped.owner_ancestor_thread_ids),
        );
    }
}

fn parse_scope_metadata(meta: &serde_json::Value) -> Option<ScopedGrantMeta> {
    let scope_raw = meta.get("grant_scope")?.as_str()?;
    let scope = match scope_raw {
        "thread" => GrantScope::Thread,
        "thread_and_children" => GrantScope::ThreadAndChildren,
        "thread_to_thread" => GrantScope::ThreadToThread,
        _ => return None,
    };
    let owner_thread_id = meta
        .get("owner_thread_id")
        .and_then(serde_json::Value::as_str)?
        .to_owned();
    if owner_thread_id.is_empty() {
        return None;
    }
    let target_threads = match scope {
        GrantScope::ThreadToThread => {
            let arr = meta
                .get("target_threads")
                .and_then(serde_json::Value::as_array)?;
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v.as_str()?;
                if s.is_empty() {
                    return None;
                }
                out.push(s.to_owned());
            }
            if out.is_empty() {
                return None;
            }
            out
        }
        _ => Vec::new(),
    };
    let owner_ancestor_thread_ids = meta
        .get("owner_ancestor_thread_ids")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(ScopedGrantMeta {
        scope,
        owner_thread_id,
        target_threads,
        owner_ancestor_thread_ids,
    })
}

fn record_child_serial(
    meta: &mut serde_json::Value,
    entry: &ChildSerialEntry,
) -> Result<(), BrokerError> {
    let obj = meta
        .as_object_mut()
        .ok_or_else(|| BrokerError::Store("grant metadata is not a JSON object".to_owned()))?;
    let list = obj
        .entry("child_serials".to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let arr = list.as_array_mut().ok_or_else(|| {
        BrokerError::Store("grant metadata child_serials is not an array".to_owned())
    })?;
    let already_present = arr.iter().any(|item| {
        item.get("pod")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|p| p == entry.pod)
            && item
                .get("serial")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|s| s == entry.serial)
    });
    if already_present {
        return Ok(());
    }
    arr.push(json!({
        "pod": entry.pod,
        "serial": entry.serial,
        "thread_id": entry.thread_id,
        "session": entry.session,
    }));
    Ok(())
}

fn extract_child_serials(meta: &serde_json::Value) -> Vec<ChildSerialEntry> {
    let Some(arr) = meta
        .get("child_serials")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(pod) = item
            .get("pod")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(serial) = item.get("serial").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let thread_id = item
            .get("thread_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let session = item
            .get("session")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        out.push(ChildSerialEntry {
            pod: pod.to_owned(),
            serial,
            thread_id,
            session,
        });
    }
    out
}

fn record_child_pod(
    meta: &mut serde_json::Value,
    entry: &ChildPodEntry,
) -> Result<(), BrokerError> {
    let obj = meta
        .as_object_mut()
        .ok_or_else(|| BrokerError::Store("grant metadata is not a JSON object".to_owned()))?;
    let list = obj
        .entry("child_pods".to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let arr = list.as_array_mut().ok_or_else(|| {
        BrokerError::Store("grant metadata child_pods is not an array".to_owned())
    })?;
    let already_present = arr.iter().any(|item| {
        item.as_str() == Some(entry.pod.as_str())
            || item
                .get("pod")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|p| p == entry.pod)
    });
    if already_present {
        return Ok(());
    }
    if arr.len() >= MAX_CHILD_PODS_PER_GRANT {
        return Err(BrokerError::GrantError(format!(
            "scoped grant child pod limit ({MAX_CHILD_PODS_PER_GRANT}) reached"
        )));
    }
    let mut item = json!({
        "pod": entry.pod,
        "principal": entry.principal,
        "thread_id": entry.thread_id,
    });
    if let Some(ref ns) = entry.namespace {
        item["namespace"] = json!(ns);
    }
    if let Some(ref name) = entry.pod_name {
        item["pod_name"] = json!(name);
    }
    arr.push(item);
    Ok(())
}

fn record_approval_token(meta: &mut serde_json::Value, raw_token: &str) {
    let Some(obj) = meta.as_object_mut() else {
        return;
    };
    let list = obj
        .entry("approval_tokens".to_owned())
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    let Some(arr) = list.as_array_mut() else {
        return;
    };
    if !arr.iter().any(|v| v.as_str() == Some(raw_token)) {
        arr.push(serde_json::Value::String(raw_token.to_owned()));
    }
}

fn extract_approval_tokens(meta: &serde_json::Value) -> Vec<String> {
    let Some(arr) = meta
        .get("approval_tokens")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
        .collect()
}

/// The pods that carry the labels of `grant`, as `(pod UID, namespace, pod name)`: its own pod and
/// each child pod that uses it. A pod without a stored name is left out.
fn labelled_pods(grant: &GrantRecord) -> Vec<(String, String, String)> {
    let text = |key: &str| {
        grant
            .metadata
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let namespace = text("namespace");
    let own = (grant.pod.clone(), namespace.clone(), text("pod_name"));
    let children = extract_child_pods(&grant.metadata)
        .into_iter()
        .map(|child| {
            let namespace = child.namespace.or_else(|| namespace.clone());
            (child.pod, namespace, child.pod_name)
        });
    std::iter::once(own)
        .chain(children)
        .filter_map(|(pod, namespace, name)| Some((pod, namespace?, name?)))
        .collect()
}

fn extract_child_pods(meta: &serde_json::Value) -> Vec<ChildPodEntry> {
    let Some(arr) = meta.get("child_pods").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(pod) = item.as_str().filter(|s| !s.is_empty()) {
            out.push(ChildPodEntry {
                pod: pod.to_owned(),
                principal: derive_principal(pod),
                thread_id: String::new(),
                namespace: None,
                pod_name: None,
            });
            continue;
        }
        if let Some(pod) = item
            .get("pod")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let principal = item
                .get("principal")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| derive_principal(pod), str::to_owned);
            let thread_id = item
                .get("thread_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let namespace = item
                .get("namespace")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let pod_name = item
                .get("pod_name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            out.push(ChildPodEntry {
                pod: pod.to_owned(),
                principal,
                thread_id,
                namespace,
                pod_name,
            });
        }
    }
    out
}

/// Build the per-node certificate expiry metadata map for a newly signed certificate.
fn node_cert_expires_map(nodes: &[String], valid_before: u64) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(nodes.len());
    for node in nodes {
        map.insert(node.clone(), serde_json::Value::from(valid_before));
    }
    serde_json::Value::Object(map)
}

/// Update per-node certificate expiry metadata for a grant, backfilling any existing grant nodes
/// missing from `node_cert_expires_at` with the prior `cert_expires_at` (or fallback) before
/// advancing only `renewed_nodes` to `valid_before`.
fn updated_node_cert_expires_map(
    metadata: &serde_json::Value,
    grant_nodes: &[String],
    fallback_cert_exp: Option<u64>,
    renewed_nodes: &[String],
    valid_before: u64,
) -> serde_json::Value {
    let mut map = metadata
        .get("node_cert_expires_at")
        .and_then(serde_json::Value::as_object)
        .cloned()
        .unwrap_or_else(|| serde_json::Map::with_capacity(grant_nodes.len()));
    let prior_exp = metadata
        .get("cert_expires_at")
        .and_then(serde_json::Value::as_u64)
        .or(fallback_cert_exp);
    if let Some(exp) = prior_exp {
        for node in grant_nodes {
            map.entry(node.clone())
                .or_insert_with(|| serde_json::Value::from(exp));
        }
    }
    for node in renewed_nodes {
        map.insert(node.clone(), serde_json::Value::from(valid_before));
    }
    serde_json::Value::Object(map)
}

/// Look up the latest certificate expiry timestamp for a specific node on a grant, falling back
/// to the grant-wide `cert_expires_at` (or grant expiry) for legacy records without per-node tracking.
fn node_cert_expiry(
    metadata: &serde_json::Value,
    node: &str,
    fallback: Option<u64>,
) -> Option<u64> {
    metadata
        .get("node_cert_expires_at")
        .and_then(serde_json::Value::as_object)
        .and_then(|m| m.get(node))
        .and_then(serde_json::Value::as_u64)
        .or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(attested_at: OffsetDateTime, token: &str) -> NodeAttestationRecord {
        NodeAttestationRecord {
            node: "n0".to_owned(),
            token: token.to_owned(),
            ca_fingerprint: "SHA256:test".to_owned(),
            attested_at,
            expires_at: attested_at + Duration::seconds(120),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
            updated_at: attested_at,
        }
    }

    #[test]
    fn cache_fill_never_replaces_a_newer_record_with_an_older_one() {
        let t = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let mut cache = BTreeMap::new();
        let newer = rec(t + Duration::seconds(10), "new");
        let older = rec(t, "old");

        // The newer record is cached first, then the slow reader returns the older one.
        assert_eq!(cache_fill(&mut cache, "n0", newer.clone(), t).token, "new");
        let used = cache_fill(&mut cache, "n0", older, t + Duration::seconds(1));
        assert_eq!(used.token, "new", "caller uses the newer cached record");
        assert_eq!(cache["n0"].record.token, "new");
        assert_eq!(
            cache["n0"].fetched_at, t,
            "fetch time of the newer entry is kept"
        );

        // An equal or newer record replaces the entry and refreshes the fetch time.
        let same = rec(t + Duration::seconds(10), "same");
        assert_eq!(
            cache_fill(&mut cache, "n0", same, t + Duration::seconds(2)).token,
            "same"
        );
        let newest = rec(t + Duration::seconds(20), "newest");
        assert_eq!(
            cache_fill(&mut cache, "n0", newest, t + Duration::seconds(3)).token,
            "newest"
        );
        assert_eq!(cache["n0"].record.token, "newest");
    }
}
