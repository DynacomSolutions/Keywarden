//! Core Keywarden broker service handling agent RPCs, node RPCs and spool flushes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use ed25519_dalek::VerifyingKey;
use keywarden_aws_gate::{AwsSecretValue, GetCredentialsRequest};
use keywarden_gws_gate::{AccessToken, GwsAccessLevel, MintTokenRequest};
use keywarden_secrets_gate::{PodToken, SecretAction, SecretRelayRequest, SecretValue};
use keywarden_signer::{
    parse_ed25519_public_key, verify_attestation, NodeKeyRing, SignRequest, SignResponse,
    StaticTargets, DEFAULT_ATTESTATION_MAX_AGE_SECONDS, DEFAULT_ATTESTATION_SKEW_SECONDS,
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

/// Total budget for the inline store work (grant lookup plus flush) in `revoke`.
const REVOKE_STORE_BUDGET: StdDuration = StdDuration::from_millis(500);
/// Share of the budget for the grant ownership lookup.
const REVOKE_LOOKUP_TIMEOUT: StdDuration = StdDuration::from_millis(250);

/// Grant issued by this broker, remembered per pod so `revoke` never trusts
/// caller-supplied serials or grant identifiers.
#[derive(Debug, Clone)]
struct LocalGrant {
    grant_id: String,
    session: String,
    serials: Vec<u64>,
    child_pods: Vec<String>,
    expires_at: OffsetDateTime,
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
    pub max_window_minutes: u32,
    pub token_clock_skew_seconds: i64,
    pub attestation_max_age_seconds: i64,
    pub attestation_clock_skew_seconds: i64,
    /// Seconds a ready node attestation stays cached. Clamped to `attestation_max_age_seconds`.
    /// Zero disables the cache. Only ready, unexpired records are cached.
    pub attestation_cache_seconds: i64,
    pub sa_verifier: Option<Arc<dyn ServiceAccountVerifier>>,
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
            .field("max_window_minutes", &self.max_window_minutes)
            .field("has_sa_verifier", &self.sa_verifier.is_some())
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
            max_window_minutes: DEFAULT_MAX_WINDOW_MINUTES,
            token_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            attestation_max_age_seconds: DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
            attestation_clock_skew_seconds: DEFAULT_ATTESTATION_SKEW_SECONDS,
            attestation_cache_seconds: DEFAULT_ATTESTATION_CACHE_SECONDS,
            sa_verifier: None,
            lineage_resolver: None,
            t3_ssh_evidence_key: None,
            t3_ssh_check: None,
            static_targets: StaticTargets::default(),
            metrics_targets: BTreeMap::new(),
            metrics_default_minutes: DEFAULT_METRICS_DEFAULT_MINUTES,
            metrics_max_minutes: DEFAULT_METRICS_MAX_MINUTES,
            metrics_max_targets: DEFAULT_METRICS_MAX_TARGETS,
            metrics_per_hour: DEFAULT_METRICS_PER_HOUR,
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
    metrics_rate: Mutex<BTreeMap<String, Vec<OffsetDateTime>>>,
    attestation_cache: Mutex<BTreeMap<String, CachedAttestation>>,
    label_sweep: Mutex<LabelSweepState>,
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
            metrics_rate: Mutex::new(BTreeMap::new()),
            attestation_cache: Mutex::new(BTreeMap::new()),
            label_sweep: Mutex::new(LabelSweepState::default()),
        })
    }

    /// Returns the shared metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<BrokerMetrics> {
        &self.metrics
    }

    /// Subscribes to immediate local revocation notifications.
    #[must_use]
    pub fn subscribe_revocations(&self) -> broadcast::Receiver<SpooledRevocation> {
        self.revoke_tx.subscribe()
    }

    /// Records a serial issued to `pod` so a later `revoke` can verify ownership.
    fn remember_grant(
        &self,
        pod: &str,
        grant_id: &str,
        session: &str,
        serial: u64,
        expires_at: OffsetDateTime,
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
            existing.expires_at = existing.expires_at.max(expires_at);
        } else {
            grants.push(LocalGrant {
                grant_id: grant_id.to_owned(),
                session: session.to_owned(),
                serials: vec![serial],
                child_pods: Vec::new(),
                expires_at,
            });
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

    /// Returns grants owned by `pod`, merged from the local registry and, when
    /// reachable within a short timeout, the store.
    async fn owned_grants(&self, pod: &str, now: OffsetDateTime) -> Vec<LocalGrant> {
        let mut owned: BTreeMap<String, LocalGrant> = BTreeMap::new();
        if let Ok(map) = self.local_grants.lock() {
            for g in map.get(pod).into_iter().flatten() {
                if g.expires_at >= now {
                    owned.insert(g.grant_id.clone(), g.clone());
                }
            }
        }
        let stored = tokio::time::timeout(
            REVOKE_LOOKUP_TIMEOUT,
            self.store.list_active_grants_for_pod(pod, now),
        )
        .await;
        if let Ok(Ok(grants)) = stored {
            for g in grants.into_iter().filter(|g| g.pod == pod) {
                let entry = owned.entry(g.id.clone()).or_insert_with(|| LocalGrant {
                    grant_id: g.id.clone(),
                    session: g.session.clone(),
                    serials: Vec::new(),
                    child_pods: Vec::new(),
                    expires_at: g.expires_at,
                });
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
        owned.into_values().collect()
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
        if let Ok(depth) = self.spool.depth() {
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
        self.metrics.render_prometheus(signer_text.as_deref())
    }

    /// Handles `status` for a caller pod.
    pub async fn status(
        &self,
        mut peer: PeerIdentity,
        sa_token: Option<&str>,
    ) -> Result<StatusResponse, BrokerError> {
        let t0 = Instant::now();
        verify_secondary_sa_token(self.cfg.sa_verifier.as_deref(), sa_token, &mut peer)?;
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
        let spool_depth = self.spool.depth().unwrap_or(0);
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
        if req.request_id.is_some() && req.token.as_deref().is_none_or(str::is_empty) {
            return Err(BrokerError::InvalidRequest(
                "a request ID requires its signed SSH approval token".to_owned(),
            ));
        }
        // A revoke that waits in the spool has not reached the store yet, so the store still
        // shows the grant as active. Refuse to sign until the spool flushes, or the new serial
        // would sit outside the tombstone for as long as the store stays slow.
        if self.has_pending_revoke(&peer.pod_uid, &req.session)? {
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
            self.remember_grant(
                &peer.pod_uid,
                &grant_id,
                &req.session,
                sign_resp.serial,
                valid_before,
            );

            // The grant row, its lifecycle event and its audit entry commit in one transaction.
            let (action, write, mut grant) = match claims.kind {
                TokenKind::Ssh => {
                    let mut metadata = json!({
                        "user": req.user,
                        "thread": req.thread,
                        "jti": claims.jti,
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
                        expires_at: valid_before,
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
                    record.nodes = sign_resp.approved_nodes.clone();
                    record.expires_at = valid_before;
                    record.serials.push(sign_resp.serial);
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
                            GrantWrite::Update => "update_grant",
                        },
                    );
                })?;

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
            );
            record.serials.push(sign_resp.serial);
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
                    write: GrantWrite::Update,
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
            if self.has_pending_revoke(&parent.pod, &parent.session)? {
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
                    write: GrantWrite::Update,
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

            self.remember_grant(
                &parent.pod,
                &parent.id,
                &parent.session,
                sign_resp.serial,
                sign_expiry,
            );
            self.remember_child_pod(&parent.pod, &parent.id, &peer.pod_uid);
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
            let child_entry = ChildPodEntry {
                pod: peer.pod_uid.clone(),
                principal: derive_principal(&peer.pod_uid),
                thread_id: caller_lineage.thread_id.clone(),
                namespace: peer.namespace.clone(),
                pod_name: peer.pod_name.clone(),
            };
            record_child_pod(&mut parent.metadata, &child_entry)?;
            parent.updated_at = now;
            // Confirm the parent grant is still active and record the child pod BEFORE minting
            // so a concurrently revoked parent never mints a database role.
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
            let mint = db_gate
                .mint(&pod_hash, &req.tenant, parent.expires_at)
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
                // Roll back the freshly minted role unless the child pod holds its own active
                // db-read grant.
                let child_owns_db_grant = self
                    .store
                    .list_active_grants_for_pod(&peer.pod_uid, now)
                    .await
                    .is_ok_and(|grants| {
                        grants
                            .iter()
                            .any(|g| g.kind == GrantKind::DbRead && g.expires_at > now)
                    });
                if !child_owns_db_grant {
                    if let Err(drop_err) = db_gate.drop_pod(&pod_hash).await {
                        eprintln!(
                            "warning: rollback db_gate.drop_pod failed for child pod '{}': {drop_err}",
                            peer.pod_uid
                        );
                    }
                }
                return Err(err);
            }
            self.metrics
                .record_grant(GrantKind::DbRead.as_str(), "delegate_issue");
            return Ok(DbReadResponse {
                grant_id: parent.id,
                tenant: req.tenant,
                role: mint.role,
                group: mint.group,
                expires_at: keywarden_token::format_utc_rfc3339(mint.not_after).unwrap_or_default(),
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

        let pod_hash = derive_pod_hash(&peer.pod_uid);
        let expires_at = now + Duration::minutes(i64::from(claims.minutes));
        let mint = db_gate.mint(&pod_hash, &req.tenant, expires_at).await?;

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
            expires_at: mint.not_after,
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

        Ok(DbReadResponse {
            grant_id,
            tenant: req.tenant,
            role: mint.role,
            group: mint.group,
            expires_at: keywarden_token::format_utc_rfc3339(mint.not_after).unwrap_or_default(),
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
        let active_grants = self
            .store
            .list_active_grants_for_pod(&peer.pod_uid, now)
            .await
            .inspect_err(|_| {
                self.metrics.record_store_error("list_active_grants");
            })?;

        let own_grant = active_grants
            .into_iter()
            .filter(|g| {
                g.kind == GrantKind::DbRead
                    && g.state == GrantState::Active
                    && g.expires_at > now
                    && g.nodes.iter().any(|t| t == &req.tenant)
            })
            .max_by_key(|g| g.expires_at);
        let grant = match own_grant {
            Some(g) => g,
            None => {
                let scoped = match self.resolve_peer_lineage(peer).await? {
                    Some(lineage) => self
                        .find_scoped_grant(GrantKind::DbRead, &lineage, now, |g| {
                            g.nodes.iter().any(|t| t == &req.tenant)
                        })
                        .await?
                        .map(|(g, _)| g),
                    None => None,
                };
                scoped.ok_or_else(|| {
                    BrokerError::GrantError(format!(
                        "no active db-read grant for tenant '{}'",
                        req.tenant
                    ))
                })?
            }
        };

        let pod_hash = derive_pod_hash(&peer.pod_uid);
        let result = db_gate
            .query(&pod_hash, &req.tenant, grant.expires_at, &req.sql)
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

        if kind == GrantKind::DbRead {
            if let Some(ref db_gate) = self.cfg.db_gate {
                let pod_hash = derive_pod_hash(&peer.pod_uid);
                if let Err(err) = db_gate.drop_pod(&pod_hash).await {
                    if first_cleanup_err.is_none() {
                        first_cleanup_err = Some(err);
                    } else {
                        eprintln!("warning: additional db_gate.drop_pod failed for parent: {err}");
                    }
                }
                let mut seen_children = BTreeSet::new();
                for (child, _) in &child_pods_revoked {
                    if !seen_children.insert(child.pod.clone()) {
                        continue;
                    }
                    match self.store.list_active_grants_for_pod(&child.pod, now).await {
                        Ok(active) => {
                            let child_owns_db_grant = active
                                .iter()
                                .any(|g| g.kind == GrantKind::DbRead && g.expires_at > now);
                            if !child_owns_db_grant {
                                let child_hash = derive_pod_hash(&child.pod);
                                if let Err(err) = db_gate.drop_pod(&child_hash).await {
                                    if first_cleanup_err.is_none() {
                                        first_cleanup_err = Some(err);
                                    } else {
                                        eprintln!(
                                            "warning: additional db_gate.drop_pod failed for child '{}': {err}",
                                            child.pod
                                        );
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            self.metrics.record_store_error("list_active_grants");
                            if first_cleanup_err.is_none() {
                                first_cleanup_err = Some(err);
                            } else {
                                eprintln!(
                                    "warning: failed to check active grants for child '{}': {err}",
                                    child.pod
                                );
                            }
                        }
                    }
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
                .has_pending_revoke(&grant.pod, &grant.session)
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

    /// Returns `true` when a spooled revoke covers `pod` and `session`.
    fn has_pending_revoke(&self, pod: &str, session: &str) -> Result<bool, BrokerError> {
        let pending = self.spool.list();
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        Ok(pending?.iter().any(|(_, item)| {
            !item.record_only
                && item.pod == pod
                && item.session.as_deref().is_none_or(|s| s == session)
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
        let now = self.now();
        let budget_start = Instant::now();
        let reason = req
            .reason
            .clone()
            .unwrap_or_else(|| "caller requested revoke".to_owned());

        // Never trust caller-supplied serials or grant ids: resolve ownership from
        // grants this broker issued to the caller pod (local registry plus store).
        let owned = self.owned_grants(&peer.pod_uid, now).await;
        let selected: Vec<&LocalGrant> = owned
            .iter()
            .filter(|g| req.session.as_deref().is_none_or(|s| g.session == s))
            .filter(|g| req.grant_id.as_deref().is_none_or(|id| g.grant_id == id))
            .filter(|g| req.serial.is_none_or(|s| g.serials.contains(&s)))
            .collect();
        let filtered = req.grant_id.is_some() || req.serial.is_some();
        if filtered && !owned.is_empty() && selected.is_empty() {
            return Err(BrokerError::InvalidRequest(
                "grant_id or serial is not owned by the calling pod".to_owned(),
            ));
        }

        let mut targets: Vec<(Option<u64>, String)> = Vec::new();
        for g in &selected {
            let serials: Vec<u64> = match req.serial {
                Some(s) => vec![s],
                None => g.serials.clone(),
            };
            if serials.is_empty() {
                targets.push((None, g.grant_id.clone()));
            }
            targets.extend(serials.into_iter().map(|s| (Some(s), g.grant_id.clone())));
        }
        if targets.is_empty() {
            // No verified serial: record a pod-scoped tombstone that never
            // carries caller-supplied identifiers.
            targets.push((None, format!("pod:{}", peer.pod_uid)));
        }

        let mut first_id: Option<String> = None;
        for (serial, grant_id) in targets {
            let tombstone_id = RevokeSpool::new_tombstone_id();
            let item = SpooledRevocation {
                tombstone_id: tombstone_id.clone(),
                serial,
                grant_id,
                pod: peer.pod_uid.clone(),
                session: req.session.clone(),
                nodes: req.nodes.clone(),
                reason: reason.clone(),
                created_at: now,
                record_only: false,
            };
            self.spool.enqueue(&item)?;
            let _ = self.revoke_tx.send(item);
            first_id.get_or_insert(tombstone_id);
        }
        // Emit pod-wide tombstones for any recorded child pods of the revoked grants so active
        // child SSH sessions terminate immediately even while the store is unreachable.
        // `record_only: true` guarantees flushing never revokes unrelated grants owned directly
        // by `child_pod`.
        let mut seen_child_pods = BTreeSet::new();
        for g in &selected {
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
                };
                self.spool.enqueue(&item)?;
                let _ = self.revoke_tx.send(item);
            }
        }
        let tombstone_id = first_id.unwrap_or_else(RevokeSpool::new_tombstone_id);
        let revoked_ids: BTreeSet<String> = selected.iter().map(|g| g.grant_id.clone()).collect();
        self.forget_grants(&peer.pod_uid, &revoked_ids);

        // Bounded best-effort flush; failure or timeout leaves tombstones durably spooled.
        let flush = tokio::time::timeout(
            REVOKE_STORE_BUDGET.saturating_sub(budget_start.elapsed()),
            self.spool.flush_to_store(self.store.as_ref()),
        )
        .await;
        let (flushed, spool_depth) = match flush {
            Ok(Ok((count, remaining))) => {
                self.metrics.set_revoke_spool_depth(remaining);
                self.metrics.record_revoke("ok");
                (count > 0 && remaining == 0, remaining)
            }
            Ok(Err(_)) | Err(_) => {
                self.metrics.record_store_error("flush_revocation");
                let depth = self.spool.depth().unwrap_or(1);
                self.metrics.set_revoke_spool_depth(depth);
                self.metrics.record_revoke("spooled");
                (false, depth)
            }
        };

        self.metrics
            .observe_request("ssh", "revoke", t0.elapsed().as_secs_f64());

        Ok(RevokeResponse {
            tombstone_id,
            flushed,
            spool_depth,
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
                if let Ok(depth) = self.spool.depth() {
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

    /// Handles node-socket `list_revocations` (root-only).
    pub async fn list_revocations(
        &self,
        after_id: i64,
        node: Option<&str>,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        let t0 = Instant::now();
        let now = self.now();
        let mut records = match self.store.list_revocations_after(after_id).await {
            Ok(recs) => recs,
            Err(_) => {
                self.metrics.record_store_error("list_revocations");
                Vec::new()
            }
        };
        // Populate the derived SSH principal for stored child-pod tombstones so nodes
        // terminate active child SSH sessions immediately.
        for rec in &mut records {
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

        // Include any locally spooled tombstones not yet flushed to PostgreSQL
        // so the local node applies revocations even while PostgreSQL is down.
        let spooled = self.spool.list();
        self.metrics
            .set_spool_quarantined(self.spool.quarantined_total());
        if let Ok(pending) = spooled {
            for (_, item) in pending {
                let already_present = records
                    .iter()
                    .any(|r| r.tombstone_id.as_deref() == Some(item.tombstone_id.as_str()));
                if !already_present {
                    // Name the pod principal only for a spooled pod-wide tombstone: no serial
                    // and no session scope. A node then ends the sessions of that user. A
                    // session-scoped revoke with no serial has no node effect, so a revoke
                    // for one session never ends another healthy session of the pod. The
                    // pod comes from the broker's own record, never from a request body.
                    let user =
                        (item.serial.is_none() && item.session.is_none() && !item.pod.is_empty())
                            .then(|| derive_principal(&item.pod));
                    records.push(RevocationRecord {
                        id: 0,
                        tombstone_id: Some(item.tombstone_id),
                        serial: item.serial,
                        grant_id: item.grant_id,
                        pod: item.pod,
                        nodes: item.nodes,
                        reason: item.reason,
                        created_at: item.created_at,
                        user,
                    });
                }
            }
        }

        if let Some(node_name) = node {
            let lag = records
                .iter()
                .map(|r| (now - r.created_at).as_seconds_f64())
                .fold(0.0_f64, f64::max);
            self.metrics.set_tombstone_lag(node_name, lag);
        }

        self.metrics
            .observe_request("node", "list_revocations", t0.elapsed().as_secs_f64());
        Ok(records)
    }
}

fn derive_pod_hash(pod_uid: &str) -> String {
    let principal = derive_principal(pod_uid);
    principal
        .strip_prefix(AGENT_PRINCIPAL_PREFIX)
        .unwrap_or(&principal)
        .to_owned()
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
    Some(ScopedGrantMeta {
        scope,
        owner_thread_id,
        target_threads,
    })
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
