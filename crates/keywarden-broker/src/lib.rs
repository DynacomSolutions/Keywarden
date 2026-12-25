//! Keywarden `broker` role and PostgreSQL `Store` trait.

pub mod aws_gate_client;
pub mod db_gate_client;
pub mod error;
pub mod gws_gate_client;
pub mod http;
pub mod identity;
pub mod metrics;
pub mod peer_relay;
pub mod pod_labeler;
pub mod pod_lineage;
pub mod rpc;
pub mod sa_verifier;
pub mod secrets_gate_client;
pub mod service;
pub mod shadow;
pub mod signer_client;
pub mod spool;
pub mod store;
pub mod t3_ssh_check;

pub use aws_gate_client::{AwsGateClient, AwsGateTransport};
pub use db_gate_client::{DbGateClient, DbGateTransport};
pub use error::BrokerError;
pub use gws_gate_client::{GwsGateClient, GwsGateTransport};
pub use http::MetricsHttpServer;
pub use identity::{
    parse_pod_uid_from_cgroup, LinuxPeerIdentityResolver, NoopThreadLineageResolver,
    PeerCredentials, PeerIdentity, PeerIdentityResolver, ServiceAccountClaims,
    ServiceAccountVerifier, StaticPeerIdentityResolver, StaticThreadLineageResolver, ThreadLineage,
    ThreadLineageResolver,
};
pub use metrics::BrokerMetrics;
pub use peer_relay::{NonceCheck, PeerNonceCache, PeerRelayHttpServer};
pub use pod_labeler::{
    KubePodLabeler, KubePodLabelerConfig, LabelOp, NoopPodLabeler, PodLabeler, RecordingPodLabeler,
    DEFAULT_KUBE_LABELER_TIMEOUT,
};
pub use pod_lineage::{
    KubePodLineageConfig, KubePodLineageResolver, ANNOTATION_ANCESTOR_THREAD_IDS,
    ANNOTATION_PARENT_THREAD_ID, ANNOTATION_ROOT_THREAD_ID, ANNOTATION_THREAD_ID,
    DEFAULT_LINEAGE_ANNOTATION_PREFIX,
};
pub use rpc::{
    probe_agent_canary, probe_agent_status_canary, publish_symlink_atomically, AgentRequest,
    AgentResponse, AgentServer, AgentServerConfig, CancellationRequest, CancellationResponse,
    NodeRequest, NodeResponse, NodeServer,
};
pub use sa_verifier::{NamespaceRestrictedVerifier, TokenReviewVerifier, DEFAULT_SA_DIR};
pub use secrets_gate_client::{SecretsGateClient, SecretsGateTransport};
pub use service::{
    ActiveGrantSummary, AttestedNodeStatus, AwsSsoReadRequest, AwsSsoReadResponse, BrokerConfig,
    BrokerService, CloudwardenSecretRequest, CloudwardenSecretResponse, DbReadQueryRequest,
    DbReadQueryResponse, DbReadRequest, DbReadResponse, GwsTokenRequest, GwsTokenResponse,
    MetricsScrapeRequest, MetricsScrapeResponse, NodeGrantExpiry, OwnerRevokeRequest,
    OwnerRevokeResponse, RevocationFeedPage, RevokeAccessRequest, RevokeAccessResponse,
    RevokeRequest, RevokeResponse, ShadowCompareRequest, ShadowCompareResponse, SshAccessRequest,
    SshAccessResponse, SshLabels, StatusResponse, SubmitAttestationResponse, TeeShadowDecision,
    TeeShadowLimits, TeeShadowPayload, TeeShadowPod, DEFAULT_ACCESS_LABEL_PREFIX,
    DEFAULT_ATTESTATION_CACHE_SECONDS, DEFAULT_LINEAGE_LOOKUP_TIMEOUT_MS,
    DEFAULT_METRICS_DEFAULT_MINUTES, DEFAULT_METRICS_MAX_MINUTES, DEFAULT_METRICS_MAX_TARGETS,
    DEFAULT_METRICS_PER_HOUR, DEFAULT_REVOCATION_PAGE_BYTES, DEFAULT_REVOCATION_PAGE_ROWS,
    DEFAULT_REVOCATION_RETENTION_HOURS, DEFAULT_REVOKE_PER_MINUTE, MAX_OWNER_FIELD_CHARS,
    MAX_REVOCATION_PAGE_BYTES, MAX_REVOCATION_PAGE_ROWS, MAX_REVOKE_GRANT_ID_CHARS,
    MAX_REVOKE_NODES, MAX_REVOKE_NODE_NAME_CHARS, MAX_REVOKE_REASON_BYTES, MAX_REVOKE_REASON_CHARS,
    MAX_REVOKE_SESSION_CHARS,
};
pub use shadow::ShadowServer;
pub use signer_client::SignerClient;
pub use spool::{RevokeSpool, SpooledRevocation};
pub use store::memory::{InMemorySnapshot, InMemoryStore};
pub use store::postgres::{PostgresConfig, PostgresStore, PostgresTlsMode};
pub use store::{
    apply_revocation_for_grants_stepwise, apply_revocation_stepwise,
    get_node_attestations_stepwise, retry_on_unavailable, write_grant_change_stepwise, AuditRecord,
    GrantChange, GrantEvent, GrantKind, GrantRecord, GrantState, GrantWrite, NewAuditRecord,
    NewGrantEvent, NewRevocation, NodeAttestationRecord, RevocationRecord, Store,
    INIT_MIGRATION_SQL, LABEL_SWEEP_INDEX_MIGRATION_SQL, MIGRATIONS_SQL,
    REVOCATION_RETENTION_INDEX_MIGRATION_SQL, THREAD_SCOPE_INDEX_MIGRATION_SQL,
};
pub use t3_ssh_check::T3SshCheckClient;

pub(crate) mod rfc3339_utc {
    use keywarden_token::{format_utc_rfc3339, parse_utc_rfc3339};
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S>(dt: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let s = format_utc_rfc3339(*dt).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_utc_rfc3339(&s, "timestamp").map_err(serde::de::Error::custom)
    }
}
