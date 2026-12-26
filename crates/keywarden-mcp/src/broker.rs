//! Broker client abstraction, Unix domain socket RPC client and in-memory test broker.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

pub use keywarden_token::GrantScope;
use keywarden_token::{
    format_utc_rfc3339, is_valid_thread_id, parse_utc_rfc3339, GwsScope, DEFAULT_MAX_GRANT_MINUTES,
    MAX_TARGET_THREADS,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::{Duration as TimeDuration, OffsetDateTime};
use zeroize::Zeroizing;

/// Default path for the node-local Keywarden broker Unix socket.
pub const DEFAULT_SOCKET_PATH: &str = "/run/keywarden/keywarden.sock";

/// Maximum line size (in bytes) accepted from the broker Unix socket.
const MAX_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Default socket read and write timeout for broker RPC calls.
const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

/// Supported access kinds that any agent may request and an owner may approve.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// Short-lived OpenSSH certificate access to one or more attested nodes.
    Ssh,
    /// Short-lived metrics scrape access for a namespace (and optional nodes).
    MetricsScrape,
    /// Short-lived read-only PostgreSQL access for one tenant database.
    DbRead,
    /// Short-lived secret delivery from Cloudwarden.
    CloudwardenSecret,
    /// Short-lived Google Workspace access token for one account and scope.
    GwsToken,
    /// Short-lived read-only AWS SSO temporary credentials.
    AwsSsoRead,
    /// Unrecognised access kind returned by a newer or custom broker.
    Unknown(String),
}

impl AccessKind {
    /// All known access kinds supported by `keywarden-mcp`.
    pub const ALL: &'static [Self] = &[
        Self::Ssh,
        Self::MetricsScrape,
        Self::DbRead,
        Self::CloudwardenSecret,
        Self::GwsToken,
        Self::AwsSsoRead,
    ];

    /// Returns the wire string name of this access kind.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Ssh => "ssh",
            Self::MetricsScrape => "metrics-scrape",
            Self::DbRead => "db-read",
            Self::CloudwardenSecret => "cloudwarden-secret",
            Self::GwsToken => "gws-token",
            Self::AwsSsoRead => "aws-sso-read",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Returns a concise risk summary for approval and request cards.
    #[must_use]
    pub fn default_risk_summary(&self) -> &'static str {
        match self {
            Self::Ssh => "Interactive shell access on selected attested cluster nodes.",
            Self::MetricsScrape => "Read-only metrics scrape access inside the target namespace.",
            Self::DbRead => "Time-limited read-only PostgreSQL access to the target tenant.",
            Self::CloudwardenSecret => {
                "One-time delivery of the named Cloudwarden secret for this session."
            }
            Self::GwsToken => "Time-limited Google Workspace API token for the target account.",
            Self::AwsSsoRead => "Time-limited read-only AWS SSO temporary credentials.",
            Self::Unknown(_) => "Short-lived broker access grant of an unrecognised kind.",
        }
    }
}

impl Serialize for AccessKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AccessKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "ssh" => Self::Ssh,
            "metrics-scrape" => Self::MetricsScrape,
            "db-read" => Self::DbRead,
            "cloudwarden-secret" => Self::CloudwardenSecret,
            "gws-token" => Self::GwsToken,
            "aws-sso-read" => Self::AwsSsoRead,
            _ => Self::Unknown(raw),
        })
    }
}

impl fmt::Display for AccessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target parameters for an access request or active grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessTarget {
    /// Target nodes (required for `ssh`; optional for `metrics-scrape`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<String>>,
    /// Target namespace (required for `metrics-scrape`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Target database tenant (required for `db-read`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Target secret reference (required for `cloudwarden-secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Target Google Workspace account (required for `gws-token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Target Google Workspace scope (required for `gws-token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<GwsScope>,
}

impl AccessTarget {
    /// Formats a short human-readable summary of the target.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ref nodes) = self.nodes {
            if !nodes.is_empty() {
                parts.push(format!("nodes={}", nodes.join(",")));
            }
        }
        if let Some(ref ns) = self.namespace {
            parts.push(format!("namespace={ns}"));
        }
        if let Some(ref tenant) = self.tenant {
            parts.push(format!("tenant={tenant}"));
        }
        if let Some(ref secret) = self.secret {
            parts.push(format!("secret={secret}"));
        }
        if let Some(ref account) = self.account {
            parts.push(format!("account={account}"));
        }
        if let Some(scope) = self.scope {
            let scope_str = match scope {
                GwsScope::ReadOnly => "readonly",
                GwsScope::ReadWrite => "readwrite",
            };
            parts.push(format!("scope={scope_str}"));
        }
        if parts.is_empty() {
            "(unspecified)".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// Request sent to the broker to obtain short-lived access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequest {
    /// Requested access kind.
    pub kind: AccessKind,
    /// Calling pod identifier, if supplied by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    /// Calling session identifier, if supplied by the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Target parameters matching `kind`.
    pub target: AccessTarget,
    /// Requested grant duration in minutes (1..=60 for non-db-read; >= 1 for db-read).
    pub minutes: u32,
    /// Human-readable reason shown to the owner on the approval card.
    pub reason: String,
    /// Optional signed PASETO v4.public approval token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    /// Optional OpenSSH Ed25519 public key for `ssh` requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    /// Requested grant reuse scope across threads (defaults to `thread`).
    #[serde(default)]
    pub grant_scope: GrantScope,
    /// Optional owning thread identifier (required for `thread_and_children` and `thread_to_thread`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    /// Explicit target thread IDs for `thread_to_thread` grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
}

impl AccessRequest {
    /// Validates target fields, duration bounds and reason.
    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.minutes == 0 {
            return Err(BrokerError::InvalidRequest(
                "minutes must be at least 1".to_owned(),
            ));
        }
        if self.kind != AccessKind::DbRead && self.minutes > DEFAULT_MAX_GRANT_MINUTES {
            return Err(BrokerError::InvalidRequest(format!(
                "minutes must be between 1 and {DEFAULT_MAX_GRANT_MINUTES}"
            )));
        }
        if !is_non_empty_trimmed(&self.reason) {
            return Err(BrokerError::InvalidRequest(
                "reason must be non-empty and trimmed".to_owned(),
            ));
        }
        if let Some(ref pod) = self.pod {
            if !is_non_empty_trimmed(pod) {
                return Err(BrokerError::InvalidRequest(
                    "pod must be non-empty and trimmed when set".to_owned(),
                ));
            }
        }
        if let Some(ref session) = self.session {
            if !is_non_empty_trimmed(session) {
                return Err(BrokerError::InvalidRequest(
                    "session must be non-empty and trimmed when set".to_owned(),
                ));
            }
        }
        if let Some(ref token) = self.approval_token {
            if !is_non_empty_trimmed(token) {
                return Err(BrokerError::InvalidRequest(
                    "approval_token must be non-empty and trimmed when set".to_owned(),
                ));
            }
        }
        if let Some(ref pubkey) = self.ssh_public_key {
            if self.kind != AccessKind::Ssh {
                return Err(BrokerError::InvalidRequest(
                    "ssh_public_key is only valid for ssh requests".to_owned(),
                ));
            }
            if !is_non_empty_trimmed(pubkey) {
                return Err(BrokerError::InvalidRequest(
                    "ssh_public_key must be non-empty and trimmed when set".to_owned(),
                ));
            }
        }
        validate_grant_scope(
            self.grant_scope,
            self.thread_id.as_deref(),
            &self.target_threads,
        )?;

        match self.kind {
            AccessKind::Ssh => {
                if self.target.namespace.is_some()
                    || self.target.tenant.is_some()
                    || self.target.secret.is_some()
                    || self.target.account.is_some()
                    || self.target.scope.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "ssh request only accepts nodes target".to_owned(),
                    ));
                }
                let nodes = self.target.nodes.as_ref().ok_or_else(|| {
                    BrokerError::InvalidRequest("ssh request requires nodes".to_owned())
                })?;
                validate_nodes(nodes)?;
            }
            AccessKind::MetricsScrape => {
                if self.target.tenant.is_some()
                    || self.target.secret.is_some()
                    || self.target.account.is_some()
                    || self.target.scope.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "metrics-scrape request only accepts namespace and optional nodes"
                            .to_owned(),
                    ));
                }
                let ns = self.target.namespace.as_deref().ok_or_else(|| {
                    BrokerError::InvalidRequest(
                        "metrics-scrape request requires namespace".to_owned(),
                    )
                })?;
                if !is_non_empty_trimmed(ns) {
                    return Err(BrokerError::InvalidRequest(
                        "namespace must be non-empty and trimmed".to_owned(),
                    ));
                }
                if let Some(ref nodes) = self.target.nodes {
                    validate_nodes(nodes)?;
                }
            }
            AccessKind::DbRead => {
                if self.target.nodes.is_some()
                    || self.target.namespace.is_some()
                    || self.target.secret.is_some()
                    || self.target.account.is_some()
                    || self.target.scope.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "db-read request only accepts tenant target".to_owned(),
                    ));
                }
                let tenant = self.target.tenant.as_deref().ok_or_else(|| {
                    BrokerError::InvalidRequest("db-read request requires tenant".to_owned())
                })?;
                if !is_non_empty_trimmed(tenant) {
                    return Err(BrokerError::InvalidRequest(
                        "tenant must be non-empty and trimmed".to_owned(),
                    ));
                }
            }
            AccessKind::CloudwardenSecret => {
                if self.target.nodes.is_some()
                    || self.target.namespace.is_some()
                    || self.target.tenant.is_some()
                    || self.target.account.is_some()
                    || self.target.scope.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "cloudwarden-secret request only accepts secret target".to_owned(),
                    ));
                }
                let secret = self.target.secret.as_deref().ok_or_else(|| {
                    BrokerError::InvalidRequest(
                        "cloudwarden-secret request requires secret".to_owned(),
                    )
                })?;
                if !is_non_empty_trimmed(secret) {
                    return Err(BrokerError::InvalidRequest(
                        "secret must be non-empty and trimmed".to_owned(),
                    ));
                }
            }
            AccessKind::GwsToken => {
                if self.target.nodes.is_some()
                    || self.target.namespace.is_some()
                    || self.target.tenant.is_some()
                    || self.target.secret.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "gws-token request only accepts account and scope".to_owned(),
                    ));
                }
                let account = self.target.account.as_deref().ok_or_else(|| {
                    BrokerError::InvalidRequest("gws-token request requires account".to_owned())
                })?;
                if !is_non_empty_trimmed(account) {
                    return Err(BrokerError::InvalidRequest(
                        "account must be non-empty and trimmed".to_owned(),
                    ));
                }
                if self.target.scope.is_none() {
                    return Err(BrokerError::InvalidRequest(
                        "gws-token request requires scope (readonly or readwrite)".to_owned(),
                    ));
                }
            }
            AccessKind::AwsSsoRead => {
                if self.target.nodes.is_some()
                    || self.target.namespace.is_some()
                    || self.target.tenant.is_some()
                    || self.target.secret.is_some()
                    || self.target.scope.is_some()
                {
                    return Err(BrokerError::InvalidRequest(
                        "aws-sso-read request only accepts account target".to_owned(),
                    ));
                }
                let account = self.target.account.as_deref().ok_or_else(|| {
                    BrokerError::InvalidRequest("aws-sso-read request requires account".to_owned())
                })?;
                if !is_non_empty_trimmed(account) {
                    return Err(BrokerError::InvalidRequest(
                        "account must be non-empty and trimmed".to_owned(),
                    ));
                }
            }
            AccessKind::Unknown(ref other) => {
                return Err(BrokerError::InvalidRequest(format!(
                    "unsupported access kind '{other}'"
                )));
            }
        }

        Ok(())
    }
}

/// Lifecycle state of an owner approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl ApprovalStatus {
    /// Returns the wire string name of this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// Health summary of a daemon component (`broker` or `signer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub healthy: bool,
    pub detail: String,
}

/// Active access grant returned by the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrant {
    pub grant_id: String,
    pub kind: AccessKind,
    pub pod: String,
    pub session: String,
    pub target: AccessTarget,
    pub issued_at: String,
    pub expires_at: String,
    pub remaining_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_scope: Option<GrantScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
}

/// Broker status snapshot for a calling pod or session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStatus {
    pub grants: Vec<ActiveGrant>,
    pub broker_health: ComponentHealth,
    pub signer_health: ComponentHealth,
    pub attested_nodes: Vec<String>,
}

/// Pending approval request tracked by the broker or card bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRequest {
    pub request_id: String,
    pub kind: AccessKind,
    pub pod: String,
    pub session: String,
    pub target: AccessTarget,
    pub requested_minutes: u32,
    pub duration_cap_minutes: u32,
    pub reason: String,
    pub risk_summary: String,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub grant_scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
}

/// Outcome of calling `request_access` on the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AccessRequestOutcome {
    /// Request awaits owner approval via an approval card.
    Pending { request: PendingRequest },
    /// Grant was minted immediately (auto-approved or presented with a valid token).
    Granted {
        grant: ActiveGrant,
        status: BrokerStatus,
    },
}

/// Request to revoke one grant or all grants for the calling pod or session.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    /// Specific grant ID to revoke, or `None` (or `"all"`) to revoke all grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// Optional session scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Optional SSH certificate serial number to revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// Optional target nodes to record in the revocation tombstone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    /// Optional human-readable reason for the audit log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional Kubernetes ServiceAccount token for broker secondary identity verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_token: Option<String>,
}

impl fmt::Debug for RevokeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeRequest")
            .field("grant_id", &self.grant_id)
            .field("session", &self.session)
            .field("serial", &self.serial)
            .field("nodes", &self.nodes)
            .field("reason", &self.reason)
            .field("has_sa_token", &self.sa_token.is_some())
            .finish()
    }
}

/// Spool state reported by the broker after a revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolStatus {
    /// Revocation tombstone was persisted to the central store immediately.
    Synced,
    /// Central store or approval service was unreachable; tombstone was spooled locally.
    SpooledOffline,
    /// No active grant matched; local revocation succeeded idempotently.
    NotNeeded,
}

impl SpoolStatus {
    /// Returns the wire string name of this spool status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synced => "synced",
            Self::SpooledOffline => "spooled_offline",
            Self::NotNeeded => "not_needed",
        }
    }
}

/// Result of a revoke call (always succeeds locally even when the database is down).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeResult {
    pub revoked_grant_ids: Vec<String>,
    pub local_revoked: bool,
    pub spool_status: SpoolStatus,
    pub message: String,
}

/// Owner approval decision sent to the broker bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePendingRequest {
    pub request_id: String,
    pub approver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    #[serde(default)]
    pub grant_scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
}

/// Owner denial decision sent to the broker bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyPendingRequest {
    pub request_id: String,
    pub approver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Result of approving or denying a pending request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecisionResult {
    pub request: PendingRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<ActiveGrant>,
}

/// Request payload for `request_metrics_scrape` over the broker Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsScrapeRequest {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_token: Option<String>,
}

/// Response payload for `request_metrics_scrape`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsScrapeResult {
    pub grant_id: String,
    pub target: String,
    pub ports: Vec<u16>,
    pub expires_at: String,
    pub label_key: String,
}

/// Request payload for `request_db_read` over the broker Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbReadRequest {
    pub session: String,
    pub tenant: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_token: Option<String>,
}

/// Response payload for `request_db_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbReadResult {
    pub grant_id: String,
    pub tenant: String,
    pub role: String,
    pub group: String,
    pub expires_at: String,
}

/// Request payload for `query_db_read` over the broker Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbReadQueryRequest {
    pub tenant: String,
    pub sql: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_token: Option<String>,
}

/// Response payload for `query_db_read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbReadQueryResult {
    #[serde(default)]
    pub columns: Vec<String>,
    pub rows: Vec<serde_json::Value>,
    pub truncated: bool,
    pub bytes: usize,
}

/// Request payload for `revoke_access` over the broker Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAccessRequest {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_token: Option<String>,
}

/// Response payload for `revoke_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeAccessResult {
    pub revoked_count: usize,
}

/// Request payload for `request_cloudwarden_secret` over the broker Unix socket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudwardenSecretRequest {
    pub session: String,
    pub action: String,
    pub project: String,
    pub keys: Vec<String>,
    pub pod_token: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub values: BTreeMap<String, String>,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Response payload for `request_cloudwarden_secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudwardenSecretResult {
    pub action: String,
    pub project: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written: Vec<String>,
}

impl fmt::Debug for CloudwardenSecretResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        f.debug_struct("CloudwardenSecretResult")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("secret_keys", &keys)
            .field("secrets", &"[REDACTED]")
            .field("written", &self.written)
            .finish()
    }
}

/// Request payload for `request_gws_token` over the broker Unix socket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GwsTokenRequest {
    pub session: String,
    pub account: String,
    pub access: GwsScope,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Response payload for `request_gws_token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GwsTokenResult {
    pub account: String,
    pub access: GwsScope,
    pub access_token: String,
    pub expires_at: String,
    pub scopes: Vec<String>,
}

impl fmt::Debug for GwsTokenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GwsTokenResult")
            .field("account", &self.account)
            .field("access", &self.access)
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

/// Request payload for `request_aws_sso_read` over the broker Unix socket.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsSsoReadRequest {
    pub session: String,
    pub account_id: String,
    pub role_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Response payload for `request_aws_sso_read`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsSsoReadResult {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expires_at: String,
    pub region: String,
    pub account_id: String,
    pub role_name: String,
}

impl fmt::Debug for AwsSsoReadResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSsoReadResult")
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

/// Errors returned by a [`BrokerClient`] implementation.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("broker transport error: {0}")]
    Transport(String),
    #[error("broker protocol error: {0}")]
    Protocol(String),
    #[error("unsupported broker operation: {0}")]
    Unsupported(String),
    #[error("broker returned error ({code}): {message}")]
    Remote { code: String, message: String },
}

/// Interface to the local Keywarden broker daemon.
pub trait BrokerClient: Send + Sync + fmt::Debug {
    /// Returns live active grants, component health and attested nodes.
    fn status(&self, session: Option<&str>) -> Result<BrokerStatus, BrokerError>;

    /// Returns live active grants, component health and attested nodes,
    /// forwarding an optional Kubernetes ServiceAccount token to the broker.
    fn status_with_sa_token(
        &self,
        session: Option<&str>,
        _sa_token: Option<&str>,
    ) -> Result<BrokerStatus, BrokerError> {
        self.status(session)
    }

    /// Submits an access request for any supported [`AccessKind`].
    fn request_access(&self, req: &AccessRequest) -> Result<AccessRequestOutcome, BrokerError>;

    /// Revokes one grant or all grants without requiring owner approval.
    fn revoke(&self, req: &RevokeRequest) -> Result<RevokeResult, BrokerError>;

    /// Lists pending and recent approval requests for the card UI bridge.
    fn list_pending(&self) -> Result<Vec<PendingRequest>, BrokerError>;

    /// Looks up one approval request by ID.
    fn get_pending(&self, request_id: &str) -> Result<Option<PendingRequest>, BrokerError>;

    /// Approves a pending request and mints the corresponding grant.
    fn approve_pending(
        &self,
        req: &ApprovePendingRequest,
    ) -> Result<ApprovalDecisionResult, BrokerError>;

    /// Denies a pending request.
    fn deny_pending(&self, req: &DenyPendingRequest)
        -> Result<ApprovalDecisionResult, BrokerError>;

    /// Requests auto-approved `metrics-scrape` access for a target.
    fn request_metrics_scrape(
        &self,
        req: &MetricsScrapeRequest,
    ) -> Result<MetricsScrapeResult, BrokerError>;

    /// Requests owner-approved `db-read` access for a tenant database.
    fn request_db_read(&self, req: &DbReadRequest) -> Result<DbReadResult, BrokerError>;

    /// Runs a read-only SQL query under an active `db-read` grant.
    fn query_db_read(&self, req: &DbReadQueryRequest) -> Result<DbReadQueryResult, BrokerError>;

    /// Revokes active access grants for a specific kind and optional target.
    fn revoke_access(&self, req: &RevokeAccessRequest) -> Result<RevokeAccessResult, BrokerError>;

    /// Requests owner-approved `cloudwarden-secret` delivery via `secrets-gate`.
    fn request_cloudwarden_secret(
        &self,
        req: &CloudwardenSecretRequest,
    ) -> Result<CloudwardenSecretResult, BrokerError>;

    /// Requests an owner-approved short-lived Google Workspace access token via `gws-gate`.
    fn request_gws_token(&self, req: &GwsTokenRequest) -> Result<GwsTokenResult, BrokerError>;

    /// Requests owner-approved short-lived read-only AWS SSO temporary credentials via `aws-gate`.
    fn request_aws_sso_read(
        &self,
        req: &AwsSsoReadRequest,
    ) -> Result<AwsSsoReadResult, BrokerError>;
}

/// Line-delimited JSON RPC client talking to the local Keywarden broker Unix socket.
///
/// Speaks the flat `{"op": "...", ...}` protocol implemented by
/// `keywarden-broker`'s `AgentServer`.
#[derive(Clone)]
pub struct UnixSocketBrokerClient {
    socket_path: PathBuf,
    timeout: Duration,
    sa_token: Option<Zeroizing<String>>,
    sa_token_file: Option<PathBuf>,
}

impl fmt::Debug for UnixSocketBrokerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixSocketBrokerClient")
            .field("socket_path", &self.socket_path)
            .field("timeout", &self.timeout)
            .field("has_sa_token", &self.sa_token.is_some())
            .field("sa_token_file", &self.sa_token_file)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct BrokerAttestedNodeWire {
    node: String,
    #[allow(dead_code)]
    ca_fingerprint: String,
    #[allow(dead_code)]
    attested_at: String,
    #[allow(dead_code)]
    expires_at: String,
    fresh: bool,
}

#[derive(Debug, Deserialize)]
struct BrokerActiveGrantWire {
    id: String,
    kind: String,
    session: String,
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    issued_at: Option<String>,
    expires_at: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    approver: Option<String>,
    #[serde(default)]
    grant_scope: Option<GrantScope>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    target_threads: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BrokerStatusWire {
    pod_uid: String,
    ca_fingerprint: String,
    spool_depth: usize,
    #[serde(default)]
    active_grants: Vec<BrokerActiveGrantWire>,
    #[serde(default)]
    attested_nodes: Vec<BrokerAttestedNodeWire>,
}

#[derive(Debug, Serialize)]
struct BrokerRevokeReqWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nodes: &'a Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sa_token: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct BrokerRevokeWire {
    tombstone_id: String,
    flushed: bool,
    spool_depth: usize,
    #[serde(default)]
    revoked_grant_ids: Vec<String>,
    #[serde(default)]
    incomplete: bool,
    #[serde(default)]
    incomplete_reason: Option<String>,
}

impl UnixSocketBrokerClient {
    /// Creates a client bound to `socket_path` with the default timeout.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_SOCKET_TIMEOUT,
            sa_token: None,
            sa_token_file: None,
        }
    }

    /// Overrides the read and write timeout for socket calls.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Configures a static Kubernetes ServiceAccount token attached to broker RPCs
    /// when a request does not supply its own `sa_token`.
    #[must_use]
    pub fn with_sa_token(mut self, sa_token: impl Into<String>) -> Self {
        self.sa_token = Some(Zeroizing::new(sa_token.into()));
        self
    }

    /// Configures a projected Kubernetes ServiceAccount token file read on demand
    /// when a request does not supply its own `sa_token`.
    #[must_use]
    pub fn with_sa_token_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.sa_token_file = Some(path.into());
        self
    }

    /// Returns the configured Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn resolve_default_sa_token(&self) -> Result<Option<Zeroizing<String>>, BrokerError> {
        if let Some(ref path) = self.sa_token_file {
            let raw = std::fs::read_to_string(path).map_err(|e| {
                BrokerError::Transport(format!(
                    "failed to read ServiceAccount token file {}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(BrokerError::Transport(format!(
                    "ServiceAccount token file {} is empty",
                    path.display()
                )));
            }
            return Ok(Some(Zeroizing::new(trimmed.to_owned())));
        }
        Ok(self.sa_token.clone())
    }

    fn call_agent_op<R>(
        &self,
        op: &str,
        body: serde_json::Value,
        field: &str,
    ) -> Result<R, BrokerError>
    where
        R: for<'de> Deserialize<'de>,
    {
        let mut obj = match body {
            serde_json::Value::Object(map) => map,
            _ => {
                return Err(BrokerError::Protocol(
                    "agent RPC body must serialize to a JSON object".to_owned(),
                ));
            }
        };
        let has_sa_token = obj
            .get("sa_token")
            .is_some_and(|v| !v.is_null() && v.as_str().is_some_and(|s| !s.is_empty()));
        if !has_sa_token {
            if let Some(token) = self.resolve_default_sa_token()? {
                obj.insert(
                    "sa_token".to_owned(),
                    serde_json::Value::String((*token).clone()),
                );
            }
        }
        obj.insert("op".to_owned(), serde_json::Value::String(op.to_owned()));
        let payload = serde_json::to_vec(&serde_json::Value::Object(obj))
            .map_err(|e| BrokerError::Protocol(format!("failed to serialize RPC request: {e}")))?;

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            BrokerError::Transport(format!(
                "failed to connect to broker socket {}: {e}",
                self.socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| BrokerError::Transport(format!("failed to set read timeout: {e}")))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| BrokerError::Transport(format!("failed to set write timeout: {e}")))?;

        stream
            .write_all(&payload)
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|e| BrokerError::Transport(format!("failed to write RPC request: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        let bytes_read = read_bounded_line(&mut reader, &mut line, MAX_RPC_LINE_BYTES)?;
        if bytes_read == 0 {
            return Err(BrokerError::Transport(
                "broker closed connection before sending a response".to_owned(),
            ));
        }

        let raw: serde_json::Value = serde_json::from_slice(&line)
            .map_err(|e| BrokerError::Protocol(format!("invalid broker RPC response JSON: {e}")))?;
        let ok = raw
            .get("ok")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| {
                BrokerError::Protocol("broker response missing boolean 'ok'".to_owned())
            })?;
        if ok {
            let value = raw.get(field).cloned().ok_or_else(|| {
                BrokerError::Protocol(format!("broker response had ok=true without '{field}'"))
            })?;
            serde_json::from_value(value).map_err(|e| {
                BrokerError::Protocol(format!("invalid broker '{field}' payload: {e}"))
            })
        } else {
            let code = raw
                .get("code")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    raw.get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(serde_json::Value::as_str)
                })
                .unwrap_or("broker_error")
                .to_owned();
            let message = raw
                .get("error")
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    raw.get("error")
                        .and_then(|e| e.get("message"))
                        .and_then(serde_json::Value::as_str)
                })
                .unwrap_or("broker rejected request")
                .to_owned();
            match code.as_str() {
                "invalid_request" => Err(BrokerError::InvalidRequest(message)),
                "not_found" => Err(BrokerError::NotFound(message)),
                "conflict" | "grant_conflict" => Err(BrokerError::Conflict(message)),
                _ => Err(BrokerError::Remote { code, message }),
            }
        }
    }
}

fn convert_broker_status(wire: BrokerStatusWire, session_filter: Option<&str>) -> BrokerStatus {
    let now = OffsetDateTime::now_utc();
    let mut grants = Vec::with_capacity(wire.active_grants.len());
    for g in wire.active_grants {
        if let Some(expected_session) = session_filter {
            if g.session != expected_session {
                continue;
            }
        }
        let (kind, target) = map_broker_grant_kind_and_target(&g.kind, &g.session, g.nodes);
        let remaining_seconds =
            parse_utc_rfc3339(&g.expires_at, "expires_at")
                .ok()
                .map_or(0, |exp| {
                    let diff = (exp - now).whole_seconds();
                    u64::try_from(diff).unwrap_or(0)
                });
        grants.push(ActiveGrant {
            grant_id: g.id,
            kind,
            pod: wire.pod_uid.clone(),
            session: g.session,
            target,
            issued_at: g.issued_at.unwrap_or_default(),
            expires_at: g.expires_at,
            remaining_seconds,
            issuer: g.issuer,
            approver: g.approver,
            grant_scope: g.grant_scope,
            thread_id: g.thread_id,
            target_threads: g.target_threads,
        });
    }

    let attested_nodes = wire
        .attested_nodes
        .into_iter()
        .filter(|n| n.fresh)
        .map(|n| n.node)
        .collect();

    BrokerStatus {
        grants,
        broker_health: ComponentHealth {
            healthy: true,
            detail: format!("pod={} spool_depth={}", wire.pod_uid, wire.spool_depth),
        },
        signer_health: ComponentHealth {
            healthy: true,
            detail: format!("ca_fingerprint={}", wire.ca_fingerprint),
        },
        attested_nodes,
    }
}

fn map_broker_grant_kind_and_target(
    raw_kind: &str,
    session: &str,
    nodes: Vec<String>,
) -> (AccessKind, AccessTarget) {
    match raw_kind {
        "ssh" => (
            AccessKind::Ssh,
            AccessTarget {
                nodes: (!nodes.is_empty()).then_some(nodes),
                ..AccessTarget::default()
            },
        ),
        "metrics-scrape" => {
            let namespace = nodes
                .into_iter()
                .next()
                .or_else(|| (!session.is_empty()).then(|| session.to_owned()));
            (
                AccessKind::MetricsScrape,
                AccessTarget {
                    namespace,
                    ..AccessTarget::default()
                },
            )
        }
        "db-read" => (
            AccessKind::DbRead,
            AccessTarget {
                tenant: nodes.into_iter().next(),
                ..AccessTarget::default()
            },
        ),
        "cloudwarden-secret" => (
            AccessKind::CloudwardenSecret,
            AccessTarget {
                secret: nodes.into_iter().next(),
                ..AccessTarget::default()
            },
        ),
        "gws-token" => (
            AccessKind::GwsToken,
            AccessTarget {
                account: nodes.into_iter().next(),
                ..AccessTarget::default()
            },
        ),
        "aws-sso-read" => (
            AccessKind::AwsSsoRead,
            AccessTarget {
                account: nodes.into_iter().next(),
                ..AccessTarget::default()
            },
        ),
        other => (
            AccessKind::Unknown(other.to_owned()),
            AccessTarget {
                nodes: (!nodes.is_empty()).then_some(nodes),
                ..AccessTarget::default()
            },
        ),
    }
}

impl BrokerClient for UnixSocketBrokerClient {
    fn status(&self, session: Option<&str>) -> Result<BrokerStatus, BrokerError> {
        self.status_with_sa_token(session, None)
    }

    fn status_with_sa_token(
        &self,
        session: Option<&str>,
        sa_token: Option<&str>,
    ) -> Result<BrokerStatus, BrokerError> {
        let mut body = serde_json::Map::new();
        if let Some(tok) = sa_token {
            body.insert(
                "sa_token".to_owned(),
                serde_json::Value::String(tok.to_owned()),
            );
        }
        let wire: BrokerStatusWire =
            self.call_agent_op("status", serde_json::Value::Object(body), "status")?;
        Ok(convert_broker_status(wire, session))
    }

    fn request_access(&self, _req: &AccessRequest) -> Result<AccessRequestOutcome, BrokerError> {
        Err(BrokerError::Unsupported(
            "broker Unix socket does not implement 'request_access'; use typed broker tools (request_metrics_scrape, request_db_read, request_cloudwarden_secret, request_gws_token, request_aws_sso_read)".to_owned(),
        ))
    }

    fn revoke(&self, req: &RevokeRequest) -> Result<RevokeResult, BrokerError> {
        let normalized_grant_id = match req.grant_id.as_deref() {
            Some("all") | None => None,
            Some(id) => Some(id),
        };
        let wire_req = BrokerRevokeReqWire {
            session: req.session.as_deref(),
            grant_id: normalized_grant_id,
            serial: req.serial,
            nodes: &req.nodes,
            reason: req.reason.as_deref(),
            sa_token: req.sa_token.as_deref(),
        };
        let body = serde_json::to_value(&wire_req)
            .map_err(|e| BrokerError::Protocol(format!("encode revoke: {e}")))?;
        let wire: BrokerRevokeWire = self.call_agent_op("revoke", body, "revoke")?;
        let spool_status = if wire.flushed && wire.spool_depth == 0 {
            SpoolStatus::Synced
        } else {
            SpoolStatus::SpooledOffline
        };
        let local_revoked = !wire.revoked_grant_ids.is_empty();
        let mut message = if local_revoked {
            if wire.flushed && wire.spool_depth == 0 {
                format!(
                    "Revoked {} grant(s) and flushed tombstone (tombstone={}, spool_depth=0).",
                    wire.revoked_grant_ids.len(),
                    wire.tombstone_id
                )
            } else {
                format!(
                    "Revoked {} grant(s) and spooled tombstone locally (tombstone={}, flushed={}, spool_depth={}).",
                    wire.revoked_grant_ids.len(),
                    wire.tombstone_id,
                    wire.flushed,
                    wire.spool_depth
                )
            }
        } else if wire.flushed && wire.spool_depth == 0 {
            format!(
                "Revocation tombstone recorded and flushed (tombstone={}, spool_depth=0); broker did not confirm specific revoked grant IDs.",
                wire.tombstone_id
            )
        } else {
            format!(
                "Revocation tombstone spooled locally (tombstone={}, flushed={}, spool_depth={}); broker did not confirm specific revoked grant IDs.",
                wire.tombstone_id, wire.flushed, wire.spool_depth
            )
        };
        if wire.incomplete {
            let detail = wire
                .incomplete_reason
                .as_deref()
                .filter(|r| !r.is_empty())
                .unwrap_or("broker reported incomplete store visibility");
            message.push_str(&format!(
                " WARNING: revocation was incomplete ({detail}); retry once the store recovers."
            ));
        }
        Ok(RevokeResult {
            revoked_grant_ids: wire.revoked_grant_ids,
            local_revoked,
            spool_status,
            message,
        })
    }

    fn list_pending(&self) -> Result<Vec<PendingRequest>, BrokerError> {
        Err(BrokerError::Unsupported(
            "broker Unix socket does not implement 'list_pending' approval queue RPC".to_owned(),
        ))
    }

    fn get_pending(&self, _request_id: &str) -> Result<Option<PendingRequest>, BrokerError> {
        Err(BrokerError::Unsupported(
            "broker Unix socket does not implement 'get_pending' approval queue RPC".to_owned(),
        ))
    }

    fn approve_pending(
        &self,
        _req: &ApprovePendingRequest,
    ) -> Result<ApprovalDecisionResult, BrokerError> {
        Err(BrokerError::Unsupported(
            "broker Unix socket does not implement 'approve_pending' approval queue RPC".to_owned(),
        ))
    }

    fn deny_pending(
        &self,
        _req: &DenyPendingRequest,
    ) -> Result<ApprovalDecisionResult, BrokerError> {
        Err(BrokerError::Unsupported(
            "broker Unix socket does not implement 'deny_pending' approval queue RPC".to_owned(),
        ))
    }

    fn request_metrics_scrape(
        &self,
        req: &MetricsScrapeRequest,
    ) -> Result<MetricsScrapeResult, BrokerError> {
        if !is_non_empty_trimmed(&req.target) {
            return Err(BrokerError::InvalidRequest(
                "target must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.reason) {
            return Err(BrokerError::InvalidRequest(
                "reason must be non-empty and trimmed".to_owned(),
            ));
        }
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode metrics_scrape: {e}")))?;
        self.call_agent_op("request_metrics_scrape", body, "metrics_scrape")
    }

    fn request_db_read(&self, req: &DbReadRequest) -> Result<DbReadResult, BrokerError> {
        if !is_non_empty_trimmed(&req.session) {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.tenant) {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.token) {
            return Err(BrokerError::InvalidRequest(
                "token must be non-empty and trimmed".to_owned(),
            ));
        }
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode request_db_read: {e}")))?;
        self.call_agent_op("request_db_read", body, "db_read")
    }

    fn query_db_read(&self, req: &DbReadQueryRequest) -> Result<DbReadQueryResult, BrokerError> {
        if !is_non_empty_trimmed(&req.tenant) {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.sql.trim().is_empty() {
            return Err(BrokerError::InvalidRequest(
                "sql must not be empty".to_owned(),
            ));
        }
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode query_db_read: {e}")))?;
        self.call_agent_op("query_db_read", body, "query")
    }

    fn revoke_access(&self, req: &RevokeAccessRequest) -> Result<RevokeAccessResult, BrokerError> {
        if !is_non_empty_trimmed(&req.kind) {
            return Err(BrokerError::InvalidRequest(
                "kind must be non-empty and trimmed".to_owned(),
            ));
        }
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode revoke_access: {e}")))?;
        self.call_agent_op("revoke_access", body, "revoke_access")
    }

    fn request_cloudwarden_secret(
        &self,
        req: &CloudwardenSecretRequest,
    ) -> Result<CloudwardenSecretResult, BrokerError> {
        validate_cloudwarden_secret_request(req)?;
        let body = serde_json::to_value(req).map_err(|e| {
            BrokerError::Protocol(format!("encode request_cloudwarden_secret: {e}"))
        })?;
        self.call_agent_op("request_cloudwarden_secret", body, "cloudwarden_secret")
    }

    fn request_gws_token(&self, req: &GwsTokenRequest) -> Result<GwsTokenResult, BrokerError> {
        validate_gws_token_request(req)?;
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode request_gws_token: {e}")))?;
        self.call_agent_op("request_gws_token", body, "gws_token")
    }

    fn request_aws_sso_read(
        &self,
        req: &AwsSsoReadRequest,
    ) -> Result<AwsSsoReadResult, BrokerError> {
        validate_aws_sso_read_request(req)?;
        let body = serde_json::to_value(req)
            .map_err(|e| BrokerError::Protocol(format!("encode request_aws_sso_read: {e}")))?;
        self.call_agent_op("request_aws_sso_read", body, "aws_sso_read")
    }
}

/// Deterministic in-memory broker client for unit and integration tests.
#[derive(Debug)]
pub struct InMemoryBrokerClient {
    state: Mutex<InMemoryState>,
}

#[derive(Debug)]
struct InMemoryState {
    default_pod: String,
    default_session: String,
    auto_approve: bool,
    db_down: bool,
    broker_health: ComponentHealth,
    signer_health: ComponentHealth,
    attested_nodes: Vec<String>,
    now: OffsetDateTime,
    next_request_seq: u64,
    next_grant_seq: u64,
    pending: Vec<PendingRequest>,
    grants: Vec<ActiveGrant>,
}

impl Default for InMemoryBrokerClient {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBrokerClient {
    /// Creates an in-memory broker with healthy defaults and sample attested nodes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(InMemoryState {
                default_pod: "agent-pod-01".to_owned(),
                default_session: "session-01".to_owned(),
                auto_approve: false,
                db_down: false,
                broker_health: ComponentHealth {
                    healthy: true,
                    detail: "broker ready".to_owned(),
                },
                signer_health: ComponentHealth {
                    healthy: true,
                    detail: "signer ready".to_owned(),
                },
                attested_nodes: vec!["node-a".to_owned(), "node-b".to_owned()],
                now: OffsetDateTime::from_unix_timestamp(1_796_200_000)
                    .expect("valid fixed timestamp"),
                next_request_seq: 1,
                next_grant_seq: 1,
                pending: Vec::new(),
                grants: Vec::new(),
            }),
        }
    }

    /// Configures whether requests without an approval token are auto-approved.
    pub fn set_auto_approve(&self, auto_approve: bool) {
        self.state
            .lock()
            .expect("in-memory broker lock poisoned")
            .auto_approve = auto_approve;
    }

    /// Simulates a central database outage to verify offline local revocation and spooling.
    pub fn set_db_down(&self, db_down: bool) {
        self.state
            .lock()
            .expect("in-memory broker lock poisoned")
            .db_down = db_down;
    }

    /// Replaces the attested node list.
    pub fn set_attested_nodes(&self, nodes: Vec<String>) {
        self.state
            .lock()
            .expect("in-memory broker lock poisoned")
            .attested_nodes = nodes;
    }

    /// Sets the deterministic clock used for issued and expiry timestamps.
    pub fn set_now(&self, now: OffsetDateTime) {
        self.state
            .lock()
            .expect("in-memory broker lock poisoned")
            .now = now;
    }

    fn build_status(state: &InMemoryState, session: Option<&str>) -> BrokerStatus {
        let grants = state
            .grants
            .iter()
            .filter(|g| session.is_none_or(|s| g.session == s))
            .cloned()
            .collect();
        BrokerStatus {
            grants,
            broker_health: state.broker_health.clone(),
            signer_health: state.signer_health.clone(),
            attested_nodes: state.attested_nodes.clone(),
        }
    }

    fn mint_grant(
        state: &mut InMemoryState,
        params: MintGrantParams,
    ) -> Result<ActiveGrant, BrokerError> {
        let grant_id = format!("grant-{:04}", state.next_grant_seq);
        state.next_grant_seq += 1;

        let issued_at = format_utc_rfc3339(state.now)
            .map_err(|e| BrokerError::Protocol(format!("timestamp format error: {e}")))?;
        let duration_secs = i64::from(params.minutes).checked_mul(60).ok_or_else(|| {
            BrokerError::InvalidRequest("minutes overflows grant expiry timestamp".to_owned())
        })?;
        let expires_dt = state
            .now
            .checked_add(TimeDuration::seconds(duration_secs))
            .ok_or_else(|| {
                BrokerError::InvalidRequest("minutes overflows grant expiry timestamp".to_owned())
            })?;
        let expires_at = format_utc_rfc3339(expires_dt).map_err(|_| {
            BrokerError::InvalidRequest(
                "minutes overflows RFC 3339 grant expiry timestamp".to_owned(),
            )
        })?;
        let remaining_seconds = u64::from(params.minutes) * 60;

        let grant = ActiveGrant {
            grant_id,
            kind: params.kind,
            pod: params.pod,
            session: params.session,
            target: params.target,
            issued_at,
            expires_at,
            remaining_seconds,
            issuer: Some(params.issuer),
            approver: Some(params.approver),
            grant_scope: Some(params.grant_scope),
            thread_id: params.thread_id,
            target_threads: params.target_threads,
        };
        state.grants.push(grant.clone());
        Ok(grant)
    }
}

struct MintGrantParams {
    kind: AccessKind,
    pod: String,
    session: String,
    target: AccessTarget,
    minutes: u32,
    issuer: String,
    approver: String,
    grant_scope: GrantScope,
    thread_id: Option<String>,
    target_threads: Vec<String>,
}

impl BrokerClient for InMemoryBrokerClient {
    fn status(&self, session: Option<&str>) -> Result<BrokerStatus, BrokerError> {
        let guard = self.state.lock().expect("in-memory broker lock poisoned");
        Ok(Self::build_status(&guard, session))
    }

    fn request_access(&self, req: &AccessRequest) -> Result<AccessRequestOutcome, BrokerError> {
        req.validate()?;
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; new grants fail closed".to_owned(),
            });
        }

        let pod = req.pod.clone().unwrap_or_else(|| guard.default_pod.clone());
        let session = req
            .session
            .clone()
            .unwrap_or_else(|| guard.default_session.clone());

        if req.approval_token.is_some() || guard.auto_approve {
            let issuer = if req.approval_token.is_some() {
                "signed-approval-token".to_owned()
            } else {
                "auto-approve".to_owned()
            };
            let approver = if req.approval_token.is_some() {
                "owner".to_owned()
            } else {
                "policy".to_owned()
            };
            let grant = Self::mint_grant(
                &mut guard,
                MintGrantParams {
                    kind: req.kind.clone(),
                    pod,
                    session: session.clone(),
                    target: req.target.clone(),
                    minutes: req.minutes,
                    issuer,
                    approver,
                    grant_scope: req.grant_scope,
                    thread_id: req.thread_id.clone(),
                    target_threads: req.target_threads.clone(),
                },
            )?;
            let status = Self::build_status(&guard, Some(&session));
            return Ok(AccessRequestOutcome::Granted { grant, status });
        }

        let request_id = format!("req-{:04}", guard.next_request_seq);
        guard.next_request_seq += 1;
        let created_at = format_utc_rfc3339(guard.now)
            .map_err(|e| BrokerError::Protocol(format!("timestamp format error: {e}")))?;
        let expires_at = format_utc_rfc3339(guard.now + TimeDuration::minutes(10))
            .map_err(|e| BrokerError::Protocol(format!("timestamp format error: {e}")))?;

        let pending = PendingRequest {
            request_id,
            kind: req.kind.clone(),
            pod,
            session,
            target: req.target.clone(),
            requested_minutes: req.minutes,
            duration_cap_minutes: if req.kind == AccessKind::DbRead {
                req.minutes
            } else {
                req.minutes.min(DEFAULT_MAX_GRANT_MINUTES)
            },
            reason: req.reason.clone(),
            risk_summary: req.kind.default_risk_summary().to_owned(),
            status: ApprovalStatus::Pending,
            approver: None,
            created_at,
            expires_at,
            grant_scope: req.grant_scope,
            thread_id: req.thread_id.clone(),
            target_threads: req.target_threads.clone(),
        };
        guard.pending.push(pending.clone());
        Ok(AccessRequestOutcome::Pending { request: pending })
    }

    fn revoke(&self, req: &RevokeRequest) -> Result<RevokeResult, BrokerError> {
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        let mut revoked_ids = Vec::new();
        let mut kept = Vec::with_capacity(guard.grants.len());

        for grant in guard.grants.drain(..) {
            let matches_id = req
                .grant_id
                .as_deref()
                .is_none_or(|id| id == "all" || grant.grant_id == id);
            let matches_session = req.session.as_deref().is_none_or(|s| grant.session == s);
            if matches_id && matches_session {
                revoked_ids.push(grant.grant_id);
            } else {
                kept.push(grant);
            }
        }
        guard.grants = kept;

        let (spool_status, message) = if revoked_ids.is_empty() {
            (
                SpoolStatus::NotNeeded,
                "No matching active grants were present; local revocation state is clean."
                    .to_owned(),
            )
        } else if guard.db_down {
            (
                SpoolStatus::SpooledOffline,
                format!(
                    "Revoked {} grant(s) locally and spooled tombstones while central store is down.",
                    revoked_ids.len()
                ),
            )
        } else {
            (
                SpoolStatus::Synced,
                format!(
                    "Revoked {} grant(s) locally and recorded tombstones.",
                    revoked_ids.len()
                ),
            )
        };

        Ok(RevokeResult {
            revoked_grant_ids: revoked_ids,
            local_revoked: true,
            spool_status,
            message,
        })
    }

    fn list_pending(&self) -> Result<Vec<PendingRequest>, BrokerError> {
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        let now = guard.now;
        for req in &mut guard.pending {
            if req.status == ApprovalStatus::Pending {
                if let Ok(exp) = parse_utc_rfc3339(&req.expires_at, "expires_at") {
                    if now > exp {
                        req.status = ApprovalStatus::Expired;
                    }
                }
            }
        }
        Ok(guard.pending.clone())
    }

    fn get_pending(&self, request_id: &str) -> Result<Option<PendingRequest>, BrokerError> {
        if !is_non_empty_trimmed(request_id) {
            return Err(BrokerError::InvalidRequest(
                "request_id must be non-empty and trimmed".to_owned(),
            ));
        }
        let pending = self.list_pending()?;
        Ok(pending.into_iter().find(|r| r.request_id == request_id))
    }

    fn approve_pending(
        &self,
        req: &ApprovePendingRequest,
    ) -> Result<ApprovalDecisionResult, BrokerError> {
        validate_approve_request_fields(req)?;
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; approvals fail closed".to_owned(),
            });
        }

        let pos = guard
            .pending
            .iter()
            .position(|r| r.request_id == req.request_id)
            .ok_or_else(|| {
                BrokerError::NotFound(format!("request '{}' not found", req.request_id))
            })?;

        if guard.pending[pos].status != ApprovalStatus::Pending {
            return Err(BrokerError::Conflict(format!(
                "request '{}' is already {}",
                req.request_id,
                guard.pending[pos].status.as_str()
            )));
        }

        if let (Some(existing), Some(supplied)) = (
            guard.pending[pos].thread_id.as_deref(),
            req.thread_id.as_deref(),
        ) {
            if existing != supplied {
                return Err(BrokerError::InvalidRequest(
                    "approval thread_id does not match pending request thread_id".to_owned(),
                ));
            }
        }
        let effective_thread_id = req
            .thread_id
            .clone()
            .or_else(|| guard.pending[pos].thread_id.clone());
        validate_grant_scope(
            req.grant_scope,
            effective_thread_id.as_deref(),
            &req.target_threads,
        )?;

        let raw_minutes = req
            .minutes
            .unwrap_or(guard.pending[pos].duration_cap_minutes);
        if raw_minutes == 0 {
            return Err(BrokerError::InvalidRequest(
                "minutes must be at least 1".to_owned(),
            ));
        }
        let minutes = if guard.pending[pos].kind == AccessKind::DbRead {
            raw_minutes
        } else if raw_minutes > DEFAULT_MAX_GRANT_MINUTES {
            return Err(BrokerError::InvalidRequest(format!(
                "minutes must be between 1 and {DEFAULT_MAX_GRANT_MINUTES}"
            )));
        } else {
            raw_minutes
        };
        let duration_secs = i64::from(minutes).checked_mul(60).ok_or_else(|| {
            BrokerError::InvalidRequest("minutes overflows grant expiry timestamp".to_owned())
        })?;
        let expires_dt = guard
            .now
            .checked_add(TimeDuration::seconds(duration_secs))
            .ok_or_else(|| {
                BrokerError::InvalidRequest("minutes overflows grant expiry timestamp".to_owned())
            })?;
        format_utc_rfc3339(expires_dt).map_err(|_| {
            BrokerError::InvalidRequest(
                "minutes overflows RFC 3339 grant expiry timestamp".to_owned(),
            )
        })?;

        let pending_snapshot = guard.pending[pos].clone();
        let grant = Self::mint_grant(
            &mut guard,
            MintGrantParams {
                kind: pending_snapshot.kind,
                pod: pending_snapshot.pod,
                session: pending_snapshot.session,
                target: pending_snapshot.target,
                minutes,
                issuer: "approval-card".to_owned(),
                approver: req.approver.clone(),
                grant_scope: req.grant_scope,
                thread_id: effective_thread_id.clone(),
                target_threads: req.target_threads.clone(),
            },
        )?;

        guard.pending[pos].duration_cap_minutes = minutes;
        guard.pending[pos].status = ApprovalStatus::Approved;
        guard.pending[pos].approver = Some(req.approver.clone());
        guard.pending[pos].grant_scope = req.grant_scope;
        guard.pending[pos].thread_id = effective_thread_id;
        guard.pending[pos].target_threads = req.target_threads.clone();
        let updated = guard.pending[pos].clone();

        Ok(ApprovalDecisionResult {
            request: updated,
            grant: Some(grant),
        })
    }

    fn deny_pending(
        &self,
        req: &DenyPendingRequest,
    ) -> Result<ApprovalDecisionResult, BrokerError> {
        validate_deny_request(req)?;
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        let pos = guard
            .pending
            .iter()
            .position(|r| r.request_id == req.request_id)
            .ok_or_else(|| {
                BrokerError::NotFound(format!("request '{}' not found", req.request_id))
            })?;

        if guard.pending[pos].status != ApprovalStatus::Pending {
            return Err(BrokerError::Conflict(format!(
                "request '{}' is already {}",
                req.request_id,
                guard.pending[pos].status.as_str()
            )));
        }

        guard.pending[pos].status = ApprovalStatus::Denied;
        guard.pending[pos].approver = Some(req.approver.clone());
        let updated = guard.pending[pos].clone();

        Ok(ApprovalDecisionResult {
            request: updated,
            grant: None,
        })
    }

    fn request_metrics_scrape(
        &self,
        req: &MetricsScrapeRequest,
    ) -> Result<MetricsScrapeResult, BrokerError> {
        if !is_non_empty_trimmed(&req.target) {
            return Err(BrokerError::InvalidRequest(
                "target must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.reason) {
            return Err(BrokerError::InvalidRequest(
                "reason must be non-empty and trimmed".to_owned(),
            ));
        }
        let minutes = req.minutes.unwrap_or(15);
        if minutes == 0 || minutes > DEFAULT_MAX_GRANT_MINUTES {
            return Err(BrokerError::InvalidRequest(format!(
                "minutes must be between 1 and {DEFAULT_MAX_GRANT_MINUTES}"
            )));
        }
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; new grants fail closed".to_owned(),
            });
        }
        let pod = guard.default_pod.clone();
        let grant = Self::mint_grant(
            &mut guard,
            MintGrantParams {
                kind: AccessKind::MetricsScrape,
                pod,
                session: req.target.clone(),
                target: AccessTarget {
                    namespace: Some(req.target.clone()),
                    ..AccessTarget::default()
                },
                minutes,
                issuer: "broker".to_owned(),
                approver: "auto".to_owned(),
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            },
        )?;
        Ok(MetricsScrapeResult {
            grant_id: grant.grant_id,
            target: req.target.clone(),
            ports: vec![9090],
            expires_at: grant.expires_at,
            label_key: format!("keywarden.io/access-metrics-{}", req.target),
        })
    }

    fn request_db_read(&self, req: &DbReadRequest) -> Result<DbReadResult, BrokerError> {
        if !is_non_empty_trimmed(&req.session) {
            return Err(BrokerError::InvalidRequest(
                "session must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.tenant) {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }
        if !is_non_empty_trimmed(&req.token) {
            return Err(BrokerError::InvalidRequest(
                "token must be non-empty and trimmed".to_owned(),
            ));
        }
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; new grants fail closed".to_owned(),
            });
        }
        let pod = guard.default_pod.clone();
        let grant = Self::mint_grant(
            &mut guard,
            MintGrantParams {
                kind: AccessKind::DbRead,
                pod,
                session: req.session.clone(),
                target: AccessTarget {
                    tenant: Some(req.tenant.clone()),
                    ..AccessTarget::default()
                },
                minutes: 15,
                issuer: "approval-service".to_owned(),
                approver: "owner".to_owned(),
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            },
        )?;
        Ok(DbReadResult {
            grant_id: grant.grant_id,
            tenant: req.tenant.clone(),
            role: format!("agro_0000000000_{}", req.tenant),
            group: format!("agent_ro_{}", req.tenant),
            expires_at: grant.expires_at,
        })
    }

    fn query_db_read(&self, req: &DbReadQueryRequest) -> Result<DbReadQueryResult, BrokerError> {
        if !is_non_empty_trimmed(&req.tenant) {
            return Err(BrokerError::InvalidRequest(
                "tenant must be non-empty and trimmed".to_owned(),
            ));
        }
        if req.sql.trim().is_empty() {
            return Err(BrokerError::InvalidRequest(
                "sql must not be empty".to_owned(),
            ));
        }
        let guard = self.state.lock().expect("in-memory broker lock poisoned");
        let has_grant = guard.grants.iter().any(|g| {
            g.kind == AccessKind::DbRead && g.target.tenant.as_deref() == Some(&req.tenant)
        });
        if !has_grant {
            return Err(BrokerError::Remote {
                code: "grant_error".to_owned(),
                message: format!("no active db-read grant for tenant '{}'", req.tenant),
            });
        }
        let rows = vec![serde_json::json!({ "ok": 1 })];
        let bytes = serde_json::to_vec(&rows).map(|v| v.len()).unwrap_or(0);
        Ok(DbReadQueryResult {
            columns: vec!["ok".to_owned()],
            rows,
            truncated: false,
            bytes,
        })
    }

    fn revoke_access(&self, req: &RevokeAccessRequest) -> Result<RevokeAccessResult, BrokerError> {
        if !is_non_empty_trimmed(&req.kind) {
            return Err(BrokerError::InvalidRequest(
                "kind must be non-empty and trimmed".to_owned(),
            ));
        }
        let target_kind = AccessKind::ALL
            .iter()
            .find(|k| k.as_str() == req.kind)
            .cloned()
            .ok_or_else(|| {
                BrokerError::InvalidRequest(format!("unknown access kind '{}'", req.kind))
            })?;
        let mut guard = self.state.lock().expect("in-memory broker lock poisoned");
        let mut revoked_count = 0usize;
        let mut kept = Vec::with_capacity(guard.grants.len());
        for grant in guard.grants.drain(..) {
            let matches_kind = grant.kind == target_kind;
            let matches_target = req.target.as_deref().is_none_or(|t| {
                grant.target.tenant.as_deref() == Some(t)
                    || grant.target.namespace.as_deref() == Some(t)
                    || grant.target.secret.as_deref() == Some(t)
                    || grant.target.account.as_deref() == Some(t)
                    || grant
                        .target
                        .nodes
                        .as_ref()
                        .is_some_and(|n| n.iter().any(|x| x == t))
            });
            if matches_kind && matches_target {
                revoked_count += 1;
            } else {
                kept.push(grant);
            }
        }
        guard.grants = kept;
        Ok(RevokeAccessResult { revoked_count })
    }

    fn request_cloudwarden_secret(
        &self,
        req: &CloudwardenSecretRequest,
    ) -> Result<CloudwardenSecretResult, BrokerError> {
        validate_cloudwarden_secret_request(req)?;
        let guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; secret delivery fails closed".to_owned(),
            });
        }
        match req.action.as_str() {
            "read" | "get" => {
                let mut secrets = BTreeMap::new();
                for key in &req.keys {
                    secrets.insert(key.clone(), format!("mock-secret-{key}"));
                }
                Ok(CloudwardenSecretResult {
                    action: "read".to_owned(),
                    project: req.project.clone(),
                    secrets,
                    written: Vec::new(),
                })
            }
            "write" | "set" => Ok(CloudwardenSecretResult {
                action: "write".to_owned(),
                project: req.project.clone(),
                secrets: BTreeMap::new(),
                written: req.keys.clone(),
            }),
            other => Err(BrokerError::InvalidRequest(format!(
                "unsupported secret action '{other}'"
            ))),
        }
    }

    fn request_gws_token(&self, req: &GwsTokenRequest) -> Result<GwsTokenResult, BrokerError> {
        validate_gws_token_request(req)?;
        let guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; gws token minting fails closed".to_owned(),
            });
        }
        let expires_at = format_utc_rfc3339(guard.now + TimeDuration::minutes(60))
            .map_err(|e| BrokerError::Protocol(format!("timestamp format error: {e}")))?;
        let scopes = match req.access {
            GwsScope::ReadOnly => vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
            GwsScope::ReadWrite => vec!["https://www.googleapis.com/auth/gmail.modify".to_owned()],
        };
        Ok(GwsTokenResult {
            account: req.account.clone(),
            access: req.access,
            access_token: format!("ya29.mock-{}", req.account),
            expires_at,
            scopes,
        })
    }

    fn request_aws_sso_read(
        &self,
        req: &AwsSsoReadRequest,
    ) -> Result<AwsSsoReadResult, BrokerError> {
        validate_aws_sso_read_request(req)?;
        let guard = self.state.lock().expect("in-memory broker lock poisoned");
        if guard.db_down {
            return Err(BrokerError::Remote {
                code: "unavailable".to_owned(),
                message: "database unavailable; aws sso credential minting fails closed".to_owned(),
            });
        }
        let expires_at = format_utc_rfc3339(guard.now + TimeDuration::minutes(60))
            .map_err(|e| BrokerError::Protocol(format!("timestamp format error: {e}")))?;
        Ok(AwsSsoReadResult {
            access_key_id: "ASIAEXAMPLE000000001".to_owned(),
            secret_access_key: "mock-aws-secret-access-key".to_owned(),
            session_token: "mock-aws-session-token".to_owned(),
            expires_at,
            region: req.region.clone().unwrap_or_else(|| "us-east-1".to_owned()),
            account_id: req.account_id.clone(),
            role_name: req.role_name.clone(),
        })
    }
}

fn validate_cloudwarden_secret_request(req: &CloudwardenSecretRequest) -> Result<(), BrokerError> {
    if !is_non_empty_trimmed(&req.session) {
        return Err(BrokerError::InvalidRequest(
            "session must be non-empty and trimmed".to_owned(),
        ));
    }
    if !matches!(req.action.as_str(), "read" | "get" | "write" | "set") {
        return Err(BrokerError::InvalidRequest(
            "action must be one of read, get, write, set".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.project) {
        return Err(BrokerError::InvalidRequest(
            "project must be non-empty and trimmed".to_owned(),
        ));
    }
    if req.keys.is_empty() {
        return Err(BrokerError::InvalidRequest(
            "keys must contain at least one key".to_owned(),
        ));
    }
    for key in &req.keys {
        if !is_non_empty_trimmed(key) {
            return Err(BrokerError::InvalidRequest(
                "each key must be non-empty and trimmed".to_owned(),
            ));
        }
    }
    if !is_non_empty_trimmed(&req.pod_token) {
        return Err(BrokerError::InvalidRequest(
            "pod_token must be non-empty and trimmed".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.token) {
        return Err(BrokerError::InvalidRequest(
            "token must be non-empty and trimmed".to_owned(),
        ));
    }
    Ok(())
}

fn validate_gws_token_request(req: &GwsTokenRequest) -> Result<(), BrokerError> {
    if !is_non_empty_trimmed(&req.session) {
        return Err(BrokerError::InvalidRequest(
            "session must be non-empty and trimmed".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.account) {
        return Err(BrokerError::InvalidRequest(
            "account must be non-empty and trimmed".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.token) {
        return Err(BrokerError::InvalidRequest(
            "token must be non-empty and trimmed".to_owned(),
        ));
    }
    Ok(())
}

fn validate_aws_sso_read_request(req: &AwsSsoReadRequest) -> Result<(), BrokerError> {
    if !is_non_empty_trimmed(&req.session) {
        return Err(BrokerError::InvalidRequest(
            "session must be non-empty and trimmed".to_owned(),
        ));
    }
    if req.account_id.len() != 12 || !req.account_id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BrokerError::InvalidRequest(
            "account_id must be exactly 12 ASCII digits".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.role_name) {
        return Err(BrokerError::InvalidRequest(
            "role_name must be non-empty and trimmed".to_owned(),
        ));
    }
    if let Some(ref region) = req.region {
        if !is_non_empty_trimmed(region) {
            return Err(BrokerError::InvalidRequest(
                "region must be non-empty and trimmed".to_owned(),
            ));
        }
    }
    if !is_non_empty_trimmed(&req.token) {
        return Err(BrokerError::InvalidRequest(
            "token must be non-empty and trimmed".to_owned(),
        ));
    }
    Ok(())
}

fn is_non_empty_trimmed(s: &str) -> bool {
    !s.is_empty() && s.trim() == s
}

fn validate_nodes(nodes: &[String]) -> Result<(), BrokerError> {
    if nodes.is_empty() {
        return Err(BrokerError::InvalidRequest(
            "nodes must contain at least one node".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    for node in nodes {
        if !is_non_empty_trimmed(node) {
            return Err(BrokerError::InvalidRequest(
                "each node name must be non-empty and trimmed".to_owned(),
            ));
        }
        if !seen.insert(node.as_str()) {
            return Err(BrokerError::InvalidRequest(
                "node names must be unique".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates `grant_scope`, optional `thread_id`, and `target_threads`.
pub fn validate_grant_scope(
    grant_scope: GrantScope,
    thread_id: Option<&str>,
    target_threads: &[String],
) -> Result<(), BrokerError> {
    if let Some(tid) = thread_id {
        if !is_valid_thread_id(tid) {
            return Err(BrokerError::InvalidRequest(
                "thread_id must be 1..=128 characters matching [A-Za-z0-9._:-]".to_owned(),
            ));
        }
    }
    match grant_scope {
        GrantScope::Thread => {
            if !target_threads.is_empty() {
                return Err(BrokerError::InvalidRequest(
                    "target_threads is only allowed with grant_scope thread_to_thread".to_owned(),
                ));
            }
        }
        GrantScope::ThreadAndChildren => {
            if thread_id.is_none() {
                return Err(BrokerError::InvalidRequest(
                    "thread_and_children grant_scope requires thread_id".to_owned(),
                ));
            }
            if !target_threads.is_empty() {
                return Err(BrokerError::InvalidRequest(
                    "target_threads is only allowed with grant_scope thread_to_thread".to_owned(),
                ));
            }
        }
        GrantScope::ThreadToThread => {
            if thread_id.is_none() {
                return Err(BrokerError::InvalidRequest(
                    "thread_to_thread grant_scope requires thread_id".to_owned(),
                ));
            }
            if target_threads.is_empty() || target_threads.len() > MAX_TARGET_THREADS {
                return Err(BrokerError::InvalidRequest(format!(
                    "target_threads must contain between 1 and {MAX_TARGET_THREADS} thread IDs"
                )));
            }
            let mut seen = BTreeSet::new();
            for target in target_threads {
                if target.contains('*') || target.contains('?') {
                    return Err(BrokerError::InvalidRequest(
                        "target_threads must not contain wildcards (* or ?)".to_owned(),
                    ));
                }
                if !is_valid_thread_id(target) {
                    return Err(BrokerError::InvalidRequest(
                        "each target thread ID must be 1..=128 characters matching [A-Za-z0-9._:-]"
                            .to_owned(),
                    ));
                }
                if !seen.insert(target.as_str()) {
                    return Err(BrokerError::InvalidRequest(
                        "target_threads must contain unique thread IDs".to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_approve_request_fields(req: &ApprovePendingRequest) -> Result<(), BrokerError> {
    if !is_non_empty_trimmed(&req.request_id) {
        return Err(BrokerError::InvalidRequest(
            "request_id must be non-empty and trimmed".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.approver) {
        return Err(BrokerError::InvalidRequest(
            "approver must be non-empty and trimmed".to_owned(),
        ));
    }
    if let Some(minutes) = req.minutes {
        if minutes == 0 {
            return Err(BrokerError::InvalidRequest(
                "minutes must be at least 1".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_deny_request(req: &DenyPendingRequest) -> Result<(), BrokerError> {
    if !is_non_empty_trimmed(&req.request_id) {
        return Err(BrokerError::InvalidRequest(
            "request_id must be non-empty and trimmed".to_owned(),
        ));
    }
    if !is_non_empty_trimmed(&req.approver) {
        return Err(BrokerError::InvalidRequest(
            "approver must be non-empty and trimmed".to_owned(),
        ));
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, BrokerError> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| BrokerError::Transport(format!("failed to read broker response: {e}")))?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |idx| idx + 1);
        if total + take > max_bytes {
            return Err(BrokerError::Protocol(format!(
                "broker response line exceeded {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_grant_scope_enforces_thread_and_target_rules() {
        assert!(validate_grant_scope(GrantScope::Thread, None, &[]).is_ok());
        assert!(validate_grant_scope(GrantScope::Thread, Some("thread-1"), &[]).is_ok());
        assert!(
            validate_grant_scope(GrantScope::Thread, Some("bad thread"), &[]).is_err(),
            "whitespace in thread_id must fail"
        );
        assert!(
            validate_grant_scope(GrantScope::Thread, None, &["t-1".to_owned()]).is_err(),
            "target_threads must be empty for thread scope"
        );
        assert!(
            validate_grant_scope(GrantScope::ThreadAndChildren, None, &[]).is_err(),
            "thread_id is required for thread_and_children scope"
        );
        assert!(
            validate_grant_scope(
                GrantScope::ThreadAndChildren,
                Some("thread-root"),
                &["t-1".to_owned()]
            )
            .is_err(),
            "target_threads must be empty for thread_and_children scope"
        );
        assert!(
            validate_grant_scope(GrantScope::ThreadAndChildren, Some("thread-root"), &[]).is_ok()
        );

        let max_valid: Vec<String> = (0..MAX_TARGET_THREADS)
            .map(|i| format!("thread-{i}"))
            .collect();
        assert!(
            validate_grant_scope(GrantScope::ThreadToThread, None, &max_valid).is_err(),
            "thread_id is required for thread_to_thread scope"
        );
        assert!(
            validate_grant_scope(GrantScope::ThreadToThread, Some("thread-root"), &max_valid)
                .is_ok()
        );

        let too_many: Vec<String> = (0..=MAX_TARGET_THREADS)
            .map(|i| format!("thread-{i}"))
            .collect();
        assert!(
            validate_grant_scope(GrantScope::ThreadToThread, Some("thread-root"), &too_many)
                .is_err()
        );

        assert!(
            validate_grant_scope(GrantScope::ThreadToThread, Some("thread-root"), &[]).is_err()
        );
        assert!(validate_grant_scope(
            GrantScope::ThreadToThread,
            Some("thread-root"),
            &["thread-*".to_owned()]
        )
        .is_err());
        assert!(validate_grant_scope(
            GrantScope::ThreadToThread,
            Some("thread-root"),
            &["thread-?".to_owned()]
        )
        .is_err());
        assert!(validate_grant_scope(
            GrantScope::ThreadToThread,
            Some("thread-root"),
            &["thread-1".to_owned(), "thread-1".to_owned()]
        )
        .is_err());
        let too_long = "a".repeat(129);
        assert!(
            validate_grant_scope(GrantScope::ThreadToThread, Some("thread-root"), &[too_long])
                .is_err()
        );
        assert!(validate_grant_scope(
            GrantScope::ThreadToThread,
            Some("thread-root"),
            &["has space".to_owned()]
        )
        .is_err());
    }

    #[test]
    fn r2_mcp_revoke_surfaces_incomplete_warning() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("broker.sock");
        let listener = UnixListener::bind(&sock).expect("bind unix listener");

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read req");
            let resp = serde_json::json!({
                "ok": true,
                "revoke": {
                    "tombstone_id": "pod:pod-1",
                    "flushed": false,
                    "spool_depth": 1,
                    "revoked_grant_ids": [],
                    "incomplete": true,
                    "incomplete_reason": "store unavailable during revoke"
                }
            });
            writeln!(stream, "{resp}").expect("write resp");
        });

        let client = UnixSocketBrokerClient::new(&sock);
        let res = client
            .revoke(&RevokeRequest {
                session: None,
                grant_id: None,
                serial: None,
                nodes: Vec::new(),
                reason: Some("test".to_owned()),
                sa_token: None,
            })
            .expect("revoke rpc succeeds");
        handle.join().expect("server thread");

        assert!(
            res.message.contains("WARNING")
                && res.message.contains("store unavailable during revoke"),
            "incomplete warning must be surfaced in MCP revoke message: {}",
            res.message
        );
    }

    #[test]
    fn approve_pending_overflow_leaves_request_pending() {
        let broker = InMemoryBrokerClient::new();
        let req = broker
            .request_access(&AccessRequest {
                kind: AccessKind::DbRead,
                pod: Some("pod-overflow".to_owned()),
                session: Some("sess-overflow".to_owned()),
                target: AccessTarget {
                    tenant: Some("billing".to_owned()),
                    ..AccessTarget::default()
                },
                minutes: 60,
                reason: "test overflow".to_owned(),
                approval_token: None,
                ssh_public_key: None,
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            })
            .expect("request access");
        let request_id = match req {
            AccessRequestOutcome::Pending { request } => request.request_id,
            other => panic!("expected pending, got {other:?}"),
        };

        // Overflowing duration (u32::MAX minutes exceeds year 9999 RFC 3339) must fail
        // with InvalidRequest and leave the request Pending (retryable).
        let err = broker
            .approve_pending(&ApprovePendingRequest {
                request_id: request_id.clone(),
                approver: "thomas".to_owned(),
                minutes: Some(u32::MAX),
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            })
            .expect_err("overflow must fail");
        assert!(matches!(err, BrokerError::InvalidRequest(_)));

        let still_pending = broker
            .list_pending()
            .expect("list pending")
            .into_iter()
            .find(|r| r.request_id == request_id)
            .expect("request still exists");
        assert_eq!(still_pending.status, ApprovalStatus::Pending);

        // Retry with a valid duration succeeds.
        let approved = broker
            .approve_pending(&ApprovePendingRequest {
                request_id,
                approver: "thomas".to_owned(),
                minutes: Some(120),
                grant_scope: GrantScope::Thread,
                thread_id: None,
                target_threads: Vec::new(),
            })
            .expect("retry succeeds");
        assert_eq!(approved.request.status, ApprovalStatus::Approved);
        assert!(approved.grant.is_some());
    }
}
