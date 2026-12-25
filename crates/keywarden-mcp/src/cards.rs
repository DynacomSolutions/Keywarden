//! Versioned structured chat cards and Markdown renderers for MCP and ACP hosts.

use std::fmt::Write as _;

use keywarden_token::{GrantScope, DEFAULT_MAX_GRANT_MINUTES};
use serde::{Deserialize, Serialize};

use crate::broker::{
    AccessKind, AccessTarget, ActiveGrant, ApprovalStatus, BrokerStatus, ComponentHealth,
    PendingRequest, RevokeResult, SpoolStatus,
};

/// Current structured card schema version.
pub const CARD_VERSION: u32 = 1;

/// Action descriptor attached to an [`ApprovalCard`] for ACP or chat-card hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardAction {
    pub id: String,
    pub label: String,
    pub style: String,
    pub method: String,
    pub path: String,
    pub editable_duration: bool,
}

/// Card shown when an agent requests short-lived access that awaits owner approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestCard {
    pub card_version: u32,
    pub card_type: String,
    pub request_id: String,
    pub kind: AccessKind,
    pub pod: String,
    pub session: String,
    pub target: AccessTarget,
    pub requested_minutes: u32,
    pub reason: String,
    pub risk_summary: String,
    #[serde(default)]
    pub grant_scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

/// Interactive owner approval card with Allow and Deny action descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub card_version: u32,
    pub card_type: String,
    pub request_id: String,
    pub kind: AccessKind,
    pub pod: String,
    pub session: String,
    pub target: AccessTarget,
    pub requested_minutes: u32,
    pub duration_cap_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_minutes: Option<u32>,
    pub reason: String,
    pub risk_summary: String,
    #[serde(default)]
    pub grant_scope: GrantScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_threads: Vec<String>,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    pub actions: Vec<CardAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_url: Option<String>,
}

/// Live status view of one active grant inside a [`StatusCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantView {
    pub grant_id: String,
    pub kind: AccessKind,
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

impl From<&ActiveGrant> for GrantView {
    fn from(grant: &ActiveGrant) -> Self {
        Self {
            grant_id: grant.grant_id.clone(),
            kind: grant.kind.clone(),
            target: grant.target.clone(),
            issued_at: grant.issued_at.clone(),
            expires_at: grant.expires_at.clone(),
            remaining_seconds: grant.remaining_seconds,
            issuer: grant.issuer.clone(),
            approver: grant.approver.clone(),
            grant_scope: grant.grant_scope,
            thread_id: grant.thread_id.clone(),
            target_threads: grant.target_threads.clone(),
        }
    }
}

/// Card showing active grants, broker and signer health, and attested nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCard {
    pub card_version: u32,
    pub card_type: String,
    pub grants: Vec<GrantView>,
    pub broker_health: ComponentHealth,
    pub signer_health: ComponentHealth,
    pub attested_nodes: Vec<String>,
}

/// Card showing the result of a local and central grant revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeCard {
    pub card_version: u32,
    pub card_type: String,
    pub revoked_grant_ids: Vec<String>,
    pub local_revoked: bool,
    pub spool_status: SpoolStatus,
    pub message: String,
}

/// Tagged union of all structured Keywarden chat cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ChatCard {
    Request(RequestCard),
    Approval(ApprovalCard),
    Status(StatusCard),
    Revoke(RevokeCard),
}

impl RequestCard {
    /// Builds a [`RequestCard`] from a broker [`PendingRequest`].
    #[must_use]
    pub fn from_pending(pending: &PendingRequest, base_url: Option<&str>) -> Self {
        Self {
            card_version: CARD_VERSION,
            card_type: "keywarden.request".to_owned(),
            request_id: pending.request_id.clone(),
            kind: pending.kind.clone(),
            pod: pending.pod.clone(),
            session: pending.session.clone(),
            target: pending.target.clone(),
            requested_minutes: pending.requested_minutes,
            reason: pending.reason.clone(),
            risk_summary: pending.risk_summary.clone(),
            grant_scope: pending.grant_scope,
            thread_id: pending.thread_id.clone(),
            target_threads: pending.target_threads.clone(),
            approval_url: build_approval_url(base_url, &pending.request_id),
        }
    }

    /// Renders a clean Markdown summary for text-only MCP hosts.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "### Keywarden Access Request (`{}`)", self.request_id);
        let _ = writeln!(out, "- **Kind**: `{}`", self.kind);
        let _ = writeln!(
            out,
            "- **Pod / Session**: `{}` / `{}`",
            self.pod, self.session
        );
        let _ = writeln!(out, "- **Target**: {}", self.target.summary());
        let _ = writeln!(out, "- **Scope**: `{}`", self.grant_scope.as_str());
        if let Some(ref tid) = self.thread_id {
            let _ = writeln!(out, "- **Thread**: `{tid}`");
        }
        if !self.target_threads.is_empty() {
            let _ = writeln!(
                out,
                "- **Target threads**: {}",
                self.target_threads.join(", ")
            );
        }
        let _ = writeln!(
            out,
            "- **Requested duration**: {} minutes",
            self.requested_minutes
        );
        let _ = writeln!(out, "- **Reason**: {}", self.reason);
        let _ = writeln!(out, "- **Risk**: {}", self.risk_summary);
        if let Some(ref url) = self.approval_url {
            let _ = writeln!(out, "- **Approval UI**: {url}");
        }
        out
    }
}

impl ApprovalCard {
    /// Builds an [`ApprovalCard`] from a broker [`PendingRequest`].
    #[must_use]
    pub fn from_pending(pending: &PendingRequest, base_url: Option<&str>) -> Self {
        let actions = if pending.status == ApprovalStatus::Pending {
            vec![
                CardAction {
                    id: "allow".to_owned(),
                    label: "Allow".to_owned(),
                    style: "primary".to_owned(),
                    method: "POST".to_owned(),
                    path: format!("/api/requests/{}/approve", pending.request_id),
                    editable_duration: true,
                },
                CardAction {
                    id: "deny".to_owned(),
                    label: "Deny".to_owned(),
                    style: "danger".to_owned(),
                    method: "POST".to_owned(),
                    path: format!("/api/requests/{}/deny", pending.request_id),
                    editable_duration: false,
                },
            ]
        } else {
            Vec::new()
        };

        Self {
            card_version: CARD_VERSION,
            card_type: "keywarden.approval".to_owned(),
            request_id: pending.request_id.clone(),
            kind: pending.kind.clone(),
            pod: pending.pod.clone(),
            session: pending.session.clone(),
            target: pending.target.clone(),
            requested_minutes: pending.requested_minutes,
            duration_cap_minutes: pending.duration_cap_minutes,
            max_duration_minutes: if pending.kind == AccessKind::DbRead {
                None
            } else {
                Some(DEFAULT_MAX_GRANT_MINUTES)
            },
            reason: pending.reason.clone(),
            risk_summary: pending.risk_summary.clone(),
            grant_scope: pending.grant_scope,
            thread_id: pending.thread_id.clone(),
            target_threads: pending.target_threads.clone(),
            status: pending.status,
            approver: pending.approver.clone(),
            actions,
            approval_url: build_approval_url(base_url, &pending.request_id),
        }
    }

    /// Renders a clean Markdown summary for text-only MCP hosts.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "### Keywarden Approval Card (`{}` - {})",
            self.request_id,
            self.status.as_str()
        );
        let _ = writeln!(out, "- **Kind**: `{}`", self.kind);
        let _ = writeln!(
            out,
            "- **Pod / Session**: `{}` / `{}`",
            self.pod, self.session
        );
        let _ = writeln!(out, "- **Target**: {}", self.target.summary());
        let _ = writeln!(out, "- **Scope**: `{}`", self.grant_scope.as_str());
        if let Some(ref tid) = self.thread_id {
            let _ = writeln!(out, "- **Thread**: `{tid}`");
        }
        if !self.target_threads.is_empty() {
            let _ = writeln!(
                out,
                "- **Target threads**: {}",
                self.target_threads.join(", ")
            );
        }
        match self.max_duration_minutes {
            Some(max) => {
                let _ = writeln!(
                    out,
                    "- **Duration cap**: {} min (requested {} min, max {} min)",
                    self.duration_cap_minutes, self.requested_minutes, max
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "- **Duration cap**: {} min (requested {} min, no upper limit)",
                    self.duration_cap_minutes, self.requested_minutes
                );
            }
        }
        let _ = writeln!(out, "- **Reason**: {}", self.reason);
        let _ = writeln!(out, "- **Risk**: {}", self.risk_summary);
        if let Some(ref approver) = self.approver {
            let _ = writeln!(out, "- **Approver**: `{approver}`");
        }
        if !self.actions.is_empty() {
            let labels: Vec<&str> = self.actions.iter().map(|a| a.label.as_str()).collect();
            let _ = writeln!(out, "- **Actions**: {}", labels.join(" / "));
        }
        if let Some(ref url) = self.approval_url {
            let _ = writeln!(out, "- **Approval UI**: {url}");
        }
        out
    }
}

impl StatusCard {
    /// Builds a [`StatusCard`] from a [`BrokerStatus`] snapshot.
    #[must_use]
    pub fn from_broker_status(status: &BrokerStatus) -> Self {
        Self {
            card_version: CARD_VERSION,
            card_type: "keywarden.status".to_owned(),
            grants: status.grants.iter().map(GrantView::from).collect(),
            broker_health: status.broker_health.clone(),
            signer_health: status.signer_health.clone(),
            attested_nodes: status.attested_nodes.clone(),
        }
    }

    /// Renders a clean Markdown summary for text-only MCP hosts.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Keywarden Status\n");
        let _ = writeln!(
            out,
            "- **Broker**: {} ({})",
            if self.broker_health.healthy {
                "healthy"
            } else {
                "unhealthy"
            },
            self.broker_health.detail
        );
        let _ = writeln!(
            out,
            "- **Signer**: {} ({})",
            if self.signer_health.healthy {
                "healthy"
            } else {
                "unhealthy"
            },
            self.signer_health.detail
        );
        let nodes = if self.attested_nodes.is_empty() {
            "(none)".to_owned()
        } else {
            self.attested_nodes.join(", ")
        };
        let _ = writeln!(out, "- **Attested nodes**: {nodes}");
        if self.grants.is_empty() {
            out.push_str("- **Active grants**: none\n");
        } else {
            let _ = writeln!(out, "- **Active grants** ({}):", self.grants.len());
            for grant in &self.grants {
                let scope_label = grant.grant_scope.map_or("unknown", GrantScope::as_str);
                let mut scope_suffix = format!(" | scope `{scope_label}`");
                if let Some(ref tid) = grant.thread_id {
                    let _ = write!(scope_suffix, " | thread `{tid}`");
                }
                if !grant.target_threads.is_empty() {
                    let _ = write!(
                        scope_suffix,
                        " | target_threads `{}`",
                        grant.target_threads.join(",")
                    );
                }
                let issuer_label = grant.issuer.as_deref().unwrap_or("unknown");
                let _ = writeln!(
                    out,
                    "  - `{}` (`{}`): {}{} | expires `{}` ({}s left) | issuer `{}`",
                    grant.grant_id,
                    grant.kind,
                    grant.target.summary(),
                    scope_suffix,
                    grant.expires_at,
                    grant.remaining_seconds,
                    issuer_label
                );
            }
        }
        out
    }
}

impl RevokeCard {
    /// Builds a [`RevokeCard`] from a [`RevokeResult`].
    #[must_use]
    pub fn from_revoke_result(result: &RevokeResult) -> Self {
        Self {
            card_version: CARD_VERSION,
            card_type: "keywarden.revoke".to_owned(),
            revoked_grant_ids: result.revoked_grant_ids.clone(),
            local_revoked: result.local_revoked,
            spool_status: result.spool_status,
            message: result.message.clone(),
        }
    }

    /// Renders a clean Markdown summary for text-only MCP hosts.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("### Keywarden Revocation\n");
        let ids = if self.revoked_grant_ids.is_empty() {
            "(none)".to_owned()
        } else {
            self.revoked_grant_ids.join(", ")
        };
        let _ = writeln!(out, "- **Revoked grants**: {ids}");
        let _ = writeln!(out, "- **Local revocation**: {}", self.local_revoked);
        let _ = writeln!(out, "- **Spool status**: `{}`", self.spool_status.as_str());
        let _ = writeln!(out, "- **Detail**: {}", self.message);
        out
    }
}

impl ChatCard {
    /// Renders the wrapped card as Markdown.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        match self {
            Self::Request(c) => c.render_markdown(),
            Self::Approval(c) => c.render_markdown(),
            Self::Status(c) => c.render_markdown(),
            Self::Revoke(c) => c.render_markdown(),
        }
    }
}

/// Escapes HTML special characters so untrusted strings cannot inject markup or scripts.
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn build_approval_url(base_url: Option<&str>, request_id: &str) -> Option<String> {
    let base = base_url?.trim().trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    Some(format!("{base}/#request-{request_id}"))
}
