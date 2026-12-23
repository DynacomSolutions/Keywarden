//! Keywarden MCP (stdio) server, ACP tool descriptor and built-in private web card UI.
//!
//! No access target or secret is permanently restricted to the owner: an agent can
//! request any supported [`AccessKind`] (`ssh`, `metrics-scrape`, `db-read`,
//! `cloudwarden-secret`, `gws-token`) and proceed once the owner approves it via
//! an approval card and signed token.

pub mod broker;
pub mod cards;
pub mod mcp;
pub mod metrics;
pub mod web;

pub use broker::{
    validate_grant_scope, AccessKind, AccessRequest, AccessRequestOutcome, AccessTarget,
    ActiveGrant, ApprovalDecisionResult, ApprovalStatus, ApprovePendingRequest, AwsSsoReadRequest,
    AwsSsoReadResult, BrokerClient, BrokerError, BrokerStatus, CloudwardenSecretRequest,
    CloudwardenSecretResult, ComponentHealth, DbReadQueryRequest, DbReadQueryResult, DbReadRequest,
    DbReadResult, DenyPendingRequest, GrantScope, GwsTokenRequest, GwsTokenResult,
    InMemoryBrokerClient, MetricsScrapeRequest, MetricsScrapeResult, PendingRequest,
    RevokeAccessRequest, RevokeAccessResult, RevokeRequest, RevokeResult, SpoolStatus,
    UnixSocketBrokerClient, DEFAULT_SOCKET_PATH,
};
pub use cards::{
    escape_html, ApprovalCard, CardAction, ChatCard, GrantView, RequestCard, RevokeCard,
    StatusCard, CARD_VERSION,
};
pub use mcp::{
    acp_manifest, tool_definitions, McpConfig, McpServer, ACP_SCHEMA_VERSION, MCP_PROTOCOL_VERSION,
};
pub use metrics::Metrics;
pub use web::{WebAuthConfig, WebConfig, WebServer, WebServerHandle, DEFAULT_WEB_LISTEN};
