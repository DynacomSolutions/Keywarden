//! MCP JSON-RPC 2.0 stdio server and ACP tool descriptor manifest.

use std::io::{BufRead, Write};
use std::sync::Arc;
use std::time::Instant;

use keywarden_token::{
    GrantScope, GwsScope, DEFAULT_MAX_GRANT_MINUTES, MAX_TARGET_THREADS, MAX_THREAD_ID_LEN,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::broker::{
    AccessKind, AccessRequest, AccessRequestOutcome, AccessTarget, AwsSsoReadRequest, BrokerClient,
    CloudwardenSecretRequest, DbReadQueryRequest, DbReadRequest, GwsTokenRequest,
    MetricsScrapeRequest, RevokeAccessRequest, RevokeRequest,
};
use crate::cards::{ApprovalCard, RequestCard, RevokeCard, StatusCard, CARD_VERSION};
use crate::metrics::Metrics;

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// ACP manifest schema version.
pub const ACP_SCHEMA_VERSION: u32 = 1;

/// Maximum JSON-RPC line size (in bytes) accepted over stdio.
pub const MAX_RPC_LINE_BYTES: usize = 1024 * 1024;

const JSONRPC_VERSION: &str = "2.0";
const ERR_PARSE: i32 = -32700;
const ERR_INVALID_REQUEST: i32 = -32600;
const ERR_METHOD_NOT_FOUND: i32 = -32601;
const ERR_INVALID_PARAMS: i32 = -32602;

/// Configuration for [`McpServer`].
#[derive(Debug, Clone, Default)]
pub struct McpConfig {
    /// Optional base URL of the private approval web UI for deep links in cards.
    pub base_url: Option<String>,
}

/// MCP JSON-RPC 2.0 server backed by a [`BrokerClient`] and [`Metrics`].
#[derive(Debug)]
pub struct McpServer {
    broker: Arc<dyn BrokerClient>,
    metrics: Arc<Metrics>,
    config: McpConfig,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeywardenRequestArgs {
    kind: AccessKind,
    #[serde(default)]
    pod: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    nodes: Option<Vec<String>>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    scope: Option<GwsScope>,
    minutes: u32,
    reason: String,
    #[serde(default)]
    approval_token: Option<String>,
    #[serde(default)]
    ssh_public_key: Option<String>,
    #[serde(default)]
    grant_scope: GrantScope,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    target_threads: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeywardenStatusArgs {
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    sa_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeywardenRevokeArgs {
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    serial: Option<u64>,
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    sa_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeywardenApprovalCardArgs {
    #[serde(default)]
    request_id: Option<String>,
}

impl McpServer {
    /// Creates a new MCP server using the provided broker client, metrics and config.
    #[must_use]
    pub fn new(broker: Arc<dyn BrokerClient>, metrics: Arc<Metrics>, config: McpConfig) -> Self {
        Self {
            broker,
            metrics,
            config,
        }
    }

    /// Runs the line-delimited JSON-RPC 2.0 loop over `reader` and `writer` until EOF.
    pub fn serve_io<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        let mut buf = Vec::new();
        loop {
            match read_bounded_rpc_line(&mut reader, &mut buf, MAX_RPC_LINE_BYTES)? {
                RpcLine::Eof => break,
                RpcLine::TooLarge => {
                    let resp = error_value(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        format!("JSON-RPC line exceeded {MAX_RPC_LINE_BYTES} bytes"),
                    );
                    let encoded =
                        serde_json::to_string(&resp).expect("JSON-RPC response serializes cleanly");
                    writeln!(writer, "{encoded}")?;
                    writer.flush()?;
                    break;
                }
                RpcLine::Line => {
                    let Ok(line) = std::str::from_utf8(&buf) else {
                        let resp = error_value(
                            Value::Null,
                            ERR_PARSE,
                            "invalid UTF-8 in JSON-RPC payload",
                        );
                        let encoded = serde_json::to_string(&resp)
                            .expect("JSON-RPC response serializes cleanly");
                        writeln!(writer, "{encoded}")?;
                        writer.flush()?;
                        continue;
                    };
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(resp) = self.handle_line(trimmed) {
                        let encoded = serde_json::to_string(&resp)
                            .expect("JSON-RPC response serializes cleanly");
                        writeln!(writer, "{encoded}")?;
                        writer.flush()?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC request line and returns an optional response JSON value.
    ///
    /// Notifications (requests without an `id` key) return `None`. Requests with an explicit
    /// `"id": null` receive a response with `"id": null`.
    #[must_use]
    pub fn handle_line(&self, line: &str) -> Option<Value> {
        let raw: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(error_value(
                    Value::Null,
                    ERR_PARSE,
                    format!("invalid JSON payload: {e}"),
                ));
            }
        };

        let Some(obj) = raw.as_object() else {
            return Some(error_value(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC request must be a JSON object",
            ));
        };

        let id_entry = obj.get("id");
        let preserved_id = id_entry
            .filter(|v| is_valid_jsonrpc_id(v))
            .cloned()
            .unwrap_or(Value::Null);

        match obj.get("jsonrpc").and_then(Value::as_str) {
            Some(JSONRPC_VERSION) => {}
            Some(other) => {
                return Some(error_value(
                    preserved_id,
                    ERR_INVALID_REQUEST,
                    format!("unsupported jsonrpc version '{other}'"),
                ));
            }
            None => {
                return Some(error_value(
                    preserved_id,
                    ERR_INVALID_REQUEST,
                    "missing or non-string jsonrpc field",
                ));
            }
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Some(error_value(
                preserved_id,
                ERR_INVALID_REQUEST,
                "missing or non-string method field",
            ));
        };

        let Some(raw_id) = id_entry else {
            // Absent `id` key: JSON-RPC notification, do not send a response.
            return None;
        };
        if !is_valid_jsonrpc_id(raw_id) {
            return Some(error_value(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC id must be a string, number or null",
            ));
        }

        let id = raw_id.clone();
        let params = obj.get("params").filter(|v| !v.is_null()).cloned();

        let response = match method {
            "initialize" => ok_value(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "keywarden-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "ping" => ok_value(id, json!({})),
            "tools/list" => ok_value(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(id, params),
            other => error_value(
                id,
                ERR_METHOD_NOT_FOUND,
                format!("unknown method '{other}'"),
            ),
        };
        Some(response)
    }

    fn handle_tools_call(&self, id: Value, params: Option<Value>) -> Value {
        let Some(raw_params) = params else {
            return error_value(id, ERR_INVALID_PARAMS, "missing params for tools/call");
        };
        let call: ToolCallParams = match serde_json::from_value(raw_params) {
            Ok(c) => c,
            Err(e) => {
                return error_value(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid tools/call params: {e}"),
                );
            }
        };
        let args = call.arguments.unwrap_or_else(|| json!({}));

        let started = Instant::now();
        match call.name.as_str() {
            "keywarden_request" => self.call_keywarden_request(id, args, started),
            "keywarden_status" => self.call_keywarden_status(id, args, started),
            "keywarden_revoke" => self.call_keywarden_revoke(id, args, started),
            "keywarden_approval_card" => self.call_keywarden_approval_card(id, args, started),
            "keywarden_request_metrics_scrape" => {
                self.call_request_metrics_scrape(id, args, started)
            }
            "keywarden_request_db_read" => self.call_request_db_read(id, args, started),
            "keywarden_query_db_read" => self.call_query_db_read(id, args, started),
            "keywarden_revoke_access" => self.call_revoke_access(id, args, started),
            "keywarden_request_cloudwarden_secret" => {
                self.call_request_cloudwarden_secret(id, args, started)
            }
            "keywarden_request_gws_token" => self.call_request_gws_token(id, args, started),
            "keywarden_request_aws_sso_read" => self.call_request_aws_sso_read(id, args, started),
            other => {
                self.metrics.record_mcp_tool_call(
                    "unknown",
                    "none",
                    "unknown_tool",
                    started.elapsed(),
                );
                error_value(id, ERR_INVALID_PARAMS, format!("unknown tool '{other}'"))
            }
        }
    }

    fn call_keywarden_request(&self, id: Value, args: Value, started: Instant) -> Value {
        let kind_label = args
            .get("kind")
            .and_then(Value::as_str)
            .and_then(|raw| {
                AccessKind::ALL
                    .iter()
                    .map(|k| k.as_str())
                    .find(|&known| known == raw)
            })
            .unwrap_or("invalid");

        let parsed: KeywardenRequestArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request",
                    kind_label,
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(id, format!("invalid arguments for keywarden_request: {e}"));
            }
        };

        if let AccessKind::Unknown(ref other) = parsed.kind {
            self.metrics.record_mcp_tool_call(
                "keywarden_request",
                "invalid",
                "invalid_input",
                started.elapsed(),
            );
            return tool_error(
                id,
                format!(
                    "invalid arguments for keywarden_request: unsupported access kind '{other}'"
                ),
            );
        }

        let request = AccessRequest {
            kind: parsed.kind,
            pod: parsed.pod,
            session: parsed.session,
            target: AccessTarget {
                nodes: parsed.nodes,
                namespace: parsed.namespace,
                tenant: parsed.tenant,
                secret: parsed.secret,
                account: parsed.account,
                scope: parsed.scope,
            },
            minutes: parsed.minutes,
            reason: parsed.reason,
            approval_token: parsed.approval_token,
            ssh_public_key: parsed.ssh_public_key,
            grant_scope: parsed.grant_scope,
            thread_id: parsed.thread_id,
            target_threads: parsed.target_threads,
        };

        match self.broker.request_access(&request) {
            Ok(AccessRequestOutcome::Pending { request: pending }) => {
                let card = RequestCard::from_pending(&pending, self.config.base_url.as_deref());
                let md = card.render_markdown();
                let card_json = serde_json::to_value(&card).expect("RequestCard serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request",
                    kind_label,
                    "pending",
                    started.elapsed(),
                );
                tool_success(id, &md, card_json)
            }
            Ok(AccessRequestOutcome::Granted { status, .. }) => {
                let card = StatusCard::from_broker_status(&status);
                let md = card.render_markdown();
                let card_json = serde_json::to_value(&card).expect("StatusCard serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request",
                    kind_label,
                    "granted",
                    started.elapsed(),
                );
                tool_success(id, &md, card_json)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request",
                    kind_label,
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_keywarden_status(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: KeywardenStatusArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_status",
                    "none",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(id, format!("invalid arguments for keywarden_status: {e}"));
            }
        };

        match self
            .broker
            .status_with_sa_token(parsed.session.as_deref(), parsed.sa_token.as_deref())
        {
            Ok(status) => {
                let card = StatusCard::from_broker_status(&status);
                let md = card.render_markdown();
                let card_json = serde_json::to_value(&card).expect("StatusCard serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_status",
                    "none",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, card_json)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_status",
                    "none",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_keywarden_revoke(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: KeywardenRevokeArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke",
                    "none",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(id, format!("invalid arguments for keywarden_revoke: {e}"));
            }
        };

        let req = RevokeRequest {
            grant_id: parsed.grant_id,
            session: parsed.session,
            serial: parsed.serial,
            nodes: parsed.nodes,
            reason: parsed.reason,
            sa_token: parsed.sa_token,
        };
        match self.broker.revoke(&req) {
            Ok(result) => {
                let card = RevokeCard::from_revoke_result(&result);
                let md = card.render_markdown();
                let card_json = serde_json::to_value(&card).expect("RevokeCard serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke",
                    "none",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, card_json)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke",
                    "none",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_keywarden_approval_card(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: KeywardenApprovalCardArgs = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_approval_card",
                    "none",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_approval_card: {e}"),
                );
            }
        };

        if let Some(ref request_id) = parsed.request_id {
            match self.broker.get_pending(request_id) {
                Ok(Some(pending)) => {
                    let card =
                        ApprovalCard::from_pending(&pending, self.config.base_url.as_deref());
                    let md = card.render_markdown();
                    let card_json = serde_json::to_value(&card).expect("ApprovalCard serializes");
                    self.metrics.record_mcp_tool_call(
                        "keywarden_approval_card",
                        pending.kind.as_str(),
                        "ok",
                        started.elapsed(),
                    );
                    tool_success(id, &md, card_json)
                }
                Ok(None) => {
                    self.metrics.record_mcp_tool_call(
                        "keywarden_approval_card",
                        "none",
                        "not_found",
                        started.elapsed(),
                    );
                    tool_error(id, format!("pending request '{request_id}' not found"))
                }
                Err(e) => {
                    self.metrics.record_mcp_tool_call(
                        "keywarden_approval_card",
                        "none",
                        "error",
                        started.elapsed(),
                    );
                    tool_error(id, e.to_string())
                }
            }
        } else {
            match self.broker.list_pending() {
                Ok(pending_list) => {
                    let cards: Vec<ApprovalCard> = pending_list
                        .iter()
                        .map(|p| ApprovalCard::from_pending(p, self.config.base_url.as_deref()))
                        .collect();
                    let md = if cards.is_empty() {
                        "### Keywarden Approval Queue\n- No pending approval requests.\n".to_owned()
                    } else {
                        cards
                            .iter()
                            .map(ApprovalCard::render_markdown)
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    let payload = json!({
                        "card_version": CARD_VERSION,
                        "card_type": "keywarden.approval_list",
                        "approvals": cards
                    });
                    self.metrics.record_mcp_tool_call(
                        "keywarden_approval_card",
                        "none",
                        "ok",
                        started.elapsed(),
                    );
                    tool_success(id, &md, payload)
                }
                Err(e) => {
                    self.metrics.record_mcp_tool_call(
                        "keywarden_approval_card",
                        "none",
                        "error",
                        started.elapsed(),
                    );
                    tool_error(id, e.to_string())
                }
            }
        }
    }

    fn call_request_metrics_scrape(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: MetricsScrapeRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_metrics_scrape",
                    "metrics-scrape",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_request_metrics_scrape: {e}"),
                );
            }
        };

        match self.broker.request_metrics_scrape(&parsed) {
            Ok(res) => {
                let md = format!(
                    "### Metrics Scrape Granted\n- Grant: `{}`\n- Target: `{}`\n- Ports: `{:?}`\n- Expires: `{}`\n- Label: `{}`\n",
                    res.grant_id, res.target, res.ports, res.expires_at, res.label_key
                );
                let payload = serde_json::to_value(&res).expect("MetricsScrapeResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_metrics_scrape",
                    "metrics-scrape",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_metrics_scrape",
                    "metrics-scrape",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_request_db_read(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: DbReadRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_db_read",
                    "db-read",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_request_db_read: {e}"),
                );
            }
        };

        match self.broker.request_db_read(&parsed) {
            Ok(res) => {
                let md = format!(
                    "### Database Read Granted\n- Grant: `{}`\n- Tenant: `{}`\n- Role: `{}`\n- Group: `{}`\n- Expires: `{}`\n",
                    res.grant_id, res.tenant, res.role, res.group, res.expires_at
                );
                let payload = serde_json::to_value(&res).expect("DbReadResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_db_read",
                    "db-read",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_db_read",
                    "db-read",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_query_db_read(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: DbReadQueryRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_query_db_read",
                    "db-read",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_query_db_read: {e}"),
                );
            }
        };

        match self.broker.query_db_read(&parsed) {
            Ok(res) => {
                let md = format!(
                    "### Database Read Query Result\n- Rows: {}\n- Bytes: {}\n- Truncated: {}\n",
                    res.rows.len(),
                    res.bytes,
                    res.truncated
                );
                let payload = serde_json::to_value(&res).expect("DbReadQueryResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_query_db_read",
                    "db-read",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_query_db_read",
                    "db-read",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_revoke_access(&self, id: Value, args: Value, started: Instant) -> Value {
        let kind_label = args
            .get("kind")
            .and_then(Value::as_str)
            .and_then(|raw| {
                AccessKind::ALL
                    .iter()
                    .map(|k| k.as_str())
                    .find(|&known| known == raw)
            })
            .unwrap_or("invalid");

        let parsed: RevokeAccessRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke_access",
                    kind_label,
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_revoke_access: {e}"),
                );
            }
        };

        match self.broker.revoke_access(&parsed) {
            Ok(res) => {
                let md = format!(
                    "### Access Revoked\n- Kind: `{}`\n- Revoked grants: {}\n",
                    parsed.kind, res.revoked_count
                );
                let payload = serde_json::to_value(&res).expect("RevokeAccessResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke_access",
                    kind_label,
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_revoke_access",
                    kind_label,
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_request_cloudwarden_secret(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: CloudwardenSecretRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_cloudwarden_secret",
                    "cloudwarden-secret",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_request_cloudwarden_secret: {e}"),
                );
            }
        };

        match self.broker.request_cloudwarden_secret(&parsed) {
            Ok(res) => {
                let keys: Vec<&str> = if res.secrets.is_empty() {
                    res.written.iter().map(String::as_str).collect()
                } else {
                    res.secrets.keys().map(String::as_str).collect()
                };
                let md = format!(
                    "### Cloudwarden Secret Delivered\n- Action: `{}`\n- Project: `{}`\n- Keys: `{}`\n",
                    res.action,
                    res.project,
                    keys.join(", ")
                );
                let payload =
                    serde_json::to_value(&res).expect("CloudwardenSecretResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_cloudwarden_secret",
                    "cloudwarden-secret",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_cloudwarden_secret",
                    "cloudwarden-secret",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_request_gws_token(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: GwsTokenRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_gws_token",
                    "gws-token",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_request_gws_token: {e}"),
                );
            }
        };

        match self.broker.request_gws_token(&parsed) {
            Ok(res) => {
                let access_label = match res.access {
                    GwsScope::ReadOnly => "readonly",
                    GwsScope::ReadWrite => "readwrite",
                };
                let md = format!(
                    "### Google Workspace Token Minted\n- Account: `{}`\n- Access: `{}`\n- Expires: `{}`\n- Scopes: `{}`\n",
                    res.account,
                    access_label,
                    res.expires_at,
                    res.scopes.join(", ")
                );
                let payload = serde_json::to_value(&res).expect("GwsTokenResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_gws_token",
                    "gws-token",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_gws_token",
                    "gws-token",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }

    fn call_request_aws_sso_read(&self, id: Value, args: Value, started: Instant) -> Value {
        let parsed: AwsSsoReadRequest = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_aws_sso_read",
                    "aws-sso-read",
                    "invalid_input",
                    started.elapsed(),
                );
                return tool_error(
                    id,
                    format!("invalid arguments for keywarden_request_aws_sso_read: {e}"),
                );
            }
        };

        match self.broker.request_aws_sso_read(&parsed) {
            Ok(res) => {
                let md = format!(
                    "### AWS SSO Read-Only Credentials Minted\n- Account ID: `{}`\n- Role: `{}`\n- Region: `{}`\n- Access Key ID: `{}`\n- Expires: `{}`\n",
                    res.account_id, res.role_name, res.region, res.access_key_id, res.expires_at
                );
                let payload = serde_json::to_value(&res).expect("AwsSsoReadResult serializes");
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_aws_sso_read",
                    "aws-sso-read",
                    "ok",
                    started.elapsed(),
                );
                tool_success(id, &md, payload)
            }
            Err(e) => {
                self.metrics.record_mcp_tool_call(
                    "keywarden_request_aws_sso_read",
                    "aws-sso-read",
                    "error",
                    started.elapsed(),
                );
                tool_error(id, e.to_string())
            }
        }
    }
}

/// Returns the strict JSON Schema definitions for all Keywarden MCP tools.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    let kinds: Vec<&str> = AccessKind::ALL.iter().map(|k| k.as_str()).collect();
    vec![
        json!({
            "name": "keywarden_request",
            "description": "Request short-lived access (ssh, metrics-scrape, db-read, cloudwarden-secret, gws-token, or aws-sso-read). Note: the current node broker Unix socket does not support the approval queue RPC ('request_access'); use the typed broker tools (keywarden_request_metrics_scrape, keywarden_request_db_read, keywarden_request_cloudwarden_secret, keywarden_request_gws_token, keywarden_request_aws_sso_read) against a live broker.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind", "minutes", "reason"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": kinds,
                        "description": "Access kind to request."
                    },
                    "pod": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional calling pod identifier."
                    },
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional calling session identifier."
                    },
                    "nodes": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1,
                        "uniqueItems": true,
                        "description": "Target nodes (required for ssh; optional for metrics-scrape)."
                    },
                    "namespace": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target namespace (required for metrics-scrape)."
                    },
                    "tenant": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target PostgreSQL tenant (required for db-read)."
                    },
                    "secret": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target secret reference (required for cloudwarden-secret)."
                    },
                    "account": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target Google Workspace account (required for gws-token)."
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["readonly", "readwrite"],
                        "description": "Target Google Workspace scope (required for gws-token)."
                    },
                    "minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Requested grant duration in minutes. db-read accepts any positive duration; other kinds are capped at 60 minutes."
                    },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Short reason shown to the owner on the approval card."
                    },
                    "approval_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional signed PASETO v4.public approval token."
                    },
                    "ssh_public_key": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional OpenSSH Ed25519 public key for ssh requests."
                    },
                    "grant_scope": {
                        "type": "string",
                        "enum": ["thread", "thread_and_children", "thread_to_thread"],
                        "default": "thread",
                        "description": "Requested grant reuse scope across threads (defaults to thread)."
                    },
                    "thread_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_THREAD_ID_LEN,
                        "description": "Optional owning thread identifier (required for thread_and_children and thread_to_thread)."
                    },
                    "target_threads": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_THREAD_ID_LEN
                        },
                        "maxItems": MAX_TARGET_THREADS,
                        "uniqueItems": true,
                        "description": "Explicit target thread IDs (1..=16 non-wildcard IDs required for thread_to_thread; must be empty otherwise)."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_status",
            "description": "Return a live StatusCard showing active grants, broker and signer health, and attested nodes.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional session filter."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token for broker secondary identity verification."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_revoke",
            "description": "Revoke one grant or all active grants immediately. Needs no owner approval and works offline.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "grant_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Specific grant ID to revoke, or 'all' (or omit) to revoke all active grants."
                    },
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional session scope."
                    },
                    "serial": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional SSH certificate serial number to revoke."
                    },
                    "nodes": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional target nodes to include in the revocation tombstone."
                    },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional reason recorded in the audit log."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token for broker secondary identity verification."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_approval_card",
            "description": "Inspect or render an ApprovalCard (with Allow and Deny action descriptors) for a pending request, or list all pending approval cards. Note: the current node broker Unix socket does not support the approval queue RPCs ('list_pending' or 'get_pending') and will return an unsupported error.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "request_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Pending request ID. Omit to list all pending approval cards. Not supported by the current node broker Unix socket."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_request_metrics_scrape",
            "description": "Request auto-approved metrics-scrape access for a configured target and apply its pod access label.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["target", "reason"],
                "properties": {
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Configured metrics target name."
                    },
                    "minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": DEFAULT_MAX_GRANT_MINUTES,
                        "description": "Optional grant duration in minutes."
                    },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Short reason recorded in the audit log."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_request_db_read",
            "description": "Redeem an owner-approved PASETO v4.public db-read token and mint an ephemeral read-only PostgreSQL role.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["session", "tenant", "token"],
                "properties": {
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Calling session identifier matching the token."
                    },
                    "tenant": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target tenant database name matching the token."
                    },
                    "token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Signed PASETO v4.public db-read approval token."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_query_db_read",
            "description": "Run a read-only SQL query against a tenant database under an active db-read grant.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["tenant", "sql"],
                "properties": {
                    "tenant": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target tenant database name."
                    },
                    "sql": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Single read-only SELECT, WITH, VALUES, TABLE, or EXPLAIN statement."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_revoke_access",
            "description": "Revoke active access grants for a specific kind and optional target, removing labels or ephemeral DB roles.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": kinds,
                        "description": "Access kind to revoke."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional target name (for example a tenant or metrics target)."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_request_cloudwarden_secret",
            "description": "Redeem an owner-approved PASETO v4.public cloudwarden-secret token to read or write secrets via secrets-gate.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["session", "action", "project", "keys", "pod_token", "token"],
                "properties": {
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Calling session identifier matching the token."
                    },
                    "action": {
                        "type": "string",
                        "enum": ["read", "get", "write", "set"],
                        "description": "Secret relay action to perform."
                    },
                    "project": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target Cloudwarden project name matching the token."
                    },
                    "keys": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1,
                        "uniqueItems": true,
                        "description": "Secret key names matching the token."
                    },
                    "pod_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Caller projected pod token forwarded to the upstream secrets broker."
                    },
                    "values": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Key-value map required for write actions."
                    },
                    "token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Signed PASETO v4.public cloudwarden-secret approval token."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_request_gws_token",
            "description": "Redeem an owner-approved PASETO v4.public gws-token approval and mint a short-lived Google Workspace access token via gws-gate.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["session", "account", "access", "token"],
                "properties": {
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Calling session identifier matching the token."
                    },
                    "account": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Configured Google Workspace account name matching the token."
                    },
                    "access": {
                        "type": "string",
                        "enum": ["readonly", "readwrite"],
                        "description": "Requested Google Workspace access level matching the token scope."
                    },
                    "token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Signed PASETO v4.public gws-token approval token."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
        json!({
            "name": "keywarden_request_aws_sso_read",
            "description": "Redeem an owner-approved PASETO v4.public aws-sso-read approval and mint short-lived read-only AWS SSO temporary credentials via aws-gate.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["session", "account_id", "role_name", "token"],
                "properties": {
                    "session": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Calling session identifier matching the token."
                    },
                    "account_id": {
                        "type": "string",
                        "pattern": "^[0-9]{12}$",
                        "description": "Target 12-digit AWS account ID matching the token."
                    },
                    "role_name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "description": "Target read-only AWS SSO role or permission-set name matching the token."
                    },
                    "region": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional target AWS region matching the token and allowlisted profile."
                    },
                    "token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Signed PASETO v4.public aws-sso-read approval token."
                    },
                    "sa_token": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Kubernetes ServiceAccount token."
                    }
                }
            }
        }),
    ]
}

/// Builds the ACP tool descriptor manifest printed by `keywarden-mcp acp-manifest`.
#[must_use]
pub fn acp_manifest() -> Value {
    let kinds: Vec<&str> = AccessKind::ALL.iter().map(|k| k.as_str()).collect();
    json!({
        "acp_schema_version": ACP_SCHEMA_VERSION,
        "card_version": CARD_VERSION,
        "name": "keywarden-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "transport": "stdio",
        "protocol_version": MCP_PROTOCOL_VERSION,
        "access_kinds": kinds,
        "card_types": [
            "keywarden.request",
            "keywarden.approval",
            "keywarden.status",
            "keywarden.revoke"
        ],
        "tools": tool_definitions()
    })
}

enum RpcLine {
    Eof,
    Line,
    TooLarge,
}

fn read_bounded_rpc_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<RpcLine> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if total == 0 {
                Ok(RpcLine::Eof)
            } else {
                Ok(RpcLine::Line)
            };
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |idx| idx + 1);
        if total + take > max_bytes {
            return Ok(RpcLine::TooLarge);
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(RpcLine::Line);
        }
    }
}

const fn is_valid_jsonrpc_id(v: &Value) -> bool {
    matches!(v, Value::Null | Value::Number(_) | Value::String(_))
}

fn ok_value(id: Value, result: Value) -> Value {
    serde_json::to_value(JsonRpcResponse {
        jsonrpc: JSONRPC_VERSION,
        id,
        result: Some(result),
        error: None,
    })
    .expect("JSON-RPC ok response serializes")
}

fn error_value(id: Value, code: i32, message: impl Into<String>) -> Value {
    serde_json::to_value(JsonRpcResponse {
        jsonrpc: JSONRPC_VERSION,
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.into(),
        }),
    })
    .expect("JSON-RPC error response serializes")
}

fn tool_success(id: Value, markdown: &str, card_json: Value) -> Value {
    let pretty_json = serde_json::to_string_pretty(&card_json).expect("card JSON serializes");
    ok_value(
        id,
        json!({
            "content": [
                { "type": "text", "text": markdown },
                { "type": "text", "text": pretty_json }
            ],
            "structuredContent": card_json,
            "isError": false
        }),
    )
}

fn tool_error(id: Value, message: String) -> Value {
    ok_value(
        id,
        json!({
            "content": [
                { "type": "text", "text": message }
            ],
            "isError": true
        }),
    )
}
