//! Prometheus text-format metrics for the MCP server and built-in web UI.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

/// Histogram buckets (in seconds) for `keywarden_mcp_tool_duration_seconds`.
pub const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

#[derive(Debug)]
struct HistogramState {
    bucket_counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Default for HistogramState {
    fn default() -> Self {
        Self::new()
    }
}

impl HistogramState {
    fn new() -> Self {
        Self {
            bucket_counts: vec![0; DURATION_BUCKETS.len()],
            sum: 0.0,
            count: 0,
        }
    }

    fn observe(&mut self, seconds: f64) {
        let clamped = if seconds.is_finite() && seconds >= 0.0 {
            seconds
        } else {
            0.0
        };
        for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
            if clamped <= *bound {
                self.bucket_counts[idx] += 1;
            }
        }
        self.sum += clamped;
        self.count += 1;
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    mcp_tool_calls: BTreeMap<(String, String, String), u64>,
    mcp_tool_durations: BTreeMap<String, HistogramState>,
    web_requests: BTreeMap<(String, u16), u64>,
    web_card_actions: BTreeMap<(String, String), u64>,
}

/// Thread-safe Prometheus metrics registry shared by the MCP server and web UI.
#[derive(Debug, Default)]
pub struct Metrics {
    inner: Mutex<MetricsInner>,
}

impl Metrics {
    /// Creates an empty metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments `keywarden_mcp_tool_calls_total{tool,kind,result}` and records duration.
    pub fn record_mcp_tool_call(&self, tool: &str, kind: &str, result: &str, duration: Duration) {
        let mut guard = self.inner.lock().expect("metrics lock poisoned");
        let key = (tool.to_owned(), kind.to_owned(), result.to_owned());
        *guard.mcp_tool_calls.entry(key).or_insert(0) += 1;
        guard
            .mcp_tool_durations
            .entry(tool.to_owned())
            .or_default()
            .observe(duration.as_secs_f64());
    }

    /// Increments `keywarden_web_requests_total{route,status}`.
    pub fn record_web_request(&self, route: &str, status: u16) {
        let mut guard = self.inner.lock().expect("metrics lock poisoned");
        let key = (route.to_owned(), status);
        *guard.web_requests.entry(key).or_insert(0) += 1;
    }

    /// Increments `keywarden_web_card_actions_total{action,result}`.
    pub fn record_web_card_action(&self, action: &str, result: &str) {
        let mut guard = self.inner.lock().expect("metrics lock poisoned");
        let key = (action.to_owned(), result.to_owned());
        *guard.web_card_actions.entry(key).or_insert(0) += 1;
    }

    /// Renders all recorded metrics in Prometheus text exposition format (version 0.0.4).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let guard = self.inner.lock().expect("metrics lock poisoned");
        let mut out = String::new();

        out.push_str(
            "# HELP keywarden_mcp_tool_calls_total Total MCP tool calls by tool, access kind and result.\n",
        );
        out.push_str("# TYPE keywarden_mcp_tool_calls_total counter\n");
        for ((tool, kind, result), count) in &guard.mcp_tool_calls {
            let _ = writeln!(
                out,
                "keywarden_mcp_tool_calls_total{{tool=\"{}\",kind=\"{}\",result=\"{}\"}} {}",
                escape_label(tool),
                escape_label(kind),
                escape_label(result),
                count
            );
        }

        out.push_str(
            "# HELP keywarden_mcp_tool_duration_seconds Duration of MCP tool calls in seconds.\n",
        );
        out.push_str("# TYPE keywarden_mcp_tool_duration_seconds histogram\n");
        for (tool, hist) in &guard.mcp_tool_durations {
            let escaped_tool = escape_label(tool);
            for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "keywarden_mcp_tool_duration_seconds_bucket{{tool=\"{escaped_tool}\",le=\"{bound}\"}} {}",
                    hist.bucket_counts[idx]
                );
            }
            let _ = writeln!(
                out,
                "keywarden_mcp_tool_duration_seconds_bucket{{tool=\"{escaped_tool}\",le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(
                out,
                "keywarden_mcp_tool_duration_seconds_sum{{tool=\"{escaped_tool}\"}} {:.6}",
                hist.sum
            );
            let _ = writeln!(
                out,
                "keywarden_mcp_tool_duration_seconds_count{{tool=\"{escaped_tool}\"}} {}",
                hist.count
            );
        }

        out.push_str(
            "# HELP keywarden_web_requests_total Total HTTP requests handled by the web UI.\n",
        );
        out.push_str("# TYPE keywarden_web_requests_total counter\n");
        for ((route, status), count) in &guard.web_requests {
            let _ = writeln!(
                out,
                "keywarden_web_requests_total{{route=\"{}\",status=\"{}\"}} {}",
                escape_label(route),
                status,
                count
            );
        }

        out.push_str(
            "# HELP keywarden_web_card_actions_total Total approval and revoke card actions handled by the web UI.\n",
        );
        out.push_str("# TYPE keywarden_web_card_actions_total counter\n");
        for ((action, result), count) in &guard.web_card_actions {
            let _ = writeln!(
                out,
                "keywarden_web_card_actions_total{{action=\"{}\",result=\"{}\"}} {}",
                escape_label(action),
                escape_label(result),
                count
            );
        }

        out
    }
}

fn escape_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}
