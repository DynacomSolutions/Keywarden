//! Prometheus text exposition metrics for the Keywarden broker role.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

const BUCKETS: [f64; 12] = [
    0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
];

#[derive(Debug, Default)]
struct Hist {
    counts: [u64; 12],
    total: u64,
    sum: f64,
}

#[derive(Debug, Default)]
struct Inner {
    /// Request latency histogram keyed by `(kind, op)`.
    request_durations: BTreeMap<(String, String), Hist>,
    /// Approval tokens checked keyed by `(issuer, result)`.
    approval_tokens: BTreeMap<(String, String), u64>,
    /// Grant lifecycle actions keyed by `(kind, action)`.
    grants_total: BTreeMap<(String, String), u64>,
    /// Current active grants gauge keyed by `kind`.
    grants_active: BTreeMap<String, u64>,
    /// Revocations keyed by `result`.
    revokes_total: BTreeMap<String, u64>,
    /// Current local revoke spool depth.
    revoke_spool_depth: u64,
    /// Spool files moved aside as unreadable.
    spool_quarantined: u64,
    /// Latest attestation age in seconds per node.
    node_attestation_age_seconds: BTreeMap<String, f64>,
    /// Latest tombstone lag in seconds per node.
    tombstone_lag_seconds: BTreeMap<String, f64>,
    /// Store errors keyed by `op`.
    store_errors: BTreeMap<String, u64>,
    /// Pod labels removed by the stale label sweep.
    label_sweep_removed: u64,
    /// Stale label sweep failures keyed by `stage` (`store` or `labeler`).
    label_sweep_errors: BTreeMap<String, u64>,
    /// Writes of the network labels of SSH grants, by result (`ok`, `error` or `withdrawn`).
    ssh_labels: BTreeMap<String, u64>,
    /// Audit or event writes that failed after the grant change landed, keyed by `op`.
    audit_write_failures: BTreeMap<String, u64>,
    /// Signer calls keyed by `(op, result)`.
    signer_calls: BTreeMap<(String, String), u64>,
    /// Peer-relay HTTP requests keyed by `(op, result)`.
    peer_relay_requests: BTreeMap<(String, String), u64>,
    /// Failures binding the optional peer-relay HTTP listener.
    peer_relay_bind_failures: u64,
    /// Shadow compare mismatches keyed by `field`.
    shadow_mismatches: BTreeMap<String, u64>,
    /// Shadow tee requests dropped because the server was at capacity.
    shadow_dropped: u64,
    /// Granted shadow requests that skipped a node without a node key, by node.
    shadow_nodes_skipped: BTreeMap<String, u64>,
    /// Shadow compares that hit the compare timeout.
    shadow_compare_timeouts: u64,
    /// Shadow compares that returned an error.
    shadow_compare_errors: u64,
    /// Latest broker self-canary outcome (`1` on success, `0` on failure).
    canary_success: Option<u64>,
    /// Unix timestamp in seconds of the last successful broker self-canary probe.
    canary_last_success_timestamp_seconds: Option<i64>,
}

/// Thread-safe Prometheus metrics registry for the broker.
#[derive(Debug, Default)]
pub struct BrokerMetrics {
    inner: Mutex<Inner>,
}

impl BrokerMetrics {
    /// Creates an empty broker metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Observes a request duration for `(kind, op)`.
    pub fn observe_request(&self, kind: &str, op: &str, secs: f64) {
        let mut g = self.lock();
        let h = g
            .request_durations
            .entry((kind.to_owned(), op.to_owned()))
            .or_default();
        h.total += 1;
        h.sum += secs;
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                h.counts[i] += 1;
            }
        }
    }

    /// Increments `keywarden_approval_tokens_total{issuer,result}`.
    pub fn record_approval_token(&self, issuer: &str, result: &str) {
        *self
            .lock()
            .approval_tokens
            .entry((issuer.to_owned(), result.to_owned()))
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_grants_total{kind,action}`.
    pub fn record_grant(&self, kind: &str, action: &str) {
        *self
            .lock()
            .grants_total
            .entry((kind.to_owned(), action.to_owned()))
            .or_insert(0) += 1;
    }

    /// Updates `keywarden_grants_active{kind}`.
    pub fn set_grants_active(&self, kind: &str, count: u64) {
        self.lock().grants_active.insert(kind.to_owned(), count);
    }

    /// Increments `keywarden_revokes_total{result}`.
    pub fn record_revoke(&self, result: &str) {
        *self
            .lock()
            .revokes_total
            .entry(result.to_owned())
            .or_insert(0) += 1;
    }

    /// Sets `keywarden_revoke_spool_quarantined_total` to the spool's running count.
    pub fn set_spool_quarantined(&self, total: u64) {
        self.lock().spool_quarantined = total;
    }

    /// Sets `keywarden_revoke_spool_depth`.
    pub fn set_revoke_spool_depth(&self, depth: usize) {
        self.lock().revoke_spool_depth = depth as u64;
    }

    /// Sets `keywarden_node_attestation_age_seconds{node}`.
    pub fn set_node_attestation_age(&self, node: &str, age_seconds: f64) {
        self.lock()
            .node_attestation_age_seconds
            .insert(node.to_owned(), age_seconds.max(0.0));
    }

    /// Sets `keywarden_tombstone_lag_seconds{node}`.
    pub fn set_tombstone_lag(&self, node: &str, lag_seconds: f64) {
        self.lock()
            .tombstone_lag_seconds
            .insert(node.to_owned(), lag_seconds.max(0.0));
    }

    /// Increments `keywarden_store_errors_total{op}`.
    pub fn record_store_error(&self, op: &str) {
        *self.lock().store_errors.entry(op.to_owned()).or_insert(0) += 1;
    }

    /// Adds `count` to `keywarden_label_sweep_removed_total`.
    pub fn record_label_sweep_removed(&self, count: u64) {
        self.lock().label_sweep_removed += count;
    }

    /// Increments `keywarden_label_sweep_errors_total{stage}`.
    pub fn record_label_sweep_error(&self, stage: &str) {
        *self
            .lock()
            .label_sweep_errors
            .entry(stage.to_owned())
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_ssh_labels_total{result}`.
    pub fn record_ssh_labels(&self, result: &str) {
        *self.lock().ssh_labels.entry(result.to_owned()).or_insert(0) += 1;
    }

    /// Increments `keywarden_audit_write_failures_total{op}`.
    pub fn record_audit_write_failure(&self, op: &str) {
        *self
            .lock()
            .audit_write_failures
            .entry(op.to_owned())
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_signer_calls_total{op,result}`.
    pub fn record_signer_call(&self, op: &str, result: &str) {
        *self
            .lock()
            .signer_calls
            .entry((op.to_owned(), result.to_owned()))
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_peer_relay_requests_total{op,result}`.
    pub fn record_peer_relay_request(&self, op: &str, result: &str) {
        *self
            .lock()
            .peer_relay_requests
            .entry((op.to_owned(), result.to_owned()))
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_peer_relay_bind_failures_total`.
    pub fn record_peer_relay_bind_failure(&self) {
        self.lock().peer_relay_bind_failures += 1;
    }

    /// Increments `keywarden_shadow_mismatch_total{field}`.
    pub fn record_shadow_mismatch(&self, field: &str) {
        *self
            .lock()
            .shadow_mismatches
            .entry(field.to_owned())
            .or_insert(0) += 1;
    }

    /// Increments `keywarden_shadow_dropped_total`.
    pub fn record_shadow_dropped(&self) {
        self.lock().shadow_dropped += 1;
    }

    /// Increments `keywarden_shadow_nodes_skipped_total{node}`.
    pub fn record_shadow_node_skipped(&self, node: &str) {
        *self
            .lock()
            .shadow_nodes_skipped
            .entry(node.to_owned())
            .or_insert(0) += 1;
    }

    /// Returns the skipped count for `node` (for assertions in tests).
    #[must_use]
    pub fn shadow_node_skipped_count(&self, node: &str) -> u64 {
        self.lock()
            .shadow_nodes_skipped
            .get(node)
            .copied()
            .unwrap_or(0)
    }

    /// Increments `keywarden_shadow_compare_timeouts_total`.
    pub fn record_shadow_compare_timeout(&self) {
        self.lock().shadow_compare_timeouts += 1;
    }

    /// Returns the compare timeout count (for assertions in tests).
    #[must_use]
    pub fn shadow_compare_timeout_count(&self) -> u64 {
        self.lock().shadow_compare_timeouts
    }

    /// Increments `keywarden_shadow_compare_errors_total`.
    pub fn record_shadow_compare_error(&self) {
        self.lock().shadow_compare_errors += 1;
    }

    /// Returns the compare error count (for assertions in tests).
    #[must_use]
    pub fn shadow_compare_error_count(&self) -> u64 {
        self.lock().shadow_compare_errors
    }

    /// Returns the dropped shadow request count (for assertions in tests).
    #[must_use]
    pub fn shadow_dropped_count(&self) -> u64 {
        self.lock().shadow_dropped
    }

    /// Returns the shadow mismatch count for `field` (for assertions in tests).
    #[must_use]
    pub fn shadow_mismatch_count(&self, field: &str) -> u64 {
        self.lock()
            .shadow_mismatches
            .get(field)
            .copied()
            .unwrap_or(0)
    }

    /// Records the outcome of a broker self-canary probe.
    ///
    /// Always updates `keywarden_canary_success`. Updates
    /// `keywarden_canary_last_success_timestamp_seconds` only when `success` is
    /// `true`, preserving the previous timestamp (or leaving it unset) on failure.
    pub fn record_canary(&self, success: bool, now_unix_secs: i64) {
        let mut g = self.lock();
        g.canary_success = Some(u64::from(success));
        if success {
            g.canary_last_success_timestamp_seconds = Some(now_unix_secs);
        }
    }

    /// Renders broker metrics and optional scraped signer metrics in Prometheus text format.
    #[must_use]
    pub fn render_prometheus(&self, signer_metrics: Option<&str>) -> String {
        let g = self.lock();
        let mut o = String::with_capacity(4096);

        let m = "keywarden_request_duration_seconds";
        let _ = writeln!(
            o,
            "# HELP {m} Broker request latency.\n# TYPE {m} histogram"
        );
        for ((kind, op), h) in &g.request_durations {
            let (kind, op) = (esc(kind), esc(op));
            for (i, b) in BUCKETS.iter().enumerate() {
                let _ = writeln!(
                    o,
                    "{m}_bucket{{kind=\"{kind}\",op=\"{op}\",le=\"{b}\"}} {}",
                    h.counts[i]
                );
            }
            let _ = writeln!(
                o,
                "{m}_bucket{{kind=\"{kind}\",op=\"{op}\",le=\"+Inf\"}} {}\n\
                 {m}_sum{{kind=\"{kind}\",op=\"{op}\"}} {:.9}\n\
                 {m}_count{{kind=\"{kind}\",op=\"{op}\"}} {}",
                h.total, h.sum, h.total
            );
        }

        let m = "keywarden_approval_tokens_total";
        let _ = writeln!(
            o,
            "# HELP {m} Approval tokens checked by issuer and result.\n# TYPE {m} counter"
        );
        for ((issuer, result), c) in &g.approval_tokens {
            let _ = writeln!(
                o,
                "{m}{{issuer=\"{}\",result=\"{}\"}} {c}",
                esc(issuer),
                esc(result)
            );
        }

        let m = "keywarden_grants_total";
        let _ = writeln!(
            o,
            "# HELP {m} Grant lifecycle actions by kind and action.\n# TYPE {m} counter"
        );
        for ((kind, action), c) in &g.grants_total {
            let _ = writeln!(
                o,
                "{m}{{kind=\"{}\",action=\"{}\"}} {c}",
                esc(kind),
                esc(action)
            );
        }

        let m = "keywarden_grants_active";
        let _ = writeln!(
            o,
            "# HELP {m} Currently active grants by kind.\n# TYPE {m} gauge"
        );
        for (kind, c) in &g.grants_active {
            let _ = writeln!(o, "{m}{{kind=\"{}\"}} {c}", esc(kind));
        }

        let m = "keywarden_revokes_total";
        let _ = writeln!(
            o,
            "# HELP {m} Revoke operations by result.\n# TYPE {m} counter"
        );
        for (result, c) in &g.revokes_total {
            let _ = writeln!(o, "{m}{{result=\"{}\"}} {c}", esc(result));
        }

        let m = "keywarden_revoke_spool_depth";
        let _ = writeln!(
            o,
            "# HELP {m} Pending revocations waiting in the local spool.\n# TYPE {m} gauge\n{m} {}",
            g.revoke_spool_depth
        );

        let m = "keywarden_revoke_spool_quarantined_total";
        let _ = writeln!(
            o,
            "# HELP {m} Unreadable spool files moved aside to a .corrupt name.\n# TYPE {m} counter\n{m} {}",
            g.spool_quarantined
        );

        let m = "keywarden_node_attestation_age_seconds";
        let _ = writeln!(
            o,
            "# HELP {m} Age of the latest node attestation in seconds.\n# TYPE {m} gauge"
        );
        for (node, age) in &g.node_attestation_age_seconds {
            let _ = writeln!(o, "{m}{{node=\"{}\"}} {age:.3}", esc(node));
        }

        let m = "keywarden_tombstone_lag_seconds";
        let _ = writeln!(
            o,
            "# HELP {m} Age of the newest unapplied revocation tombstone per node.\n# TYPE {m} gauge"
        );
        for (node, lag) in &g.tombstone_lag_seconds {
            let _ = writeln!(o, "{m}{{node=\"{}\"}} {lag:.3}", esc(node));
        }

        let m = "keywarden_store_errors_total";
        let _ = writeln!(
            o,
            "# HELP {m} Store errors by operation.\n# TYPE {m} counter"
        );
        for (op, c) in &g.store_errors {
            let _ = writeln!(o, "{m}{{op=\"{}\"}} {c}", esc(op));
        }

        let m = "keywarden_label_sweep_removed_total";
        let _ = writeln!(
            o,
            "# HELP {m} Label removal calls made by the stale label sweep (a call for an absent label is a no-op).\n# TYPE {m} counter\n{m} {}",
            g.label_sweep_removed
        );

        let m = "keywarden_label_sweep_errors_total";
        let _ = writeln!(
            o,
            "# HELP {m} Label sweep failures by stage.\n# TYPE {m} counter"
        );
        for (stage, c) in &g.label_sweep_errors {
            let _ = writeln!(o, "{m}{{stage=\"{}\"}} {c}", esc(stage));
        }

        let m = "keywarden_ssh_labels_total";
        let _ = writeln!(
            o,
            "# HELP {m} Writes of the network labels of SSH grants by result.\n# TYPE {m} counter"
        );
        for result in ["ok", "error", "withdrawn"] {
            let c = g.ssh_labels.get(result).copied().unwrap_or(0);
            let _ = writeln!(o, "{m}{{result=\"{result}\"}} {c}");
        }

        let m = "keywarden_audit_write_failures_total";
        let _ = writeln!(
            o,
            "# HELP {m} Event or audit writes that failed while the grant change still landed.\n# TYPE {m} counter"
        );
        for (op, c) in &g.audit_write_failures {
            let _ = writeln!(o, "{m}{{op=\"{}\"}} {c}", esc(op));
        }

        let m = "keywarden_signer_calls_total";
        let _ = writeln!(
            o,
            "# HELP {m} Calls to keywarden-signer by op and result.\n# TYPE {m} counter"
        );
        for ((op, result), c) in &g.signer_calls {
            let _ = writeln!(
                o,
                "{m}{{op=\"{}\",result=\"{}\"}} {c}",
                esc(op),
                esc(result)
            );
        }

        let m = "keywarden_peer_relay_requests_total";
        let _ = writeln!(
            o,
            "# HELP {m} Remote peer-relay HTTP requests by op and result.\n# TYPE {m} counter"
        );
        for ((op, result), c) in &g.peer_relay_requests {
            let _ = writeln!(
                o,
                "{m}{{op=\"{}\",result=\"{}\"}} {c}",
                esc(op),
                esc(result)
            );
        }

        let m = "keywarden_peer_relay_bind_failures_total";
        let _ = writeln!(
            o,
            "# HELP {m} Failures binding the optional peer-relay HTTP listener.\n# TYPE {m} counter\n{m} {}",
            g.peer_relay_bind_failures
        );

        let m = "keywarden_shadow_mismatch_total";
        let _ = writeln!(
            o,
            "# HELP {m} Phase A shadow compare mismatches by field.\n# TYPE {m} counter"
        );
        for (field, c) in &g.shadow_mismatches {
            let _ = writeln!(o, "{m}{{field=\"{}\"}} {c}", esc(field));
        }

        let m = "keywarden_shadow_dropped_total";
        let _ = writeln!(
            o,
            "# HELP {m} Shadow tee requests dropped at capacity.\n# TYPE {m} counter\n{m} {}",
            g.shadow_dropped
        );

        let m = "keywarden_shadow_nodes_skipped_total";
        let _ = writeln!(
            o,
            "# HELP {m} Granted shadow requests that skipped a node without a node key.\n# TYPE {m} counter"
        );
        for (node, c) in &g.shadow_nodes_skipped {
            let _ = writeln!(o, "{m}{{node=\"{}\"}} {c}", esc(node));
        }
        let m = "keywarden_shadow_compare_timeouts_total";
        let _ = writeln!(
            o,
            "# HELP {m} Shadow compares that hit the compare timeout.\n# TYPE {m} counter\n{m} {}",
            g.shadow_compare_timeouts
        );
        let m = "keywarden_shadow_compare_errors_total";
        let _ = writeln!(
            o,
            "# HELP {m} Shadow compares that returned an error.\n# TYPE {m} counter\n{m} {}",
            g.shadow_compare_errors
        );

        let rss = read_process_rss_bytes();
        let m = "keywarden_process_resident_memory_bytes";
        let _ = writeln!(
            o,
            "# HELP {m} Resident memory size of the broker process in bytes.\n# TYPE {m} gauge\n{m} {rss}"
        );

        if let Some(success) = g.canary_success {
            let m = "keywarden_canary_success";
            let _ = writeln!(
                o,
                "# HELP {m} Outcome of the latest broker self-canary probe over the agent socket (1=ok, 0=fail).\n# TYPE {m} gauge\n{m} {success}"
            );
        }
        if let Some(ts) = g.canary_last_success_timestamp_seconds {
            let m = "keywarden_canary_last_success_timestamp_seconds";
            let _ = writeln!(
                o,
                "# HELP {m} Unix timestamp in seconds of the last successful broker self-canary probe.\n# TYPE {m} gauge\n{m} {ts}"
            );
        }

        drop(g);

        if let Some(raw_signer) = signer_metrics {
            append_signer_metrics(&mut o, raw_signer);
        }

        o
    }
}

/// Appends scraped signer metrics while renaming `keywarden_approval_tokens_total`
/// to `keywarden_signer_approval_tokens_total` so Prometheus never sees duplicate
/// `# HELP` or `# TYPE` blocks for the same metric family.
fn append_signer_metrics(out: &mut String, signer_text: &str) {
    for line in signer_text.lines() {
        if line.contains("keywarden_approval_tokens_total") {
            let rewritten = line.replace(
                "keywarden_approval_tokens_total",
                "keywarden_signer_approval_tokens_total",
            );
            let _ = writeln!(out, "{rewritten}");
        } else {
            let _ = writeln!(out, "{line}");
        }
    }
}

/// Reads resident memory bytes from `/proc/self/statm` on Linux.
#[must_use]
pub fn read_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
            return 0;
        };
        let pages = statm
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let page_size = rustix::param::page_size() as u64;
        pages.saturating_mul(page_size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_metrics_lifecycle() {
        let metrics = BrokerMetrics::new();

        // Before first tick, both gauges are omitted.
        let initial = metrics.render_prometheus(None);
        assert!(!initial.contains("keywarden_canary_success"));
        assert!(!initial.contains("keywarden_canary_last_success_timestamp_seconds"));

        // After success, both gauges are emitted without a node label.
        metrics.record_canary(true, 1_700_000_123);
        let after_ok = metrics.render_prometheus(None);
        assert!(after_ok
            .contains("# TYPE keywarden_canary_success gauge\nkeywarden_canary_success 1\n"));
        assert!(after_ok.contains(
            "# TYPE keywarden_canary_last_success_timestamp_seconds gauge\nkeywarden_canary_last_success_timestamp_seconds 1700000123\n"
        ));
        assert!(!after_ok.contains("keywarden_canary_success{"));
        assert!(!after_ok.contains("keywarden_canary_last_success_timestamp_seconds{"));

        // After subsequent failure, success becomes 0 and previous timestamp is preserved.
        metrics.record_canary(false, 1_700_000_183);
        let after_fail = metrics.render_prometheus(None);
        assert!(after_fail
            .contains("# TYPE keywarden_canary_success gauge\nkeywarden_canary_success 0\n"));
        assert!(after_fail.contains(
            "# TYPE keywarden_canary_last_success_timestamp_seconds gauge\nkeywarden_canary_last_success_timestamp_seconds 1700000123\n"
        ));
        assert!(!after_fail.contains("1700000183"));
    }

    #[test]
    fn canary_initial_failure_omits_last_success_timestamp() {
        let metrics = BrokerMetrics::new();
        metrics.record_canary(false, 1_700_000_000);
        let rendered = metrics.render_prometheus(None);
        assert!(rendered
            .contains("# TYPE keywarden_canary_success gauge\nkeywarden_canary_success 0\n"));
        assert!(!rendered.contains("keywarden_canary_last_success_timestamp_seconds"));
    }
}
