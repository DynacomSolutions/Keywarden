//! Prometheus text exposition metrics for the Keywarden signer role.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;

const BUCKETS: [f64; 12] = [
    0.00025, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

#[derive(Debug, Default)]
struct Hist {
    counts: [u64; 12],
    total: u64,
    sum: f64,
}

#[derive(Debug, Default)]
struct Inner {
    durations: BTreeMap<String, Hist>,
    requests: BTreeMap<(String, String), u64>,
    tokens: BTreeMap<(String, String), u64>,
    refused: BTreeMap<String, u64>,
    certs_signed: u64,
}

/// Thread-safe Prometheus metrics registry for the signer.
#[derive(Debug, Default)]
pub struct SignerMetrics {
    inner: Mutex<Inner>,
}

impl SignerMetrics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_request(&self, op: &str, ok: bool, secs: f64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let h = g.durations.entry(op.to_owned()).or_default();
        h.total += 1;
        h.sum += secs;
        for (i, b) in BUCKETS.iter().enumerate() {
            if secs <= *b {
                h.counts[i] += 1;
            }
        }
        let res = if ok { "ok" } else { "error" };
        *g.requests.entry((op.to_owned(), res.into())).or_insert(0) += 1;
    }

    pub fn record_token(&self, issuer: &str, valid: bool) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let res = if valid { "valid" } else { "invalid" };
        *g.tokens.entry((issuer.to_owned(), res.into())).or_insert(0) += 1;
    }

    pub fn record_refused(&self, reason: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *g.refused.entry(reason.to_owned()).or_insert(0) += 1;
    }

    pub fn record_cert_signed(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .certs_signed += 1;
    }

    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut o = String::with_capacity(2048);
        let m = "keywarden_signer_request_duration_seconds";
        let _ = writeln!(o, "# HELP {m} Signer RPC latency.\n# TYPE {m} histogram");
        for (op, h) in &g.durations {
            let op = esc(op);
            for (i, b) in BUCKETS.iter().enumerate() {
                let _ = writeln!(o, "{m}_bucket{{op=\"{op}\",le=\"{b}\"}} {}", h.counts[i]);
            }
            let _ = writeln!(o, "{m}_bucket{{op=\"{op}\",le=\"+Inf\"}} {}", h.total);
            let _ = writeln!(o, "{m}_sum{{op=\"{op}\"}} {:.9}", h.sum);
            let _ = writeln!(o, "{m}_count{{op=\"{op}\"}} {}", h.total);
        }
        let m = "keywarden_signer_requests_total";
        let _ = writeln!(o, "# HELP {m} Signer RPC requests.\n# TYPE {m} counter");
        for ((op, r), c) in &g.requests {
            let _ = writeln!(o, "{m}{{op=\"{}\",result=\"{}\"}} {c}", esc(op), esc(r));
        }
        let m = "keywarden_approval_tokens_total";
        let _ = writeln!(o, "# HELP {m} Approval tokens checked.\n# TYPE {m} counter");
        for ((i, r), c) in &g.tokens {
            let _ = writeln!(o, "{m}{{issuer=\"{}\",result=\"{}\"}} {c}", esc(i), esc(r));
        }
        let m = "keywarden_signer_refused_total";
        let _ = writeln!(o, "# HELP {m} Refused signer requests.\n# TYPE {m} counter");
        for (r, c) in &g.refused {
            let _ = writeln!(o, "{m}{{reason=\"{}\"}} {c}", esc(r));
        }
        let m = "keywarden_signer_certs_signed_total";
        let _ = writeln!(o, "# HELP {m} Signed certificates.\n# TYPE {m} counter");
        let _ = writeln!(o, "{m} {}", g.certs_signed);
        o
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
