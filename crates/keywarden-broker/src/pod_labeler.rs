//! Pluggable Kubernetes pod labeler for per-access-grant network policy labels.
//!
//! Each grant kind and target owns a distinct label key so removing one access
//! label never removes unrelated labels on the same pod.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::BrokerError;

/// Asynchronous hook that applies and removes per-grant labels on caller pods.
#[async_trait]
pub trait PodLabeler: Send + Sync + fmt::Debug {
    /// Applies `label_key = label_value` to the pod identified by `(namespace, pod_uid)`.
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError>;

    /// Removes only `label_key` from the pod identified by `(namespace, pod_uid)`.
    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        label_key: &str,
    ) -> Result<(), BrokerError>;
}

/// No-op [`PodLabeler`] used by default in unit tests or when pod labeling is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPodLabeler;

#[async_trait]
impl PodLabeler for NoopPodLabeler {
    async fn apply_access_label(
        &self,
        _namespace: &str,
        _pod_uid: &str,
        _label_key: &str,
        _label_value: &str,
    ) -> Result<(), BrokerError> {
        Ok(())
    }

    async fn remove_access_label(
        &self,
        _namespace: &str,
        _pod_uid: &str,
        _label_key: &str,
    ) -> Result<(), BrokerError> {
        Ok(())
    }
}

/// Recorded label operation captured by [`RecordingPodLabeler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOp {
    Apply {
        namespace: String,
        pod_uid: String,
        label_key: String,
        label_value: String,
    },
    Remove {
        namespace: String,
        pod_uid: String,
        label_key: String,
    },
}

#[derive(Debug, Default)]
struct RecordingInner {
    /// Active labels keyed by `(namespace, pod_uid)` -> `(label_key -> label_value)`.
    labels: BTreeMap<(String, String), BTreeMap<String, String>>,
    ops: Vec<LabelOp>,
}

/// Deterministic in-memory [`PodLabeler`] for tests verifying exact label keys
/// and per-label coexistence.
#[derive(Debug, Default)]
pub struct RecordingPodLabeler {
    inner: Mutex<RecordingInner>,
}

impl RecordingPodLabeler {
    /// Creates an empty recording pod labeler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populates a label on a pod so tests can verify that unrelated labels
    /// remain intact when an access label is applied or removed.
    pub fn seed_label(&self, namespace: &str, pod_uid: &str, label_key: &str, label_value: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .entry((namespace.to_owned(), pod_uid.to_owned()))
            .or_default()
            .insert(label_key.to_owned(), label_value.to_owned());
    }

    /// Returns the current map of active labels on `(namespace, pod_uid)`.
    #[must_use]
    pub fn labels_for_pod(&self, namespace: &str, pod_uid: &str) -> BTreeMap<String, String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .get(&(namespace.to_owned(), pod_uid.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    /// Returns all recorded [`LabelOp`] calls in chronological order.
    #[must_use]
    pub fn ops(&self) -> Vec<LabelOp> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.ops.clone()
    }
}

#[async_trait]
impl PodLabeler for RecordingPodLabeler {
    async fn apply_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        label_key: &str,
        label_value: &str,
    ) -> Result<(), BrokerError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .labels
            .entry((namespace.to_owned(), pod_uid.to_owned()))
            .or_default()
            .insert(label_key.to_owned(), label_value.to_owned());
        guard.ops.push(LabelOp::Apply {
            namespace: namespace.to_owned(),
            pod_uid: pod_uid.to_owned(),
            label_key: label_key.to_owned(),
            label_value: label_value.to_owned(),
        });
        Ok(())
    }

    async fn remove_access_label(
        &self,
        namespace: &str,
        pod_uid: &str,
        label_key: &str,
    ) -> Result<(), BrokerError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pod_labels) = guard
            .labels
            .get_mut(&(namespace.to_owned(), pod_uid.to_owned()))
        {
            pod_labels.remove(label_key);
        }
        guard.ops.push(LabelOp::Remove {
            namespace: namespace.to_owned(),
            pod_uid: pod_uid.to_owned(),
            label_key: label_key.to_owned(),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recording_labeler_preserves_unrelated_labels_on_remove() {
        let labeler = RecordingPodLabeler::new();
        labeler.seed_label("agents", "pod-1", "app", "worker");
        labeler
            .apply_access_label(
                "agents",
                "pod-1",
                "keywarden.io/access-metrics-app",
                "granted",
            )
            .await
            .expect("apply app label");
        labeler
            .apply_access_label(
                "agents",
                "pod-1",
                "keywarden.io/access-metrics-db",
                "granted",
            )
            .await
            .expect("apply db label");

        labeler
            .remove_access_label("agents", "pod-1", "keywarden.io/access-metrics-app")
            .await
            .expect("remove app label");

        let remaining = labeler.labels_for_pod("agents", "pod-1");
        assert_eq!(remaining.get("app").map(String::as_str), Some("worker"));
        assert_eq!(
            remaining
                .get("keywarden.io/access-metrics-db")
                .map(String::as_str),
            Some("granted")
        );
        assert!(!remaining.contains_key("keywarden.io/access-metrics-app"));
        assert_eq!(labeler.ops().len(), 3);
    }
}
