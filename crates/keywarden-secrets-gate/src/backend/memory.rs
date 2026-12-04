//! Deterministic in-memory [`SecretsBackend`] for unit and integration tests.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::backend::{SecretRelayResponse, SecretsBackend};
use crate::error::SecretsGateError;
use crate::token::SecretValue;
use crate::validation::{SecretAction, ValidatedSecretRequest};

/// Failure injection flags for [`InMemorySecretsBackend`].
#[derive(Debug, Default, Clone)]
pub struct FailureInjection {
    /// When set, `healthz` returns [`SecretsGateError::BackendUnavailable`].
    pub healthz: Option<String>,
    /// When set, `execute` returns [`SecretsGateError::BackendUnavailable`].
    pub execute: Option<String>,
}

/// Metadata record of a call executed against [`InMemorySecretsBackend`].
///
/// Pod tokens and secret values are intentionally excluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedCall {
    pub action: SecretAction,
    pub project: String,
    pub keys: Vec<String>,
}

#[derive(Default)]
struct MemoryState {
    store: BTreeMap<String, BTreeMap<String, SecretValue>>,
    failures: FailureInjection,
    calls: Vec<ExecutedCall>,
}

/// Deterministic in-memory implementation of [`SecretsBackend`].
///
/// Stored secret values are zeroised on drop and never appear in `Debug` output.
#[derive(Default)]
pub struct InMemorySecretsBackend {
    state: Mutex<MemoryState>,
}

impl fmt::Debug for InMemorySecretsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemorySecretsBackend")
            .field("project_count", &state.store.len())
            .field("call_count", &state.calls.len())
            .field("failures", &state.failures)
            .finish()
    }
}

impl InMemorySecretsBackend {
    /// Creates an empty in-memory secrets backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-seeds a secret value for `(project, key)`.
    pub fn seed_secret(
        &self,
        project: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<SecretValue>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .store
            .entry(project.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    /// Reads a stored secret value for test assertions.
    #[must_use]
    pub fn get_secret(&self, project: &str, key: &str) -> Option<SecretValue> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .store
            .get(project)
            .and_then(|proj| proj.get(key))
            .cloned()
    }

    /// Replaces the active failure injection settings.
    pub fn set_failures(&self, failures: FailureInjection) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.failures = failures;
    }

    /// Returns a snapshot of executed call metadata.
    #[must_use]
    pub fn executed_calls(&self) -> Vec<ExecutedCall> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.calls.clone()
    }
}

#[async_trait]
impl SecretsBackend for InMemorySecretsBackend {
    async fn healthz(&self) -> Result<(), SecretsGateError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.healthz {
            return Err(SecretsGateError::BackendUnavailable(msg.clone()));
        }
        Ok(())
    }

    async fn execute(
        &self,
        req: &ValidatedSecretRequest,
    ) -> Result<SecretRelayResponse, SecretsGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.execute {
            return Err(SecretsGateError::BackendUnavailable(msg.clone()));
        }

        state.calls.push(ExecutedCall {
            action: req.action(),
            project: req.project().to_owned(),
            keys: req.keys().to_vec(),
        });

        match req.action() {
            SecretAction::Read => {
                let project_map = state.store.get(req.project()).ok_or_else(|| {
                    SecretsGateError::Backend(format!("project '{}' not found", req.project()))
                })?;
                let mut secrets = BTreeMap::new();
                for key in req.keys() {
                    let value = project_map.get(key).ok_or_else(|| {
                        SecretsGateError::Backend(format!(
                            "secret key '{key}' not found in project '{}'",
                            req.project()
                        ))
                    })?;
                    secrets.insert(key.clone(), value.clone());
                }
                Ok(SecretRelayResponse {
                    action: SecretAction::Read,
                    project: req.project().to_owned(),
                    secrets,
                    written: Vec::new(),
                })
            }
            SecretAction::Write => {
                let project_map = state.store.entry(req.project().to_owned()).or_default();
                let mut written = Vec::with_capacity(req.keys().len());
                for key in req.keys() {
                    if let Some(val) = req.values().get(key) {
                        project_map.insert(key.clone(), val.clone());
                        written.push(key.clone());
                    }
                }
                Ok(SecretRelayResponse {
                    action: SecretAction::Write,
                    project: req.project().to_owned(),
                    secrets: BTreeMap::new(),
                    written,
                })
            }
        }
    }
}
