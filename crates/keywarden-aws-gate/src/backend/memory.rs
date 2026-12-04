//! Deterministic in-memory [`AwsCredentialsBackend`] for unit and integration tests.

use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};

use crate::backend::AwsCredentialsBackend;
use crate::config::AwsProfileConfig;
use crate::error::AwsGateError;
use crate::secret::{AwsCredentials, AwsSecretValue};

/// Failure injection settings for [`InMemoryAwsBackend`].
#[derive(Debug, Default, Clone)]
pub struct FailureInjection {
    /// When set, `healthz` returns [`AwsGateError::BackendUnavailable`].
    pub healthz_unavailable: Option<String>,
    /// When set, `get_role_credentials` returns [`AwsGateError::BackendUnavailable`].
    pub unavailable: Option<String>,
    /// When set, `get_role_credentials` returns [`AwsGateError::Backend`].
    pub backend_error: Option<String>,
}

/// Recorded credential request captured by [`InMemoryAwsBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    pub profile_name: String,
    pub account_id: String,
    pub role_name: String,
    pub region: String,
}

struct MemoryState {
    access_key_id: String,
    secret_access_key: AwsSecretValue,
    session_token: AwsSecretValue,
    ttl: Duration,
    fixed_expires_at: Option<OffsetDateTime>,
    failures: FailureInjection,
    calls: Vec<RecordedCall>,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            access_key_id: "ASIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: AwsSecretValue::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            session_token: AwsSecretValue::new("IQoJb3JpZ2luX2VjEEXAMPLE_SESSION_TOKEN"),
            ttl: Duration::minutes(60),
            fixed_expires_at: None,
            failures: FailureInjection::default(),
            calls: Vec::new(),
        }
    }
}

/// Deterministic in-memory implementation of [`AwsCredentialsBackend`].
///
/// Records every credential request and supports failure injection.
#[derive(Default)]
pub struct InMemoryAwsBackend {
    state: Mutex<MemoryState>,
}

impl fmt::Debug for InMemoryAwsBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemoryAwsBackend")
            .field("access_key_id", &state.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("call_count", &state.calls.len())
            .field("failures", &state.failures)
            .finish()
    }
}

impl InMemoryAwsBackend {
    /// Creates a new in-memory backend with deterministic placeholder credentials.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new in-memory backend returning the specified credentials.
    #[must_use]
    pub fn with_credentials(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<AwsSecretValue>,
        session_token: impl Into<AwsSecretValue>,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            state: Mutex::new(MemoryState {
                access_key_id: access_key_id.into(),
                secret_access_key: secret_access_key.into(),
                session_token: session_token.into(),
                ttl: Duration::minutes(60),
                fixed_expires_at: Some(expires_at),
                failures: FailureInjection::default(),
                calls: Vec::new(),
            }),
        }
    }

    /// Replaces the active failure injection settings.
    pub fn set_failures(&self, failures: FailureInjection) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.failures = failures;
    }

    /// Returns a snapshot of all recorded `get_role_credentials` calls.
    #[must_use]
    pub fn recorded_calls(&self) -> Vec<RecordedCall> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.calls.clone()
    }
}

#[async_trait]
impl AwsCredentialsBackend for InMemoryAwsBackend {
    async fn healthz(&self) -> Result<(), AwsGateError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.healthz_unavailable {
            return Err(AwsGateError::BackendUnavailable(msg.clone()));
        }
        Ok(())
    }

    async fn get_role_credentials(
        &self,
        profile: &AwsProfileConfig,
    ) -> Result<AwsCredentials, AwsGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.unavailable {
            return Err(AwsGateError::BackendUnavailable(msg.clone()));
        }
        if let Some(ref msg) = state.failures.backend_error {
            return Err(AwsGateError::Backend(msg.clone()));
        }
        state.calls.push(RecordedCall {
            profile_name: profile.name.clone(),
            account_id: profile.account_id.clone(),
            role_name: profile.role_name.clone(),
            region: profile.region.clone(),
        });
        let expires_at = state
            .fixed_expires_at
            .unwrap_or_else(|| OffsetDateTime::now_utc() + state.ttl);
        Ok(AwsCredentials {
            access_key_id: state.access_key_id.clone(),
            secret_access_key: state.secret_access_key.clone(),
            session_token: state.session_token.clone(),
            expires_at,
            region: profile.region.clone(),
        })
    }
}
