//! Deterministic in-memory [`GwsTokenExchange`] for unit and integration tests.

use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::GwsGateError;
use crate::exchange::{ExchangedToken, GwsTokenExchange};
use crate::secret::AccessToken;

/// Failure injection settings for [`InMemoryGwsTokenExchange`].
#[derive(Debug, Default, Clone)]
pub struct FailureInjection {
    /// When set, `exchange_jwt` returns [`GwsGateError::ExchangeUnavailable`].
    pub unavailable: Option<String>,
    /// When set, `exchange_jwt` returns [`GwsGateError::Exchange`].
    pub exchange_error: Option<String>,
}

/// Captured JWT assertion exchange request recorded by [`InMemoryGwsTokenExchange`].
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedAssertion {
    pub token_uri: String,
    pub assertion: String,
}

impl fmt::Debug for CapturedAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedAssertion")
            .field("token_uri", &self.token_uri)
            .field("assertion", &"[REDACTED]")
            .finish()
    }
}

struct MemoryState {
    next_token: AccessToken,
    expires_in: u64,
    counter: u64,
    failures: FailureInjection,
    captured: Vec<CapturedAssertion>,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            next_token: AccessToken::new("ya29.test-access-token"),
            expires_in: 3600,
            counter: 0,
            failures: FailureInjection::default(),
            captured: Vec::new(),
        }
    }
}

/// Deterministic in-memory implementation of [`GwsTokenExchange`].
///
/// Captures signed JWT assertions for test inspection and supports failure injection.
#[derive(Default)]
pub struct InMemoryGwsTokenExchange {
    state: Mutex<MemoryState>,
}

impl fmt::Debug for InMemoryGwsTokenExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemoryGwsTokenExchange")
            .field("captured_count", &state.captured.len())
            .field("expires_in", &state.expires_in)
            .field("failures", &state.failures)
            .finish()
    }
}

impl InMemoryGwsTokenExchange {
    /// Creates a new in-memory exchange backend with default token `"ya29.test-access-token"` and 3600 s TTL.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new in-memory exchange backend returning the specified token and lifetime.
    #[must_use]
    pub fn with_response(token: impl Into<AccessToken>, expires_in: u64) -> Self {
        Self {
            state: Mutex::new(MemoryState {
                next_token: token.into(),
                expires_in,
                counter: 0,
                failures: FailureInjection::default(),
                captured: Vec::new(),
            }),
        }
    }

    /// Replaces the active failure injection settings.
    pub fn set_failures(&self, failures: FailureInjection) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.failures = failures;
    }

    /// Sets the access token and lifetime returned on subsequent exchanges.
    pub fn set_response(&self, token: impl Into<AccessToken>, expires_in: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.next_token = token.into();
        state.expires_in = expires_in;
    }

    /// Returns a snapshot of all captured `(token_uri, assertion)` exchanges.
    #[must_use]
    pub fn captured_assertions(&self) -> Vec<CapturedAssertion> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.captured.clone()
    }
}

#[async_trait]
impl GwsTokenExchange for InMemoryGwsTokenExchange {
    async fn exchange_jwt(
        &self,
        token_uri: &str,
        assertion: &str,
    ) -> Result<ExchangedToken, GwsGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.unavailable {
            return Err(GwsGateError::ExchangeUnavailable(msg.clone()));
        }
        if let Some(ref msg) = state.failures.exchange_error {
            return Err(GwsGateError::Exchange(msg.clone()));
        }
        state.counter = state.counter.saturating_add(1);
        state.captured.push(CapturedAssertion {
            token_uri: token_uri.to_owned(),
            assertion: assertion.to_owned(),
        });
        Ok(ExchangedToken {
            access_token: state.next_token.clone(),
            expires_in: state.expires_in,
            token_type: Some("Bearer".to_owned()),
        })
    }
}
