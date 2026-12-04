//! Core `SecretsGateService` coordinating validation, rate limiting, and backend calls.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::backend::{SecretRelayResponse, SecretsBackend};
use crate::error::SecretsGateError;
use crate::validation::{validate_request, SecretRelayRequest};

/// Default sliding-window rate limit (30 requests per minute).
pub const DEFAULT_RATE_LIMIT_PER_MIN: usize = 30;
/// Default sliding-window duration (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::seconds(60);

/// Clock callback used for deterministic testing of rate-limit windows.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Configuration for [`SecretsGateService`].
#[derive(Debug, Clone)]
pub struct SecretsGateConfig {
    /// Maximum relay requests allowed within `rate_limit_window` (default `30`).
    pub max_requests_per_minute: usize,
    /// Sliding-window duration for rate limiting (default 60 seconds).
    pub rate_limit_window: Duration,
}

impl Default for SecretsGateConfig {
    fn default() -> Self {
        Self {
            max_requests_per_minute: DEFAULT_RATE_LIMIT_PER_MIN,
            rate_limit_window: DEFAULT_RATE_LIMIT_WINDOW,
        }
    }
}

impl SecretsGateConfig {
    /// Creates a configuration with the given per-minute request cap and a 60-second window.
    #[must_use]
    pub fn with_rate_limit(max_requests_per_minute: usize) -> Self {
        Self {
            max_requests_per_minute,
            rate_limit_window: DEFAULT_RATE_LIMIT_WINDOW,
        }
    }
}

/// Response payload for `healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
}

/// Core secrets gate service enforcing validation and sliding-window rate limits.
pub struct SecretsGateService {
    config: SecretsGateConfig,
    backend: Arc<dyn SecretsBackend>,
    clock: ClockFn,
    window: Mutex<VecDeque<OffsetDateTime>>,
}

impl fmt::Debug for SecretsGateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_in_window = self
            .window
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("SecretsGateService")
            .field("config", &self.config)
            .field("backend", &self.backend)
            .field("active_in_window", &active_in_window)
            .finish()
    }
}

impl SecretsGateService {
    /// Creates a new [`SecretsGateService`] using the system UTC clock.
    pub fn new(
        config: SecretsGateConfig,
        backend: Arc<dyn SecretsBackend>,
    ) -> Result<Self, SecretsGateError> {
        Self::with_clock(config, backend, Arc::new(OffsetDateTime::now_utc))
    }

    /// Creates a new [`SecretsGateService`] with a custom clock for deterministic tests.
    pub fn with_clock(
        config: SecretsGateConfig,
        backend: Arc<dyn SecretsBackend>,
        clock: ClockFn,
    ) -> Result<Self, SecretsGateError> {
        if config.max_requests_per_minute == 0 {
            return Err(SecretsGateError::Config(
                "max_requests_per_minute must be positive".to_owned(),
            ));
        }
        if config.rate_limit_window <= Duration::ZERO {
            return Err(SecretsGateError::Config(
                "rate_limit_window must be positive".to_owned(),
            ));
        }
        let cap = config.max_requests_per_minute;
        Ok(Self {
            config,
            backend,
            clock,
            window: Mutex::new(VecDeque::with_capacity(cap)),
        })
    }

    /// Checks upstream secrets-broker health by calling [`SecretsBackend::healthz`].
    pub async fn healthz(&self) -> Result<HealthzResponse, SecretsGateError> {
        self.backend.healthz().await?;
        Ok(HealthzResponse {
            status: "ok".to_owned(),
        })
    }

    /// Validates a secret relay request, enforces the sliding-window rate limit,
    /// and delegates execution to the configured [`SecretsBackend`].
    pub async fn relay(
        &self,
        req: SecretRelayRequest,
    ) -> Result<SecretRelayResponse, SecretsGateError> {
        let validated = validate_request(req)?;
        self.enforce_rate_limit()?;
        self.backend.execute(&validated).await
    }

    fn enforce_rate_limit(&self) -> Result<(), SecretsGateError> {
        let now = (self.clock)();
        let cutoff = now - self.config.rate_limit_window;
        let mut timestamps = self.window.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&oldest) = timestamps.front() {
            if oldest <= cutoff {
                timestamps.pop_front();
            } else {
                break;
            }
        }
        if timestamps.len() >= self.config.max_requests_per_minute {
            return Err(SecretsGateError::RateLimited(format!(
                "exceeded {} requests per {} seconds",
                self.config.max_requests_per_minute,
                self.config.rate_limit_window.whole_seconds()
            )));
        }
        timestamps.push_back(now);
        Ok(())
    }
}
