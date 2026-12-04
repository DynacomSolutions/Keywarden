//! Core `AwsGateService` coordinating profile allowlisting, rate limiting, and backend calls.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::backend::AwsCredentialsBackend;
use crate::config::{validate_account_id, validate_region, validate_role_name, AwsProfileConfig};
use crate::error::AwsGateError;
use crate::secret::AwsCredentials;

/// Default sliding-window rate limit (30 requests per minute).
pub const DEFAULT_RATE_LIMIT_PER_MIN: usize = 30;
/// Default sliding-window duration (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::seconds(60);

/// Clock callback used for deterministic testing of rate-limit windows.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Configuration for [`AwsGateService`].
#[derive(Debug, Clone)]
pub struct AwsGateConfig {
    /// Allowlisted read-only AWS SSO profiles.
    pub profiles: Vec<AwsProfileConfig>,
    /// Maximum credential requests allowed within `rate_limit_window` (default `30`).
    pub max_requests_per_minute: usize,
    /// Sliding-window duration for rate limiting (default 60 seconds).
    pub rate_limit_window: Duration,
}

impl AwsGateConfig {
    /// Creates a configuration with the given allowlisted profiles and default rate limits.
    #[must_use]
    pub fn new(profiles: Vec<AwsProfileConfig>) -> Self {
        Self {
            profiles,
            max_requests_per_minute: DEFAULT_RATE_LIMIT_PER_MIN,
            rate_limit_window: DEFAULT_RATE_LIMIT_WINDOW,
        }
    }

    /// Overrides the per-minute request cap while keeping the 60-second window.
    #[must_use]
    pub fn with_rate_limit(mut self, max_requests_per_minute: usize) -> Self {
        self.max_requests_per_minute = max_requests_per_minute;
        self.rate_limit_window = DEFAULT_RATE_LIMIT_WINDOW;
        self
    }
}

/// Request payload for `get_credentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetCredentialsRequest {
    /// Target 12-digit AWS account ID.
    pub account_id: String,
    /// Target AWS SSO role or permission-set name.
    pub role_name: String,
    /// Optional target AWS region (must match the allowlisted profile region when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// Response payload for `healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
}

/// Core AWS SSO gate service enforcing fail-closed read-only profile allowlisting
/// and sliding-window rate limits.
pub struct AwsGateService {
    profiles: BTreeMap<(String, String), AwsProfileConfig>,
    max_requests_per_minute: usize,
    rate_limit_window: Duration,
    backend: Arc<dyn AwsCredentialsBackend>,
    clock: ClockFn,
    window: Mutex<VecDeque<OffsetDateTime>>,
}

impl fmt::Debug for AwsGateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_in_window = self
            .window
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        f.debug_struct("AwsGateService")
            .field("profile_count", &self.profiles.len())
            .field("max_requests_per_minute", &self.max_requests_per_minute)
            .field("rate_limit_window", &self.rate_limit_window)
            .field("backend", &self.backend)
            .field("active_in_window", &active_in_window)
            .finish()
    }
}

impl AwsGateService {
    /// Creates a new [`AwsGateService`] using the system UTC clock.
    pub fn new(
        config: AwsGateConfig,
        backend: Arc<dyn AwsCredentialsBackend>,
    ) -> Result<Self, AwsGateError> {
        Self::with_clock(config, backend, Arc::new(OffsetDateTime::now_utc))
    }

    /// Creates a new [`AwsGateService`] with a custom clock for deterministic tests.
    pub fn with_clock(
        config: AwsGateConfig,
        backend: Arc<dyn AwsCredentialsBackend>,
        clock: ClockFn,
    ) -> Result<Self, AwsGateError> {
        if config.max_requests_per_minute == 0 {
            return Err(AwsGateError::Config(
                "max_requests_per_minute must be positive".to_owned(),
            ));
        }
        if config.rate_limit_window <= Duration::ZERO {
            return Err(AwsGateError::Config(
                "rate_limit_window must be positive".to_owned(),
            ));
        }

        let mut seen_names = BTreeSet::new();
        let mut profiles = BTreeMap::new();
        for profile in config.profiles {
            profile.validate()?;
            if !seen_names.insert(profile.name.clone()) {
                return Err(AwsGateError::Config(format!(
                    "duplicate profile name '{}'",
                    profile.name
                )));
            }
            let key = (profile.account_id.clone(), profile.role_name.clone());
            if profiles.insert(key, profile).is_some() {
                return Err(AwsGateError::Config(
                    "duplicate (account_id, role_name) pair in allowlist".to_owned(),
                ));
            }
        }

        let cap = config.max_requests_per_minute;
        Ok(Self {
            profiles,
            max_requests_per_minute: config.max_requests_per_minute,
            rate_limit_window: config.rate_limit_window,
            backend,
            clock,
            window: Mutex::new(VecDeque::with_capacity(cap)),
        })
    }

    /// Checks upstream AWS SSO backend readiness by calling [`AwsCredentialsBackend::healthz`].
    pub async fn healthz(&self) -> Result<HealthzResponse, AwsGateError> {
        self.backend.healthz().await?;
        Ok(HealthzResponse {
            status: "ok".to_owned(),
        })
    }

    /// Validates `(account_id, role_name)` against the allowlisted read-only profiles,
    /// enforces the sliding-window rate limit, and fetches temporary AWS credentials.
    pub async fn get_credentials(
        &self,
        req: GetCredentialsRequest,
    ) -> Result<AwsCredentials, AwsGateError> {
        validate_account_id(&req.account_id)?;
        validate_role_name(&req.role_name)?;
        if let Some(ref region) = req.region {
            validate_region(region)?;
        }

        let profile = self
            .profiles
            .get(&(req.account_id.clone(), req.role_name.clone()))
            .ok_or_else(|| {
                AwsGateError::UnknownProfile(format!(
                    "account '{}' role '{}' is not allowlisted",
                    req.account_id, req.role_name
                ))
            })?;

        if let Some(ref region) = req.region {
            if region != &profile.region {
                return Err(AwsGateError::InvalidRequest(format!(
                    "requested region '{region}' does not match allowlisted profile region '{}'",
                    profile.region
                )));
            }
        }

        self.enforce_rate_limit()?;
        self.backend.get_role_credentials(profile).await
    }

    fn enforce_rate_limit(&self) -> Result<(), AwsGateError> {
        let now = (self.clock)();
        let cutoff = now - self.rate_limit_window;
        let mut timestamps = self.window.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&oldest) = timestamps.front() {
            if oldest <= cutoff {
                timestamps.pop_front();
            } else {
                break;
            }
        }
        if timestamps.len() >= self.max_requests_per_minute {
            return Err(AwsGateError::RateLimited(format!(
                "exceeded {} requests per {} seconds",
                self.max_requests_per_minute,
                self.rate_limit_window.whole_seconds()
            )));
        }
        timestamps.push_back(now);
        Ok(())
    }
}
