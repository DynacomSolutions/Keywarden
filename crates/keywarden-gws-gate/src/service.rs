//! Core `GwsGateService` coordinating account validation, rate limiting, JWT signing, and token exchange.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::config::{validate_account_name, GwsAccessLevel, GwsAccountConfig};
use crate::error::GwsGateError;
use crate::exchange::GwsTokenExchange;
use crate::jwt::{JwtClaims, RsaSigner, DEFAULT_JWT_TTL_SECS};
use crate::rfc3339_utc;
use crate::secret::AccessToken;

/// Default sliding-window rate limit (30 requests per minute).
pub const DEFAULT_RATE_LIMIT_PER_MIN: usize = 30;
/// Default sliding-window duration (60 seconds).
pub const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::seconds(60);

/// Clock callback used for deterministic testing of JWT timestamps, expiry, and rate-limit windows.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Configuration for [`GwsGateService`].
#[derive(Debug, Clone)]
pub struct GwsGateConfig {
    /// Configured delegated Google Workspace accounts.
    pub accounts: Vec<GwsAccountConfig>,
    /// Maximum token mint requests allowed within `rate_limit_window` (default `30`).
    pub max_requests_per_minute: usize,
    /// Sliding-window duration for rate limiting (default 60 seconds).
    pub rate_limit_window: Duration,
}

impl GwsGateConfig {
    /// Creates a configuration with the given accounts and default 30 requests/minute rate limit.
    #[must_use]
    pub fn new(accounts: Vec<GwsAccountConfig>) -> Self {
        Self {
            accounts,
            max_requests_per_minute: DEFAULT_RATE_LIMIT_PER_MIN,
            rate_limit_window: DEFAULT_RATE_LIMIT_WINDOW,
        }
    }

    /// Overrides the maximum requests per minute.
    #[must_use]
    pub fn with_rate_limit(mut self, max_requests_per_minute: usize) -> Self {
        self.max_requests_per_minute = max_requests_per_minute;
        self
    }
}

/// Request payload for `mint_token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintTokenRequest {
    /// Logical account name configured in the gate.
    pub account: String,
    /// Requested access level (`"readonly"` or `"readwrite"`).
    pub access: GwsAccessLevel,
}

/// Response payload for `healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
}

/// Response payload for `mint_token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GwsTokenResponse {
    /// Short-lived OAuth2 access token (redacted in `Debug`, zeroised on drop).
    pub access_token: AccessToken,
    /// UTC expiry timestamp of the minted access token.
    #[serde(with = "rfc3339_utc")]
    pub expires_at: OffsetDateTime,
    /// OAuth2 scopes granted for this token.
    pub scopes: Vec<String>,
}

struct ConfiguredAccount {
    email: String,
    client_email: String,
    token_uri: String,
    readonly_scopes: Vec<String>,
    readwrite_scopes: Vec<String>,
    signer: RsaSigner,
}

impl ConfiguredAccount {
    fn scopes_for(&self, access: GwsAccessLevel) -> &[String] {
        match access {
            GwsAccessLevel::ReadOnly => &self.readonly_scopes,
            GwsAccessLevel::ReadWrite => &self.readwrite_scopes,
        }
    }
}

/// Core Google Workspace token-minting gate service.
///
/// Holds parsed RSA private keys in memory, enforces account allowlists, scope checks,
/// and a sliding-window rate limit, signs RS256 JWT bearer assertions, and exchanges them
/// via [`GwsTokenExchange`].
pub struct GwsGateService {
    accounts: BTreeMap<String, ConfiguredAccount>,
    max_requests_per_minute: usize,
    rate_limit_window: Duration,
    exchange: Arc<dyn GwsTokenExchange>,
    clock: ClockFn,
    window: Mutex<VecDeque<OffsetDateTime>>,
}

impl fmt::Debug for GwsGateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_in_window = self
            .window
            .lock()
            .map(|guard| guard.len())
            .unwrap_or_default();
        let account_names: Vec<&str> = self.accounts.keys().map(String::as_str).collect();
        f.debug_struct("GwsGateService")
            .field("accounts", &account_names)
            .field("max_requests_per_minute", &self.max_requests_per_minute)
            .field("rate_limit_window", &self.rate_limit_window)
            .field("exchange", &self.exchange)
            .field("active_in_window", &active_in_window)
            .finish()
    }
}

impl GwsGateService {
    /// Creates a new [`GwsGateService`] using the system UTC clock.
    pub fn new(
        config: GwsGateConfig,
        exchange: Arc<dyn GwsTokenExchange>,
    ) -> Result<Self, GwsGateError> {
        Self::with_clock(config, exchange, Arc::new(OffsetDateTime::now_utc))
    }

    /// Creates a new [`GwsGateService`] with a custom clock for deterministic tests.
    pub fn with_clock(
        config: GwsGateConfig,
        exchange: Arc<dyn GwsTokenExchange>,
        clock: ClockFn,
    ) -> Result<Self, GwsGateError> {
        if config.max_requests_per_minute == 0 {
            return Err(GwsGateError::Config(
                "max_requests_per_minute must be positive".to_owned(),
            ));
        }
        if config.rate_limit_window <= Duration::ZERO {
            return Err(GwsGateError::Config(
                "rate_limit_window must be positive".to_owned(),
            ));
        }

        let mut accounts = BTreeMap::new();
        for acct in config.accounts {
            acct.validate()?;
            if accounts.contains_key(&acct.name) {
                return Err(GwsGateError::Config(format!(
                    "duplicate account name '{}'",
                    acct.name
                )));
            }
            let signer = RsaSigner::from_pkcs8_pem(&acct.private_key_pem)?;
            accounts.insert(
                acct.name,
                ConfiguredAccount {
                    email: acct.email,
                    client_email: acct.client_email,
                    token_uri: acct.token_uri,
                    readonly_scopes: acct.readonly_scopes,
                    readwrite_scopes: acct.readwrite_scopes,
                    signer,
                },
            );
        }

        let cap = config.max_requests_per_minute;
        Ok(Self {
            accounts,
            max_requests_per_minute: config.max_requests_per_minute,
            rate_limit_window: config.rate_limit_window,
            exchange,
            clock,
            window: Mutex::new(VecDeque::with_capacity(cap)),
        })
    }

    /// Reports service liveness.
    #[must_use]
    pub fn healthz(&self) -> HealthzResponse {
        HealthzResponse {
            status: "ok".to_owned(),
        }
    }

    /// Validates the account and access level, enforces the sliding-window rate limit,
    /// signs an RS256 JWT bearer assertion, and exchanges it for a short-lived access token.
    pub async fn mint_token(
        &self,
        req: MintTokenRequest,
    ) -> Result<GwsTokenResponse, GwsGateError> {
        validate_account_name(&req.account)?;
        let acct = self.accounts.get(&req.account).ok_or_else(|| {
            GwsGateError::UnknownAccount(format!("account '{}' is not configured", req.account))
        })?;

        let scopes = acct.scopes_for(req.access);
        if scopes.is_empty() {
            return Err(GwsGateError::ScopeDenied(format!(
                "account '{}' has no configured scopes for '{}'",
                req.account,
                req.access.as_str()
            )));
        }

        self.enforce_rate_limit()?;

        let now = (self.clock)();
        let iat = now.unix_timestamp();
        let exp = iat.saturating_add(DEFAULT_JWT_TTL_SECS);
        let claims = JwtClaims {
            iss: acct.client_email.clone(),
            sub: acct.email.clone(),
            scope: scopes.join(" "),
            aud: acct.token_uri.clone(),
            iat,
            exp,
        };

        let assertion = acct.signer.sign_assertion(&claims)?;
        let exchanged = self
            .exchange
            .exchange_jwt(&acct.token_uri, assertion.as_str())
            .await?;

        let ttl_secs = i64::try_from(exchanged.expires_in).unwrap_or(DEFAULT_JWT_TTL_SECS);
        let expires_at = (self.clock)() + Duration::seconds(ttl_secs);

        Ok(GwsTokenResponse {
            access_token: exchanged.access_token,
            expires_at,
            scopes: scopes.to_vec(),
        })
    }

    fn enforce_rate_limit(&self) -> Result<(), GwsGateError> {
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
            return Err(GwsGateError::RateLimited(format!(
                "exceeded {} requests per {} seconds",
                self.max_requests_per_minute,
                self.rate_limit_window.whole_seconds()
            )));
        }
        timestamps.push_back(now);
        Ok(())
    }
}
