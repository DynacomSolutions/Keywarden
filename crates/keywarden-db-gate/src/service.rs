//! Core `DbGateService` coordinating validation, HMAC derivation, and backend calls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;

use crate::backend::{DbBackend, DbQueryResult};
use crate::error::DbGateError;
use crate::rfc3339_utc;
use crate::role::{
    group_name, parse_role_name, role_name, validate_pod_hash, validate_tenant, GateKey,
};
use crate::sql_guard::validate_read_only_sql;

/// Minimum allowed TTL for `mint` requests (1 second).
pub const MIN_MINT_TTL: Duration = Duration::seconds(1);
/// Default maximum rows returned per query.
pub const DEFAULT_MAX_ROWS: usize = 1000;
/// Default maximum serialised row bytes returned per query (1 MiB).
pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;
/// Default grace window after expiry before `sweep` drops an expired role (5 minutes).
pub const DEFAULT_SWEEP_GRACE: Duration = Duration::minutes(5);

/// Clock callback used for deterministic testing of TTL, expiry, and sweep windows.
pub type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Configuration for [`DbGateService`].
#[derive(Debug, Clone)]
pub struct DbGateConfig {
    /// Strict allowlist of permitted tenant database names.
    pub allowed_tenants: BTreeSet<String>,
    /// Maximum rows returned by a single `query` call (default `1000`).
    pub max_rows: usize,
    /// Maximum serialised row bytes returned by a single `query` call (default `1 MiB`).
    pub max_bytes: usize,
    /// Grace duration after `VALID UNTIL` before `sweep` drops a role (default 5 minutes).
    pub sweep_grace: Duration,
    /// Optional maximum TTL for `mint` requests (`None` means unbounded).
    pub max_mint_ttl: Option<Duration>,
}

impl DbGateConfig {
    /// Creates a configuration with the given allowed tenant set and default limits.
    #[must_use]
    pub fn new(allowed_tenants: BTreeSet<String>) -> Self {
        Self {
            allowed_tenants,
            max_rows: DEFAULT_MAX_ROWS,
            max_bytes: DEFAULT_MAX_BYTES,
            sweep_grace: DEFAULT_SWEEP_GRACE,
            max_mint_ttl: None,
        }
    }

    /// Sets an optional maximum TTL in seconds for `mint` requests.
    #[must_use]
    pub fn with_max_mint_ttl_seconds(mut self, seconds: i64) -> Self {
        self.max_mint_ttl = Some(Duration::seconds(seconds));
        self
    }
}

/// Response payload for `healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
}

/// Response payload for `mint`.
///
/// The derived role password is never included in this response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintResponse {
    pub role: String,
    pub group: String,
    #[serde(with = "rfc3339_utc")]
    pub not_after: OffsetDateTime,
}

/// Response payload for `drop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropResponse {
    pub dropped: Vec<String>,
}

/// Response payload for `sweep`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepResponse {
    pub dropped: Vec<String>,
}

/// Point-in-time snapshot of `keywarden-db-gate` sweep metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DbGateMetricsSnapshot {
    /// Total number of sweep executions attempted.
    pub sweep_runs_total: u64,
    /// Total number of expired or inactive `agro_*` roles dropped by sweep.
    pub sweep_roles_dropped_total: u64,
    /// Total number of failed sweep executions.
    pub sweep_errors_total: u64,
}

#[derive(Debug, Default)]
struct DbGateMetrics {
    sweep_runs_total: AtomicU64,
    sweep_roles_dropped_total: AtomicU64,
    sweep_errors_total: AtomicU64,
}

impl DbGateMetrics {
    fn snapshot(&self) -> DbGateMetricsSnapshot {
        DbGateMetricsSnapshot {
            sweep_runs_total: self.sweep_runs_total.load(Ordering::Relaxed),
            sweep_roles_dropped_total: self.sweep_roles_dropped_total.load(Ordering::Relaxed),
            sweep_errors_total: self.sweep_errors_total.load(Ordering::Relaxed),
        }
    }
}

/// Core database gate service.
pub struct DbGateService {
    config: DbGateConfig,
    gate_key: GateKey,
    backend: Arc<dyn DbBackend>,
    clock: ClockFn,
    metrics: DbGateMetrics,
    recent_mints: Mutex<BTreeMap<String, OffsetDateTime>>,
}

impl fmt::Debug for DbGateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbGateService")
            .field("config", &self.config)
            .field("gate_key", &self.gate_key)
            .field("backend", &self.backend)
            .finish()
    }
}

impl DbGateService {
    /// Creates a new [`DbGateService`] using the system UTC clock.
    pub fn new(
        config: DbGateConfig,
        gate_key: GateKey,
        backend: Arc<dyn DbBackend>,
    ) -> Result<Self, DbGateError> {
        Self::with_clock(config, gate_key, backend, Arc::new(OffsetDateTime::now_utc))
    }

    /// Creates a new [`DbGateService`] with a custom clock for deterministic tests.
    pub fn with_clock(
        config: DbGateConfig,
        gate_key: GateKey,
        backend: Arc<dyn DbBackend>,
        clock: ClockFn,
    ) -> Result<Self, DbGateError> {
        for tenant in &config.allowed_tenants {
            validate_tenant(tenant).map_err(|_| {
                DbGateError::Config(format!("invalid tenant '{tenant}' in allowed_tenants"))
            })?;
        }
        if config.max_rows == 0 {
            return Err(DbGateError::Config("max_rows must be positive".to_owned()));
        }
        if config.max_bytes == 0 {
            return Err(DbGateError::Config("max_bytes must be positive".to_owned()));
        }
        if config.sweep_grace.is_negative() {
            return Err(DbGateError::Config(
                "sweep_grace must not be negative".to_owned(),
            ));
        }
        if let Some(max_ttl) = config.max_mint_ttl {
            if max_ttl < MIN_MINT_TTL {
                return Err(DbGateError::Config(
                    "max_mint_ttl must be at least 1 second".to_owned(),
                ));
            }
        }
        Ok(Self {
            config,
            gate_key,
            backend,
            clock,
            metrics: DbGateMetrics::default(),
            recent_mints: Mutex::new(BTreeMap::new()),
        })
    }

    /// Returns a point-in-time snapshot of sweep counters.
    #[must_use]
    pub fn metrics_snapshot(&self) -> DbGateMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Renders `keywarden-db-gate` counters in Prometheus text exposition format.
    #[must_use]
    pub fn render_prometheus_metrics(&self) -> String {
        let snap = self.metrics.snapshot();
        format!(
            "# HELP keywarden_db_gate_sweep_runs_total Total number of expired role sweep executions.\n\
             # TYPE keywarden_db_gate_sweep_runs_total counter\n\
             keywarden_db_gate_sweep_runs_total {}\n\
             # HELP keywarden_db_gate_sweep_roles_dropped_total Total number of expired agro_* roles dropped by sweep.\n\
             # TYPE keywarden_db_gate_sweep_roles_dropped_total counter\n\
             keywarden_db_gate_sweep_roles_dropped_total {}\n\
             # HELP keywarden_db_gate_sweep_errors_total Total number of failed expired role sweep executions.\n\
             # TYPE keywarden_db_gate_sweep_errors_total counter\n\
             keywarden_db_gate_sweep_errors_total {}\n",
            snap.sweep_runs_total, snap.sweep_roles_dropped_total, snap.sweep_errors_total
        )
    }

    /// Checks backend health by calling [`DbBackend::ping`].
    pub async fn healthz(&self) -> Result<HealthzResponse, DbGateError> {
        self.backend.ping().await?;
        Ok(HealthzResponse {
            status: "ok".to_owned(),
        })
    }

    /// Mints or refreshes the ephemeral role `agro_<pod_hash>_<tenant>` with group `agent_ro_<tenant>`.
    pub async fn mint(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
    ) -> Result<MintResponse, DbGateError> {
        validate_pod_hash(pod_hash)?;
        self.check_allowed_tenant(tenant)?;

        let now = (self.clock)();
        let ttl = not_after - now;
        if ttl < MIN_MINT_TTL {
            return Err(DbGateError::InvalidRequest(
                "not_after must be at least 1 second from now".to_owned(),
            ));
        }
        if let Some(max_ttl) = self.config.max_mint_ttl {
            if ttl > max_ttl {
                return Err(DbGateError::InvalidRequest(format!(
                    "not_after exceeds maximum allowed TTL of {} seconds",
                    max_ttl.whole_seconds()
                )));
            }
        }
        keywarden_token::format_utc_rfc3339(not_after).map_err(|_| {
            DbGateError::InvalidRequest(
                "not_after is not a valid RFC 3339 UTC timestamp".to_owned(),
            )
        })?;

        let role = role_name(pod_hash, tenant)?;
        let group = group_name(tenant)?;
        let password = self.gate_key.derive_password(&role, not_after);

        self.backend
            .mint(&role, &group, password.as_str(), not_after)
            .await?;

        if let Ok(mut recent) = self.recent_mints.lock() {
            let cutoff = now - self.config.sweep_grace;
            recent.retain(|_, exp| *exp >= cutoff);
            recent.insert(role.clone(), not_after);
        }

        Ok(MintResponse {
            role,
            group,
            not_after,
        })
    }

    /// Runs a validated read-only SQL query using the derived ephemeral role credentials.
    pub async fn query(
        &self,
        pod_hash: &str,
        tenant: &str,
        not_after: OffsetDateTime,
        sql: &str,
    ) -> Result<DbQueryResult, DbGateError> {
        validate_pod_hash(pod_hash)?;
        self.check_allowed_tenant(tenant)?;

        let now = (self.clock)();
        if not_after <= now {
            return Err(DbGateError::Expired(
                "not_after must be in the future".to_owned(),
            ));
        }

        validate_read_only_sql(sql)?;

        let role = role_name(pod_hash, tenant)?;
        let password = self.gate_key.derive_password(&role, not_after);

        self.backend
            .query(
                &role,
                password.as_str(),
                tenant,
                sql,
                self.config.max_rows,
                self.config.max_bytes,
            )
            .await
    }

    /// Drops all managed `agro_<pod_hash>_*` roles belonging to `pod_hash`.
    pub async fn drop(&self, pod_hash: &str) -> Result<DropResponse, DbGateError> {
        validate_pod_hash(pod_hash)?;

        let roles = self.backend.list_roles().await?;
        let mut dropped = Vec::new();
        for role in roles.keys() {
            if let Some((role_pod_hash, _tenant)) = parse_role_name(role) {
                if role_pod_hash == pod_hash {
                    self.backend.drop_role(role).await?;
                    dropped.push(role.clone());
                }
            }
        }
        Ok(DropResponse { dropped })
    }

    /// Drops the managed `agro_<pod_hash>_<tenant>` role for a single tenant if present.
    pub async fn drop_tenant(
        &self,
        pod_hash: &str,
        tenant: &str,
    ) -> Result<DropResponse, DbGateError> {
        validate_pod_hash(pod_hash)?;
        validate_tenant(tenant)?;

        let target = role_name(pod_hash, tenant)?;
        let roles = self.backend.list_roles().await?;
        let mut dropped = Vec::new();
        if roles.contains_key(&target) {
            self.backend.drop_role(&target).await?;
            dropped.push(target);
        }
        Ok(DropResponse { dropped })
    }

    /// Drops the managed `agro_<pod_hash>_<tenant>` role only if its `VALID UNTIL` is at or
    /// before `max_valid_until`, so a concurrent renewal with a later expiry is never dropped.
    pub async fn drop_tenant_if_valid_until(
        &self,
        pod_hash: &str,
        tenant: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<DropResponse, DbGateError> {
        validate_pod_hash(pod_hash)?;
        validate_tenant(tenant)?;

        let target = role_name(pod_hash, tenant)?;
        let roles = self.backend.list_roles().await?;
        let mut dropped = Vec::new();
        if roles.contains_key(&target)
            && self
                .backend
                .drop_role_if_valid_until(&target, max_valid_until)
                .await?
        {
            dropped.push(target);
        }
        Ok(DropResponse { dropped })
    }

    /// Sweeps stale `agro_*` roles.
    ///
    /// Drops any managed `agro_*` role whose expiry is older than `now - sweep_grace`
    /// (5 minutes by default), or whose `pod_hash` is absent from `active_pod_hashes`
    /// when that set is provided.
    pub async fn sweep(
        &self,
        active_pod_hashes: Option<&BTreeSet<String>>,
    ) -> Result<SweepResponse, DbGateError> {
        self.sweep_with_cancel(active_pod_hashes, None).await
    }

    /// Sweeps stale `agro_*` roles, checking `shutdown` between drops so server
    /// drain does not stall on long role lists.
    ///
    /// Continues past individual `drop_role` failures, incrementing
    /// `sweep_roles_dropped_total` per dropped role and `sweep_errors_total`
    /// per failed drop (or on `list_roles` failure).
    pub async fn sweep_with_cancel(
        &self,
        active_pod_hashes: Option<&BTreeSet<String>>,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<SweepResponse, DbGateError> {
        self.metrics
            .sweep_runs_total
            .fetch_add(1, Ordering::Relaxed);

        if let Some(active) = active_pod_hashes {
            for pod_hash in active {
                if let Err(err) = validate_pod_hash(pod_hash) {
                    self.metrics
                        .sweep_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }

        let roles = match self.backend.list_roles().await {
            Ok(roles) => roles,
            Err(err) => {
                self.metrics
                    .sweep_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        let mut dropped = Vec::new();
        for (role, valid_until) in roles {
            if shutdown.is_some_and(|rx| *rx.borrow()) {
                break;
            }
            let Some((pod_hash, _tenant)) = parse_role_name(&role) else {
                continue;
            };

            let now = (self.clock)();
            let expired_cutoff = now - self.config.sweep_grace;
            let expired_past_grace = valid_until.is_some_and(|exp| exp < expired_cutoff);
            let pod_inactive = active_pod_hashes.is_some_and(|active| !active.contains(pod_hash));

            if !(expired_past_grace || pod_inactive) {
                continue;
            }

            // Re-check recent in-process mints right before dropping so a concurrent
            // mint that refreshed `VALID UNTIL` is not raced and dropped.
            if self.was_recently_minted_active(&role, expired_cutoff) {
                continue;
            }

            let drop_result = if pod_inactive {
                self.backend.drop_role(&role).await.map(|()| true)
            } else {
                self.backend
                    .drop_role_if_expired(&role, expired_cutoff)
                    .await
            };

            match drop_result {
                Ok(true) => {
                    self.metrics
                        .sweep_roles_dropped_total
                        .fetch_add(1, Ordering::Relaxed);
                    dropped.push(role);
                }
                Ok(false) => {}
                Err(err) => {
                    self.metrics
                        .sweep_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "keywarden-db-gate: warning: failed to drop expired role '{role}': {err}"
                    );
                }
            }
        }

        Ok(SweepResponse { dropped })
    }

    fn was_recently_minted_active(&self, role: &str, expired_cutoff: OffsetDateTime) -> bool {
        let Ok(recent) = self.recent_mints.lock() else {
            return false;
        };
        recent
            .get(role)
            .is_some_and(|not_after| *not_after >= expired_cutoff)
    }

    fn check_allowed_tenant(&self, tenant: &str) -> Result<(), DbGateError> {
        validate_tenant(tenant)?;
        if !self.config.allowed_tenants.contains(tenant) {
            return Err(DbGateError::TenantNotAllowed(format!(
                "tenant '{tenant}' is not in the allowlist"
            )));
        }
        Ok(())
    }
}
