//! Deterministic in-memory [`DbBackend`] for unit and integration tests.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use async_trait::async_trait;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::backend::{DbBackend, DbQueryResult};
use crate::error::DbGateError;
use crate::role::group_name;

#[derive(Clone)]
struct StoredRole {
    group: String,
    password: Zeroizing<String>,
    not_after: Option<OffsetDateTime>,
}

/// Failure injection flags for [`InMemoryDbBackend`].
#[derive(Debug, Default, Clone)]
pub struct FailureInjection {
    /// When set, `ping` returns [`DbGateError::BackendUnavailable`].
    pub ping: Option<String>,
    /// When set, `mint` returns [`DbGateError::BackendUnavailable`].
    pub mint: Option<String>,
    /// When set, `query` returns [`DbGateError::BackendUnavailable`].
    pub query: Option<String>,
    /// When set, `list_roles` returns [`DbGateError::BackendUnavailable`].
    pub list_roles: Option<String>,
    /// When set, `drop_role` returns [`DbGateError::BackendUnavailable`].
    pub drop_role: Option<String>,
}

#[derive(Default)]
struct MemoryState {
    roles: BTreeMap<String, StoredRole>,
    tenant_rows: BTreeMap<String, (Vec<String>, Vec<serde_json::Value>)>,
    default_rows: (Vec<String>, Vec<serde_json::Value>),
    failures: FailureInjection,
    executed_queries: Vec<(String, String, String)>,
}

/// Deterministic in-memory implementation of [`DbBackend`].
///
/// Stored role passwords are zeroised on drop and never appear in `Debug` output.
#[derive(Default)]
pub struct InMemoryDbBackend {
    state: Mutex<MemoryState>,
}

impl fmt::Debug for InMemoryDbBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("InMemoryDbBackend")
            .field("role_count", &state.roles.len())
            .field("failures", &state.failures)
            .finish()
    }
}

impl InMemoryDbBackend {
    /// Creates an empty in-memory backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the rows returned for queries against a specific `tenant`.
    pub fn set_tenant_rows(
        &self,
        tenant: impl Into<String>,
        columns: Vec<String>,
        rows: Vec<serde_json::Value>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.tenant_rows.insert(tenant.into(), (columns, rows));
    }

    /// Sets the fallback rows returned for tenants without specific fixtures.
    pub fn set_default_rows(&self, columns: Vec<String>, rows: Vec<serde_json::Value>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.default_rows = (columns, rows);
    }

    /// Pre-seeds a role entry directly, including optional `None` expiry for sweep tests.
    pub fn seed_role(
        &self,
        role: impl Into<String>,
        group: impl Into<String>,
        password: impl Into<String>,
        not_after: Option<OffsetDateTime>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.roles.insert(
            role.into(),
            StoredRole {
                group: group.into(),
                password: Zeroizing::new(password.into()),
                not_after,
            },
        );
    }

    /// Replaces the active failure injection settings.
    pub fn set_failures(&self, failures: FailureInjection) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.failures = failures;
    }

    /// Returns a snapshot of `(role, tenant, sql)` tuples executed via `query`.
    #[must_use]
    pub fn executed_queries(&self) -> Vec<(String, String, String)> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.executed_queries.clone()
    }

    /// Returns whether `role` is currently present in memory.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.roles.contains_key(role)
    }
}

#[async_trait]
impl DbBackend for InMemoryDbBackend {
    async fn mint(
        &self,
        role: &str,
        group: &str,
        password: &str,
        not_after: OffsetDateTime,
    ) -> Result<(), DbGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.mint {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        state.roles.insert(
            role.to_owned(),
            StoredRole {
                group: group.to_owned(),
                password: Zeroizing::new(password.to_owned()),
                not_after: Some(not_after),
            },
        );
        Ok(())
    }

    async fn query(
        &self,
        role: &str,
        password: &str,
        tenant: &str,
        sql: &str,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<DbQueryResult, DbGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.query {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }

        let stored = state
            .roles
            .get(role)
            .ok_or_else(|| DbGateError::Backend(format!("role '{role}' does not exist")))?;

        if stored.password.as_str() != password {
            return Err(DbGateError::Backend(
                "password authentication failed for role".to_owned(),
            ));
        }

        let expected_group = group_name(tenant)?;
        if stored.group != expected_group {
            return Err(DbGateError::Backend(format!(
                "role '{role}' is not a member of '{expected_group}'"
            )));
        }

        state
            .executed_queries
            .push((role.to_owned(), tenant.to_owned(), sql.to_owned()));

        let (columns, source_rows) = state
            .tenant_rows
            .get(tenant)
            .cloned()
            .unwrap_or_else(|| state.default_rows.clone());

        let mut rows = Vec::new();
        let mut total_bytes = 0usize;
        let mut truncated = false;

        for row in source_rows {
            if rows.len() >= max_rows {
                truncated = true;
                break;
            }
            let encoded_len = serde_json::to_vec(&row)
                .map_err(|e| DbGateError::Backend(format!("serialise row: {e}")))?
                .len();
            if total_bytes.saturating_add(encoded_len) > max_bytes {
                truncated = true;
                break;
            }
            total_bytes = total_bytes.saturating_add(encoded_len);
            rows.push(row);
        }

        let row_count = rows.len();
        Ok(DbQueryResult {
            columns,
            rows,
            row_count,
            truncated,
        })
    }

    async fn list_roles(&self) -> Result<BTreeMap<String, Option<OffsetDateTime>>, DbGateError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.list_roles {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        Ok(state
            .roles
            .iter()
            .map(|(name, stored)| (name.clone(), stored.not_after))
            .collect())
    }

    async fn drop_role(&self, role: &str) -> Result<(), DbGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.drop_role {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        state.roles.remove(role);
        Ok(())
    }

    async fn drop_role_if_expired(
        &self,
        role: &str,
        expired_cutoff: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.drop_role {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        let should_drop = state
            .roles
            .get(role)
            .and_then(|stored| stored.not_after)
            .is_some_and(|exp| exp < expired_cutoff);
        if should_drop {
            state.roles.remove(role);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn drop_role_if_valid_until(
        &self,
        role: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.drop_role {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        let should_drop = state
            .roles
            .get(role)
            .and_then(|stored| stored.not_after)
            .is_some_and(|exp| exp <= max_valid_until);
        if should_drop {
            state.roles.remove(role);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn ping(&self) -> Result<(), DbGateError> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref msg) = state.failures.ping {
            return Err(DbGateError::BackendUnavailable(msg.clone()));
        }
        Ok(())
    }
}
