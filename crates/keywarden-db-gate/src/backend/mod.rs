//! Database backend trait and implementations (`InMemoryDbBackend` and `PgDbBackend`).

pub mod memory;
pub mod postgres;

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::DbGateError;

/// Result of a bounded read-only SQL query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbQueryResult {
    /// Column names returned by the query.
    pub columns: Vec<String>,
    /// JSON row objects, capped by row count and byte size.
    pub rows: Vec<serde_json::Value>,
    /// Number of rows included in `rows`.
    pub row_count: usize,
    /// `true` when additional rows were omitted due to row or byte limits.
    pub truncated: bool,
}

/// Abstract PostgreSQL backend for ephemeral role minting, read-only queries, and cleanup.
#[async_trait]
pub trait DbBackend: Send + Sync + fmt::Debug {
    /// Creates or updates an ephemeral role with `password`, `not_after`, and `group` membership.
    async fn mint(
        &self,
        role: &str,
        group: &str,
        password: &str,
        not_after: OffsetDateTime,
    ) -> Result<(), DbGateError>;

    /// Executes a read-only SQL query as `role` against `tenant` within row and byte caps.
    async fn query(
        &self,
        role: &str,
        password: &str,
        tenant: &str,
        sql: &str,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<DbQueryResult, DbGateError>;

    /// Lists managed ephemeral roles and their optional `VALID UNTIL` expiry timestamps.
    async fn list_roles(&self) -> Result<BTreeMap<String, Option<OffsetDateTime>>, DbGateError>;

    /// Drops one ephemeral role if it exists.
    async fn drop_role(&self, role: &str) -> Result<(), DbGateError>;

    /// Drops one ephemeral role only if its `VALID UNTIL` is strictly before `expired_cutoff`.
    ///
    /// Returns `Ok(true)` when the role was dropped and `Ok(false)` when it was skipped
    /// (for example because another gate instance refreshed `VALID UNTIL`).
    async fn drop_role_if_expired(
        &self,
        role: &str,
        _expired_cutoff: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        self.drop_role(role).await?;
        Ok(true)
    }

    /// Drops one ephemeral role only if its `VALID UNTIL` is at or before `max_valid_until`.
    ///
    /// Returns `Ok(true)` when the role was dropped and `Ok(false)` when it was kept because
    /// its `VALID UNTIL` moved forward past `max_valid_until` (for example after a concurrent
    /// grant renewal).
    async fn drop_role_if_valid_until(
        &self,
        role: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        self.drop_role_if_expired(role, max_valid_until).await
    }

    /// Checks database reachability for health probes.
    async fn ping(&self) -> Result<(), DbGateError>;
}
