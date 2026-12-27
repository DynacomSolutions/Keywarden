//! Isolated PostgreSQL read-only role minter and query gate for Keywarden.

pub mod backend;
pub mod error;
pub mod role;
pub mod rpc;
pub mod service;
pub mod sql_guard;

pub use backend::memory::{FailureInjection, InMemoryDbBackend};
pub use backend::postgres::{
    parse_ro_addr, PgDbBackend, PgDbConfig, PgTlsMode, DEFAULT_LOCK_TIMEOUT, DEFAULT_MINT_TIMEOUT,
    DEFAULT_QUERY_TIMEOUT, DEFAULT_STATEMENT_TIMEOUT,
};
pub use backend::{DbBackend, DbQueryResult};
pub use error::DbGateError;
pub use role::{
    group_name, parse_role_name, role_name, validate_group_name, validate_pod_hash,
    validate_tenant, DerivedPassword, GateKey, GROUP_PREFIX, ROLE_PREFIX,
};
pub use rpc::{
    DbGateRequest, DbGateResponse, DbGateServer, DEFAULT_SWEEP_INTERVAL, MAX_CONNS, MAX_REQ_BYTES,
    READ_TIMEOUT,
};
pub use service::{
    ClockFn, DbGateConfig, DbGateMetricsSnapshot, DbGateService, DropResponse, HealthzResponse,
    MintResponse, SweepResponse, DEFAULT_MAX_BYTES, DEFAULT_MAX_ROWS, DEFAULT_SWEEP_GRACE,
    MIN_MINT_TTL,
};
pub use sql_guard::{validate_read_only_sql, MAX_SQL_BYTES};

pub(crate) mod rfc3339_utc {
    use keywarden_token::{format_utc_rfc3339, parse_utc_rfc3339};
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S>(dt: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let s = format_utc_rfc3339(*dt).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_utc_rfc3339(&s, "not_after").map_err(serde::de::Error::custom)
    }
}

pub(crate) mod option_rfc3339_utc {
    use keywarden_token::{format_utc_rfc3339, parse_utc_rfc3339};
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S>(dt: &Option<OffsetDateTime>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match dt {
            Some(dt) => {
                let s = format_utc_rfc3339(*dt).map_err(serde::ser::Error::custom)?;
                serializer.serialize_some(&s)
            }
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<OffsetDateTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|s| parse_utc_rfc3339(&s, "max_valid_until").map_err(serde::de::Error::custom))
            .transpose()
    }
}
