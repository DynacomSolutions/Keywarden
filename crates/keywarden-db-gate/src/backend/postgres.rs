//! PostgreSQL [`DbBackend`] using `tokio-postgres` and `tokio-postgres-rustls`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{pin_mut, TryStreamExt};
use keywarden_token::format_utc_rfc3339;
use rustls::RootCertStore;
use time::{OffsetDateTime, PrimitiveDateTime};
use tokio::sync::Mutex;
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{Client, Config as PgConfig, NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::backend::{DbBackend, DbQueryResult};
use crate::error::DbGateError;
use crate::role::{parse_role_name, validate_group_name, validate_tenant};

/// Connect timeout applied to PostgreSQL connections.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default outer timeout for mint, list, drop, and ping operations.
pub const DEFAULT_MINT_TIMEOUT: Duration = Duration::from_secs(20);
/// Default outer timeout for read-only query operations.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(35);
/// Default PostgreSQL `statement_timeout` inside read-only transactions.
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default PostgreSQL port when `ro_addr` omits a port.
const DEFAULT_PG_PORT: u16 = 5432;

/// TLS verification mode for [`PgDbConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgTlsMode {
    /// Enforce TLS with full certificate chain and hostname verification.
    VerifyFull {
        /// Path to the PEM-encoded CA certificate bundle.
        ca_cert_path: PathBuf,
    },
    /// Disable TLS (only for local development or loopback tests).
    Disable,
}

/// Configuration for [`PgDbBackend`].
#[derive(Clone)]
pub struct PgDbConfig {
    /// Primary PostgreSQL DSN used by the minter role for `mint`, `list_roles`, `drop_role`, and `ping`.
    pub minter_dsn: String,
    /// Read-only PostgreSQL endpoint (`host:port` or `host`) used for agent queries.
    pub ro_addr: String,
    /// TLS verification mode for both minter and read-only connections.
    pub tls: PgTlsMode,
    /// Outer timeout for `mint`, `list_roles`, `drop_role`, and `ping` (default 20 s).
    pub mint_timeout: Duration,
    /// Outer timeout for `query` (default 35 s).
    pub query_timeout: Duration,
    /// PostgreSQL `SET LOCAL statement_timeout` applied inside read-only query transactions.
    pub statement_timeout: Duration,
}

impl fmt::Debug for PgDbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgDbConfig")
            .field("minter_dsn", &"[REDACTED]")
            .field("ro_addr", &self.ro_addr)
            .field("tls", &self.tls)
            .field("mint_timeout", &self.mint_timeout)
            .field("query_timeout", &self.query_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .finish()
    }
}

impl PgDbConfig {
    /// Creates a `verify-full` TLS configuration with default timeouts.
    #[must_use]
    pub fn verify_full(
        minter_dsn: impl Into<String>,
        ro_addr: impl Into<String>,
        ca_cert_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            minter_dsn: minter_dsn.into(),
            ro_addr: ro_addr.into(),
            tls: PgTlsMode::VerifyFull {
                ca_cert_path: ca_cert_path.into(),
            },
            mint_timeout: DEFAULT_MINT_TIMEOUT,
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
        }
    }

    /// Creates a non-TLS configuration for local loopback testing.
    #[must_use]
    pub fn without_tls(minter_dsn: impl Into<String>, ro_addr: impl Into<String>) -> Self {
        Self {
            minter_dsn: minter_dsn.into(),
            ro_addr: ro_addr.into(),
            tls: PgTlsMode::Disable,
            mint_timeout: DEFAULT_MINT_TIMEOUT,
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
        }
    }
}

/// Real PostgreSQL [`DbBackend`] using `tokio-postgres` and `rustls`.
pub struct PgDbBackend {
    cfg: PgDbConfig,
    minter_pg_config: PgConfig,
    ro_host: String,
    ro_port: u16,
    tls_connector: Option<MakeRustlsConnect>,
    minter_client: Mutex<Option<Arc<Client>>>,
}

impl fmt::Debug for PgDbBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgDbBackend")
            .field("ro_host", &self.ro_host)
            .field("ro_port", &self.ro_port)
            .field("tls", &self.cfg.tls)
            .field("mint_timeout", &self.cfg.mint_timeout)
            .field("query_timeout", &self.cfg.query_timeout)
            .finish()
    }
}

impl PgDbBackend {
    /// Creates a [`PgDbBackend`] and validates its DSN, read-only address, and TLS settings.
    pub fn new(cfg: PgDbConfig) -> Result<Self, DbGateError> {
        let mut minter_pg_config: PgConfig = cfg
            .minter_dsn
            .parse()
            .map_err(|e| DbGateError::Config(format!("invalid PostgreSQL minter DSN: {e}")))?;
        minter_pg_config.connect_timeout(CONNECT_TIMEOUT);

        if matches!(cfg.tls, PgTlsMode::VerifyFull { .. }) {
            if minter_pg_config.get_ssl_mode() == SslMode::Disable {
                return Err(DbGateError::Config(
                    "minter DSN sets sslmode=disable but TLS verify-full is required".to_owned(),
                ));
            }
            minter_pg_config.ssl_mode(SslMode::Require);
        }

        let (ro_host, ro_port) = parse_ro_addr(&cfg.ro_addr)?;
        let tls_connector = match &cfg.tls {
            PgTlsMode::VerifyFull { ca_cert_path } => Some(build_rustls_connector(ca_cert_path)?),
            PgTlsMode::Disable => None,
        };

        Ok(Self {
            cfg,
            minter_pg_config,
            ro_host,
            ro_port,
            tls_connector,
            minter_client: Mutex::new(None),
        })
    }

    async fn get_minter_client(&self) -> Result<Arc<Client>, DbGateError> {
        let mut guard = self.minter_client.lock().await;
        if let Some(ref existing) = *guard {
            if !existing.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }
        let fresh = self.dial(&self.minter_pg_config).await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn reset_minter_client(&self) {
        let mut guard = self.minter_client.lock().await;
        *guard = None;
    }

    async fn dial(&self, pg_cfg: &PgConfig) -> Result<Arc<Client>, DbGateError> {
        let connect_err = |e: tokio_postgres::Error| classify_pg_error(e, "postgres connect");
        let timeout_err =
            || DbGateError::BackendUnavailable("postgres connect timed out".to_owned());

        let client = if let Some(ref tls) = self.tls_connector {
            let (client, connection) =
                tokio::time::timeout(CONNECT_TIMEOUT * 2, pg_cfg.connect(tls.clone()))
                    .await
                    .map_err(|_| timeout_err())?
                    .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        } else {
            let (client, connection) =
                tokio::time::timeout(CONNECT_TIMEOUT * 2, pg_cfg.connect(NoTls))
                    .await
                    .map_err(|_| timeout_err())?
                    .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        };
        Ok(Arc::new(client))
    }

    fn build_ro_pg_config(&self, role: &str, password: &str, tenant: &str) -> PgConfig {
        let mut pg = PgConfig::new();
        pg.host(&self.ro_host)
            .port(self.ro_port)
            .user(role)
            .password(password)
            .dbname(tenant)
            .connect_timeout(CONNECT_TIMEOUT);
        if matches!(self.cfg.tls, PgTlsMode::VerifyFull { .. }) {
            pg.ssl_mode(SslMode::Require);
        }
        pg
    }
}

#[async_trait]
impl DbBackend for PgDbBackend {
    async fn mint(
        &self,
        role: &str,
        group: &str,
        password: &str,
        not_after: OffsetDateTime,
    ) -> Result<(), DbGateError> {
        if parse_role_name(role).is_none() {
            return Err(DbGateError::InvalidRequest(
                "role does not match agro_<pod_hash>_<tenant>".to_owned(),
            ));
        }
        validate_group_name(group)?;
        let valid_until = format_utc_rfc3339(not_after)
            .map_err(|e| DbGateError::InvalidRequest(format!("format not_after: {e}")))?;

        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let client = self.get_minter_client().await?;
            let exists = client
                .query_opt("SELECT 1 FROM pg_roles WHERE rolname = $1", &[&role])
                .await
                .map_err(|e| classify_pg_error(e, "check role existence"))?
                .is_some();

            let escaped_pw = escape_sql_literal(password);
            let escaped_ts = escape_sql_literal(&valid_until);
            let ddl = if exists {
                format!(
                    "ALTER ROLE \"{role}\" WITH LOGIN PASSWORD '{escaped_pw}' VALID UNTIL '{escaped_ts}'"
                )
            } else {
                format!(
                    "CREATE ROLE \"{role}\" WITH LOGIN PASSWORD '{escaped_pw}' VALID UNTIL '{escaped_ts}' CONNECTION LIMIT 4"
                )
            };

            client
                .batch_execute(&ddl)
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;

            let grant_sql = format!("GRANT \"{group}\" TO \"{role}\"");
            client
                .batch_execute(&grant_sql)
                .await
                .map_err(|e| classify_pg_error(e, "grant role membership"))?;
            Ok::<(), DbGateError>(())
        })
        .await;

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                if err.is_retryable() {
                    self.reset_minter_client().await;
                }
                Err(err)
            }
            Err(_) => {
                self.reset_minter_client().await;
                Err(DbGateError::BackendUnavailable(
                    "mint operation timed out".to_owned(),
                ))
            }
        }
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
        if parse_role_name(role).is_none() {
            return Err(DbGateError::InvalidRequest(
                "role does not match agro_<pod_hash>_<tenant>".to_owned(),
            ));
        }
        validate_tenant(tenant)?;

        let ro_cfg = self.build_ro_pg_config(role, password, tenant);
        let stmt_timeout_ms = self.cfg.statement_timeout.as_millis();

        let outcome = tokio::time::timeout(self.cfg.query_timeout, async {
            let client = self.dial(&ro_cfg).await?;

            client
                .batch_execute(&format!(
                    "BEGIN TRANSACTION READ ONLY; SET LOCAL statement_timeout = '{stmt_timeout_ms}ms';"
                ))
                .await
                .map_err(|e| classify_pg_error(e, "start read-only transaction"))?;

            let stmt = client
                .prepare(sql)
                .await
                .map_err(|e| classify_pg_error(e, "prepare query"))?;
            let columns: Vec<String> = stmt
                .columns()
                .iter()
                .map(|c| c.name().to_owned())
                .collect();

            let mut rows = Vec::new();
            let mut total_bytes = 0usize;
            let mut truncated = false;

            {
                let params: [&(dyn ToSql + Sync); 0] = [];
                let stream = client
                    .query_raw(&stmt, params)
                    .await
                    .map_err(|e| classify_pg_error(e, "execute query"))?;
                pin_mut!(stream);

                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|e| classify_pg_error(e, "read query row"))?
                {
                    if rows.len() >= max_rows {
                        truncated = true;
                        break;
                    }
                    let json_row = row_to_json(&row);
                    let encoded_len = serde_json::to_vec(&json_row)
                        .map_err(|e| DbGateError::Backend(format!("serialise row: {e}")))?
                        .len();
                    if total_bytes.saturating_add(encoded_len) > max_bytes {
                        truncated = true;
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(encoded_len);
                    rows.push(json_row);
                }
            }

            let _ = client.batch_execute("ROLLBACK").await;

            let row_count = rows.len();
            Ok(DbQueryResult {
                columns,
                rows,
                row_count,
                truncated,
            })
        })
        .await;

        match outcome {
            Ok(res) => res,
            Err(_) => Err(DbGateError::BackendUnavailable(
                "query operation timed out".to_owned(),
            )),
        }
    }

    async fn list_roles(&self) -> Result<BTreeMap<String, Option<OffsetDateTime>>, DbGateError> {
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let client = self.get_minter_client().await?;
            let rows = client
                .query(
                    "SELECT rolname, rolvaliduntil FROM pg_roles \
                     WHERE rolname LIKE 'agro\\_%' ESCAPE '\\' \
                     ORDER BY rolname ASC",
                    &[],
                )
                .await
                .map_err(|e| classify_pg_error(e, "list roles"))?;
            let mut out = BTreeMap::new();
            for row in rows {
                let name: String = row.get(0);
                let valid_until: Option<OffsetDateTime> = row.get(1);
                out.insert(name, valid_until);
            }
            Ok::<_, DbGateError>(out)
        })
        .await;

        match outcome {
            Ok(Ok(map)) => Ok(map),
            Ok(Err(err)) => {
                if err.is_retryable() {
                    self.reset_minter_client().await;
                }
                Err(err)
            }
            Err(_) => {
                self.reset_minter_client().await;
                Err(DbGateError::BackendUnavailable(
                    "list_roles operation timed out".to_owned(),
                ))
            }
        }
    }

    async fn drop_role(&self, role: &str) -> Result<(), DbGateError> {
        if parse_role_name(role).is_none() {
            return Err(DbGateError::InvalidRequest(
                "refusing to drop role outside agro_<pod_hash>_<tenant>".to_owned(),
            ));
        }
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let client = self.get_minter_client().await?;
            let sql = format!("DROP ROLE IF EXISTS \"{role}\"");
            client
                .batch_execute(&sql)
                .await
                .map_err(|e| classify_pg_error(e, "drop role"))?;
            Ok::<(), DbGateError>(())
        })
        .await;

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                if err.is_retryable() {
                    self.reset_minter_client().await;
                }
                Err(err)
            }
            Err(_) => {
                self.reset_minter_client().await;
                Err(DbGateError::BackendUnavailable(
                    "drop_role operation timed out".to_owned(),
                ))
            }
        }
    }

    async fn ping(&self) -> Result<(), DbGateError> {
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let client = self.get_minter_client().await?;
            client
                .simple_query("SELECT 1")
                .await
                .map_err(|e| classify_pg_error(e, "ping"))?;
            Ok::<(), DbGateError>(())
        })
        .await;

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                if err.is_retryable() {
                    self.reset_minter_client().await;
                }
                Err(err)
            }
            Err(_) => {
                self.reset_minter_client().await;
                Err(DbGateError::BackendUnavailable(
                    "ping operation timed out".to_owned(),
                ))
            }
        }
    }
}

fn escape_sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

/// Parses `host:port`, `[ipv6]:port`, or bare `host` (defaulting to port 5432).
pub fn parse_ro_addr(addr: &str) -> Result<(String, u16), DbGateError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(DbGateError::Config("ro_addr must not be empty".to_owned()));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(DbGateError::Config(
                "ro_addr has unclosed IPv6 bracket".to_owned(),
            ));
        };
        if host.is_empty() {
            return Err(DbGateError::Config("ro_addr host is empty".to_owned()));
        }
        if after.is_empty() {
            return Ok((host.to_owned(), DEFAULT_PG_PORT));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(DbGateError::Config(
                "ro_addr must use [host]:port syntax".to_owned(),
            ));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DbGateError::Config("ro_addr port is invalid".to_owned()))?;
        return Ok((host.to_owned(), port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(DbGateError::Config("ro_addr host is empty".to_owned()));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DbGateError::Config("ro_addr port is invalid".to_owned()))?;
        Ok((host.to_owned(), port))
    } else {
        Ok((trimmed.to_owned(), DEFAULT_PG_PORT))
    }
}

fn classify_pg_error(err: tokio_postgres::Error, context: &str) -> DbGateError {
    if err.is_closed() {
        return DbGateError::BackendUnavailable(format!("{context}: postgres connection closed"));
    }
    if let Some(code) = err.code() {
        let transient = matches!(
            *code,
            SqlState::CONNECTION_EXCEPTION
                | SqlState::CONNECTION_FAILURE
                | SqlState::SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION
                | SqlState::SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION
                | SqlState::ADMIN_SHUTDOWN
                | SqlState::CRASH_SHUTDOWN
                | SqlState::CANNOT_CONNECT_NOW
                | SqlState::T_R_SERIALIZATION_FAILURE
                | SqlState::T_R_DEADLOCK_DETECTED
                | SqlState::QUERY_CANCELED
        );
        let detail = err
            .as_db_error()
            .map(|db| db.message().to_owned())
            .unwrap_or_else(|| "database error".to_owned());
        if transient {
            return DbGateError::BackendUnavailable(format!(
                "{context}: transient postgres error ({}): {detail}",
                code.code()
            ));
        }
        return DbGateError::Backend(format!(
            "{context}: postgres error ({}): {detail}",
            code.code()
        ));
    }
    DbGateError::BackendUnavailable(format!("{context}: postgres transport error"))
}

fn row_to_json(row: &Row) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(row.len());
    for (idx, col) in row.columns().iter().enumerate() {
        let val = column_to_json(row, idx, col.type_());
        map.insert(col.name().to_owned(), val);
    }
    serde_json::Value::Object(map)
}

fn column_to_json(row: &Row, idx: usize, ty: &Type) -> serde_json::Value {
    match *ty {
        Type::BOOL => match row.try_get::<_, Option<bool>>(idx) {
            Ok(Some(v)) => serde_json::Value::Bool(v),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::INT2 => match row.try_get::<_, Option<i16>>(idx) {
            Ok(Some(v)) => serde_json::Value::from(v),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::INT4 => match row.try_get::<_, Option<i32>>(idx) {
            Ok(Some(v)) => serde_json::Value::from(v),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::INT8 => match row.try_get::<_, Option<i64>>(idx) {
            Ok(Some(v)) => serde_json::Value::from(v),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::FLOAT4 => match row.try_get::<_, Option<f32>>(idx) {
            Ok(Some(v)) => serde_json::Number::from_f64(f64::from(v))
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::FLOAT8 => match row.try_get::<_, Option<f64>>(idx) {
            Ok(Some(v)) => serde_json::Number::from_f64(v)
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::JSON | Type::JSONB => match row.try_get::<_, Option<serde_json::Value>>(idx) {
            Ok(Some(v)) => v,
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::TIMESTAMPTZ => match row.try_get::<_, Option<OffsetDateTime>>(idx) {
            Ok(Some(dt)) => {
                format_utc_rfc3339(dt).map_or(serde_json::Value::Null, serde_json::Value::String)
            }
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::TIMESTAMP => match row.try_get::<_, Option<PrimitiveDateTime>>(idx) {
            Ok(Some(dt)) => serde_json::Value::String(dt.to_string()),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::BYTEA => match row.try_get::<_, Option<Vec<u8>>>(idx) {
            Ok(Some(bytes)) => serde_json::Value::String(BASE64_STANDARD.encode(bytes)),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::Null,
        },
        Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
            match row.try_get::<_, Option<String>>(idx) {
                Ok(Some(s)) => serde_json::Value::String(s),
                Ok(None) => serde_json::Value::Null,
                Err(_) => serde_json::Value::Null,
            }
        }
        _ => match row.try_get::<_, Option<String>>(idx) {
            Ok(Some(s)) => serde_json::Value::String(s),
            Ok(None) => serde_json::Value::Null,
            Err(_) => serde_json::Value::String(format!("<unsupported type: {}>", ty.name())),
        },
    }
}

fn build_rustls_connector(ca_cert_path: &PathBuf) -> Result<MakeRustlsConnect, DbGateError> {
    let file = File::open(ca_cert_path).map_err(|e| {
        DbGateError::Config(format!(
            "failed to open PostgreSQL CA file '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut roots = RootCertStore::empty();
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DbGateError::Config(format!("invalid PEM in PostgreSQL CA file: {e}")))?;
    if certs.is_empty() {
        return Err(DbGateError::Config(
            "PostgreSQL CA file contains no certificates".to_owned(),
        ));
    }
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(DbGateError::Config(
            "PostgreSQL CA file contains no valid certificates".to_owned(),
        ));
    }

    let provider = rustls::crypto::ring::default_provider();
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| DbGateError::Config(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_cfg))
}
