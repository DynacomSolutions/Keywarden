//! PostgreSQL [`DbBackend`] using `tokio-postgres` and `tokio-postgres-rustls`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::{pin_mut, TryStreamExt};
use keywarden_token::format_utc_rfc3339;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::{CancelToken, Client, Config as PgConfig, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::backend::{DbBackend, DbQueryResult};
use crate::error::DbGateError;
use crate::role::{parse_role_name, validate_group_name, validate_tenant};
use crate::sql_guard::strip_trailing_semicolon;

/// Connect timeout applied to PostgreSQL connections.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded timeout for query cancellation and rollback cleanup.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound on rows requested in a single portal batch when rows are small.
const MAX_PORTAL_FETCH_BATCH: usize = 16;
/// Maximum byte length of PostgreSQL error detail surfaced to callers.
const MAX_ERROR_DETAIL_BYTES: usize = 512;
/// Fixed framing overhead allowance for read-only PostgreSQL wire reads (256 KiB).
const WIRE_OVERHEAD_BYTES: usize = 256 * 1024;

static QUERY_ALIAS_COUNTER: AtomicU64 = AtomicU64::new(1);
/// Default outer timeout for mint, list, drop, and ping operations.
pub const DEFAULT_MINT_TIMEOUT: Duration = Duration::from_secs(20);
/// Default outer timeout for read-only query operations.
pub const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(35);
/// Default PostgreSQL `statement_timeout` inside read-only transactions.
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default PostgreSQL `lock_timeout` inside minter transactions before acquiring per-role
/// advisory locks, so one stuck lock fails fast without stalling unrelated roles.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(3);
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
    ///
    /// **Important:** Point `ro_addr` at a read-only replica or a separate database/cluster from
    /// `minter_dsn`. If `ro_addr` shares the same PostgreSQL server and database as the minter,
    /// an agent query calling `SELECT pg_advisory_lock(<key>), pg_sleep(...)` shares the advisory
    /// lock namespace and can block conditional drops and mints on its own role.
    pub ro_addr: String,
    /// TLS verification mode for both minter and read-only connections.
    pub tls: PgTlsMode,
    /// Outer timeout for `mint`, `list_roles`, `drop_role`, and `ping` (default 20 s).
    pub mint_timeout: Duration,
    /// Outer timeout for `query` (default 35 s).
    pub query_timeout: Duration,
    /// PostgreSQL `SET LOCAL statement_timeout` applied inside read-only query transactions.
    pub statement_timeout: Duration,
    /// PostgreSQL `SET LOCAL lock_timeout` applied inside minter transactions before acquiring
    /// per-role advisory locks (default 3 s).
    pub lock_timeout: Duration,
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
            .field("lock_timeout", &self.lock_timeout)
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
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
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
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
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
    minter_client: Mutex<Option<Client>>,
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

    async fn lock_minter_client(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<Client>>, DbGateError> {
        let mut guard = self.minter_client.lock().await;
        let needs_dial = match guard.as_ref() {
            Some(existing) => existing.is_closed(),
            None => true,
        };
        if needs_dial {
            let fresh = self.dial_raw(&self.minter_pg_config).await?;
            *guard = Some(fresh);
        }
        Ok(guard)
    }

    async fn reset_minter_client(&self) {
        let mut guard = self.minter_client.lock().await;
        *guard = None;
    }

    async fn dial_raw(&self, pg_cfg: &PgConfig) -> Result<Client, DbGateError> {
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
        Ok(client)
    }

    async fn dial_ro_bounded(
        &self,
        pg_cfg: &PgConfig,
        max_read_bytes: usize,
        wire_limit_exceeded: Arc<AtomicBool>,
    ) -> Result<(Client, SocketAddr), DbGateError> {
        let connect_err = |e: tokio_postgres::Error| classify_pg_error(e, "postgres connect");
        let timeout_err =
            || DbGateError::BackendUnavailable("postgres connect timed out".to_owned());

        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((self.ro_host.as_str(), self.ro_port)),
        )
        .await
        .map_err(|_| timeout_err())?
        .map_err(|e| DbGateError::BackendUnavailable(format!("postgres tcp connect: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let peer_addr = tcp
            .peer_addr()
            .map_err(|e| DbGateError::BackendUnavailable(format!("postgres peer_addr: {e}")))?;
        let bounded = BoundedPgStream::new(tcp, max_read_bytes, wire_limit_exceeded);

        let client = if let Some(ref tls) = self.tls_connector {
            let mut make_tls = tls.clone();
            let tls_connect = MakeTlsConnect::<BoundedPgStream<TcpStream>>::make_tls_connect(
                &mut make_tls,
                &self.ro_host,
            )
            .map_err(|e| DbGateError::Config(format!("tls connect config: {e}")))?;
            let (client, connection) = tokio::time::timeout(
                CONNECT_TIMEOUT * 2,
                pg_cfg.connect_raw(bounded, tls_connect),
            )
            .await
            .map_err(|_| timeout_err())?
            .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        } else {
            let (client, connection) =
                tokio::time::timeout(CONNECT_TIMEOUT * 2, pg_cfg.connect_raw(bounded, NoTls))
                    .await
                    .map_err(|_| timeout_err())?
                    .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        };
        Ok((client, peer_addr))
    }

    async fn cancel_query(&self, cancel_token: CancelToken, peer_addr: SocketAddr) {
        let result = tokio::time::timeout(CANCEL_TIMEOUT, async {
            let stream = TcpStream::connect(peer_addr)
                .await
                .map_err(|e| format!("tcp connect: {e}"))?;
            let _ = stream.set_nodelay(true);
            if let Some(ref tls) = self.tls_connector {
                let mut make_tls = tls.clone();
                let tls_connect =
                    MakeTlsConnect::<TcpStream>::make_tls_connect(&mut make_tls, &self.ro_host)
                        .map_err(|e| format!("tls connect config: {e}"))?;
                cancel_token
                    .cancel_query_raw(stream, tls_connect)
                    .await
                    .map_err(|e| format!("cancel_query_raw (tls): {e}"))
            } else {
                cancel_token
                    .cancel_query_raw(stream, NoTls)
                    .await
                    .map_err(|e| format!("cancel_query_raw: {e}"))
            }
        })
        .await;

        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                eprintln!(
                    "keywarden-db-gate: warning: failed to cancel query on {peer_addr}: {err}"
                );
            }
            Err(_) => {
                eprintln!(
                    "keywarden-db-gate: warning: query cancel timed out on {peer_addr} after {}ms",
                    CANCEL_TIMEOUT.as_millis()
                );
            }
        }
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

    async fn drop_role_if_valid_until_cmp(
        &self,
        role: &str,
        cutoff: OffsetDateTime,
        cmp_op: &str,
        op_name: &str,
    ) -> Result<bool, DbGateError> {
        if parse_role_name(role).is_none() {
            return Err(DbGateError::InvalidRequest(
                "refusing to drop role outside agro_<pod_hash>_<tenant>".to_owned(),
            ));
        }
        let cutoff = truncate_to_micros(cutoff);
        let cutoff_str = format_utc_rfc3339(cutoff)
            .map_err(|e| DbGateError::InvalidRequest(format!("format cutoff: {e}")))?;
        let escaped_role = escape_sql_literal(role);
        let escaped_cutoff = escape_sql_literal(&cutoff_str);
        // Allow a 1 microsecond tolerance on `<=` drops so roles minted before
        // sub-microsecond truncation (where PostgreSQL rounded >= 500 ns up by 1 us)
        // are still dropped cleanly.
        let cutoff_expr = if cmp_op == "<=" {
            format!("'{escaped_cutoff}'::timestamptz + interval '1 microsecond'")
        } else {
            format!("'{escaped_cutoff}'::timestamptz")
        };
        let lock_key = role_advisory_lock_key(role);

        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let mut guard = self.lock_minter_client().await?;
            let client = guard.as_mut().ok_or_else(|| {
                DbGateError::BackendUnavailable("minter client missing".to_owned())
            })?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| classify_pg_error(e, op_name))?;
            // Hold a per-role transaction-scoped advisory lock so concurrent mints and
            // conditional drops on the same role are serialized across all gate instances.
            // Bound the lock wait with `SET LOCAL lock_timeout` so one stuck role lock fails
            // fast without stalling unrelated roles holding the shared minter connection.
            tx.batch_execute(&format_lock_timeout_sql(self.cfg.lock_timeout))
                .await
                .map_err(|e| classify_pg_error(e, op_name))?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key])
                .await
                .map_err(|e| classify_pg_error(e, op_name))?;
            let sql = format!(
                "DO $kw$ \
                 DECLARE \
                     v_valid timestamptz; \
                 BEGIN \
                     SELECT rolvaliduntil INTO v_valid \
                     FROM pg_roles \
                     WHERE rolname = '{escaped_role}'; \
                     IF FOUND AND v_valid IS NOT NULL AND isfinite(v_valid) \
                        AND v_valid {cmp_op} {cutoff_expr} THEN \
                         EXECUTE format('DROP ROLE IF EXISTS %I', '{escaped_role}'); \
                     END IF; \
                 END \
                 $kw$;"
            );
            tx.batch_execute(&sql)
                .await
                .map_err(|e| classify_pg_error(e, op_name))?;
            let dropped: bool = tx
                .query_one(
                    "SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
                    &[&role],
                )
                .await
                .map_err(|e| classify_pg_error(e, "verify dropped role"))?
                .try_get(0)
                .map_err(|e| classify_pg_error(e, "decode drop verification"))?;
            tx.commit()
                .await
                .map_err(|e| classify_pg_error(e, op_name))?;
            Ok::<bool, DbGateError>(dropped)
        })
        .await;

        match outcome {
            Ok(Ok(dropped)) => Ok(dropped),
            Ok(Err(err)) => {
                if err.is_retryable() {
                    self.reset_minter_client().await;
                }
                Err(err)
            }
            Err(_) => {
                self.reset_minter_client().await;
                Err(DbGateError::BackendUnavailable(format!(
                    "{op_name} operation timed out"
                )))
            }
        }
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
        let not_after = truncate_to_micros(not_after);
        let valid_until = format_utc_rfc3339(not_after)
            .map_err(|e| DbGateError::InvalidRequest(format!("format not_after: {e}")))?;
        let lock_key = role_advisory_lock_key(role);

        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let mut guard = self.lock_minter_client().await?;
            let client = guard
                .as_mut()
                .ok_or_else(|| DbGateError::BackendUnavailable("minter client missing".to_owned()))?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;
            tx.batch_execute(&format_lock_timeout_sql(self.cfg.lock_timeout))
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key])
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;
            let exists = tx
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

            tx.batch_execute(&ddl)
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;

            let grant_sql = format!("GRANT \"{group}\" TO \"{role}\"");
            tx.batch_execute(&grant_sql)
                .await
                .map_err(|e| classify_pg_error(e, "grant role membership"))?;
            tx.commit()
                .await
                .map_err(|e| classify_pg_error(e, "mint role"))?;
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
        let inner_sql = strip_trailing_semicolon(sql)?;

        let ro_cfg = self.build_ro_pg_config(role, password, tenant);
        let stmt_timeout_ms = self.cfg.statement_timeout.as_millis();
        let max_wire_bytes = max_bytes
            .saturating_mul(2)
            .saturating_add(max_rows.saturating_mul(128))
            .saturating_add(WIRE_OVERHEAD_BYTES);
        let wire_limit_exceeded = Arc::new(AtomicBool::new(false));
        let wire_limit_inner = Arc::clone(&wire_limit_exceeded);
        let cancel_slot: Arc<Mutex<Option<(CancelToken, SocketAddr)>>> = Arc::new(Mutex::new(None));
        let cancel_slot_inner = Arc::clone(&cancel_slot);

        let outcome = tokio::time::timeout(self.cfg.query_timeout, async move {
            let (mut client, peer_addr) = self
                .dial_ro_bounded(&ro_cfg, max_wire_bytes, wire_limit_inner)
                .await?;
            let cancel_token = client.cancel_token();
            *cancel_slot_inner.lock().await = Some((cancel_token.clone(), peer_addr));

            let tx = client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(|e| classify_pg_error(e, "start read-only transaction"))?;

            tx.batch_execute(&format!(
                "SET LOCAL statement_timeout = '{stmt_timeout_ms}ms'; SET LOCAL TimeZone = 'UTC';"
            ))
            .await
            .map_err(|e| classify_pg_error(e, "set read-only transaction options"))?;

            // Prepare the caller's statement first so syntax/permission errors
            // reference it directly, we reject caller bind parameters ($1, ...),
            // and we preserve exact column names even on empty or truncated results.
            let orig_stmt = tx
                .prepare(inner_sql)
                .await
                .map_err(|e| classify_pg_error(e, "prepare query"))?;
            if !orig_stmt.params().is_empty() {
                return Err(DbGateError::SqlRejected(
                    "parameterized SQL statements are not allowed".to_owned(),
                ));
            }
            let columns: Vec<String> = orig_stmt
                .columns()
                .iter()
                .map(|c| c.name().to_owned())
                .collect();

            // Generate per-query internal aliases that cannot collide with caller
            // column names (e.g. `SELECT NULL::pg_catalog.pg_class AS _kw_q`).
            let suffix = generate_query_alias_suffix(&columns);
            let q_alias = format!("_kw_q_{suffix}");
            let j_alias = format!("_kw_j_{suffix}");
            let s_alias = format!("_kw_s_{suffix}");

            // Enforce row-size and row-count caps on the server via a portal so
            // oversized rows (e.g. `SELECT repeat('x', 500000000)`) are never
            // transferred over the wire into keywarden-db-gate memory.
            let wrapped_sql = format!(
                "SELECT octet_length({j_alias})::bigint AS _kw_len, \
                        CASE WHEN octet_length({j_alias})::bigint <= $1 THEN {j_alias} ELSE NULL END AS _kw_row \
                 FROM ( \
                     SELECT row_to_json({q_alias})::text AS {j_alias} \
                     FROM (\n{inner_sql}\n) AS {q_alias} \
                     LIMIT $2 \
                 ) AS {s_alias}"
            );
            let wrapped_stmt = tx
                .prepare(&wrapped_sql)
                .await
                .map_err(|e| classify_pg_error(e, "prepare bounded query"))?;

            let max_bytes_i64 = i64::try_from(max_bytes).unwrap_or(i64::MAX);
            let fetch_limit_i64 = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);

            let portal = tx
                .bind(&wrapped_stmt, &[&max_bytes_i64, &fetch_limit_i64])
                .await
                .map_err(|e| classify_pg_error(e, "bind query portal"))?;

            let mut rows = Vec::new();
            let mut total_bytes = 0usize;
            let mut truncated = false;

            loop {
                let remaining_plus_one = max_rows.saturating_sub(rows.len()).saturating_add(1);
                // Start with a single-row probe so large rows never amplify memory
                // across a multi-row batch; scale up only when rows are small.
                let byte_aware_batch = if rows.is_empty() {
                    1
                } else {
                    let avg_row_bytes = (total_bytes / rows.len()).max(1);
                    let remaining_bytes = max_bytes.saturating_sub(total_bytes);
                    (remaining_bytes / avg_row_bytes).clamp(1, MAX_PORTAL_FETCH_BATCH)
                };
                let batch_limit = i32::try_from(remaining_plus_one.min(byte_aware_batch))
                    .unwrap_or(1)
                    .max(1);

                let stream = tx
                    .query_portal_raw(&portal, batch_limit)
                    .await
                    .map_err(|e| classify_pg_error(e, "read query row"))?;
                pin_mut!(stream);

                let mut fetched_in_batch = 0usize;
                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|e| classify_pg_error(e, "read query row"))?
                {
                    fetched_in_batch += 1;
                    if rows.len() >= max_rows {
                        truncated = true;
                        break;
                    }
                    let encoded_len_opt: Option<i64> = row
                        .try_get(0)
                        .map_err(|e| classify_pg_error(e, "decode row byte length"))?;
                    let Some(encoded_len_i64) = encoded_len_opt else {
                        return Err(DbGateError::Backend(
                            "postgres returned NULL row byte length".to_owned(),
                        ));
                    };
                    let encoded_len = usize::try_from(encoded_len_i64).unwrap_or(usize::MAX);
                    let raw_json: Option<String> = row
                        .try_get(1)
                        .map_err(|e| classify_pg_error(e, "decode row json"))?;
                    let Some(raw_json) = raw_json else {
                        truncated = true;
                        break;
                    };
                    if total_bytes.saturating_add(encoded_len) > max_bytes {
                        truncated = true;
                        break;
                    }
                    let json_row: serde_json::Value = serde_json::from_str(&raw_json)
                        .map_err(|e| DbGateError::Backend(format!("parse row json: {e}")))?;
                    total_bytes = total_bytes.saturating_add(encoded_len);
                    rows.push(json_row);
                }
                if truncated || fetched_in_batch == 0 {
                    break;
                }
            }

            drop(portal);
            *cancel_slot_inner.lock().await = None;

            if truncated {
                // Cancel any residual server-side work and close the dedicated
                // read-only connection instead of letting ROLLBACK drain rows.
                self.cancel_query(cancel_token, peer_addr).await;
                drop(tx);
                drop(client);
            } else {
                let _ = tokio::time::timeout(CANCEL_TIMEOUT, tx.rollback()).await;
            }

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
            Ok(Ok(res)) => Ok(res),
            Ok(Err(err)) => {
                if let Some((token, peer_addr)) = cancel_slot.lock().await.take() {
                    self.cancel_query(token, peer_addr).await;
                }
                if wire_limit_exceeded.load(Ordering::Acquire) {
                    return Err(DbGateError::SqlRejected(
                        "postgres response exceeded wire byte limit".to_owned(),
                    ));
                }
                Err(err)
            }
            Err(_) => {
                if let Some((token, peer_addr)) = cancel_slot.lock().await.take() {
                    self.cancel_query(token, peer_addr).await;
                }
                if wire_limit_exceeded.load(Ordering::Acquire) {
                    return Err(DbGateError::SqlRejected(
                        "postgres response exceeded wire byte limit".to_owned(),
                    ));
                }
                Err(DbGateError::BackendUnavailable(
                    "query operation timed out".to_owned(),
                ))
            }
        }
    }

    async fn list_roles(&self) -> Result<BTreeMap<String, Option<OffsetDateTime>>, DbGateError> {
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let guard = self.lock_minter_client().await?;
            let client = guard.as_ref().ok_or_else(|| {
                DbGateError::BackendUnavailable("minter client missing".to_owned())
            })?;
            let rows = client
                .query(
                    "SELECT rolname, \
                            CASE WHEN isfinite(rolvaliduntil) THEN rolvaliduntil ELSE NULL END \
                     FROM pg_roles \
                     WHERE rolname LIKE 'agro\\_%' ESCAPE '\\' \
                     ORDER BY rolname ASC",
                    &[],
                )
                .await
                .map_err(|e| classify_pg_error(e, "list roles"))?;
            let mut out = BTreeMap::new();
            for row in rows {
                let name: String = row
                    .try_get(0)
                    .map_err(|e| classify_pg_error(e, "decode rolname"))?;
                let valid_until: Option<OffsetDateTime> = row
                    .try_get(1)
                    .map_err(|e| classify_pg_error(e, "decode rolvaliduntil"))?;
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
        let lock_key = role_advisory_lock_key(role);
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let mut guard = self.lock_minter_client().await?;
            let client = guard.as_mut().ok_or_else(|| {
                DbGateError::BackendUnavailable("minter client missing".to_owned())
            })?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| classify_pg_error(e, "drop role"))?;
            tx.batch_execute(&format_lock_timeout_sql(self.cfg.lock_timeout))
                .await
                .map_err(|e| classify_pg_error(e, "drop role"))?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock_key])
                .await
                .map_err(|e| classify_pg_error(e, "drop role"))?;
            let sql = format!("DROP ROLE IF EXISTS \"{role}\"");
            tx.batch_execute(&sql)
                .await
                .map_err(|e| classify_pg_error(e, "drop role"))?;
            tx.commit()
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

    async fn drop_role_if_expired(
        &self,
        role: &str,
        expired_cutoff: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        self.drop_role_if_valid_until_cmp(role, expired_cutoff, "<", "drop_role_if_expired")
            .await
    }

    async fn drop_role_if_valid_until(
        &self,
        role: &str,
        max_valid_until: OffsetDateTime,
    ) -> Result<bool, DbGateError> {
        self.drop_role_if_valid_until_cmp(role, max_valid_until, "<=", "drop_role_if_valid_until")
            .await
    }

    async fn ping(&self) -> Result<(), DbGateError> {
        let outcome = tokio::time::timeout(self.cfg.mint_timeout, async {
            let guard = self.lock_minter_client().await?;
            let client = guard.as_ref().ok_or_else(|| {
                DbGateError::BackendUnavailable("minter client missing".to_owned())
            })?;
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
                | SqlState::LOCK_NOT_AVAILABLE
                | SqlState::QUERY_CANCELED
        );
        let detail = err
            .as_db_error()
            .map(|db| truncate_utf8(db.message(), MAX_ERROR_DETAIL_BYTES))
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

fn truncate_to_micros(dt: OffsetDateTime) -> OffsetDateTime {
    let nanos = (dt.nanosecond() / 1_000) * 1_000;
    dt.replace_nanosecond(nanos).unwrap_or(dt)
}

fn role_advisory_lock_key(role: &str) -> i64 {
    let digest = Sha256::digest(role.as_bytes());
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

const MAX_LOCK_TIMEOUT_MS: u128 = i32::MAX as u128;

fn format_lock_timeout_sql(timeout: Duration) -> String {
    let ms = timeout.as_millis().clamp(1, MAX_LOCK_TIMEOUT_MS);
    format!("SET LOCAL lock_timeout = '{ms}ms'")
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn generate_query_alias_suffix(columns: &[String]) -> String {
    loop {
        let seq = QUERY_ALIAS_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(seq.to_le_bytes());
        hasher.update(nanos.to_le_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let q = format!("_kw_q_{hex}");
        let j = format!("_kw_j_{hex}");
        let s = format!("_kw_s_{hex}");
        if !columns.iter().any(|c| c == &q || c == &j || c == &s) {
            return hex;
        }
    }
}

struct BoundedPgStream<S> {
    inner: S,
    bytes_read: usize,
    max_read_bytes: usize,
    limit_exceeded: Arc<AtomicBool>,
}

impl<S> BoundedPgStream<S> {
    fn new(inner: S, max_read_bytes: usize, limit_exceeded: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_read_bytes,
            limit_exceeded,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedPgStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                self.bytes_read = self.bytes_read.saturating_add(n);
                if self.bytes_read > self.max_read_bytes {
                    self.limit_exceeded.store(true, Ordering::Release);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "postgres response exceeded wire byte limit",
                    )));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedPgStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_to_micros_drops_sub_microsecond_nanos() {
        let base = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("valid ts");
        for (input_ns, expected_ns) in [
            (0u32, 0u32),
            (400, 0),
            (500, 0),
            (600, 0),
            (999, 0),
            (1_234_567, 1_234_000),
            (999_999_999, 999_999_000),
        ] {
            let dt = base.replace_nanosecond(input_ns).expect("replace ns");
            let truncated = truncate_to_micros(dt);
            assert_eq!(truncated.nanosecond(), expected_ns, "input_ns={input_ns}");
        }
    }

    #[test]
    fn role_advisory_lock_key_is_deterministic_and_distinct() {
        let k1 = role_advisory_lock_key("agro_0123456789_billing");
        let k2 = role_advisory_lock_key("agro_0123456789_billing");
        let k3 = role_advisory_lock_key("agro_abcdef0123_billing");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn format_lock_timeout_sql_clamps_zero_to_1ms() {
        assert_eq!(
            format_lock_timeout_sql(DEFAULT_LOCK_TIMEOUT),
            "SET LOCAL lock_timeout = '3000ms'"
        );
        assert_eq!(
            format_lock_timeout_sql(Duration::from_millis(0)),
            "SET LOCAL lock_timeout = '1ms'"
        );
        assert_eq!(
            format_lock_timeout_sql(Duration::from_millis(250)),
            "SET LOCAL lock_timeout = '250ms'"
        );
        assert_eq!(
            format_lock_timeout_sql(Duration::from_secs(u64::MAX)),
            format!("SET LOCAL lock_timeout = '{}ms'", i32::MAX)
        );
    }
}
