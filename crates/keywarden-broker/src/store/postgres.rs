//! PostgreSQL [`Store`] driver using `tokio-postgres` and `rustls` (`verify-full`).

use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use keywarden_token::SpendOutcome;
use rustls::RootCertStore;
use time::OffsetDateTime;
use tokio::sync::{Mutex, RwLock};
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Config as PgConfig, NoTls, Row};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::error::BrokerError;

// Advisory lock keys. Both keys use `hashtext` of a fixed name, so keep them together here.
// - `keywarden_migrations`: session-level lock. `--migrate` runs in many pods and queue on it.
// - `keywarden_revocation_order`: transaction-level lock. Every writer of the `revocation`
//   table takes it (see `revocation_order_lock_cte!`).
const MIGRATION_LOCK_SQL: &str = "SELECT pg_advisory_lock(hashtext('keywarden_migrations'))";
const MIGRATION_UNLOCK_SQL: &str = "SELECT pg_advisory_unlock(hashtext('keywarden_migrations'))";
/// Transaction-level advisory lock that every writer of the `revocation` table takes before
/// the row id comes from the sequence. The lock lives until commit, so ids become visible in
/// id order. A node cursor that moves to the highest id seen then never skips a tombstone.
/// It is a CTE so a single statement takes the lock before `nextval` and before any row lock.
macro_rules! revocation_order_lock_cte {
    () => {
        "lk AS MATERIALIZED (SELECT pg_advisory_xact_lock(hashtext('keywarden_revocation_order')))"
    };
}

/// Preserves stored `child_pods`, `child_serials`, `approval_tokens` and `label_key` JSONB arrays
/// on concurrent grant updates (`$8::jsonb` is the incoming metadata).
macro_rules! merge_grant_metadata_sql {
    () => {
        merge_grant_metadata_sql!("$8")
    };
    ($param:literal) => {
        concat!(
            "CASE WHEN jsonb_typeof(", $param, "::jsonb) = 'object' THEN (",
            "CASE WHEN jsonb_typeof(metadata) = 'object' THEN metadata ELSE '{}'::jsonb END || ",
            $param, "::jsonb",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'child_pods') = 'array' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'child_pods') = 'array' ",
            "     THEN jsonb_build_object('child_pods', COALESCE( ",
            "       (SELECT jsonb_agg(elem ORDER BY first_ord) FROM ( ",
            "         SELECT elem, min(ord) AS first_ord FROM ( ",
            "           SELECT elem, ord FROM jsonb_array_elements(metadata->'child_pods') WITH ORDINALITY AS a(elem, ord) ",
            "           UNION ALL ",
            "           SELECT elem, ord + 1000000 FROM jsonb_array_elements(", $param, "::jsonb->'child_pods') WITH ORDINALITY AS b(elem, ord) ",
            "         ) u GROUP BY elem ",
            "       ) d), '[]'::jsonb)) ",
            "     WHEN jsonb_typeof(metadata->'child_pods') = 'array' ",
            "       AND NOT jsonb_exists(", $param, "::jsonb, 'child_pods') ",
            "     THEN jsonb_build_object('child_pods', metadata->'child_pods') ",
            "     ELSE '{}'::jsonb END ",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'child_serials') = 'array' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'child_serials') = 'array' ",
            "     THEN jsonb_build_object('child_serials', COALESCE( ",
            "       (SELECT jsonb_agg(elem ORDER BY first_ord) FROM ( ",
            "         SELECT elem, min(ord) AS first_ord FROM ( ",
            "           SELECT elem, ord FROM jsonb_array_elements(metadata->'child_serials') WITH ORDINALITY AS a(elem, ord) ",
            "           UNION ALL ",
            "           SELECT elem, ord + 1000000 FROM jsonb_array_elements(", $param, "::jsonb->'child_serials') WITH ORDINALITY AS b(elem, ord) ",
            "         ) u GROUP BY elem ",
            "       ) d), '[]'::jsonb)) ",
            "     WHEN jsonb_typeof(metadata->'child_serials') = 'array' ",
            "       AND NOT jsonb_exists(", $param, "::jsonb, 'child_serials') ",
            "     THEN jsonb_build_object('child_serials', metadata->'child_serials') ",
            "     ELSE '{}'::jsonb END ",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'approval_tokens') = 'array' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'approval_tokens') = 'array' ",
            "     THEN jsonb_build_object('approval_tokens', COALESCE( ",
            "       (SELECT jsonb_agg(elem ORDER BY first_ord) FROM ( ",
            "         SELECT elem, min(ord) AS first_ord FROM ( ",
            "           SELECT elem, ord FROM jsonb_array_elements(metadata->'approval_tokens') WITH ORDINALITY AS a(elem, ord) ",
            "           UNION ALL ",
            "           SELECT elem, ord + 1000000 FROM jsonb_array_elements(", $param, "::jsonb->'approval_tokens') WITH ORDINALITY AS b(elem, ord) ",
            "         ) u GROUP BY elem ",
            "       ) d), '[]'::jsonb)) ",
            "     WHEN jsonb_typeof(metadata->'approval_tokens') = 'array' ",
            "       AND NOT jsonb_exists(", $param, "::jsonb, 'approval_tokens') ",
            "     THEN jsonb_build_object('approval_tokens', metadata->'approval_tokens') ",
            "     ELSE '{}'::jsonb END ",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'label_key') = 'array' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'label_key') = 'array' ",
            "     THEN jsonb_build_object('label_key', COALESCE( ",
            "       (SELECT jsonb_agg(elem ORDER BY first_ord) FROM ( ",
            "         SELECT elem, min(ord) AS first_ord FROM ( ",
            "           SELECT elem, ord FROM jsonb_array_elements(metadata->'label_key') WITH ORDINALITY AS a(elem, ord) ",
            "           UNION ALL ",
            "           SELECT elem, ord + 1000000 FROM jsonb_array_elements(", $param, "::jsonb->'label_key') WITH ORDINALITY AS b(elem, ord) ",
            "         ) u GROUP BY elem ",
            "       ) d), '[]'::jsonb)) ",
            "     WHEN jsonb_typeof(metadata->'label_key') = 'array' ",
            "       AND NOT jsonb_exists(", $param, "::jsonb, 'label_key') ",
            "     THEN jsonb_build_object('label_key', metadata->'label_key') ",
            "     ELSE '{}'::jsonb END ",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'cert_expires_at') = 'number' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'cert_expires_at') = 'number' ",
            "     THEN jsonb_build_object('cert_expires_at', GREATEST((metadata->>'cert_expires_at')::bigint, (", $param, "::jsonb->>'cert_expires_at')::bigint)) ",
            "     ELSE '{}'::jsonb END ",
            " || CASE ",
            "     WHEN jsonb_typeof(metadata->'node_cert_expires_at') = 'object' ",
            "       AND jsonb_typeof(", $param, "::jsonb->'node_cert_expires_at') = 'object' ",
            "     THEN jsonb_build_object('node_cert_expires_at', COALESCE( ",
            "       (SELECT jsonb_object_agg(k, to_jsonb(max_v)) FROM ( ",
            "         SELECT k, max(v::bigint) AS max_v FROM ( ",
            "           SELECT key AS k, value AS v FROM jsonb_each_text(metadata->'node_cert_expires_at') ",
            "           UNION ALL ",
            "           SELECT key AS k, value AS v FROM jsonb_each_text(", $param, "::jsonb->'node_cert_expires_at') ",
            "         ) u WHERE v ~ '^[0-9]+$' GROUP BY k ",
            "       ) d), '{}'::jsonb)) ",
            "     WHEN jsonb_typeof(metadata->'node_cert_expires_at') = 'object' ",
            "       AND NOT jsonb_exists(", $param, "::jsonb, 'node_cert_expires_at') ",
            "     THEN jsonb_build_object('node_cert_expires_at', metadata->'node_cert_expires_at') ",
            "     ELSE '{}'::jsonb END ",
            ") ELSE ", $param, "::jsonb END"
        )
    };
}

/// Classifies a central nonce spend conflict (F-15).
///
/// On a retry after a transient database error (`is_retry == true`), an existing row whose
/// `grant_id` matches this attempt's `expected_grant_id` proves our earlier attempt committed
/// before the connection dropped and returns [`SpendOutcome::Spent`]. Any conflict with a
/// different `grant_id` or on a first attempt returns [`SpendOutcome::AlreadySpent`].
pub(crate) fn classify_spend_conflict(
    inserted: bool,
    prior_grant_id: Option<&str>,
    cancelled: bool,
    expected_grant_id: &str,
    is_retry: bool,
) -> SpendOutcome {
    if inserted {
        return SpendOutcome::Spent;
    }
    if let Some(existing_gid) = prior_grant_id {
        if is_retry && existing_gid == expected_grant_id {
            return SpendOutcome::Spent;
        }
        return SpendOutcome::AlreadySpent;
    }
    if cancelled {
        return SpendOutcome::Cancelled;
    }
    SpendOutcome::AlreadySpent
}
use crate::store::{
    AuditRecord, GrantChange, GrantEvent, GrantKind, GrantRecord, GrantState, GrantWrite,
    NewAuditRecord, NewGrantEvent, NewRevocation, NodeAttestationRecord, RevocationRecord, Store,
    MIGRATIONS_SQL,
};

/// Connect timeout applied to every new PostgreSQL connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for one query attempt, so a hung store never blocks callers.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// Sets both server timeouts on the current session. The broker sends this as a plain `SET`
/// after each connect, never as a startup `options` parameter: PgBouncer rejects unknown startup
/// parameters. A session-mode pooler keeps the `SET` on the pinned server connection.
fn session_timeouts_sql(lock_ms: u64, statement_ms: u64) -> String {
    format!("SET lock_timeout = {lock_ms}; SET statement_timeout = {statement_ms}")
}

/// Server-side `lock_timeout` in milliseconds for every broker session. A revoke that holds the
/// global revocation lock and waits for a grant row lock gives up here, so the lock is freed.
/// It is below `QUERY_TIMEOUT`: the client timeout cannot stop the statement on the server.
const SERVER_LOCK_TIMEOUT_MS: u64 = 5_000;
/// Server-side `statement_timeout` in milliseconds for every broker session. It bounds the whole
/// statement and stays below `QUERY_TIMEOUT`, so the server always stops before the client does.
const SERVER_STATEMENT_TIMEOUT_MS: u64 = 8_000;

/// TLS configuration mode for [`PostgresConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostgresTlsMode {
    /// Enforce TLS with full certificate chain and hostname verification (`verify-full`).
    VerifyFull {
        /// Path to PEM-encoded CA certificate bundle.
        ca_cert_path: PathBuf,
    },
    /// Disable TLS (only for local development or loopback tests).
    Disable,
}

/// Configuration for [`PostgresStore`].
#[derive(Debug, Clone)]
pub struct PostgresConfig {
    /// PostgreSQL connection string (`postgres://...` or key=value format).
    pub dsn: String,
    /// TLS verification mode.
    pub tls: PostgresTlsMode,
    /// Maximum connection attempts per operation on transient errors.
    pub max_retries: usize,
    /// Base backoff delay between retries.
    pub retry_base_delay: Duration,
}

impl PostgresConfig {
    /// Creates a `verify-full` TLS PostgreSQL configuration with default retries.
    #[must_use]
    pub fn verify_full(dsn: impl Into<String>, ca_cert_path: impl Into<PathBuf>) -> Self {
        Self {
            dsn: dsn.into(),
            tls: PostgresTlsMode::VerifyFull {
                ca_cert_path: ca_cert_path.into(),
            },
            max_retries: 3,
            retry_base_delay: Duration::from_millis(50),
        }
    }

    /// Creates a non-TLS PostgreSQL configuration for local test databases.
    #[must_use]
    pub fn without_tls(dsn: impl Into<String>) -> Self {
        Self {
            dsn: dsn.into(),
            tls: PostgresTlsMode::Disable,
            max_retries: 3,
            retry_base_delay: Duration::from_millis(50),
        }
    }
}

/// PostgreSQL [`Store`] with `rustls` TLS (`verify-full`) and automatic reconnect.
pub struct PostgresStore {
    cfg: PostgresConfig,
    pg_config: PgConfig,
    tls_connector: Option<MakeRustlsConnect>,
    client: Mutex<Option<Arc<Client>>>,
    /// Coordinates single-statement queries (shared read lock) with explicit multi-statement
    /// transactions (exclusive write lock) on the shared connection.
    tx_lock: RwLock<()>,
    /// Set while an explicit transaction is open on `client`; if a task is cancelled before
    /// `COMMIT`/`ROLLBACK` completes, `get_client` discards the dirty connection.
    tx_dirty: AtomicBool,
}

impl fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresStore")
            .field("tls", &self.cfg.tls)
            .field("max_retries", &self.cfg.max_retries)
            .finish()
    }
}

impl PostgresStore {
    /// Creates a [`PostgresStore`] and validates its TLS configuration.
    pub fn new(cfg: PostgresConfig) -> Result<Self, BrokerError> {
        let mut pg_config: PgConfig = cfg
            .dsn
            .parse()
            .map_err(|e| BrokerError::Config(format!("invalid PostgreSQL DSN: {e}")))?;
        pg_config.connect_timeout(CONNECT_TIMEOUT);
        if matches!(cfg.tls, PostgresTlsMode::VerifyFull { .. }) {
            if pg_config.get_ssl_mode() == SslMode::Disable {
                return Err(BrokerError::Config(
                    "PostgreSQL DSN sets sslmode=disable but TLS verify-full is required"
                        .to_owned(),
                ));
            }
            pg_config.ssl_mode(SslMode::Require);
        }
        let tls_connector = match &cfg.tls {
            PostgresTlsMode::VerifyFull { ca_cert_path } => {
                Some(build_rustls_connector(ca_cert_path)?)
            }
            PostgresTlsMode::Disable => None,
        };
        Ok(Self {
            cfg,
            pg_config,
            tls_connector,
            client: Mutex::new(None),
            tx_lock: RwLock::new(()),
            tx_dirty: AtomicBool::new(false),
        })
    }

    /// Connects immediately and applies all bundled schema migrations.
    pub async fn connect_and_migrate(cfg: PostgresConfig) -> Result<Self, BrokerError> {
        let store = Self::new(cfg)?;
        store.apply_migrations().await?;
        Ok(store)
    }

    /// Runs all bundled idempotent schema migrations in order.
    pub async fn apply_migrations(&self) -> Result<(), BrokerError> {
        let client = self.get_client().await?;
        // Migrations queue on the advisory lock and may run long: lift the server timeouts for
        // this step and restore the session defaults at the end.
        client
            .batch_execute(&session_timeouts_sql(0, 0))
            .await
            .map_err(|e| self.classify_pg_error(e))?;
        // Session-level advisory lock: concurrent `--migrate` runs (one per pod)
        // queue here and never race on DDL statements.
        client
            .batch_execute(MIGRATION_LOCK_SQL)
            .await
            .map_err(|e| self.classify_pg_error(e))?;
        let mut result = Ok(());
        for sql in MIGRATIONS_SQL {
            if let Err(e) = client.batch_execute(sql).await {
                result = Err(self.classify_pg_error(e));
                break;
            }
        }
        let unlock = client
            .batch_execute(MIGRATION_UNLOCK_SQL)
            .await
            .map_err(|e| self.classify_pg_error(e));
        let restore = client
            .batch_execute(&session_timeouts_sql(
                SERVER_LOCK_TIMEOUT_MS,
                SERVER_STATEMENT_TIMEOUT_MS,
            ))
            .await
            .map_err(|e| self.classify_pg_error(e));
        result.and(unlock).and(restore)
    }

    async fn get_client(&self) -> Result<Arc<Client>, BrokerError> {
        let mut guard = self.client.lock().await;
        if self.tx_dirty.swap(false, Ordering::AcqRel) {
            *guard = None;
        }
        if let Some(ref existing) = *guard {
            if !existing.is_closed() {
                return Ok(Arc::clone(existing));
            }
        }
        let fresh = self.dial().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn reset_client(&self) {
        let mut guard = self.client.lock().await;
        *guard = None;
    }

    async fn dial(&self) -> Result<Arc<Client>, BrokerError> {
        // The outer timeout also covers TLS handshake and authentication.
        let connect_err = |e: tokio_postgres::Error| {
            BrokerError::StoreUnavailable(format!("postgres connect failed: {e}"))
        };
        let timeout_err = || BrokerError::StoreUnavailable("postgres connect timed out".to_owned());
        let client = if let Some(ref tls) = self.tls_connector {
            let (client, connection) =
                tokio::time::timeout(CONNECT_TIMEOUT * 2, self.pg_config.connect(tls.clone()))
                    .await
                    .map_err(|_| timeout_err())?
                    .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        } else {
            let (client, connection) =
                tokio::time::timeout(CONNECT_TIMEOUT * 2, self.pg_config.connect(NoTls))
                    .await
                    .map_err(|_| timeout_err())?
                    .map_err(connect_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        };
        // Every new connection, including each reconnect, applies the server timeouts first.
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            client.batch_execute(&session_timeouts_sql(
                SERVER_LOCK_TIMEOUT_MS,
                SERVER_STATEMENT_TIMEOUT_MS,
            )),
        )
        .await
        .map_err(|_| timeout_err())?
        .map_err(connect_err)?;
        Ok(Arc::new(client))
    }

    fn classify_pg_error(&self, err: tokio_postgres::Error) -> BrokerError {
        if err.is_closed() {
            return BrokerError::StoreUnavailable(format!("postgres connection closed: {err}"));
        }
        if let Some(code) = err.code() {
            if code.code().starts_with("22") {
                return BrokerError::StoreData(format!(
                    "postgres data error ({}): {err}",
                    code.code()
                ));
            }
            let transient = matches!(
                *code,
                SqlState::CONNECTION_EXCEPTION
                    | SqlState::CONNECTION_FAILURE
                    | SqlState::SQLCLIENT_UNABLE_TO_ESTABLISH_SQLCONNECTION
                    | SqlState::SQLSERVER_REJECTED_ESTABLISHMENT_OF_SQLCONNECTION
                    | SqlState::ADMIN_SHUTDOWN
                    | SqlState::CRASH_SHUTDOWN
                    | SqlState::CANNOT_CONNECT_NOW
                    | SqlState::READ_ONLY_SQL_TRANSACTION
                    | SqlState::LOCK_NOT_AVAILABLE
                    | SqlState::QUERY_CANCELED
                    | SqlState::T_R_SERIALIZATION_FAILURE
                    | SqlState::T_R_DEADLOCK_DETECTED
            );
            if transient {
                return BrokerError::StoreUnavailable(format!("transient postgres error: {err}"));
            }
            return BrokerError::Store(format!("postgres error ({}): {err}", code.code()));
        }
        BrokerError::StoreUnavailable(format!("postgres transport error: {err}"))
    }

    /// Explains why a guarded grant update matched no row: a missing row is a store error,
    /// a row that is no longer active is a [`BrokerError::GrantConflict`].
    async fn missing_or_conflict(&self, client: Arc<Client>, grant_id: &str) -> BrokerError {
        match client
            .query_opt("SELECT state FROM \"grant\" WHERE id = $1", &[&grant_id])
            .await
        {
            Ok(Some(row)) => {
                let state: String = row.get("state");
                BrokerError::GrantConflict(format!(
                    "grant '{grant_id}' is {state} and cannot be updated"
                ))
            }
            Ok(None) => BrokerError::Store(format!("grant '{grant_id}' not found")),
            Err(e) => self.classify_pg_error(e),
        }
    }

    async fn run_with_retry<T, F, Fut>(&self, mut f: F) -> Result<T, BrokerError>
    where
        F: FnMut(Arc<Client>) -> Fut,
        Fut: std::future::Future<Output = Result<T, BrokerError>>,
    {
        self.run_with_retry_attempt(|client, _attempt| f(client))
            .await
    }

    async fn run_with_retry_attempt<T, F, Fut>(&self, mut f: F) -> Result<T, BrokerError>
    where
        F: FnMut(Arc<Client>, usize) -> Fut,
        Fut: std::future::Future<Output = Result<T, BrokerError>>,
    {
        let attempts = self.cfg.max_retries.max(1);
        for attempt in 1..=attempts {
            let outcome = {
                let _tx_read = self.tx_lock.read().await;
                let client = self.get_client().await?;
                match tokio::time::timeout(QUERY_TIMEOUT, f(client, attempt)).await {
                    Ok(res) => res,
                    Err(_) => Err(BrokerError::StoreUnavailable(
                        "postgres query timed out".to_owned(),
                    )),
                }
            };
            match outcome {
                Ok(v) => return Ok(v),
                Err(err) if err.is_retryable() && attempt < attempts => {
                    self.reset_client().await;
                    let shift = u32::try_from(attempt - 1).unwrap_or(4).min(4);
                    tokio::time::sleep(self.cfg.retry_base_delay.saturating_mul(1u32 << shift))
                        .await;
                }
                Err(err) => {
                    if err.is_retryable() {
                        self.reset_client().await;
                    }
                    return Err(err);
                }
            }
        }
        Err(BrokerError::StoreUnavailable(
            "postgres retry budget exhausted".to_owned(),
        ))
    }

    /// Runs an explicit transaction under `tx_lock.write()`, acquiring `keywarden_revocation_order`
    /// in an earlier statement of the transaction so the subsequent DML sees a fresh MVCC snapshot
    /// after any racing writer commits (R4).
    async fn run_with_retry_revocation_tx<T, F, Fut>(&self, mut f: F) -> Result<T, BrokerError>
    where
        F: FnMut(Arc<Client>) -> Fut,
        Fut: std::future::Future<Output = Result<T, BrokerError>>,
    {
        let attempts = self.cfg.max_retries.max(1);
        for attempt in 1..=attempts {
            let outcome = {
                let _tx_write = self.tx_lock.write().await;
                let client = self.get_client().await?;
                self.tx_dirty.store(true, Ordering::Release);
                let tx_fut = async {
                    client
                        .batch_execute(
                            "BEGIN; SELECT pg_advisory_xact_lock(hashtext('keywarden_revocation_order'))",
                        )
                        .await
                        .map_err(|e| self.classify_pg_error(e))?;
                    match f(Arc::clone(&client)).await {
                        Ok(val) => {
                            client
                                .batch_execute("COMMIT")
                                .await
                                .map_err(|e| self.classify_pg_error(e))?;
                            self.tx_dirty.store(false, Ordering::Release);
                            Ok(val)
                        }
                        Err(err) => {
                            if client.batch_execute("ROLLBACK").await.is_ok() {
                                self.tx_dirty.store(false, Ordering::Release);
                            }
                            Err(err)
                        }
                    }
                };
                match tokio::time::timeout(QUERY_TIMEOUT, tx_fut).await {
                    Ok(res) => res,
                    Err(_) => Err(BrokerError::StoreUnavailable(
                        "postgres transaction timed out".to_owned(),
                    )),
                }
            };
            match outcome {
                Ok(v) => return Ok(v),
                Err(err) if err.is_retryable() && attempt < attempts => {
                    self.reset_client().await;
                    let shift = u32::try_from(attempt - 1).unwrap_or(4).min(4);
                    tokio::time::sleep(self.cfg.retry_base_delay.saturating_mul(1u32 << shift))
                        .await;
                }
                Err(err) => {
                    if err.is_retryable() {
                        self.reset_client().await;
                    }
                    return Err(err);
                }
            }
        }
        Err(BrokerError::StoreUnavailable(
            "postgres retry budget exhausted".to_owned(),
        ))
    }

    async fn spend_in_table(
        &self,
        table: &str,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        // Single atomic statement on the pooled client: insert unless cancelled,
        // and report what was already there, so no per-call connection is needed.
        // On a retry after a transient connection drop (attempt > 1), compare the
        // stored grant_id against this attempt's grant_id so an already-committed
        // insert is treated as Spent rather than AlreadySpent (F-15).
        let sql = format!(
            "WITH cancelled AS (SELECT 1 FROM approval_cancel WHERE jti = $1), \
             prior AS (SELECT grant_id FROM {table} WHERE jti = $1), \
             ins AS ( \
               INSERT INTO {table} (jti, grant_id, spent_at) \
               SELECT $1, $2, $3 \
               WHERE NOT EXISTS (SELECT 1 FROM cancelled) \
               ON CONFLICT (jti) DO NOTHING RETURNING 1) \
             SELECT (SELECT count(*) FROM ins) AS inserted, \
                    (SELECT grant_id FROM prior LIMIT 1) AS prior_grant_id, \
                    EXISTS (SELECT 1 FROM cancelled) AS cancelled"
        );
        let lookup_sql = format!("SELECT grant_id FROM {table} WHERE jti = $1");
        self.run_with_retry_attempt(|client, attempt| {
            let sql = sql.clone();
            let lookup_sql = lookup_sql.clone();
            async move {
                let row = client
                    .query_one(&sql, &[&jti, &grant_id, &at])
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                let inserted: i64 = row.get("inserted");
                let prior_grant_id: Option<String> = row.get("prior_grant_id");
                let cancelled: bool = row.get("cancelled");
                let is_retry = attempt > 1;
                if inserted > 0 {
                    return Ok(SpendOutcome::Spent);
                }
                if let Some(ref existing_gid) = prior_grant_id {
                    return Ok(classify_spend_conflict(
                        false,
                        Some(existing_gid.as_str()),
                        cancelled,
                        grant_id,
                        is_retry,
                    ));
                }
                if cancelled {
                    return Ok(SpendOutcome::Cancelled);
                }
                if is_retry {
                    let existing = client
                        .query_opt(&lookup_sql, &[&jti])
                        .await
                        .map_err(|e| self.classify_pg_error(e))?
                        .map(|r| r.get::<_, String>("grant_id"));
                    return Ok(classify_spend_conflict(
                        false,
                        existing.as_deref(),
                        false,
                        grant_id,
                        true,
                    ));
                }
                Ok(SpendOutcome::AlreadySpent)
            }
        })
        .await
    }
}

fn build_rustls_connector(ca_cert_path: &PathBuf) -> Result<MakeRustlsConnect, BrokerError> {
    let file = File::open(ca_cert_path).map_err(|e| {
        BrokerError::Config(format!(
            "failed to open PostgreSQL CA file '{}': {e}",
            ca_cert_path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut roots = RootCertStore::empty();
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BrokerError::Config(format!("invalid PEM in PostgreSQL CA file: {e}")))?;
    if certs.is_empty() {
        return Err(BrokerError::Config(
            "PostgreSQL CA file contains no certificates".to_owned(),
        ));
    }
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(BrokerError::Config(
            "PostgreSQL CA file contains no valid certificates".to_owned(),
        ));
    }

    let provider = rustls::crypto::ring::default_provider();
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Config(format!("rustls protocol config error: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_cfg))
}

fn serials_to_i64(serials: &[u64]) -> Vec<i64> {
    serials.iter().map(|s| *s as i64).collect()
}

fn serials_from_i64(serials: Vec<i64>) -> Vec<u64> {
    serials.into_iter().map(|s| s as u64).collect()
}

fn row_to_grant(row: &Row) -> Result<GrantRecord, BrokerError> {
    let kind_raw: String = row.get("kind");
    let state_raw: String = row.get("state");
    let serials_raw: Vec<i64> = row.get("serials");
    Ok(GrantRecord {
        id: row.get("id"),
        kind: GrantKind::parse(&kind_raw)?,
        pod: row.get("pod"),
        session: row.get("session"),
        principal: row.get("principal"),
        key_fingerprint: row.get("key_fingerprint"),
        nodes: row.get("nodes"),
        first_grant_at: row.get("first_grant_at"),
        expires_at: row.get("expires_at"),
        state: GrantState::parse(&state_raw)?,
        approver: row.get("approver"),
        issuer: row.get("issuer"),
        serials: serials_from_i64(serials_raw),
        metadata: row.get("metadata"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn row_to_revocation(row: &Row) -> RevocationRecord {
    let serial: Option<i64> = row.get("serial");
    RevocationRecord {
        user: None,
        id: row.get("id"),
        tombstone_id: row.get("tombstone_id"),
        serial: serial.map(|s| s as u64),
        grant_id: row.get("grant_id"),
        pod: row.get("pod"),
        nodes: row.get("nodes"),
        reason: row.get("reason"),
        created_at: row.get("created_at"),
    }
}

fn row_to_attestation(row: &Row) -> NodeAttestationRecord {
    NodeAttestationRecord {
        node: row.get("node"),
        token: row.get("token"),
        ca_fingerprint: row.get("ca_fingerprint"),
        attested_at: row.get("attested_at"),
        expires_at: row.get("expires_at"),
        sshd_config_ok: row.get("sshd_config_ok"),
        revoked_keys_readable: row.get("revoked_keys_readable"),
        loopback_test_ok: row.get("loopback_test_ok"),
        updated_at: row.get("updated_at"),
    }
}

impl PostgresStore {
    /// The active grants of `kind` with `key` in their metadata, oldest first.
    async fn active_grants_with(
        &self,
        key: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        let kind_str = kind.as_str();
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE kind = $1 AND state = 'active' AND expires_at > $2 \
                       AND jsonb_exists(metadata, $3) \
                     ORDER BY created_at ASC",
                    &[&kind_str, &now, &key],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }
}

#[async_trait]
impl Store for PostgresStore {
    async fn ping(&self) -> Result<(), BrokerError> {
        self.run_with_retry(|client| async move {
            client
                .simple_query("SELECT 1")
                .await
                .map(|_| ())
                .map_err(|e| self.classify_pg_error(e))
        })
        .await
    }

    async fn spend_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.spend_in_table("approval_spent", jti, grant_id, at)
            .await
    }

    async fn spend_shadow_nonce(
        &self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.spend_in_table("shadow_approval_spent", jti, grant_id, at)
            .await
    }

    async fn spend_t3_ssh_nonce(
        &self,
        scope: &str,
        decided_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, BrokerError> {
        self.run_with_retry_attempt(|client, attempt| async move {
            // The upsert locks the scope row and returns its latest committed value,
            // even if a denial committed after the snapshot of this statement.
            let row = client
                .query_one(
                    "WITH scope AS (
                    INSERT INTO t3_ssh_decision_scope AS existing (scope) VALUES ($1)
                    ON CONFLICT (scope) DO UPDATE SET denied_at = existing.denied_at
                    RETURNING denied_at
                 ), validity AS MATERIALIZED (
                    SELECT denied_at, clock_timestamp() < $6 AS fresh FROM scope
                 ), cancelled AS (
                    SELECT 1 FROM validity WHERE denied_at >= $2
                    UNION ALL SELECT 1 FROM approval_cancel WHERE jti = $3
                 ), ins AS (
                    INSERT INTO approval_spent (jti, grant_id, spent_at)
                    SELECT $3, $4, $5 FROM validity
                    WHERE fresh AND NOT EXISTS (SELECT 1 FROM cancelled)
                    ON CONFLICT (jti) DO NOTHING RETURNING 1
                 )
                 SELECT EXISTS (SELECT 1 FROM ins) AS spent,
                        EXISTS (SELECT 1 FROM cancelled) AS cancelled,
                        (SELECT fresh FROM validity) AS fresh",
                    &[&scope, &decided_at, &jti, &grant_id, &at, &expires_at],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            if !row.get::<_, bool>("fresh") {
                return Err(keywarden_token::TokenError::Expired.into());
            }
            if row.get("spent") {
                return Ok(SpendOutcome::Spent);
            }
            let is_retry = attempt > 1;
            let prior = client
                .query_opt(
                    "SELECT grant_id FROM approval_spent WHERE jti = $1",
                    &[&jti],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?
                .map(|r| r.get::<_, String>("grant_id"));
            if prior.is_some() {
                return Ok(classify_spend_conflict(
                    false,
                    prior.as_deref(),
                    false,
                    grant_id,
                    is_retry,
                ));
            }
            if row.get::<_, bool>("cancelled") {
                return Ok(SpendOutcome::Cancelled);
            }
            Ok(SpendOutcome::AlreadySpent)
        })
        .await
    }

    async fn deny_t3_ssh(
        &self,
        scope: &str,
        decided_at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        self.run_with_retry(|client| async move {
            client.execute(
                "INSERT INTO t3_ssh_decision_scope AS existing (scope, denied_at) VALUES ($1, $2)
                 ON CONFLICT (scope) DO UPDATE SET denied_at = GREATEST(existing.denied_at, EXCLUDED.denied_at)",
                &[&scope, &decided_at],
            ).await.map_err(|e| self.classify_pg_error(e))?;
            Ok(())
        }).await
    }

    async fn cancel_nonce(
        &self,
        jti: &str,
        reason: &str,
        at: OffsetDateTime,
    ) -> Result<(), BrokerError> {
        self.run_with_retry(|client| async move {
            client
                .execute(
                    "INSERT INTO approval_cancel (jti, cancelled_at, reason) \
                     VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING",
                    &[&jti, &at, &reason],
                )
                .await
                .map(|_| ())
                .map_err(|e| self.classify_pg_error(e))
        })
        .await
    }

    async fn insert_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        let kind = grant.kind.as_str();
        let state = grant.state.as_str();
        let serials = serials_to_i64(&grant.serials);
        self.run_with_retry(|client| {
            let serials = serials.clone();
            async move {
                client
                    .execute(
                        "INSERT INTO \"grant\" \
                         (id, kind, pod, session, principal, key_fingerprint, nodes, \
                          first_grant_at, expires_at, state, approver, issuer, serials, \
                          metadata, created_at, updated_at) \
                         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
                        &[
                            &grant.id,
                            &kind,
                            &grant.pod,
                            &grant.session,
                            &grant.principal,
                            &grant.key_fingerprint,
                            &grant.nodes,
                            &grant.first_grant_at,
                            &grant.expires_at,
                            &state,
                            &grant.approver,
                            &grant.issuer,
                            &serials,
                            &grant.metadata,
                            &grant.created_at,
                            &grant.updated_at,
                        ],
                    )
                    .await
                    .map(|_| ())
                    .map_err(|e| self.classify_pg_error(e))
            }
        })
        .await
    }

    async fn update_grant(&self, grant: &GrantRecord) -> Result<(), BrokerError> {
        let state = grant.state.as_str();
        let serials = serials_to_i64(&grant.serials);
        self.run_with_retry(|client| {
            let serials = serials.clone();
            async move {
                let updated = client
                    .execute(
                        concat!(
                            "UPDATE \"grant\" \
                             SET principal = $2, key_fingerprint = $3, nodes = $4, \
                                 expires_at = $5, state = $6, \
                                 serials = ARRAY(SELECT x FROM unnest(serials || $7::bigint[]) \
                                     WITH ORDINALITY AS t(x, o) GROUP BY x ORDER BY min(o)), \
                                 metadata = ",
                            merge_grant_metadata_sql!(),
                            ", updated_at = $9 \
                             WHERE id = $1 AND (state = 'active' OR $6 = 'revoked')"
                        ),
                        &[
                            &grant.id,
                            &grant.principal,
                            &grant.key_fingerprint,
                            &grant.nodes,
                            &grant.expires_at,
                            &state,
                            &serials,
                            &grant.metadata,
                            &grant.updated_at,
                        ],
                    )
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                if updated == 0 {
                    return Err(self
                        .missing_or_conflict(Arc::clone(&client), &grant.id)
                        .await);
                }
                Ok(())
            }
        })
        .await
    }

    async fn get_active_grant(
        &self,
        pod: &str,
        session: &str,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        let kind_str = kind.as_str();
        self.run_with_retry(|client| async move {
            let row = client
                .query_opt(
                    "SELECT * FROM \"grant\" \
                     WHERE pod = $1 AND session = $2 AND kind = $3 \
                       AND state = 'active' AND expires_at > $4 \
                     ORDER BY created_at DESC LIMIT 1",
                    &[&pod, &session, &kind_str, &now],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            row.as_ref().map(row_to_grant).transpose()
        })
        .await
    }

    async fn get_grant(&self, grant_id: &str) -> Result<Option<GrantRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let row = client
                .query_opt("SELECT * FROM \"grant\" WHERE id = $1", &[&grant_id])
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            row.as_ref().map(row_to_grant).transpose()
        })
        .await
    }

    async fn list_active_grants_for_pod(
        &self,
        pod: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE pod = $1 AND state = 'active' AND expires_at > $2 \
                     ORDER BY created_at ASC",
                    &[&pod, &now],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn list_active_grants(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE state = 'active' AND expires_at > $1 \
                     ORDER BY created_at ASC",
                    &[&now],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn list_active_db_read_grants_for_target(
        &self,
        pod: &str,
        tenant: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE kind = 'db-read' \
                       AND state = 'active' \
                       AND expires_at > $3 \
                       AND $2 = ANY(nodes) \
                       AND ( \
                         pod = $1 \
                         OR ( \
                           jsonb_typeof(metadata->'child_pods') = 'array' \
                           AND EXISTS ( \
                             SELECT 1 FROM jsonb_array_elements(metadata->'child_pods') AS cp \
                             WHERE cp->>'pod' = $1 \
                                OR (jsonb_typeof(cp) = 'string' AND cp #>> '{}' = $1) \
                           ) \
                         ) \
                       ) \
                     ORDER BY created_at ASC",
                    &[&pod, &tenant, &now],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn list_active_scoped_grants(
        &self,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.active_grants_with("grant_scope", kind, now).await
    }

    async fn list_active_label_grants(
        &self,
        kind: GrantKind,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.active_grants_with("label_key", kind, now).await
    }

    async fn list_ended_label_grants(
        &self,
        now: OffsetDateTime,
        since: OffsetDateTime,
        after_id: &str,
        limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE id > $1 \
                       AND (kind = 'metrics-scrape' OR jsonb_exists(metadata, 'label_key')) \
                       AND ((state <> 'active' AND updated_at >= $3) \
                            OR (state = 'active' AND expires_at <= $2 AND expires_at >= $3)) \
                     ORDER BY id ASC LIMIT $4",
                    &[&after_id, &now, &since, &limit],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn list_ended_db_read_grants(
        &self,
        min_expires_at: OffsetDateTime,
        after_id: &str,
        limit: usize,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM \"grant\" \
                     WHERE id > $1 \
                       AND kind = 'db-read' \
                       AND state <> 'active' \
                       AND expires_at >= $2 \
                     ORDER BY id ASC LIMIT $3",
                    &[&after_id, &min_expires_at, &limit],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn count_active_grants_by_kind(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<(GrantKind, u64)>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT kind, COUNT(*)::BIGINT AS cnt FROM \"grant\" \
                     WHERE state = 'active' AND expires_at > $1 \
                     GROUP BY kind",
                    &[&now],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let kind_str: String = row.get("kind");
                let cnt: i64 = row.get("cnt");
                out.push((
                    GrantKind::parse(&kind_str)?,
                    u64::try_from(cnt).unwrap_or(0),
                ));
            }
            Ok(out)
        })
        .await
    }

    async fn mark_grants_revoked(
        &self,
        pod: &str,
        session: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = match session {
                Some(sess) => {
                    client
                        .query(
                            "UPDATE \"grant\" SET state = 'revoked', updated_at = $3 \
                             WHERE pod = $1 AND session = $2 AND state = 'active' \
                             RETURNING *",
                            &[&pod, &sess, &at],
                        )
                        .await
                }
                None => {
                    client
                        .query(
                            "UPDATE \"grant\" SET state = 'revoked', updated_at = $2 \
                             WHERE pod = $1 AND state = 'active' \
                             RETURNING *",
                            &[&pod, &at],
                        )
                        .await
                }
            }
            .map_err(|e| self.classify_pg_error(e))?;
            rows.iter().map(row_to_grant).collect()
        })
        .await
    }

    async fn mark_grants_revoked_by_ids(
        &self,
        grant_ids: &[String],
        at: OffsetDateTime,
    ) -> Result<Vec<GrantRecord>, BrokerError> {
        if grant_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = grant_ids.to_vec();
        self.run_with_retry(|client| {
            let ids = ids.clone();
            async move {
                let rows = client
                    .query(
                        "UPDATE \"grant\" SET state = 'revoked', updated_at = $2 \
                         WHERE id = ANY($1::text[]) AND state = 'active' \
                         RETURNING *",
                        &[&ids, &at],
                    )
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                rows.iter().map(row_to_grant).collect()
            }
        })
        .await
    }

    async fn append_grant_event(&self, event: &NewGrantEvent) -> Result<GrantEvent, BrokerError> {
        self.run_with_retry(|client| async move {
            let row = client
                .query_one(
                    "INSERT INTO grant_event (grant_id, event_type, actor, details, created_at) \
                     VALUES ($1, $2, $3, $4, $5) \
                     RETURNING id, grant_id, event_type, actor, details, created_at",
                    &[
                        &event.grant_id,
                        &event.event_type,
                        &event.actor,
                        &event.details,
                        &event.created_at,
                    ],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(GrantEvent {
                id: row.get("id"),
                grant_id: row.get("grant_id"),
                event_type: row.get("event_type"),
                actor: row.get("actor"),
                details: row.get("details"),
                created_at: row.get("created_at"),
            })
        })
        .await
    }

    async fn list_grant_events(&self, grant_id: &str) -> Result<Vec<GrantEvent>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT id, grant_id, event_type, actor, details, created_at \
                     FROM grant_event WHERE grant_id = $1 ORDER BY id ASC",
                    &[&grant_id],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(rows
                .into_iter()
                .map(|row| GrantEvent {
                    id: row.get("id"),
                    grant_id: row.get("grant_id"),
                    event_type: row.get("event_type"),
                    actor: row.get("actor"),
                    details: row.get("details"),
                    created_at: row.get("created_at"),
                })
                .collect())
        })
        .await
    }

    async fn record_revocation(
        &self,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        let serial = revocation.serial.map(|s| s as i64);
        self.run_with_retry(|client| async move {
            if let Some(ref tid) = revocation.tombstone_id {
                let inserted = client
                    .query_opt(
                        concat!(
                            "WITH ",
                            revocation_order_lock_cte!(),
                            " \
                             INSERT INTO revocation \
                             (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                             SELECT $1::text, $2::bigint, $3::text, $4::text, $5::text[], \
                                    $6::text, $7::timestamptz FROM lk \
                             ON CONFLICT (tombstone_id) DO NOTHING \
                             RETURNING *"
                        ),
                        &[
                            tid,
                            &serial,
                            &revocation.grant_id,
                            &revocation.pod,
                            &revocation.nodes,
                            &revocation.reason,
                            &revocation.created_at,
                        ],
                    )
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                if let Some(row) = inserted {
                    return Ok(row_to_revocation(&row));
                }
                let existing = client
                    .query_one("SELECT * FROM revocation WHERE tombstone_id = $1", &[tid])
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                return Ok(row_to_revocation(&existing));
            }
            let row = client
                .query_one(
                    concat!(
                        "WITH ",
                        revocation_order_lock_cte!(),
                        " \
                         INSERT INTO revocation \
                         (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                         SELECT NULL, $1::bigint, $2::text, $3::text, $4::text[], \
                                $5::text, $6::timestamptz FROM lk \
                         RETURNING *"
                    ),
                    &[
                        &serial,
                        &revocation.grant_id,
                        &revocation.pod,
                        &revocation.nodes,
                        &revocation.reason,
                        &revocation.created_at,
                    ],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(row_to_revocation(&row))
        })
        .await
    }

    async fn list_revocations_after(
        &self,
        last_id: i64,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM revocation WHERE id > $1 ORDER BY id ASC",
                    &[&last_id],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(rows.iter().map(row_to_revocation).collect())
        })
        .await
    }

    async fn list_revocations_after_limited(
        &self,
        last_id: i64,
        limit: usize,
    ) -> Result<Vec<RevocationRecord>, BrokerError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.run_with_retry(|client| async move {
            let rows = client
                .query(
                    "SELECT * FROM revocation WHERE id > $1 ORDER BY id ASC LIMIT $2",
                    &[&last_id, &limit],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(rows.iter().map(row_to_revocation).collect())
        })
        .await
    }

    async fn prune_revocations_before(&self, cutoff: OffsetDateTime) -> Result<u64, BrokerError> {
        const PRUNE_BATCH_SIZE: i64 = 1000;
        const PRUNE_BATCH_SIZE_U64: u64 = 1000;
        let mut total_deleted: u64 = 0;
        loop {
            let deleted = self
                .run_with_retry(|client| async move {
                    client
                        .execute(
                            "DELETE FROM revocation \
                             WHERE id IN ( \
                                 SELECT id FROM revocation \
                                 WHERE created_at < $1 \
                                 ORDER BY id ASC \
                                 LIMIT $2 \
                             )",
                            &[&cutoff, &PRUNE_BATCH_SIZE],
                        )
                        .await
                        .map_err(|e| self.classify_pg_error(e))
                })
                .await?;
            total_deleted = total_deleted.saturating_add(deleted);
            if deleted < PRUNE_BATCH_SIZE_U64 {
                break;
            }
        }
        Ok(total_deleted)
    }

    async fn upsert_node_attestation(
        &self,
        attestation: &NodeAttestationRecord,
    ) -> Result<(), BrokerError> {
        self.run_with_retry(|client| async move {
            client
                .execute(
                    "INSERT INTO node_attest \
                     (node, token, ca_fingerprint, attested_at, expires_at, \
                      sshd_config_ok, revoked_keys_readable, loopback_test_ok, updated_at) \
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) \
                     ON CONFLICT (node) DO UPDATE SET \
                       token = EXCLUDED.token, \
                       ca_fingerprint = EXCLUDED.ca_fingerprint, \
                       attested_at = EXCLUDED.attested_at, \
                       expires_at = EXCLUDED.expires_at, \
                       sshd_config_ok = EXCLUDED.sshd_config_ok, \
                       revoked_keys_readable = EXCLUDED.revoked_keys_readable, \
                       loopback_test_ok = EXCLUDED.loopback_test_ok, \
                       updated_at = EXCLUDED.updated_at",
                    &[
                        &attestation.node,
                        &attestation.token,
                        &attestation.ca_fingerprint,
                        &attestation.attested_at,
                        &attestation.expires_at,
                        &attestation.sshd_config_ok,
                        &attestation.revoked_keys_readable,
                        &attestation.loopback_test_ok,
                        &attestation.updated_at,
                    ],
                )
                .await
                .map(|_| ())
                .map_err(|e| self.classify_pg_error(e))
        })
        .await
    }

    async fn get_node_attestation(
        &self,
        node: &str,
    ) -> Result<Option<NodeAttestationRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let row = client
                .query_opt("SELECT * FROM node_attest WHERE node = $1", &[&node])
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(row.as_ref().map(row_to_attestation))
        })
        .await
    }

    async fn get_node_attestations(
        &self,
        nodes: &[String],
    ) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        let mut unique: Vec<String> = nodes.to_vec();
        unique.sort();
        unique.dedup();
        if unique.is_empty() {
            return Ok(Vec::new());
        }
        self.run_with_retry(|client| {
            let unique = unique.clone();
            async move {
                let rows = client
                    .query("SELECT * FROM node_attest WHERE node = ANY($1)", &[&unique])
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                Ok(rows.iter().map(row_to_attestation).collect())
            }
        })
        .await
    }

    async fn write_grant_change(&self, change: &GrantChange) -> Result<(), BrokerError> {
        // One statement with data-modifying CTEs: the grant row, its event and its audit
        // entry commit together in one round trip, or none of them commit. The event and
        // audit parts write only when the grant part changed a row.
        let grant = &change.grant;
        let kind = grant.kind.as_str();
        let state = grant.state.as_str();
        let serials = serials_to_i64(&grant.serials);
        let mut sql = String::from("WITH ");
        let mut params: Vec<&(dyn ToSql + Sync)> = Vec::new();
        let mut supersede_ssh = false;
        match change.write {
            GrantWrite::Insert => {
                // B2 + N1 + R4 (F-06): A new active SSH grant for (pod, session) runs inside an
                // explicit transaction that acquires `keywarden_revocation_order` first so this
                // statement takes a fresh MVCC snapshot after any concurrent writer commits,
                // atomically supersedes prior active SSH grants for (pod, session), and writes
                // revocation tombstones for all of their serials and child_serials.
                if grant.kind == GrantKind::Ssh && grant.state == GrantState::Active {
                    supersede_ssh = true;
                    sql.push_str(
                        "superseded AS (\
                         UPDATE \"grant\" SET state = 'revoked', updated_at = GREATEST(updated_at, $16) \
                         WHERE kind = 'ssh' AND pod = $3 AND session = $4 \
                           AND state = 'active' AND id <> $1 \
                         RETURNING id, pod, nodes, serials, metadata), ",
                    );
                }
                sql.push_str(
                    "g AS (INSERT INTO \"grant\" \
                     (id, kind, pod, session, principal, key_fingerprint, nodes, \
                      first_grant_at, expires_at, state, approver, issuer, serials, \
                      metadata, created_at, updated_at) \
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
                     RETURNING 1",
                );
                params.extend_from_slice(&[
                    &grant.id,
                    &kind,
                    &grant.pod,
                    &grant.session,
                    &grant.principal,
                    &grant.key_fingerprint,
                    &grant.nodes,
                    &grant.first_grant_at,
                    &grant.expires_at,
                    &state,
                    &grant.approver,
                    &grant.issuer,
                    &serials,
                    &grant.metadata,
                    &grant.created_at,
                    &grant.updated_at,
                ]);
            }
            GrantWrite::Update => {
                sql.push_str(concat!(
                    "g AS (UPDATE \"grant\" \
                     SET principal = $2, key_fingerprint = $3, nodes = $4, \
                         expires_at = GREATEST(expires_at, $5), state = $6, \
                         serials = ARRAY(SELECT x FROM unnest(serials || $7::bigint[]) \
                             WITH ORDINALITY AS t(x, o) GROUP BY x ORDER BY min(o)), \
                         metadata = ",
                    merge_grant_metadata_sql!("$8"),
                    ", updated_at = GREATEST(updated_at, $9) \
                     WHERE id = $1 AND (state = 'active' OR $6 = 'revoked') \
                     RETURNING 1"
                ));
                params.extend_from_slice(&[
                    &grant.id,
                    &grant.principal,
                    &grant.key_fingerprint,
                    &grant.nodes,
                    &grant.expires_at,
                    &state,
                    &serials,
                    &grant.metadata,
                    &grant.updated_at,
                ]);
            }
            GrantWrite::AppendResign => {
                sql.push_str(concat!(
                    "g AS (UPDATE \"grant\" \
                     SET serials = ARRAY(SELECT x FROM unnest(serials || $2::bigint[]) \
                             WITH ORDINALITY AS t(x, o) GROUP BY x ORDER BY min(o)), \
                         metadata = ",
                    merge_grant_metadata_sql!("$3"),
                    ", updated_at = GREATEST(updated_at, $4) \
                     WHERE id = $1 AND state = 'active' \
                     RETURNING 1"
                ));
                params.extend_from_slice(&[
                    &grant.id,
                    &serials,
                    &grant.metadata,
                    &grant.updated_at,
                ]);
            }
        }
        sql.push(')');
        if supersede_ssh {
            sql.push_str(
                ", sr AS (INSERT INTO revocation \
                 (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                 SELECT DISTINCT ON (rows.tid) \
                        rows.tid, rows.ser, rows.gid, rows.pod, rows.nodes, \
                        'superseded by new SSH approval', $16 \
                 FROM ( \
                     SELECT 'grant:' || s.id || ':' || \
                            (CASE WHEN ser < 0 \
                                  THEN ser::numeric + 18446744073709551616 \
                                  ELSE ser::numeric END)::text AS tid, \
                            ser::bigint AS ser, \
                            s.id AS gid, \
                            s.pod AS pod, \
                            s.nodes AS nodes \
                     FROM superseded s, unnest(s.serials) AS ser \
                     UNION ALL \
                     SELECT 'grant:' || s.id || ':' || (cs->>'serial') AS tid, \
                            (CASE WHEN (cs->>'serial')::numeric > 9223372036854775807 \
                                  THEN (cs->>'serial')::numeric - 18446744073709551616 \
                                  ELSE (cs->>'serial')::numeric END)::bigint AS ser, \
                            s.id AS gid, \
                            COALESCE(NULLIF(cs->>'pod', ''), s.pod) AS pod, \
                            s.nodes AS nodes \
                     FROM superseded s, \
                          jsonb_array_elements( \
                              CASE WHEN jsonb_typeof(s.metadata->'child_serials') = 'array' \
                                   THEN s.metadata->'child_serials' \
                                   ELSE '[]'::jsonb \
                              END \
                          ) AS cs \
                     WHERE (cs->>'serial') ~ '^[0-9]+$' \
                       AND (cs->>'serial')::numeric <= 18446744073709551615 \
                     UNION ALL \
                     SELECT 'grant:' || s.id || ':superseded' AS tid, \
                            NULL::bigint AS ser, \
                            s.id AS gid, \
                            s.pod AS pod, \
                            s.nodes AS nodes \
                     FROM superseded s \
                     WHERE cardinality(s.serials) = 0 \
                       AND (jsonb_typeof(s.metadata->'child_serials') IS DISTINCT FROM 'array' \
                            OR CASE WHEN jsonb_typeof(s.metadata->'child_serials') = 'array' \
                                    THEN jsonb_array_length(s.metadata->'child_serials') = 0 \
                                    ELSE true END) \
                 ) AS rows \
                 WHERE EXISTS (SELECT 1 FROM g) \
                 ON CONFLICT (tombstone_id) DO NOTHING \
                 RETURNING 1)",
            );
        }
        if let Some(ref event) = change.event {
            let n = params.len();
            sql.push_str(&format!(
                ", e AS (INSERT INTO grant_event \
                 (grant_id, event_type, actor, details, created_at) \
                 SELECT ${}::text, ${}::text, ${}::text, ${}::jsonb, ${}::timestamptz \
                 WHERE EXISTS (SELECT 1 FROM g) RETURNING 1)",
                n + 1,
                n + 2,
                n + 3,
                n + 4,
                n + 5
            ));
            params.extend_from_slice(&[
                &event.grant_id,
                &event.event_type,
                &event.actor,
                &event.details,
                &event.created_at,
            ]);
        }
        if let Some(ref audit) = change.audit {
            let n = params.len();
            sql.push_str(&format!(
                ", a AS (INSERT INTO audit \
                 (kind, action, pod, session, issuer, approver, result, details, created_at) \
                 SELECT ${}::text, ${}::text, ${}::text, ${}::text, ${}::text, ${}::text, \
                        ${}::text, ${}::jsonb, ${}::timestamptz \
                 WHERE EXISTS (SELECT 1 FROM g) RETURNING 1)",
                n + 1,
                n + 2,
                n + 3,
                n + 4,
                n + 5,
                n + 6,
                n + 7,
                n + 8,
                n + 9
            ));
            params.extend_from_slice(&[
                &audit.kind,
                &audit.action,
                &audit.pod,
                &audit.session,
                &audit.issuer,
                &audit.approver,
                &audit.result,
                &audit.details,
                &audit.created_at,
            ]);
        }
        sql.push_str(" SELECT (SELECT count(*) FROM g)::BIGINT AS n");
        let (sql, params) = (&sql, &params);
        if supersede_ssh {
            self.run_with_retry_revocation_tx(|client| async move {
                let row = client
                    .query_one(sql.as_str(), params)
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                let n: i64 = row.get("n");
                if n == 0 {
                    return Err(self
                        .missing_or_conflict(Arc::clone(&client), &grant.id)
                        .await);
                }
                Ok(())
            })
            .await
        } else {
            self.run_with_retry(|client| async move {
                let row = client
                    .query_one(sql.as_str(), params)
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                let n: i64 = row.get("n");
                if n == 0 {
                    return Err(self
                        .missing_or_conflict(Arc::clone(&client), &grant.id)
                        .await);
                }
                Ok(())
            })
            .await
        }
    }

    async fn revoke_grant(
        &self,
        grant_id: &str,
        pod: &str,
        at: OffsetDateTime,
        reason: &str,
        event: Option<&NewGrantEvent>,
        audit: Option<&NewAuditRecord>,
    ) -> Result<Option<GrantRecord>, BrokerError> {
        // One statement: revoke the row if it is still active, tombstone every serial on it
        // and write the optional event and audit rows. `RETURNING` reads the row after any
        // lock wait, so a racing re-sign serial is included. The serial list is never written.
        // The advisory lock comes first and gates `upd`, so it is taken before the grant row
        // lock. `apply_revocation` uses the same order, so the two never deadlock. Every form
        // of this statement (with or without event and audit) shares this prefix.
        let mut sql = String::from(concat!(
            "WITH ",
            revocation_order_lock_cte!(),
            ", \
             upd AS ( \
               UPDATE \"grant\" SET state = 'revoked', updated_at = $2 \
               WHERE id = $1 AND pod = $4 AND state = 'active' \
                 AND EXISTS (SELECT 1 FROM lk) RETURNING *), \
             ins AS ( \
               INSERT INTO revocation \
               (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
               SELECT 'grant:' || u.id || ':' || s, s, u.id, u.pod, u.nodes, $3::text, $2::timestamptz \
               FROM upd u CROSS JOIN LATERAL unnest(u.serials) AS s \
               ON CONFLICT (tombstone_id) DO NOTHING RETURNING 1), \
             child_ins AS ( \
               INSERT INTO revocation \
               (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
               SELECT DISTINCT 'grant:' || u.id || ':child-pod:' || cp.child_pod, NULL::bigint, u.id, \
                      cp.child_pod, u.nodes, $3::text, $2::timestamptz \
               FROM upd u \
               CROSS JOIN LATERAL jsonb_array_elements( \
                 CASE WHEN jsonb_typeof(u.metadata->'child_pods') = 'array' \
                      THEN u.metadata->'child_pods' ELSE '[]'::jsonb END \
               ) AS elem \
               CROSS JOIN LATERAL ( \
                 SELECT CASE WHEN jsonb_typeof(elem) = 'string' THEN elem #>> '{}' \
                             ELSE elem->>'pod' END AS child_pod \
               ) AS cp \
               WHERE u.kind = 'ssh' AND cp.child_pod IS NOT NULL AND cp.child_pod <> '' \
               ON CONFLICT (tombstone_id) DO NOTHING RETURNING 1)"
        ));
        let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
            vec![&grant_id, &at, &reason, &pod];
        if let Some(event) = event {
            let n = params.len();
            sql.push_str(&format!(
                ", e AS (INSERT INTO grant_event \
                 (grant_id, event_type, actor, details, created_at) \
                 SELECT ${}::text, ${}::text, ${}::text, ${}::jsonb, ${}::timestamptz \
                 WHERE EXISTS (SELECT 1 FROM upd) RETURNING 1)",
                n + 1,
                n + 2,
                n + 3,
                n + 4,
                n + 5
            ));
            params.extend_from_slice(&[
                &event.grant_id,
                &event.event_type,
                &event.actor,
                &event.details,
                &event.created_at,
            ]);
        }
        if let Some(audit) = audit {
            let n = params.len();
            sql.push_str(&format!(
                ", a AS (INSERT INTO audit \
                 (kind, action, pod, session, issuer, approver, result, details, created_at) \
                 SELECT ${}::text, ${}::text, ${}::text, ${}::text, ${}::text, ${}::text, \
                        ${}::text, ${}::jsonb, ${}::timestamptz \
                 WHERE EXISTS (SELECT 1 FROM upd) RETURNING 1)",
                n + 1,
                n + 2,
                n + 3,
                n + 4,
                n + 5,
                n + 6,
                n + 7,
                n + 8,
                n + 9
            ));
            params.extend_from_slice(&[
                &audit.kind,
                &audit.action,
                &audit.pod,
                &audit.session,
                &audit.issuer,
                &audit.approver,
                &audit.result,
                &audit.details,
                &audit.created_at,
            ]);
        }
        sql.push_str(" SELECT * FROM upd");
        let (sql, params) = (&sql, &params);
        self.run_with_retry(|client| async move {
            let rows = client
                .query(sql.as_str(), params)
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            rows.first().map(row_to_grant).transpose()
        })
        .await
    }

    async fn apply_revocation(
        &self,
        pod: &str,
        session: Option<&str>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        self.apply_revocation_for_grants(pod, session, None, revocation)
            .await
    }

    async fn apply_revocation_for_grants(
        &self,
        pod: &str,
        session: Option<&str>,
        grant_ids: Option<&[String]>,
        revocation: &NewRevocation,
    ) -> Result<RevocationRecord, BrokerError> {
        // One statement: revoke the grants, tombstone every serial stored on the revoked rows
        // (read under the row lock, so a racing re-sign serial is included) and insert the
        // requested tombstone, or return the existing
        // tombstone for a repeated `tombstone_id` (idempotent spool flush). `DO UPDATE` with
        // the same value makes `RETURNING` yield the row even when a concurrent session
        // committed it during this statement, which a snapshot `SELECT` could not see.
        let serial = revocation.serial.map(|s| s as i64);
        let ids: Vec<String> = grant_ids.map(|s| s.to_vec()).unwrap_or_default();
        self.run_with_retry(|client| {
            let ids = ids.clone();
            async move {
                let row = client
                    .query_one(
                        concat!(
                            "WITH ",
                            revocation_order_lock_cte!(),
                            ", \
                         upd AS ( \
                           UPDATE \"grant\" SET state = 'revoked', updated_at = $1 \
                           WHERE ( \
                             (cardinality($10::text[]) > 0 AND id = ANY($10::text[])) \
                             OR (cardinality($10::text[]) = 0 AND pod = $2 AND ($3::text IS NULL OR session = $3::text)) \
                           ) \
                             AND state = 'active' AND EXISTS (SELECT 1 FROM lk) \
                           RETURNING id, kind, pod, nodes, serials, metadata), \
                         extra AS ( \
                           INSERT INTO revocation \
                           (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                           SELECT 'grant:' || u.id || ':' || s, s, u.id, u.pod, $8::text[], $9::text, $1::timestamptz \
                           FROM upd u CROSS JOIN LATERAL unnest(u.serials) AS s \
                           WHERE s IS DISTINCT FROM $5::bigint \
                           ON CONFLICT (tombstone_id) DO NOTHING RETURNING 1), \
                         child_extra AS ( \
                           INSERT INTO revocation \
                           (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                           SELECT DISTINCT 'grant:' || u.id || ':child-pod:' || cp.child_pod, NULL::bigint, u.id, \
                                  cp.child_pod, \
                                  CASE WHEN cardinality($8::text[]) > 0 THEN $8::text[] ELSE u.nodes END, \
                                  $9::text, $1::timestamptz \
                           FROM upd u \
                           CROSS JOIN LATERAL jsonb_array_elements( \
                             CASE WHEN jsonb_typeof(u.metadata->'child_pods') = 'array' \
                                  THEN u.metadata->'child_pods' ELSE '[]'::jsonb END \
                           ) AS elem \
                           CROSS JOIN LATERAL ( \
                             SELECT CASE WHEN jsonb_typeof(elem) = 'string' THEN elem #>> '{}' \
                                         ELSE elem->>'pod' END AS child_pod \
                           ) AS cp \
                           WHERE u.kind = 'ssh' AND cp.child_pod IS NOT NULL AND cp.child_pod <> '' \
                           ON CONFLICT (tombstone_id) DO NOTHING RETURNING 1), \
                         ins AS ( \
                           INSERT INTO revocation \
                           (tombstone_id, serial, grant_id, pod, nodes, reason, created_at) \
                           SELECT $4::text, $5::bigint, $6::text, $7::text, $8::text[], $9::text, \
                                  $1::timestamptz FROM lk \
                           ON CONFLICT (tombstone_id) DO UPDATE \
                             SET tombstone_id = excluded.tombstone_id RETURNING *) \
                         SELECT * FROM ins"
                        ),
                        &[
                            &revocation.created_at,
                            &pod,
                            &session,
                            &revocation.tombstone_id,
                            &serial,
                            &revocation.grant_id,
                            &revocation.pod,
                            &revocation.nodes,
                            &revocation.reason,
                            &ids,
                        ],
                    )
                    .await
                    .map_err(|e| self.classify_pg_error(e))?;
                Ok(row_to_revocation(&row))
            }
        })
        .await
    }

    async fn list_node_attestations(&self) -> Result<Vec<NodeAttestationRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query("SELECT * FROM node_attest ORDER BY node ASC", &[])
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(rows.iter().map(row_to_attestation).collect())
        })
        .await
    }

    async fn append_audit(&self, audit: &NewAuditRecord) -> Result<AuditRecord, BrokerError> {
        self.run_with_retry(|client| async move {
            let row = client
                .query_one(
                    "INSERT INTO audit \
                     (kind, action, pod, session, issuer, approver, result, details, created_at) \
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) \
                     RETURNING id, kind, action, pod, session, issuer, approver, result, details, created_at",
                    &[
                        &audit.kind,
                        &audit.action,
                        &audit.pod,
                        &audit.session,
                        &audit.issuer,
                        &audit.approver,
                        &audit.result,
                        &audit.details,
                        &audit.created_at,
                    ],
                )
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(AuditRecord {
                id: row.get("id"),
                kind: row.get("kind"),
                action: row.get("action"),
                pod: row.get("pod"),
                session: row.get("session"),
                issuer: row.get("issuer"),
                approver: row.get("approver"),
                result: row.get("result"),
                details: row.get("details"),
                created_at: row.get("created_at"),
            })
        })
        .await
    }

    async fn list_audits(&self) -> Result<Vec<AuditRecord>, BrokerError> {
        self.run_with_retry(|client| async move {
            let rows = client
                .query("SELECT * FROM audit ORDER BY id ASC", &[])
                .await
                .map_err(|e| self.classify_pg_error(e))?;
            Ok(rows
                .into_iter()
                .map(|row| AuditRecord {
                    id: row.get("id"),
                    kind: row.get("kind"),
                    action: row.get("action"),
                    pod: row.get("pod"),
                    session: row.get("session"),
                    issuer: row.get("issuer"),
                    approver: row.get("approver"),
                    result: row.get("result"),
                    details: row.get("details"),
                    created_at: row.get("created_at"),
                })
                .collect())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn show(client: &Client, name: &str) -> String {
        let row = client
            .query_one(&format!("SHOW {name}"), &[])
            .await
            .expect("show");
        row.get::<_, String>(0)
    }

    #[test]
    fn no_startup_options_are_sent() {
        let store = PostgresStore::new(PostgresConfig::without_tls(
            "postgres://u@127.0.0.1:1/db".to_owned(),
        ))
        .expect("store");
        assert_eq!(
            store.pg_config.get_options(),
            None,
            "PgBouncer rejects startup parameters such as lock_timeout"
        );
    }

    #[test]
    fn timeouts_sql_is_a_plain_set_batch() {
        assert_eq!(
            session_timeouts_sql(5_000, 8_000),
            "SET lock_timeout = 5000; SET statement_timeout = 8000"
        );
    }

    #[tokio::test]
    async fn t3_ssh_denial_and_spend_serialize_on_two_connections() {
        let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
            );
            return;
        };
        let first = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn.clone()))
            .await
            .unwrap();
        let mut cfg = PostgresConfig::without_tls(dsn);
        cfg.max_retries = 1;
        let second = Arc::new(PostgresStore::new(cfg).unwrap());
        let lock_conn = first.get_client().await.unwrap();
        let waiting_conn = second.get_client().await.unwrap();
        let lock_pid: i32 = lock_conn
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        let waiting_pid: i32 = waiting_conn
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_ne!(lock_pid, waiting_pid);

        let now = OffsetDateTime::now_utc();
        let prefix = format!("t3-lock-{}", now.unix_timestamp_nanos());
        let deadline = now + time::Duration::minutes(1);
        let nonce_exists = |jti: String| {
            let connection = lock_conn.clone();
            async move {
                connection
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM approval_spent WHERE jti = $1)",
                        &[&jti],
                    )
                    .await
                    .unwrap()
                    .get::<_, bool>(0)
            }
        };
        let wait_for_lock = || async {
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let blocked: bool = lock_conn
                        .query_one(
                            "SELECT $1 = ANY(pg_blocking_pids($2))",
                            &[&lock_pid, &waiting_pid],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    if blocked {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("second connection blocked on the first connection");
        };

        let scope = format!("{prefix}-deny-first");
        let jti = format!("{scope}-nonce");
        lock_conn.batch_execute("BEGIN").await.unwrap();
        first.deny_t3_ssh(&scope, now).await.unwrap();
        let blocked_spend = {
            let (second, scope, jti) = (second.clone(), scope.clone(), jti.clone());
            tokio::spawn(async move {
                second
                    .spend_t3_ssh_nonce(&scope, now, deadline, &jti, "grant", now)
                    .await
            })
        };
        wait_for_lock().await;
        assert!(!nonce_exists(jti.clone()).await);
        lock_conn.batch_execute("COMMIT").await.unwrap();
        assert_eq!(
            blocked_spend.await.unwrap().unwrap(),
            SpendOutcome::Cancelled
        );
        assert!(!nonce_exists(jti).await);

        let scope = format!("{prefix}-spend-first");
        let jti = format!("{scope}-nonce");
        lock_conn.batch_execute("BEGIN").await.unwrap();
        assert_eq!(
            first
                .spend_t3_ssh_nonce(&scope, now, deadline, &jti, "grant", now)
                .await
                .unwrap(),
            SpendOutcome::Spent
        );
        let blocked_deny = {
            let (second, scope) = (second.clone(), scope.clone());
            tokio::spawn(async move { second.deny_t3_ssh(&scope, now).await })
        };
        wait_for_lock().await;
        lock_conn.batch_execute("COMMIT").await.unwrap();
        blocked_deny.await.unwrap().unwrap();
        assert!(nonce_exists(jti.clone()).await);
        assert_eq!(
            second
                .spend_t3_ssh_nonce(&scope, now, deadline, &jti, "grant", now)
                .await
                .unwrap(),
            SpendOutcome::AlreadySpent
        );

        let scope = format!("{prefix}-replay-before-commit");
        let jti = format!("{scope}-nonce");
        lock_conn.batch_execute("BEGIN").await.unwrap();
        assert_eq!(
            first
                .spend_t3_ssh_nonce(&scope, now, deadline, &jti, "original-grant", now)
                .await
                .unwrap(),
            SpendOutcome::Spent
        );
        first.deny_t3_ssh(&scope, now).await.unwrap();
        let before = waiting_conn.query_one(
            "SELECT (SELECT count(*) FROM approval_spent WHERE jti = $1),
                    (SELECT count(*) FROM t3_ssh_decision_scope WHERE scope = $2 AND denied_at IS NOT NULL)",
            &[&jti, &scope],
        ).await.unwrap();
        assert_eq!((before.get::<_, i64>(0), before.get::<_, i64>(1)), (0, 0));
        let blocked_replay = {
            let (second, scope, jti) = (second.clone(), scope.clone(), jti.clone());
            tokio::spawn(async move {
                second
                    .spend_t3_ssh_nonce(&scope, now, deadline, &jti, "replay-grant", now)
                    .await
            })
        };
        wait_for_lock().await;
        lock_conn.batch_execute("COMMIT").await.unwrap();
        assert_eq!(
            blocked_replay.await.unwrap().unwrap(),
            SpendOutcome::AlreadySpent
        );
        let rows = lock_conn
            .query(
                "SELECT grant_id FROM approval_spent WHERE jti = $1",
                &[&jti],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, String>(0), "original-grant");
        assert!(lock_conn
            .query_one(
                "SELECT denied_at = $2 FROM t3_ssh_decision_scope WHERE scope = $1",
                &[&scope, &now],
            )
            .await
            .unwrap()
            .get::<_, bool>(0));

        let scope = format!("{prefix}-expires-in-queue");
        let jti = format!("{scope}-nonce");
        lock_conn.batch_execute("BEGIN").await.unwrap();
        // Start with a Deny older than the Allow, so expiry alone prevents this spend.
        first
            .deny_t3_ssh(&scope, now - time::Duration::seconds(1))
            .await
            .unwrap();
        let expiry = lock_conn
            .query_one("SELECT clock_timestamp() + interval '2 seconds'", &[])
            .await
            .unwrap()
            .get::<_, OffsetDateTime>(0);
        let blocked_spend = {
            let (second, scope, jti) = (second.clone(), scope.clone(), jti.clone());
            tokio::spawn(async move {
                second
                    .spend_t3_ssh_nonce(&scope, now, expiry, &jti, "grant", now)
                    .await
            })
        };
        wait_for_lock().await;
        let still_fresh: bool = lock_conn
            .query_one("SELECT clock_timestamp() < $1", &[&expiry])
            .await
            .unwrap()
            .get(0);
        assert!(still_fresh, "the spender reached the lock before expiry");
        lock_conn
            .query_one("SELECT pg_sleep_until($1)", &[&expiry])
            .await
            .unwrap();
        lock_conn.batch_execute("COMMIT").await.unwrap();
        assert!(matches!(
            blocked_spend.await.unwrap(),
            Err(BrokerError::InvalidToken(
                keywarden_token::TokenError::Expired
            ))
        ));
        assert!(!nonce_exists(jti).await);
    }

    /// Needs a real PostgreSQL. A fresh and a reconnected client must both carry the timeouts,
    /// and `apply_migrations` must restore them (not reset them to the server default of 0).
    #[tokio::test]
    async fn every_connection_applies_the_server_timeouts() {
        let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
            );
            return;
        };
        let store = PostgresStore::new(PostgresConfig::without_tls(dsn)).expect("store");
        let want_lock = format!("{SERVER_LOCK_TIMEOUT_MS}ms").replace("000ms", "s");
        let want_stmt = format!("{SERVER_STATEMENT_TIMEOUT_MS}ms").replace("000ms", "s");

        let fresh = store.get_client().await.expect("fresh client");
        assert_eq!(show(&fresh, "lock_timeout").await, want_lock);
        assert_eq!(show(&fresh, "statement_timeout").await, want_stmt);

        store.reset_client().await;
        let again = store.get_client().await.expect("reconnected client");
        assert!(!Arc::ptr_eq(&fresh, &again), "reset must dial a new client");
        assert_eq!(show(&again, "lock_timeout").await, want_lock);
        assert_eq!(show(&again, "statement_timeout").await, want_stmt);

        store.apply_migrations().await.expect("migrate");
        let after = store.get_client().await.expect("client after migrate");
        assert_eq!(show(&after, "lock_timeout").await, want_lock);
        assert_eq!(show(&after, "statement_timeout").await, want_stmt);
    }

    #[test]
    fn f15_classify_spend_conflict_checks_grant_id_and_retry() {
        // Inserted row is always Spent.
        assert_eq!(
            classify_spend_conflict(true, None, false, "grt-1", false),
            SpendOutcome::Spent
        );

        // First attempt conflict is always AlreadySpent when a prior spend exists,
        // even if a later cancel was also recorded (spend takes precedence over cancel).
        assert_eq!(
            classify_spend_conflict(false, Some("grt-1"), false, "grt-1", false),
            SpendOutcome::AlreadySpent
        );
        assert_eq!(
            classify_spend_conflict(false, Some("grt-1"), true, "grt-1", false),
            SpendOutcome::AlreadySpent
        );
        // Unspent cancelled nonce returns Cancelled on both first attempt and retry.
        assert_eq!(
            classify_spend_conflict(false, None, true, "grt-1", false),
            SpendOutcome::Cancelled
        );
        assert_eq!(
            classify_spend_conflict(false, None, true, "grt-1", true),
            SpendOutcome::Cancelled
        );

        // Retry after post-commit connection drop: matching grant_id is idempotent Spent.
        assert_eq!(
            classify_spend_conflict(false, Some("grt-1"), false, "grt-1", true),
            SpendOutcome::Spent
        );

        // Retry with a different stored grant_id must still reject as AlreadySpent.
        assert_eq!(
            classify_spend_conflict(false, Some("grt-other"), false, "grt-1", true),
            SpendOutcome::AlreadySpent
        );
        assert_eq!(
            classify_spend_conflict(false, None, false, "grt-1", true),
            SpendOutcome::AlreadySpent
        );
    }

    /// N1 + N4: PostgreSQL supersede atomically revokes the prior active SSH grant for the same
    /// `(pod, session)`, leaves other grant kinds and sessions untouched, writes revocation
    /// tombstones for all serials and `child_serials` on the superseded grant, and rolls back
    /// cleanly if the insert itself fails.
    #[tokio::test]
    async fn n4_pg_supersede_semantics() {
        let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
            );
            return;
        };
        let pg = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn))
            .await
            .unwrap();
        let p = format!("n4-{}", OffsetDateTime::now_utc().unix_timestamp_nanos());
        let now = OffsetDateTime::now_utc();
        let mk = |id: &str, kind: GrantKind, sess: &str| GrantRecord {
            id: format!("{p}-{id}"),
            kind,
            pod: p.clone(),
            session: sess.to_owned(),
            principal: Some(format!("kw-{p}")),
            key_fingerprint: None,
            nodes: vec!["node-a".to_owned()],
            first_grant_at: now,
            expires_at: now + time::Duration::minutes(30),
            state: GrantState::Active,
            approver: "owner".to_owned(),
            issuer: "approval-service".to_owned(),
            serials: vec![7],
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
        };
        let ins = |g: GrantRecord| GrantChange {
            write: GrantWrite::Insert,
            grant: g,
            event: None,
            audit: None,
        };
        let mut a = mk("a", GrantKind::Ssh, "s1");
        a.serials = vec![701, 702];
        a.metadata = serde_json::json!({
            "child_serials": [
                { "serial": 703_u64, "pod": format!("{p}-child"), "thread_id": "thr-c" }
            ]
        });
        let db = mk("db", GrantKind::DbRead, "s1");
        let other = mk("o", GrantKind::Ssh, "s2");
        for g in [&a, &db, &other] {
            pg.write_grant_change(&ins(g.clone())).await.unwrap();
        }
        let b = mk("b", GrantKind::Ssh, "s1");
        pg.write_grant_change(&ins(b.clone())).await.unwrap();
        for (g, want) in [
            (&a, GrantState::Revoked),
            (&db, GrantState::Active),
            (&other, GrantState::Active),
            (&b, GrantState::Active),
        ] {
            assert_eq!(
                pg.get_grant(&g.id).await.unwrap().unwrap().state,
                want,
                "{}",
                g.id
            );
        }
        // All serials and child_serials on superseded grant A must have revocation tombstones.
        let tombstones: Vec<u64> = pg
            .list_revocations_after(0)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.grant_id == a.id)
            .filter_map(|r| r.serial)
            .collect();
        for want_serial in [701_u64, 702, 703] {
            assert!(
                tombstones.contains(&want_serial),
                "superseded grant serial {want_serial} missing tombstone: {tombstones:?}"
            );
        }
        // A failed insert must leave the active row alone (atomicity).
        let mut dup = a.clone();
        dup.state = GrantState::Active;
        assert!(pg.write_grant_change(&ins(dup)).await.is_err());
        assert_eq!(
            pg.get_grant(&b.id).await.unwrap().unwrap().state,
            GrantState::Active,
            "not atomic"
        );
    }

    /// R1 + R2: PostgreSQL supersede wraps `child_serials >= 2^63` without `bigint` overflow and
    /// writes the `:superseded` fallback tombstone when `serials` is empty and `child_serials` is
    /// absent.
    #[tokio::test]
    async fn r1_r2_pg_supersede_high_bit_child_serial_and_empty_fallback() {
        let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
            );
            return;
        };
        let pg = PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn))
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let mk = |p: &str, id: &str, serials: Vec<u64>, meta: serde_json::Value| GrantChange {
            write: GrantWrite::Insert,
            event: None,
            audit: None,
            grant: GrantRecord {
                id: format!("{p}-{id}"),
                kind: GrantKind::Ssh,
                pod: p.to_owned(),
                session: "s1".to_owned(),
                principal: None,
                key_fingerprint: None,
                nodes: vec!["node-a".to_owned()],
                first_grant_at: now,
                expires_at: now + time::Duration::minutes(30),
                state: GrantState::Active,
                approver: "owner".to_owned(),
                issuer: "approval-service".to_owned(),
                serials,
                metadata: meta,
                created_at: now,
                updated_at: now,
            },
        };

        // R1: child serial >= 2^63 must wrap to i64 without SQLSTATE 22003.
        let high_child: u64 = (1_u64 << 63) + 7;
        let p_high = format!("r1-high-{}", now.unix_timestamp_nanos());
        let meta = serde_json::json!({
            "child_serials": [
                { "pod": "child", "serial": high_child, "thread_id": "t", "session": "c" }
            ]
        });
        pg.write_grant_change(&mk(&p_high, "a", vec![5, high_child], meta))
            .await
            .unwrap();
        pg.write_grant_change(&mk(&p_high, "b", vec![6], serde_json::json!({})))
            .await
            .expect("replacement with high-bit child serial must succeed");
        assert_eq!(
            pg.get_grant(&format!("{p_high}-a"))
                .await
                .unwrap()
                .unwrap()
                .state,
            GrantState::Revoked
        );
        assert_eq!(
            pg.get_grant(&format!("{p_high}-b"))
                .await
                .unwrap()
                .unwrap()
                .state,
            GrantState::Active
        );
        let tombstones: Vec<u64> = pg
            .list_revocations_after(0)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.grant_id == format!("{p_high}-a"))
            .filter_map(|r| r.serial)
            .collect();
        assert!(tombstones.contains(&5), "parent serial 5 missing");
        assert!(
            tombstones.contains(&high_child),
            "high-bit child serial {high_child} missing: {tombstones:?}"
        );

        // R2: empty serials + absent child_serials must still write the `:superseded` sentinel.
        let p_empty = format!("r2-empty-{}", now.unix_timestamp_nanos());
        pg.write_grant_change(&mk(&p_empty, "a", vec![], serde_json::json!({})))
            .await
            .unwrap();
        pg.write_grant_change(&mk(&p_empty, "b", vec![6], serde_json::json!({})))
            .await
            .unwrap();
        let empty_tombstones: Vec<_> = pg
            .list_revocations_after(0)
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.grant_id == format!("{p_empty}-a"))
            .collect();
        assert_eq!(
            empty_tombstones.len(),
            1,
            "expected 1 fallback tombstone, got {empty_tombstones:?}"
        );
        assert!(
            empty_tombstones[0]
                .tombstone_id
                .as_deref()
                .is_some_and(|id| id.ends_with(":superseded")),
            "unexpected tombstone id: {:?}",
            empty_tombstones[0].tombstone_id
        );
    }

    /// R4: concurrent SSH grant replacements across separate PostgreSQL connections plus
    /// concurrent revokes must never leave two active grants or deadlock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r4_pg_concurrent_multi_connection_supersede() {
        let Ok(dsn) = std::env::var("KEYWARDEN_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "KEYWARDEN_TEST_DATABASE_URL must be set in CI"
            );
            return;
        };
        let mut stores = Vec::with_capacity(4);
        for _ in 0..4 {
            stores.push(Arc::new(
                PostgresStore::connect_and_migrate(PostgresConfig::without_tls(dsn.clone()))
                    .await
                    .unwrap(),
            ));
        }
        let mk = |p: &str, id: &str, serial: u64| {
            let now = OffsetDateTime::now_utc();
            GrantChange {
                write: GrantWrite::Insert,
                event: None,
                audit: None,
                grant: GrantRecord {
                    id: format!("{p}-{id}"),
                    kind: GrantKind::Ssh,
                    pod: p.to_owned(),
                    session: "s1".to_owned(),
                    principal: None,
                    key_fingerprint: None,
                    nodes: vec!["node-a".to_owned()],
                    first_grant_at: now,
                    expires_at: now + time::Duration::minutes(30),
                    state: GrantState::Active,
                    approver: "owner".to_owned(),
                    issuer: "approval-service".to_owned(),
                    serials: vec![serial],
                    metadata: serde_json::json!({}),
                    created_at: now,
                    updated_at: now,
                },
            }
        };
        for i in 0..20 {
            let p = format!(
                "r4-m{i}-{}",
                OffsetDateTime::now_utc().unix_timestamp_nanos()
            );
            stores[0].write_grant_change(&mk(&p, "a", 9)).await.unwrap();
            let mut hs = Vec::new();
            for k in 0..3_u64 {
                let s = Arc::clone(&stores[k as usize]);
                let c = mk(&p, &format!("n{k}"), 100 + k);
                hs.push(tokio::spawn(async move { s.write_grant_change(&c).await }));
            }
            {
                let s = Arc::clone(&stores[3]);
                let p_rev = p.clone();
                hs.push(tokio::spawn(async move {
                    s.revoke_grant(
                        &format!("{p_rev}-a"),
                        &p_rev,
                        OffsetDateTime::now_utc(),
                        "r",
                        None,
                        None,
                    )
                    .await
                    .map(|_| ())
                }));
            }
            for h in hs {
                h.await.unwrap().unwrap();
            }
            assert!(
                stores[0]
                    .list_revocations_after(0)
                    .await
                    .unwrap()
                    .iter()
                    .any(|r| r.grant_id == format!("{p}-a") && r.serial == Some(9)),
                "serial 9 tombstone lost on round {i}"
            );
            let active = stores[0]
                .list_active_grants_for_pod(&p, OffsetDateTime::now_utc())
                .await
                .unwrap()
                .len();
            assert_eq!(active, 1, "round {i} left {active} active grants");
        }
    }
}
