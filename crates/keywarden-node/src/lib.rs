//! Keywarden `node` role: `userdb`, `principals`, `reap` and `daemon`.
//!
//! Runs on each host next to `sshd` with zero database dependencies. It communicates only
//! with the local broker root-only Unix socket.

pub mod config;
pub mod daemon;
pub mod error;
pub mod identity;
pub mod krl;
pub mod principals;
pub mod reap;
pub mod state;
pub mod userdb;

pub use config::{NodeConfig, CONFIG_ENV_VAR, DEFAULT_CONFIG_PATH};
pub use daemon::{
    attest_once, load_node_signing_key, run_daemon_live, run_daemon_loop, sync_grant_expiries_once,
    sync_revocations_once, AttestResult, BrokerClient, GrantExpiryRenewal, NodeProber, ProbeResult,
    RevocationEntry, RevocationSyncResult, SystemNodeProber, UnixBrokerClient,
    DEFAULT_DAEMON_INTERVAL,
};
pub use error::NodeError;
pub use identity::{is_valid_key_id_value, is_valid_user, parse_key_id, uid_for, ParsedKeyId};
pub use krl::{rebuild_and_install_krl, KrlRunner, SystemKrlRunner};
pub use principals::{
    ensure_home_dir, run_principals, run_principals_live, HomeProvisioner, RealHomeProvisioner,
    MAX_EXPIRY_SLACK_SECONDS,
};
pub use reap::{
    count_accepted_logins_with_bin, is_accepted_agent_login_line, render_prometheus_metrics,
    run_reap, run_reap_live, ActiveSession, ReapSummary, SessionRuntime, SystemSessionRuntime,
    LEFTOVER_KILL_GRACE_SECONDS,
};
pub use state::{
    atomic_write, bump_counter, list_user_records, read_attestation_state, read_counters,
    read_revocation_state, read_user_record, with_lock, write_attestation_state,
    write_revocation_state, write_user_record, AttestationState, CounterKind, Counters,
    RevocationState, UserRecord,
};
pub use userdb::{
    UserDbServer, MAX_CONNS, MAX_VARLINK_MESSAGE_BYTES, VARLINK_CONN_LIFETIME, VARLINK_CONN_TIMEOUT,
};
