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

pub use config::{
    parse_peer_broker_list, NodeConfig, CONFIG_ENV_VAR, DEFAULT_CONFIG_PATH, PEER_BROKERS_ENV_VAR,
};
pub use daemon::{
    attest_once, load_ca_verifying_key, load_node_signing_key, run_daemon_live, run_daemon_loop,
    sync_grant_expiries_once, sync_revocations_once, sync_revocations_once_at, AttestResult,
    BrokerClient, FailoverBrokerClient, GrantExpiryRenewal, NodeProber, PeerHttpBrokerClient,
    ProbeResult, RevocationEntry, RevocationFeed, RevocationSyncResult, SystemNodeProber,
    UnixBrokerClient, DEFAULT_DAEMON_INTERVAL,
};
pub use error::NodeError;
pub use identity::{
    allocate_uid_for, is_valid_allocated_uid, is_valid_key_id_value, is_valid_user, parse_key_id,
    read_passwd_uids, uid_for, ParsedKeyId,
};
pub use krl::{rebuild_and_install_krl, KrlRunner, SystemKrlRunner};
pub use principals::{
    ensure_home_dir, run_principals, run_principals_live, run_principals_live_with_expected_uid,
    run_principals_with_expected_uid, HomeProvisioner, RealHomeProvisioner,
    MAX_EXPIRY_SLACK_SECONDS,
};
pub use reap::{
    count_accepted_logins_with_bin, is_accepted_agent_login_line, parse_sshd_accepted_cert_serial,
    render_prometheus_metrics, render_prometheus_metrics_with_health, run_reap, run_reap_live,
    ActiveSession, CommandSessionRuntime, JournalSessionSerialResolver, ReapSummary,
    SessionRuntime, SessionSerialResolver, SystemSessionRuntime,
    DEFAULT_TERMINATION_VERIFY_POLL_INTERVAL, DEFAULT_TERMINATION_VERIFY_TIMEOUT,
    LEFTOVER_KILL_GRACE_SECONDS,
};
pub use state::{
    allocate_and_reserve_uid_locked, atomic_write, bind_os_session_serial, bump_counter,
    cleanup_stale_state_tmp_files, cleanup_stale_state_tmp_files_older_than,
    cleanup_stale_tmp_files, cleanup_stale_tmp_files_older_than, list_user_records,
    list_user_records_lenient, read_attestation_state, read_counters, read_revocation_state,
    read_uid_map, read_user_record, remove_user_record_if_expired, scan_home_dir_uids, with_lock,
    write_attestation_state, write_revocation_state, write_uid_map, write_user_record,
    AttestationState, CounterKind, Counters, LoginSessionRecord, PendingTermination,
    RevocationState, UidReservation, UserRecord, KEYWARDEN_TMP_PREFIX, STALE_TMP_MIN_AGE,
    UID_RESERVATION_TTL_SECONDS,
};
pub use userdb::{
    UserDbServer, MAX_CONNS, MAX_VARLINK_MESSAGE_BYTES, VARLINK_CONN_LIFETIME, VARLINK_CONN_TIMEOUT,
};
