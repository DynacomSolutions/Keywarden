use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keywarden_aws_gate::{
    AwsCredentialsBackend, AwsGateConfig, AwsGateServer, AwsGateService, AwsProfileConfig,
    HttpAwsSsoBackend, HttpAwsSsoConfig, HttpTlsMode, InMemoryAwsBackend, SsoTokenSource,
    DEFAULT_HTTP_TIMEOUT as AWS_DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES as AWS_DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_RATE_LIMIT_PER_MIN as AWS_DEFAULT_RATE_LIMIT_PER_MIN,
};
use keywarden_broker::{
    AgentServer, AgentServerConfig, AwsGateClient, BrokerConfig, BrokerService, DbGateClient,
    GwsGateClient, InMemoryStore, KubePodLabeler, KubePodLineageResolver,
    LinuxPeerIdentityResolver, MetricsHttpServer, NamespaceRestrictedVerifier, NodeRequest,
    NodeResponse, NodeServer, OwnerRevokeRequest, PeerRelayHttpServer, PostgresConfig,
    PostgresStore, RevokeSpool, SecretsGateClient, ShadowServer, SignerClient, SshLabels, Store,
    T3SshCheckClient, TokenReviewVerifier, DEFAULT_ACCESS_LABEL_PREFIX,
    DEFAULT_ATTESTATION_CACHE_SECONDS, DEFAULT_LINEAGE_ANNOTATION_PREFIX,
    DEFAULT_REVOCATION_RETENTION_HOURS, DEFAULT_REVOKE_PER_MINUTE, DEFAULT_SA_DIR,
};
use keywarden_db_gate::{
    parse_ro_addr, validate_tenant, DbBackend, DbGateConfig, DbGateServer, DbGateService, GateKey,
    InMemoryDbBackend, PgDbBackend, PgDbConfig,
};
use keywarden_gws_gate::{
    GwsAccountConfig, GwsGateConfig, GwsGateServer, GwsGateService, GwsTokenExchange,
    HttpGwsConfig, HttpGwsTokenExchange, InMemoryGwsTokenExchange,
    DEFAULT_RATE_LIMIT_PER_MIN as GWS_DEFAULT_RATE_LIMIT_PER_MIN,
};
use keywarden_node::{
    run_daemon_live, run_principals_live_with_expected_uid, run_reap_live, NodeConfig, UserDbServer,
};
use keywarden_secrets_gate::{
    GateTokenSource, HttpSecretsBackend, HttpSecretsConfig, InMemorySecretsBackend, SecretsBackend,
    SecretsGateConfig, SecretsGateServer, SecretsGateService,
    DEFAULT_RATE_LIMIT_PER_MIN as SECRETS_DEFAULT_RATE_LIMIT_PER_MIN,
};
use keywarden_signer::{
    CaSigner, NodeKeyRing, ServerConfig, SignerConfig, SignerServer, SignerService, StaticTargets,
};
use keywarden_token::{
    TrustedKey, TrustedKeyRing, DEFAULT_MAX_GRANT_MINUTES, DEFAULT_MAX_WINDOW_MINUTES,
};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerKeyEntry {
    kid: String,
    iss: String,
    public_key_hex: String,
}

fn load_issuer_keys_file(path: &Path) -> Result<TrustedKeyRing, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read issuer keys: {e}"))?;
    let entries: Vec<IssuerKeyEntry> =
        serde_json::from_str(&raw).map_err(|e| format!("invalid issuer keys JSON: {e}"))?;
    let mut ring = TrustedKeyRing::new();
    for entry in entries {
        let key = TrustedKey::from_hex(entry.kid, entry.iss, &entry.public_key_hex)
            .map_err(|e| e.to_string())?;
        ring.insert(key).map_err(|e| e.to_string())?;
    }
    Ok(ring)
}

fn load_node_keys_file(path: &Path) -> Result<NodeKeyRing, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read node keys: {e}"))?;
    let map: BTreeMap<String, String> =
        serde_json::from_str(&raw).map_err(|e| format!("invalid node keys JSON: {e}"))?;
    let mut ring = NodeKeyRing::new();
    for (node, encoded) in map {
        ring.insert_encoded(node, &encoded)
            .map_err(|e| e.to_string())?;
    }
    Ok(ring)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Broker,
    Signer,
    Node,
    DbGate,
    SecretsGate,
    GwsGate,
    AwsGate,
}

impl Role {
    fn parse(arg: &str) -> Option<Self> {
        match arg {
            "broker" => Some(Self::Broker),
            "signer" => Some(Self::Signer),
            "node" => Some(Self::Node),
            "db-gate" => Some(Self::DbGate),
            "secrets-gate" => Some(Self::SecretsGate),
            "gws-gate" => Some(Self::GwsGate),
            "aws-gate" => Some(Self::AwsGate),
            _ => None,
        }
    }
}

fn usage() -> &'static str {
    "Usage: keywarden <broker|signer|node|db-gate|secrets-gate|gws-gate|aws-gate|owner-revoke> | --version | --help"
}

fn owner_revoke_usage() -> &'static str {
    "Usage: keywarden owner-revoke [--node-socket <path>] --actor <name> \
     [--grant-id <id>] [--pod <uid>] [--thread-id <id>] [--include-descendants] \
     [--reason <text>]\n     --node-socket defaults to /run/keywarden-node/node.sock (env: KEYWARDEN_NODE_SOCKET)"
}

fn db_gate_usage() -> &'static str {
    "Usage: keywarden db-gate --socket <path> --allowed-uid <uid> \
     --allowed-tenants <comma-list> [--minter-dsn <dsn>] [--ro-addr <host:port>] \
     [--pg-ca-cert <path>] [--pg-disable-tls] [--gate-key-file <path>] \
     [--max-mint-ttl-seconds <n>] [--in-memory-backend]\n     \
     Note: --ro-addr must point to a read-only replica or separate database/cluster from --minter-dsn so agent advisory locks cannot block minter operations.\n     \
     Env fallbacks: KEYWARDEN_DB_MINTER_URL, KEYWARDEN_DB_GATE_KEY"
}

fn secrets_gate_usage() -> &'static str {
    "Usage: keywarden secrets-gate --socket <path> --allowed-uid <uid> \
     [--broker-url <url>] [--token-file <path>] [--ca-cert <path>] \
     [--rate-per-minute <n>] [--in-memory-backend]"
}

fn gws_gate_usage() -> &'static str {
    "Usage: keywarden gws-gate --socket <path> --allowed-uid <uid> \
     --accounts-file <path> [--ca-cert <path>] [--rate-per-minute <n>] \
     [--in-memory-backend]"
}

fn aws_gate_usage() -> &'static str {
    "Usage: keywarden aws-gate --socket <path> --allowed-uid <uid> \
     --profiles-file <path> [--portal-url <url>] [--token-file <path>] \
     [--ca-cert <path>] [--rate-per-minute <n>] [--in-memory-backend]"
}

fn signer_usage() -> &'static str {
    "Usage: keywarden signer --socket <path> --state-dir <dir> --ca-key <path> \
     --deployment-id <id> --allowed-uid <uid> --issuer-keys <json> --node-keys <json> \
     [--max-grant-minutes <n>] [--max-window-minutes <n>] [--static-targets <json>]\n     [--no-strict-perms] [--no-seccomp]"
}

fn broker_usage() -> &'static str {
    "Usage: keywarden broker --socket-dir <dir> [--node-socket <path>] --signer-socket <path> \
     --signer-uid <uid> --spool-dir <dir> --metrics-addr <host:port> --deployment-id <id> \
     --issuer-keys <json> --node-keys <json> [--pod-uid <uid>] [--database-url <dsn>] \
     [--pg-ca-cert <path>] [--pg-disable-tls] [--in-memory-store] [--migrate] \
     [--allowed-node-uid <uid>] [--shadow-socket <path> --allowed-shadow-uid <uid>] \
     [--db-gate-socket <path> --db-gate-uid <uid>] \
     [--secrets-gate-socket <path> --secrets-gate-uid <uid>] \
     [--gws-gate-socket <path> --gws-gate-uid <uid>] \
     [--aws-gate-socket <path> --aws-gate-uid <uid>] \
     [--max-grant-minutes <n>] [--max-window-minutes <n>] [--max-db-read-minutes <n>]\n     [--attestation-cache-seconds <n>]\n     [--revoke-per-minute <n>] [--revocation-retention-hours <n>]\n     [--static-targets <json>] [--metrics-targets <json>] [--access-label-prefix <prefix>]\n     [--kube-pod-labeler]\n     [--ssh-label-prefix <prefix> [--ssh-owner-label <key>=<value>]]\n     [--kube-pod-lineage] [--kube-pod-lineage-prefix <prefix>]\n     [--t3-ssh-cancel-socket <path> --t3-ssh-cancel-peer-uid <uid> --t3-ssh-evidence-key-file <file>]\n     [--t3-ssh-check-socket <path> --t3-ssh-check-peer-uid <uid>]\n     [--require-sa-token --sa-audience <aud> --allowed-namespace <ns>...]\n     [--enter-host-cgroup-ns]\n     [--peer-relay-addr <host:port>] [--peer-relay-audience <aud>]\n     Env fallbacks: KEYWARDEN_DATABASE_URL, KEYWARDEN_REVOKE_PER_MINUTE, KEYWARDEN_REVOCATION_RETENTION_HOURS, KEYWARDEN_PEER_RELAY_ADDR, KEYWARDEN_PEER_RELAY_AUDIENCE\n     --node-socket defaults to /run/keywarden-node/node.sock"
}

fn node_usage() -> &'static str {
    "Usage: keywarden node [--config <path>] <userdb|principals|reap|daemon> [args]\n\
     Subcommands:\n\
       userdb [--socket <path>]                          Serve systemd io.systemd.UserDatabase Varlink\n\
       principals [--uid <uid>] <user> <key_id> <serial> Run sshd AuthorizedPrincipalsCommand\n\
       reap                                              End expired sessions and write Prometheus metrics\n\
       daemon [--no-strict-perms] [--peer-broker <url>...]  Sync KRL revocations and submit signed attestations"
}

fn run_node<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args.map(|a| a.as_ref().to_owned()).collect();
    if raw_args.is_empty() {
        return Err(node_usage().to_owned());
    }

    let mut config_path: Option<PathBuf> = None;
    let mut subcommand: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut idx = 0usize;

    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        match arg.as_str() {
            "--help" | "-h" => return Ok(node_usage().to_owned()),
            "--config" => {
                idx += 1;
                let val = raw_args
                    .get(idx)
                    .ok_or_else(|| "missing value for --config".to_owned())?;
                config_path = Some(PathBuf::from(val));
            }
            _ => {
                if subcommand.is_none() {
                    subcommand = Some(arg.clone());
                } else {
                    rest.push(arg.clone());
                }
            }
        }
        idx += 1;
    }

    let Some(subcmd) = subcommand else {
        return Err(node_usage().to_owned());
    };

    let cfg_path = NodeConfig::resolve_path(config_path.as_deref());
    let mut cfg = NodeConfig::load_from_file(&cfg_path).map_err(|e| e.to_string())?;

    match subcmd.as_str() {
        "principals" => {
            let mut expected_uid: Option<u32> = None;
            let mut positional: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--uid" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --uid".to_owned())?;
                        let parsed = val
                            .parse::<u32>()
                            .map_err(|_| format!("invalid --uid value '{val}'"))?;
                        expected_uid = Some(parsed);
                    }
                    other if other.starts_with("--") => {
                        return Err(format!(
                            "unknown principals flag '{other}'\nUsage: keywarden node [--config <path>] principals [--uid <uid>] <user> <key_id> <serial>"
                        ));
                    }
                    other => positional.push(other.to_owned()),
                }
                i += 1;
            }
            if positional.len() != 3 {
                return Err(
                    "Usage: keywarden node [--config <path>] principals [--uid <uid>] <user> <key_id> <serial>"
                        .to_owned(),
                );
            }
            match run_principals_live_with_expected_uid(
                &cfg,
                &positional[0],
                &positional[1],
                &positional[2],
                expected_uid,
            ) {
                Ok(Some(principal)) => Ok(principal),
                Ok(None) => Ok(String::new()),
                Err(err) => Err(err.to_string()),
            }
        }
        "userdb" => {
            let mut socket_path: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--socket" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --socket".to_owned())?;
                        socket_path = Some(PathBuf::from(val));
                    }
                    other => {
                        return Err(format!("unknown userdb flag '{other}'\n{}", node_usage()));
                    }
                }
                i += 1;
            }
            let server = match socket_path {
                Some(path) => UserDbServer::bind(cfg, &path),
                None => UserDbServer::from_systemd_activation(cfg),
            }
            .map_err(|e| e.to_string())?;
            server.serve().map_err(|e| e.to_string())?;
            Ok(String::new())
        }
        "reap" => {
            if !rest.is_empty() {
                return Err(format!("unexpected arguments for reap\n{}", node_usage()));
            }
            run_reap_live(&cfg).map_err(|e| e.to_string())?;
            Ok(String::new())
        }
        "daemon" => {
            let mut strict_perms = true;
            let mut cli_peer_brokers: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--no-strict-perms" => strict_perms = false,
                    "--peer-broker" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or_else(|| "missing value for --peer-broker".to_owned())?;
                        cli_peer_brokers.push(val.clone());
                    }
                    other => {
                        return Err(format!("unknown daemon flag '{other}'\n{}", node_usage()));
                    }
                }
                i += 1;
            }
            if !cli_peer_brokers.is_empty() {
                cfg.peer_broker_urls = cli_peer_brokers;
                cfg.validate().map_err(|e| e.to_string())?;
            } else if let Ok(raw_peers) = env::var(keywarden_node::PEER_BROKERS_ENV_VAR) {
                let parsed = keywarden_node::parse_peer_broker_list(&raw_peers);
                if !parsed.is_empty() {
                    cfg.peer_broker_urls = parsed;
                    cfg.validate().map_err(|e| e.to_string())?;
                }
            }
            run_daemon_live(&cfg, strict_perms).map_err(|e| e.to_string())?;
            Ok(String::new())
        }
        other => Err(format!(
            "unknown node subcommand '{other}'\n{}",
            node_usage()
        )),
    }
}

fn run_signer<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut ca_key_path: Option<PathBuf> = None;
    let mut deployment_id: Option<String> = None;
    let mut allowed_uid: Option<u32> = None;
    let mut issuer_keys_path: Option<PathBuf> = None;
    let mut node_keys_path: Option<PathBuf> = None;
    let mut max_grant_minutes = DEFAULT_MAX_GRANT_MINUTES;
    let mut max_window_minutes = DEFAULT_MAX_WINDOW_MINUTES;
    let mut static_targets_path: Option<PathBuf> = None;
    let mut strict_perms = true;
    let mut enable_seccomp = cfg!(target_os = "linux");

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => socket_path = Some(PathBuf::from(next_val("--socket")?)),
            "--state-dir" => state_dir = Some(PathBuf::from(next_val("--state-dir")?)),
            "--ca-key" => ca_key_path = Some(PathBuf::from(next_val("--ca-key")?)),
            "--deployment-id" => deployment_id = Some(next_val("--deployment-id")?),
            "--allowed-uid" => {
                let raw = next_val("--allowed-uid")?;
                allowed_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-uid '{raw}'"))?,
                );
            }
            "--issuer-keys" => issuer_keys_path = Some(PathBuf::from(next_val("--issuer-keys")?)),
            "--node-keys" => node_keys_path = Some(PathBuf::from(next_val("--node-keys")?)),
            "--max-grant-minutes" => {
                let raw = next_val("--max-grant-minutes")?;
                max_grant_minutes = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-grant-minutes '{raw}'"))?;
            }
            "--max-window-minutes" => {
                let raw = next_val("--max-window-minutes")?;
                max_window_minutes = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-window-minutes '{raw}'"))?;
            }
            "--static-targets" => {
                static_targets_path = Some(PathBuf::from(next_val("--static-targets")?));
            }
            "--no-strict-perms" => strict_perms = false,
            "--no-seccomp" => enable_seccomp = false,
            "--help" | "-h" => return Ok(signer_usage().to_owned()),
            other => return Err(format!("unknown signer flag '{other}'\n{}", signer_usage())),
        }
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket".to_owned())?;
    let state_dir = state_dir.ok_or_else(|| "missing --state-dir".to_owned())?;
    let ca_key_path = ca_key_path.ok_or_else(|| "missing --ca-key".to_owned())?;
    let deployment_id = deployment_id.ok_or_else(|| "missing --deployment-id".to_owned())?;
    let allowed_broker_uid = allowed_uid.ok_or_else(|| "missing --allowed-uid".to_owned())?;
    let issuer_keys_path = issuer_keys_path.ok_or_else(|| "missing --issuer-keys".to_owned())?;
    let node_keys_path = node_keys_path.ok_or_else(|| "missing --node-keys".to_owned())?;

    let issuer_keys = load_issuer_keys_file(&issuer_keys_path)?;
    let node_keys = load_node_keys_file(&node_keys_path)?;
    let ca = CaSigner::from_file(&ca_key_path, strict_perms).map_err(|e| e.to_string())?;

    let mut svc_cfg = SignerConfig::new(deployment_id, state_dir, issuer_keys, node_keys);
    svc_cfg.max_grant_minutes = max_grant_minutes;
    svc_cfg.max_window_minutes = max_window_minutes;
    svc_cfg.strict_perms = strict_perms;
    if let Some(p) = &static_targets_path {
        svc_cfg.static_targets = StaticTargets::from_json_file(p).map_err(|e| e.to_string())?;
    }

    let service = Arc::new(SignerService::new(svc_cfg, ca).map_err(|e| e.to_string())?);
    let server = SignerServer::bind(
        ServerConfig {
            socket_path,
            allowed_broker_uid,
            strict_perms,
            enable_seccomp,
        },
        service,
    )
    .map_err(|e| e.to_string())?;
    server.serve().map_err(|e| e.to_string())?;
    Ok(String::new())
}

/// Default path of the root-only node socket, outside the agent-visible socket folder.
const DEFAULT_NODE_SOCKET: &str = "/run/keywarden-node/node.sock";

/// Parsed `keywarden broker` command line.
#[derive(Debug)]
struct BrokerCli {
    socket_dir: PathBuf,
    pod_uid: String,
    self_pod_uid: Option<String>,
    node_socket: PathBuf,
    signer_socket: PathBuf,
    signer_uid: u32,
    spool_dir: PathBuf,
    metrics_addr: SocketAddr,
    deployment_id: String,
    issuer_keys_path: PathBuf,
    node_keys_path: PathBuf,
    database_url: Option<String>,
    pg_ca_cert: Option<PathBuf>,
    pg_disable_tls: bool,
    in_memory_store: bool,
    migrate: bool,
    allowed_node_uid: u32,
    shadow_socket: Option<PathBuf>,
    allowed_shadow_uid: Option<u32>,
    db_gate_socket: Option<PathBuf>,
    db_gate_uid: Option<u32>,
    secrets_gate_socket: Option<PathBuf>,
    secrets_gate_uid: Option<u32>,
    gws_gate_socket: Option<PathBuf>,
    gws_gate_uid: Option<u32>,
    aws_gate_socket: Option<PathBuf>,
    aws_gate_uid: Option<u32>,
    static_targets_path: Option<PathBuf>,
    metrics_targets: BTreeMap<String, Vec<u16>>,
    access_label_prefix: String,
    kube_pod_labeler: bool,
    ssh_labels: Option<SshLabels>,
    kube_pod_lineage: bool,
    kube_pod_lineage_prefix: String,
    t3_ssh_cancellation: Option<(PathBuf, u32, PathBuf)>,
    t3_ssh_check: Option<(PathBuf, u32)>,
    max_grant_minutes: u32,
    max_window_minutes: u32,
    max_db_read_minutes: Option<u32>,
    attestation_cache_seconds: i64,
    revoke_per_minute: usize,
    revocation_retention_hours: i64,
    require_sa_token: bool,
    sa_audience: Option<String>,
    allowed_namespaces: Vec<String>,
    enter_host_cgroup_ns: bool,
    peer_relay_addr: Option<SocketAddr>,
    peer_relay_audience: Option<String>,
}

fn parse_metrics_targets_json(raw: &str) -> Result<BTreeMap<String, Vec<u16>>, String> {
    let map: BTreeMap<String, Vec<u16>> =
        serde_json::from_str(raw).map_err(|e| format!("invalid --metrics-targets JSON: {e}"))?;
    for (target, ports) in &map {
        if target.trim().is_empty() || target.trim() != target {
            return Err(format!("invalid --metrics-targets target name '{target}'"));
        }
        if ports.is_empty() {
            return Err(format!(
                "invalid --metrics-targets entry '{target}': port list must not be empty"
            ));
        }
        if ports.contains(&0) {
            return Err(format!(
                "invalid --metrics-targets entry '{target}': port must be non-zero"
            ));
        }
    }
    Ok(map)
}

#[derive(Debug)]
enum BrokerParse {
    Help,
    Run(Box<BrokerCli>),
}

fn parse_broker_args<I, S>(args: I, env_pod_uid: Option<String>) -> Result<BrokerParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    parse_broker_args_with_env(
        args,
        env_pod_uid,
        env::var("KEYWARDEN_REVOKE_PER_MINUTE").ok(),
        env::var("KEYWARDEN_REVOCATION_RETENTION_HOURS").ok(),
    )
}

fn parse_broker_args_with_env<I, S>(
    args: I,
    env_pod_uid: Option<String>,
    env_revoke_per_minute: Option<String>,
    env_revocation_retention_hours: Option<String>,
) -> Result<BrokerParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_dir: Option<PathBuf> = None;
    let mut pod_uid: Option<String> = env_pod_uid;
    let mut node_socket: Option<PathBuf> = None;
    let mut signer_socket: Option<PathBuf> = None;
    let mut signer_uid: Option<u32> = None;
    let mut spool_dir: Option<PathBuf> = None;
    let mut metrics_addr: Option<SocketAddr> = None;
    let mut deployment_id: Option<String> = None;
    let mut issuer_keys_path: Option<PathBuf> = None;
    let mut node_keys_path: Option<PathBuf> = None;
    let mut database_url: Option<String> = env::var("KEYWARDEN_DATABASE_URL").ok();
    let mut pg_ca_cert: Option<PathBuf> = None;
    let mut pg_disable_tls = false;
    let mut in_memory_store = false;
    let mut migrate = false;
    let mut allowed_node_uid: u32 = 0;
    let mut shadow_socket: Option<PathBuf> = None;
    let mut allowed_shadow_uid: Option<u32> = None;
    let mut db_gate_socket: Option<PathBuf> = None;
    let mut db_gate_uid: Option<u32> = None;
    let mut secrets_gate_socket: Option<PathBuf> = None;
    let mut secrets_gate_uid: Option<u32> = None;
    let mut gws_gate_socket: Option<PathBuf> = None;
    let mut gws_gate_uid: Option<u32> = None;
    let mut aws_gate_socket: Option<PathBuf> = None;
    let mut aws_gate_uid: Option<u32> = None;
    let mut static_targets_path: Option<PathBuf> = None;
    let mut metrics_targets: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    let mut access_label_prefix = DEFAULT_ACCESS_LABEL_PREFIX.to_owned();
    let mut kube_pod_labeler = false;
    let mut ssh_label_prefix: Option<String> = None;
    let mut ssh_owner_label: Option<(String, String)> = None;
    let mut kube_pod_lineage = false;
    let mut cancel_socket = None;
    let mut cancel_peer_uid = None;
    let mut evidence_key_file = None;
    let mut check_socket = None;
    let mut check_peer_uid = None;
    let mut kube_pod_lineage_prefix = DEFAULT_LINEAGE_ANNOTATION_PREFIX.to_owned();
    let mut max_grant_minutes = DEFAULT_MAX_GRANT_MINUTES;
    let mut max_db_read_minutes: Option<u32> = None;
    let mut max_window_minutes = DEFAULT_MAX_WINDOW_MINUTES;
    let mut attestation_cache_seconds = DEFAULT_ATTESTATION_CACHE_SECONDS;
    let mut revoke_per_minute = match env_revoke_per_minute.filter(|v| !v.trim().is_empty()) {
        Some(raw) => raw
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid KEYWARDEN_REVOKE_PER_MINUTE '{raw}'"))?,
        None => DEFAULT_REVOKE_PER_MINUTE,
    };
    let mut revocation_retention_hours =
        match env_revocation_retention_hours.filter(|v| !v.trim().is_empty()) {
            Some(raw) => raw
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| format!("invalid KEYWARDEN_REVOCATION_RETENTION_HOURS '{raw}'"))?,
            None => DEFAULT_REVOCATION_RETENTION_HOURS,
        };
    let mut require_sa_token = false;
    let mut sa_audience: Option<String> = None;
    let mut allowed_namespaces: Vec<String> = Vec::new();
    let mut enter_host_cgroup_ns = false;
    let mut peer_relay_addr: Option<SocketAddr> = match env::var("KEYWARDEN_PEER_RELAY_ADDR")
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(raw) => Some(
            raw.trim()
                .parse::<SocketAddr>()
                .map_err(|_| format!("invalid KEYWARDEN_PEER_RELAY_ADDR '{raw}'"))?,
        ),
        None => None,
    };
    let mut peer_relay_audience: Option<String> = env::var("KEYWARDEN_PEER_RELAY_AUDIENCE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket-dir" => socket_dir = Some(PathBuf::from(next_val("--socket-dir")?)),
            "--pod-uid" => pod_uid = Some(next_val("--pod-uid")?),
            "--node-socket" => node_socket = Some(PathBuf::from(next_val("--node-socket")?)),
            "--signer-socket" => signer_socket = Some(PathBuf::from(next_val("--signer-socket")?)),
            "--signer-uid" => {
                let raw = next_val("--signer-uid")?;
                signer_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --signer-uid '{raw}'"))?,
                );
            }
            "--spool-dir" => spool_dir = Some(PathBuf::from(next_val("--spool-dir")?)),
            "--metrics-addr" => {
                let raw = next_val("--metrics-addr")?;
                metrics_addr = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|_| format!("invalid --metrics-addr '{raw}'"))?,
                );
            }
            "--deployment-id" => deployment_id = Some(next_val("--deployment-id")?),
            "--issuer-keys" => issuer_keys_path = Some(PathBuf::from(next_val("--issuer-keys")?)),
            "--node-keys" => node_keys_path = Some(PathBuf::from(next_val("--node-keys")?)),
            "--database-url" => database_url = Some(next_val("--database-url")?),
            "--pg-ca-cert" => pg_ca_cert = Some(PathBuf::from(next_val("--pg-ca-cert")?)),
            "--pg-disable-tls" => pg_disable_tls = true,
            "--in-memory-store" => in_memory_store = true,
            "--migrate" => migrate = true,
            "--allowed-node-uid" => {
                let raw = next_val("--allowed-node-uid")?;
                allowed_node_uid = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --allowed-node-uid '{raw}'"))?;
            }
            "--shadow-socket" => {
                shadow_socket = Some(PathBuf::from(next_val("--shadow-socket")?));
            }
            "--allowed-shadow-uid" => {
                let raw = next_val("--allowed-shadow-uid")?;
                allowed_shadow_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-shadow-uid '{raw}'"))?,
                );
            }
            "--db-gate-socket" => {
                db_gate_socket = Some(PathBuf::from(next_val("--db-gate-socket")?));
            }
            "--db-gate-uid" => {
                let raw = next_val("--db-gate-uid")?;
                db_gate_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --db-gate-uid '{raw}'"))?,
                );
            }
            "--secrets-gate-socket" => {
                secrets_gate_socket = Some(PathBuf::from(next_val("--secrets-gate-socket")?));
            }
            "--secrets-gate-uid" => {
                let raw = next_val("--secrets-gate-uid")?;
                secrets_gate_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --secrets-gate-uid '{raw}'"))?,
                );
            }
            "--gws-gate-socket" => {
                gws_gate_socket = Some(PathBuf::from(next_val("--gws-gate-socket")?));
            }
            "--gws-gate-uid" => {
                let raw = next_val("--gws-gate-uid")?;
                gws_gate_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --gws-gate-uid '{raw}'"))?,
                );
            }
            "--aws-gate-socket" => {
                aws_gate_socket = Some(PathBuf::from(next_val("--aws-gate-socket")?));
            }
            "--aws-gate-uid" => {
                let raw = next_val("--aws-gate-uid")?;
                aws_gate_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --aws-gate-uid '{raw}'"))?,
                );
            }
            "--max-grant-minutes" => {
                let raw = next_val("--max-grant-minutes")?;
                max_grant_minutes = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-grant-minutes '{raw}'"))?;
            }
            "--max-db-read-minutes" => {
                let raw = next_val("--max-db-read-minutes")?;
                let val = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-db-read-minutes '{raw}'"))?;
                if val == 0 {
                    return Err("--max-db-read-minutes must be at least 1".to_owned());
                }
                max_db_read_minutes = Some(val);
            }
            "--max-window-minutes" => {
                let raw = next_val("--max-window-minutes")?;
                max_window_minutes = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --max-window-minutes '{raw}'"))?;
            }
            "--attestation-cache-seconds" => {
                let raw = next_val("--attestation-cache-seconds")?;
                attestation_cache_seconds = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|v| *v >= 0)
                    .ok_or_else(|| format!("invalid --attestation-cache-seconds '{raw}'"))?;
            }
            "--revoke-per-minute" => {
                let raw = next_val("--revoke-per-minute")?;
                revoke_per_minute = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --revoke-per-minute '{raw}'"))?;
            }
            "--revocation-retention-hours" => {
                let raw = next_val("--revocation-retention-hours")?;
                revocation_retention_hours = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|v| *v >= 1)
                    .ok_or_else(|| format!("invalid --revocation-retention-hours '{raw}'"))?;
            }
            "--static-targets" => {
                static_targets_path = Some(PathBuf::from(next_val("--static-targets")?));
            }
            "--metrics-targets" => {
                let raw = next_val("--metrics-targets")?;
                metrics_targets = parse_metrics_targets_json(&raw)?;
            }
            "--access-label-prefix" => {
                let val = next_val("--access-label-prefix")?;
                if val.trim().is_empty() || val.trim() != val {
                    return Err(format!("invalid --access-label-prefix '{val}'"));
                }
                access_label_prefix = val;
            }
            "--kube-pod-labeler" => kube_pod_labeler = true,
            "--ssh-label-prefix" => ssh_label_prefix = Some(next_val("--ssh-label-prefix")?),
            "--ssh-owner-label" => {
                let raw = next_val("--ssh-owner-label")?;
                let (key, value) = raw.split_once('=').ok_or_else(|| {
                    format!("invalid --ssh-owner-label '{raw}', expected <key>=<value>")
                })?;
                ssh_owner_label = Some((key.to_owned(), value.to_owned()));
            }
            "--kube-pod-lineage" => kube_pod_lineage = true,
            "--t3-ssh-cancel-socket" => {
                cancel_socket = Some(PathBuf::from(next_val("--t3-ssh-cancel-socket")?));
            }
            "--t3-ssh-cancel-peer-uid" => {
                let raw = next_val("--t3-ssh-cancel-peer-uid")?;
                cancel_peer_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --t3-ssh-cancel-peer-uid '{raw}'"))?,
                );
            }
            "--t3-ssh-evidence-key-file" => {
                evidence_key_file = Some(PathBuf::from(next_val("--t3-ssh-evidence-key-file")?));
            }
            "--t3-ssh-check-socket" => {
                check_socket = Some(PathBuf::from(next_val("--t3-ssh-check-socket")?));
            }
            "--t3-ssh-check-peer-uid" => {
                let raw = next_val("--t3-ssh-check-peer-uid")?;
                check_peer_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --t3-ssh-check-peer-uid '{raw}'"))?,
                );
            }
            "--kube-pod-lineage-prefix" => {
                let val = next_val("--kube-pod-lineage-prefix")?;
                if val.trim().is_empty() || val.trim() != val || val.contains('/') {
                    return Err(format!("invalid --kube-pod-lineage-prefix '{val}'"));
                }
                kube_pod_lineage_prefix = val;
            }
            "--require-sa-token" => require_sa_token = true,
            "--sa-audience" => sa_audience = Some(next_val("--sa-audience")?),
            "--allowed-namespace" => allowed_namespaces.push(next_val("--allowed-namespace")?),
            "--enter-host-cgroup-ns" => enter_host_cgroup_ns = true,
            "--peer-relay-addr" => {
                let raw = next_val("--peer-relay-addr")?;
                peer_relay_addr = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|_| format!("invalid --peer-relay-addr '{raw}'"))?,
                );
            }
            "--peer-relay-audience" => {
                let raw = next_val("--peer-relay-audience")?;
                if raw.trim().is_empty() {
                    return Err("--peer-relay-audience must not be empty".to_owned());
                }
                peer_relay_audience = Some(raw.trim().to_owned());
            }
            "--help" | "-h" => return Ok(BrokerParse::Help),
            other => return Err(format!("unknown broker flag '{other}'\n{}", broker_usage())),
        }
    }

    if !require_sa_token && (sa_audience.is_some() || !allowed_namespaces.is_empty()) {
        return Err("--sa-audience and --allowed-namespace need --require-sa-token".to_owned());
    }
    if require_sa_token {
        if sa_audience.as_deref().is_none_or(str::is_empty) {
            return Err("--require-sa-token needs --sa-audience".to_owned());
        }
        if allowed_namespaces.is_empty() {
            return Err("--require-sa-token needs at least one --allowed-namespace".to_owned());
        }
    }

    let ssh_labels = match (ssh_label_prefix, ssh_owner_label) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err("--ssh-owner-label requires --ssh-label-prefix".to_owned());
        }
        // Without them no pod can be labelled, and every SSH grant would open no network.
        (Some(_), _) if !kube_pod_labeler || !require_sa_token => {
            return Err(
                "--ssh-label-prefix requires --kube-pod-labeler and --require-sa-token".to_owned(),
            );
        }
        (Some(prefix), owner) => Some(
            SshLabels::new(prefix, owner)
                .map_err(|e| format!("invalid SSH network labels: {e}"))?,
        ),
    };

    if shadow_socket.is_some() && allowed_shadow_uid.is_none() {
        return Err("--shadow-socket requires --allowed-shadow-uid".to_owned());
    }
    if db_gate_socket.is_some() && db_gate_uid.is_none() {
        return Err("--db-gate-socket requires --db-gate-uid".to_owned());
    }
    if db_gate_uid.is_some() && db_gate_socket.is_none() {
        return Err("--db-gate-uid requires --db-gate-socket".to_owned());
    }
    if secrets_gate_socket.is_some() && secrets_gate_uid.is_none() {
        return Err("--secrets-gate-socket requires --secrets-gate-uid".to_owned());
    }
    if secrets_gate_uid.is_some() && secrets_gate_socket.is_none() {
        return Err("--secrets-gate-uid requires --secrets-gate-socket".to_owned());
    }
    if gws_gate_socket.is_some() && gws_gate_uid.is_none() {
        return Err("--gws-gate-socket requires --gws-gate-uid".to_owned());
    }
    if gws_gate_uid.is_some() && gws_gate_socket.is_none() {
        return Err("--gws-gate-uid requires --gws-gate-socket".to_owned());
    }
    if aws_gate_socket.is_some() && aws_gate_uid.is_none() {
        return Err("--aws-gate-socket requires --aws-gate-uid".to_owned());
    }
    if aws_gate_uid.is_some() && aws_gate_socket.is_none() {
        return Err("--aws-gate-uid requires --aws-gate-socket".to_owned());
    }

    let t3_ssh_cancellation = match (cancel_socket, cancel_peer_uid, evidence_key_file) {
        (None, None, None) => None,
        (Some(path), Some(uid), Some(key))
            if !in_memory_store && kube_pod_lineage && require_sa_token =>
        {
            Some((path, uid, key))
        }
        (Some(_), Some(_), Some(_)) => {
            return Err("T3 SSH cancellation requires PostgreSQL, --kube-pod-lineage and --require-sa-token".into());
        }
        _ => return Err("configure all three T3 SSH cancellation flags together".into()),
    };

    let t3_ssh_check = match (check_socket, check_peer_uid, t3_ssh_cancellation.is_some()) {
        (None, None, false) => None,
        (Some(path), Some(uid), true) => Some((path, uid)),
        _ => {
            return Err(
                "configure both T3 SSH owner check flags with the cancellation flags".into(),
            )
        }
    };

    let self_pod_uid = pod_uid
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    Ok(BrokerParse::Run(Box::new(BrokerCli {
        socket_dir: socket_dir.ok_or_else(|| "missing --socket-dir".to_owned())?,
        pod_uid: pod_uid.unwrap_or_else(|| format!("pid-{}", std::process::id())),
        self_pod_uid,
        node_socket: node_socket.unwrap_or_else(|| PathBuf::from(DEFAULT_NODE_SOCKET)),
        signer_socket: signer_socket.ok_or_else(|| "missing --signer-socket".to_owned())?,
        signer_uid: signer_uid.ok_or_else(|| "missing --signer-uid".to_owned())?,
        spool_dir: spool_dir.ok_or_else(|| "missing --spool-dir".to_owned())?,
        metrics_addr: metrics_addr.ok_or_else(|| "missing --metrics-addr".to_owned())?,
        deployment_id: deployment_id.ok_or_else(|| "missing --deployment-id".to_owned())?,
        issuer_keys_path: issuer_keys_path.ok_or_else(|| "missing --issuer-keys".to_owned())?,
        node_keys_path: node_keys_path.ok_or_else(|| "missing --node-keys".to_owned())?,
        database_url,
        pg_ca_cert,
        pg_disable_tls,
        in_memory_store,
        migrate,
        allowed_node_uid,
        shadow_socket,
        allowed_shadow_uid,
        db_gate_socket,
        db_gate_uid,
        secrets_gate_socket,
        secrets_gate_uid,
        gws_gate_socket,
        gws_gate_uid,
        aws_gate_socket,
        aws_gate_uid,
        static_targets_path,
        metrics_targets,
        access_label_prefix,
        kube_pod_labeler,
        ssh_labels,
        kube_pod_lineage,
        kube_pod_lineage_prefix,
        t3_ssh_cancellation,
        t3_ssh_check,
        max_grant_minutes,
        max_window_minutes,
        max_db_read_minutes,
        attestation_cache_seconds,
        revoke_per_minute,
        revocation_retention_hours,
        require_sa_token,
        sa_audience,
        allowed_namespaces,
        enter_host_cgroup_ns,
        peer_relay_addr,
        peer_relay_audience,
    })))
}

/// Joins the host cgroup namespace (the one of PID 1) before any thread starts.
///
/// A Kubernetes pod normally gets a private cgroup namespace, so `/proc/<peer>/cgroup`
/// shows paths relative to the pod cgroup and the pod UID cannot be read. A broker that
/// runs with `hostPID: true` and `CAP_SYS_ADMIN` can join the host namespace. The call must
/// run on the main thread before the async runtime starts, because a thread keeps the
/// cgroup namespace of the thread that created it.
#[cfg(target_os = "linux")]
fn enter_host_cgroup_namespace() -> Result<(), String> {
    let ns = fs::File::open("/proc/1/ns/cgroup")
        .map_err(|e| format!("open /proc/1/ns/cgroup (needs hostPID): {e}"))?;
    nix::sched::setns(&ns, nix::sched::CloneFlags::CLONE_NEWCGROUP)
        .map_err(|e| format!("setns(host cgroup namespace) failed (needs CAP_SYS_ADMIN): {e}"))
}

#[cfg(not(target_os = "linux"))]
fn enter_host_cgroup_namespace() -> Result<(), String> {
    Err("--enter-host-cgroup-ns is only supported on Linux".to_owned())
}

fn resolve_socket_path(path: &Path) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .ok_or_else(|| format!("invalid socket path: {}", path.display()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match parent.canonicalize() {
        Ok(dir) => Ok(dir.join(name)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(resolve_socket_path(parent)?.join(name))
        }
        Err(e) => Err(format!(
            "resolve socket directory '{}': {e}",
            parent.display()
        )),
    }
}

fn run_broker<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_broker_args(args, env::var("POD_UID").ok())? {
        BrokerParse::Help => return Ok(broker_usage().to_owned()),
        BrokerParse::Run(cli) => *cli,
    };
    let BrokerCli {
        socket_dir,
        pod_uid,
        self_pod_uid,
        node_socket,
        signer_socket,
        signer_uid,
        spool_dir,
        metrics_addr,
        deployment_id,
        issuer_keys_path,
        node_keys_path,
        database_url,
        pg_ca_cert,
        pg_disable_tls,
        in_memory_store,
        migrate,
        allowed_node_uid,
        shadow_socket,
        allowed_shadow_uid,
        db_gate_socket,
        db_gate_uid,
        secrets_gate_socket,
        secrets_gate_uid,
        gws_gate_socket,
        gws_gate_uid,
        aws_gate_socket,
        aws_gate_uid,
        static_targets_path,
        metrics_targets,
        access_label_prefix,
        kube_pod_labeler,
        ssh_labels,
        kube_pod_lineage,
        kube_pod_lineage_prefix,
        t3_ssh_cancellation,
        t3_ssh_check,
        max_grant_minutes,
        max_window_minutes,
        max_db_read_minutes,
        attestation_cache_seconds,
        revoke_per_minute,
        revocation_retention_hours,
        require_sa_token,
        sa_audience,
        allowed_namespaces,
        enter_host_cgroup_ns,
        peer_relay_addr,
        peer_relay_audience,
    } = cli;

    if enter_host_cgroup_ns {
        enter_host_cgroup_namespace()?;
    }

    let issuer_keys = load_issuer_keys_file(&issuer_keys_path)?;
    let node_keys = load_node_keys_file(&node_keys_path)?;
    let spool = RevokeSpool::open(&spool_dir).map_err(|e| e.to_string())?;
    let signer = SignerClient::new(&signer_socket, signer_uid);

    let mut broker_cfg = BrokerConfig::new(deployment_id, issuer_keys, node_keys);
    if let Some((ref path, uid)) = t3_ssh_check {
        broker_cfg.t3_ssh_check = Some(T3SshCheckClient::new(path, uid));
    }
    let cancellation_listener = match t3_ssh_cancellation {
        Some((path, uid, key_file)) => {
            let path = resolve_socket_path(&path)?;
            let per_pod =
                NodeServer::t3_ssh_pod_socket_path(&path, &pod_uid).map_err(|e| e.to_string())?;
            if path == per_pod {
                return Err("T3 SSH cancellation requires a separate stable socket path".into());
            }
            // The agent server normally creates this directory, so resolve it after creation.
            fs::create_dir_all(&socket_dir).map_err(|e| format!("create agent socket dir: {e}"))?;
            let agent_dir = socket_dir
                .canonicalize()
                .map_err(|e| format!("resolve agent socket dir: {e}"))?;
            if path.starts_with(&agent_dir) {
                return Err(
                    "T3 SSH cancellation socket must be outside the agent socket directory".into(),
                );
            }
            for other in [
                Some(&node_socket),
                Some(&signer_socket),
                shadow_socket.as_ref(),
                db_gate_socket.as_ref(),
                secrets_gate_socket.as_ref(),
                gws_gate_socket.as_ref(),
                aws_gate_socket.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                let other = resolve_socket_path(other)?;
                if path == other || per_pod == other {
                    return Err("T3 SSH cancellation socket must have a dedicated path".into());
                }
            }
            if let Some((ref check_socket, _)) = t3_ssh_check {
                let check_socket = resolve_socket_path(check_socket)?;
                if check_socket == path
                    || check_socket == per_pod
                    || check_socket.starts_with(&agent_dir)
                {
                    return Err("T3 SSH owner check socket must be private and dedicated".into());
                }
            }
            let raw = fs::read_to_string(&key_file)
                .map_err(|e| format!("read T3 SSH evidence key: {e}"))?;
            broker_cfg.t3_ssh_evidence_key =
                Some(keywarden_token::t3_ssh::parse_evidence_key(&raw).map_err(|e| e.to_string())?);
            Some((path, per_pod, uid))
        }
        None => None,
    };
    broker_cfg.max_grant_minutes = max_grant_minutes;
    broker_cfg.max_db_read_minutes = max_db_read_minutes;
    broker_cfg.max_window_minutes = max_window_minutes;
    broker_cfg.attestation_cache_seconds = attestation_cache_seconds;
    broker_cfg.revoke_per_minute = revoke_per_minute;
    broker_cfg.revocation_retention_hours = revocation_retention_hours;
    broker_cfg.metrics_targets = metrics_targets;
    broker_cfg.access_label_prefix = access_label_prefix;
    broker_cfg.ssh_labels = ssh_labels;
    broker_cfg.self_pod_uid = self_pod_uid;
    if kube_pod_labeler {
        let labeler = KubePodLabeler::in_cluster().map_err(|e| e.to_string())?;
        broker_cfg.pod_labeler = Arc::new(labeler);
    }
    if kube_pod_lineage {
        let resolver = KubePodLineageResolver::in_cluster_with_prefix(kube_pod_lineage_prefix)
            .map_err(|e| e.to_string())?;
        broker_cfg.lineage_resolver = Some(Arc::new(resolver));
    }
    if let (Some(sock), Some(uid)) = (db_gate_socket, db_gate_uid) {
        broker_cfg.db_gate = Some(Arc::new(DbGateClient::new(sock, uid)));
    }
    if let (Some(sock), Some(uid)) = (secrets_gate_socket, secrets_gate_uid) {
        broker_cfg.secrets_gate = Some(Arc::new(SecretsGateClient::new(sock, uid)));
    }
    if let (Some(sock), Some(uid)) = (gws_gate_socket, gws_gate_uid) {
        broker_cfg.gws_gate = Some(Arc::new(GwsGateClient::new(sock, uid)));
    }
    if let (Some(sock), Some(uid)) = (aws_gate_socket, aws_gate_uid) {
        broker_cfg.aws_gate = Some(Arc::new(AwsGateClient::new(sock, uid)));
    }
    if let Some(p) = &static_targets_path {
        broker_cfg.static_targets = StaticTargets::from_json_file(p).map_err(|e| e.to_string())?;
    }
    if require_sa_token {
        let audience = sa_audience.unwrap_or_default();
        let review = TokenReviewVerifier::from_in_cluster(audience, Path::new(DEFAULT_SA_DIR))
            .map_err(|e| e.to_string())?;
        let restricted = NamespaceRestrictedVerifier::new(Arc::new(review), allowed_namespaces)
            .map_err(|e| e.to_string())?;
        broker_cfg.sa_verifier = Some(Arc::new(restricted));
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let store: Arc<dyn Store> = if in_memory_store {
            Arc::new(InMemoryStore::new())
        } else {
            let dsn = database_url.ok_or_else(|| {
                "missing --database-url (or KEYWARDEN_DATABASE_URL, or --in-memory-store)"
                    .to_owned()
            })?;
            let pg_cfg = if pg_disable_tls {
                PostgresConfig::without_tls(dsn)
            } else {
                let ca = pg_ca_cert.ok_or_else(|| {
                    "missing --pg-ca-cert for TLS verify-full (or pass --pg-disable-tls)".to_owned()
                })?;
                PostgresConfig::verify_full(dsn, ca)
            };
            let pg = PostgresStore::new(pg_cfg).map_err(|e| e.to_string())?;
            if migrate {
                pg.apply_migrations().await.map_err(|e| e.to_string())?;
            }
            Arc::new(pg)
        };

        let service = Arc::new(
            BrokerService::new(broker_cfg, store, signer, spool).map_err(|e| e.to_string())?,
        );
        let ready = Arc::new(AtomicBool::new(false));
        let fatal_shutdown = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let agent_cfg = AgentServerConfig::new(socket_dir, pod_uid);
        let agent_server = AgentServer::bind(
            &agent_cfg,
            Arc::clone(&service),
            Arc::new(LinuxPeerIdentityResolver::new()),
            Arc::clone(&ready),
        )
        .map_err(|e| e.to_string())?
        .with_fatal_shutdown(shutdown_tx.clone(), Arc::clone(&fatal_shutdown));
        let node_server = NodeServer::bind(node_socket, allowed_node_uid, Arc::clone(&service))
            .map_err(|e| e.to_string())?
            .with_fatal_shutdown(
                shutdown_tx.clone(),
                Arc::clone(&ready),
                Arc::clone(&fatal_shutdown),
            );
        let shadow_server = match shadow_socket {
            Some(path) => {
                let uid = allowed_shadow_uid
                    .ok_or_else(|| "--shadow-socket requires --allowed-shadow-uid".to_owned())?;
                Some(
                    ShadowServer::bind(path, uid, Arc::clone(&service))
                        .map_err(|e| e.to_string())?
                        .with_fatal_shutdown(
                            shutdown_tx.clone(),
                            Arc::clone(&ready),
                            Arc::clone(&fatal_shutdown),
                        ),
                )
            }
            None => None,
        };
        let cancellation_server = match cancellation_listener {
            Some((stable, per_pod, uid)) => {
                let server =
                    NodeServer::bind_t3_ssh_cancellation(per_pod, uid, Arc::clone(&service))
                        .map_err(|e| e.to_string())?
                        .with_fatal_shutdown(
                            shutdown_tx.clone(),
                            Arc::clone(&ready),
                            Arc::clone(&fatal_shutdown),
                        );
                Some((stable, server))
            }
            None => None,
        };
        let mut liveness_sockets = vec![
            agent_server.pod_socket_path().to_path_buf(),
            node_server.socket_path().to_path_buf(),
        ];
        if let Some((_, server)) = &cancellation_server {
            liveness_sockets.push(server.socket_path().to_path_buf());
        }
        let http_server =
            MetricsHttpServer::bind(metrics_addr, Arc::clone(&service), Arc::clone(&ready))
                .await
                .map_err(|e| e.to_string())?
                .with_liveness_sockets(liveness_sockets)
                .with_fatal_shutdown(shutdown_tx.clone(), Arc::clone(&fatal_shutdown));

        let peer_relay_server = match peer_relay_addr {
            Some(addr) => match PeerRelayHttpServer::bind(addr, Arc::clone(&service)).await {
                Ok(mut srv) => {
                    if let Some(aud) = peer_relay_audience.as_deref() {
                        srv = srv.with_audience(aud);
                    }
                    let srv = srv
                        .with_fatal_shutdown(shutdown_tx.clone(), Arc::clone(&fatal_shutdown));
                    eprintln!(
                        "keywarden-broker: peer-relay HTTP listener bound on {} (audience '{}')",
                        srv.local_addr(),
                        srv.audience()
                    );
                    Some(srv)
                }
                Err(e) => {
                    service.metrics().record_peer_relay_bind_failure();
                    eprintln!(
                        "keywarden-broker: warning: peer-relay HTTP listener failed to bind on {addr}: {e}; continuing with local Unix sockets"
                    );
                    None
                }
            },
            None => None,
        };

        let (agent_server, cancellation_server) = agent_server
            .publish_or_drain(cancellation_server)
            .await
            .map_err(|e| format!("publish broker endpoints: {e}"))?;

        // Background spool flush loop.
        let flush_svc = Arc::clone(&service);
        let mut flush_rx = shutdown_rx.clone();
        let flush_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = flush_rx.changed() => {
                        if *flush_rx.borrow() {
                            let _ = flush_svc.flush_spool().await;
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = flush_svc.flush_spool().await;
                    }
                }
            }
        });

        // Background self-canary probe over this broker's real agent Unix socket.
        const CANARY_INTERVAL: Duration = Duration::from_secs(60);
        const CANARY_TIMEOUT: Duration = Duration::from_secs(10);
        const CANARY_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
        let canary_pod_socket = agent_server.pod_socket_path().to_path_buf();
        let canary_stable_link = agent_server.stable_link_path().to_path_buf();
        let canary_svc = Arc::clone(&service);
        let mut canary_rx = shutdown_rx.clone();
        let mut canary_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(CANARY_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = canary_rx.changed() => {
                        if *canary_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if *canary_rx.borrow() {
                            break;
                        }
                        let ok = keywarden_broker::probe_agent_canary(
                            &canary_pod_socket,
                            &canary_stable_link,
                            CANARY_TIMEOUT,
                        )
                        .await;
                        let now_unix_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        canary_svc.metrics().record_canary(ok, now_unix_secs);
                    }
                }
            }
        });

        // Background stale pod label sweep and periodic expired revocation pruning. Delay the
        // first tick so startup is never slowed down, and pass shutdown so the sweep stops cleanly
        // between grants.
        const LABEL_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
        const LABEL_SWEEP_SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
        const REVOCATION_PRUNE_EVERY_TICKS: u64 = 5;
        let sweep_svc = Arc::clone(&service);
        let mut sweep_rx = shutdown_rx.clone();
        let mut sweep_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + LABEL_SWEEP_INTERVAL,
                LABEL_SWEEP_INTERVAL,
            );
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut tick_count: u64 = 0;
            loop {
                tokio::select! {
                    _ = sweep_rx.changed() => {
                        if *sweep_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if *sweep_rx.borrow() {
                            break;
                        }
                        let _ = sweep_svc
                            .sweep_stale_labels_with_shutdown(sweep_rx.clone())
                            .await;
                        if *sweep_rx.borrow() {
                            break;
                        }
                        let _ = sweep_svc
                            .resign_expiring_ssh_grants(std::time::Duration::from_secs(10 * 60))
                            .await;
                        if *sweep_rx.borrow() {
                            break;
                        }
                        let _ = sweep_svc
                            .sweep_stale_db_roles_with_shutdown(sweep_rx.clone())
                            .await;
                        if *sweep_rx.borrow() {
                            break;
                        }
                        tick_count = tick_count.wrapping_add(1);
                        if tick_count % REVOCATION_PRUNE_EVERY_TICKS == 0 {
                            let _ = sweep_svc.prune_expired_revocations().await;
                        }
                    }
                }
            }
        });

        // Graceful SIGTERM / SIGINT handler.
        let sig_ready = Arc::clone(&ready);
        let sig_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            sig_ready.store(false, Ordering::Release);
            let _ = sig_tx.send(true);
        });

        let shadow_fut = async {
            if let Some(srv) = shadow_server {
                srv.serve(shutdown_rx.clone()).await
            } else {
                Ok(())
            }
        };
        let cancellation_fut = async {
            if let Some(srv) = cancellation_server {
                srv.serve(shutdown_rx.clone()).await
            } else {
                Ok(())
            }
        };
        let peer_relay_fut = async {
            if let Some(server) = peer_relay_server {
                server.serve(shutdown_rx.clone()).await
            } else {
                Ok(())
            }
        };
        let serve_res = supervise_broker_listeners(
            &ready,
            &fatal_shutdown,
            &shutdown_tx,
            agent_server.serve(shutdown_rx.clone()),
            node_server.serve(shutdown_rx.clone()),
            http_server.serve(shutdown_rx.clone()),
            shadow_fut,
            cancellation_fut,
            peer_relay_fut,
        )
        .await;
        let _ = shutdown_tx.send(true);
        let _ = flush_handle.await;
        if tokio::time::timeout(CANARY_SHUTDOWN_GRACE, &mut canary_handle)
            .await
            .is_err()
        {
            eprintln!("warning: canary probe did not stop within shutdown grace; aborting");
            canary_handle.abort();
        }
        if tokio::time::timeout(LABEL_SWEEP_SHUTDOWN_GRACE, &mut sweep_handle)
            .await
            .is_err()
        {
            eprintln!("warning: label sweep did not stop within shutdown grace; aborting");
            sweep_handle.abort();
        }

        serve_res.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
}

#[allow(clippy::too_many_arguments)]
async fn supervise_broker_listeners<FA, FN, FH, FS, FC, FP, E>(
    ready: &Arc<AtomicBool>,
    fatal_shutdown: &Arc<AtomicBool>,
    shutdown_tx: &tokio::sync::watch::Sender<bool>,
    agent_fut: FA,
    node_fut: FN,
    http_fut: FH,
    shadow_fut: FS,
    cancellation_fut: FC,
    peer_relay_fut: FP,
) -> Result<(), E>
where
    FA: std::future::Future<Output = Result<(), E>>,
    FN: std::future::Future<Output = Result<(), E>>,
    FH: std::future::Future<Output = Result<(), E>>,
    FS: std::future::Future<Output = Result<(), E>>,
    FC: std::future::Future<Output = Result<(), E>>,
    FP: std::future::Future<Output = Result<(), E>>,
    E: std::fmt::Display,
{
    let watch_listener = |name: &'static str, res: Result<(), E>| -> Result<(), E> {
        if let Err(ref err) = res {
            eprintln!(
                "keywarden-broker: fatal listener error in {name}: {err}; triggering full shutdown"
            );
            fatal_shutdown.store(true, Ordering::Release);
            ready.store(false, Ordering::Release);
            let _ = shutdown_tx.send(true);
        }
        res
    };

    let (agent_res, node_res, http_res, shadow_res, cancellation_res, peer_relay_res) = tokio::join!(
        async { watch_listener("agent", agent_fut.await) },
        async { watch_listener("node", node_fut.await) },
        async { watch_listener("http", http_fut.await) },
        async { watch_listener("shadow", shadow_fut.await) },
        async { watch_listener("cancellation", cancellation_fut.await) },
        async { watch_listener("peer_relay", peer_relay_fut.await) },
    );

    agent_res?;
    node_res?;
    http_res?;
    shadow_res?;
    cancellation_res?;
    peer_relay_res?;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Parsed `keywarden db-gate` command line.
#[derive(Debug)]
struct DbGateCli {
    socket_path: PathBuf,
    allowed_uid: u32,
    allowed_tenants: BTreeSet<String>,
    minter_dsn: Option<String>,
    ro_addr: Option<String>,
    pg_ca_cert: Option<PathBuf>,
    pg_disable_tls: bool,
    gate_key_file: Option<PathBuf>,
    gate_key_env: Option<String>,
    max_mint_ttl_seconds: Option<i64>,
    in_memory_backend: bool,
}

#[derive(Debug)]
enum DbGateParse {
    Help,
    Run(Box<DbGateCli>),
}

fn parse_allowed_tenants_csv(raw: &str) -> Result<BTreeSet<String>, String> {
    let mut tenants = BTreeSet::new();
    for part in raw.split(',') {
        let tenant = part.trim();
        if tenant.is_empty() {
            return Err("invalid --allowed-tenants: empty tenant entry".to_owned());
        }
        validate_tenant(tenant)
            .map_err(|e| format!("invalid --allowed-tenants entry '{tenant}': {e}"))?;
        tenants.insert(tenant.to_owned());
    }
    if tenants.is_empty() {
        return Err("--allowed-tenants must contain at least one tenant".to_owned());
    }
    Ok(tenants)
}

fn parse_db_gate_args<I, S>(
    args: I,
    env_minter_dsn: Option<String>,
    env_gate_key: Option<String>,
) -> Result<DbGateParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_path: Option<PathBuf> = None;
    let mut allowed_uid: Option<u32> = None;
    let mut allowed_tenants: Option<BTreeSet<String>> = None;
    let mut minter_dsn: Option<String> = env_minter_dsn.filter(|v| !v.is_empty());
    let mut ro_addr: Option<String> = None;
    let mut pg_ca_cert: Option<PathBuf> = None;
    let mut pg_disable_tls = false;
    let mut gate_key_file: Option<PathBuf> = None;
    let gate_key_env: Option<String> = env_gate_key.filter(|v| !v.is_empty());
    let mut max_mint_ttl_seconds: Option<i64> = None;
    let mut in_memory_backend = false;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => socket_path = Some(PathBuf::from(next_val("--socket")?)),
            "--allowed-uid" => {
                let raw = next_val("--allowed-uid")?;
                allowed_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-uid '{raw}'"))?,
                );
            }
            "--allowed-tenants" => {
                let raw = next_val("--allowed-tenants")?;
                allowed_tenants = Some(parse_allowed_tenants_csv(&raw)?);
            }
            "--minter-dsn" => minter_dsn = Some(next_val("--minter-dsn")?),
            "--ro-addr" => {
                let raw = next_val("--ro-addr")?;
                parse_ro_addr(&raw).map_err(|e| format!("invalid --ro-addr '{raw}': {e}"))?;
                ro_addr = Some(raw);
            }
            "--pg-ca-cert" => pg_ca_cert = Some(PathBuf::from(next_val("--pg-ca-cert")?)),
            "--pg-disable-tls" => pg_disable_tls = true,
            "--gate-key-file" => gate_key_file = Some(PathBuf::from(next_val("--gate-key-file")?)),
            "--max-mint-ttl-seconds" => {
                let raw = next_val("--max-mint-ttl-seconds")?;
                let val = raw
                    .parse::<i64>()
                    .map_err(|_| format!("invalid --max-mint-ttl-seconds '{raw}'"))?;
                if val < 1 {
                    return Err("--max-mint-ttl-seconds must be at least 1".to_owned());
                }
                max_mint_ttl_seconds = Some(val);
            }
            "--in-memory-backend" => in_memory_backend = true,
            "--help" | "-h" => return Ok(DbGateParse::Help),
            other => {
                return Err(format!(
                    "unknown db-gate flag '{other}'\n{}",
                    db_gate_usage()
                ));
            }
        }
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket".to_owned())?;
    let allowed_uid = allowed_uid.ok_or_else(|| "missing --allowed-uid".to_owned())?;
    let allowed_tenants = allowed_tenants.ok_or_else(|| "missing --allowed-tenants".to_owned())?;

    if gate_key_file.is_none() && gate_key_env.is_none() {
        return Err("missing --gate-key-file (or KEYWARDEN_DB_GATE_KEY)".to_owned());
    }

    if !in_memory_backend {
        if minter_dsn.as_deref().is_none_or(str::is_empty) {
            return Err(
                "missing --minter-dsn (or KEYWARDEN_DB_MINTER_URL, or --in-memory-backend)"
                    .to_owned(),
            );
        }
        if ro_addr.as_deref().is_none_or(str::is_empty) {
            return Err("missing --ro-addr (or --in-memory-backend)".to_owned());
        }
        if !pg_disable_tls && pg_ca_cert.is_none() {
            return Err(
                "missing --pg-ca-cert for TLS verify-full (or pass --pg-disable-tls)".to_owned(),
            );
        }
    }

    Ok(DbGateParse::Run(Box::new(DbGateCli {
        socket_path,
        allowed_uid,
        allowed_tenants,
        minter_dsn,
        ro_addr,
        pg_ca_cert,
        pg_disable_tls,
        gate_key_file,
        gate_key_env,
        max_mint_ttl_seconds,
        in_memory_backend,
    })))
}

fn run_db_gate<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_db_gate_args(
        args,
        env::var("KEYWARDEN_DB_MINTER_URL").ok(),
        env::var("KEYWARDEN_DB_GATE_KEY").ok(),
    )? {
        DbGateParse::Help => return Ok(db_gate_usage().to_owned()),
        DbGateParse::Run(cli) => *cli,
    };

    let key_bytes = match (cli.gate_key_file, cli.gate_key_env) {
        (Some(path), _) => fs::read(&path)
            .map_err(|e| format!("failed to read --gate-key-file '{}': {e}", path.display()))?,
        (None, Some(val)) => val.into_bytes(),
        (None, None) => {
            return Err("missing --gate-key-file (or KEYWARDEN_DB_GATE_KEY)".to_owned());
        }
    };
    let gate_key = GateKey::new(key_bytes).map_err(|e| e.to_string())?;

    let backend: Arc<dyn DbBackend> = if cli.in_memory_backend {
        Arc::new(InMemoryDbBackend::new())
    } else {
        let dsn = cli
            .minter_dsn
            .ok_or_else(|| "missing --minter-dsn (or KEYWARDEN_DB_MINTER_URL)".to_owned())?;
        let ro_addr = cli.ro_addr.ok_or_else(|| "missing --ro-addr".to_owned())?;
        let pg_cfg = if cli.pg_disable_tls {
            PgDbConfig::without_tls(dsn, ro_addr)
        } else {
            let ca = cli.pg_ca_cert.ok_or_else(|| {
                "missing --pg-ca-cert for TLS verify-full (or pass --pg-disable-tls)".to_owned()
            })?;
            PgDbConfig::verify_full(dsn, ro_addr, ca)
        };
        Arc::new(PgDbBackend::new(pg_cfg).map_err(|e| e.to_string())?)
    };

    let mut cfg = DbGateConfig::new(cli.allowed_tenants);
    if let Some(secs) = cli.max_mint_ttl_seconds {
        cfg = cfg.with_max_mint_ttl_seconds(secs);
    }
    let service = Arc::new(DbGateService::new(cfg, gate_key, backend).map_err(|e| e.to_string())?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let server = DbGateServer::bind(cli.socket_path, cli.allowed_uid, service)
            .map_err(|e| e.to_string())?
            .with_fatal_shutdown(shutdown_tx.clone());
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        server.serve(shutdown_rx).await.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
}

/// Parsed `keywarden secrets-gate` command line.
#[derive(Debug)]
struct SecretsGateCli {
    socket_path: PathBuf,
    allowed_uid: u32,
    broker_url: Option<String>,
    token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    rate_per_minute: usize,
    in_memory_backend: bool,
}

#[derive(Debug)]
enum SecretsGateParse {
    Help,
    Run(Box<SecretsGateCli>),
}

fn parse_secrets_gate_args<I, S>(args: I) -> Result<SecretsGateParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_path: Option<PathBuf> = None;
    let mut allowed_uid: Option<u32> = None;
    let mut broker_url: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut rate_per_minute: usize = SECRETS_DEFAULT_RATE_LIMIT_PER_MIN;
    let mut in_memory_backend = false;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => socket_path = Some(PathBuf::from(next_val("--socket")?)),
            "--allowed-uid" => {
                let raw = next_val("--allowed-uid")?;
                allowed_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-uid '{raw}'"))?,
                );
            }
            "--broker-url" => broker_url = Some(next_val("--broker-url")?),
            "--token-file" => token_file = Some(PathBuf::from(next_val("--token-file")?)),
            "--ca-cert" => ca_cert = Some(PathBuf::from(next_val("--ca-cert")?)),
            "--rate-per-minute" => {
                let raw = next_val("--rate-per-minute")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --rate-per-minute '{raw}'"))?;
                if parsed == 0 {
                    return Err("--rate-per-minute must be positive".to_owned());
                }
                rate_per_minute = parsed;
            }
            "--in-memory-backend" => in_memory_backend = true,
            "--help" | "-h" => return Ok(SecretsGateParse::Help),
            other => {
                return Err(format!(
                    "unknown secrets-gate flag '{other}'\n{}",
                    secrets_gate_usage()
                ));
            }
        }
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket".to_owned())?;
    let allowed_uid = allowed_uid.ok_or_else(|| "missing --allowed-uid".to_owned())?;

    if !in_memory_backend {
        let url = broker_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| "missing --broker-url (or --in-memory-backend)".to_owned())?;
        if token_file.is_none() {
            return Err("missing --token-file (or --in-memory-backend)".to_owned());
        }
        if url.starts_with("https://") {
            if ca_cert.is_none() {
                return Err("missing --ca-cert for https --broker-url".to_owned());
            }
        } else if url.starts_with("http://") {
            if ca_cert.is_some() {
                return Err("--ca-cert cannot be used with http --broker-url".to_owned());
            }
        } else {
            return Err("--broker-url must start with 'https://' or 'http://'".to_owned());
        }
    }

    Ok(SecretsGateParse::Run(Box::new(SecretsGateCli {
        socket_path,
        allowed_uid,
        broker_url,
        token_file,
        ca_cert,
        rate_per_minute,
        in_memory_backend,
    })))
}

fn run_secrets_gate<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_secrets_gate_args(args)? {
        SecretsGateParse::Help => return Ok(secrets_gate_usage().to_owned()),
        SecretsGateParse::Run(cli) => *cli,
    };

    let backend: Arc<dyn SecretsBackend> = if cli.in_memory_backend {
        Arc::new(InMemorySecretsBackend::new())
    } else {
        let broker_url = cli
            .broker_url
            .ok_or_else(|| "missing --broker-url".to_owned())?;
        let token_file = cli
            .token_file
            .ok_or_else(|| "missing --token-file".to_owned())?;
        let token_source = GateTokenSource::from_file(token_file);
        let http_cfg = match cli.ca_cert {
            Some(ca) => HttpSecretsConfig::verify_full(broker_url, token_source, ca),
            None => HttpSecretsConfig::without_tls(broker_url, token_source),
        };
        Arc::new(HttpSecretsBackend::new(http_cfg).map_err(|e| e.to_string())?)
    };

    let cfg = SecretsGateConfig::with_rate_limit(cli.rate_per_minute);
    let service = Arc::new(SecretsGateService::new(cfg, backend).map_err(|e| e.to_string())?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let server = SecretsGateServer::bind(cli.socket_path, cli.allowed_uid, service)
            .map_err(|e| e.to_string())?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        server.serve(shutdown_rx).await.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
}

/// Parsed `keywarden gws-gate` command line.
#[derive(Debug)]
struct GwsGateCli {
    socket_path: PathBuf,
    allowed_uid: u32,
    accounts_file: PathBuf,
    ca_cert: Option<PathBuf>,
    rate_per_minute: usize,
    in_memory_backend: bool,
}

#[derive(Debug)]
enum GwsGateParse {
    Help,
    Run(Box<GwsGateCli>),
}

fn parse_gws_gate_args<I, S>(args: I) -> Result<GwsGateParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_path: Option<PathBuf> = None;
    let mut allowed_uid: Option<u32> = None;
    let mut accounts_file: Option<PathBuf> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut rate_per_minute: usize = GWS_DEFAULT_RATE_LIMIT_PER_MIN;
    let mut in_memory_backend = false;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => socket_path = Some(PathBuf::from(next_val("--socket")?)),
            "--allowed-uid" => {
                let raw = next_val("--allowed-uid")?;
                allowed_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-uid '{raw}'"))?,
                );
            }
            "--accounts-file" => accounts_file = Some(PathBuf::from(next_val("--accounts-file")?)),
            "--ca-cert" => ca_cert = Some(PathBuf::from(next_val("--ca-cert")?)),
            "--rate-per-minute" => {
                let raw = next_val("--rate-per-minute")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --rate-per-minute '{raw}'"))?;
                if parsed == 0 {
                    return Err("--rate-per-minute must be positive".to_owned());
                }
                rate_per_minute = parsed;
            }
            "--in-memory-backend" => in_memory_backend = true,
            "--help" | "-h" => return Ok(GwsGateParse::Help),
            other => {
                return Err(format!(
                    "unknown gws-gate flag '{other}'\n{}",
                    gws_gate_usage()
                ));
            }
        }
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket".to_owned())?;
    let allowed_uid = allowed_uid.ok_or_else(|| "missing --allowed-uid".to_owned())?;
    let accounts_file = accounts_file.ok_or_else(|| "missing --accounts-file".to_owned())?;

    Ok(GwsGateParse::Run(Box::new(GwsGateCli {
        socket_path,
        allowed_uid,
        accounts_file,
        ca_cert,
        rate_per_minute,
        in_memory_backend,
    })))
}

fn load_gws_accounts_file(path: &Path) -> Result<Vec<GwsAccountConfig>, String> {
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("failed to read --accounts-file '{}': {e}", path.display()))?,
    );
    serde_json::from_str::<Vec<GwsAccountConfig>>(&raw).map_err(|_| {
        format!(
            "failed to parse --accounts-file '{}' as JSON account list",
            path.display()
        )
    })
}

fn run_gws_gate<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_gws_gate_args(args)? {
        GwsGateParse::Help => return Ok(gws_gate_usage().to_owned()),
        GwsGateParse::Run(cli) => *cli,
    };

    let accounts = load_gws_accounts_file(&cli.accounts_file)?;
    let exchange: Arc<dyn GwsTokenExchange> = if cli.in_memory_backend {
        Arc::new(InMemoryGwsTokenExchange::new())
    } else {
        let http_cfg = match cli.ca_cert {
            Some(ca) => HttpGwsConfig::verify_full(ca),
            None => HttpGwsConfig::default(),
        };
        Arc::new(HttpGwsTokenExchange::new(http_cfg).map_err(|e| e.to_string())?)
    };

    let cfg = GwsGateConfig::new(accounts).with_rate_limit(cli.rate_per_minute);
    let service = Arc::new(GwsGateService::new(cfg, exchange).map_err(|e| e.to_string())?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let server = GwsGateServer::bind(cli.socket_path, cli.allowed_uid, service)
            .map_err(|e| e.to_string())?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        server.serve(shutdown_rx).await.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
}

/// Parsed `keywarden aws-gate` command line.
#[derive(Debug)]
struct AwsGateCli {
    socket_path: PathBuf,
    allowed_uid: u32,
    profiles_file: PathBuf,
    portal_url: Option<String>,
    token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    rate_per_minute: usize,
    in_memory_backend: bool,
}

#[derive(Debug)]
enum AwsGateParse {
    Help,
    Run(Box<AwsGateCli>),
}

fn parse_aws_gate_args<I, S>(args: I) -> Result<AwsGateParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_path: Option<PathBuf> = None;
    let mut allowed_uid: Option<u32> = None;
    let mut profiles_file: Option<PathBuf> = None;
    let mut portal_url: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut rate_per_minute: usize = AWS_DEFAULT_RATE_LIMIT_PER_MIN;
    let mut in_memory_backend = false;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => socket_path = Some(PathBuf::from(next_val("--socket")?)),
            "--allowed-uid" => {
                let raw = next_val("--allowed-uid")?;
                allowed_uid = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --allowed-uid '{raw}'"))?,
                );
            }
            "--profiles-file" => profiles_file = Some(PathBuf::from(next_val("--profiles-file")?)),
            "--portal-url" => portal_url = Some(next_val("--portal-url")?),
            "--token-file" => token_file = Some(PathBuf::from(next_val("--token-file")?)),
            "--ca-cert" => ca_cert = Some(PathBuf::from(next_val("--ca-cert")?)),
            "--rate-per-minute" => {
                let raw = next_val("--rate-per-minute")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --rate-per-minute '{raw}'"))?;
                if parsed == 0 {
                    return Err("--rate-per-minute must be positive".to_owned());
                }
                rate_per_minute = parsed;
            }
            "--in-memory-backend" => in_memory_backend = true,
            "--help" | "-h" => return Ok(AwsGateParse::Help),
            other => {
                return Err(format!(
                    "unknown aws-gate flag '{other}'\n{}",
                    aws_gate_usage()
                ));
            }
        }
    }

    let socket_path = socket_path.ok_or_else(|| "missing --socket".to_owned())?;
    let allowed_uid = allowed_uid.ok_or_else(|| "missing --allowed-uid".to_owned())?;
    let profiles_file = profiles_file.ok_or_else(|| "missing --profiles-file".to_owned())?;

    if !in_memory_backend {
        if portal_url.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err("missing --portal-url (or pass --in-memory-backend)".to_owned());
        }
        if token_file.is_none() {
            return Err("missing --token-file (or pass --in-memory-backend)".to_owned());
        }
    }

    Ok(AwsGateParse::Run(Box::new(AwsGateCli {
        socket_path,
        allowed_uid,
        profiles_file,
        portal_url,
        token_file,
        ca_cert,
        rate_per_minute,
        in_memory_backend,
    })))
}

fn load_aws_profiles_file(path: &Path) -> Result<Vec<AwsProfileConfig>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read --profiles-file '{}': {e}", path.display()))?;
    let profiles = serde_json::from_str::<Vec<AwsProfileConfig>>(&raw).map_err(|e| {
        format!(
            "failed to parse --profiles-file '{}' as JSON profile list: {e}",
            path.display()
        )
    })?;
    for profile in &profiles {
        profile.validate().map_err(|e| e.to_string())?;
    }
    Ok(profiles)
}

fn run_aws_gate<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_aws_gate_args(args)? {
        AwsGateParse::Help => return Ok(aws_gate_usage().to_owned()),
        AwsGateParse::Run(cli) => *cli,
    };

    let profiles = load_aws_profiles_file(&cli.profiles_file)?;
    let backend: Arc<dyn AwsCredentialsBackend> = if cli.in_memory_backend {
        Arc::new(InMemoryAwsBackend::new())
    } else {
        let portal_url = cli
            .portal_url
            .ok_or_else(|| "missing --portal-url".to_owned())?;
        let token_file = cli
            .token_file
            .ok_or_else(|| "missing --token-file".to_owned())?;
        let http_cfg = match cli.ca_cert {
            Some(ca) => HttpAwsSsoConfig::verify_full(portal_url, ca),
            None => HttpAwsSsoConfig {
                portal_uri: portal_url,
                tls: HttpTlsMode::VerifySystem,
                timeout: AWS_DEFAULT_HTTP_TIMEOUT,
                max_response_bytes: AWS_DEFAULT_MAX_RESPONSE_BYTES,
            },
        };
        let token_source = SsoTokenSource::from_file(token_file);
        Arc::new(HttpAwsSsoBackend::new(http_cfg, token_source).map_err(|e| e.to_string())?)
    };

    let cfg = AwsGateConfig::new(profiles).with_rate_limit(cli.rate_per_minute);
    let service = Arc::new(AwsGateService::new(cfg, backend).map_err(|e| e.to_string())?);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let server = AwsGateServer::bind(cli.socket_path, cli.allowed_uid, service)
            .map_err(|e| e.to_string())?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        server.serve(shutdown_rx).await.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
}

/// Parsed `keywarden owner-revoke` command line.
#[derive(Debug)]
struct OwnerRevokeCli {
    node_socket: PathBuf,
    request: OwnerRevokeRequest,
}

#[derive(Debug)]
enum OwnerRevokeParse {
    Help,
    Run(Box<OwnerRevokeCli>),
}

fn parse_owner_revoke_args<I, S>(
    args: I,
    env_node_socket: Option<String>,
) -> Result<OwnerRevokeParse, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut node_socket = env_node_socket
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NODE_SOCKET));
    let mut actor: Option<String> = None;
    let mut grant_id: Option<String> = None;
    let mut pod: Option<String> = None;
    let mut thread_id: Option<String> = None;
    let mut include_descendants = false;
    let mut reason: Option<String> = None;

    let mut iter = args;
    while let Some(arg) = iter.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            iter.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--node-socket" => node_socket = PathBuf::from(next_val("--node-socket")?),
            "--actor" => actor = Some(next_val("--actor")?),
            "--grant-id" => grant_id = Some(next_val("--grant-id")?),
            "--pod" => pod = Some(next_val("--pod")?),
            "--thread-id" => thread_id = Some(next_val("--thread-id")?),
            "--include-descendants" => include_descendants = true,
            "--reason" => reason = Some(next_val("--reason")?),
            "--help" | "-h" => return Ok(OwnerRevokeParse::Help),
            other => {
                return Err(format!(
                    "unknown owner-revoke flag '{other}'\n{}",
                    owner_revoke_usage()
                ))
            }
        }
    }

    let actor = actor
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "missing --actor".to_owned())?;
    if grant_id.is_none() && pod.is_none() && thread_id.is_none() {
        return Err(
            "owner-revoke requires at least one of --grant-id, --pod, or --thread-id".to_owned(),
        );
    }

    Ok(OwnerRevokeParse::Run(Box::new(OwnerRevokeCli {
        node_socket,
        request: OwnerRevokeRequest {
            actor,
            grant_id,
            pod,
            thread_id,
            include_descendants,
            reason,
        },
    })))
}

#[cfg(unix)]
fn send_owner_revoke_over_socket(
    socket_path: &Path,
    request: OwnerRevokeRequest,
) -> Result<String, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        format!(
            "connect to broker node socket '{}': {e}",
            socket_path.display()
        )
    })?;
    let timeout = Duration::from_secs(10);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = serde_json::to_string(&NodeRequest::OwnerRevoke(request))
        .map_err(|e| format!("serialise owner_revoke request: {e}"))?;
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write owner_revoke request: {e}"))?;

    let mut reader = BufReader::new(stream.take(1024 * 1024));
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("read owner_revoke response: {e}"))?;
    if n == 0 {
        return Err("broker closed node socket without a response".to_owned());
    }
    let resp: NodeResponse =
        serde_json::from_str(&line).map_err(|e| format!("parse broker response JSON: {e}"))?;
    match resp {
        NodeResponse::OwnerRevoke {
            ok: true,
            owner_revoke,
        } => serde_json::to_string_pretty(&owner_revoke)
            .map_err(|e| format!("format owner_revoke response: {e}")),
        NodeResponse::Error {
            code,
            retryable,
            error,
            ..
        } => Err(format!(
            "owner_revoke failed ({code}, retryable={retryable}): {error}"
        )),
        other => Err(format!("unexpected broker response: {other:?}")),
    }
}

#[cfg(not(unix))]
fn send_owner_revoke_over_socket(
    _socket_path: &Path,
    _request: OwnerRevokeRequest,
) -> Result<String, String> {
    Err("owner-revoke requires Unix domain sockets".to_owned())
}

fn run_owner_revoke<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let cli = match parse_owner_revoke_args(args, env::var("KEYWARDEN_NODE_SOCKET").ok())? {
        OwnerRevokeParse::Help => return Ok(owner_revoke_usage().to_owned()),
        OwnerRevokeParse::Run(cli) => *cli,
    };
    send_owner_revoke_over_socket(&cli.node_socket, cli.request)
}

fn run<I, S>(mut args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let _bin = args.next();
    let Some(first) = args.next() else {
        return Err(usage().to_owned());
    };
    match first.as_ref() {
        "--help" | "-h" => Ok(usage().to_owned()),
        "--version" | "-V" => Ok(format!("keywarden {}", env!("CARGO_PKG_VERSION"))),
        "owner-revoke" => run_owner_revoke(args),
        other => match Role::parse(other) {
            Some(Role::Broker) => run_broker(args),
            Some(Role::Signer) => run_signer(args),
            Some(Role::Node) => run_node(args),
            Some(Role::DbGate) => run_db_gate(args),
            Some(Role::SecretsGate) => run_secrets_gate(args),
            Some(Role::GwsGate) => run_gws_gate(args),
            Some(Role::AwsGate) => run_aws_gate(args),
            None => Err(format!("unknown role '{other}'\n{}", usage())),
        },
    }
}

fn main() -> ExitCode {
    match run(env::args()) {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{msg}");
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_broker_args() -> Vec<&'static str> {
        vec![
            "--socket-dir",
            "/s",
            "--signer-socket",
            "/sig",
            "--signer-uid",
            "1",
            "--spool-dir",
            "/sp",
            "--metrics-addr",
            "127.0.0.1:9",
            "--deployment-id",
            "d",
            "--issuer-keys",
            "/i",
            "--node-keys",
            "/n",
        ]
    }

    fn parse_run(extra: &[&'static str]) -> Result<Box<BrokerCli>, String> {
        let mut args = base_broker_args();
        args.extend_from_slice(extra);
        match parse_broker_args(args.into_iter(), Some("pod".to_owned()))? {
            BrokerParse::Run(cli) => Ok(cli),
            BrokerParse::Help => Err("help".to_owned()),
        }
    }

    #[test]
    fn broker_self_pod_uid_parsing_and_normalization() {
        let parse_with_env = |extra: &[&'static str], env_uid: Option<&str>| {
            let mut args = base_broker_args();
            args.extend_from_slice(extra);
            match parse_broker_args(args.into_iter(), env_uid.map(str::to_owned))
                .expect("parse broker args")
            {
                BrokerParse::Run(cli) => cli.self_pod_uid,
                BrokerParse::Help => panic!("unexpected help"),
            }
        };

        assert_eq!(parse_with_env(&[], None), None);
        assert_eq!(parse_with_env(&[], Some("")), None);
        assert_eq!(
            parse_with_env(&[], Some("12345678-ABCD-EF01-2345-6789ABCDEF01")),
            Some("12345678-abcd-ef01-2345-6789abcdef01".to_owned())
        );
        assert_eq!(
            parse_with_env(&["--pod-uid", "OVERRIDE-UID"], Some("env-uid")),
            Some("override-uid".to_owned())
        );
    }

    #[test]
    fn broker_node_socket_defaults_outside_the_agent_socket_folder() {
        let cli = parse_run(&[]).expect("parse");
        assert_eq!(
            cli.node_socket,
            PathBuf::from("/run/keywarden-node/node.sock")
        );
        assert!(!cli.node_socket.starts_with("/run/keywarden/"));
        assert!(!cli.require_sa_token);
        assert!(!cli.enter_host_cgroup_ns);
        let cli = parse_run(&["--node-socket", "/x/n.sock"]).expect("parse");
        assert_eq!(cli.node_socket, PathBuf::from("/x/n.sock"));
    }

    #[test]
    fn broker_sa_flags_are_validated() {
        let cli = parse_run(&[
            "--require-sa-token",
            "--sa-audience",
            "keywarden",
            "--allowed-namespace",
            "agents",
            "--allowed-namespace",
            "ci",
        ])
        .expect("parse");
        assert!(cli.require_sa_token);
        assert_eq!(cli.sa_audience.as_deref(), Some("keywarden"));
        assert_eq!(cli.allowed_namespaces, ["agents", "ci"]);
        assert!(parse_run(&["--require-sa-token"]).is_err());
        assert!(parse_run(&["--require-sa-token", "--sa-audience", "a"]).is_err());
        assert!(parse_run(&["--sa-audience", "a"]).is_err());
        assert!(parse_run(&["--allowed-namespace", "ns"]).is_err());
    }

    #[test]
    fn broker_parses_enter_host_cgroup_ns_flag() {
        let cli = parse_run(&["--enter-host-cgroup-ns"]).expect("parse");
        assert!(cli.enter_host_cgroup_ns);
        assert!(run(["keywarden", "broker", "--help"].into_iter())
            .expect("help")
            .contains("--enter-host-cgroup-ns"));
    }

    #[test]
    fn broker_shadow_socket_flags_are_validated() {
        let cli = parse_run(&[]).expect("parse without shadow flags");
        assert!(cli.shadow_socket.is_none());
        assert!(cli.allowed_shadow_uid.is_none());

        assert!(
            parse_run(&["--shadow-socket", "/run/shadow.sock"]).is_err(),
            "shadow socket without allowed UID must fail closed"
        );

        let cli = parse_run(&[
            "--shadow-socket",
            "/run/shadow.sock",
            "--allowed-shadow-uid",
            "1000",
        ])
        .expect("parse with shadow flags");
        assert_eq!(cli.shadow_socket, Some(PathBuf::from("/run/shadow.sock")));
        assert_eq!(cli.allowed_shadow_uid, Some(1000));

        let help = run(["keywarden", "broker", "--help"].into_iter()).expect("help");
        assert!(help.contains("--shadow-socket"));
        assert!(help.contains("--allowed-shadow-uid"));
    }

    #[test]
    fn broker_metrics_targets_and_label_prefix_flags_are_validated() {
        let cli = parse_run(&[]).expect("parse defaults");
        assert!(cli.metrics_targets.is_empty());
        assert_eq!(cli.access_label_prefix, DEFAULT_ACCESS_LABEL_PREFIX);

        let cli = parse_run(&[
            "--metrics-targets",
            r#"{"app":[9090,9100],"db":[9187]}"#,
            "--access-label-prefix",
            "example.io/access",
        ])
        .expect("parse valid metrics flags");
        assert_eq!(
            cli.metrics_targets.get("app").map(Vec::as_slice),
            Some(&[9090, 9100][..])
        );
        assert_eq!(
            cli.metrics_targets.get("db").map(Vec::as_slice),
            Some(&[9187][..])
        );
        assert_eq!(cli.access_label_prefix, "example.io/access");

        assert!(
            parse_run(&["--metrics-targets", "not-json"]).is_err(),
            "malformed JSON must fail closed"
        );
        assert!(
            parse_run(&["--metrics-targets", r#"{"app":[]}"#]).is_err(),
            "empty port list must fail closed"
        );
        assert!(
            parse_run(&["--metrics-targets", r#"{"app":[0]}"#]).is_err(),
            "port 0 must fail closed"
        );
        assert!(
            parse_run(&["--metrics-targets", r#"{"":[9090]}"#]).is_err(),
            "empty target name must fail closed"
        );
        assert!(
            parse_run(&["--access-label-prefix", "   "]).is_err(),
            "blank label prefix must fail closed"
        );

        let help = run(["keywarden", "broker", "--help"].into_iter()).expect("help");
        assert!(help.contains("--metrics-targets"));
        assert!(help.contains("--access-label-prefix"));
    }

    #[test]
    fn broker_db_gate_flags_are_validated() {
        let cli = parse_run(&[]).expect("parse without db-gate flags");
        assert!(cli.db_gate_socket.is_none());
        assert!(cli.db_gate_uid.is_none());

        assert!(
            parse_run(&["--db-gate-socket", "/run/db-gate.sock"]).is_err(),
            "db-gate socket without uid must fail closed"
        );
        assert!(
            parse_run(&["--db-gate-uid", "2000"]).is_err(),
            "db-gate uid without socket must fail closed"
        );

        let cli = parse_run(&[
            "--db-gate-socket",
            "/run/db-gate.sock",
            "--db-gate-uid",
            "2000",
        ])
        .expect("parse with db-gate flags");
        assert_eq!(cli.db_gate_socket, Some(PathBuf::from("/run/db-gate.sock")));
        assert_eq!(cli.db_gate_uid, Some(2000));

        let help = run(["keywarden", "broker", "--help"].into_iter()).expect("help");
        assert!(help.contains("--db-gate-socket"));
        assert!(help.contains("--db-gate-uid"));
    }

    #[test]
    fn db_gate_cli_flags_and_env_fallbacks_are_validated() {
        // Valid PostgreSQL verify-full configuration.
        let parsed = parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "billing, analytics",
                "--minter-dsn",
                "postgres://minter:pw@127.0.0.1:5432/postgres",
                "--ro-addr",
                "127.0.0.1:5432",
                "--pg-ca-cert",
                "/etc/ssl/ca.pem",
                "--gate-key-file",
                "/etc/keywarden/gate.key",
            ]
            .into_iter(),
            None,
            None,
        )
        .expect("parse valid db-gate args");
        let DbGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(cli.socket_path, PathBuf::from("/run/db-gate.sock"));
        assert_eq!(cli.allowed_uid, 1000);
        assert_eq!(
            cli.allowed_tenants,
            BTreeSet::from(["analytics".to_owned(), "billing".to_owned()])
        );
        assert!(!cli.pg_disable_tls);
        assert!(!cli.in_memory_backend);

        // Valid in-memory backend with env gate key fallback.
        let parsed = parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "billing",
                "--in-memory-backend",
            ]
            .into_iter(),
            None,
            Some("secret-key".to_owned()),
        )
        .expect("parse in-memory db-gate args");
        let DbGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.in_memory_backend);
        assert_eq!(cli.gate_key_env.as_deref(), Some("secret-key"));

        // Env fallback for minter DSN with --pg-disable-tls.
        let parsed = parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "billing",
                "--ro-addr",
                "127.0.0.1:5432",
                "--pg-disable-tls",
                "--gate-key-file",
                "/etc/keywarden/gate.key",
            ]
            .into_iter(),
            Some("postgres://minter:pw@127.0.0.1:5432/postgres".to_owned()),
            None,
        )
        .expect("parse env minter dsn");
        assert!(matches!(parsed, DbGateParse::Run(_)));

        // Missing required flags fail closed.
        assert!(parse_db_gate_args(["--allowed-uid", "1000"].into_iter(), None, None).is_err());
        assert!(parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "",
                "--in-memory-backend",
            ]
            .into_iter(),
            None,
            Some("k".to_owned()),
        )
        .is_err());
        assert!(parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "BAD_TENANT",
                "--in-memory-backend",
            ]
            .into_iter(),
            None,
            Some("k".to_owned()),
        )
        .is_err());
        assert!(parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "billing",
                "--in-memory-backend",
            ]
            .into_iter(),
            None,
            None,
        )
        .is_err());
        // Missing CA cert without --pg-disable-tls fails closed.
        assert!(parse_db_gate_args(
            [
                "--socket",
                "/run/db-gate.sock",
                "--allowed-uid",
                "1000",
                "--allowed-tenants",
                "billing",
                "--minter-dsn",
                "postgres://minter:pw@127.0.0.1:5432/postgres",
                "--ro-addr",
                "127.0.0.1:5432",
                "--gate-key-file",
                "/etc/keywarden/gate.key",
            ]
            .into_iter(),
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn broker_secrets_and_gws_gate_flags_are_validated() {
        let cli = parse_run(&[]).expect("parse without gate flags");
        assert!(cli.secrets_gate_socket.is_none());
        assert!(cli.secrets_gate_uid.is_none());
        assert!(cli.gws_gate_socket.is_none());
        assert!(cli.gws_gate_uid.is_none());

        assert!(
            parse_run(&["--secrets-gate-socket", "/run/secrets-gate.sock"]).is_err(),
            "secrets-gate socket without uid must fail closed"
        );
        assert!(
            parse_run(&["--secrets-gate-uid", "2001"]).is_err(),
            "secrets-gate uid without socket must fail closed"
        );
        assert!(
            parse_run(&["--gws-gate-socket", "/run/gws-gate.sock"]).is_err(),
            "gws-gate socket without uid must fail closed"
        );
        assert!(
            parse_run(&["--gws-gate-uid", "2002"]).is_err(),
            "gws-gate uid without socket must fail closed"
        );

        let cli = parse_run(&[
            "--secrets-gate-socket",
            "/run/secrets-gate.sock",
            "--secrets-gate-uid",
            "2001",
            "--gws-gate-socket",
            "/run/gws-gate.sock",
            "--gws-gate-uid",
            "2002",
        ])
        .expect("parse with secrets-gate and gws-gate flags");
        assert_eq!(
            cli.secrets_gate_socket,
            Some(PathBuf::from("/run/secrets-gate.sock"))
        );
        assert_eq!(cli.secrets_gate_uid, Some(2001));
        assert_eq!(
            cli.gws_gate_socket,
            Some(PathBuf::from("/run/gws-gate.sock"))
        );
        assert_eq!(cli.gws_gate_uid, Some(2002));

        let help = run(["keywarden", "broker", "--help"].into_iter()).expect("help");
        assert!(help.contains("--secrets-gate-socket"));
        assert!(help.contains("--secrets-gate-uid"));
        assert!(help.contains("--gws-gate-socket"));
        assert!(help.contains("--gws-gate-uid"));
    }

    #[test]
    fn secrets_gate_cli_flags_are_validated() {
        let parsed = parse_secrets_gate_args(
            [
                "--socket",
                "/run/secrets-gate.sock",
                "--allowed-uid",
                "1000",
                "--broker-url",
                "https://secrets.example.com:8443",
                "--token-file",
                "/etc/keywarden/gate.token",
                "--ca-cert",
                "/etc/ssl/ca.pem",
                "--rate-per-minute",
                "45",
            ]
            .into_iter(),
        )
        .expect("parse valid secrets-gate args");
        let SecretsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(cli.socket_path, PathBuf::from("/run/secrets-gate.sock"));
        assert_eq!(cli.allowed_uid, 1000);
        assert_eq!(
            cli.broker_url.as_deref(),
            Some("https://secrets.example.com:8443")
        );
        assert_eq!(cli.rate_per_minute, 45);
        assert!(!cli.in_memory_backend);

        // In-memory backend requires only socket and allowed-uid.
        let parsed = parse_secrets_gate_args(
            [
                "--socket",
                "/run/secrets-gate.sock",
                "--allowed-uid",
                "1000",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .expect("parse in-memory secrets-gate args");
        let SecretsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.in_memory_backend);
        assert_eq!(cli.rate_per_minute, SECRETS_DEFAULT_RATE_LIMIT_PER_MIN);

        // Missing required flags fail closed.
        assert!(parse_secrets_gate_args(["--allowed-uid", "1000"].into_iter()).is_err());
        assert!(parse_secrets_gate_args(
            [
                "--socket",
                "/run/secrets-gate.sock",
                "--allowed-uid",
                "1000"
            ]
            .into_iter(),
        )
        .is_err());
        // https without --ca-cert fails closed.
        assert!(parse_secrets_gate_args(
            [
                "--socket",
                "/run/secrets-gate.sock",
                "--allowed-uid",
                "1000",
                "--broker-url",
                "https://secrets.example.com",
                "--token-file",
                "/etc/keywarden/gate.token",
            ]
            .into_iter(),
        )
        .is_err());
        // Zero rate limit fails closed.
        assert!(parse_secrets_gate_args(
            [
                "--socket",
                "/run/secrets-gate.sock",
                "--allowed-uid",
                "1000",
                "--rate-per-minute",
                "0",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .is_err());
    }

    #[test]
    fn gws_gate_cli_flags_are_validated() {
        let parsed = parse_gws_gate_args(
            [
                "--socket",
                "/run/gws-gate.sock",
                "--allowed-uid",
                "1000",
                "--accounts-file",
                "/etc/keywarden/gws-accounts.json",
                "--ca-cert",
                "/etc/ssl/ca.pem",
                "--rate-per-minute",
                "20",
            ]
            .into_iter(),
        )
        .expect("parse valid gws-gate args");
        let GwsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(cli.socket_path, PathBuf::from("/run/gws-gate.sock"));
        assert_eq!(cli.allowed_uid, 1000);
        assert_eq!(
            cli.accounts_file,
            PathBuf::from("/etc/keywarden/gws-accounts.json")
        );
        assert_eq!(cli.ca_cert, Some(PathBuf::from("/etc/ssl/ca.pem")));
        assert_eq!(cli.rate_per_minute, 20);
        assert!(!cli.in_memory_backend);

        // In-memory backend still requires --accounts-file.
        let parsed = parse_gws_gate_args(
            [
                "--socket",
                "/run/gws-gate.sock",
                "--allowed-uid",
                "1000",
                "--accounts-file",
                "/etc/keywarden/gws-accounts.json",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .expect("parse in-memory gws-gate args");
        let GwsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.in_memory_backend);
        assert_eq!(cli.rate_per_minute, GWS_DEFAULT_RATE_LIMIT_PER_MIN);

        // Missing required flags fail closed.
        assert!(parse_gws_gate_args(
            [
                "--socket",
                "/run/gws-gate.sock",
                "--allowed-uid",
                "1000",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .is_err());
        assert!(parse_gws_gate_args(
            [
                "--socket",
                "/run/gws-gate.sock",
                "--allowed-uid",
                "1000",
                "--accounts-file",
                "/etc/keywarden/gws-accounts.json",
                "--rate-per-minute",
                "0",
            ]
            .into_iter(),
        )
        .is_err());
    }

    #[test]
    fn aws_gate_cli_flags_are_validated() {
        let parsed = parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--profiles-file",
                "/etc/keywarden/aws-profiles.json",
                "--portal-url",
                "https://portal.sso.us-east-1.amazonaws.com",
                "--token-file",
                "/etc/keywarden/sso.token",
                "--ca-cert",
                "/etc/ssl/ca.pem",
                "--rate-per-minute",
                "20",
            ]
            .into_iter(),
        )
        .expect("parse valid aws-gate args");
        let AwsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(cli.socket_path, PathBuf::from("/run/aws-gate.sock"));
        assert_eq!(cli.allowed_uid, 1000);
        assert_eq!(
            cli.profiles_file,
            PathBuf::from("/etc/keywarden/aws-profiles.json")
        );
        assert_eq!(
            cli.portal_url.as_deref(),
            Some("https://portal.sso.us-east-1.amazonaws.com")
        );
        assert_eq!(
            cli.token_file,
            Some(PathBuf::from("/etc/keywarden/sso.token"))
        );
        assert_eq!(cli.ca_cert, Some(PathBuf::from("/etc/ssl/ca.pem")));
        assert_eq!(cli.rate_per_minute, 20);
        assert!(!cli.in_memory_backend);

        // In-memory backend requires socket, allowed-uid, and profiles-file.
        let parsed = parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--profiles-file",
                "/etc/keywarden/aws-profiles.json",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .expect("parse in-memory aws-gate args");
        let AwsGateParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.in_memory_backend);
        assert_eq!(cli.rate_per_minute, AWS_DEFAULT_RATE_LIMIT_PER_MIN);

        // Missing required flags fail closed.
        assert!(parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .is_err());
        // Missing --portal-url or --token-file without --in-memory-backend fails closed.
        assert!(parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--profiles-file",
                "/etc/keywarden/aws-profiles.json",
            ]
            .into_iter(),
        )
        .is_err());
        assert!(parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--profiles-file",
                "/etc/keywarden/aws-profiles.json",
                "--portal-url",
                "https://portal.sso.us-east-1.amazonaws.com",
            ]
            .into_iter(),
        )
        .is_err());
        // Zero rate limit fails closed.
        assert!(parse_aws_gate_args(
            [
                "--socket",
                "/run/aws-gate.sock",
                "--allowed-uid",
                "1000",
                "--profiles-file",
                "/etc/keywarden/aws-profiles.json",
                "--rate-per-minute",
                "0",
                "--in-memory-backend",
            ]
            .into_iter(),
        )
        .is_err());

        // Non-read-only profile in profiles file fails closed.
        let dir = env::temp_dir().join(format!("keywarden-aws-prof-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let bad_file = dir.join("bad-profiles.json");
        fs::write(
            &bad_file,
            r#"[{"name":"audit","account_id":"123456789012","role_name":"ReadOnlyAudit","region":"us-east-1","read_only":false}]"#,
        )
        .expect("write bad profiles");
        let err = load_aws_profiles_file(&bad_file).expect_err("read_only=false must fail");
        assert!(err.contains("read_only"));
        let _ = fs::remove_file(&bad_file);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn broker_aws_gate_flags_are_validated() {
        let base = [
            "--socket-dir",
            "/run/kw",
            "--signer-socket",
            "/run/signer.sock",
            "--signer-uid",
            "1000",
            "--spool-dir",
            "/var/spool/kw",
            "--metrics-addr",
            "127.0.0.1:9100",
            "--deployment-id",
            "dep-1",
            "--issuer-keys",
            "/etc/kw/issuer.json",
            "--node-keys",
            "/etc/kw/nodes.json",
            "--in-memory-store",
        ];

        // Both socket and uid succeeds.
        let mut both = base.to_vec();
        both.extend([
            "--aws-gate-socket",
            "/run/aws-gate.sock",
            "--aws-gate-uid",
            "1002",
        ]);
        let parsed = parse_broker_args(both.into_iter(), Some("pod-1".to_owned()))
            .expect("broker with aws-gate socket and uid succeeds");
        let BrokerParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(
            cli.aws_gate_socket,
            Some(PathBuf::from("/run/aws-gate.sock"))
        );
        assert_eq!(cli.aws_gate_uid, Some(1002));

        // Socket without uid fails closed.
        let mut sock_only = base.to_vec();
        sock_only.extend(["--aws-gate-socket", "/run/aws-gate.sock"]);
        let err = parse_broker_args(sock_only.into_iter(), Some("pod-1".to_owned()))
            .expect_err("socket without uid must fail");
        assert!(err.contains("--aws-gate-uid"));

        // Uid without socket fails closed.
        let mut uid_only = base.to_vec();
        uid_only.extend(["--aws-gate-uid", "1002"]);
        let err = parse_broker_args(uid_only.into_iter(), Some("pod-1".to_owned()))
            .expect_err("uid without socket must fail");
        assert!(err.contains("--aws-gate-socket"));
    }

    #[test]
    fn broker_kube_pod_labeler_flag_is_parsed() {
        let base = [
            "--socket-dir",
            "/run/kw",
            "--signer-socket",
            "/run/signer.sock",
            "--signer-uid",
            "1000",
            "--spool-dir",
            "/var/spool/kw",
            "--metrics-addr",
            "127.0.0.1:9100",
            "--deployment-id",
            "dep-1",
            "--issuer-keys",
            "/etc/kw/issuer.json",
            "--node-keys",
            "/etc/kw/nodes.json",
            "--in-memory-store",
        ];

        // Disabled by default.
        let parsed = parse_broker_args(base.into_iter(), Some("pod-1".to_owned()))
            .expect("broker without --kube-pod-labeler succeeds");
        let BrokerParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(!cli.kube_pod_labeler);

        // Enabled when --kube-pod-labeler is passed.
        let mut with_flag = base.to_vec();
        with_flag.push("--kube-pod-labeler");
        let parsed = parse_broker_args(with_flag.into_iter(), Some("pod-1".to_owned()))
            .expect("broker with --kube-pod-labeler succeeds");
        let BrokerParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.kube_pod_labeler);

        // Help output documents the flag.
        assert!(run(["keywarden", "broker", "--help"].into_iter())
            .expect("broker help succeeds")
            .contains("--kube-pod-labeler"));
    }

    #[test]
    fn broker_ssh_label_flags_need_a_labeler_and_a_verified_pod() {
        let parse = |extra: &str| {
            let base = "--socket-dir /run/kw --signer-socket /run/signer.sock --signer-uid 1000 \
                        --spool-dir /var/spool/kw --metrics-addr 127.0.0.1:9100 \
                        --deployment-id dep-1 --issuer-keys /etc/kw/issuer.json \
                        --node-keys /etc/kw/nodes.json --in-memory-store ";
            let args = format!("{base}{extra}");
            match parse_broker_args(args.split_whitespace(), Some("pod-1".to_owned())) {
                Ok(BrokerParse::Run(cli)) => Ok(cli.ssh_labels),
                Ok(BrokerParse::Help) => panic!("expected Run"),
                Err(err) => Err(err),
            }
        };
        let verified = "--kube-pod-labeler --require-sa-token --sa-audience kw \
                        --allowed-namespace agents";
        let prefix = "--ssh-label-prefix example.io/ssh";
        let owner = "--ssh-owner-label example.io/ssh-owner=keywarden";

        assert_eq!(parse(""), Ok(None));
        assert_eq!(parse(verified), Ok(None));
        let expected = |owner| SshLabels::new("example.io/ssh", owner).expect("labels");
        assert_eq!(
            parse(&format!("{verified} {prefix}")),
            Ok(Some(expected(None)))
        );
        let marker = ("example.io/ssh-owner".to_owned(), "keywarden".to_owned());
        assert_eq!(
            parse(&format!("{verified} {prefix} {owner}")),
            Ok(Some(expected(Some(marker))))
        );

        // Each of these would start a broker whose SSH grants reach no node.
        for bad in [
            prefix.to_owned(),
            format!("{prefix} --kube-pod-labeler"),
            format!(
                "{prefix} {}",
                verified.trim_start_matches("--kube-pod-labeler")
            ),
            format!("{verified} {owner}"),
            format!("{verified} {prefix} --ssh-owner-label example.io/ssh-owner"),
            format!("{verified} {prefix} --ssh-owner-label example.io/ssh-owner=a/b"),
            format!("{verified} --ssh-label-prefix example.io/a/b"),
            format!("{verified} --ssh-label-prefix"),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        assert!(run(["keywarden", "broker", "--help"].into_iter())
            .expect("broker help succeeds")
            .contains("--ssh-label-prefix"));
    }

    #[test]
    fn broker_t3_ssh_cancellation_requires_complete_private_config() {
        let base = [
            "--socket-dir",
            "/run/kw",
            "--signer-socket",
            "/run/signer.sock",
            "--signer-uid",
            "1000",
            "--spool-dir",
            "/var/spool/kw",
            "--metrics-addr",
            "127.0.0.1:9100",
            "--deployment-id",
            "dep-1",
            "--issuer-keys",
            "/etc/kw/issuer.json",
            "--node-keys",
            "/etc/kw/nodes.json",
        ];
        let cancellation = [
            "--t3-ssh-cancel-socket",
            "/run/keywarden-t3-approval/cancel.sock",
            "--t3-ssh-cancel-peer-uid",
            "10902",
            "--t3-ssh-evidence-key-file",
            "/etc/keywarden/t3-evidence.pub",
        ];
        for flags in [&cancellation[..2], &cancellation[..4], &cancellation[..]] {
            assert!(
                parse_broker_args(base.into_iter().chain(flags.iter().copied()), None).is_err()
            );
        }
        let configured = base
            .into_iter()
            .chain(cancellation)
            .chain(["--kube-pod-lineage"]);
        assert!(parse_broker_args(configured.clone(), None).is_err());
        let configured = configured.chain([
            "--require-sa-token",
            "--sa-audience",
            "kw",
            "--allowed-namespace",
            "agents",
        ]);
        assert!(parse_broker_args(configured.clone().chain(["--in-memory-store"]), None).is_err());
        assert!(parse_broker_args(configured.clone(), None).is_err());
        let check = [
            "--t3-ssh-check-socket",
            "/run/agent-resource-t3-approval/check.sock",
            "--t3-ssh-check-peer-uid",
            "10902",
        ];
        let BrokerParse::Run(cli) = parse_broker_args(configured.chain(check), None).unwrap()
        else {
            panic!("expected broker configuration");
        };
        assert_eq!(
            cli.t3_ssh_cancellation,
            Some((
                PathBuf::from("/run/keywarden-t3-approval/cancel.sock"),
                10902,
                PathBuf::from("/etc/keywarden/t3-evidence.pub"),
            ))
        );
        assert_eq!(cli.t3_ssh_check, Some((PathBuf::from(check[1]), 10902)));
        for name in cancellation
            .into_iter()
            .step_by(2)
            .chain(check.into_iter().step_by(2))
        {
            assert!(broker_usage().contains(name));
        }
    }

    #[test]
    fn broker_kube_pod_lineage_flags_are_parsed() {
        let base = [
            "--socket-dir",
            "/run/kw",
            "--signer-socket",
            "/run/signer.sock",
            "--signer-uid",
            "1000",
            "--spool-dir",
            "/var/spool/kw",
            "--metrics-addr",
            "127.0.0.1:9100",
            "--deployment-id",
            "dep-1",
            "--issuer-keys",
            "/etc/kw/issuer.json",
            "--node-keys",
            "/etc/kw/nodes.json",
            "--in-memory-store",
        ];

        // Disabled by default, with default annotation prefix `keywarden.io`.
        let parsed = parse_broker_args(base.into_iter(), Some("pod-1".to_owned()))
            .expect("broker without --kube-pod-lineage succeeds");
        let BrokerParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(!cli.kube_pod_lineage);
        assert_eq!(cli.kube_pod_lineage_prefix, "keywarden.io");

        // Enabled with custom prefix when both flags are passed.
        let mut with_flags = base.to_vec();
        with_flags.extend([
            "--kube-pod-lineage",
            "--kube-pod-lineage-prefix",
            "agents.example.com",
        ]);
        let parsed = parse_broker_args(with_flags.into_iter(), Some("pod-1".to_owned()))
            .expect("broker with --kube-pod-lineage succeeds");
        let BrokerParse::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(cli.kube_pod_lineage);
        assert_eq!(cli.kube_pod_lineage_prefix, "agents.example.com");

        // Invalid prefix (empty, untrimmed, or containing '/') is rejected.
        for bad in ["", " keywarden.io", "bad/prefix"] {
            let mut bad_args = base.to_vec();
            bad_args.extend(["--kube-pod-lineage-prefix", bad]);
            assert!(
                parse_broker_args(bad_args.into_iter(), Some("pod-1".to_owned())).is_err(),
                "prefix '{bad}' must be rejected"
            );
        }

        // Help output documents both flags.
        let help =
            run(["keywarden", "broker", "--help"].into_iter()).expect("broker help succeeds");
        assert!(help.contains("--kube-pod-lineage"));
        assert!(help.contains("--kube-pod-lineage-prefix"));
    }

    #[test]
    fn parses_known_roles() {
        assert_eq!(Role::parse("broker"), Some(Role::Broker));
        assert_eq!(Role::parse("signer"), Some(Role::Signer));
        assert_eq!(Role::parse("node"), Some(Role::Node));
        assert_eq!(Role::parse("db-gate"), Some(Role::DbGate));
        assert_eq!(Role::parse("secrets-gate"), Some(Role::SecretsGate));
        assert_eq!(Role::parse("gws-gate"), Some(Role::GwsGate));
        assert_eq!(Role::parse("aws-gate"), Some(Role::AwsGate));
        assert_eq!(Role::parse("other"), None);
    }

    #[test]
    fn prints_version_and_help() {
        assert!(run(["keywarden", "--version"].into_iter())
            .expect("version succeeds")
            .starts_with("keywarden "));
        assert!(run(["keywarden", "--help"].into_iter())
            .expect("help succeeds")
            .contains("broker|signer|node|db-gate|secrets-gate|gws-gate|aws-gate"));
        assert!(run(["keywarden", "signer", "--help"].into_iter())
            .expect("signer help succeeds")
            .contains("--socket"));
        assert!(run(["keywarden", "broker", "--help"].into_iter())
            .expect("broker help succeeds")
            .contains("--aws-gate-socket"));
        assert!(run(["keywarden", "node", "--help"].into_iter())
            .expect("node help succeeds")
            .contains("principals"));
        assert!(run(["keywarden", "db-gate", "--help"].into_iter())
            .expect("db-gate help succeeds")
            .contains("--allowed-tenants"));
        assert!(run(["keywarden", "secrets-gate", "--help"].into_iter())
            .expect("secrets-gate help succeeds")
            .contains("--broker-url"));
        assert!(run(["keywarden", "gws-gate", "--help"].into_iter())
            .expect("gws-gate help succeeds")
            .contains("--accounts-file"));
        assert!(run(["keywarden", "aws-gate", "--help"].into_iter())
            .expect("aws-gate help succeeds")
            .contains("--profiles-file"));
    }

    #[test]
    fn broker_revocation_flags_and_env_fallbacks_are_parsed() {
        let base = [
            "--socket-dir",
            "/run/kw",
            "--signer-socket",
            "/run/signer.sock",
            "--signer-uid",
            "1000",
            "--spool-dir",
            "/var/spool/kw",
            "--metrics-addr",
            "127.0.0.1:9100",
            "--deployment-id",
            "dep-1",
            "--issuer-keys",
            "/etc/kw/issuer.json",
            "--node-keys",
            "/etc/kw/nodes.json",
            "--in-memory-store",
        ];

        // Defaults when neither flags nor env vars are set.
        let BrokerParse::Run(cli) =
            parse_broker_args_with_env(base.into_iter(), Some("pod-1".to_owned()), None, None)
                .expect("defaults")
        else {
            panic!("expected Run");
        };
        assert_eq!(cli.revoke_per_minute, DEFAULT_REVOKE_PER_MINUTE);
        assert_eq!(
            cli.revocation_retention_hours,
            DEFAULT_REVOCATION_RETENTION_HOURS
        );

        // Env fallbacks work when flags are omitted.
        let BrokerParse::Run(cli) = parse_broker_args_with_env(
            base.into_iter(),
            Some("pod-1".to_owned()),
            Some("75".to_owned()),
            Some("48".to_owned()),
        )
        .expect("env fallbacks") else {
            panic!("expected Run");
        };
        assert_eq!(cli.revoke_per_minute, 75);
        assert_eq!(cli.revocation_retention_hours, 48);

        // CLI flags override env fallbacks.
        let mut with_flags = base.to_vec();
        with_flags.extend([
            "--revoke-per-minute",
            "12",
            "--revocation-retention-hours",
            "72",
        ]);
        let BrokerParse::Run(cli) = parse_broker_args_with_env(
            with_flags.into_iter(),
            Some("pod-1".to_owned()),
            Some("75".to_owned()),
            Some("48".to_owned()),
        )
        .expect("cli overrides env") else {
            panic!("expected Run");
        };
        assert_eq!(cli.revoke_per_minute, 12);
        assert_eq!(cli.revocation_retention_hours, 72);

        // Zero retention hours fails closed.
        let mut bad_ret = base.to_vec();
        bad_ret.extend(["--revocation-retention-hours", "0"]);
        assert!(parse_broker_args_with_env(
            bad_ret.into_iter(),
            Some("pod-1".to_owned()),
            None,
            None
        )
        .is_err());

        // Help documents both flags and env vars.
        let help =
            run(["keywarden", "broker", "--help"].into_iter()).expect("broker help succeeds");
        assert!(help.contains("--revoke-per-minute"));
        assert!(help.contains("--revocation-retention-hours"));
        assert!(help.contains("KEYWARDEN_REVOKE_PER_MINUTE"));
        assert!(help.contains("KEYWARDEN_REVOCATION_RETENTION_HOURS"));
    }

    #[test]
    fn owner_revoke_cli_parses_flags_and_prints_help() {
        let help = run(["keywarden", "owner-revoke", "--help"].into_iter())
            .expect("owner-revoke help succeeds");
        assert!(help.contains("--actor"));
        assert!(help.contains("--include-descendants"));

        // Missing actor fails closed.
        assert!(parse_owner_revoke_args(["--grant-id", "g1"].into_iter(), None).is_err());
        // Missing selector fails closed.
        assert!(parse_owner_revoke_args(["--actor", "alice"].into_iter(), None).is_err());

        let OwnerRevokeParse::Run(cli) = parse_owner_revoke_args(
            [
                "--node-socket",
                "/tmp/custom-node.sock",
                "--actor",
                "alice",
                "--thread-id",
                "thr-1",
                "--include-descendants",
                "--reason",
                "incident",
            ]
            .into_iter(),
            Some("/tmp/env-node.sock".to_owned()),
        )
        .expect("parse owner-revoke") else {
            panic!("expected Run");
        };
        assert_eq!(cli.node_socket, PathBuf::from("/tmp/custom-node.sock"));
        assert_eq!(cli.request.actor, "alice");
        assert_eq!(cli.request.thread_id.as_deref(), Some("thr-1"));
        assert!(cli.request.include_descendants);
        assert_eq!(cli.request.reason.as_deref(), Some("incident"));
    }

    #[test]
    fn rejects_unknown_role() {
        let err = run(["keywarden", "invalid"].into_iter()).expect_err("unknown role fails");
        assert!(err.contains("unknown role"));
    }

    #[test]
    fn broker_supervisor_triggers_full_shutdown_on_any_fatal_listener_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build runtime");

        for failing in ["agent", "node", "http", "shadow", "cancellation"] {
            rt.block_on(async {
                let ready = Arc::new(AtomicBool::new(true));
                let fatal_shutdown = Arc::new(AtomicBool::new(false));
                let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

                let mk_listener = |name: &'static str| {
                    let mut rx = shutdown_rx.clone();
                    async move {
                        if name == failing {
                            return Err(format!("{name} fatal accept error: EBADF"));
                        }
                        loop {
                            if *rx.borrow_and_update() {
                                return Ok(());
                            }
                            if rx.changed().await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                };

                let res = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    supervise_broker_listeners(
                        &ready,
                        &fatal_shutdown,
                        &shutdown_tx,
                        mk_listener("agent"),
                        mk_listener("node"),
                        mk_listener("http"),
                        mk_listener("shadow"),
                        mk_listener("cancellation"),
                        mk_listener("peer_relay"),
                    ),
                )
                .await
                .unwrap_or_else(|_| {
                    panic!("supervisor hung instead of shutting down when {failing} failed")
                });

                assert!(
                    fatal_shutdown.load(Ordering::Acquire),
                    "fatal_shutdown must be set when {failing} fails"
                );
                assert!(
                    !ready.load(Ordering::Acquire),
                    "ready must flip false when {failing} fails"
                );
                assert!(
                    *shutdown_rx.borrow(),
                    "shutdown must be broadcast when {failing} fails"
                );
                let err = res.expect_err("fatal listener error must propagate");
                assert!(
                    err.contains(failing),
                    "error must identify failing listener {failing}, got: {err}"
                );
            });
        }
    }
}
