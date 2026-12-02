use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use keywarden_broker::{
    AgentServer, AgentServerConfig, BrokerConfig, BrokerService, InMemoryStore,
    LinuxPeerIdentityResolver, MetricsHttpServer, NodeServer, PostgresConfig, PostgresStore,
    RevokeSpool, SignerClient, Store,
};
use keywarden_node::{
    run_daemon_live, run_principals_live, run_reap_live, NodeConfig, UserDbServer,
};
use keywarden_signer::{
    CaSigner, NodeKeyRing, ServerConfig, SignerConfig, SignerServer, SignerService, StaticTargets,
};
use keywarden_token::{
    TrustedKey, TrustedKeyRing, DEFAULT_MAX_GRANT_MINUTES, DEFAULT_MAX_WINDOW_MINUTES,
};
use serde::Deserialize;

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
}

impl Role {
    fn parse(arg: &str) -> Option<Self> {
        match arg {
            "broker" => Some(Self::Broker),
            "signer" => Some(Self::Signer),
            "node" => Some(Self::Node),
            _ => None,
        }
    }
}

fn usage() -> &'static str {
    "Usage: keywarden <broker|signer|node> | --version | --help"
}

fn signer_usage() -> &'static str {
    "Usage: keywarden signer --socket <path> --state-dir <dir> --ca-key <path> \
     --deployment-id <id> --allowed-uid <uid> --issuer-keys <json> --node-keys <json> \
     [--max-grant-minutes <n>] [--max-window-minutes <n>] [--static-targets <json>]\n     [--no-strict-perms] [--no-seccomp]"
}

fn broker_usage() -> &'static str {
    "Usage: keywarden broker --socket-dir <dir> --node-socket <path> --signer-socket <path> \
     --signer-uid <uid> --spool-dir <dir> --metrics-addr <host:port> --deployment-id <id> \
     --issuer-keys <json> --node-keys <json> [--pod-uid <uid>] [--database-url <dsn>] \
     [--pg-ca-cert <path>] [--pg-disable-tls] [--in-memory-store] [--migrate] \
     [--allowed-node-uid <uid>] [--max-grant-minutes <n>] [--max-window-minutes <n>]\n     [--static-targets <json>]"
}

fn node_usage() -> &'static str {
    "Usage: keywarden node [--config <path>] <userdb|principals|reap|daemon> [args]\n\
     Subcommands:\n\
       userdb [--socket <path>]                Serve systemd io.systemd.UserDatabase Varlink\n\
       principals <user> <key_id> <serial>     Run sshd AuthorizedPrincipalsCommand\n\
       reap                                    End expired sessions and write Prometheus metrics\n\
       daemon [--no-strict-perms]              Sync KRL revocations and submit signed attestations"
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
    let cfg = NodeConfig::load_from_file(&cfg_path).map_err(|e| e.to_string())?;

    match subcmd.as_str() {
        "principals" => {
            if rest.len() != 3 {
                return Err(
                    "Usage: keywarden node [--config <path>] principals <user> <key_id> <serial>"
                        .to_owned(),
                );
            }
            match run_principals_live(&cfg, &rest[0], &rest[1], &rest[2]) {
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
            for arg in &rest {
                match arg.as_str() {
                    "--no-strict-perms" => strict_perms = false,
                    other => {
                        return Err(format!("unknown daemon flag '{other}'\n{}", node_usage()));
                    }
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

fn run_broker<I, S>(args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let mut socket_dir: Option<PathBuf> = None;
    let mut pod_uid: Option<String> = env::var("POD_UID").ok();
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
    let mut static_targets_path: Option<PathBuf> = None;
    let mut max_grant_minutes = DEFAULT_MAX_GRANT_MINUTES;
    let mut max_window_minutes = DEFAULT_MAX_WINDOW_MINUTES;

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
            "--help" | "-h" => return Ok(broker_usage().to_owned()),
            other => return Err(format!("unknown broker flag '{other}'\n{}", broker_usage())),
        }
    }

    let socket_dir = socket_dir.ok_or_else(|| "missing --socket-dir".to_owned())?;
    let node_socket = node_socket.ok_or_else(|| "missing --node-socket".to_owned())?;
    let signer_socket = signer_socket.ok_or_else(|| "missing --signer-socket".to_owned())?;
    let signer_uid = signer_uid.ok_or_else(|| "missing --signer-uid".to_owned())?;
    let spool_dir = spool_dir.ok_or_else(|| "missing --spool-dir".to_owned())?;
    let metrics_addr = metrics_addr.ok_or_else(|| "missing --metrics-addr".to_owned())?;
    let deployment_id = deployment_id.ok_or_else(|| "missing --deployment-id".to_owned())?;
    let issuer_keys_path = issuer_keys_path.ok_or_else(|| "missing --issuer-keys".to_owned())?;
    let node_keys_path = node_keys_path.ok_or_else(|| "missing --node-keys".to_owned())?;
    let pod_uid = pod_uid.unwrap_or_else(|| format!("pid-{}", std::process::id()));

    let issuer_keys = load_issuer_keys_file(&issuer_keys_path)?;
    let node_keys = load_node_keys_file(&node_keys_path)?;
    let spool = RevokeSpool::open(&spool_dir).map_err(|e| e.to_string())?;
    let signer = SignerClient::new(signer_socket, signer_uid);

    let mut broker_cfg = BrokerConfig::new(deployment_id, issuer_keys, node_keys);
    broker_cfg.max_grant_minutes = max_grant_minutes;
    broker_cfg.max_window_minutes = max_window_minutes;
    if let Some(p) = &static_targets_path {
        broker_cfg.static_targets = StaticTargets::from_json_file(p).map_err(|e| e.to_string())?;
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
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let agent_cfg = AgentServerConfig::new(socket_dir, pod_uid);
        let agent_server = AgentServer::bind(
            &agent_cfg,
            Arc::clone(&service),
            Arc::new(LinuxPeerIdentityResolver::new()),
            Arc::clone(&ready),
        )
        .map_err(|e| e.to_string())?;
        let node_server = NodeServer::bind(node_socket, allowed_node_uid, Arc::clone(&service))
            .map_err(|e| e.to_string())?;
        let http_server =
            MetricsHttpServer::bind(metrics_addr, Arc::clone(&service), Arc::clone(&ready))
                .await
                .map_err(|e| e.to_string())?;

        // Publish keywarden.sock symlink only after warm readiness passes.
        agent_server
            .publish_after_warm_readiness()
            .await
            .map_err(|e| format!("warm readiness failed: {e}"))?;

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

        // Graceful SIGTERM / SIGINT handler.
        let sig_ready = Arc::clone(&ready);
        let sig_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            sig_ready.store(false, Ordering::Release);
            let _ = sig_tx.send(true);
        });

        let (agent_res, node_res, http_res) = tokio::join!(
            agent_server.serve(shutdown_rx.clone()),
            node_server.serve(shutdown_rx.clone()),
            http_server.serve(shutdown_rx),
        );
        let _ = shutdown_tx.send(true);
        let _ = flush_handle.await;

        agent_res.map_err(|e| e.to_string())?;
        node_res.map_err(|e| e.to_string())?;
        http_res.map_err(|e| e.to_string())?;
        Ok(String::new())
    })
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
        other => match Role::parse(other) {
            Some(Role::Broker) => run_broker(args),
            Some(Role::Signer) => run_signer(args),
            Some(Role::Node) => run_node(args),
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

    #[test]
    fn parses_known_roles() {
        assert_eq!(Role::parse("broker"), Some(Role::Broker));
        assert_eq!(Role::parse("signer"), Some(Role::Signer));
        assert_eq!(Role::parse("node"), Some(Role::Node));
        assert_eq!(Role::parse("other"), None);
    }

    #[test]
    fn prints_version_and_help() {
        assert!(run(["keywarden", "--version"].into_iter())
            .expect("version succeeds")
            .starts_with("keywarden "));
        assert!(run(["keywarden", "--help"].into_iter())
            .expect("help succeeds")
            .contains("broker|signer|node"));
        assert!(run(["keywarden", "signer", "--help"].into_iter())
            .expect("signer help succeeds")
            .contains("--socket"));
        assert!(run(["keywarden", "broker", "--help"].into_iter())
            .expect("broker help succeeds")
            .contains("--socket-dir"));
        assert!(run(["keywarden", "node", "--help"].into_iter())
            .expect("node help succeeds")
            .contains("principals"));
    }

    #[test]
    fn rejects_unknown_role() {
        let err = run(["keywarden", "invalid"].into_iter()).expect_err("unknown role fails");
        assert!(err.contains("unknown role"));
    }
}
