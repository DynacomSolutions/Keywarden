use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use keywarden_node::{
    run_daemon_live, run_principals_live, run_reap_live, NodeConfig, UserDbServer,
};
use keywarden_signer::{
    CaSigner, NodeKeyRing, ServerConfig, SignerConfig, SignerServer, SignerService,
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

    const fn as_str(self) -> &'static str {
        match self {
            Self::Broker => "broker",
            Self::Signer => "signer",
            Self::Node => "node",
        }
    }
}

fn usage() -> &'static str {
    "Usage: keywarden <broker|signer|node> | --version | --help"
}

fn signer_usage() -> &'static str {
    "Usage: keywarden signer --socket <path> --state-dir <dir> --ca-key <path> \
     --deployment-id <id> --allowed-uid <uid> --issuer-keys <json> --node-keys <json> \
     [--max-grant-minutes <n>] [--max-window-minutes <n>] [--no-strict-perms] [--no-seccomp]"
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
            Some(Role::Signer) => run_signer(args),
            Some(Role::Node) => run_node(args),
            Some(role) => Err(format!(
                "role '{}' is not yet implemented in this scaffold (token crate version {})",
                role.as_str(),
                keywarden_token::SUPPORTED_VERSION
            )),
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
