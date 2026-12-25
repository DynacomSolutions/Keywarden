//! Configuration for the Keywarden `node` role.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::NodeError;

/// Default configuration file path.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/keywarden-node/config.json";

/// Environment variable that overrides the configuration file path.
pub const CONFIG_ENV_VAR: &str = "KEYWARDEN_NODE_CONFIG";

/// Environment variable supplying comma-separated fallback peer broker URLs (`http://host:port`).
pub const PEER_BROKERS_ENV_VAR: &str = "KEYWARDEN_PEER_BROKERS";

/// Parses a comma-separated list of peer broker URLs, trimming whitespace and dropping empties.
#[must_use]
pub fn parse_peer_broker_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Configuration for all `keywarden node` subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeConfig {
    #[serde(default)]
    pub node: String,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default = "default_gid")]
    pub gid: u32,
    #[serde(default = "default_uid_base")]
    pub uid_base: u32,
    #[serde(default = "default_uid_range")]
    pub uid_range: u32,
    #[serde(default = "default_home_root")]
    pub home_root: PathBuf,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_textfile_dir")]
    pub textfile_dir: PathBuf,
    #[serde(default = "default_max_minutes")]
    pub max_minutes: u64,
    #[serde(default = "default_shell")]
    pub shell: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    #[serde(default = "default_ca_public_key_file")]
    pub ca_public_key_file: PathBuf,
    #[serde(default = "default_revoked_keys_file")]
    pub revoked_keys_file: PathBuf,
    #[serde(default = "default_broker_node_socket")]
    pub broker_node_socket: PathBuf,
    /// Optional fallback peer broker HTTP URLs (e.g. `http://100.x.y.z:9120`) used when the
    /// local Unix socket is unavailable (e.g. local `k3s.service` is stopped).
    #[serde(default)]
    pub peer_broker_urls: Vec<String>,
    #[serde(default = "default_node_signing_key_file")]
    pub node_signing_key_file: PathBuf,
    #[serde(default = "default_sshd_bin")]
    pub sshd_bin: PathBuf,
    #[serde(default = "default_sshd_unit")]
    pub sshd_unit: String,
    #[serde(default = "default_kill_leftovers")]
    pub kill_leftovers: bool,
    /// Maximum allowed age in seconds since the last complete revocation sync before the node
    /// marks itself unhealthy and fails attestation eligibility (F-11).
    #[serde(default = "default_max_revocation_sync_age_seconds")]
    pub max_revocation_sync_age_seconds: u64,
    /// Retention period in seconds after a user record expires before the reaper prunes it (F-12).
    #[serde(default = "default_user_record_retention_seconds")]
    pub user_record_retention_seconds: u64,
    /// Path to the host passwd file checked during collision-free UID allocation (F-12).
    #[serde(default = "default_passwd_file")]
    pub passwd_file: PathBuf,
    /// Grace window in seconds matching `sshd` `LoginGraceTime` during which a recent login with
    /// a revoked serial continues to be re-checked on subsequent ticks if no OS session was
    /// registered yet (N2).
    #[serde(default = "default_login_grace_seconds")]
    pub login_grace_seconds: u64,
}

fn default_group() -> String {
    "agents".to_owned()
}

const fn default_gid() -> u32 {
    6100
}

const fn default_uid_base() -> u32 {
    100_000
}

const fn default_uid_range() -> u32 {
    400_000
}

fn default_home_root() -> PathBuf {
    PathBuf::from("/home/agents")
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/dynacom-agent-ssh")
}

fn default_textfile_dir() -> PathBuf {
    PathBuf::from("/var/lib/node-exporter/textfile-collector")
}

const fn default_max_minutes() -> u64 {
    60
}

fn default_shell() -> String {
    "/bin/bash".to_owned()
}

fn default_service_name() -> String {
    "io.dynacom.AgentUsers".to_owned()
}

fn default_ca_public_key_file() -> PathBuf {
    PathBuf::from("/etc/ssh/agent_ca.pub")
}

fn default_revoked_keys_file() -> PathBuf {
    PathBuf::from("/etc/ssh/agent_revoked_keys.krl")
}

fn default_broker_node_socket() -> PathBuf {
    PathBuf::from("/run/keywarden-node/node.sock")
}

fn default_node_signing_key_file() -> PathBuf {
    PathBuf::from("/etc/keywarden-node/node.key")
}

fn default_sshd_bin() -> PathBuf {
    PathBuf::from("/usr/bin/sshd")
}

fn default_sshd_unit() -> String {
    "sshd.service".to_owned()
}

const fn default_kill_leftovers() -> bool {
    true
}

const fn default_max_revocation_sync_age_seconds() -> u64 {
    180
}

const fn default_user_record_retention_seconds() -> u64 {
    3600
}

fn default_passwd_file() -> PathBuf {
    PathBuf::from("/etc/passwd")
}

const fn default_login_grace_seconds() -> u64 {
    120
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            node: system_hostname(),
            group: default_group(),
            gid: default_gid(),
            uid_base: default_uid_base(),
            uid_range: default_uid_range(),
            home_root: default_home_root(),
            state_dir: default_state_dir(),
            textfile_dir: default_textfile_dir(),
            max_minutes: default_max_minutes(),
            shell: default_shell(),
            service_name: default_service_name(),
            ca_public_key_file: default_ca_public_key_file(),
            revoked_keys_file: default_revoked_keys_file(),
            broker_node_socket: default_broker_node_socket(),
            peer_broker_urls: Vec::new(),
            node_signing_key_file: default_node_signing_key_file(),
            sshd_bin: default_sshd_bin(),
            sshd_unit: default_sshd_unit(),
            kill_leftovers: default_kill_leftovers(),
            max_revocation_sync_age_seconds: default_max_revocation_sync_age_seconds(),
            user_record_retention_seconds: default_user_record_retention_seconds(),
            passwd_file: default_passwd_file(),
            login_grace_seconds: default_login_grace_seconds(),
        }
    }
}

impl NodeConfig {
    /// Resolves the configuration path from an explicit flag, the environment, or the default path.
    #[must_use]
    pub fn resolve_path(explicit: Option<&Path>) -> PathBuf {
        if let Some(p) = explicit {
            return p.to_path_buf();
        }
        if let Ok(env_path) = env::var(CONFIG_ENV_VAR) {
            if !env_path.is_empty() {
                return PathBuf::from(env_path);
            }
        }
        PathBuf::from(DEFAULT_CONFIG_PATH)
    }

    /// Loads and validates a JSON configuration file.
    pub fn load_from_file(path: &Path) -> Result<Self, NodeError> {
        let raw = fs::read_to_string(path)
            .map_err(|e| NodeError::Config(format!("failed to read {}: {e}", path.display())))?;
        Self::from_json_str(&raw)
    }

    /// Parses and validates configuration from a JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, NodeError> {
        let mut cfg: Self = serde_json::from_str(raw)
            .map_err(|e| NodeError::Config(format!("invalid JSON: {e}")))?;
        if cfg.node.trim().is_empty() {
            cfg.node = system_hostname();
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), NodeError> {
        if self.node.trim().is_empty() || self.node.trim() != self.node {
            return Err(NodeError::Config(
                "node name must be non-empty and trimmed".into(),
            ));
        }
        if self.uid_base == 0 {
            return Err(NodeError::Config(
                "uidBase must be greater than zero".into(),
            ));
        }
        if self.uid_range == 0 {
            return Err(NodeError::Config(
                "uidRange must be greater than zero".into(),
            ));
        }
        if self.uid_base.checked_add(self.uid_range).is_none() {
            return Err(NodeError::Config("uidBase + uidRange overflows u32".into()));
        }
        if self.max_minutes == 0 {
            return Err(NodeError::Config(
                "maxMinutes must be greater than zero".into(),
            ));
        }
        if self.service_name.trim().is_empty() {
            return Err(NodeError::Config("serviceName must be non-empty".into()));
        }
        if self.max_revocation_sync_age_seconds == 0 {
            return Err(NodeError::Config(
                "maxRevocationSyncAgeSeconds must be greater than zero".into(),
            ));
        }
        for url in &self.peer_broker_urls {
            let trimmed = url.trim();
            if trimmed.is_empty() || trimmed != url {
                return Err(NodeError::Config(format!(
                    "peerBrokerUrls entry '{url}' must be non-empty and trimmed"
                )));
            }
            if !trimmed.starts_with("http://") {
                return Err(NodeError::Config(format!(
                    "peerBrokerUrls entry '{url}' must use http:// scheme (Tailscale/WireGuard encrypts transport; Ed25519 authenticates every request)"
                )));
            }
            let rest = trimmed.trim_start_matches("http://");
            let host_port = rest.split('/').next().unwrap_or(rest);
            if host_port.is_empty() || host_port.contains(char::is_whitespace) {
                return Err(NodeError::Config(format!(
                    "peerBrokerUrls entry '{url}' has invalid host:port"
                )));
            }
        }
        Ok(())
    }

    /// Returns the path to the `users` state directory.
    #[must_use]
    pub fn users_dir(&self) -> PathBuf {
        self.state_dir.join("users")
    }

    /// Returns the path to the state file for one agent user.
    #[must_use]
    pub fn user_record_path(&self, user: &str) -> PathBuf {
        self.users_dir().join(format!("{user}.json"))
    }

    /// Returns the home directory path for one agent user.
    #[must_use]
    pub fn home_dir_for(&self, user: &str) -> PathBuf {
        self.home_root.join(user)
    }
}

fn system_hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .trim()
        .to_owned()
}
