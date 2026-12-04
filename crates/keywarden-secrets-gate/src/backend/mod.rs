//! Backend trait and response types for `keywarden-secrets-gate`.

pub mod http;
pub mod memory;

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::SecretsGateError;
use crate::token::SecretValue;
use crate::validation::{SecretAction, ValidatedSecretRequest};

/// Result returned by [`SecretsBackend::execute`].
///
/// Secret values are redacted in `Debug` output and zeroised on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRelayResponse {
    pub action: SecretAction,
    pub project: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, SecretValue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written: Vec<String>,
}

impl fmt::Debug for SecretRelayResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        f.debug_struct("SecretRelayResponse")
            .field("action", &self.action)
            .field("project", &self.project)
            .field("secret_keys", &keys)
            .field("secrets", &"[REDACTED]")
            .field("written", &self.written)
            .finish()
    }
}

/// Abstract upstream secrets-broker backend.
#[async_trait]
pub trait SecretsBackend: Send + Sync + fmt::Debug {
    /// Verifies upstream secrets-broker reachability and readiness.
    async fn healthz(&self) -> Result<(), SecretsGateError>;

    /// Relays a validated secret read or write request to the upstream broker.
    async fn execute(
        &self,
        req: &ValidatedSecretRequest,
    ) -> Result<SecretRelayResponse, SecretsGateError>;
}
