//! Isolated secrets-broker relay gate for owner-approved secret delivery in Keywarden.

pub mod backend;
pub mod error;
pub mod rpc;
pub mod service;
pub mod token;
pub mod validation;

pub use backend::http::{
    HttpSecretsBackend, HttpSecretsConfig, HttpTlsMode, DEFAULT_HEALTHZ_PATH, DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_RELAY_PATH,
};
pub use backend::memory::{ExecutedCall, FailureInjection, InMemorySecretsBackend};
pub use backend::{SecretRelayResponse, SecretsBackend};
pub use error::SecretsGateError;
pub use rpc::{
    SecretsGateRequest, SecretsGateResponse, SecretsGateServer, MAX_CONNS, MAX_REQ_BYTES,
    READ_TIMEOUT,
};
pub use service::{
    ClockFn, HealthzResponse, SecretsGateConfig, SecretsGateService, DEFAULT_RATE_LIMIT_PER_MIN,
    DEFAULT_RATE_LIMIT_WINDOW,
};
pub use token::{GateToken, GateTokenSource, PodToken, SecretValue, MAX_GATE_TOKEN_BYTES};
pub use validation::{
    validate_key, validate_keys, validate_pod_token, validate_project, validate_request,
    SecretAction, SecretRelayRequest, ValidatedSecretRequest, MAX_KEYS, MAX_KEY_LEN,
    MAX_POD_TOKEN_BYTES, MAX_PROJECT_LEN, MAX_WRITE_PAYLOAD_BYTES,
};
