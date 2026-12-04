//! Isolated Google Workspace OAuth2 token-minting gate for Keywarden.

pub mod config;
pub mod error;
pub mod exchange;
pub mod jwt;
pub mod rpc;
pub mod secret;
pub mod service;

pub use config::{
    validate_account_name, GwsAccessLevel, GwsAccountConfig, ServiceAccountKeyFile,
    DEFAULT_TOKEN_URI, MAX_ACCOUNT_NAME_LEN, MAX_SCOPES, MAX_SERVICE_ACCOUNT_FILE_BYTES,
};
pub use error::GwsGateError;
pub use exchange::http::{
    HttpGwsConfig, HttpGwsTokenExchange, HttpTlsMode, DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES,
};
pub use exchange::memory::{CapturedAssertion, FailureInjection, InMemoryGwsTokenExchange};
pub use exchange::{ExchangedToken, GwsTokenExchange};
pub use jwt::{JwtClaims, JwtHeader, RsaSigner, DEFAULT_JWT_TTL_SECS};
pub use rpc::{
    GwsGateRequest, GwsGateResponse, GwsGateServer, MAX_CONNS, MAX_REQ_BYTES, READ_TIMEOUT,
};
pub use secret::{AccessToken, PrivateKeyPem, MAX_PRIVATE_KEY_PEM_BYTES};
pub use service::{
    ClockFn, GwsGateConfig, GwsGateService, GwsTokenResponse, HealthzResponse, MintTokenRequest,
    DEFAULT_RATE_LIMIT_PER_MIN, DEFAULT_RATE_LIMIT_WINDOW,
};

pub(crate) mod rfc3339_utc {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset};

    pub fn serialize<S>(dt: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let utc = dt.to_offset(UtcOffset::UTC);
        let s = utc.format(&Rfc3339).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let parsed = OffsetDateTime::parse(&s, &Rfc3339).map_err(serde::de::Error::custom)?;
        Ok(parsed.to_offset(UtcOffset::UTC))
    }
}
