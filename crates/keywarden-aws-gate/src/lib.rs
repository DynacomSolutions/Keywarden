//! Isolated read-only AWS SSO credential-minting gate for Keywarden.

pub mod backend;
pub mod config;
pub mod error;
pub mod rpc;
pub mod secret;
pub mod service;

pub use backend::http::{
    HttpAwsSsoBackend, HttpAwsSsoConfig, HttpTlsMode, DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES,
};
pub use backend::memory::{FailureInjection, InMemoryAwsBackend, RecordedCall};
pub use backend::AwsCredentialsBackend;
pub use config::{
    validate_account_id, validate_profile_name, validate_region, validate_role_name,
    AwsProfileConfig, MAX_PROFILE_NAME_LEN, MAX_ROLE_NAME_LEN,
};
pub use error::AwsGateError;
pub use rpc::{
    AwsGateRequest, AwsGateResponse, AwsGateServer, MAX_CONNS, MAX_REQ_BYTES, READ_TIMEOUT,
};
pub use secret::{
    AwsCredentials, AwsSecretValue, SsoAccessToken, SsoTokenSource, MAX_SSO_TOKEN_BYTES,
};
pub use service::{
    AwsGateConfig, AwsGateService, ClockFn, GetCredentialsRequest, HealthzResponse,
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
