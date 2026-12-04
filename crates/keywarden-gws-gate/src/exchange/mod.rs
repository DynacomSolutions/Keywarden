//! OAuth2 JWT bearer token exchange trait and backend implementations.

pub mod http;
pub mod memory;

use std::fmt;

use async_trait::async_trait;

use crate::error::GwsGateError;
use crate::secret::AccessToken;

/// OAuth2 access token returned by the token exchange endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangedToken {
    /// Short-lived OAuth2 access token (redacted in `Debug`, zeroised on drop).
    pub access_token: AccessToken,
    /// Token lifetime in seconds reported by the token endpoint.
    pub expires_in: u64,
    /// Optional token type (typically `"Bearer"`).
    pub token_type: Option<String>,
}

/// Async transport trait for exchanging a signed RS256 JWT bearer assertion
/// for a short-lived Google OAuth2 access token.
#[async_trait]
pub trait GwsTokenExchange: Send + Sync + fmt::Debug {
    /// Exchanges `assertion` at `token_uri` and returns the minted [`ExchangedToken`].
    async fn exchange_jwt(
        &self,
        token_uri: &str,
        assertion: &str,
    ) -> Result<ExchangedToken, GwsGateError>;
}
