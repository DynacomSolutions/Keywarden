//! Backend trait and implementations for `keywarden-aws-gate`.

pub mod http;
pub mod memory;

use std::fmt;

use async_trait::async_trait;

use crate::config::AwsProfileConfig;
use crate::error::AwsGateError;
use crate::secret::AwsCredentials;

/// Abstract upstream AWS SSO credential-minting backend.
#[async_trait]
pub trait AwsCredentialsBackend: Send + Sync + fmt::Debug {
    /// Verifies upstream AWS SSO backend readiness.
    async fn healthz(&self) -> Result<(), AwsGateError>;

    /// Requests short-lived temporary AWS credentials for an allowlisted read-only profile.
    async fn get_role_credentials(
        &self,
        profile: &AwsProfileConfig,
    ) -> Result<AwsCredentials, AwsGateError>;
}
