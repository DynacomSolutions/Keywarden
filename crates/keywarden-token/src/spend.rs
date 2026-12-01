use std::collections::{BTreeMap, BTreeSet};

use time::OffsetDateTime;

use crate::error::TokenError;

/// Result of attempting to spend a single-use approval token nonce (`jti`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpendOutcome {
    /// The nonce was unused and not cancelled; it is now recorded as spent.
    Spent,
    /// The nonce was already spent earlier.
    AlreadySpent,
    /// The nonce was cancelled before it was spent.
    Cancelled,
}

/// Contract for single-use token nonce spending and pre-spend cancellation.
///
/// Implementations must check `approval_cancel` and insert into `approval_spent`
/// atomically (see section 6 of `docs/approval-token.md`).
pub trait NonceStore {
    /// Atomically checks cancellation and spends `jti` for `grant_id`.
    fn spend(
        &mut self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, TokenError>;

    /// Records a pre-spend cancellation for `jti`.
    ///
    /// A cancellation after a spend does not revoke the active grant.
    fn cancel(&mut self, jti: &str, reason: &str, at: OffsetDateTime) -> Result<(), TokenError>;
}

/// Reference in-memory [`NonceStore`] for unit tests and contract verification.
#[derive(Debug, Default, Clone)]
pub struct InMemoryNonceStore {
    spent: BTreeMap<String, (String, OffsetDateTime)>,
    cancelled: BTreeSet<String>,
}

impl InMemoryNonceStore {
    /// Creates an empty in-memory nonce store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `jti` has already been spent.
    #[must_use]
    pub fn is_spent(&self, jti: &str) -> bool {
        self.spent.contains_key(jti)
    }

    /// Returns `true` if `jti` has been cancelled.
    #[must_use]
    pub fn is_cancelled(&self, jti: &str) -> bool {
        self.cancelled.contains(jti)
    }
}

impl NonceStore for InMemoryNonceStore {
    fn spend(
        &mut self,
        jti: &str,
        grant_id: &str,
        at: OffsetDateTime,
    ) -> Result<SpendOutcome, TokenError> {
        if self.spent.contains_key(jti) {
            return Ok(SpendOutcome::AlreadySpent);
        }
        if self.cancelled.contains(jti) {
            return Ok(SpendOutcome::Cancelled);
        }
        self.spent.insert(jti.to_owned(), (grant_id.to_owned(), at));
        Ok(SpendOutcome::Spent)
    }

    fn cancel(&mut self, jti: &str, _reason: &str, _at: OffsetDateTime) -> Result<(), TokenError> {
        self.cancelled.insert(jti.to_owned());
        Ok(())
    }
}

/// Enforces the [`NonceStore`] spend result as a `Result<(), TokenError>`.
pub fn spend_or_err(
    store: &mut impl NonceStore,
    jti: &str,
    grant_id: &str,
    at: OffsetDateTime,
) -> Result<(), TokenError> {
    match store.spend(jti, grant_id, at)? {
        SpendOutcome::Spent => Ok(()),
        SpendOutcome::AlreadySpent => Err(TokenError::AlreadySpent),
        SpendOutcome::Cancelled => Err(TokenError::Cancelled),
    }
}
