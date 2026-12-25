//! Core signing policy service enforcing Section 7 of `docs/approval-token.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use keywarden_token::{
    derive_principal, format_utc_rfc3339, is_valid_thread_id, parse_utc_rfc3339, verify_token,
    GrantScope, TokenError, TokenKind, TrustedKeyRing, VerifyOptions, DEFAULT_CLOCK_SKEW_SECONDS,
    DEFAULT_MAX_GRANT_MINUTES, DEFAULT_MAX_WINDOW_MINUTES,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::attestation::{
    sign_peer_response_with_ca, verify_attestation, NodeKeyRing, SignedPeerResponse,
    DEFAULT_ATTESTATION_MAX_AGE_SECONDS, DEFAULT_ATTESTATION_SKEW_SECONDS,
};
use crate::cert::{
    parse_ed25519_public_key, validate_principal, validate_request_key_id_fields, CaSigner,
    CertKeyId,
};
use crate::error::{ensure, SignerError as E};
use crate::metrics::SignerMetrics;
use crate::state::{
    grant_map_key, CachedSignResult, GrantRecord, StateStore, DEFAULT_PRUNE_MARGIN_SECONDS,
};
use crate::targets::StaticTargets;

#[derive(Debug, Clone)]
pub struct SignerConfig {
    pub deployment_id: String,
    pub state_dir: PathBuf,
    pub issuer_keys: TrustedKeyRing,
    pub node_keys: NodeKeyRing,
    pub max_grant_minutes: u32,
    pub max_window_minutes: u32,
    /// Maximum lifetime of any single issued SSH certificate (defaults to 60 minutes,
    /// matching `keywarden-node`'s `max_minutes` limit even when `max_window_minutes` is 240).
    pub max_cert_minutes: u32,
    pub token_clock_skew_seconds: i64,
    pub attestation_max_age_seconds: i64,
    pub attestation_clock_skew_seconds: i64,
    pub strict_perms: bool,
    /// Declared targets without a node daemon. Empty by default: every target needs attestation.
    pub static_targets: StaticTargets,
}

impl SignerConfig {
    #[must_use]
    pub fn new(
        deployment_id: impl Into<String>,
        state_dir: impl Into<PathBuf>,
        issuer_keys: TrustedKeyRing,
        node_keys: NodeKeyRing,
    ) -> Self {
        Self {
            deployment_id: deployment_id.into(),
            state_dir: state_dir.into(),
            issuer_keys,
            node_keys,
            max_grant_minutes: DEFAULT_MAX_GRANT_MINUTES,
            max_window_minutes: DEFAULT_MAX_WINDOW_MINUTES,
            max_cert_minutes: DEFAULT_MAX_GRANT_MINUTES,
            token_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            attestation_max_age_seconds: DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
            attestation_clock_skew_seconds: DEFAULT_ATTESTATION_SKEW_SECONDS,
            strict_perms: true,
            static_targets: StaticTargets::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignRequest {
    pub pod: String,
    pub session: String,
    pub user: String,
    pub thread: String,
    pub principal: String,
    pub public_key: String,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub minutes: Option<u32>,
    #[serde(default)]
    pub token: Option<String>,
    /// Request ID from the worker RPC for a request-bound approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub attestations: Vec<String>,
    /// Parent pod UID when signing on behalf of an authorised child or target thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_from_pod: Option<String>,
    /// Parent session ID paired with `delegated_from_pod`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_from_session: Option<String>,
    /// Verified thread ID of the caller inheriting a scoped grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_thread_id: Option<String>,
    /// Verified ancestor thread IDs of the caller inheriting a `thread_and_children` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_ancestor_thread_ids: Option<Vec<String>>,
    /// Signed approval tokens from the parent grant for cross-node delegated signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_approval_tokens: Option<Vec<String>>,
    /// Parent grant start timestamp (RFC 3339 UTC) for cross-node delegated signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_first_grant_at: Option<String>,
    /// Parent grant expiry timestamp (RFC 3339 UTC) for cross-node delegated signing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_expires_at: Option<String>,
    /// Expected initial approval `jti` of the active grant being re-signed (B2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_jti: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResponse {
    pub certificate: String,
    pub serial: u64,
    pub key_id: String,
    pub principal: String,
    /// All certificate principals: `principal` first, then static target extras.
    #[serde(default)]
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    /// Overall approved grant window expiry (RFC/Unix seconds), which may exceed
    /// `valid_before` when the per-certificate TTL cap (60m) is shorter than the
    /// extended grant window (up to 240m).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_expires_at: Option<u64>,
    pub approved_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeGrantRequest {
    pub pod: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// When set, only revoke the grant record whose initial approval `jti` matches (B1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_jti: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeGrantResponse {
    pub removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignPeerResponseRequest {
    pub nonce: String,
    pub peer_op: String,
    pub node: String,
    pub payload: serde_json::Value,
}

type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

#[derive(Clone, Copy)]
enum ApprovalSource {
    New,
    LocalHistory,
    Delegated,
}

pub struct SignerService {
    cfg: SignerConfig,
    ca: CaSigner,
    state: StateStore,
    metrics: Arc<SignerMetrics>,
    clock: ClockFn,
}

impl fmt::Debug for SignerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerService")
            .field("ca", &self.ca)
            .finish()
    }
}

impl SignerService {
    pub fn new(cfg: SignerConfig, ca: CaSigner) -> Result<Self, E> {
        Self::with_clock(cfg, ca, Arc::new(OffsetDateTime::now_utc))
    }

    pub fn with_clock(cfg: SignerConfig, ca: CaSigner, clock: ClockFn) -> Result<Self, E> {
        let ok = !cfg.deployment_id.is_empty() && cfg.deployment_id.trim() == cfg.deployment_id;
        ensure(ok, E::Config("empty deployment_id".into()))?;
        cfg.static_targets.validate()?;
        let state = StateStore::open(&cfg.state_dir, cfg.strict_perms)?;
        Ok(Self {
            cfg,
            ca,
            state,
            metrics: Arc::new(SignerMetrics::new()),
            clock,
        })
    }

    pub fn ca_fingerprint(&self) -> &str {
        self.ca.fingerprint()
    }

    pub fn metrics(&self) -> &Arc<SignerMetrics> {
        &self.metrics
    }

    pub fn render_metrics(&self) -> String {
        self.metrics.render_prometheus()
    }

    /// Signs a domain-separated (`keywarden-peer-relay-resp-v1`) response envelope using the CA
    /// key so remote `keywarden-node` daemons can authenticate peer-relay responses against
    /// `agent_ca.pub` without any new host secret.
    pub fn sign_peer_response(
        &self,
        req: &SignPeerResponseRequest,
    ) -> Result<SignedPeerResponse, E> {
        const ALLOWED_PEER_OPS: &[&str] = &[
            "submit_attestation",
            "list_revocations",
            "list_grant_expiries",
        ];
        let t0 = Instant::now();
        let res = if ALLOWED_PEER_OPS.contains(&req.peer_op.as_str()) {
            sign_peer_response_with_ca(&self.ca, &req.nonce, &req.peer_op, &req.node, &req.payload)
        } else {
            Err(E::InvalidRequest(format!(
                "unsupported peer relay op '{}'",
                crate::attestation::log_safe(&req.peer_op)
            )))
        };
        let secs = t0.elapsed().as_secs_f64();
        if let Err(e) = &res {
            self.metrics.record_refused(e.code());
        }
        self.metrics
            .observe_request("sign_peer_response", res.is_ok(), secs);
        res
    }

    /// Marks matching grant record(s) as revoked in signer state while retaining them
    /// through the normal fallback retention window so neither direct re-sign nor
    /// cross-node delegated fallback can resurrect a revoked grant, while still allowing
    /// a fresh owner approval (new `jti`) to cleanly replace it (F-06, B1, B3).
    pub fn revoke_grant(&self, req: &RevokeGrantRequest) -> Result<RevokeGrantResponse, E> {
        ensure(!req.pod.is_empty(), E::InvalidRequest("empty pod".into()))?;
        let now = (self.clock)().to_offset(UtcOffset::UTC);
        let removed = self.state.transact(|state| {
            let mut revoked_sessions: BTreeSet<(String, String)> = BTreeSet::new();
            let mut removed = 0usize;
            if let Some(ref session) = req.session {
                let key = grant_map_key(&req.pod, session);
                if let Some(g) = state.grants.get_mut(&key) {
                    if !g.revoked && self.grant_matches_jti(g, req.expected_jti.as_deref(), now) {
                        g.revoked = true;
                        revoked_sessions.insert((g.pod.clone(), g.session.clone()));
                        removed = 1;
                    }
                }
                if removed > 0 || req.expected_jti.is_none() {
                    state
                        .signed_by_jti
                        .retain(|_, c| !(c.pod == req.pod && c.session == *session));
                }
            } else {
                for g in state.grants.values_mut() {
                    if g.pod == req.pod
                        && !g.revoked
                        && self.grant_matches_jti(g, req.expected_jti.as_deref(), now)
                    {
                        g.revoked = true;
                        revoked_sessions.insert((g.pod.clone(), g.session.clone()));
                        removed += 1;
                    }
                }
                if req.expected_jti.is_none() {
                    state.signed_by_jti.retain(|_, c| c.pod != req.pod);
                } else if !revoked_sessions.is_empty() {
                    state.signed_by_jti.retain(|_, c| {
                        !revoked_sessions.contains(&(c.pod.clone(), c.session.clone()))
                    });
                }
            }
            if let Some(ref jti) = req.expected_jti {
                state.signed_by_jti.remove(jti);
            }
            Ok(removed)
        })?;
        Ok(RevokeGrantResponse { removed })
    }

    fn grant_matches_jti(
        &self,
        g: &GrantRecord,
        expected_jti: Option<&str>,
        now: OffsetDateTime,
    ) -> bool {
        let Some(expected) = expected_jti else {
            return true;
        };
        if !g.origin_jti.is_empty() {
            return g.origin_jti == expected;
        }
        g.tokens.first().is_some_and(|tok| {
            self.verify_approval(
                tok,
                Some(&g.key_fingerprint),
                now,
                ApprovalSource::LocalHistory,
            )
            .is_ok_and(|v| v.claims.jti == expected)
        })
    }

    pub fn sign(&self, req: &SignRequest) -> Result<SignResponse, E> {
        let t0 = Instant::now();
        let res = self.sign_inner(req);
        let secs = t0.elapsed().as_secs_f64();
        if let Err(e) = &res {
            self.metrics.record_refused(e.code());
        } else {
            self.metrics.record_cert_signed();
        }
        self.metrics.observe_request("sign", res.is_ok(), secs);
        res
    }

    fn sign_inner(&self, req: &SignRequest) -> Result<SignResponse, E> {
        let now = (self.clock)().to_offset(UtcOffset::UTC);
        validate_principal(&req.principal)?;
        let expected = derive_principal(&req.pod);
        ensure(
            req.principal == expected && req.user == expected,
            E::InvalidRequest("principal and user must match the pod UID".into()),
        )?;
        let req_nodes = unique_nodes(&req.nodes)?;
        validate_request_key_id_fields(&req.user, &req.thread, &req.pod, &req.session, &req.nodes)?;
        let (user_key, key_fp) = parse_ed25519_public_key(&req.public_key)?;
        self.cfg.static_targets.check_grant(&req_nodes, None)?;
        self.check_attestations(&req_nodes, &req.attestations, now)?;
        let has_delegation = req.delegated_from_pod.is_some()
            || req.delegated_from_session.is_some()
            || req.delegated_thread_id.is_some()
            || req.delegated_ancestor_thread_ids.is_some()
            || req.delegated_approval_tokens.is_some()
            || req.parent_first_grant_at.is_some()
            || req.parent_expires_at.is_some();
        if req.token.is_some() && has_delegation {
            return Err(E::InvalidRequest(
                "delegation fields cannot be combined with an approval token".into(),
            ));
        }
        if req.request_id.is_some() && req.token.is_none() {
            return Err(E::InvalidRequest(
                "request ID requires an approval token".into(),
            ));
        }
        match (
            req.token.as_deref(),
            req.delegated_from_pod.as_deref(),
            req.delegated_from_session.as_deref(),
        ) {
            (Some(tok), None, None) => {
                self.sign_with_token(req, &req_nodes, &user_key, &key_fp, tok, now)
            }
            (None, Some(parent_pod), Some(parent_session)) => self.resign_delegated(
                req,
                parent_pod,
                parent_session,
                &req_nodes,
                &user_key,
                &key_fp,
                now,
            ),
            (None, None, None) if !has_delegation => {
                self.resign(req, &req_nodes, &user_key, &key_fp, now)
            }
            _ => Err(E::InvalidRequest(
                "delegated_from_pod and delegated_from_session must be set together".into(),
            )),
        }
    }

    fn check_attestations(
        &self,
        req_nodes: &BTreeSet<String>,
        atts: &[String],
        now: OffsetDateTime,
    ) -> Result<(), E> {
        let (mut ok, mut errs) = (BTreeSet::new(), BTreeMap::new());
        let (c, fp) = (&self.cfg, self.ca.fingerprint());
        for raw in atts {
            let r = verify_attestation(
                raw,
                &c.node_keys,
                fp,
                now,
                c.attestation_max_age_seconds,
                c.attestation_clock_skew_seconds,
            );
            match r {
                Ok(v) => _ = ok.insert(v.payload.node),
                Err(E::Attestation { node, reason }) => _ = errs.entry(node).or_insert(reason),
                Err(_) => {}
            }
        }
        for n in req_nodes {
            // Only an explicitly declared static target skips attestation.
            if !ok.contains(n) && !self.cfg.static_targets.contains(n) {
                let reason = errs
                    .remove(n)
                    .unwrap_or_else(|| "missing attestation".into());
                return Err(E::Attestation {
                    node: n.clone(),
                    reason,
                });
            }
        }
        Ok(())
    }

    fn verify_approval(
        &self,
        raw: &str,
        key_fp: Option<&str>,
        now: OffsetDateTime,
        source: ApprovalSource,
    ) -> Result<keywarden_token::VerifiedToken, E> {
        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        // A lower cap applies to new approvals. Historical approvals already passed their cap.
        opts.max_grant_minutes = if matches!(source, ApprovalSource::LocalHistory) {
            u32::MAX
        } else {
            self.cfg.max_grant_minutes
        };
        opts.expected_key_fingerprint = key_fp.map(str::to_owned);
        opts.ignore_expiry = !matches!(source, ApprovalSource::New);
        let res = verify_token(raw, &self.cfg.issuer_keys, &opts);
        if matches!(source, ApprovalSource::New) {
            let (iss, valid) = match &res {
                Ok(v) => (v.claims.iss.as_str(), true),
                Err(TokenError::IssuerMismatch { actual, .. }) => (actual.as_str(), false),
                Err(_) => ("unknown", false),
            };
            self.metrics.record_token(iss, valid);
        }
        res.map_err(E::InvalidToken)
    }

    fn sign_with_token(
        &self,
        req: &SignRequest,
        req_nodes: &BTreeSet<String>,
        user_key: &ssh_key::PublicKey,
        key_fp: &str,
        raw_token: &str,
        now: OffsetDateTime,
    ) -> Result<SignResponse, E> {
        let claims = self
            .verify_approval(raw_token, Some(key_fp), now, ApprovalSource::New)?
            .claims;
        let cm = |m: &str| E::ClaimMismatch(m.into());
        let nm = |m: &str| E::NodeSetMismatch(m.into());
        ensure(
            claims.pod == req.pod && claims.session == req.session,
            cm("pod/session"),
        )?;
        ensure(
            claims.kind.is_ssh(),
            E::InvalidTokenKind(claims.kind.as_str()),
        )?;
        ensure(claims.request_id == req.request_id, cm("request_id"))?;
        if claims.request_id.is_some() {
            ensure(
                claims.thread_id.as_deref() == Some(req.thread.as_str())
                    && req.minutes == Some(claims.minutes),
                cm("T3 thread/duration"),
            )?;
        }
        let exp_min = if claims.kind == TokenKind::SshAmend {
            0
        } else {
            claims.minutes
        };
        ensure(!req.minutes.is_some_and(|m| m != exp_min), cm("minutes"))?;
        let tok_nodes = unique_nodes(claims.nodes.as_deref().unwrap_or_default())?;
        let key = grant_map_key(&req.pod, &req.session);
        let now_str = format_utc_rfc3339(now)?;
        let max_win = Duration::minutes(i64::from(self.cfg.max_window_minutes));

        self.state.transact(|state| {
            if state.spent_jti.contains_key(&claims.jti) {
                let now_epoch = u64::try_from(now.unix_timestamp()).unwrap_or(u64::MAX);
                let grant_active = state.grants.get(&key).is_some_and(|g| {
                    !g.revoked
                        && parse_utc_rfc3339(&g.window_end, "window_end").is_ok_and(|end| now < end)
                });
                if grant_active {
                    if let Some(cached) = state.signed_by_jti.get(&claims.jti) {
                        let same_binding = cached.pod == req.pod
                            && cached.session == req.session
                            && cached.user == req.user
                            && cached.thread == req.thread
                            && cached.principal == req.principal
                            && cached.key_fingerprint == key_fp
                            && cached.nodes == *req_nodes
                            && cached.minutes == req.minutes
                            && cached.request_id == req.request_id;
                        if same_binding && cached.response.valid_before > now_epoch {
                            return Ok(cached.response.clone());
                        }
                    }
                }
                return Err(E::DuplicateJti);
            }
            let (valid_before, approved) = match claims.kind {
                TokenKind::Ssh => {
                    ensure(*req_nodes == tok_nodes, nm("nodes != ssh"))?;
                    // A freshly signed owner approval (new verified jti) cleanly replaces any
                    // prior grant for this (pod, session), including one that was revoked
                    // before its old window elapsed (F-06).
                    let end = now + Duration::minutes(i64::from(claims.minutes));
                    ensure(end <= now + max_win, E::WindowCapExceeded)?;
                    (end, tok_nodes.clone())
                }
                TokenKind::SshExtend | TokenKind::SshAmend => {
                    let g = state.grants.get(&key).ok_or(E::GrantNotFound)?;
                    ensure(!g.revoked, E::GrantNotFound)?;
                    let cur = parse_utc_rfc3339(&g.window_end, "window_end")?;
                    ensure(now < cur, E::GrantExpired)?;
                    ensure(g.key_fingerprint == key_fp, E::KeyFingerprintMismatch)?;
                    // An older writer can erase the version field during a shared-state rewrite.
                    // Check the signed original before inferring the version or extending v2.
                    let original = if g.approval_version.is_none()
                        || claims.version == keywarden_token::T3_SSH_VERSION
                    {
                        let token = g.tokens.first().ok_or(E::GrantNotFound)?;
                        let first = self
                            .verify_approval(
                                token,
                                Some(key_fp),
                                now,
                                ApprovalSource::LocalHistory,
                            )?
                            .claims;
                        ensure(
                            first.kind == TokenKind::Ssh
                                && first.pod == req.pod
                                && first.session == req.session,
                            cm("stored original approval"),
                        )?;
                        Some(first)
                    } else {
                        None
                    };
                    ensure(
                        g.approval_version
                            .is_none_or(|version| version == claims.version)
                            && original
                                .as_ref()
                                .is_none_or(|first| first.version == claims.version),
                        cm("grant approval version"),
                    )?;
                    if claims.version == keywarden_token::T3_SSH_VERSION {
                        let first = original.as_ref().ok_or(E::GrantNotFound)?;
                        for token in g.tokens.iter().skip(1) {
                            let stored = self
                                .verify_approval(
                                    token,
                                    Some(key_fp),
                                    now,
                                    ApprovalSource::LocalHistory,
                                )?
                                .claims;
                            ensure(
                                stored.version == first.version,
                                cm("grant approval version"),
                            )?;
                        }
                        ensure(
                            first.thread_id == claims.thread_id
                                && first.grant_scope.unwrap_or_default()
                                    == claims.grant_scope.unwrap_or_default()
                                && first.nodes.as_ref().is_some_and(|nodes| {
                                    nodes.len() == tok_nodes.len()
                                        && nodes.iter().all(|n| tok_nodes.contains(n))
                                }),
                            cm("stored T3 owner or scope"),
                        )?;
                    }
                    if claims.kind == TokenKind::SshExtend {
                        let ok = *req_nodes == tok_nodes && tok_nodes == g.approved_nodes;
                        ensure(ok, nm("extend"))?;
                        let first = parse_utc_rfc3339(&g.first_grant_at, "first_grant_at")?;
                        let end = cur + Duration::minutes(i64::from(claims.minutes));
                        ensure(end <= first + max_win, E::WindowCapExceeded)?;
                        (end, g.approved_nodes.clone())
                    } else {
                        let dup = tok_nodes.iter().any(|n| g.approved_nodes.contains(n));
                        ensure(!dup, nm("amend exists"))?;
                        let mut union = g.approved_nodes.clone();
                        union.extend(tok_nodes.iter().cloned());
                        ensure(req_nodes.is_subset(&union), nm("outside union"))?;
                        (cur, union)
                    }
                }
                other => return Err(E::InvalidTokenKind(other.as_str())),
            };

            self.cfg.static_targets.check_token(&approved, &claims)?;
            let resp = self.issue_cert(
                req,
                user_key,
                &claims.jti,
                now,
                valid_before,
                valid_before,
                &approved,
            )?;
            let end_str = format_utc_rfc3339(valid_before)?;
            if claims.kind == TokenKind::Ssh {
                // Invalidate cached idempotent results from any prior grant for this (pod, session)
                // while keeping spent_jti intact so older tokens can never be replayed.
                state
                    .signed_by_jti
                    .retain(|_, c| !(c.pod == req.pod && c.session == req.session));
            }
            state.spent_jti.insert(claims.jti.clone(), now_str.clone());
            state.signed_by_jti.insert(
                claims.jti.clone(),
                CachedSignResult {
                    pod: req.pod.clone(),
                    session: req.session.clone(),
                    user: req.user.clone(),
                    thread: req.thread.clone(),
                    principal: req.principal.clone(),
                    key_fingerprint: key_fp.to_owned(),
                    nodes: req_nodes.clone(),
                    minutes: req.minutes,
                    request_id: req.request_id.clone(),
                    response: resp.clone(),
                },
            );
            if claims.kind == TokenKind::Ssh {
                state.grants.insert(
                    key,
                    GrantRecord {
                        pod: req.pod.clone(),
                        session: req.session.clone(),
                        key_fingerprint: key_fp.to_owned(),
                        approval_version: Some(claims.version),
                        origin_jti: claims.jti.clone(),
                        revoked: false,
                        approved_nodes: approved,
                        first_grant_at: now_str,
                        window_end: end_str,
                        tokens: vec![raw_token.to_owned()],
                        serials: vec![resp.serial],
                    },
                );
            } else {
                let g = state.grants.get_mut(&key).ok_or(E::GrantNotFound)?;
                if claims.kind == TokenKind::SshExtend {
                    g.window_end = end_str;
                } else {
                    g.approved_nodes = approved;
                }
                g.approval_version = Some(claims.version);
                g.tokens.push(raw_token.to_owned());
                g.serials.push(resp.serial);
            }
            state.prune(
                now,
                self.cfg.token_clock_skew_seconds,
                self.cfg.max_window_minutes,
                DEFAULT_PRUNE_MARGIN_SECONDS,
            );
            Ok(resp)
        })
    }

    fn resign(
        &self,
        req: &SignRequest,
        req_nodes: &BTreeSet<String>,
        user_key: &ssh_key::PublicKey,
        key_fp: &str,
        now: OffsetDateTime,
    ) -> Result<SignResponse, E> {
        let key = grant_map_key(&req.pod, &req.session);
        self.state.transact(|state| {
            let g = state.grants.get_mut(&key).ok_or(E::GrantNotFound)?;
            ensure(!g.revoked, E::GrantNotFound)?;
            let same = g.pod == req.pod && g.session == req.session && !g.tokens.is_empty();
            ensure(same, E::GrantNotFound)?;
            if let Some(ref expected) = req.expected_jti {
                if !g.origin_jti.is_empty() {
                    ensure(g.origin_jti == *expected, E::GrantNotFound)?;
                }
            }
            ensure(g.key_fingerprint == key_fp, E::KeyFingerprintMismatch)?;
            let win_end = parse_utc_rfc3339(&g.window_end, "window_end")?;
            ensure(now < win_end, E::GrantExpired)?;
            let (mut union, mut last_jti) = (BTreeSet::new(), String::new());
            let mut version = g.approval_version;
            for (index, stored) in g.tokens.iter().enumerate() {
                let c = self
                    .verify_approval(stored, Some(key_fp), now, ApprovalSource::LocalHistory)?
                    .claims;
                ensure(c.kind.is_ssh(), E::InvalidTokenKind(c.kind.as_str()))?;
                if index == 0 {
                    ensure(
                        c.kind == TokenKind::Ssh,
                        E::ClaimMismatch("stored original approval".into()),
                    )?;
                    if let Some(ref expected) = req.expected_jti {
                        ensure(c.jti == *expected, E::GrantNotFound)?;
                    }
                    version.get_or_insert(c.version);
                }
                ensure(
                    version == Some(c.version),
                    E::ClaimMismatch("grant approval version".into()),
                )?;
                ensure(
                    c.pod == g.pod && c.session == g.session,
                    E::ClaimMismatch("stored".into()),
                )?;
                ensure(
                    c.request_id.is_none() || c.thread_id.as_deref() == Some(req.thread.as_str()),
                    E::ClaimMismatch("stored T3 thread".into()),
                )?;
                if matches!(c.kind, TokenKind::Ssh | TokenKind::SshAmend) {
                    union.extend(c.nodes.unwrap_or_default());
                }
                last_jti = c.jti;
            }
            let ok = req_nodes.is_subset(&g.approved_nodes) && req_nodes.is_subset(&union);
            ensure(ok, E::NodeSetMismatch("outside approved".into()))?;
            let valid_before = match req.minutes {
                Some(0) => return Err(E::InvalidRequest("minutes >= 1".into())),
                Some(m) => now
                    .checked_add(Duration::minutes(i64::from(m)))
                    .unwrap_or(win_end)
                    .min(win_end),
                None => win_end,
            };
            let resp = self.issue_cert(
                req,
                user_key,
                &last_jti,
                now,
                valid_before,
                win_end,
                &g.approved_nodes,
            )?;
            g.approval_version = version;
            g.serials.push(resp.serial);
            state.prune(
                now,
                self.cfg.token_clock_skew_seconds,
                self.cfg.max_window_minutes,
                DEFAULT_PRUNE_MARGIN_SECONDS,
            );
            Ok(resp)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn resign_delegated(
        &self,
        req: &SignRequest,
        parent_pod: &str,
        parent_session: &str,
        req_nodes: &BTreeSet<String>,
        user_key: &ssh_key::PublicKey,
        _key_fp: &str,
        now: OffsetDateTime,
    ) -> Result<SignResponse, E> {
        let caller_thread = req
            .delegated_thread_id
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                E::InvalidRequest("delegated_thread_id is required for delegated sign".into())
            })?;
        ensure(
            is_valid_thread_id(caller_thread),
            E::InvalidRequest("delegated_thread_id is invalid".into()),
        )?;
        let ancestors = req.delegated_ancestor_thread_ids.as_deref().unwrap_or(&[]);
        for ancestor in ancestors {
            ensure(
                is_valid_thread_id(ancestor),
                E::InvalidRequest(
                    "delegated_ancestor_thread_ids contains an invalid thread ID".into(),
                ),
            )?;
        }
        let key = grant_map_key(parent_pod, parent_session);
        self.state.transact(|state| {
            if let Some(g) = state.grants.get_mut(&key) {
                ensure(!g.revoked, E::GrantNotFound)?;
                let same =
                    g.pod == parent_pod && g.session == parent_session && !g.tokens.is_empty();
                ensure(same, E::GrantNotFound)?;
                let win_end = parse_utc_rfc3339(&g.window_end, "window_end")?;
                ensure(now < win_end, E::GrantExpired)?;
                let mut union = BTreeSet::new();
                let mut last_jti = String::new();
                let mut grant_scope: Option<GrantScope> = None;
                let mut owner_thread_id: Option<String> = None;
                let mut target_threads: Option<Vec<String>> = None;
                let mut has_t3_request_id = false;
                for stored in &g.tokens {
                    let c = self
                        .verify_approval(
                            stored,
                            Some(&g.key_fingerprint),
                            now,
                            ApprovalSource::LocalHistory,
                        )?
                        .claims;
                    if c.request_id.is_some() {
                        has_t3_request_id = true;
                    }
                    ensure(c.kind.is_ssh(), E::InvalidTokenKind(c.kind.as_str()))?;
                    ensure(
                        c.pod == g.pod && c.session == g.session,
                        E::ClaimMismatch("stored".into()),
                    )?;
                    if c.kind == TokenKind::Ssh {
                        grant_scope = c.grant_scope;
                        owner_thread_id = c.thread_id;
                        target_threads = c.target_threads;
                    }
                    if matches!(c.kind, TokenKind::Ssh | TokenKind::SshAmend) {
                        union.extend(c.nodes.unwrap_or_default());
                    }
                    last_jti = c.jti;
                }
                let effective_scope = grant_scope.unwrap_or(GrantScope::Thread);
                if has_t3_request_id {
                    ensure(
                        effective_scope == GrantScope::Thread,
                        E::ClaimMismatch(
                            "T3 SSH approvals cannot be delegated to other threads".into(),
                        ),
                    )?;
                }
                verify_delegated_scope(
                    effective_scope,
                    owner_thread_id.as_deref(),
                    target_threads.as_deref(),
                    caller_thread,
                    ancestors,
                )?;
                let ok = req_nodes.is_subset(&g.approved_nodes) && req_nodes.is_subset(&union);
                ensure(ok, E::NodeSetMismatch("outside approved".into()))?;
                let valid_before = delegated_valid_before(now, win_end, req.minutes)?;
                let resp = self.issue_cert(
                    req,
                    user_key,
                    &last_jti,
                    now,
                    valid_before,
                    win_end,
                    &g.approved_nodes,
                )?;
                g.serials.push(resp.serial);
                state.prune(
                    now,
                    self.cfg.token_clock_skew_seconds,
                    self.cfg.max_window_minutes,
                    DEFAULT_PRUNE_MARGIN_SECONDS,
                );
                return Ok(resp);
            }

            // Cross-node fallback: the parent grant was issued on another node, so verify the
            // parent's signed approval token chain offline against our trusted issuer keys.
            let tokens = req
                .delegated_approval_tokens
                .as_deref()
                .filter(|t| !t.is_empty())
                .ok_or(E::GrantNotFound)?;
            let first_grant_raw = req
                .parent_first_grant_at
                .as_deref()
                .ok_or(E::GrantNotFound)?;
            let expires_raw = req.parent_expires_at.as_deref().ok_or(E::GrantNotFound)?;
            let first_grant_at = parse_utc_rfc3339(first_grant_raw, "parent_first_grant_at")?;
            let win_end = parse_utc_rfc3339(expires_raw, "parent_expires_at")?;
            ensure(now < win_end, E::GrantExpired)?;
            ensure(
                first_grant_at <= win_end,
                E::ClaimMismatch("parent_expires_at precedes parent_first_grant_at".into()),
            )?;
            let max_win = Duration::minutes(i64::from(self.cfg.max_window_minutes));
            ensure(win_end <= first_grant_at + max_win, E::WindowCapExceeded)?;

            let skew = Duration::seconds(self.cfg.token_clock_skew_seconds);
            let mut seen_jti = BTreeSet::new();
            let mut approved = BTreeSet::new();
            let mut total_minutes: u64 = 0;
            let mut last_jti = String::new();
            let mut grant_scope: Option<GrantScope> = None;
            let mut owner_thread_id: Option<String> = None;
            let mut target_threads: Option<Vec<String>> = None;
            let mut token_key_fp: Option<String> = None;
            let mut has_t3_request_id = false;

            for (idx, raw_tok) in tokens.iter().enumerate() {
                let verified =
                    self.verify_approval(raw_tok, None, now, ApprovalSource::Delegated)?;
                let c = verified.claims;
                if c.request_id.is_some() {
                    has_t3_request_id = true;
                }
                ensure(c.kind.is_ssh(), E::InvalidTokenKind(c.kind.as_str()))?;
                ensure(
                    c.pod == parent_pod && c.session == parent_session,
                    E::ClaimMismatch("delegated approval token pod/session mismatch".into()),
                )?;
                ensure(seen_jti.insert(c.jti.clone()), E::DuplicateJti)?;
                let tok_nodes = unique_nodes(c.nodes.as_deref().unwrap_or_default())?;
                if idx == 0 {
                    ensure(
                        c.kind == TokenKind::Ssh,
                        E::InvalidTokenKind(c.kind.as_str()),
                    )?;
                    ensure(
                        first_grant_at >= verified.iat - skew
                            && first_grant_at <= verified.exp + skew,
                        E::ClaimMismatch(
                            "parent_first_grant_at falls outside initial token issue window".into(),
                        ),
                    )?;
                    approved = tok_nodes;
                    total_minutes = u64::from(c.minutes);
                    grant_scope = c.grant_scope;
                    owner_thread_id = c.thread_id.clone();
                    target_threads = c.target_threads.clone();
                    token_key_fp = c.key.clone();
                } else {
                    let running_end = (first_grant_at
                        + Duration::minutes(i64::try_from(total_minutes).unwrap_or(i64::MAX)))
                    .min(first_grant_at + max_win);
                    ensure(
                        verified.exp + skew >= first_grant_at && verified.iat - skew <= running_end,
                        E::ClaimMismatch(
                            "follow-up approval token falls outside parent grant window".into(),
                        ),
                    )?;
                    if let Some(ref k) = c.key {
                        match token_key_fp.as_deref() {
                            Some(expected) if expected != k.as_str() => {
                                return Err(E::KeyFingerprintMismatch);
                            }
                            None => token_key_fp = Some(k.clone()),
                            Some(_) => {}
                        }
                    }
                    match c.kind {
                        TokenKind::SshExtend => {
                            ensure(tok_nodes == approved, E::NodeSetMismatch("extend".into()))?;
                            total_minutes = total_minutes.saturating_add(u64::from(c.minutes));
                        }
                        TokenKind::SshAmend => {
                            let dup = tok_nodes.iter().any(|n| approved.contains(n));
                            ensure(!dup, E::NodeSetMismatch("amend exists".into()))?;
                            approved.extend(tok_nodes);
                        }
                        other => return Err(E::InvalidTokenKind(other.as_str())),
                    }
                }
                self.cfg.static_targets.check_token(&approved, &c)?;
                last_jti = c.jti;
            }

            let approved_dur = Duration::minutes(i64::try_from(total_minutes).unwrap_or(i64::MAX));
            ensure(
                win_end <= first_grant_at + approved_dur,
                E::WindowCapExceeded,
            )?;
            let effective_scope = grant_scope.unwrap_or(GrantScope::Thread);
            if has_t3_request_id {
                ensure(
                    effective_scope == GrantScope::Thread,
                    E::ClaimMismatch(
                        "T3 SSH approvals cannot be delegated to other threads".into(),
                    ),
                )?;
            }
            verify_delegated_scope(
                effective_scope,
                owner_thread_id.as_deref(),
                target_threads.as_deref(),
                caller_thread,
                ancestors,
            )?;
            ensure(
                req_nodes.is_subset(&approved),
                E::NodeSetMismatch("outside approved".into()),
            )?;
            let valid_before = delegated_valid_before(now, win_end, req.minutes)?;
            let resp = self.issue_cert(
                req,
                user_key,
                &last_jti,
                now,
                valid_before,
                win_end,
                &approved,
            )?;
            state.prune(
                now,
                self.cfg.token_clock_skew_seconds,
                self.cfg.max_window_minutes,
                DEFAULT_PRUNE_MARGIN_SECONDS,
            );
            Ok(resp)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_cert(
        &self,
        req: &SignRequest,
        user_key: &ssh_key::PublicKey,
        approval: &str,
        after: OffsetDateTime,
        before: OffsetDateTime,
        window_end: OffsetDateTime,
        approved: &BTreeSet<String>,
    ) -> Result<SignResponse, E> {
        let bt = |_| E::InvalidRequest("bad time".into());
        // Cap individual SSH certificate lifetime to `max_cert_minutes` (default 60m,
        // matching `keywarden-node`'s `max_minutes`) even when the approved grant window
        // extends up to 240m (F-07 Option a).
        let before = if self.cfg.max_cert_minutes > 0 {
            before.min(after + Duration::minutes(i64::from(self.cfg.max_cert_minutes)))
        } else {
            before
        };
        // No certificate for a static target outlives `max_minutes` from now.
        let before = match self.cfg.static_targets.life_cap(approved) {
            Some(cap) => before.min(after + Duration::minutes(i64::from(cap))),
            None => before,
        };
        let a = u64::try_from(after.unix_timestamp()).map_err(bt)?;
        let b = u64::try_from(before.unix_timestamp()).map_err(bt)?;
        let win_b = u64::try_from(window_end.unix_timestamp()).map_err(bt)?;
        let kid = CertKeyId {
            user: &req.user,
            thread: &req.thread,
            pod: &req.pod,
            session: &req.session,
            approval,
            expiry_epoch: b,
            nodes: &req.nodes,
        };
        let req_set: BTreeSet<String> = req.nodes.iter().cloned().collect();
        let extra = self.cfg.static_targets.extra_principals(&req_set);
        let s = self
            .ca
            .sign_user_cert(user_key, &req.principal, &extra, &kid, a, b)?;
        Ok(SignResponse {
            certificate: s.certificate,
            serial: s.serial,
            key_id: s.key_id,
            principal: s.principal,
            principals: s.principals,
            valid_after: s.valid_after,
            valid_before: s.valid_before,
            grant_expires_at: Some(win_b),
            approved_nodes: approved.iter().cloned().collect(),
        })
    }
}

fn delegated_valid_before(
    now: OffsetDateTime,
    win_end: OffsetDateTime,
    minutes: Option<u32>,
) -> Result<OffsetDateTime, E> {
    match minutes {
        Some(0) => Err(E::InvalidRequest("minutes >= 1".into())),
        Some(m) => Ok(now
            .checked_add(Duration::minutes(i64::from(m)))
            .unwrap_or(win_end)
            .min(win_end)),
        None => Ok(win_end),
    }
}

fn verify_delegated_scope(
    scope: GrantScope,
    owner_thread_id: Option<&str>,
    target_threads: Option<&[String]>,
    caller_thread: &str,
    ancestors: &[String],
) -> Result<(), E> {
    let owner = owner_thread_id
        .ok_or_else(|| E::ClaimMismatch("parent grant is not thread-scoped".into()))?;
    match scope {
        GrantScope::Thread => {
            // Replacement pods resumed on the same verified thread (after pod eviction or
            // restart) receive a new pod UID and ephemeral SSH keypair; bind strictly to
            // the verified owning thread ID.
            ensure(
                caller_thread == owner,
                E::ClaimMismatch("thread scope does not allow other threads".into()),
            )?;
        }
        GrantScope::ThreadAndChildren => {
            let allowed =
                caller_thread == owner || ancestors.iter().any(|ancestor| ancestor == owner);
            ensure(
                allowed,
                E::ClaimMismatch("caller thread lineage does not descend from owner thread".into()),
            )?;
        }
        GrantScope::ThreadToThread => {
            let allowed =
                target_threads.is_some_and(|targets| targets.iter().any(|t| t == caller_thread));
            ensure(
                allowed,
                E::ClaimMismatch("caller thread is not in target_threads".into()),
            )?;
        }
    }
    Ok(())
}

fn unique_nodes(nodes: &[String]) -> Result<BTreeSet<String>, E> {
    ensure(!nodes.is_empty(), E::InvalidRequest("empty nodes".into()))?;
    let mut set = BTreeSet::new();
    for n in nodes {
        let ok = !n.is_empty() && n.trim() == n && set.insert(n.clone());
        ensure(ok, E::InvalidRequest("nodes must be unique".into()))?;
    }
    Ok(set)
}

#[cfg(test)]
mod peer_response_tests {
    use super::*;
    use ssh_key::{Algorithm, PrivateKey};

    #[test]
    fn sign_peer_response_rejects_disallowed_peer_op() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let ca_key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).expect("ca");
        let ca = CaSigner::from_private_key(ca_key).expect("ca signer");
        let mut cfg = SignerConfig::new(
            "test-deployment",
            dir.path(),
            TrustedKeyRing::default(),
            NodeKeyRing::new(),
        );
        cfg.strict_perms = false;
        let svc = SignerService::new(cfg, ca).expect("svc");

        let bad = SignPeerResponseRequest {
            nonce: "0123456789abcdef0123456789abcdef".into(),
            peer_op: "sign_ssh_cert".into(),
            node: "node-a".into(),
            payload: serde_json::json!({"ok": true}),
        };
        let err = svc
            .sign_peer_response(&bad)
            .expect_err("disallowed peer_op must be rejected");
        assert!(
            matches!(err, E::InvalidRequest(_)),
            "expected InvalidRequest, got: {err:?}"
        );

        for allowed in [
            "submit_attestation",
            "list_revocations",
            "list_grant_expiries",
        ] {
            let req = SignPeerResponseRequest {
                nonce: "0123456789abcdef0123456789abcdef".into(),
                peer_op: allowed.into(),
                node: "node-a".into(),
                payload: serde_json::json!({"ok": true}),
            };
            assert!(
                svc.sign_peer_response(&req).is_ok(),
                "{allowed} should be accepted"
            );
        }
    }
}
