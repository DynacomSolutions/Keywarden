//! Core signing policy service enforcing Section 7 of `docs/approval-token.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use keywarden_token::{
    format_utc_rfc3339, parse_utc_rfc3339, verify_token, TokenError, TokenKind, TrustedKeyRing,
    VerifyOptions, DEFAULT_CLOCK_SKEW_SECONDS, DEFAULT_MAX_GRANT_MINUTES,
    DEFAULT_MAX_WINDOW_MINUTES,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, UtcOffset};

use crate::attestation::{
    verify_attestation, NodeKeyRing, DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
    DEFAULT_ATTESTATION_SKEW_SECONDS,
};
use crate::cert::{parse_ed25519_public_key, validate_principal, CaSigner, CertKeyId};
use crate::error::SignerError;
use crate::metrics::SignerMetrics;
use crate::state::{grant_map_key, GrantRecord, StateStore};

#[derive(Debug, Clone)]
pub struct SignerConfig {
    pub deployment_id: String,
    pub state_dir: PathBuf,
    pub issuer_keys: TrustedKeyRing,
    pub node_keys: NodeKeyRing,
    pub max_grant_minutes: u32,
    pub max_window_minutes: u32,
    pub token_clock_skew_seconds: i64,
    pub attestation_max_age_seconds: i64,
    pub attestation_clock_skew_seconds: i64,
    pub strict_perms: bool,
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
            token_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            attestation_max_age_seconds: DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
            attestation_clock_skew_seconds: DEFAULT_ATTESTATION_SKEW_SECONDS,
            strict_perms: true,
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
    #[serde(default)]
    pub attestations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResponse {
    pub certificate: String,
    pub serial: u64,
    pub key_id: String,
    pub principal: String,
    pub valid_after: u64,
    pub valid_before: u64,
    pub approved_nodes: Vec<String>,
}

type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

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
    pub fn new(cfg: SignerConfig, ca: CaSigner) -> Result<Self, SignerError> {
        Self::with_clock(cfg, ca, Arc::new(OffsetDateTime::now_utc))
    }

    pub fn with_clock(
        cfg: SignerConfig,
        ca: CaSigner,
        clock: ClockFn,
    ) -> Result<Self, SignerError> {
        if cfg.deployment_id.is_empty() || cfg.deployment_id.trim() != cfg.deployment_id {
            return Err(SignerError::Config("empty deployment_id".into()));
        }
        let state = StateStore::open(&cfg.state_dir, cfg.strict_perms)?;
        Ok(Self {
            cfg,
            ca,
            state,
            metrics: Arc::new(SignerMetrics::new()),
            clock,
        })
    }

    #[must_use]
    pub fn ca_fingerprint(&self) -> &str {
        self.ca.fingerprint()
    }

    #[must_use]
    pub fn metrics(&self) -> &Arc<SignerMetrics> {
        &self.metrics
    }

    #[must_use]
    pub fn render_metrics(&self) -> String {
        self.metrics.render_prometheus()
    }

    pub fn sign(&self, req: &SignRequest) -> Result<SignResponse, SignerError> {
        let t0 = Instant::now();
        let res = self.sign_inner(req);
        let secs = t0.elapsed().as_secs_f64();
        match &res {
            Ok(_) => {
                self.metrics.record_cert_signed();
                self.metrics.observe_request("sign", true, secs);
            }
            Err(e) => {
                self.metrics.record_refused(e.code());
                self.metrics.observe_request("sign", false, secs);
            }
        }
        res
    }

    fn sign_inner(&self, req: &SignRequest) -> Result<SignResponse, SignerError> {
        let now = (self.clock)().to_offset(UtcOffset::UTC);
        validate_principal(&req.principal)?;
        let req_nodes = unique_nodes(&req.nodes)?;
        let (user_key, key_fp) = parse_ed25519_public_key(&req.public_key)?;
        self.check_attestations(&req_nodes, &req.attestations, now)?;
        match req.token.as_deref() {
            Some(tok) => self.sign_with_token(req, &req_nodes, &user_key, &key_fp, tok, now),
            None => self.resign(req, &req_nodes, &user_key, &key_fp, now),
        }
    }

    fn check_attestations(
        &self,
        req_nodes: &BTreeSet<String>,
        atts: &[String],
        now: OffsetDateTime,
    ) -> Result<(), SignerError> {
        let (mut ok, mut errs) = (BTreeSet::new(), BTreeMap::new());
        for raw in atts {
            match verify_attestation(
                raw,
                &self.cfg.node_keys,
                self.ca.fingerprint(),
                now,
                self.cfg.attestation_max_age_seconds,
                self.cfg.attestation_clock_skew_seconds,
            ) {
                Ok(v) => {
                    ok.insert(v.payload.node);
                }
                Err(SignerError::Attestation { node, reason }) => {
                    errs.entry(node).or_insert(reason);
                }
                Err(_) => {}
            }
        }
        for n in req_nodes {
            if !ok.contains(n) {
                let reason = errs
                    .remove(n)
                    .unwrap_or_else(|| "missing attestation".into());
                return Err(SignerError::Attestation {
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
        key_fp: &str,
        now: OffsetDateTime,
        ignore_expiry: bool,
    ) -> Result<keywarden_token::VerifiedToken, SignerError> {
        let mut opts = VerifyOptions::new(&self.cfg.deployment_id, now);
        opts.clock_skew_seconds = self.cfg.token_clock_skew_seconds;
        opts.max_grant_minutes = self.cfg.max_grant_minutes;
        opts.expected_key_fingerprint = Some(key_fp.to_owned());
        opts.ignore_expiry = ignore_expiry;
        match verify_token(raw, &self.cfg.issuer_keys, &opts) {
            Ok(v) => {
                if !ignore_expiry {
                    self.metrics.record_token(&v.claims.iss, true);
                }
                Ok(v)
            }
            Err(e) => {
                if !ignore_expiry {
                    let iss = match &e {
                        TokenError::IssuerMismatch { actual, .. } => actual.as_str(),
                        _ => "unknown",
                    };
                    self.metrics.record_token(iss, false);
                }
                Err(SignerError::InvalidToken(e))
            }
        }
    }

    fn sign_with_token(
        &self,
        req: &SignRequest,
        req_nodes: &BTreeSet<String>,
        user_key: &ssh_key::PublicKey,
        key_fp: &str,
        raw_token: &str,
        now: OffsetDateTime,
    ) -> Result<SignResponse, SignerError> {
        let claims = self.verify_approval(raw_token, key_fp, now, false)?.claims;
        if claims.pod != req.pod || claims.session != req.session {
            return Err(SignerError::ClaimMismatch("pod or session mismatch".into()));
        }
        if !claims.kind.is_ssh() {
            return Err(SignerError::InvalidTokenKind(claims.kind.as_str()));
        }
        let tok_nodes = unique_nodes(claims.nodes.as_deref().unwrap_or_default())?;
        let key = grant_map_key(&req.pod, &req.session);
        let now_str = format_utc_rfc3339(now)?;
        let max_win = Duration::minutes(i64::from(self.cfg.max_window_minutes));

        self.state.transact(|state| {
            if state.spent_jti.contains_key(&claims.jti) {
                return Err(SignerError::DuplicateJti);
            }
            let (valid_before, approved) = match claims.kind {
                TokenKind::Ssh => {
                    if req.minutes.is_some_and(|m| m != claims.minutes) {
                        return Err(SignerError::ClaimMismatch("minutes".into()));
                    }
                    if *req_nodes != tok_nodes {
                        return Err(SignerError::NodeSetMismatch("nodes != ssh".into()));
                    }
                    if let Some(g) = state.grants.get(&key) {
                        if now < parse_utc_rfc3339(&g.window_end, "window_end")? {
                            return Err(SignerError::GrantAlreadyExists);
                        }
                    }
                    let end = now + Duration::minutes(i64::from(claims.minutes));
                    if end > now + max_win {
                        return Err(SignerError::WindowCapExceeded);
                    }
                    (end, tok_nodes.clone())
                }
                TokenKind::SshExtend | TokenKind::SshAmend => {
                    let g = state.grants.get(&key).ok_or(SignerError::GrantNotFound)?;
                    let cur = parse_utc_rfc3339(&g.window_end, "window_end")?;
                    if now >= cur {
                        return Err(SignerError::GrantExpired);
                    }
                    if g.key_fingerprint != key_fp {
                        return Err(SignerError::KeyFingerprintMismatch);
                    }
                    if claims.kind == TokenKind::SshExtend {
                        if req.minutes.is_some_and(|m| m != claims.minutes) {
                            return Err(SignerError::ClaimMismatch("minutes".into()));
                        }
                        if *req_nodes != tok_nodes || tok_nodes != g.approved_nodes {
                            return Err(SignerError::NodeSetMismatch("extend nodes".into()));
                        }
                        let first = parse_utc_rfc3339(&g.first_grant_at, "first_grant_at")?;
                        let end = cur + Duration::minutes(i64::from(claims.minutes));
                        if end > first + max_win {
                            return Err(SignerError::WindowCapExceeded);
                        }
                        (end, g.approved_nodes.clone())
                    } else {
                        if tok_nodes.iter().any(|n| g.approved_nodes.contains(n)) {
                            return Err(SignerError::NodeSetMismatch("amend exists".into()));
                        }
                        let mut union = g.approved_nodes.clone();
                        union.extend(tok_nodes.iter().cloned());
                        if !req_nodes.is_subset(&union) {
                            return Err(SignerError::NodeSetMismatch("outside union".into()));
                        }
                        (cur, union)
                    }
                }
                other => return Err(SignerError::InvalidTokenKind(other.as_str())),
            };

            let resp = self.issue_cert(req, user_key, &claims.jti, now, valid_before, &approved)?;
            let end_str = format_utc_rfc3339(valid_before)?;
            state.spent_jti.insert(claims.jti.clone(), now_str.clone());
            if claims.kind == TokenKind::Ssh {
                state.grants.insert(
                    key,
                    GrantRecord {
                        pod: req.pod.clone(),
                        session: req.session.clone(),
                        key_fingerprint: key_fp.to_owned(),
                        approved_nodes: approved,
                        first_grant_at: now_str,
                        window_end: end_str,
                        tokens: vec![raw_token.to_owned()],
                        serials: vec![resp.serial],
                    },
                );
            } else {
                let g = state
                    .grants
                    .get_mut(&key)
                    .ok_or(SignerError::GrantNotFound)?;
                if claims.kind == TokenKind::SshExtend {
                    g.window_end = end_str;
                } else {
                    g.approved_nodes = approved;
                }
                g.tokens.push(raw_token.to_owned());
                g.serials.push(resp.serial);
            }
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
    ) -> Result<SignResponse, SignerError> {
        let key = grant_map_key(&req.pod, &req.session);
        self.state.transact(|state| {
            let g = state
                .grants
                .get_mut(&key)
                .ok_or(SignerError::GrantNotFound)?;
            if g.pod != req.pod || g.session != req.session || g.tokens.is_empty() {
                return Err(SignerError::GrantNotFound);
            }
            if g.key_fingerprint != key_fp {
                return Err(SignerError::KeyFingerprintMismatch);
            }
            let win_end = parse_utc_rfc3339(&g.window_end, "window_end")?;
            if now >= win_end {
                return Err(SignerError::GrantExpired);
            }
            let (mut union, mut last_jti) = (BTreeSet::new(), String::new());
            for stored in &g.tokens {
                let v = self.verify_approval(stored, key_fp, now, true)?;
                if v.claims.pod != g.pod || v.claims.session != g.session {
                    return Err(SignerError::ClaimMismatch("stored mismatch".into()));
                }
                if matches!(v.claims.kind, TokenKind::Ssh | TokenKind::SshAmend) {
                    union.extend(v.claims.nodes.unwrap_or_default());
                }
                last_jti = v.claims.jti;
            }
            if !req_nodes.is_subset(&g.approved_nodes) || !req_nodes.is_subset(&union) {
                return Err(SignerError::NodeSetMismatch("outside approved".into()));
            }
            let valid_before = match req.minutes {
                Some(0) => return Err(SignerError::InvalidRequest("minutes >= 1".into())),
                Some(m) => (now + Duration::minutes(i64::from(m))).min(win_end),
                None => win_end,
            };
            let resp = self.issue_cert(
                req,
                user_key,
                &last_jti,
                now,
                valid_before,
                &g.approved_nodes,
            )?;
            g.serials.push(resp.serial);
            Ok(resp)
        })
    }

    fn issue_cert(
        &self,
        req: &SignRequest,
        user_key: &ssh_key::PublicKey,
        approval: &str,
        after: OffsetDateTime,
        before: OffsetDateTime,
        approved: &BTreeSet<String>,
    ) -> Result<SignResponse, SignerError> {
        let a = u64::try_from(after.unix_timestamp())
            .map_err(|_| SignerError::InvalidRequest("bad time".into()))?;
        let b = u64::try_from(before.unix_timestamp())
            .map_err(|_| SignerError::InvalidRequest("bad time".into()))?;
        let s = self.ca.sign_user_cert(
            user_key,
            &req.principal,
            &CertKeyId {
                user: &req.user,
                thread: &req.thread,
                pod: &req.pod,
                session: &req.session,
                approval,
                expiry_epoch: b,
                nodes: &req.nodes,
            },
            a,
            b,
        )?;
        Ok(SignResponse {
            certificate: s.certificate,
            serial: s.serial,
            key_id: s.key_id,
            principal: s.principal,
            valid_after: s.valid_after,
            valid_before: s.valid_before,
            approved_nodes: approved.iter().cloned().collect(),
        })
    }
}

fn unique_nodes(nodes: &[String]) -> Result<BTreeSet<String>, SignerError> {
    if nodes.is_empty() {
        return Err(SignerError::InvalidRequest("empty nodes".into()));
    }
    let mut set = BTreeSet::new();
    for n in nodes {
        if n.is_empty() || n.trim() != n || !set.insert(n.clone()) {
            return Err(SignerError::InvalidRequest("nodes must be unique".into()));
        }
    }
    Ok(set)
}
