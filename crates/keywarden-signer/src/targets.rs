//! Static targets: SSH targets that run no `keywarden-node` daemon.
//!
//! A normal target is a cluster node. It submits signed attestations and the signer refuses to
//! sign for it without a fresh one. A static target (for example a workstation, an appliance or a
//! virtual machine that cannot run the daemon) has no node role and so can never be attested.
//! The operator declares each such target explicitly in configuration. Only a declared name
//! bypasses the attestation gate. Every other name keeps the attestation requirement.
//!
//! The rules of a static target are policy, not trust. The signer holds its own copy and does not
//! trust the broker to apply them.

use std::collections::{BTreeMap, BTreeSet};

use keywarden_token::{TokenClaims, TokenKind};
use serde::{Deserialize, Serialize};

use crate::cert::validate_extra_principal;
use crate::error::{ensure, SignerError as E};

/// Rules of one static target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticTarget {
    /// Extra certificate principals that a grant for this target adds, in order.
    #[serde(default)]
    pub extra_principals: Vec<String>,
    /// The target must be the only target of its grant. It is never combined or amended in.
    #[serde(default)]
    pub exclusive: bool,
    /// The longest certificate or grant life in minutes. `None` means the global limit only.
    #[serde(default)]
    pub max_minutes: Option<u32>,
    /// Whether a grant for this target may be extended. The default is `true`.
    #[serde(default = "default_true")]
    pub allow_extension: bool,
    /// The approval token must name an approver. Optionally its issuer must be in `owner_issuers`.
    #[serde(default)]
    pub require_owner_approval: bool,
    /// Issuer IDs that count as owner approval. An empty list accepts any trusted issuer.
    #[serde(default)]
    pub owner_issuers: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for StaticTarget {
    fn default() -> Self {
        Self {
            extra_principals: Vec::new(),
            exclusive: false,
            max_minutes: None,
            allow_extension: true,
            require_owner_approval: false,
            owner_issuers: Vec::new(),
        }
    }
}

/// The set of declared static targets, keyed by target name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StaticTargets(BTreeMap<String, StaticTarget>);

impl StaticTargets {
    /// Builds and validates a set of static targets.
    pub fn new(map: BTreeMap<String, StaticTarget>) -> Result<Self, E> {
        let set = Self(map);
        set.validate()?;
        Ok(set)
    }

    /// Loads and validates static targets from a JSON object keyed by target name.
    pub fn from_json_file(path: &std::path::Path) -> Result<Self, E> {
        let raw = std::fs::read_to_string(path).map_err(|e| E::Config(e.to_string()))?;
        let set: Self = serde_json::from_str(&raw).map_err(|e| E::Config(e.to_string()))?;
        set.validate()?;
        Ok(set)
    }

    /// Checks names, principals and limits. Call it after loading configuration.
    pub fn validate(&self) -> Result<(), E> {
        for (name, t) in &self.0 {
            let bad = |m: &str| E::Config(format!("static target '{name}': {m}"));
            ensure(is_target_name(name), bad("invalid name"))?;
            ensure(t.max_minutes != Some(0), bad("max_minutes must be >= 1"))?;
            let mut seen = BTreeSet::new();
            for p in &t.extra_principals {
                ensure(
                    validate_extra_principal(p).is_ok(),
                    bad("invalid principal"),
                )?;
                ensure(seen.insert(p), bad("duplicate principal"))?;
            }
            let owner_ok = t.require_owner_approval || t.owner_issuers.is_empty();
            ensure(owner_ok, bad("owner_issuers needs require_owner_approval"))?;
        }
        Ok(())
    }

    /// Returns `true` when no static target is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the rules for `node` when it is a declared static target.
    #[must_use]
    pub fn get(&self, node: &str) -> Option<&StaticTarget> {
        self.0.get(node)
    }

    /// Returns `true` when `node` is a declared static target (no attestation needed).
    #[must_use]
    pub fn contains(&self, node: &str) -> bool {
        self.0.contains_key(node)
    }

    /// Returns the extra principals for `nodes`, in node order, without duplicates.
    #[must_use]
    pub fn extra_principals(&self, nodes: &BTreeSet<String>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for n in nodes {
            for p in self.get(n).into_iter().flat_map(|t| &t.extra_principals) {
                if !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        out
    }

    /// Checks the node set and life of a new grant request against static target rules.
    ///
    /// `minutes` is the approved life for a new grant, or the requested life of a re-sign.
    pub fn check_grant(&self, nodes: &BTreeSet<String>, minutes: Option<u32>) -> Result<(), E> {
        for n in nodes {
            let Some(t) = self.get(n) else { continue };
            ensure(
                !t.exclusive || nodes.len() == 1,
                E::NodeSetMismatch(format!("target '{n}' must be requested alone")),
            )?;
            if let (Some(cap), Some(m)) = (t.max_minutes, minutes) {
                ensure(
                    m <= cap,
                    E::TargetPolicy(format!("target '{n}': at most {cap} minutes")),
                )?;
            }
        }
        Ok(())
    }

    /// Checks a token against the rules of the static targets in `nodes` (the full grant set
    /// after the token applies).
    pub fn check_token(
        &self,
        nodes: &BTreeSet<String>,
        claims: &TokenClaims,
        existing: Option<&BTreeSet<String>>,
    ) -> Result<(), E> {
        for n in nodes {
            let Some(t) = self.get(n) else { continue };
            match claims.kind {
                TokenKind::SshExtend => ensure(
                    t.allow_extension,
                    E::TargetPolicy(format!("target '{n}' allows no extension")),
                )?,
                TokenKind::SshAmend => {
                    let added = existing.is_none_or(|g| !g.contains(n));
                    ensure(
                        !(t.exclusive && added),
                        E::NodeSetMismatch(format!("target '{n}' must be requested alone")),
                    )?;
                }
                _ => {}
            }
            if t.require_owner_approval {
                let named = !claims.approver.trim().is_empty();
                let issuer_ok = t.owner_issuers.is_empty() || t.owner_issuers.contains(&claims.iss);
                ensure(
                    named && issuer_ok,
                    E::TargetPolicy(format!("target '{n}' needs owner approval")),
                )?;
            }
        }
        if claims.kind == TokenKind::Ssh {
            self.check_grant(nodes, Some(claims.minutes))?;
        }
        Ok(())
    }

    /// The shortest `max_minutes` of the static targets in `nodes`, if any has one.
    #[must_use]
    pub fn life_cap(&self, nodes: &BTreeSet<String>) -> Option<u32> {
        nodes
            .iter()
            .filter_map(|n| self.get(n).and_then(|t| t.max_minutes))
            .min()
    }
}

fn is_target_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 80
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'+'))
}
