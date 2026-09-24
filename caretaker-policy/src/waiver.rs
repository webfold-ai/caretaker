//! Ignore / waiver workflow — Phase 2.
//!
//! Two related mechanisms let a tenant *opt out* of an update without
//! blocking the bot:
//!
//! - **IgnoreRule**: targeted at a (crate, version-range, reason,
//!   expiry). Records the operator's decision; the planner skips
//!   affected updates until expiry.
//!
//! - **ExceptionGrant**: per-change, time-bound, scoped to a single
//!   `EvaluationSubject`. Stored on the change aggregate; the lifecycle
//!   engine refuses to act on the change once it expires.
//!
//! ## Phase 2 surface
//!
//! Both shapes live in `caretaker-domain::policy` already. This module
//! gives them persistence + evaluation: load ignore rules from a TOML
//! bundle, evaluate "should the planner skip this update?", and
//! periodically reap expired grants.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use caretaker_cargo::version::SemVer;
use caretaker_domain::identifier::TenantId;
use caretaker_domain::policy::Exception;

#[derive(Debug, Error)]
pub enum WaiverError {
    #[error("parse: {0}")]
    Parse(String),

    #[error("rule not found: {0}")]
    NotFound(String),
}

pub type WaiverResult<T> = std::result::Result<T, WaiverError>;

/// An ignore rule. The planner skips updates that match the rule and
/// the rule has not yet expired.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IgnoreRule {
    pub id: String,
    pub tenant_id: TenantId,
    pub crate_name: String,
    /// A semver range, parsed via `SemVer` (Phase-1 simplification: the
    /// planner evaluates using exact-pin and prefix-match. Real range
    /// matching lands in Phase 3.)
    pub version_constraint: String,
    pub reason: String,
    pub ticket: Option<String>,
    pub granted_by: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl IgnoreRule {
    /// Decide whether this rule covers a given (crate, version) target.
    /// Phase 1 supports `*` (wildcard) and exact pin.
    pub fn covers(&self, crate_name: &str, version: &SemVer) -> bool {
        if self.crate_name != crate_name {
            return false;
        }
        if let Some(exp) = self.expires_at {
            if exp <= Utc::now() {
                return false;
            }
        }
        let s = self.version_constraint.trim();
        if s == "*" {
            return true;
        }
        // Exact pin.
        if let Ok(pinned) = s.parse::<SemVer>() {
            return &pinned == version;
        }
        // `^x.y` / `~x.y` short-hands.
        if let Some(rest) = s.strip_prefix('^') {
            if let Ok(lower) = rest.trim().parse::<SemVer>() {
                if lower.major == 0 {
                    return version.major == lower.major && version.minor == lower.minor && version >= &lower;
                }
                return version.major == lower.major && version >= &lower;
            }
        }
        false
    }
}

/// A persisted exception grant — bound to a specific change. The
/// lifecycle engine refuses to act once `expires_at` passes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedExceptionGrant {
    pub id: String,
    pub tenant_id: TenantId,
    pub change_id: caretaker_domain::identifier::ChangeId,
    pub exception: Exception,
    pub state: PersistedExceptionState,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedExceptionState {
    Active,
    Expired,
    Revoked,
}

/// The waiver registry — a per-tenant store. Phase 2 is in-memory;
/// Phase 3 wires Postgres.
#[derive(Debug, Default, Clone)]
pub struct WaiverRegistry {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    ignores: RwLock<BTreeMap<TenantId, Vec<IgnoreRule>>>,
    exceptions: RwLock<BTreeMap<caretaker_domain::identifier::ChangeId, PersistedExceptionGrant>>,
}

impl WaiverRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_ignore(&self, rule: IgnoreRule) {
        self.inner
            .ignores
            .write()
            .entry(rule.tenant_id.clone())
            .or_default()
            .push(rule);
    }

    pub fn remove_ignore(&self, tenant: &TenantId, rule_id: &str) -> WaiverResult<()> {
        let mut g = self.inner.ignores.write();
        let rules = g
            .get_mut(tenant)
            .ok_or_else(|| WaiverError::NotFound(rule_id.to_owned()))?;
        let before = rules.len();
        rules.retain(|r| r.id != rule_id);
        if rules.len() == before {
            return Err(WaiverError::NotFound(rule_id.to_owned()));
        }
        Ok(())
    }

    pub fn list_ignores(&self, tenant: &TenantId) -> Vec<IgnoreRule> {
        self.inner.ignores.read().get(tenant).cloned().unwrap_or_default()
    }

    /// Decide whether the planner should skip an update to a (crate,
    /// version) pair. True = skip.
    pub fn should_skip(&self, tenant: &TenantId, crate_name: &str, version: &SemVer) -> bool {
        let rules = self.inner.ignores.read();
        let Some(rules) = rules.get(tenant) else {
            return false;
        };
        rules.iter().any(|r| r.covers(crate_name, version))
    }

    pub fn add_exception(&self, grant: PersistedExceptionGrant) {
        self.inner
            .exceptions
            .write()
            .insert(grant.change_id.clone(), grant);
    }

    pub fn active_exception(
        &self,
        change_id: &caretaker_domain::identifier::ChangeId,
    ) -> Option<PersistedExceptionGrant> {
        let g = self.inner.exceptions.read();
        let grant = g.get(change_id)?.clone();
        if grant.state == PersistedExceptionState::Active && grant.exception.expires_at > Utc::now() {
            Some(grant)
        } else {
            None
        }
    }

    /// Reap expired grants. Returns the count of state transitions
    /// (Active -> Expired) the registry performed.
    pub fn reap_expired(&self) -> usize {
        let mut g = self.inner.exceptions.write();
        let now = Utc::now();
        let mut n = 0;
        for grant in g.values_mut() {
            if grant.state == PersistedExceptionState::Active && grant.exception.expires_at <= now {
                grant.state = PersistedExceptionState::Expired;
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(tenant: &TenantId, crate_name: &str, constraint: &str) -> IgnoreRule {
        IgnoreRule {
            id: format!("r_{crate_name}_{constraint}"),
            tenant_id: tenant.clone(),
            crate_name: crate_name.to_owned(),
            version_constraint: constraint.to_owned(),
            reason: "test".to_owned(),
            ticket: None,
            granted_by: "test".to_owned(),
            granted_at: Utc::now(),
            expires_at: None,
        }
    }

    #[test]
    fn exact_pin_covers() {
        let tenant = TenantId::generate();
        let r = rule(&tenant, "serde", "1.0.220");
        let v: SemVer = "1.0.220".parse().unwrap();
        assert!(r.covers("serde", &v));
        let v: SemVer = "1.0.221".parse().unwrap();
        assert!(!r.covers("serde", &v));
    }

    #[test]
    fn wildcard_covers_everything() {
        let tenant = TenantId::generate();
        let r = rule(&tenant, "any", "*");
        let v: SemVer = "9.9.9".parse().unwrap();
        assert!(r.covers("any", &v));
    }

    #[test]
    fn registry_skip_predicate() {
        let reg = WaiverRegistry::new();
        let tenant = TenantId::generate();
        reg.add_ignore(rule(&tenant, "serde", "1.0.220"));
        let v: SemVer = "1.0.220".parse().unwrap();
        assert!(reg.should_skip(&tenant, "serde", &v));
        let v: SemVer = "1.0.221".parse().unwrap();
        assert!(!reg.should_skip(&tenant, "serde", &v));
        assert!(!reg.should_skip(&tenant, "tokio", &v));
    }

    #[test]
    fn exception_reaper() {
        let reg = WaiverRegistry::new();
        let tenant = TenantId::generate();
        let change = caretaker_domain::identifier::ChangeId::generate();
        reg.add_exception(PersistedExceptionGrant {
            id: "g1".to_owned(),
            tenant_id: tenant,
            change_id: change.clone(),
            exception: Exception {
                granted_by: "ops".to_owned(),
                reason: "manual".to_owned(),
                ticket: Some("OPS-123".to_owned()),
                expires_at: Utc::now() - chrono::Duration::hours(1),
            },
            state: PersistedExceptionState::Active,
            created_at: Utc::now(),
        });
        assert_eq!(reg.reap_expired(), 1);
        assert!(reg.active_exception(&change).is_none());
    }
}
