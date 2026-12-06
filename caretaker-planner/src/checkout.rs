//! A plan for one checkout, from its `Cargo.toml` (and `Cargo.lock` when there is one) and the
//! version sets the caller already fetched.
//!
//! [`build_minimal_plan`](crate::build_minimal_plan) cannot answer this: it is handed finished
//! candidates and states a `0.0.0` current version, a `serde` role and a `patch` kind for every
//! update. This entry point reads the current version from the lockfile (falling back to the
//! manifest's requirement), the role from the crate name, and the kind from the real distance
//! between current and target.
//!
//! It performs no I/O and no network access: resolving version sets is the caller's job
//! ([`crate::Planner::resolve_candidate`] on the live path, a fixture in tests).

use std::collections::BTreeMap;

use caretaker_cargo::lockfile::Lockfile;
use caretaker_cargo::manifest::{parse_semantic, DependencyEntry};
use caretaker_cargo::version::SemVer;
use caretaker_datasource::VersionSet;
use caretaker_domain::{
    identifier::{GitSha, PlanId, RepositoryId, TenantId},
    ProviderKind,
};
use tracing::instrument;

use crate::policy::InMemoryPolicy;
use crate::risk::RiskScorer;
use crate::{
    choose_target, AutoMerge, DependencyRole, GroupKind, PlanGroup, PlanUpdate, PlannerError, UpdatePlan,
};

/// Everything [`plan_checkout`] needs besides the version sets.
pub struct CheckoutRequest<'a> {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub provider: ProviderKind,
    pub base_commit: GitSha,
    /// Contents of the checkout's root `Cargo.toml`.
    pub manifest_text: &'a str,
    /// Contents of its `Cargo.lock`, when there is one.
    pub lock_text: Option<&'a str>,
    pub policy: &'a InMemoryPolicy,
    /// Tier-0/Tier-1 repositories: raises every risk class by one step and blocks automerge.
    pub high_risk: bool,
}

/// The registry dependencies a plan considers, by name: `[dependencies]`, `[build-dependencies]`,
/// `[dev-dependencies]` and `[workspace.dependencies]`. Git and path dependencies are not here
/// (git pins belong to `caretaker-pins`, path dependencies have no registry to ask).
#[instrument(err, skip(manifest_text))]
pub fn registry_dependencies(manifest_text: &str) -> Result<BTreeMap<String, String>, PlannerError> {
    let m = parse_semantic(manifest_text).map_err(|e| PlannerError::Policy(format!("Cargo.toml: {e}")))?;
    let mut out = BTreeMap::new();
    let sections = [
        &m.workspace_dependencies,
        &m.dependencies,
        &m.build_dependencies,
        &m.dev_dependencies,
    ];
    for section in sections {
        for (name, entry) in section {
            if let Some(spec) = registry_spec(entry) {
                out.entry(name.clone()).or_insert(spec);
            }
        }
    }
    Ok(out)
}

fn registry_spec(entry: &DependencyEntry) -> Option<String> {
    if entry.git.is_some() || entry.path.is_some() || entry.registry.is_some() {
        return None;
    }
    entry.version_spec.clone()
}

/// The lowest version a requirement such as `^1.0`, `~1.2.3` or `>=0.4, <0.6` admits, padded to
/// three components. `None` for `*` or anything with no leading number.
pub fn requirement_floor(spec: &str) -> Option<SemVer> {
    let first = spec.split(',').next()?.trim();
    let digits = first.trim_start_matches(|c: char| !c.is_ascii_digit());
    let core: &str = digits.split(['-', '+']).next().unwrap_or("");
    let mut parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 || parts.iter().any(|p| p.parse::<u32>().is_err()) {
        return None;
    }
    while parts.len() < 3 {
        parts.push("0");
    }
    parts.join(".").parse().ok()
}

/// Build the plan. A dependency with no entry in `sets`, no resolvable current version, or no
/// target above the current version contributes nothing.
#[instrument(err, skip(req, sets))]
pub fn plan_checkout(
    req: &CheckoutRequest<'_>,
    sets: &BTreeMap<String, VersionSet>,
) -> Result<UpdatePlan, PlannerError> {
    let deps = registry_dependencies(req.manifest_text)?;
    let lock = match req.lock_text {
        Some(t) => Some(Lockfile::parse(t).map_err(|e| PlannerError::Policy(format!("Cargo.lock: {e}")))?),
        None => None,
    };

    let mut groups = Vec::new();
    for (name, spec) in &deps {
        let Some(set) = sets.get(name) else { continue };
        let (current, from_lock) = match locked_version(lock.as_ref(), name) {
            Some(v) => (v, true),
            None => match requirement_floor(spec) {
                Some(v) => (v, false),
                None => continue,
            },
        };
        let Some(cand) = choose_target(name, &current, set, req.policy) else {
            continue;
        };
        if cand.target <= current {
            continue;
        }
        let kind = kind_of(&current, &cand.target);
        let role = DependencyRole::classify(name);
        let risk = RiskScorer.score_with(req.high_risk, role, !cand.advisory_ids.is_empty());
        let mut reasons = vec![cand.reason.clone()];
        reasons.push(if from_lock {
            format!("current {current} from Cargo.lock")
        } else {
            format!("current {current} is the floor of requirement {spec} (no single locked version)")
        });
        groups.push(PlanGroup {
            group_id: format!("grp_{name}_{}", cand.target),
            kind,
            ecosystem: "crates.io".to_owned(),
            rationale: cand.reason.clone(),
            risk,
            concurrency: 1,
            updates: vec![PlanUpdate {
                dependency: name.clone(),
                current_version: current,
                target_version: cand.target,
                scope: "dependencies".to_owned(),
                role,
                direct: true,
                registry: "crates-io".to_owned(),
                manifest_path: "Cargo.toml".to_owned(),
                lockfile_path: "Cargo.lock".to_owned(),
                reasons,
                advisory_ids: cand.advisory_ids,
                release_age_days: cand.release_age_days,
            }],
            verification: vec!["rust-fast".to_owned()],
            automerge: AutoMerge {
                eligible: !req.high_risk && kind != GroupKind::Major,
                reason: if req.high_risk {
                    "tier-0/1 repository: no automerge".to_owned()
                } else if kind == GroupKind::Major {
                    "major bump: human review".to_owned()
                } else {
                    "direct dependency, below major".to_owned()
                },
                conditions: vec!["evaluation-state=passed".to_owned()],
            },
        });
    }

    Ok(UpdatePlan {
        plan_id: PlanId::generate(),
        schema: "caretaker-plan/v1".to_owned(),
        tenant_id: req.tenant_id.clone(),
        repository_id: req.repository_id.clone(),
        provider: req.provider,
        base_commit: req.base_commit.clone(),
        policy_revision: req.policy.digest().to_string(),
        created_at: chrono::Utc::now(),
        groups,
        rules_applied: vec![
            format!("target={:?}", req.policy.target_strategy()),
            format!("min-release-age={}", req.policy.default_minimum_release_age_days),
            "skip-pre-release".to_owned(),
        ],
    })
}

fn locked_version(lock: Option<&Lockfile>, name: &str) -> Option<SemVer> {
    let lock = lock?;
    let found = lock.find(name);
    match found.as_slice() {
        [one] => Some(one.version.clone()),
        _ => None,
    }
}

fn kind_of(current: &SemVer, target: &SemVer) -> GroupKind {
    if target.major != current.major || (current.major == 0 && target.minor != current.minor) {
        GroupKind::Major
    } else if target.minor != current.minor {
        GroupKind::Minor
    } else {
        GroupKind::Patch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_datasource::VersionEntry;

    fn set(name: &str, versions: &[&str]) -> VersionSet {
        VersionSet {
            name: name.to_owned(),
            versions: versions
                .iter()
                .map(|v| VersionEntry {
                    version: (*v).to_owned(),
                    yanked: false,
                    release_date: None,
                    pre_release: false,
                    source_ref: None,
                    checksum: None,
                })
                .collect(),
            advisories: vec![],
        }
    }

    const MANIFEST: &str = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1.0\"\nrand = \"0.8\"\ncaretaker-local = { path = \"../x\" }\n";
    const LOCK: &str = "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    fn req<'a>(lock: Option<&'a str>, policy: &'a InMemoryPolicy) -> CheckoutRequest<'a> {
        CheckoutRequest {
            tenant_id: TenantId::generate(),
            repository_id: RepositoryId::generate(),
            provider: ProviderKind::Github,
            base_commit: GitSha::new("0".repeat(40)),
            manifest_text: MANIFEST,
            lock_text: lock,
            policy,
            high_risk: false,
        }
    }

    fn sets() -> BTreeMap<String, VersionSet> {
        BTreeMap::from([
            ("serde".to_owned(), set("serde", &["1.0.100", "1.0.200", "2.0.0"])),
            ("rand".to_owned(), set("rand", &["0.8.0", "0.8.5", "0.9.0"])),
        ])
    }

    #[test]
    fn requirement_floor_pads_and_strips_operators() {
        assert_eq!(requirement_floor("^1.2").unwrap().to_string(), "1.2.0");
        assert_eq!(requirement_floor("~1.2.3").unwrap().to_string(), "1.2.3");
        assert_eq!(requirement_floor(">=0.4, <0.6").unwrap().to_string(), "0.4.0");
        assert!(requirement_floor("*").is_none());
    }

    #[test]
    fn the_plan_states_the_real_current_version_and_kind() {
        let policy = InMemoryPolicy::default();
        let plan = plan_checkout(&req(Some(LOCK), &policy), &sets()).unwrap();
        let serde = plan
            .groups
            .iter()
            .find(|g| g.updates[0].dependency == "serde")
            .unwrap();
        // From the lockfile, not 0.0.0; compatible target 1.0.200 is a patch step.
        assert_eq!(serde.updates[0].current_version.to_string(), "1.0.100");
        assert_eq!(serde.updates[0].target_version.to_string(), "1.0.200");
        assert_eq!(serde.kind, GroupKind::Patch);
        assert_eq!(serde.updates[0].role, DependencyRole::classify("serde"));
    }

    #[test]
    fn without_a_lock_the_requirement_floor_is_current_and_says_so() {
        let policy = InMemoryPolicy::default();
        let plan = plan_checkout(&req(None, &policy), &sets()).unwrap();
        let rand = plan
            .groups
            .iter()
            .find(|g| g.updates[0].dependency == "rand")
            .unwrap();
        assert_eq!(rand.updates[0].current_version.to_string(), "0.8.0");
        assert_eq!(rand.updates[0].target_version.to_string(), "0.8.5");
        assert!(rand.updates[0]
            .reasons
            .iter()
            .any(|r| r.contains("floor of requirement")));
    }

    #[test]
    fn path_dependencies_and_unknown_sets_contribute_nothing() {
        let deps = registry_dependencies(MANIFEST).unwrap();
        assert!(!deps.contains_key("caretaker-local"));
        let policy = InMemoryPolicy::default();
        let plan = plan_checkout(&req(None, &policy), &BTreeMap::new()).unwrap();
        assert!(plan.groups.is_empty());
    }

    #[test]
    fn a_target_at_or_below_current_is_not_an_update() {
        let policy = InMemoryPolicy::default();
        let only = BTreeMap::from([("serde".to_owned(), set("serde", &["1.0.100"]))]);
        let plan = plan_checkout(&req(Some(LOCK), &policy), &only).unwrap();
        assert!(plan.groups.is_empty());
    }

    #[test]
    fn a_broken_manifest_is_an_error() {
        let policy = InMemoryPolicy::default();
        let mut r = req(None, &policy);
        r.manifest_text = "[dependencies\nserde =";
        assert!(plan_checkout(&r, &BTreeMap::new()).is_err());
    }
}
