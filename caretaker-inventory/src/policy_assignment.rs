//! Policy-bundle assignment rules.
//!
//! Phase 1 ships a default ruleset that maps a `RepositoryKind` +
//! `Criticality` pair to a policy bundle name. Tenant / repo overrides
//! are loaded from `caretaker-policy` in Phase 2.

use serde::{Deserialize, Serialize};

use super::{Criticality, RepositoryKind};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyAssignmentSpec {
    pub kind: RepositoryKind,
    pub criticality: Criticality,
    pub bundle_name: String,
}

pub fn default_assignments() -> Vec<PolicyAssignmentSpec> {
    use RepositoryKind::*;
    vec![
        PolicyAssignmentSpec {
            kind: RustService,
            criticality: Criticality::Tier0,
            bundle_name: "rust-critical-service".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustService,
            criticality: Criticality::Tier1,
            bundle_name: "rust-service-strict".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustService,
            criticality: Criticality::Tier2,
            bundle_name: "rust-service-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustService,
            criticality: Criticality::Tier3,
            bundle_name: "rust-service-loose".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustLibrary,
            criticality: Criticality::Tier0,
            bundle_name: "rust-library-strict".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustLibrary,
            criticality: Criticality::Tier1,
            bundle_name: "rust-library-strict".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustLibrary,
            criticality: Criticality::Tier2,
            bundle_name: "rust-library-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustLibrary,
            criticality: Criticality::Tier3,
            bundle_name: "rust-library-loose".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustCli,
            criticality: Criticality::Tier2,
            bundle_name: "rust-cli-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustInternalLibrary,
            criticality: Criticality::Tier2,
            bundle_name: "rust-internal-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustWorkspace,
            criticality: Criticality::Tier1,
            bundle_name: "rust-workspace-strict".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: RustWorkspace,
            criticality: Criticality::Tier2,
            bundle_name: "rust-workspace-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: Infra,
            criticality: Criticality::Tier2,
            bundle_name: "infra-default".to_owned(),
        },
        PolicyAssignmentSpec {
            kind: Other,
            criticality: Criticality::Tier2,
            bundle_name: "no-op".to_owned(),
        },
    ]
}

pub fn assign(kind: RepositoryKind, criticality: Criticality) -> Option<String> {
    default_assignments()
        .into_iter()
        .find(|a| a.kind == kind && a.criticality == criticality)
        .map(|a| a.bundle_name)
}

#[cfg(test)]
mod tests {
    use super::super::Criticality::*;
    use super::super::RepositoryKind::*;
    use super::*;

    #[test]
    fn tier0_service_gets_strict_bundle() {
        let s = assign(RustService, Tier0).unwrap();
        assert_eq!(s, "rust-critical-service");
    }

    #[test]
    fn no_op_is_the_safe_fallback() {
        let s = assign(Other, Tier2).unwrap();
        assert_eq!(s, "no-op");
    }
}
