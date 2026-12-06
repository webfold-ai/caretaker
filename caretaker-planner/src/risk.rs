//! Risk classification: produces a `RiskClass` per group and per repo.

use serde::{Deserialize, Serialize};

use super::{DependencyRole, PlannerContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Default, Clone)]
pub struct RiskScorer;

impl RiskScorer {
    /// Score a *single* update candidate.
    pub fn score_update(
        &self,
        ctx: &PlannerContext,
        role: DependencyRole,
        target_is_advisory: bool,
    ) -> RiskClass {
        self.score_with(ctx.is_high_risk(), role, target_is_advisory)
    }

    /// [`Self::score_update`] without a whole `PlannerContext`: only the repository's tier matters.
    pub fn score_with(&self, high_risk: bool, role: DependencyRole, target_is_advisory: bool) -> RiskClass {
        let mut score: u32 = 0;
        if high_risk {
            score += 1;
        }
        score += match role {
            DependencyRole::ProcMacro
            | DependencyRole::NativeFfi
            | DependencyRole::Tls
            | DependencyRole::Crypto
            | DependencyRole::Allocator => 2,
            _ => 0,
        };
        if target_is_advisory {
            score += 1;
        }
        match score {
            0 => RiskClass::Low,
            1 => RiskClass::Medium,
            2..=3 => RiskClass::High,
            _ => RiskClass::Critical,
        }
    }
}

/// Reduce a *group* (one or more updates) to its maximum member's
/// risk class — a group cannot be merged if any member is high risk.
pub fn classify_risk_for(
    crate_name: &str,
    _target: &caretaker_cargo::version::SemVer,
    ctx: &PlannerContext,
) -> RiskClass {
    let role = DependencyRole::classify(crate_name);
    RiskScorer.score_update(ctx, role, false)
}
