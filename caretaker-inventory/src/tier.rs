//! Tier-specific configuration knobs.
//!
//! Each tier maps to a concrete config — SLA hours, max open changes,
//! blackout window width, automerge eligibility, two-eyes requirement.
//! Centralised here so the planner, the merge engine, the daemon, and
//! the dashboard all read the same numbers.
//!
//! ## Threat model
//!
//! The tier numbers drive security boundaries:
//! - Tier-0: no bot merges (two-eyes), zero blackout, 1 max open
//!   change per repo, urgent SLA on advisories (Phase 2).
//! - Tier-3: bot merges allowed, wide blackout, 10 max open changes,
//!   best-effort SLA.
//!
//! These are *defaults*; per-tenant overrides live in the policy
//! bundle and take precedence at merge time.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::Criticality;

/// Tier-specific knobs. Phase 2 reads these from the policy bundle;
/// today they are constants in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierConfig {
    /// Maximum open changes per repository at this tier. The merge
    /// queue uses this to decide whether a new PR may be opened.
    pub max_open_changes_per_repo: u32,
    /// Width of the blackout window in hours. `0` means no blackout.
    pub blackout_hours: u32,
    /// Advisory SLA — a RUSTSEC-driven PR must be opened within this
    /// many hours of the advisory landing.
    pub advisory_sla_hours: u32,
    /// Whether bot-authored merges are permitted for this tier.
    /// Always `false` for Tier-0 (two-eyes rule).
    pub bot_merge_allowed: bool,
    /// Whether two human approvals are required before merge.
    /// Always `true` for Tier-0.
    pub requires_two_eyes: bool,
}

impl Criticality {
    /// The default tier config for this criticality level.
    pub fn default_config(self) -> TierConfig {
        match self {
            // Tier-0: outages cost money. Two-eyes, no bot merge, no
            // blackout, tight SLA.
            Criticality::Tier0 => TierConfig {
                max_open_changes_per_repo: 1,
                blackout_hours: 0,
                advisory_sla_hours: 4,
                bot_merge_allowed: false,
                requires_two_eyes: true,
            },
            // Tier-1: humans depend on it. Two-eyes still required but
            // bot merges allowed with the human review.
            Criticality::Tier1 => TierConfig {
                max_open_changes_per_repo: 3,
                blackout_hours: 0,
                advisory_sla_hours: 24,
                bot_merge_allowed: true,
                requires_two_eyes: true,
            },
            // Tier-2: non-critical. Standard cadence.
            Criticality::Tier2 => TierConfig {
                max_open_changes_per_repo: 5,
                blackout_hours: 24,
                advisory_sla_hours: 72,
                bot_merge_allowed: true,
                requires_two_eyes: false,
            },
            // Tier-3: dev tooling. Loose.
            Criticality::Tier3 => TierConfig {
                max_open_changes_per_repo: 10,
                blackout_hours: 168,
                advisory_sla_hours: 336,
                bot_merge_allowed: true,
                requires_two_eyes: false,
            },
        }
    }

    /// Whether this tier's TierConfig forbids bot merges.
    /// Always `true` for Tier-0.
    pub fn forbids_bot_merge(self) -> bool {
        !self.default_config().bot_merge_allowed
    }

    /// Whether this tier's TierConfig requires two-eyes approval.
    /// Always `true` for Tier-0 and Tier-1.
    pub fn requires_two_eyes(self) -> bool {
        self.default_config().requires_two_eyes
    }

    /// SLA budget for an advisory-driven urgent PR. Returns hours.
    pub fn advisory_sla_hours(self) -> u32 {
        self.default_config().advisory_sla_hours
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier0_forbids_bot_merge() {
        assert!(Criticality::Tier0.forbids_bot_merge());
    }

    #[test]
    fn tier1_through_3_allow_bot_merge() {
        for tier in [Criticality::Tier1, Criticality::Tier2, Criticality::Tier3] {
            assert!(!tier.forbids_bot_merge(), "{tier:?} should allow bot merge");
        }
    }

    #[test]
    fn tier0_and_tier1_require_two_eyes() {
        for tier in [Criticality::Tier0, Criticality::Tier1] {
            assert!(tier.requires_two_eyes(), "{tier:?} should require two eyes");
        }
    }

    #[test]
    fn tier2_and_tier3_do_not_require_two_eyes() {
        for tier in [Criticality::Tier2, Criticality::Tier3] {
            assert!(!tier.requires_two_eyes(), "{tier:?} should NOT require two eyes");
        }
    }

    #[test]
    fn tier0_has_tight_sla() {
        assert_eq!(Criticality::Tier0.advisory_sla_hours(), 4);
    }

    #[test]
    fn tier3_has_loose_sla() {
        // 14 days — that's the slowest SLA, but still bounded.
        assert_eq!(Criticality::Tier3.advisory_sla_hours(), 336);
    }

    #[test]
    fn tier0_has_no_blackout() {
        let cfg = Criticality::Tier0.default_config();
        assert_eq!(cfg.blackout_hours, 0);
        assert_eq!(cfg.max_open_changes_per_repo, 1);
    }

    #[test]
    fn tier3_has_one_week_blackout() {
        let cfg = Criticality::Tier3.default_config();
        assert_eq!(cfg.blackout_hours, 168);
        assert_eq!(cfg.max_open_changes_per_repo, 10);
    }

    #[test]
    fn default_configs_are_distinct() {
        // If two tiers happen to share all fields, the SLA model is
        // broken — the per-tier numbers must differentiate them.
        let configs: Vec<TierConfig> = [
            Criticality::Tier0,
            Criticality::Tier1,
            Criticality::Tier2,
            Criticality::Tier3,
        ]
        .iter()
        .map(|t| t.default_config())
        .collect();
        for i in 0..configs.len() {
            for j in (i + 1)..configs.len() {
                assert_ne!(configs[i], configs[j], "tiers {i} and {j} have identical configs");
            }
        }
    }

    #[test]
    fn tier_config_round_trips_via_serde() {
        let cfg = Criticality::Tier2.default_config();
        let json = serde_json::to_string(&cfg).expect("serialise");
        let back: TierConfig = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(cfg, back);
    }
}
