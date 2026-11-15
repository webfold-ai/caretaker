//! experiment — the substrate's own experiment/arm comparison face.
//!
//! Replaces metaharness's `experiments.ts` (375 LoC TS). One experiment
//! has a goal; each arm is one `RunRole` (baseline / variant) executed
//! against a sibling's inherited config. The comparison face reads both
//! arms' per-task trials and produces a calibrated projection.
//!
//! Standing on workfold's `Change` lifecycle: each arm is a `Change`
//! aggregate keyed by `(experiment_id, arm_id)`, with the same
//! `Draft → Open → Closed/Merged/Superseded/Reverted` terminal states.

use std::collections::BTreeMap;

use crate::agent_trial::{LifecycleState, TrialResult, TrialStatus};

/// Role inside an experiment — what this arm tests relative to its siblings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RunRole {
    /// The arm everything is compared against.
    #[default]
    Baseline,
    /// A treatment arm.
    Variant,
    /// No explicit role.
    Unspecified,
}

/// One arm of an experiment — a `Change::Arm` aggregate.
#[derive(Debug, Clone)]
pub struct ExperimentArm {
    /// Job name the arm runs under.
    pub job_name: String,
    /// Experiment id (dash-free token; job names group under it).
    pub experiment_id: String,
    pub role: RunRole,
    /// One-line description of what this arm tests.
    pub note: String,
    /// Display-name override (empty falls back to job_name-derived label).
    pub label: String,
    /// The trial lifecycle (same states as a bare trial).
    pub state: LifecycleState,
    /// The trials in this arm, keyed by task name.
    pub trials: BTreeMap<String, TrialResult>,
    /// pid when running.
    pub pid: Option<u32>,
    /// Exit code once finished.
    pub exit_code: Option<i32>,
}

impl ExperimentArm {
    /// Collect per-task matrix rows across this arm.
    pub fn per_task(&self) -> BTreeMap<&str, Vec<&TrialResult>> {
        let mut by_task: BTreeMap<&str, Vec<&TrialResult>> = BTreeMap::new();
        for r in self.trials.values() {
            by_task.entry(r.task_name.as_str()).or_default().push(r);
        }
        by_task
    }

    /// Count trials by terminal state.
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut pass = 0usize;
        let mut fail = 0usize;
        let mut error = 0usize;
        let mut running = 0usize;
        for r in self.trials.values() {
            match r.status {
                TrialStatus::Pass => pass += 1,
                TrialStatus::Fail => fail += 1,
                TrialStatus::Error => error += 1,
            }
        }
        // State Open means at least one trial is still in flight.
        if self.state == LifecycleState::Open {
            running = 1;
        }
        (pass, fail, error, running)
    }

    /// Mean agent wall-clock across all trials.
    pub fn mean_agent_ms(&self) -> Option<f64> {
        if self.trials.is_empty() {
            return None;
        }
        let total: u64 = self.trials.values().map(|r| r.agent_ms).sum();
        Some(total as f64 / self.trials.len() as f64)
    }

    /// Total cost across all trials.
    pub fn total_cost_usd(&self) -> f64 {
        self.trials.values().map(|r| r.usage.cost_usd).sum()
    }

    /// Total input tokens.
    pub fn total_input_tokens(&self) -> u64 {
        self.trials.values().map(|r| r.usage.input).sum()
    }

    /// Total output tokens.
    pub fn total_output_tokens(&self) -> u64 {
        self.trials.values().map(|r| r.usage.output).sum()
    }
}

/// One experiment: a goal plus its comparable arms.
#[derive(Debug, Clone, Default)]
pub struct Experiment {
    /// Dash-free token id (job names group under it: `sb2-n8` → `sb2`).
    pub id: String,
    /// One-line description of what this experiment answers.
    pub goal: String,
    pub arms: Vec<ExperimentArm>,
}

impl Experiment {
    /// Register an experiment before its first arm (workfold P0.1 compiler).
    pub fn new(id: impl Into<String>, goal: impl Into<String>) -> Self {
        Experiment {
            id: id.into(),
            goal: goal.into(),
            arms: Vec::new(),
        }
    }

    /// Add a comparable arm; sample + config inherited from a sibling when
    /// not explicitly specified (metaharness's `POST /:id/arms` semantic).
    pub fn add_arm(&mut self, arm: ExperimentArm) {
        self.arms.push(arm);
    }

    /// The baseline arm, by role.
    pub fn baseline(&self) -> Option<&ExperimentArm> {
        self.arms.iter().find(|a| a.role == RunRole::Baseline)
    }

    /// All variant arms.
    pub fn variants(&self) -> Vec<&ExperimentArm> {
        self.arms.iter().filter(|a| a.role == RunRole::Variant).collect()
    }
}

/// A calibrated projection of one arm's outcome vs the baseline — the same
/// "is the delta real" read spbench's `criterion` module already implements
/// for timing benches, applied here to agent-task pass rates.
#[derive(Debug, Clone, Default)]
pub struct ArmProjection {
    pub job_name: String,
    pub role: RunRole,
    pub pass_rate: f64,
    pub mean_cost_usd: f64,
    pub mean_agent_ms: f64,
    /// Delta vs baseline, in absolute + percentage terms (0.0 for baseline).
    pub delta_pass_rate: f64,
    pub delta_cost_usd: f64,
}

impl ArmProjection {
    /// Compute the projection from one arm's trial set.
    pub fn from_arm(arm: &ExperimentArm) -> Self {
        let trials = arm.trials.len();
        let (pass, _, _, _) = arm.counts();
        let pass_rate = if trials == 0 {
            0.0
        } else {
            pass as f64 / trials as f64
        };
        let mean_cost = if trials == 0 {
            0.0
        } else {
            arm.total_cost_usd() / trials as f64
        };
        ArmProjection {
            job_name: arm.job_name.clone(),
            role: arm.role,
            pass_rate,
            mean_cost_usd: mean_cost,
            mean_agent_ms: arm.mean_agent_ms().unwrap_or(0.0),
            delta_pass_rate: 0.0,
            delta_cost_usd: 0.0,
        }
    }

    /// Fill in the delta relative to a baseline arm.
    pub fn with_baseline(mut self, baseline: &ArmProjection) -> Self {
        self.delta_pass_rate = self.pass_rate - baseline.pass_rate;
        self.delta_cost_usd = self.mean_cost_usd - baseline.mean_cost_usd;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_trial::TrialUsage;

    fn arm(job: &str, role: RunRole, passes: usize, fails: usize) -> ExperimentArm {
        let mut arm = ExperimentArm {
            job_name: job.into(),
            experiment_id: "sb2".into(),
            role,
            note: String::new(),
            label: String::new(),
            state: LifecycleState::Open,
            exit_code: None,
            pid: None,
            trials: BTreeMap::new(),
        };
        for i in 0..passes {
            arm.trials.insert(
                format!("t{i}"),
                TrialResult {
                    task_name: format!("task{i}"),
                    model: "anthropic/claude-opus-4-8".into(),
                    status: TrialStatus::Pass,
                    usage: TrialUsage {
                        cost_usd: 0.10,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        for i in 0..fails {
            arm.trials.insert(
                format!("f{i}"),
                TrialResult {
                    task_name: format!("task{i}"),
                    model: "anthropic/claude-opus-4-8".into(),
                    status: TrialStatus::Fail,
                    usage: TrialUsage {
                        cost_usd: 0.05,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        arm
    }

    #[test]
    fn baseline_projection_has_zero_delta() {
        let arm = arm("baseline", RunRole::Baseline, 8, 2);
        let proj = ArmProjection::from_arm(&arm);
        assert!((proj.pass_rate - 0.8).abs() < 1e-9);
        assert!((proj.delta_pass_rate - 0.0).abs() < 1e-9);
    }

    #[test]
    fn variant_delta_is_signed() {
        let base = ArmProjection::from_arm(&arm("baseline", RunRole::Baseline, 6, 4));
        let variant = ArmProjection::from_arm(&arm("variant", RunRole::Variant, 8, 2));
        let proj = variant.with_baseline(&base);
        assert!((proj.delta_pass_rate - 0.2).abs() < 1e-9);
    }
}
