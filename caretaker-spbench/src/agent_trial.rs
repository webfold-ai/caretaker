//! agent_trial — the substrate's own agent-trial state machine.
//!
//! Replaces metaharness's `runner.ts` (1,800 LoC TS) + `tb/trial.ts` (~400
//! LoC TS) with a Rust-native face standing on workfold's `WorkOrder`
//! lifecycle and spbench's `criterion` measurement engine. Each trial is
//! one `WorkOrder` execution: scope (task), evidence (verifier result),
//! P&L constraint (token budget), blocker classification (timeout/error),
//! output contract (`TrialResult`).
//!
//! The state machine mirrors workfold's `Change::lifecycle`:
//! Draft → Open → Merged (pass) | Closed (fail) | Superseded (error).
//! A trial's lifecycle ends in exactly one of those three terminal states.
//!
//! No shell-out to `harbor` — the agent loop is `conduit::agent_loop_dispatch`
//! (already the substrate's own dispatch adapter), the persistence rides
//! iotadb's kv face, the verifier runs as a bounded exec inside the trial.

use std::collections::BTreeMap;
use std::time::SystemTime;

// ---------------------------------------------------------------------------
// Trial state machine
// ---------------------------------------------------------------------------

/// The trial lifecycle, mirroring workfold's `Change::lifecycle` shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LifecycleState {
    /// Created but not started (agent binaries not yet installed).
    #[default]
    Draft,
    /// Agent is running inside the trial sandbox.
    Open,
    /// Terminal: verifier reported a pass.
    Merged,
    /// Terminal: verifier reported a fail (task failure, not infra).
    Closed,
    /// Terminal: harness/infra failure (timeout, spawn error, image pull).
    /// workfold's `Superseded` maps to "not a task failure" per the tb types.
    Superseded,
    /// Retried trial; the earlier one is fenced off (same `Reverted` shape).
    Reverted,
}

/// Terminal outcome of a trial, per the tb contract.
/// `error` = harness/infra failure, not a task failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrialStatus {
    #[default]
    Pass,
    Fail,
    Error,
}

impl From<TrialStatus> for LifecycleState {
    fn from(s: TrialStatus) -> Self {
        match s {
            TrialStatus::Pass => LifecycleState::Merged,
            TrialStatus::Fail => LifecycleState::Closed,
            TrialStatus::Error => LifecycleState::Superseded,
        }
    }
}

/// The four blocker classes, verbatim from workfold's `WorkOrder::classifier`.
/// Every obstacle a trial hits is exactly one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockerClass {
    /// Policy/safety/legal — stop immediately.
    HardBlocker,
    /// Useful but not necessary; mock/fixture/defer.
    SoftBlocker,
    /// Scale/CI/observability only; skip and continue.
    DeferredOptimisation,
    /// Explicit conservative value + validation plan.
    Assumption,
}

/// Token/cost accounting for one trial's agent run.
/// Same shape as metaharness's `TrialUsage`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrialUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_usd: f64,
    /// Assistant turns taken.
    pub turns: u64,
}

impl TrialUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input + self.output
    }
}

/// One Terminal-Bench task, the substrate-native shape. Mirrors
/// metaharness's `TbTask` field-for-field (minus the serde-renamed fields
/// the TS version carries for bun's SQLite).
#[derive(Debug, Clone)]
pub struct TaskSpec {
    /// Task directory basename.
    pub name: String,
    /// Absolute path to the task directory.
    pub dir: String,
    /// Full `instruction.md` text, sent verbatim as the agent prompt.
    pub instruction: String,
    /// Published OCI image reference.
    pub image: String,
    /// CPU limit (0 = unlimited).
    pub cpus: u32,
    /// Memory limit in MiB (0 = unlimited).
    pub memory_mb: u32,
    /// Agent wall-clock budget in seconds.
    pub agent_timeout_sec: u64,
    /// Verifier wall-clock budget in seconds.
    pub verifier_timeout_sec: u64,
    /// Extra env for the task.
    pub environment_env: BTreeMap<String, String>,
    /// Extra env for the verifier exec.
    pub verifier_env: BTreeMap<String, String>,
}

/// Guest CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuestArch {
    X64,
    Arm64,
}

/// Tool allowlist + extra env passed to the agent process only.
#[derive(Debug, Clone, Default)]
pub struct AgentConfig {
    pub tools: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// One trial's outcome: the full measurement chain.
#[derive(Debug, Clone, Default)]
pub struct TrialResult {
    pub task_name: String,
    pub model: String,
    pub status: TrialStatus,
    pub usage: TrialUsage,
    /// Agent wall-clock ms.
    pub agent_ms: u64,
    /// Verifier wall-clock ms.
    pub verifier_ms: u64,
    /// Did the agent hit its own deadline?
    pub agent_timed_out: bool,
    /// The agent's final assistant message (truncated detail).
    pub detail: String,
    /// Locater for benchmark-native trace artifacts (verifier output etc.).
    pub trace_path: Option<String>,
}

impl TrialResult {
    pub fn lifecycle(&self) -> LifecycleState {
        self.status.into()
    }
}

// ---------------------------------------------------------------------------
// Trial state machine
// ---------------------------------------------------------------------------

/// One running trial — a `WorkOrder` with a lifecycle and a measured outcome.
/// Each trial is self-contained: scope, evidence, budget, and output
/// contract all live here (workfold's P0.1).
#[derive(Debug, Clone)]
pub struct AgentTrial {
    pub task: TaskSpec,
    pub model: String,
    pub agent: AgentConfig,
    /// The trial lifecycle state.
    pub state: LifecycleState,
    /// Wall-clock start (unix secs).
    pub started_at: u64,
    /// The overall deadline: agent_timeout + verifier_timeout + 900s grace.
    pub deadline_secs: u64,
    /// Collected usage (None until the agent run finishes).
    pub usage: Option<TrialUsage>,
    /// Result once the verifier has run.
    pub result: Option<TrialResult>,
}

impl AgentTrial {
    /// Build a fresh trial (workfold's P0.1 compiler — venture state → one atomic work order).
    pub fn new(task: TaskSpec, model: String, agent: AgentConfig) -> Self {
        let deadline_secs = task.agent_timeout_sec + task.verifier_timeout_sec + 900;
        AgentTrial {
            task,
            model,
            agent,
            state: LifecycleState::Draft,
            started_at: now_secs(),
            deadline_secs,
            usage: None,
            result: None,
        }
    }

    /// Start the trial (agent launched inside the VM).
    pub fn open(&mut self) {
        self.state = LifecycleState::Open;
        self.started_at = now_secs();
    }

    /// Record the agent run's usage (before the verifier runs).
    pub fn record_usage(&mut self, usage: TrialUsage) {
        self.usage = Some(usage);
    }

    /// Complete the trial with a verdict.
    pub fn complete(&mut self, result: TrialResult) {
        self.state = result.status.into();
        self.result = Some(result);
    }

    /// Is the trial over its wall-clock deadline?
    pub fn deadline_expired(&self) -> bool {
        now_secs().saturating_sub(self.started_at) > self.deadline_secs
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task() -> TaskSpec {
        TaskSpec {
            name: "test-task".into(),
            dir: "/tmp/tasks/test-task".into(),
            instruction: "do the thing".into(),
            image: "ghcr.io/test/task:latest".into(),
            cpus: 2,
            memory_mb: 1024,
            agent_timeout_sec: 300,
            verifier_timeout_sec: 60,
            environment_env: BTreeMap::new(),
            verifier_env: BTreeMap::new(),
        }
    }

    #[test]
    fn trial_lifecycle_matches_workfold_shape() {
        let mut trial = AgentTrial::new(task(), "anthropic/claude-opus-4-8".into(), AgentConfig::default());
        assert_eq!(trial.state, LifecycleState::Draft);
        trial.open();
        assert_eq!(trial.state, LifecycleState::Open);
        trial.record_usage(TrialUsage {
            input: 100,
            output: 50,
            turns: 3,
            ..Default::default()
        });
        trial.complete(TrialResult {
            task_name: "test-task".into(),
            model: "anthropic/claude-opus-4-8".into(),
            status: TrialStatus::Pass,
            agent_ms: 1_000,
            verifier_ms: 100,
            detail: "ok".into(),
            ..Default::default()
        });
        assert_eq!(trial.state, LifecycleState::Merged);
        let result = trial.result.as_ref().unwrap();
        assert_eq!(result.status, TrialStatus::Pass);
        assert_eq!(trial.usage.as_ref().unwrap().total_tokens(), 150);
    }

    #[test]
    fn error_maps_to_superseded_not_closed() {
        let result = TrialResult {
            status: TrialStatus::Error,
            ..Default::default()
        };
        // `error` = harness/infra failure → workfold's Superseded, not Closed.
        assert_eq!(LifecycleState::from(result.status), LifecycleState::Superseded);
    }

    #[test]
    fn deadline_grace_is_900s() {
        let trial = AgentTrial::new(task(), "m".into(), AgentConfig::default());
        assert_eq!(trial.deadline_secs, 300 + 60 + 900);
    }
}
