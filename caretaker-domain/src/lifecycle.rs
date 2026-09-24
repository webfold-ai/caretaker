//! Lifecycle state machines.
//!
//! A `Change` is held across six orthogonal dimensions. Each axis has a
//! small, finite state space; transitions are event-sourced — see
//! `caretaker_domain::event`.

use serde::{Deserialize, Serialize};

/// The lifecycle of a `Change` aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleState {
    Draft,
    Open,
    Closed,
    Merged,
    Superseded,
    Reverted,
}

impl Default for LifecycleState {
    fn default() -> Self {
        Self::Draft
    }
}

/// The state of an evaluation against an `EvaluationSubject`. Once
/// `Passed`, it remains *valid only* for the precise (head, base, policy,
/// profile) tuple it was observed against; any mutation invalidates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationState {
    Pending,
    Running,
    Passed,
    Failed,
    Expired,
    Cancelled,
}

impl Default for EvaluationState {
    fn default() -> Self {
        Self::Pending
    }
}

impl EvaluationState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Failed | Self::Expired | Self::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_kinds_have_a_terminal_helper() {
        assert!(EvaluationState::Failed.is_terminal());
        assert!(EvaluationState::Expired.is_terminal());
        assert!(EvaluationState::Cancelled.is_terminal());
        assert!(!EvaluationState::Passed.is_terminal());
        assert!(!EvaluationState::Running.is_terminal());
    }
}
