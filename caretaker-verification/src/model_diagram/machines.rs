//! Caretaker's real lifecycle state machines, declared as [`StateMachine`] data.
//!
//! Each machine cites the caretaker type it mirrors, and the unit tests below pin every state
//! name to that type's actual variants, so a renamed enum variant breaks the build here instead
//! of letting the diagrams and the checked spec drift from the code.

use super::{Invariant, StateMachine, Transition};

/// The verify-gate evidence lifecycle: [`caretaker_domain::evidence::EvidenceStatus`].
///
/// An evidence row is created `Pending`, a driver moves it to `Running`, and a run ends in one of
/// the terminal states `is_terminal()` allows. Mode-dependent rows are decided `Skipped` without
/// ever running (the SKIPPED rows of the mode guard). No terminal state is left again — that is
/// what `TerminalSticky` checks.
pub const VERIFY_GATE: &StateMachine = &StateMachine {
    name: "verify_gate",
    module: "VerifyGate",
    title: "caretaker verify-gate evidence lifecycle (EvidenceStatus, caretaker-domain::evidence)",
    states: &[
        "Pending",
        "Running",
        "Passed",
        "Failed",
        "Neutral",
        "Skipped",
        "Cancelled",
        "TimedOut",
        "InfrastructureError",
    ],
    initial: "Pending",
    terminals: &[
        "Passed",
        "Failed",
        "Neutral",
        "Skipped",
        "Cancelled",
        "TimedOut",
        "InfrastructureError",
    ],
    transitions: &[
        Transition {
            from: "Pending",
            action: "StartRun",
            to: "Running",
        },
        Transition {
            from: "Pending",
            action: "DecideSkippedWithoutRun",
            to: "Skipped",
        },
        Transition {
            from: "Running",
            action: "Pass",
            to: "Passed",
        },
        Transition {
            from: "Running",
            action: "Fail",
            to: "Failed",
        },
        Transition {
            from: "Running",
            action: "Neutral",
            to: "Neutral",
        },
        Transition {
            from: "Running",
            action: "Skip",
            to: "Skipped",
        },
        Transition {
            from: "Running",
            action: "Cancel",
            to: "Cancelled",
        },
        Transition {
            from: "Running",
            action: "TimeOut",
            to: "TimedOut",
        },
        Transition {
            from: "Running",
            action: "ReportInfrastructureError",
            to: "InfrastructureError",
        },
    ],
    invariants: &[],
};

/// The merge-candidate lifecycle: [`caretaker_merge::candidate::CandidateState`].
///
/// The candidate engine builds a synthetic merge (`Building` → `Built`, or `Failed`), records the
/// observed test, authorises it (the authorizer gates every step; `Built` may go straight to
/// `Authorised`, with `Tested` recorded first when it was `Built`), and the daemon — never this
/// engine — performs the merge behind a human approval (`Authorised` → `MergeAttempted` →
/// `Merged`). `Stale` is declared by the enum for reconciliation but no transition to it exists
/// yet; a declared state with no incoming transition stays unreachable in the checked model.
pub const MERGE_CANDIDATE: &StateMachine = &StateMachine {
    name: "merge_candidate",
    module: "MergeCandidate",
    title: "caretaker merge-candidate lifecycle (CandidateState, caretaker-merge::candidate)",
    states: &[
        "Building",
        "Built",
        "Tested",
        "Authorised",
        "MergeAttempted",
        "Merged",
        "Failed",
        "Stale",
    ],
    initial: "Building",
    terminals: &["Merged", "Failed"],
    transitions: &[
        Transition {
            from: "Building",
            action: "BuildSucceeded",
            to: "Built",
        },
        Transition {
            from: "Building",
            action: "BuildFailed",
            to: "Failed",
        },
        Transition {
            from: "Built",
            action: "RecordTest",
            to: "Tested",
        },
        Transition {
            from: "Built",
            action: "Authorise",
            to: "Authorised",
        },
        Transition {
            from: "Tested",
            action: "Authorise",
            to: "Authorised",
        },
        Transition {
            from: "Authorised",
            action: "StartMerge",
            to: "MergeAttempted",
        },
        Transition {
            from: "MergeAttempted",
            action: "MergeSucceeded",
            to: "Merged",
        },
    ],
    invariants: &[],
};

/// The shared bump/drift/plan/merge remediation lifecycle (`caretakerctl` remediation libraries).
///
/// Every remediation subcommand inspects the checkout, computes its plan, prints (a `--dry-run`
/// prints and writes nothing — the `PrintDryRun` self-step), then applies and writes its
/// evidence receipt. Nothing is applied without a computed plan: `NoApplyWithoutPlan` pins it.
pub const REMEDIATION: &StateMachine = &StateMachine {
    name: "remediation",
    module: "Remediation",
    title: "caretaker remediation lifecycle (caretakerctl bump|drift|plan|merge)",
    states: &["Inspecting", "Planned", "Applied", "Evidenced"],
    initial: "Inspecting",
    terminals: &["Evidenced"],
    transitions: &[
        Transition {
            from: "Inspecting",
            action: "ComputePlan",
            to: "Planned",
        },
        Transition {
            from: "Planned",
            action: "PrintDryRun",
            to: "Planned",
        },
        Transition {
            from: "Planned",
            action: "Apply",
            to: "Applied",
        },
        Transition {
            from: "Applied",
            action: "WriteEvidence",
            to: "Evidenced",
        },
    ],
    invariants: &[Invariant {
        name: "NoApplyWithoutPlan",
        kind: super::InvariantKind::EntryGuard {
            state: "Applied",
            from_prev: Some("Planned"),
        },
    }],
};

#[cfg(test)]
mod tests {
    use super::*;
    use caretaker_domain::evidence::EvidenceStatus;
    use caretaker_merge::candidate::CandidateState;

    /// The verify_gate machine names every EvidenceStatus variant, and only those.
    #[test]
    fn verify_gate_names_are_the_evidence_status_variants() {
        let variants: Vec<String> = [
            EvidenceStatus::Pending,
            EvidenceStatus::Running,
            EvidenceStatus::Passed,
            EvidenceStatus::Failed,
            EvidenceStatus::Neutral,
            EvidenceStatus::Skipped,
            EvidenceStatus::Cancelled,
            EvidenceStatus::TimedOut,
            EvidenceStatus::InfrastructureError,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(
            VERIFY_GATE.states,
            variants.iter().map(String::as_str).collect::<Vec<_>>().as_slice()
        );
        // The terminals are exactly the non-Pending/Running variants, which is what
        // EvidenceStatus::is_terminal() says.
        let terminals_expected: Vec<String> = [
            EvidenceStatus::Passed,
            EvidenceStatus::Failed,
            EvidenceStatus::Neutral,
            EvidenceStatus::Skipped,
            EvidenceStatus::Cancelled,
            EvidenceStatus::TimedOut,
            EvidenceStatus::InfrastructureError,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(
            VERIFY_GATE.terminals,
            terminals_expected
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .as_slice()
        );
        let terminals: Vec<String> = VERIFY_GATE.terminals.iter().map(|s| (*s).to_string()).collect();
        for status in [EvidenceStatus::Pending, EvidenceStatus::Running] {
            assert!(!terminals.contains(&format!("{status:?}")));
        }
        for status in [
            EvidenceStatus::Passed,
            EvidenceStatus::Failed,
            EvidenceStatus::InfrastructureError,
        ] {
            assert!(terminals.contains(&format!("{status:?}")));
            assert!(status.is_terminal());
        }
    }

    /// The merge_candidate machine names every CandidateState variant, and only those.
    #[test]
    fn merge_candidate_names_are_the_candidate_state_variants() {
        let variants: Vec<String> = [
            CandidateState::Building,
            CandidateState::Built,
            CandidateState::Tested,
            CandidateState::Authorised,
            CandidateState::MergeAttempted,
            CandidateState::Merged,
            CandidateState::Failed,
            CandidateState::Stale,
        ]
        .iter()
        .map(|s| format!("{s:?}"))
        .collect();
        assert_eq!(
            MERGE_CANDIDATE.states,
            variants.iter().map(String::as_str).collect::<Vec<_>>().as_slice()
        );
    }

    /// Every transition's endpoints are declared states, the initial state is declared, and the
    /// initial state has an outgoing transition.
    #[test]
    fn every_machine_is_well_formed() {
        for machine in super::super::MACHINES {
            assert!(
                machine.states.contains(&machine.initial),
                "{}: initial not declared",
                machine.name
            );
            for state in machine.terminals {
                assert!(
                    machine.states.contains(state),
                    "{}: terminal {state} not declared",
                    machine.name
                );
            }
            for t in machine.transitions {
                assert!(
                    machine.states.contains(&t.from),
                    "{}: transition from undeclared {}",
                    machine.name,
                    t.from
                );
                assert!(
                    machine.states.contains(&t.to),
                    "{}: transition to undeclared {}",
                    machine.name,
                    t.to
                );
                assert!(
                    !machine.terminals.contains(&t.from),
                    "{}: transition leaves terminal {}",
                    machine.name,
                    t.from
                );
            }
            let outgoing: Vec<_> = machine
                .transitions
                .iter()
                .filter(|t| t.from == machine.initial)
                .collect();
            assert!(
                !outgoing.is_empty(),
                "{}: initial state has no outgoing transition",
                machine.name
            );
            // No duplicate (from, action, to).
            let mut seen = std::collections::BTreeSet::new();
            for t in machine.transitions {
                assert!(
                    seen.insert((t.from, t.action, t.to)),
                    "{}: duplicate transition",
                    machine.name
                );
            }
            // Declared invariant names are valid TLA+ identifiers.
            for invariant in machine.invariants {
                assert!(
                    invariant
                        .name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                        && invariant.name.starts_with(|c: char| c.is_ascii_alphabetic()),
                    "{}: invariant {} is not a TLA+ identifier",
                    machine.name,
                    invariant.name
                );
            }
        }
    }
}
