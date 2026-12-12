//! Caretaker's own state machines, as data, with three deterministic projections.
//!
//! ONE source of truth: every machine here is declared once as Rust data — states, the initial
//! state, the terminal states, the transitions (from, action, to) and the invariants everystate
//! must check. From that single model the module renders
//!
//! * a Mermaid `stateDiagram-v2` diagram ([`render_mermaid`]),
//! * a Graphviz dot graph ([`render_dot`]),
//! * a TLA+ module plus TLC config ([`render_tla`], [`render_cfg`]) that
//!   [`caretakerctl model-check`](../../../caretakerctl) feeds to the everystate model checker
//!   ([`check`]).
//!
//! A projection is a pure function of its input: two runs over the same machine are byte-identical.
//! All ordering comes from declaration order or from `BTreeMap`/`BTreeSet`; nothing reads the
//! clock, the file system or the environment.
//!
//! ## Where the machines come from
//!
//! [`machines`] declares caretaker's real lifecycle state machines, not invented ones:
//!
//! * `verify_gate` — [`caretaker_domain::evidence::EvidenceStatus`], the verify-gate evidence
//!   states (`Pending`/`Running` and the nine-state terminal set behind `is_terminal`).
//! * `merge_candidate` — [`caretaker_merge::candidate::CandidateState`], the merge-candidate
//!   lifecycle the candidate engine drives (`Building` → `Built` → `Tested`/`Authorised` → …);
//!   the merge call itself belongs to the daemon behind a human approval.
//! * `remediation` — the shared bump/drift/plan/merge lifecycle every `caretakerctl` remediation
//!   subcommand runs (inspect → plan → apply → evidence, with `--dry-run` stopping at `Planned`).
//!
//! ## Provenance
//!
//! The Mermaid emission conventions (the `stateDiagram-v2` header, `state "label" as SN` aliasing,
//! the `[*] --> S0` initial marker, `A --> B: Action` transition labels, and the generated-from
//! header comment) are lifted from its-brilliant/tla-diagram, Apache-2.0, © 2026 Brilliant
//! (https://github.com/its-brilliant/tla-diagram); the notice is kept in NOTICE at the repository
//! root. everystate (MIT) and hegeltest (MIT) are dependencies of the check and the property
//! tests respectively; their notices are in NOTICE too.

#![forbid(unsafe_code)]

pub mod check;
pub mod dot;
pub mod machines;
pub mod mermaid;
pub mod tla;

#[cfg(test)]
mod properties;

use std::collections::BTreeSet;

/// One transition of a [`StateMachine`]: from a state, by an action, to a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Transition {
    pub from: &'static str,
    pub action: &'static str,
    pub to: &'static str,
}

/// One invariant of a [`StateMachine`] beyond `TypeOK` and `TerminalSticky`, which the TLA+
/// emitter derives from the machine itself. The kind is structured, not a TLA+ string: the
/// emitter renders the TLA+ body from it and the Rust-side property tests check the same data,
/// so the invariant has one source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invariant {
    pub name: &'static str,
    pub kind: InvariantKind,
}

/// The invariant forms the TLA+ emitter knows how to render. Both are state predicates over
/// `state` (the current machine state) and `prev` (the state before the last step, `"None"`
/// before any step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantKind {
    /// `state = "X" => prev = "Y"` (or `prev = "None"` when [`Self::from_prev`] is `None`):
    /// `X` is only ever entered from `Y`, or only ever held before any step.
    EntryGuard {
        /// The state that may only be entered this way.
        state: &'static str,
        /// The only state it may be entered from; `None` means `"None"` (before any step).
        from_prev: Option<&'static str>,
    },
}

impl InvariantKind {
    /// The TLA+ state predicate for this invariant.
    pub fn tla_body(&self) -> String {
        match self {
            Self::EntryGuard { state, from_prev } => {
                let prev = from_prev
                    .map(|p| format!("\"{p}\""))
                    .unwrap_or_else(|| "\"None\"".to_owned());
                format!("state = \"{state}\" => prev = {prev}")
            }
        }
    }

    /// The Rust mirror: does this invariant hold if `to` is entered from `from`? The property
    /// tests apply it to every transition; the TLA+ check applies it to every reachable state.
    pub fn holds_on_step(&self, from: &str, to: &str) -> bool {
        match self {
            Self::EntryGuard { state, from_prev } => {
                if to != *state {
                    return true;
                }
                match from_prev {
                    Some(prev) => from == *prev,
                    None => from == "None",
                }
            }
        }
    }
}

/// A caretaker state machine: the model every projection renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateMachine {
    /// Machine name in caretaker's vocabulary (`verify_gate`); also the receipt and CLI name.
    pub name: &'static str,
    /// TLA+ module name (`VerifyGate`).
    pub module: &'static str,
    /// One-line human description, embedded in the emitted spec header.
    pub title: &'static str,
    /// Every state, in declaration order. The order is the render order.
    pub states: &'static [&'static str],
    /// The state every behaviour starts in.
    pub initial: &'static str,
    /// States no transition leaves. `TerminalSticky` pins them.
    pub terminals: &'static [&'static str],
    /// Every transition, in declaration order. The order is the render order.
    pub transitions: &'static [Transition],
    /// Invariants beyond the derived `TypeOK` and `TerminalSticky`.
    pub invariants: &'static [Invariant],
}

impl StateMachine {
    /// The `S<i>` alias Mermaid uses for state `i` (tla-diagram's convention).
    pub fn alias(&self, state: &str) -> String {
        let index = self
            .states
            .iter()
            .position(|s| *s == state)
            .unwrap_or_else(|| panic!("machine {} declares no state {state}", self.name));
        format!("S{index}")
    }

    /// The states reachable from [`StateMachine::initial`] by following declared transitions.
    pub fn reachable(&self) -> BTreeSet<&'static str> {
        let mut reachable: BTreeSet<&'static str> = BTreeSet::new();
        reachable.insert(self.initial);
        loop {
            let before = reachable.len();
            for t in self.transitions {
                if reachable.contains(t.from) {
                    reachable.insert(t.to);
                }
            }
            if reachable.len() == before {
                return reachable;
            }
        }
    }

    /// Every declared invariant name, in check order: the derived `TypeOK`, the machine's own
    /// invariants, then the derived `TerminalSticky` when the machine has terminal states.
    pub fn invariant_names(&self) -> Vec<&'static str> {
        let mut names = vec!["TypeOK"];
        names.extend(self.invariants.iter().map(|i| i.name));
        if !self.terminals.is_empty() {
            names.push("TerminalSticky");
        }
        names
    }
}

/// Every machine model_diagram declares, in render order.
pub const MACHINES: &[&StateMachine] = &[
    machines::VERIFY_GATE,
    machines::MERGE_CANDIDATE,
    machines::REMEDIATION,
];

/// Look a machine up by name (`verify_gate`, `merge_candidate`, `remediation`).
pub fn machine(name: &str) -> Option<&'static StateMachine> {
    MACHINES.iter().copied().find(|m| m.name == name)
}

/// Render the machine as GitHub-native Mermaid `stateDiagram-v2`.
pub fn render_mermaid(m: &StateMachine) -> String {
    mermaid::render(m)
}

/// Render the machine as a Graphviz dot graph.
pub fn render_dot(m: &StateMachine) -> String {
    dot::render(m)
}

/// Render the machine as a TLA+ module (the text `render_cfg`'s config checks).
pub fn render_tla(m: &StateMachine) -> String {
    tla::render_module(m)
}

/// Render the TLC config that checks the module [`render_tla`] emitted.
pub fn render_cfg(m: &StateMachine) -> String {
    tla::render_config(m)
}
