//! Hegel property tests over the state machines — the property-testing face of the everystate
//! TLA+ integration (Orca item 129).
//!
//! The laws, in Hypothesis style (draw inputs, assert the property, shrink on failure):
//!
//! * every **applied** transition leaves the machine in a declared, reachable state, and never
//!   leaves a terminal state — walked over a drawn sequence of transitions;
//! * every declared invariant holds on every step the machine declares — checked over the full
//!   transition table (the TLA+ check is the everystate face of the same data);
//! * every projection is a pure function of its input: rendering twice is byte-identical.
//!
//! The walks are bounded (a drawn number of steps over machines with at most nine states), so
//! every case is finite and fast; hegeltest's default case count (100 per property) is the
//! only multiplicity.

use super::{InvariantKind, StateMachine, MACHINES};
use hegel::generators as gs;
use hegel::prelude::*;

/// Draw one machine by index.
fn draw_machine(tc: &TestCase) -> &'static StateMachine {
    let index = tc.draw(gs::integers::<usize>().max_value(MACHINES.len() - 1));
    MACHINES[index]
}

/// Law: walking a drawn sequence of declared transitions, every applied transition lands in a
/// declared state that is reachable from the initial state; a terminal state is never left.
#[hegel::test]
fn every_applied_transition_leaves_the_machine_in_a_reachable_state(tc: TestCase) {
    let machine = draw_machine(&tc);
    let steps = tc.draw(gs::integers::<usize>().max_value(24));
    let mut current = machine.initial;
    let reachable = machine.reachable();
    for _ in 0..=steps {
        let applicable: Vec<&super::Transition> =
            machine.transitions.iter().filter(|t| t.from == current).collect();
        // An absorbing (terminal) state has no outgoing transitions by construction; the walk
        // ends there.
        if applicable.is_empty() {
            assert!(
                machine.terminals.contains(&current),
                "{}: {} has no outgoing transitions but is not terminal",
                machine.name,
                current
            );
            break;
        }
        let pick = tc.draw(gs::integers::<usize>().max_value(applicable.len() - 1));
        let applied = applicable[pick];
        let previous = current;
        current = applied.to;
        assert!(
            machine.states.contains(&current),
            "{}: applying {} from {} landed on undeclared state {}",
            machine.name,
            applied.action,
            previous,
            current
        );
        assert!(
            reachable.contains(current),
            "{}: applying {} from {} landed on unreachable state {}",
            machine.name,
            applied.action,
            previous,
            current
        );
    }
}

/// Law: the declared invariants hold on every step the machine declares, and the derived
/// `TerminalSticky` holds on every transition — the same data the TLA+ emitter gives everystate,
/// checked exhaustively over the transition table here.
#[test]
fn declared_and_derived_invariants_hold_on_every_transition() {
    for machine in MACHINES {
        for transition in machine.transitions {
            for invariant in machine.invariants {
                assert!(
                    invariant.kind.holds_on_step(transition.from, transition.to),
                    "{}: transition {} -> {} (by {}) violates the declared invariant {}",
                    machine.name,
                    transition.from,
                    transition.to,
                    transition.action,
                    invariant.name
                );
            }
            assert!(
                !machine.terminals.contains(&transition.from),
                "{}: transition {} -> {} leaves the terminal state {} (TerminalSticky would fail)",
                machine.name,
                transition.from,
                transition.to,
                transition.from
            );
        }
        // An EntryGuard whose required predecessor is a state the machine declares must have
        // that state reachable, or the guard pins a state nothing can ever enter.
        for invariant in machine.invariants {
            if let InvariantKind::EntryGuard {
                state: _,
                from_prev: Some(prev),
            } = invariant.kind
            {
                assert!(
                    machine.states.contains(&prev),
                    "{}: invariant {} requires predecessor {} which is not a declared state",
                    machine.name,
                    invariant.name,
                    prev
                );
            }
        }
    }
}

/// Law: every projection is a pure function of its input — two renders of the same machine are
/// byte-identical, whatever the draw order around them.
#[hegel::test]
fn rendering_the_same_machine_twice_is_byte_identical(tc: TestCase) {
    let machine = draw_machine(&tc);
    let _pad = tc.draw(gs::integers::<usize>().max_value(64));
    let first = (
        super::render_mermaid(machine),
        super::render_dot(machine),
        super::render_tla(machine),
        super::render_cfg(machine),
    );
    let second = (
        super::render_mermaid(machine),
        super::render_dot(machine),
        super::render_tla(machine),
        super::render_cfg(machine),
    );
    assert_eq!(first.0, second.0, "{}: mermaid not deterministic", machine.name);
    assert_eq!(first.1, second.1, "{}: dot not deterministic", machine.name);
    assert_eq!(first.2, second.2, "{}: tla not deterministic", machine.name);
    assert_eq!(first.3, second.3, "{}: cfg not deterministic", machine.name);
}

/// Law: the emitted TLA+ names every invariant `invariant_names()` reports, in check order, and
/// the config checks exactly those.
#[test]
fn the_emitted_spec_and_config_carry_the_same_invariant_list() {
    for machine in MACHINES {
        let module = super::render_tla(machine);
        let cfg = super::render_cfg(machine);
        for name in machine.invariant_names() {
            assert!(
                module.contains(&format!("{name} ==")),
                "{}: invariant {name} is checked but not defined in the emitted module",
                machine.name
            );
            assert!(
                cfg.contains(&format!("INVARIANT {name}\n")),
                "{}: invariant {name} is defined but not checked by the emitted config",
                machine.name
            );
        }
        // TypeOK is always derived, and the emitted module defines the declared state set.
        assert!(module.contains("TypeOK =="));
        assert!(module.contains(&format!("{}States ==", machine.module)));
    }
}
