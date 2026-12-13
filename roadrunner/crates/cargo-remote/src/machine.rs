// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! The client-side job state machine of one `cargo remote` run, as a pure total function.
//!
//! This is the part that is formally checked: `proofs/JobMachine.lean` carries the full graph of
//! [`step`] (every state x event pair, rendered by [`lean_table`] and compared byte for byte by
//! `tests/proofs_gate.rs`), and the theorems in the same file are checked by the Lean kernel, with
//! the checked-in receipt in `proofs/RECEIPT`. Keep this module enum-only: no I/O, no allocation in
//! [`step`], no traits beyond derives, so the graph stays finite and exhaustively enumerable.
//!
//! What the machine models is what the client can observe on the lore-submit/lore-runner path
//! (`IotadbLeaseClient::submit_job`, then one `GET` of the result key per poll):
//!
//! ```text
//! Planned --ValidateOk--> Validated --SubmitOk--> Queued --PollEmpty--> Queued
//!    |                        |                     |--PollSucceeded--> Succeeded       (exit 0)
//!    +--ValidateErr--> Refused (2)                  |--PollFailed-----> JobFailed       (job's code, 1..=255)
//!                             +--SubmitErr--> TransportError (3)  <--PollTransportErr--|
//!                                                   +--DeadlinePassed-> TimedOut        (124)
//! ```
//!
//! What it does NOT model (server side, not observable by this client): the worker's `BLPOP`
//! claim, the lease, the executor's lifecycle. Those are lore-runner's and executor-microvm's.

/// Where one run is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    /// Nothing checked yet.
    Planned,
    /// The `JobSpec` passed `JobSpec::validate`.
    Validated,
    /// The signed spec is stored and its id is on the queue; the client is polling for a result.
    Queued,
    /// A verified result for this job id with outcome `Succeeded`.
    Succeeded,
    /// A verified result for this job id with any other outcome.
    JobFailed,
    /// The poll budget ran out with no result. Never a pass.
    TimedOut,
    /// Submit or a poll failed on the wire, or a result was malformed, unsigned or for another job.
    TransportError,
    /// The spec was invalid; nothing was submitted.
    Refused,
}

/// What the client observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event {
    ValidateOk,
    ValidateErr,
    SubmitOk,
    SubmitErr,
    /// A poll found no result yet.
    PollEmpty,
    /// A poll found a verified result for this job with outcome `Succeeded`.
    PollSucceeded,
    /// A poll found a verified result for this job with any other outcome.
    PollFailed,
    /// A poll failed on the wire, or the result did not verify, or named another job.
    PollTransportErr,
    /// The poll budget is spent.
    DeadlinePassed,
}

/// Every state, in declaration order. `ordinal` is an exhaustive match, so a new variant does not
/// compile until it is numbered, and `tests/proofs_gate.rs` fails until it is listed here.
pub const STATES: [State; 8] = [
    State::Planned,
    State::Validated,
    State::Queued,
    State::Succeeded,
    State::JobFailed,
    State::TimedOut,
    State::TransportError,
    State::Refused,
];

/// Every event, in declaration order (same rule as [`STATES`]).
pub const EVENTS: [Event; 9] = [
    Event::ValidateOk,
    Event::ValidateErr,
    Event::SubmitOk,
    Event::SubmitErr,
    Event::PollEmpty,
    Event::PollSucceeded,
    Event::PollFailed,
    Event::PollTransportErr,
    Event::DeadlinePassed,
];

impl State {
    #[must_use]
    pub const fn ordinal(self) -> usize {
        match self {
            State::Planned => 0,
            State::Validated => 1,
            State::Queued => 2,
            State::Succeeded => 3,
            State::JobFailed => 4,
            State::TimedOut => 5,
            State::TransportError => 6,
            State::Refused => 7,
        }
    }

    /// The constructor name the Lean model uses.
    #[must_use]
    pub const fn lean_name(self) -> &'static str {
        match self {
            State::Planned => "planned",
            State::Validated => "validated",
            State::Queued => "queued",
            State::Succeeded => "succeeded",
            State::JobFailed => "jobFailed",
            State::TimedOut => "timedOut",
            State::TransportError => "transportError",
            State::Refused => "refused",
        }
    }
}

impl Event {
    #[must_use]
    pub const fn ordinal(self) -> usize {
        match self {
            Event::ValidateOk => 0,
            Event::ValidateErr => 1,
            Event::SubmitOk => 2,
            Event::SubmitErr => 3,
            Event::PollEmpty => 4,
            Event::PollSucceeded => 5,
            Event::PollFailed => 6,
            Event::PollTransportErr => 7,
            Event::DeadlinePassed => 8,
        }
    }

    #[must_use]
    pub const fn lean_name(self) -> &'static str {
        match self {
            Event::ValidateOk => "validateOk",
            Event::ValidateErr => "validateErr",
            Event::SubmitOk => "submitOk",
            Event::SubmitErr => "submitErr",
            Event::PollEmpty => "pollEmpty",
            Event::PollSucceeded => "pollSucceeded",
            Event::PollFailed => "pollFailed",
            Event::PollTransportErr => "pollTransportErr",
            Event::DeadlinePassed => "deadlinePassed",
        }
    }
}

/// The transition function. `None` means the event is not accepted in that state; the driver
/// treats that as its own bug, never as a pass.
#[must_use]
pub const fn step(s: State, e: Event) -> Option<State> {
    match (s, e) {
        (State::Planned, Event::ValidateOk) => Some(State::Validated),
        (State::Planned, Event::ValidateErr) => Some(State::Refused),
        (State::Validated, Event::SubmitOk) => Some(State::Queued),
        (State::Validated, Event::SubmitErr) => Some(State::TransportError),
        (State::Queued, Event::PollEmpty) => Some(State::Queued),
        (State::Queued, Event::PollSucceeded) => Some(State::Succeeded),
        (State::Queued, Event::PollFailed) => Some(State::JobFailed),
        (State::Queued, Event::PollTransportErr) => Some(State::TransportError),
        (State::Queued, Event::DeadlinePassed) => Some(State::TimedOut),
        _ => None,
    }
}

/// True for the five end states.
#[must_use]
pub const fn is_terminal(s: State) -> bool {
    matches!(
        s,
        State::Succeeded
            | State::JobFailed
            | State::TimedOut
            | State::TransportError
            | State::Refused
    )
}

/// The process exit status of an end state; `None` for a state that is not an end state.
/// `JobFailed` is a placeholder 1 here; [`job_exit`] narrows it to the job's own code.
#[must_use]
pub const fn exit_code(s: State) -> Option<u8> {
    match s {
        State::Succeeded => Some(0),
        State::JobFailed => Some(1),
        State::Refused => Some(2),
        State::TransportError => Some(3),
        State::TimedOut => Some(124),
        State::Planned | State::Validated | State::Queued => None,
    }
}

/// The exit status for a failed job: its own exit code when that is in `1..=255`, else 1. Never 0,
/// so a failed job can never exit as a pass (`failExit_range` in the Lean model).
#[must_use]
pub const fn job_exit(code: i32) -> u8 {
    if code >= 1 && code <= 255 {
        code as u8
    } else {
        1
    }
}

/// Run `events` from `s` through [`step`]; `None` as soon as one is not accepted.
#[must_use]
pub fn run(s: State, events: &[Event]) -> Option<State> {
    events.iter().try_fold(s, |s, &e| step(s, e))
}

/// The Lean rendering of the whole graph of [`step`], [`is_terminal`] and [`exit_code`]: the text
/// between the GENERATED markers of `proofs/JobMachine.lean`. Every pair is written out, the
/// `None`s included, so the Lean `step` is the Rust `step` as a table, not a re-implementation.
#[must_use]
pub fn lean_table() -> String {
    let mut out = String::new();
    out.push_str("inductive State where\n");
    for s in STATES {
        out.push_str(&format!("  | {}\n", s.lean_name()));
    }
    out.push_str("  deriving DecidableEq, Repr\n\n");
    out.push_str("inductive Event where\n");
    for e in EVENTS {
        out.push_str(&format!("  | {}\n", e.lean_name()));
    }
    out.push_str("  deriving DecidableEq, Repr\n\n");
    out.push_str("def step : State → Event → Option State\n");
    for s in STATES {
        for e in EVENTS {
            let rhs = match step(s, e) {
                Some(t) => format!("some .{}", t.lean_name()),
                None => "none".to_owned(),
            };
            out.push_str(&format!(
                "  | .{}, .{} => {}\n",
                s.lean_name(),
                e.lean_name(),
                rhs
            ));
        }
    }
    out.push_str("\ndef isTerminal : State → Bool\n");
    for s in STATES {
        out.push_str(&format!("  | .{} => {}\n", s.lean_name(), is_terminal(s)));
    }
    out.push_str("\ndef exitCode : State → Option Nat\n");
    for s in STATES {
        let rhs = match exit_code(s) {
            Some(c) => format!("some {c}"),
            None => "none".to_owned(),
        };
        out.push_str(&format!("  | .{} => {}\n", s.lean_name(), rhs));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_complete_and_ordered() {
        for (i, s) in STATES.iter().enumerate() {
            assert_eq!(s.ordinal(), i, "{s:?}");
        }
        for (i, e) in EVENTS.iter().enumerate() {
            assert_eq!(e.ordinal(), i, "{e:?}");
        }
    }

    #[test]
    fn happy_path_exits_zero() {
        let end = run(
            State::Planned,
            &[
                Event::ValidateOk,
                Event::SubmitOk,
                Event::PollEmpty,
                Event::PollSucceeded,
            ],
        );
        assert_eq!(end, Some(State::Succeeded));
        assert_eq!(exit_code(State::Succeeded), Some(0));
    }

    #[test]
    fn job_exit_is_never_zero() {
        for c in [i32::MIN, -1, 0, 1, 101, 255, 256, i32::MAX] {
            assert_ne!(job_exit(c), 0, "{c}");
        }
        assert_eq!(job_exit(101), 101);
    }
}
