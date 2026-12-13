// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! Drives one run through [`crate::machine`] against a [`Transport`]. Every state change goes
//! through the step function it is given (the real [`crate::machine::step`] in production, a
//! seeded defect in the control test), so the trace it returns is a trace of that machine.
//!
//! Replaces upstream's `rsync` + `ssh -t ... cargo` + `rsync` back (upstream `src/main.rs`): the
//! source travels by commit inside the `JobSpec`, the command runs in a lore-runner executor, and
//! the answer is a signed `JobResult`.

use std::time::Duration;

use async_trait::async_trait;
use runner_protocol::{JobOutcome, JobResult, JobSpec};

use crate::machine::{self, Event, State};

/// The two things the client does on the wire. [`IotadbTransport`] is the real one.
#[async_trait]
pub trait Transport {
    /// Store the signed spec and queue its id.
    async fn submit(&self, spec: &JobSpec) -> Result<(), String>;
    /// One look for this job's verified result: `Ok(None)` when there is none yet.
    async fn poll(&self, job_id: &str) -> Result<Option<JobResult>, String>;
}

/// How long to wait, in polls (deterministic, so the property tests need no clock).
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// At most this many polls; then `DeadlinePassed`. At least 1.
    pub max_polls: u64,
    /// Sleep between two empty polls.
    pub interval: Duration,
}

impl Budget {
    /// `timeout / interval` polls, at least 1.
    #[must_use]
    pub fn from_timeout(timeout: Duration, interval: Duration) -> Self {
        let per = interval.as_millis().max(1);
        let max_polls = u64::try_from(timeout.as_millis() / per)
            .unwrap_or(u64::MAX)
            .max(1);
        Self {
            max_polls,
            interval,
        }
    }
}

/// What one run came to.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub state: State,
    /// Every event, in order. `machine::run(Planned, &trace) == Some(state)` for the real machine.
    pub trace: Vec<Event>,
    pub polls: u64,
    pub submitted: bool,
    pub result: Option<JobResult>,
    /// The process exit status (see [`machine::exit_code`] and [`machine::job_exit`]).
    pub exit: u8,
}

/// The step function the driver uses; [`machine::step`] in production.
pub type StepFn = fn(State, Event) -> Option<State>;

/// Run `spec` to an end state with the real machine.
pub async fn drive<T: Transport + Sync>(t: &T, spec: &JobSpec, budget: Budget) -> Outcome {
    drive_with(machine::step, t, spec, budget).await
}

/// Run `spec` to an end state with `step`. An event the machine does not accept ends the run as
/// `TransportError` (exit 3): an internal inconsistency is never reported as a pass.
pub async fn drive_with<T: Transport + Sync>(
    step: StepFn,
    t: &T,
    spec: &JobSpec,
    budget: Budget,
) -> Outcome {
    let mut o = Outcome {
        state: State::Planned,
        trace: Vec::new(),
        polls: 0,
        submitted: false,
        result: None,
        exit: 0,
    };
    let id = spec.job_id.to_string();
    let advance = |o: &mut Outcome, e: Event| -> bool {
        o.trace.push(e);
        match step(o.state, e) {
            Some(next) => {
                o.state = next;
                true
            }
            None => {
                o.state = State::TransportError;
                false
            }
        }
    };

    let e = if spec.validate().is_ok() {
        Event::ValidateOk
    } else {
        Event::ValidateErr
    };
    if advance(&mut o, e) && o.state == State::Validated {
        o.submitted = true;
        let e = if t.submit(spec).await.is_ok() {
            Event::SubmitOk
        } else {
            Event::SubmitErr
        };
        advance(&mut o, e);
    }
    while o.state == State::Queued {
        if o.polls >= budget.max_polls.max(1) {
            advance(&mut o, Event::DeadlinePassed);
            break;
        }
        o.polls += 1;
        let e = match t.poll(&id).await {
            Ok(None) => Event::PollEmpty,
            Ok(Some(r)) if r.job_id != spec.job_id => Event::PollTransportErr,
            Ok(Some(r)) => {
                let e = if matches!(r.outcome, JobOutcome::Succeeded) {
                    Event::PollSucceeded
                } else {
                    Event::PollFailed
                };
                o.result = Some(r);
                e
            }
            Err(_) => Event::PollTransportErr,
        };
        if !advance(&mut o, e) {
            break;
        }
        if o.state == State::Queued && !budget.interval.is_zero() {
            tokio::time::sleep(budget.interval).await;
        }
    }
    o.exit = match (o.state, &o.result) {
        (
            State::JobFailed,
            Some(JobResult {
                outcome: JobOutcome::Failed { exit_code },
                ..
            }),
        ) => machine::job_exit(*exit_code),
        (s, _) => machine::exit_code(s).unwrap_or(3),
    };
    o
}

/// The lore-submit transport: `IotadbLeaseClient::submit_job`, then one `GET` of the signed result
/// key per poll (`await_result` with a zero timeout makes exactly one `GET`).
pub struct IotadbTransport(pub lease_client_iotadb::IotadbLeaseClient);

#[async_trait]
impl Transport for IotadbTransport {
    async fn submit(&self, spec: &JobSpec) -> Result<(), String> {
        self.0.submit_job(spec).await.map_err(|e| e.to_string())
    }

    async fn poll(&self, job_id: &str) -> Result<Option<JobResult>, String> {
        match self
            .0
            .await_result(job_id, Duration::ZERO, Duration::ZERO)
            .await
        {
            Ok(r) => Ok(Some(r)),
            Err(lease_client_iotadb::AwaitResultError::TimedOut(_)) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
}
