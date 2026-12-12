// SPDX-License-Identifier: MIT
//! Properties of the driver over the real machine, under Hegel and under proptest (the baseline),
//! each with a seeded-defect control that must be caught.
//!
//! One case = spec valid or not, submit ok or not, a poll budget, and a script of poll replies.
//! The oracle below computes the expected exit status from the case alone, without the machine,
//! so a wrong transition table cannot agree with it by construction.
//!
//! Pin the run for a gate: `HEGEL_DEFAULT_PROFILE=ci HEGEL_SEED=<n> HEGEL_TEST_CASES=<n>
//! HEGEL_DATABASE=disabled PROPTEST_CASES=<n> cargo test -p cargo-remote --test properties`.

use std::sync::Mutex;

use async_trait::async_trait;
use cargo_remote::driver::{drive_with, Budget, StepFn, Transport};
use cargo_remote::machine::{self, job_exit, Event, State};
use runner_protocol::{
    JobId, JobOutcome, JobResult, JobSpec, LeaseId, NetworkPolicy, ResourceLimits, SourceSpec,
    TrustClass,
};

#[derive(Debug, Clone)]
struct Case {
    valid: bool,
    submit_ok: bool,
    max_polls: u64,
    /// Each byte is one poll reply: `b % 5` 0 none yet, 1 succeeded, 2 failed with code `b as i32 - 100`,
    /// 3 succeeded but for another job, 4 a wire error. Past the end: none yet.
    script: Vec<u8>,
}

struct Scripted {
    me: JobId,
    submit_ok: bool,
    script: Vec<u8>,
    at: Mutex<usize>,
    submits: Mutex<u32>,
}

fn result(job_id: JobId, outcome: JobOutcome) -> JobResult {
    let now = chrono::Utc::now();
    JobResult {
        job_id,
        lease_id: LeaseId::new(),
        outcome,
        started_at: now,
        finished_at: now,
        output: None,
    }
}

#[async_trait]
impl Transport for Scripted {
    async fn submit(&self, _spec: &JobSpec) -> Result<(), String> {
        *self.submits.lock().unwrap() += 1;
        if self.submit_ok {
            Ok(())
        } else {
            Err("refused".into())
        }
    }
    async fn poll(&self, _job_id: &str) -> Result<Option<JobResult>, String> {
        let mut at = self.at.lock().unwrap();
        let b = self.script.get(*at).copied();
        *at += 1;
        match b.map(|b| (b % 5, b)) {
            None | Some((0, _)) => Ok(None),
            Some((1, _)) => Ok(Some(result(self.me, JobOutcome::Succeeded))),
            Some((2, b)) => Ok(Some(result(
                self.me,
                JobOutcome::Failed {
                    exit_code: i32::from(b) - 100,
                },
            ))),
            Some((3, _)) => Ok(Some(result(JobId::new(), JobOutcome::Succeeded))),
            Some(_) => Err("wire".into()),
        }
    }
}

fn spec(valid: bool) -> JobSpec {
    JobSpec {
        job_id: JobId::new(),
        executor: "microvm".into(),
        image: if valid { "m1-8g".into() } else { String::new() },
        command: vec!["cargo".into(), "build".into()],
        env: vec![],
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(60),
        source: Some(SourceSpec {
            repo_url: "https://forge.example/o/r.git".into(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
            subdir: String::new(),
        }),
    }
}

/// The expected exit status, from the case alone.
fn oracle(c: &Case) -> u8 {
    if !c.valid {
        return 2;
    }
    if !c.submit_ok {
        return 3;
    }
    for i in 0..usize::try_from(c.max_polls).unwrap() {
        match c.script.get(i).map(|b| (b % 5, *b)) {
            None | Some((0, _)) => continue,
            Some((1, _)) => return 0,
            Some((2, b)) => return job_exit(i32::from(b) - 100),
            Some(_) => return 3,
        }
    }
    124
}

/// The property. `Err` names the first broken clause.
fn check(step: StepFn, c: &Case) -> Result<(), String> {
    let s = spec(c.valid);
    let t = Scripted {
        me: s.job_id,
        submit_ok: c.submit_ok,
        script: c.script.clone(),
        at: Mutex::new(0),
        submits: Mutex::new(0),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let o = rt.block_on(drive_with(
        step,
        &t,
        &s,
        Budget {
            max_polls: c.max_polls,
            interval: std::time::Duration::ZERO,
        },
    ));
    let want = oracle(c);
    if o.exit != want {
        return Err(format!(
            "exit {} != oracle {want} (state {:?}, trace {:?})",
            o.exit, o.state, o.trace
        ));
    }
    if o.polls > c.max_polls {
        return Err(format!("{} polls > budget {}", o.polls, c.max_polls));
    }
    if machine::run(State::Planned, &o.trace) != Some(o.state) {
        return Err(format!(
            "trace {:?} does not replay to {:?} on the real machine",
            o.trace, o.state
        ));
    }
    if (o.exit == 0) != (o.state == State::Succeeded) {
        return Err(format!("exit {} but state {:?}", o.exit, o.state));
    }
    let submits = *t.submits.lock().unwrap();
    if !c.valid && submits != 0 {
        return Err("an invalid spec was submitted".into());
    }
    if o.state == State::TimedOut && o.trace.last() != Some(&Event::DeadlinePassed) {
        return Err("timed out without DeadlinePassed".into());
    }
    Ok(())
}

/// The seeded defect: a failed job is taken as a pass.
fn defective_step(s: State, e: Event) -> Option<State> {
    match (s, e) {
        (State::Queued, Event::PollFailed) => Some(State::Succeeded),
        _ => machine::step(s, e),
    }
}

fn case_from(valid: bool, submit_ok: bool, polls: u8, script: Vec<u8>) -> Case {
    Case {
        valid,
        submit_ok,
        max_polls: u64::from(polls % 8) + 1,
        script,
    }
}

mod hegel_props {
    use super::*;
    use hegel::generators as gs;
    use hegel::TestCase;

    fn draw(tc: &TestCase) -> Case {
        case_from(
            tc.draw(gs::booleans()),
            tc.draw(gs::booleans()),
            tc.draw(gs::integers::<u8>()),
            tc.draw(gs::vecs(gs::integers::<u8>())),
        )
    }

    #[hegel::test]
    fn driver_matches_oracle(tc: TestCase) {
        let c = draw(&tc);
        if let Err(e) = check(machine::step, &c) {
            panic!("{e} for {c:?}");
        }
    }

    /// Control: Hegel must find the seeded defect (a failed job exiting 0).
    #[hegel::test]
    #[should_panic(expected = "oracle")]
    fn control_finds_failed_job_taken_as_pass(tc: TestCase) {
        let c = draw(&tc);
        if let Err(e) = check(defective_step, &c) {
            panic!("{e} for {c:?}");
        }
    }
}

mod proptest_props {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    fn cases() -> impl Strategy<Value = Case> {
        (
            any::<bool>(),
            any::<bool>(),
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..16),
        )
            .prop_map(|(v, s, p, sc)| case_from(v, s, p, sc))
    }

    proptest! {
        #[test]
        fn driver_matches_oracle(c in cases()) {
            prop_assert!(check(machine::step, &c).is_ok(), "{:?}", check(machine::step, &c));
        }
    }

    /// Control: proptest must find the seeded defect too, from a fixed seed.
    #[test]
    fn control_finds_failed_job_taken_as_pass() {
        let mut runner = TestRunner::new_with_rng(
            Config::default(),
            proptest::test_runner::TestRng::deterministic_rng(
                proptest::test_runner::RngAlgorithm::ChaCha,
            ),
        );
        let r = runner.run(&cases(), |c| {
            prop_assert!(check(defective_step, &c).is_ok());
            Ok(())
        });
        assert!(r.is_err(), "proptest missed the seeded defect");
    }
}

/// Every (state, event) pair: the driver never sees an end state accept an event.
#[test]
fn end_states_accept_nothing() {
    for s in machine::STATES {
        for e in machine::EVENTS {
            if machine::is_terminal(s) {
                assert_eq!(machine::step(s, e), None, "{s:?} {e:?}");
            }
        }
    }
}
