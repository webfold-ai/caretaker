//! `caretaker-spbench`: benchmark runner and statistics, merged from `webfold-ai/spbench`.
//!
//! * [`stats`]: the statistics engine (bootstrap CIs, Welch t, change decision, Tukey outliers), seedable.
//! * [`runner`] and [`store`]: measure an external command, keep the run as JSON on disk, compare runs.
//! * [`tinybench`]: the in-code `bench_function` workflow with a persisted baseline per benchmark id.
//! * [`impurity`]: a fingerprint of what could have changed between two runs (kernel, binary, env).
//! * [`property`], [`experiment`], [`agent_trial`]: shrinkers, experiment arms and agent-trial state.
//!
//! The imported spbench also contained a bedrock-based web server and dashboard, a GitHub App OAuth and webhook
//! receiver, check-run publishing, a `sang` shell-out store and a hexis queue. Those are not here: caretaker
//! already has `caretaker-dashboard` and `caretaker-forge-github`, and bedrock and the `sang` binary are not
//! dependencies this repository may take.

#![forbid(unsafe_code)]

pub mod agent_trial;
pub mod experiment;
pub mod impurity;
pub mod property;
pub mod runner;
pub mod stats;
pub mod store;
pub mod tinybench;
