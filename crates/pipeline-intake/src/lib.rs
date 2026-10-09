//! `pipeline-intake`: GitHub webhook -> build job -> test -> deploy -> edge, with approval.
//!
//! The decisions are `saga-pipeline`'s (intake, run machine, jobs, edge requests). This crate is
//! the service that performs them:
//!
//! ```text
//! POST /webhooks/github --verify--> intake::handle --> Driver::start (plan + submit build job)
//!                                                          |
//!        lore-runner executes it (executor-buildkit)  <----+
//!                                                          v
//! Driver::drive: await result -> publish gate -> test job -> Deployer -> edge stage + probe
//!                -> verify -> [production: wait for POST /runs/{id}/approve] -> promote
//! ```
//!
//! Every outside system is a port in [`ports`] so the whole flow runs against fakes in tests.
//! The one port with no real implementation is [`ports::Deployer`], the seam to wherever
//! workloads actually run; [`ports::StaticDeployer`] serves operator-provided targets and
//! [`ports::NoDeployer`] fails loudly.

pub mod driver;
pub mod edge_http;
pub mod ports;
#[cfg(feature = "sangdb")]
pub mod sangdb;
pub mod server;
pub mod store;
