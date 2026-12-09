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
//! [`ports::Deployer`] is the seam to wherever workloads run: [`docker_deployer::DockerDeployer`]
//! runs the pinned image on a Docker host, [`ports::StaticDeployer`] serves operator-provided
//! targets, and [`ports::NoDeployer`] fails loudly. There is no deployer for Proxmox, Kata or
//! microVM hosts yet.

pub mod docker_deployer;
pub mod driver;
pub mod edge_http;
#[cfg(feature = "iotadb")]
pub mod iotadb;
pub mod leases;
pub mod ports;
pub mod pr_gate;
pub mod server;
pub mod status_github;
pub mod store;
