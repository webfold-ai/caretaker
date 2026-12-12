//! `runner-core` — the lease protocol client side, job state machine, [`Executor`] trait, and the
//! runner daemon's lifecycle.
//!
//! ## Attribution
//!
//! The daemon lifecycle (persistent identity, host capability probe, poll → dispatch → drain
//! loop) and the [`Executor`] trait's *shape* (a small set of executor-supplied primitives behind
//! a larger shared orchestration method) are adapted from
//! [cirun-agent](https://github.com/cirunlabs/cirun-agent) (MIT, Copyright (c) 2021-2025 Cirun
//! Labs). Full attribution, and a precise account of what was kept vs. reshaped vs. dropped, is
//! in this workspace's `THIRD-PARTY-NOTICES.md` — read that before assuming any particular piece
//! here is either "basically cirun-agent" or "nothing like it." Neither is accurate; see the
//! notices file for the real boundary.
//!
//! The short version: cirun-agent provisions long-lived runner VMs/containers that themselves
//! register with GitHub/GitLab. This workspace's runners execute one leased job directly and
//! report a result — a different job, so the `Executor` primitives differ
//! (`prepare`/`run`/`cleanup` here vs. cirun-agent's `inspect`/`spawn`/`kill`/`list_owned`), while
//! the outer daemon scaffolding around whichever primitives an executor exposes is genuinely the
//! adapted part.

pub mod daemon;
pub mod docker_ref;
pub mod executor;
pub mod host_capabilities;
pub mod identity;
pub mod lease_client;
pub mod process;
pub mod registry;
pub mod source;
pub mod stdout_tail;
pub mod testing;

pub use daemon::{Daemon, DaemonError};
pub use executor::{
    EventSink, Executor, ExecutorError, NullEventSink, OutputStream, PreparedJob, SharedExecutor,
};
pub use identity::{load_or_create_runner_id, IdentityError};
pub use lease_client::{LeaseClient, LeaseClientError};
pub use registry::{ExecutorNotFound, ExecutorRegistry};
pub use stdout_tail::StdoutTail;
