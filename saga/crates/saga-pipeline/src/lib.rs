//! The image-build -> deploy pipeline, as pure data and decisions.
//!
//! Everything here is deterministic and I/O-free so the same code runs in the worker, in
//! `deploy-api`'s webhook intake, in `edge-lb`'s rollout, and in tests. Actual work happens in
//! the runners; this crate decides *what* runs, *where*, and *what must be true before the next
//! step* (the invariants cited are from `hosting-runtime/docs/derived-invariants-temps-paas.md`).
//!
//! | Module | Decides | Invariants |
//! |---|---|---|
//! | [`lane`] | which execution backend builds/runs an artifact (youki default; docker, Kata, Firecracker, Cloud Hypervisor, hyperlight-unikraft, Spin/Wasm, LXC/QEMU on Proxmox) | INV-17 |
//! | [`build`] | the pinned build input ([`build::BuildSpec`]), its dedupe key, the publish gate on the output | INV-01, INV-04 |
//! | [`edge`] | the requests that drive `edge-lb`'s `/control/releases` API (stage, probe, rollback, retire) | INV-02, INV-03 |
//! | [`github`] | webhook signature check and event -> [`github::Trigger`] (production, preview, teardown, runner request) | INV-18 |
//! | [`intake`] | a webhook delivery -> start a run, tear down a preview, provision/release a runner, or ignore (registered projects only) | INV-18 |
//! | [`jobs`] | a run request -> the lore-runner job that builds it | INV-01 |
//! | [`preview`] | DNS-safe, collision-free preview hostnames and the 7-day TTL | INV-19 |
//! | [`alias`] | environment alias table: promote and rollback as an append-only, replayable flip | INV-02, INV-03 |
//! | [`run`] | the stage machine with approval and separation of duties | INV-05 |
//! | [`runner`] | cirun-style runner labels and lease wire types (lifecycle owned by fleet-lease) | INV-17, INV-19 |

pub mod alias;
pub mod build;
pub mod edge;
pub mod github;
pub mod intake;
pub mod jobs;
pub mod lane;
pub mod preview;
pub mod run;
pub mod runner;
