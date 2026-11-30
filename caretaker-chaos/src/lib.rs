//! `caretaker-chaos`: the chaos substrate merged from `webfold-ai/faultbox`.
//!
//! * **Data plane** ([`proxy`]): a TCP proxy that delays, throttles, resets or stalls bytes according to
//!   a stack of [`Toxic`]s (latency, jitter, bandwidth, reset_peer, timeout, slow_close).
//! * **Control plane** ([`api`]): an axum REST API with the toxiproxy `8474` JSON shape, so existing
//!   recipes drop in. Optional bearer-token auth lives in [`auth`].
//! * **External targets** ([`kinds`]): fault kinds that act on a docker container, Proxmox VM, LXD
//!   container, Kubernetes pod, Spin app, arcbox profile or local process through those systems' HTTP APIs.
//! * **Target pool** ([`targets`]): which registered proxy a recipe hits (round-robin or random).
//! * **Peer serving** ([`overwatch`]): the control plane over any async byte stream.
//!
//! Libraries here never call `tokio::spawn`: connection handling is driven inside the future returned by
//! [`proxy::Proxy::serve`], and the binary decides where futures run (see [`api::Spawn`]).

#![forbid(unsafe_code)]

pub mod api;
pub mod auth;
pub mod error;
pub mod kinds;
pub mod overwatch;
pub mod proxy;
pub mod targets;
pub mod toxic;

pub use error::ChaosError;
pub use proxy::{Proxy, ProxyRegistry, ProxySpec};
pub use toxic::{Toxic, ToxicAttrs, ToxicKind};

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, ChaosError>;
