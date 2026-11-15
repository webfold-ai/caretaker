//! faultbox-core: the chaos substrate.
//!
//! Two surfaces:
//! - **Data plane**: a TCP proxy that rewrites / delays / drops bytes
//!   according to a stack of `Toxic` impls (latency, jitter, reset_peer,
//!   timeout, bandwidth, slow_close). Same shape as toxiproxy, pure
//!   Rust on tokio.
//! - **Control plane**: a small axum REST API that registers proxies,
//!   attaches / detaches toxics, lists state. Same JSON shape as
//!   toxiproxy's `8474` endpoint for drop-in compatibility with existing
//!   recipes (`webfold-bench/docs/BREAKING-IT.md` uses this contract).
//!
//! ## Subsumption pattern
//!
//! Per `spbench`'s collapse convention (one Term at a different
//! applicative), each toxic is a single structural shape:
//!
//! ```text
//! Toxic = {
//!     name:        &'static str,
//!     kind:        ToxicKind,    // Latency | Bandwidth | ResetPeer | Timeout | SlowClose
//!     attributes:  ToxicAttrs,
//!     stream:      Probability,  // 0..=1, used by probabilistic toxics
//! }
//! ```
//!
//! The `kind` selects which applicative; `attributes` parameterises it;
//! `stream` is the per-byte / per-connection probability for the
//! probabilistic ones. Same pattern across all 11 faultbox crates —
//! docker, pve, lxc, k8s, spin, wasm, arcbox, microsandboxes, chaosmonkey
//! each add their own kind + applicative.

pub mod toxic;
pub mod toxics;
pub mod proxy;
pub mod api;
pub mod subsume;
pub mod error;

pub use toxic::{Toxic, ToxicKind, ToxicAttrs};
pub use proxy::{Proxy, ProxySpec, ProxyState, ToxicSpec};
pub use error::FaultboxError;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, FaultboxError>;
