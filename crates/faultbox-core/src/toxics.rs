//! Concrete toxic implementations — the six TCP/network toxics.
//!
//! Each is a small struct that implements `ToxicImpl`. The
//! `subsume` module glues them together as the structural-Term
//! representation consumed by `proxy::Proxy`.

pub mod latency;
pub mod bandwidth;
pub mod reset_peer;
pub mod timeout;
pub mod slow_close;

pub use latency::LatencyToxic;
pub use bandwidth::BandwidthToxic;
pub use reset_peer::ResetPeerToxic;
pub use timeout::TimeoutToxic;
pub use slow_close::SlowCloseToxic;
