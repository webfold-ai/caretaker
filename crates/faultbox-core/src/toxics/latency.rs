//! Latency toxic: add `latency_ms ± jitter_ms` of delay to every byte.

use crate::toxic::ToxicImpl;
use crate::toxic::ToxicKind;
use async_trait::async_trait;
use rand::Rng;
use std::time::Duration;

pub struct LatencyToxic {
    pub latency_ms: u64,
    pub jitter_ms: u64,
}

#[async_trait]
impl ToxicImpl for LatencyToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::Latency }
    fn latency(&self, rng: &mut impl Rng) -> Duration {
        let jitter: i64 = if self.jitter_ms > 0 {
            rng.gen_range(-(self.jitter_ms as i64)..=(self.jitter_ms as i64))
        } else {
            0
        };
        let total = (self.latency_ms as i64 + jitter).max(0) as u64;
        Duration::from_millis(total)
    }
}
