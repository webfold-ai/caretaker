//! Bandwidth toxic: cap the per-proxy throughput at `rate_kbps` KB/s.

use crate::toxic::ToxicImpl;
use crate::toxic::ToxicKind;
use async_trait::async_trait;

pub struct BandwidthToxic {
    pub rate_kbps: u64,
}

#[async_trait]
impl ToxicImpl for BandwidthToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::Bandwidth }
    fn bandwidth_bps(&self) -> u64 { self.rate_kbps * 1024 }
}
