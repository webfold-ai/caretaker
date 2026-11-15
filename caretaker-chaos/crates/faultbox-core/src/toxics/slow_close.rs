//! Slow-close toxic: hold the TCP close handshake for `latency_ms`.

use crate::toxic::ToxicImpl;
use crate::toxic::ToxicKind;
use async_trait::async_trait;

pub struct SlowCloseToxic {
    pub delay_ms: u64,
}

#[async_trait]
impl ToxicImpl for SlowCloseToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::SlowClose }
    fn latency(&self, _rng: &mut impl rand::Rng) -> std::time::Duration {
        std::time::Duration::from_millis(self.delay_ms)
    }
}
