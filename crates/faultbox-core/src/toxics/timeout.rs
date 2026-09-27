//! Timeout toxic: close any connection idle for more than `timeout_ms`.

use crate::toxic::ToxicImpl;
use crate::toxic::ToxicKind;
use async_trait::async_trait;

pub struct TimeoutToxic {
    pub timeout_ms: u64,
}

#[async_trait]
impl ToxicImpl for TimeoutToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::Timeout }
    /// The proxy's tokio read timeout is set to this value.
    fn latency(&self, _rng: &mut impl rand::Rng) -> std::time::Duration {
        std::time::Duration::from_millis(self.timeout_ms)
    }
}
