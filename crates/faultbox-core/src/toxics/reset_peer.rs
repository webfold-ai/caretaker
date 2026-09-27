//! Reset-peer toxic: drop / RST the connection with probability `stream`.

use crate::toxic::ToxicImpl;
use crate::toxic::ToxicKind;
use async_trait::async_trait;
use rand::Rng;

pub struct ResetPeerToxic {
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for ResetPeerToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::ResetPeer }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
}
