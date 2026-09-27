//! faultbox-arcbox: arcbox sandbox-level chaos.
//!
//! Implemented as the `ArcboxSandboxReset` toxic kind. The toxic's
//! `arcbox_profile` attribute names the active profile.
//!
//! Arcbox is the Ptyktos sandbox abstraction that wraps the
//! container / WASM / microsandbox boundary — chaos against the
//! sandbox boundary tests whether workloads recover from a forced
//! reset without leaking state.
//!
//! ## Operations
//!
//! - `reset(profile)` — terminate all running instances of `profile`
//!   and restore the last snapshot.
//! - `swap(from, to)` — atomically replace `from` with `to`'s
//!   sandbox view; tests whether in-flight state survives the swap.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct ArcboxResetToxic {
    pub profile: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for ArcboxResetToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::ArcboxSandboxReset }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(15)
    }
}

#[derive(Clone)]
pub struct ArcboxClient {
    pub api: String,
}

impl ArcboxClient {
    pub fn from_env() -> Self {
        ArcboxClient {
            api: std::env::var("ARCBOX_API")
                .unwrap_or_else(|_| "http://127.0.0.1:7700".into()),
        }
    }

    /// `POST {api}/v1/profiles/{profile}/reset`
    pub async fn reset(&self, profile: &str) -> anyhow::Result<()> {
        let url = format!("{}/v1/profiles/{}/reset", self.api, profile);
        let resp = transport::http_client::Client::new().post(&url).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("arcbox reset failed: {}", resp.status());
        }
        Ok(())
    }

    /// `POST {api}/v1/profiles/{from}/swap?to={to}`
    pub async fn swap(&self, from: &str, to: &str) -> anyhow::Result<()> {
        let url = format!("{}/v1/profiles/{}/swap?to={}", self.api, from, to);
        let resp = transport::http_client::Client::new().post(&url).send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("arcbox swap failed: {}", resp.status());
        }
        Ok(())
    }
}
