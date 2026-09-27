//! faultbox-spin: Fermyon Spin chaos via the Spin supervisor API.
//!
//! Implemented as the `SpinInstanceKill` toxic kind. The toxic's
//! `spin_app_id` attribute names the target app (the app id from the
//! `spin.toml` manifest).

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct SpinInstanceKillToxic {
    pub app_id: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for SpinInstanceKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::SpinInstanceKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(5)
    }
}

/// `POST {SPIN_API}/v1/apps/{app_id}/restart` — ask the Spin
/// supervisor to evict in-flight instances of `app_id`.
pub async fn restart_app(api: &str, app_id: &str) -> anyhow::Result<()> {
    let url = format!("{}/v1/apps/{}/restart", api, app_id);
    let resp = transport::http_client::Client::new().post(&url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("spin restart_app failed: {}", resp.status());
    }
    Ok(())
}

/// `DELETE {SPIN_API}/v1/apps/{app_id}/instances/{instance_id}` —
/// terminate a single running instance.
pub async fn kill_instance(api: &str, app_id: &str, instance_id: &str) -> anyhow::Result<()> {
    let url = format!("{}/v1/apps/{}/instances/{}", api, app_id, instance_id);
    let resp = transport::http_client::Client::new().delete(&url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("spin kill_instance failed: {}", resp.status());
    }
    Ok(())
}
