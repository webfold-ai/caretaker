//! faultbox-lxc: LXC / LXD container chaos via the LXD REST API.
//!
//! Implemented as the `LxcContainerKill` toxic kind. The toxic's
//! `container_id` attribute names the target container. HTTP layer
//! goes through `transport::http_client`. Set `LXD_HTTP_URL` to your
//! LXD endpoint (defaults to `https://127.0.0.1:8443/1.0`).

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct LxcKillToxic {
    pub container_id: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for LxcKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::LxcContainerKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(5)
    }
}

#[derive(Clone)]
pub struct LxdClient {
    pub base_url: String,
}

impl LxdClient {
    pub fn from_env() -> Self {
        LxdClient {
            base_url: std::env::var("LXD_HTTP_URL")
                .unwrap_or_else(|_| "https://127.0.0.1:8443/1.0".into()),
        }
    }

    /// `PUT /containers/{name}/state` with `{"action": "stop", "force": true}`.
    pub async fn stop_container(&self, name: &str) -> anyhow::Result<()> {
        let url = format!("{}/containers/{}/state", self.base_url, name);
        let body = br#"{"action":"stop","force":true}"#;
        let client = transport::http_client::Client::new();
        let resp = client.put(&url)
            .header("content-type", "application/json")
            .body_bytes(body.to_vec())
            .send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("LXD stop failed: {} {:?}", resp.status(), resp.text().await?);
        }
        Ok(())
    }

    /// `PUT /containers/{name}/state` with `{"action": "freeze"}`.
    pub async fn freeze_container(&self, name: &str) -> anyhow::Result<()> {
        let url = format!("{}/containers/{}/state", self.base_url, name);
        let body = br#"{"action":"freeze"}"#;
        let client = transport::http_client::Client::new();
        let resp = client.put(&url)
            .header("content-type", "application/json")
            .body_bytes(body.to_vec())
            .send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("LXD freeze failed: {}", resp.status());
        }
        Ok(())
    }
}
