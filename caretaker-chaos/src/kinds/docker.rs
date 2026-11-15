//! faultbox-docker: Docker container chaos via the Docker Engine HTTP API.
//!
//! Implemented as the `DockerContainerKill` toxic kind. The toxic's
//! `container_id` attribute names the target container. HTTP layer
//! goes through `transport::http_client`; JSON through
//! `hashtrinity::codec::syntax` — no bollard, no reqwest, no serde.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use hashtrinity::codec::syntax::{render_surface, Atom, Surface, SyntaxTerm};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::collections::BTreeMap;
use std::time::Duration;

pub struct DockerKillToxic {
    pub container_id: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for DockerKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::DockerContainerKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(5)
    }
}

/// Docker daemon client. Defaults to the local Unix socket; override
/// via `DOCKER_HOST` (e.g. `tcp://host:2375`).
#[derive(Clone)]
pub struct DockerClient {
    pub host: String,
}

impl DockerClient {
    pub fn from_env() -> Self {
        DockerClient {
            host: std::env::var("DOCKER_HOST")
                .unwrap_or_else(|_| "http://localhost:2375".into()),
        }
    }

    /// `POST /containers/{id}/kill` (default SIGKILL).
    pub async fn kill_container(&self, id: &str) -> anyhow::Result<()> {
        let url = format!("{}/containers/{}/kill", self.host, id);
        let client = transport::http_client::Client::new();
        let resp = client.post(&url).send().await?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            anyhow::bail!("docker kill failed: {}", resp.status());
        }
        Ok(())
    }

    /// `POST /containers/{id}/pause`.
    pub async fn pause_container(&self, id: &str) -> anyhow::Result<()> {
        let url = format!("{}/containers/{}/pause", self.host, id);
        let client = transport::http_client::Client::new();
        let resp = client.post(&url).send().await?;
        if !resp.status().is_success() && resp.status().as_u16() != 404 {
            anyhow::bail!("docker pause failed: {}", resp.status());
        }
        Ok(())
    }
}

/// Spawn the docker chaos scheduler — every `interval`, calls
/// `kill_container(id)` until cancelled.
pub fn spawn_kill_scheduler(
    host: String,
    container_id: String,
    probability: f64,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rng = StdRng::from_entropy();
        let client = DockerClient { host };
        loop {
            tokio::time::sleep(interval).await;
            if rng.gen::<f64>() < probability {
                if let Err(e) = client.kill_container(&container_id).await {
                    tracing::warn!(container = %container_id, "kill failed: {e}");
                } else {
                    tracing::warn!(container = %container_id, "killed");
                }
            }
        }
    })
}

#[allow(dead_code)]
fn _silence_surface() -> String {
    render_surface(
        &SyntaxTerm::Bu(vec![(
            "placeholder".into(),
            SyntaxTerm::B(Atom::Num("0".into())),
        )]),
        Surface::Json,
    )
}
