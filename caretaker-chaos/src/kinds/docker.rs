//! Docker container chaos through the Docker Engine HTTP API (`DOCKER_HOST`, default `http://localhost:2375`).

use std::time::Duration;

use rand::Rng;

use super::{ensure_ok, http};
use crate::Result;

/// A docker daemon reachable over HTTP.
#[derive(Clone, Debug)]
pub struct DockerClient {
    pub host: String,
}

impl DockerClient {
    pub fn from_env() -> Self {
        DockerClient {
            host: std::env::var("DOCKER_HOST").unwrap_or_else(|_| "http://localhost:2375".into()),
        }
    }

    /// `POST /containers/{id}/kill` (SIGKILL). A missing container counts as already dead.
    pub async fn kill_container(&self, id: &str) -> Result<()> {
        self.post(id, "kill").await
    }

    /// `POST /containers/{id}/pause`.
    pub async fn pause_container(&self, id: &str) -> Result<()> {
        self.post(id, "pause").await
    }

    async fn post(&self, id: &str, action: &str) -> Result<()> {
        let url = format!("{}/containers/{id}/{action}", self.host.trim_end_matches('/'));
        let resp = http()
            .post(url)
            .send()
            .await
            .map_err(|e| crate::ChaosError::Target {
                target: "docker",
                detail: e.to_string(),
            })?;
        ensure_ok("docker", action, resp.status(), true)
    }
}

/// Every `interval`, kill `container_id` with `probability`. Runs until dropped.
pub async fn run_kill_scheduler(
    client: DockerClient,
    container_id: String,
    probability: f64,
    interval: Duration,
) {
    use rand::{rngs::StdRng, SeedableRng};
    let mut rng = StdRng::from_os_rng();
    loop {
        tokio::time::sleep(interval).await;
        if rng.random::<f64>() < probability {
            match client.kill_container(&container_id).await {
                Ok(()) => tracing::warn!(container = %container_id, "killed"),
                Err(e) => tracing::warn!(container = %container_id, "kill failed: {e}"),
            }
        }
    }
}
