//! LXD container chaos through the LXD REST API (`LXD_HTTP_URL`, default `https://127.0.0.1:8443/1.0`).

use serde_json::json;

use super::{ensure_ok, http};
use crate::{ChaosError, Result};

#[derive(Clone, Debug)]
pub struct LxdClient {
    pub base_url: String,
}

impl LxdClient {
    pub fn from_env() -> Self {
        LxdClient {
            base_url: std::env::var("LXD_HTTP_URL").unwrap_or_else(|_| "https://127.0.0.1:8443/1.0".into()),
        }
    }

    /// `PUT /containers/{name}/state` with `{"action":"stop","force":true}`.
    pub async fn stop_container(&self, name: &str) -> Result<()> {
        self.state(name, "stop", json!({"action": "stop", "force": true}))
            .await
    }

    /// `PUT /containers/{name}/state` with `{"action":"freeze"}`.
    pub async fn freeze_container(&self, name: &str) -> Result<()> {
        self.state(name, "freeze", json!({"action": "freeze"})).await
    }

    async fn state(&self, name: &str, action: &str, body: serde_json::Value) -> Result<()> {
        let url = format!("{}/containers/{name}/state", self.base_url.trim_end_matches('/'));
        let r = http()
            .put(url)
            .json(&body)
            .send()
            .await
            .map_err(|e| ChaosError::Target {
                target: "lxd",
                detail: e.to_string(),
            })?;
        ensure_ok("lxd", action, r.status(), false)
    }
}
