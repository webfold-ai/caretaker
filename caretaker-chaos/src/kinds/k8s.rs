//! faultbox-k8s: Kubernetes chaos via the kube-apiserver REST API.
//!
//! Implemented as the `K8sPodKill` toxic kind. The toxic's
//! `k8s_namespace` + `k8s_pod` attributes name the target. HTTP
//! layer through `transport::http_client`. Auth: bearer token from
//! `~/.kube/config` or in-cluster service-account token.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct K8sPodKillToxic {
    pub namespace: String,
    pub pod: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for K8sPodKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::K8sPodKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(10)
    }
}

/// Read the bearer token from `K8S_TOKEN` env, the in-cluster
/// service-account file, or `~/.kube/config` (last).
pub fn bearer_token() -> anyhow::Result<String> {
    if let Ok(t) = std::env::var("K8S_TOKEN") {
        return Ok(t);
    }
    if let Ok(t) = std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token") {
        return Ok(t.trim().to_string());
    }
    let home = std::env::var("HOME")?;
    let kubeconfig = std::fs::read_to_string(format!("{home}/.kube/config"))?;
    // Simple grep for `token:` line.
    for line in kubeconfig.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("token:") {
            return Ok(rest.trim().to_string());
        }
    }
    anyhow::bail!("no K8s bearer token found")
}

/// `DELETE /api/v1/namespaces/{ns}/pods/{pod}`.
pub async fn delete_pod(
    api_server: &str,
    namespace: &str,
    pod: &str,
    token: &str,
) -> anyhow::Result<()> {
    let url = format!(
        "{}/api/v1/namespaces/{}/pods/{}",
        api_server.trim_end_matches('/'),
        namespace,
        pod
    );
    let client = transport::http_client::Client::new();
    let resp = client.delete(&url)
        .header("authorization", format!("Bearer {token}"))
        .send().await?;
    if !resp.status().is_success() && resp.status().as_u16() != 404 {
        anyhow::bail!("k8s delete_pod failed: {}", resp.status());
    }
    Ok(())
}
