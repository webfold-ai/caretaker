//! Kubernetes pod chaos through the kube-apiserver REST API. The imported crate declared `kube` and
//! `k8s-openapi` but called neither; the one request it needs is a bearer-authenticated `DELETE`.

use super::{ensure_ok, http};
use crate::{ChaosError, Result};

/// The bearer token from `K8S_TOKEN`, the in-cluster service-account file, or the first `token:` line of
/// `~/.kube/config`.
pub fn bearer_token() -> Result<String> {
    if let Ok(t) = std::env::var("K8S_TOKEN") {
        return Ok(t);
    }
    if let Ok(t) = std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token") {
        return Ok(t.trim().to_string());
    }
    let home = std::env::var("HOME").map_err(|_| ChaosError::InvalidAttr("HOME not set".into()))?;
    let cfg = std::fs::read_to_string(format!("{home}/.kube/config"))?;
    cfg.lines()
        .find_map(|l| {
            l.trim_start()
                .strip_prefix("token:")
                .map(|t| t.trim().to_string())
        })
        .ok_or_else(|| ChaosError::InvalidAttr("no Kubernetes bearer token found".into()))
}

/// `DELETE /api/v1/namespaces/{namespace}/pods/{pod}`; a missing pod counts as already gone.
pub async fn delete_pod(api_server: &str, namespace: &str, pod: &str, token: &str) -> Result<()> {
    let url = format!(
        "{}/api/v1/namespaces/{namespace}/pods/{pod}",
        api_server.trim_end_matches('/')
    );
    let r = http()
        .delete(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| ChaosError::Target {
            target: "k8s",
            detail: e.to_string(),
        })?;
    ensure_ok("k8s", "delete_pod", r.status(), true)
}
