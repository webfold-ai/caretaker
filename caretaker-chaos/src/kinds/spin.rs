//! Fermyon Spin chaos through the Spin supervisor API.

use super::{ensure_ok, http};
use crate::{ChaosError, Result};

fn target(e: impl ToString) -> ChaosError {
    ChaosError::Target {
        target: "spin",
        detail: e.to_string(),
    }
}

/// `POST {api}/v1/apps/{app_id}/restart`: evict the in-flight instances of an app.
pub async fn restart_app(api: &str, app_id: &str) -> Result<()> {
    let r = http()
        .post(format!("{}/v1/apps/{app_id}/restart", api.trim_end_matches('/')))
        .send()
        .await
        .map_err(target)?;
    ensure_ok("spin", "restart_app", r.status(), false)
}

/// `DELETE {api}/v1/apps/{app_id}/instances/{instance_id}`: terminate one instance.
pub async fn kill_instance(api: &str, app_id: &str, instance_id: &str) -> Result<()> {
    let r = http()
        .delete(format!(
            "{}/v1/apps/{app_id}/instances/{instance_id}",
            api.trim_end_matches('/')
        ))
        .send()
        .await
        .map_err(target)?;
    ensure_ok("spin", "kill_instance", r.status(), false)
}
