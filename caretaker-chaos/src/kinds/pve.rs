//! Proxmox VE chaos: stop, snapshot and roll back a QEMU VM through the PVE API
//! (`PVE_API`, `PVE_TOKEN` as `user@realm!token=secret`, `PVE_NODE`).

use super::{ensure_ok, http};
use crate::{ChaosError, Result};

#[derive(Clone, Debug)]
pub struct PveClient {
    pub base: String,
    pub token: String,
    pub node: String,
}

fn target(e: impl ToString) -> ChaosError {
    ChaosError::Target {
        target: "pve",
        detail: e.to_string(),
    }
}

impl PveClient {
    pub fn from_env() -> Result<Self> {
        let var = |k: &str| std::env::var(k).map_err(|_| ChaosError::InvalidAttr(format!("{k} not set")));
        Ok(PveClient {
            base: var("PVE_API")?,
            token: var("PVE_TOKEN")?,
            node: var("PVE_NODE")?,
        })
    }

    fn url(&self, vmid: u64, tail: &str) -> String {
        format!(
            "{}/api2/json/nodes/{}/qemu/{vmid}/{tail}",
            self.base.trim_end_matches('/'),
            self.node
        )
    }

    pub async fn stop_vm(&self, vmid: u64) -> Result<()> {
        let r = http()
            .post(self.url(vmid, "status/stop"))
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .send()
            .await
            .map_err(target)?;
        ensure_ok("pve", "stop_vm", r.status(), false)
    }

    pub async fn snapshot_vm(&self, vmid: u64, snapname: &str) -> Result<()> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("snapname", snapname)
            .finish();
        let r = http()
            .post(self.url(vmid, "snapshot"))
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(target)?;
        ensure_ok("pve", "snapshot_vm", r.status(), false)
    }

    pub async fn rollback_vm(&self, vmid: u64, snapname: &str) -> Result<()> {
        let tail = format!(
            "snapshot/{}/rollback",
            url::form_urlencoded::byte_serialize(snapname.as_bytes()).collect::<String>()
        );
        let r = http()
            .post(self.url(vmid, &tail))
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .send()
            .await
            .map_err(target)?;
        ensure_ok("pve", "rollback_vm", r.status(), false)
    }
}
