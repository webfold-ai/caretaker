//! faultbox-pve: Proxmox VE chaos via the PVE REST API.
//!
//! Implemented as the `PveVmKill` toxic kind. The toxic's `vmid`
//! attribute names the target VM. Operations:
//!
//! - `stop_vm(node, vmid)` — `POST /api2/json/nodes/{node}/qemu/{vmid}/status/stop`
//! - `snapshot_vm(node, vmid, snapname)` — `POST .../snapshot`
//! - `rollback_vm(node, vmid, snapname)` — `POST .../snapshot/{snapname}/rollback`
//!
//! Auth: Proxmox API token (`PVEAPIToken=user@realm!tokenid=secret`).
//! Set the env vars `PVE_API` (base URL), `PVE_TOKEN`, `PVE_NODE`.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct PveVmKillToxic {
    pub vmid: u64,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for PveVmKillToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::PveVmKill }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_secs(10)
    }
}

#[derive(Clone)]
pub struct PveClient {
    pub base: String,
    pub token: String,
    pub node: String,
}

impl PveClient {
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(PveClient {
            base: std::env::var("PVE_API")?,
            token: std::env::var("PVE_TOKEN")?,
            node: std::env::var("PVE_NODE")?,
        })
    }

    pub async fn stop_vm(&self, vmid: u64) -> anyhow::Result<()> {
        let url = format!(
            "{}/api2/json/nodes/{}/qemu/{}/status/stop",
            self.base, self.node, vmid
        );
        let client = transport::http_client::Client::new();
        let resp = client.post(&url)
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("PVE stop_vm failed: {}", resp.status());
        }
        Ok(())
    }

    pub async fn snapshot_vm(&self, vmid: u64, snapname: &str) -> anyhow::Result<()> {
        let url = format!(
            "{}/api2/json/nodes/{}/qemu/{}/snapshot",
            self.base, self.node, vmid
        );
        let client = transport::http_client::Client::new();
        let body = format!("snapname={}", urlencoding(snapname));
        let resp = client.post(&url)
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .header("content-type", "application/x-www-form-urlencoded")
            .body_bytes(body.into_bytes())
            .send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("PVE snapshot_vm failed: {}", resp.status());
        }
        Ok(())
    }

    pub async fn rollback_vm(&self, vmid: u64, snapname: &str) -> anyhow::Result<()> {
        let url = format!(
            "{}/api2/json/nodes/{}/qemu/{}/snapshot/{}/rollback",
            self.base, self.node, vmid, snapname
        );
        let client = transport::http_client::Client::new();
        let resp = client.post(&url)
            .header("Authorization", format!("PVEAPIToken={}", self.token))
            .send().await?;
        if !resp.status().is_success() {
            anyhow::bail!("PVE rollback_vm failed: {}", resp.status());
        }
        Ok(())
    }
}


fn urlencoding(s: &str) -> String {
    // minimal URL-encoder for the snapname form value — PVE API is
    // application/x-www-form-urlencoded for snapshot calls.
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
