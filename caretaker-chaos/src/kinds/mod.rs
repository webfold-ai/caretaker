//! Fault kinds that act on something other than a TCP stream.
//!
//! Each module is a small client for one system (docker, Proxmox VE, LXD, Kubernetes, Spin, arcbox, local
//! processes) plus [`fire`], which maps a [`Toxic`] of that kind onto the right call. The nine per-kind
//! `ToxicImpl` structs of the imported crates were the same struct (a probability and a delay) nine times;
//! the probability now lives on [`Toxic::stream`] and the delay on the scheduler that calls [`fire`].
//!
//! Schedulers are plain async functions; the binary decides where they run.

pub mod arcbox;
pub mod chaosmonkey;
pub mod docker;
pub mod k8s;
pub mod lxc;
pub mod microsandboxes;
pub mod pve;
pub mod spin;
pub mod wasm;

use rand::RngCore;

use crate::toxic::{Toxic, ToxicKind};
use crate::{ChaosError, Result};

/// Shared HTTP client for the kinds.
pub(crate) fn http() -> reqwest::Client {
    reqwest::Client::new()
}

/// Turn a non-success response into a [`ChaosError::Target`]; `allow_404` treats "already gone" as success.
pub(crate) fn ensure_ok(
    target: &'static str,
    action: &str,
    status: reqwest::StatusCode,
    allow_404: bool,
) -> Result<()> {
    if status.is_success() || (allow_404 && status == reqwest::StatusCode::NOT_FOUND) {
        Ok(())
    } else {
        Err(ChaosError::Target {
            target,
            detail: format!("{action} failed: {status}"),
        })
    }
}

fn need<'a>(v: &'a Option<String>, what: &str) -> Result<&'a str> {
    v.as_deref()
        .ok_or_else(|| ChaosError::InvalidAttr(format!("{what} not set")))
}

/// Draw against `toxic.stream` and, when it fires, perform the fault. Returns whether it fired.
///
/// Network kinds are applied by the data plane, not here, and are rejected. The wasm kind is applied by the
/// embedder through [`wasm::HostCallBudget`], so firing it is also an error.
pub async fn fire(toxic: &Toxic, rng: &mut dyn RngCore) -> Result<bool> {
    if toxic.kind.is_network() {
        return Err(ChaosError::InvalidSpec(format!(
            "{} is applied by the proxy data plane",
            toxic.kind.wire_str()
        )));
    }
    if !toxic.fires(rng) {
        return Ok(false);
    }
    let a = &toxic.attributes;
    match toxic.kind {
        ToxicKind::DockerContainerKill => {
            docker::DockerClient::from_env()
                .kill_container(need(&a.container_id, "container_id")?)
                .await?
        }
        ToxicKind::PveVmKill => {
            pve::PveClient::from_env()?
                .stop_vm(
                    a.vmid
                        .ok_or_else(|| ChaosError::InvalidAttr("vmid not set".into()))?,
                )
                .await?
        }
        ToxicKind::LxcContainerKill => {
            lxc::LxdClient::from_env()
                .stop_container(need(&a.container_id, "container_id")?)
                .await?
        }
        ToxicKind::K8sPodKill => {
            let api =
                std::env::var("K8S_API").map_err(|_| ChaosError::InvalidAttr("K8S_API not set".into()))?;
            k8s::delete_pod(
                &api,
                need(&a.k8s_namespace, "k8s_namespace")?,
                need(&a.k8s_pod, "k8s_pod")?,
                &k8s::bearer_token()?,
            )
            .await?
        }
        ToxicKind::SpinInstanceKill => {
            let api =
                std::env::var("SPIN_API").map_err(|_| ChaosError::InvalidAttr("SPIN_API not set".into()))?;
            spin::restart_app(&api, need(&a.spin_app_id, "spin_app_id")?).await?
        }
        ToxicKind::ArcboxSandboxReset => {
            arcbox::ArcboxClient::from_env()
                .reset(need(&a.arcbox_profile, "arcbox_profile")?)
                .await?
        }
        ToxicKind::ChaosmonkeyProcessKill => {
            chaosmonkey::kill_matching(need(&a.process_pattern, "process_pattern")?).await?;
        }
        ToxicKind::MicrosandboxJail => {
            return Err(ChaosError::InvalidSpec(
                "microsandbox_jail needs a pid: call microsandboxes::kill_pid".into(),
            ));
        }
        ToxicKind::WasmTrapInject => {
            return Err(ChaosError::InvalidSpec(
                "wasm_trap_inject is applied by the embedder via wasm::HostCallBudget".into(),
            ));
        }
        ToxicKind::Latency
        | ToxicKind::Bandwidth
        | ToxicKind::ResetPeer
        | ToxicKind::Timeout
        | ToxicKind::SlowClose => {
            return Err(ChaosError::InvalidSpec("network kind".into()));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toxic::ToxicAttrs;
    use rand::{rngs::StdRng, SeedableRng};

    #[tokio::test]
    async fn network_kinds_are_rejected_and_probability_zero_never_fires() {
        let mut rng = StdRng::seed_from_u64(3);
        let net = Toxic {
            name: "n".into(),
            kind: ToxicKind::Latency,
            attributes: ToxicAttrs::default(),
            stream: 1.0,
        };
        assert!(fire(&net, &mut rng).await.is_err());
        let off = Toxic {
            name: "d".into(),
            kind: ToxicKind::DockerContainerKill,
            attributes: ToxicAttrs {
                container_id: Some("c".into()),
                ..Default::default()
            },
            stream: 0.0,
        };
        assert!(!fire(&off, &mut rng).await.unwrap());
    }
}
