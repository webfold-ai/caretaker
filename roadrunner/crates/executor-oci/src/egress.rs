//! Per-job egress for `NetworkPolicy::Allowlist`: an `--internal` Docker network plus an
//! [`egress_proxy::Proxy`] bound on that network's gateway. The container can reach nothing else.

use std::net::SocketAddr;
use std::sync::Arc;

use egress_proxy::{ConnectionLog, Policy, Proxy};
use runner_core::ExecutorError;
use runner_protocol::JobId;

use crate::docker_cli::{self, EgressAttach};

/// Operator settings for job egress. Default: public destinations only.
#[derive(Clone, Default)]
pub struct EgressConfig {
    /// Let allowlisted names resolve to private/loopback addresses (a registry on the LAN).
    pub allow_private: bool,
    /// Where decisions are recorded. `None` means `tracing`.
    pub log: Option<Arc<dyn ConnectionLog>>,
}

impl std::fmt::Debug for EgressConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressConfig")
            .field("allow_private", &self.allow_private)
            .finish_non_exhaustive()
    }
}

pub(crate) struct EgressGuard {
    network: String,
    proxy: Proxy,
}

impl EgressGuard {
    pub(crate) async fn start(
        job: JobId,
        hosts: &[String],
        cfg: &EgressConfig,
    ) -> Result<Self, ExecutorError> {
        let mut policy =
            Policy::from_entries(hosts).map_err(|e| ExecutorError::InvalidSpec(e.to_string()))?;
        policy.allow_private = cfg.allow_private;
        let network = format!("lore-job-{job}");
        docker_cli::create_internal_network(&network)
            .await
            .map_err(|e| ExecutorError::PrepareFailed(e.to_string()))?;
        let started = async {
            let gateway = docker_cli::network_gateway(&network)
                .await
                .map_err(|e| e.to_string())?;
            let log: Arc<dyn ConnectionLog> = cfg
                .log
                .clone()
                .unwrap_or_else(|| Arc::new(egress_proxy::TracingLog));
            Proxy::start(SocketAddr::new(gateway, 0), policy, log, job.to_string())
                .await
                .map_err(|e| format!("egress proxy: {e}"))
        }
        .await;
        match started {
            Ok(proxy) => Ok(Self { network, proxy }),
            Err(e) => {
                let _ = docker_cli::remove_network(&network).await;
                Err(ExecutorError::PrepareFailed(e))
            }
        }
    }

    pub(crate) fn attach(&self) -> EgressAttach {
        EgressAttach {
            network: self.network.clone(),
            proxy_url: format!("http://{}", self.proxy.addr()),
        }
    }

    /// Stop the proxy and remove the network. Call after the container is gone.
    pub(crate) async fn stop(self) -> Result<(), ExecutorError> {
        self.proxy.shutdown();
        docker_cli::remove_network(&self.network)
            .await
            .map_err(|e| ExecutorError::CleanupFailed(e.to_string()))
    }
}
