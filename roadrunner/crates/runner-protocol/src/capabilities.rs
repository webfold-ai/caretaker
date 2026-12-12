//! What a runner daemon can do — sent to the control plane so it only ever offers a lease the
//! runner can actually execute. Adapted in spirit from cirun-agent's `AgentInfo`/executor-kind
//! advertisement (see `runner-core`'s crate doc for the full attribution); this is the wire shape
//! specifically, kept here rather than in `runner-core` because both a runner daemon and whatever
//! serves the control plane need to agree on it independently of any particular daemon
//! implementation.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerCapabilities {
    pub runner_id: String,
    /// Wire names of the executor kinds this runner has available, e.g. `["oci"]` or
    /// `["oci", "buildkit"]`. Not an enum here deliberately — `runner-protocol` doesn't know
    /// every executor kind that will ever exist (`executor-microvm`/`executor-agent` don't exist
    /// yet), so a closed enum would need editing here every time a new executor crate lands.
    pub executors: Vec<String>,
    pub os: String,
    pub arch: String,
    pub cpu_cores: u32,
    pub memory_gb: u32,
}

impl RunnerCapabilities {
    #[must_use]
    pub fn supports(&self, executor: &str) -> bool {
        self.executors.iter().any(|e| e == executor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(executors: &[&str]) -> RunnerCapabilities {
        RunnerCapabilities {
            runner_id: "runner-1".to_string(),
            executors: executors.iter().map(|s| s.to_string()).collect(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 4,
            memory_gb: 8,
        }
    }

    #[test]
    fn supports_finds_a_listed_executor() {
        assert!(caps(&["oci", "buildkit"]).supports("oci"));
    }

    #[test]
    fn supports_rejects_an_unlisted_executor() {
        assert!(!caps(&["oci"]).supports("buildkit"));
    }
}
