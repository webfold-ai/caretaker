//! Host capability probing. Adapted from cirun-agent's `bootstrap::get_agent_info`'s `sysinfo`
//! usage (see `THIRD-PARTY-NOTICES.md`) — cpu/memory read at startup, combined with the
//! registered executor kinds, to build the [`runner_protocol::RunnerCapabilities`] a daemon
//! advertises to the control plane.

use runner_protocol::RunnerCapabilities;
use sysinfo::System;

/// Probe this host's CPU/memory and combine with `runner_id`/`executors` into a
/// [`RunnerCapabilities`]. `executors` should be `registry.kinds()` — see
/// `crate::registry::ExecutorRegistry::kinds`.
#[must_use]
pub fn probe(runner_id: String, executors: Vec<String>) -> RunnerCapabilities {
    let sys = System::new_all();
    const BYTES_PER_GB: u64 = 1024 * 1024 * 1024;
    RunnerCapabilities {
        runner_id,
        executors,
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores: u32::try_from(sys.cpus().len()).unwrap_or(u32::MAX),
        memory_gb: u32::try_from(sys.total_memory() / BYTES_PER_GB).unwrap_or(u32::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_reports_a_nonzero_cpu_count_and_carries_through_the_given_fields() {
        let caps = probe("runner-1".to_string(), vec!["oci".to_string()]);
        assert_eq!(caps.runner_id, "runner-1");
        assert_eq!(caps.executors, vec!["oci".to_string()]);
        assert!(
            caps.cpu_cores > 0,
            "a real host always has at least one CPU"
        );
        assert!(!caps.os.is_empty());
        assert!(!caps.arch.is_empty());
    }
}
