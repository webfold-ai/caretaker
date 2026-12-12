//! Executor lookup by wire-name kind. Adapted from cirun-agent's `Registry`
//! (`src/executor/registry.rs` — see `THIRD-PARTY-NOTICES.md`), simplified: cirun-agent's probes
//! the host at construction (Docker daemon reachability, OS-conditional meda/lume compilation);
//! this one is a plain map an executor is registered into explicitly at daemon startup, since
//! `runner-core` itself has no opinion on which executors exist or how to detect them — that's
//! each executor crate's own concern (`executor-oci` knows how to check Docker is reachable,
//! `runner-core` doesn't).

use std::collections::HashMap;

use crate::executor::SharedExecutor;

#[derive(Default)]
pub struct ExecutorRegistry {
    executors: HashMap<String, SharedExecutor>,
}

#[derive(Debug, thiserror::Error)]
#[error("executor {0:?} is not registered on this runner")]
pub struct ExecutorNotFound(pub String);

impl ExecutorRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `executor` under its own [`crate::Executor::kind`]. Later registrations for the
    /// same kind replace earlier ones (last write wins) — there is no legitimate reason for a
    /// single daemon to register two executors under the same wire name, so this is not treated
    /// as an error worth threading through every call site.
    pub fn register(&mut self, executor: SharedExecutor) {
        self.executors.insert(executor.kind().to_string(), executor);
    }

    pub fn get(&self, kind: &str) -> Result<SharedExecutor, ExecutorNotFound> {
        self.executors
            .get(kind)
            .cloned()
            .ok_or_else(|| ExecutorNotFound(kind.to_string()))
    }

    /// Wire names of every registered executor, sorted for deterministic output — sent as part of
    /// [`runner_protocol::RunnerCapabilities::executors`] so the control plane only ever offers a
    /// lease this runner can serve.
    #[must_use]
    pub fn kinds(&self) -> Vec<String> {
        let mut out: Vec<String> = self.executors.keys().cloned().collect();
        out.sort_unstable();
        out
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use runner_protocol::JobLease;

    use super::*;
    use crate::executor::{EventSink, Executor, ExecutorError, PreparedJob};

    struct FakeExecutor(&'static str);

    #[async_trait]
    impl Executor for FakeExecutor {
        fn kind(&self) -> &'static str {
            self.0
        }
        async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
            Ok(PreparedJob::new(lease.clone(), ()))
        }
        async fn run(
            &self,
            _prepared: &PreparedJob,
            _events: &dyn EventSink,
        ) -> Result<runner_protocol::JobResult, ExecutorError> {
            unimplemented!("not exercised by these tests")
        }
        async fn cleanup(&self, _prepared: PreparedJob) -> Result<(), ExecutorError> {
            Ok(())
        }
    }

    #[test]
    fn get_finds_a_registered_executor_by_kind() {
        let mut registry = ExecutorRegistry::new();
        registry.register(std::sync::Arc::new(FakeExecutor("oci")));
        assert!(registry.get("oci").is_ok());
    }

    #[test]
    fn get_reports_a_clear_error_for_an_unregistered_kind() {
        // Not `.expect_err(...)`: that requires the Ok type (`Arc<dyn Executor>`) to implement
        // `Debug`, which it deliberately doesn't (the trait carries no such bound).
        let registry = ExecutorRegistry::new();
        match registry.get("buildkit") {
            Err(e) => assert_eq!(e.0, "buildkit"),
            Ok(_) => panic!("expected an ExecutorNotFound error"),
        }
    }

    #[test]
    fn kinds_are_sorted_and_deduplicated_by_last_write() {
        let mut registry = ExecutorRegistry::new();
        registry.register(std::sync::Arc::new(FakeExecutor("oci")));
        registry.register(std::sync::Arc::new(FakeExecutor("buildkit")));
        assert_eq!(
            registry.kinds(),
            vec!["buildkit".to_string(), "oci".to_string()]
        );
    }
}
