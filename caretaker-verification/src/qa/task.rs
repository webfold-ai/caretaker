//! Enrollment guard around the native QA run.
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use caretaker_domain::task_qa::{
    TaskQaBinding, TaskQaError, TaskQaPublication, TaskQaPublisher, TaskQaReference, TaskQaTrust,
};
use caretaker_domain::{Digest, QaKind};
use chrono::{DateTime, Utc};
use thiserror::Error;

use super::{
    effective_policy_digest, run_qa_check, AcquisitionMode, QaCheckConfig, QaCheckContext, QaError,
};

/// Resolved by the enrolled host, including authorization for the executable
/// and effective policy. This type does not accept serialized request fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskQaSnapshot {
    pub binding: TaskQaBinding,
    pub qa_execution_id: TaskQaReference,
    pub publisher: TaskQaPublisher,
    pub executable: TaskQaReference,
    pub check_kind: QaKind,
    pub policy_digest: Digest,
    pub worktree: PathBuf,
    pub checkout_clean: bool,
    pub expires_at: DateTime<Utc>,
}

/// Hold the exclusive checkout until this handle is dropped. `current` rereads
/// host state, including whether the enrollment and execution remain authorized.
#[async_trait]
pub trait TaskQaLease: Send + Sync {
    async fn current(&self) -> Result<Option<TaskQaSnapshot>, TaskQaError>;
}

#[async_trait]
pub trait TaskQaAuthority: Send + Sync {
    /// Resolve the enrolled device/chat and reserve a unique QA execution.
    /// Refuse when checkout exclusion or change detection cannot be guaranteed.
    async fn reserve(
        &self,
        device: &TaskQaReference,
        chat: &TaskQaReference,
    ) -> Result<Option<Box<dyn TaskQaLease>>, TaskQaError>;
}

#[derive(Debug, Error)]
pub enum TaskQaRunError {
    #[error(transparent)]
    Authority(#[from] TaskQaError),
    #[error(transparent)]
    Check(#[from] QaError),
    #[error("task QA requires fresh report and manifest paths within its checkout")]
    FreshOutput,
}

/// Run the allowlisted executable under current enrollment. Return a document
/// for the existing artifact path, which must authenticate and publish it.
#[tracing::instrument(skip_all, err)]
pub async fn run_enrolled_qa_check(
    authority: Option<&dyn TaskQaAuthority>,
    trust: TaskQaTrust<'_>,
    device: &TaskQaReference,
    chat: &TaskQaReference,
    cfg: &QaCheckConfig,
    ctx: &QaCheckContext<'_>,
) -> Result<TaskQaPublication, TaskQaRunError> {
    let lease = authority
        .ok_or(TaskQaError::MissingAuthority)?
        .reserve(device, chat)
        .await?
        .ok_or(TaskQaError::MissingAuthority)?;
    let before = lease.current().await?.ok_or(TaskQaError::MissingAuthority)?;
    if !trust.permits(&before.publisher) {
        return Err(TaskQaError::Untrusted.into());
    }
    if !bound_context(&before, device, chat, cfg, ctx) {
        return Err(TaskQaError::InvalidBinding.into());
    }
    let start = Utc::now();
    if before.expires_at <= start {
        return Err(TaskQaError::NotCurrent.into());
    }
    fresh_output(&before.worktree, &cfg.report)?;
    if let Some(manifest) = &cfg.manifest {
        fresh_output(&before.worktree, manifest)?;
    }
    let check_ctx = QaCheckContext {
        workdir: &before.worktree,
        now: start,
        today: start.date_naive(),
        ..(*ctx).clone()
    };
    let run = run_qa_check(cfg, &check_ctx).await?.run;
    let after = lease.current().await?.ok_or(TaskQaError::MissingAuthority)?;
    let checked_at = Utc::now();
    if before != after || !after.checkout_clean {
        return Err(TaskQaError::InvalidBinding.into());
    }
    if after.expires_at <= checked_at {
        return Err(TaskQaError::NotCurrent.into());
    }
    Ok(TaskQaPublication {
        schema: 1,
        binding: after.binding,
        qa_execution_id: after.qa_execution_id,
        publisher: after.publisher,
        run_id: run.id,
        check_kind: run.kind,
        executable: after.executable,
        producer_version: run.producer_version,
        report_digest: run.report_digest,
        policy_digest: run.policy_digest,
        verdict: run.verdict,
        checked_at,
        expires_at: after.expires_at,
    })
}

fn bound_context(
    snapshot: &TaskQaSnapshot,
    device: &TaskQaReference,
    chat: &TaskQaReference,
    cfg: &QaCheckConfig,
    ctx: &QaCheckContext<'_>,
) -> bool {
    let binding = &snapshot.binding;
    snapshot.checkout_clean
        && snapshot.worktree.is_absolute()
        && snapshot.worktree.as_path() == ctx.workdir
        && binding.is_exact()
        && &binding.device_id == device
        && &binding.chat_id == chat
        && binding.repository_id == ctx.subject.repository_id
        && binding.head_sha == ctx.subject.head_sha
        && binding.branch().as_ref() == Some(ctx.branch)
        && cfg.mode == AcquisitionMode::Run
        && cfg.kind == snapshot.check_kind
        && cfg.executable.as_deref() == Some(snapshot.executable.as_str())
        && snapshot.policy_digest == effective_policy_digest(ctx.policy, ctx.suppressions)
}

fn fresh_output(worktree: &Path, relative: &str) -> Result<(), TaskQaRunError> {
    let relative = Path::new(relative);
    if relative.as_os_str().is_empty()
        || !relative.components().all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(TaskQaRunError::FreshOutput);
    }
    let root = worktree.canonicalize().map_err(|_| TaskQaRunError::FreshOutput)?;
    let output = root.join(relative);
    if !matches!(std::fs::symlink_metadata(&output), Err(error) if error.kind() == ErrorKind::NotFound) {
        return Err(TaskQaRunError::FreshOutput);
    }
    for ancestor in output.ancestors().skip(1) {
        match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata.is_dir() => {
                return ancestor
                    .canonicalize()
                    .ok()
                    .filter(|path| path.starts_with(&root))
                    .map(|_| ())
                    .ok_or(TaskQaRunError::FreshOutput);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            _ => return Err(TaskQaRunError::FreshOutput),
        }
    }
    Err(TaskQaRunError::FreshOutput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_producer_refuses_existing_or_escaping_output_paths() {
        let worktree = tempfile::tempdir().unwrap();
        let root = worktree.path();
        assert!(fresh_output(root, "reports/result.json").is_ok());
        assert!(matches!(fresh_output(root, "../result.json"), Err(TaskQaRunError::FreshOutput)));
        std::fs::write(root.join("old.json"), b"stale result").unwrap();
        assert!(matches!(fresh_output(root, "old.json"), Err(TaskQaRunError::FreshOutput)));
    }

    #[cfg(unix)]
    #[test]
    fn task_producer_refuses_a_missing_report_under_an_escaping_symlink() {
        let worktree = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir(other.path().join("nested")).unwrap();
        std::os::unix::fs::symlink(other.path(), worktree.path().join("linked")).unwrap();
        assert!(matches!(
            fresh_output(worktree.path(), "linked/nested/result.json"),
            Err(TaskQaRunError::FreshOutput)
        ));
    }
}
