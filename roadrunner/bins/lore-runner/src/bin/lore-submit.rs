//! `lore-submit`: put one `JobSpec` (JSON on stdin) on the lore-runner queue and wait for its `JobResult` (JSON on stdout).
//!
//! The same transport caretaker's remote verification backend uses (`IotadbLeaseClient::submit_job` and
//! `await_result`), as a command for operators and receipts.
//!
//! Configuration, all from the environment:
//! `LORE_IOTADB_ADDR` (default `127.0.0.1:6390`), `LORE_TASK_QUEUE` (default `tq`), `LORE_SIGNING_KEY_FILE` (the HMAC
//! key file, required; the key is never printed), `IOTADB_KEY_FILE` (the iotadb key file, if the server requires one) and
//! `LORE_SUBMIT_TIMEOUT_S` (default 1800). Exit status: 0 when the job succeeded, 1 otherwise, 2 on a usage error.

use std::io::Read;
use std::time::Duration;

use lease_client_iotadb::{read_key_file, IotadbConfig, IotadbLeaseClient};
use runner_protocol::{JobOutcome, JobSpec};
use runner_protocol::{SubmissionProject, SubmissionScope, SubmissionTenant};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::process::exit(match run().await {
        Ok(ok) => i32::from(!ok),
        Err(e) => {
            eprintln!("lore-submit: {e}");
            2
        }
    });
}

async fn run() -> Result<bool, String> {
    // Operator configuration is read independently of the workload JSON. Setting
    // one side without the other is an error, never an unowned fallback.
    let scope = submission_scope(
        operator_setting("LORE_SUBMISSION_TENANT")?,
        operator_setting("LORE_SUBMISSION_PROJECT")?,
    )?;
    let var = |k: &str, d: &str| {
        std::env::var(k)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| d.to_owned())
    };
    let key_file = std::env::var("LORE_SIGNING_KEY_FILE")
        .map_err(|_| "LORE_SIGNING_KEY_FILE is required".to_owned())?;
    let signing_key = read_key_file(&key_file)?.into_bytes();
    let timeout = Duration::from_secs(
        var("LORE_SUBMIT_TIMEOUT_S", "1800")
            .parse()
            .map_err(|_| "LORE_SUBMIT_TIMEOUT_S must be seconds")?,
    );
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("stdin: {e}"))?;
    let spec: JobSpec = serde_json::from_str(&input).map_err(|e| format!("JobSpec JSON: {e}"))?;
    spec.validate().map_err(|e| format!("invalid job: {e}"))?;
    let cfg = IotadbConfig::new(
        var("LORE_IOTADB_ADDR", "127.0.0.1:6390"),
        var("LORE_TASK_QUEUE", "tq"),
        signing_key,
    )
    .with_key_from_env()?;
    let client = IotadbLeaseClient::new(cfg);
    let job_id = if let Some(scope) = scope {
        let submission = client
            .submit_run(&spec, scope)
            .await
            .map_err(|e| format!("submit run: {e}"))?;
        eprintln!(
            "lore-submit: run binding {}",
            serde_json::to_string(&submission.run_binding).map_err(|e| e.to_string())?
        );
        submission.job.job_id
    } else {
        client
            .submit_job(&spec)
            .await
            .map_err(|e| format!("submit: {e}"))?;
        spec.job_id
    };
    eprintln!(
        "lore-submit: submitted job {} (executor {}, image {})",
        job_id, spec.executor, spec.image
    );
    let result = client
        .await_result(&job_id.to_string(), Duration::from_secs(1), timeout)
        .await
        .map_err(|e| format!("await: {e}"))?;
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|e| e.to_string())?
    );
    Ok(matches!(result.outcome, JobOutcome::Succeeded))
}

fn operator_setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} must contain a Unicode value"))
        }
    }
}

fn submission_scope(
    tenant: Option<String>,
    project: Option<String>,
) -> Result<Option<SubmissionScope>, String> {
    match (tenant, project) {
        (None, None) => Ok(None),
        (Some(tenant), Some(project)) => Ok(Some(SubmissionScope {
            tenant: SubmissionTenant::try_from(tenant).map_err(|e| e.to_string())?,
            project: SubmissionProject::try_from(project).map_err(|e| e.to_string())?,
        })),
        _ => Err(
            "LORE_SUBMISSION_TENANT and LORE_SUBMISSION_PROJECT must be set together".to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_requires_both_operator_settings_and_valid_ids() {
        assert_eq!(submission_scope(None, None).unwrap(), None);
        assert!(submission_scope(Some("tenant".into()), None).is_err());
        assert!(submission_scope(None, Some("project".into())).is_err());
        assert!(submission_scope(Some("".into()), Some("p".into())).is_err());
        assert!(submission_scope(Some("t".into()), Some("../p".into())).is_err());
        let scope = submission_scope(Some("tenant_A".into()), Some("project_B".into()))
            .unwrap()
            .unwrap();
        assert_eq!(scope.tenant.as_str(), "tenant_A");
        assert_eq!(scope.project.as_str(), "project_B");
    }
}
