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
    client
        .submit_job(&spec)
        .await
        .map_err(|e| format!("submit: {e}"))?;
    eprintln!(
        "lore-submit: submitted job {} (executor {}, image {})",
        spec.job_id, spec.executor, spec.image
    );
    let result = client
        .await_result(&spec.job_id.to_string(), Duration::from_secs(1), timeout)
        .await
        .map_err(|e| format!("await: {e}"))?;
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|e| e.to_string())?
    );
    Ok(matches!(result.outcome, JobOutcome::Succeeded))
}
