//! A real, local iotadb RESP instance (workflow engine enabled) that submits a real 3-step
//! pipeline — `cargo run --example local_pipeline_iotadb -p lease-client-iotadb -- <port>`.
//! Proves multi-step sequencing for real: point a `lore-runner` daemon at this instance and watch
//! it run all three steps, in order, one at a time.

use lease_client_iotadb::{IotadbConfig, IotadbLeaseClient};
use runner_protocol::{JobId, JobSpec, NetworkPolicy, ResourceLimits, TrustClass};
use iotadb::resp::{new_state_with_workflow, serve};

const SIGNING_KEY: &[u8] = b"lore-runner-local-dev-signing-key-do-not-use-in-prod";
const TASK_QUEUE: &str = "tq";

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(6396);
    let addr = format!("127.0.0.1:{port}");
    let store_path = std::env::temp_dir().join(format!("lore-runner-local-pipeline-iotadb-{port}.kvlog"));
    println!("iotadb (workflow engine enabled) listening on {addr}");
    println!("workflow store: {}", store_path.display());
    println!("LORE_IOTADB_ADDR={addr}");
    println!("LORE_TASK_QUEUE={TASK_QUEUE}");
    println!("LORE_SIGNING_KEY={}", String::from_utf8_lossy(SIGNING_KEY));

    let state = std::sync::Arc::new(new_state_with_workflow(&store_path).expect("open workflow store"));
    let seed_addr = addr.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let wf_id = submit_one_pipeline(&seed_addr).await;
        println!("submitted a 3-step pipeline, run id {wf_id}");
    });

    serve(addr, state).await.expect("iotadb serve");
}

async fn submit_one_pipeline(addr: &str) -> String {
    let client = IotadbLeaseClient::new(IotadbConfig::new(addr, TASK_QUEUE, SIGNING_KEY.to_vec()));
    let step = |n: &str, cmd: &str| JobSpec {
        job_id: JobId::new(),
        executor: "oci".to_string(),
        image: "alpine:3.20".to_string(),
        command: vec!["sh".to_string(), "-c".to_string(), format!("echo step {n}: {cmd} && {cmd}")],
        env: Vec::new(),
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(30),
    };
    let steps = vec![step("1/3", "true"), step("2/3", "true"), step("3/3", "true")];
    client.submit_pipeline(&steps).await.expect("submit_pipeline")
}
