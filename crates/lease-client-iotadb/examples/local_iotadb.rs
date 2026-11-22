//! A real, local iotadb RESP instance (with the workflow engine enabled) for manual testing of
//! `lore-runner` — `cargo run --example local_iotadb -p lease-client-iotadb -- <port>`. Submits
//! one real job (via `IotadbLeaseClient::submit_job`, the same call a real scheduler would make)
//! so a `lore-runner` daemon pointed at this instance has real work waiting for it.

use lease_client_iotadb::{IotadbConfig, IotadbLeaseClient};
use runner_protocol::{JobId, JobSpec, NetworkPolicy, ResourceLimits, TrustClass};
use iotadb::resp::{new_state_with_workflow, serve};

const SIGNING_KEY: &[u8] = b"lore-runner-local-dev-signing-key-do-not-use-in-prod";
const TASK_QUEUE: &str = "tq";

#[tokio::main]
async fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(6390);
    let addr = format!("127.0.0.1:{port}");
    let store_path = std::env::temp_dir().join(format!("lore-runner-local-iotadb-{port}.kvlog"));
    println!("iotadb (workflow engine enabled) listening on {addr}");
    println!("workflow store: {}", store_path.display());
    println!("LORE_IOTADB_ADDR={addr}");
    println!("LORE_TASK_QUEUE={TASK_QUEUE}");
    println!("LORE_SIGNING_KEY={}", String::from_utf8_lossy(SIGNING_KEY));

    let state = std::sync::Arc::new(new_state_with_workflow(&store_path).expect("open workflow store"));
    let seed_addr = addr.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        submit_one_job(&seed_addr).await;
        println!("submitted one real job on task queue {TASK_QUEUE:?}");
    });

    serve(addr, state).await.expect("iotadb serve");
}

async fn submit_one_job(addr: &str) {
    let client = IotadbLeaseClient::new(IotadbConfig::new(addr, TASK_QUEUE, SIGNING_KEY.to_vec()));
    let spec = JobSpec {
        job_id: JobId::new(),
        executor: "oci".to_string(),
        image: "alpine:3.20".to_string(),
        command: vec!["echo".to_string(), "hello from a real lore-runner daemon".to_string()],
        env: Vec::new(),
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(30),
        source: None,
    };
    client.submit_job(&spec).await.expect("submit_job");
}
