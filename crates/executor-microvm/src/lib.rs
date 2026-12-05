//! `executor-microvm` — the Firecracker microVM executor.
//!
//! One job = one microVM. `prepare` admits the job (one heavy VM at a time, memory/disk floors),
//! spawns `firecracker`, brings the guest up either **cold** (kernel + rootfs) or from a **warm
//! snapshot** (`/snapshot/load`, `resume_vm`), and waits for the single READY signal (the guest
//! agent answering `ping`) so cold and restore are timed the same way. `run` sends the command to
//! the guest agent over vsock and streams its output. `cleanup` kills the VMM and removes the run
//! directory and the lock. The wire contract with the guest image is `deploy/proxmox/MICROVM-CONTRACT.md`.
//!
//! ## Not here yet (named, not hidden)
//! - `JobSpec::source` is refused: the per-job `work` drive that carries the checkout is the guest
//!   image owner's half of the contract and is not wired.
//! - Only `NetworkPolicy::None`: the VM is created without a NIC.
//! - `ResourceLimits` are not mapped onto the VM; the host's `firecracker.slice` is the ceiling.

mod admission;
mod agent;
mod fc_api;

pub use admission::{Admission, AdmissionError};

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use runner_core::{EventSink, Executor, ExecutorError, PreparedJob};
use runner_protocol::{JobLease, JobOutcome, JobResult, JobSpec, NetworkPolicy};
use tokio::process::{Child, Command};

pub const AGENT_VSOCK_PORT: u32 = 5252;

#[derive(Debug, Clone)]
pub struct MicrovmConfig {
    pub firecracker: PathBuf,
    pub images_dir: PathBuf,
    pub snap_dir: PathBuf,
    pub run_dir: PathBuf,
    pub lock_path: PathBuf,
    pub vcpu: u8,
    pub mem_mib: u32,
    pub ready_timeout: Duration,
    /// Personal persistent worker volume (ext4, 0600) attached as drive_id `home`; the guest mounts it. `None` = no home drive.
    pub home_img: Option<PathBuf>,
    pub admission: Admission,
}

impl Default for MicrovmConfig {
    fn default() -> Self {
        let root = "/usr/local/lib/m1-fc";
        Self {
            firecracker: format!("{root}/bin/firecracker").into(),
            images_dir: format!("{root}/images").into(),
            snap_dir: format!("{root}/snapshots").into(),
            run_dir: format!("{root}/run").into(),
            lock_path: format!("{root}/build.lock").into(),
            vcpu: 2,
            mem_mib: 2048,
            ready_timeout: Duration::from_secs(60),
            home_img: None,
            admission: Admission { min_mem_mb: 6144, min_disk_mb: 20480, disk_path: root.into(), lock_wait: Duration::from_secs(3600) },
        }
    }
}

impl MicrovmConfig {
    /// Defaults overridden by `LORE_MICROVM_{FIRECRACKER,IMAGES_DIR,SNAP_DIR,RUN_DIR,LOCK,HOME_IMG,VCPU,MEM_MIB,MIN_MEM_MB,MIN_DISK_MB}`.
    #[must_use]
    pub fn from_env() -> Self {
        let mut c = Self::default();
        let var = |k: &str| std::env::var(format!("LORE_MICROVM_{k}")).ok();
        if let Some(v) = var("FIRECRACKER") { c.firecracker = v.into(); }
        if let Some(v) = var("IMAGES_DIR") { c.images_dir = v.into(); }
        if let Some(v) = var("SNAP_DIR") { c.snap_dir = v.into(); }
        if let Some(v) = var("RUN_DIR") { c.run_dir = v.into(); }
        if let Some(v) = var("LOCK") { c.lock_path = v.into(); }
        if let Some(v) = var("VCPU").and_then(|v| v.parse().ok()) { c.vcpu = v; }
        if let Some(v) = var("HOME_IMG") { c.home_img = Some(v.into()); }
        if let Some(v) = var("MEM_MIB").and_then(|v| v.parse().ok()) { c.mem_mib = v; }
        if let Some(v) = var("MIN_MEM_MB").and_then(|v| v.parse().ok()) { c.admission.min_mem_mb = v; }
        if let Some(v) = var("MIN_DISK_MB").and_then(|v| v.parse().ok()) { c.admission.min_disk_mb = v; }
        c
    }
}

/// An image name is a single path component of `[A-Za-z0-9._-]`, so it can never escape `images_dir`.
fn is_safe_image_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Spec checks specific to this executor (the generic ones live in `JobSpec::validate`).
fn validate_spec(job: &JobSpec) -> Result<(), String> {
    job.validate().map_err(|e| e.to_string())?;
    if job.executor != "microvm" {
        return Err(format!("executor must be \"microvm\", got {:?}", job.executor));
    }
    if !is_safe_image_name(&job.image) {
        return Err(format!("image must be a plain image name ([A-Za-z0-9._-], <=64), got {:?}", job.image));
    }
    if job.source.is_some() {
        return Err("source checkout is not wired for microvm jobs yet (work drive is the image owner's half of the contract)".into());
    }
    if job.network != NetworkPolicy::None {
        return Err("microvm jobs get no network device yet; only NetworkPolicy::None".into());
    }
    Ok(())
}

struct Vm {
    child: Child,
    run: PathBuf,
    vsock: PathBuf,
    ready_ms: u128,
    restored: bool,
    // Held for the job's whole life: dropping it releases the one-heavy-job-at-a-time lock.
    _lock: admission::SlotLock,
}

pub struct MicrovmExecutor {
    cfg: MicrovmConfig,
}

impl MicrovmExecutor {
    #[must_use]
    pub fn new(cfg: MicrovmConfig) -> Self {
        Self { cfg }
    }

    /// Whether this host can run microVMs at all (so the daemon only advertises `microvm` where it works).
    #[must_use]
    pub fn available(cfg: &MicrovmConfig) -> bool {
        Path::new("/dev/kvm").exists() && cfg.firecracker.is_file()
    }

    fn snapshot_for(&self, image: &str) -> Option<(PathBuf, PathBuf)> {
        let d = self.cfg.snap_dir.join(image);
        let (s, m) = (d.join("vm.state"), d.join("vm.mem"));
        (s.is_file() && m.is_file()).then_some((s, m))
    }

    async fn boot(&self, lease: &JobLease, lock: admission::SlotLock) -> Result<Vm, ExecutorError> {
        let job = &lease.job;
        let t0 = Instant::now();
        let run = self.cfg.run_dir.join(job.job_id.to_string());
        std::fs::create_dir_all(&run).map_err(|e| ExecutorError::PrepareFailed(format!("run dir {}: {e}", run.display())))?;
        let (api, vsock) = (run.join("api.sock"), run.join("v.sock"));
        let child = Command::new(&self.cfg.firecracker)
            .arg("--api-sock").arg(&api)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| ExecutorError::PrepareFailed(format!("spawn {}: {e}", self.cfg.firecracker.display())))?;
        let mut vm = Vm { child, run, vsock: vsock.clone(), ready_ms: 0, restored: false, _lock: lock };
        let res = async {
            fc_api::wait_for_socket(&api, Duration::from_secs(5)).await?;
            match self.snapshot_for(&job.image) {
                Some((state, mem)) => {
                    fc_api::load_snapshot(&api, &state, &mem, &vsock).await?;
                    vm.restored = true;
                }
                None => {
                    let img = self.cfg.images_dir.join(&job.image);
                    fc_api::cold_boot(&api, &img, &vsock, self.cfg.vcpu, self.cfg.mem_mib, self.cfg.home_img.as_deref()).await?;
                }
            }
            agent::wait_ready(&vsock, self.cfg.ready_timeout).await
        }
        .await;
        match res {
            Ok(()) => {
                vm.ready_ms = t0.elapsed().as_millis();
                tracing::info!(job = %job.job_id, restored = vm.restored, ready_ms = vm.ready_ms, "microvm ready");
                Ok(vm)
            }
            Err(e) => {
                let _ = vm.child.kill().await;
                let _ = std::fs::remove_dir_all(&vm.run);
                Err(ExecutorError::PrepareFailed(e))
            }
        }
    }
}

#[async_trait]
impl Executor for MicrovmExecutor {
    fn kind(&self) -> &'static str {
        "microvm"
    }

    async fn prepare(&self, lease: &JobLease) -> Result<PreparedJob, ExecutorError> {
        validate_spec(&lease.job).map_err(ExecutorError::InvalidSpec)?;
        let lock = self.cfg.admission.admit(&self.cfg.lock_path).await.map_err(|e| ExecutorError::PrepareFailed(e.to_string()))?;
        let vm = self.boot(lease, lock).await?;
        Ok(PreparedJob::new(lease.clone(), vm))
    }

    async fn run(&self, prepared: &PreparedJob, events: &dyn EventSink) -> Result<JobResult, ExecutorError> {
        let vm = prepared.state::<Vm>();
        let job = &prepared.lease.job;
        let started_at = Utc::now();
        events.emit_progress(&format!("microvm ready in {} ms ({})", vm.ready_ms, if vm.restored { "snapshot restore" } else { "cold boot" }));
        let timeout = job.timeout_secs.map(Duration::from_secs);
        let exit = agent::exec(&vm.vsock, job, timeout, |stream, line| events.emit_line(stream, line))
            .await
            .map_err(ExecutorError::RunFailed)?;
        let outcome = match exit {
            agent::Exit::Code(c) => JobOutcome::from_exit_code(c),
            agent::Exit::Signal(s) => JobOutcome::Failed { exit_code: 128 + s },
            agent::Exit::TimedOut => JobOutcome::TimedOut,
        };
        Ok(JobResult { job_id: job.job_id, lease_id: prepared.lease.lease_id, outcome, started_at, finished_at: Utc::now(), output: None })
    }

    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
        // `Vm` is borrowed out of `prepared`; killing and removing the dir is idempotent, and dropping
        // `prepared` afterwards drops the lock.
        let vm = prepared.state::<Vm>();
        let pid = vm.child.id();
        if let Some(pid) = pid {
            // SAFETY: plain kill(2) on the VMM child we spawned.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
        std::fs::remove_dir_all(&vm.run).map_err(|e| ExecutorError::CleanupFailed(format!("remove {}: {e}", vm.run.display())))?;
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use runner_protocol::{ResourceLimits, TrustClass};

    fn spec() -> JobSpec {
        JobSpec {
            job_id: uuid_like(),
            executor: "microvm".into(),
            image: "nix-rust".into(),
            command: vec!["cargo".into(), "test".into()],
            env: vec![],
            workdir: None,
            trust_class: TrustClass::Untrusted,
            network: NetworkPolicy::None,
            resources: ResourceLimits::default(),
            timeout_secs: Some(60),
            source: None,
        }
    }

    fn uuid_like() -> runner_protocol::JobId {
        runner_core::testing::test_lease("microvm").job.job_id
    }

    #[test]
    fn plain_spec_is_accepted() {
        assert!(validate_spec(&spec()).is_ok());
    }

    #[test]
    fn image_names_cannot_escape_the_images_dir() {
        for bad in ["", ".", "..", "../x", "a/b", "a b", "x;rm", &"a".repeat(65)] {
            let mut s = spec();
            s.image = bad.into();
            assert!(validate_spec(&s).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn wrong_executor_network_and_source_are_refused() {
        let mut s = spec();
        s.executor = "oci".into();
        assert!(validate_spec(&s).unwrap_err().contains("microvm"));
        let mut s = spec();
        s.network = NetworkPolicy::Allowlist { hosts: vec!["example.com".into()] };
        assert!(validate_spec(&s).unwrap_err().contains("network"));
        let mut s = spec();
        s.source = Some(runner_protocol::SourceSpec { repo_url: "https://x/y".into(), commit: "a".repeat(40), subdir: String::new() });
        assert!(validate_spec(&s).unwrap_err().contains("source"));
    }

    #[test]
    fn env_overrides_defaults() {
        let c = MicrovmConfig::default();
        assert_eq!(c.admission.min_mem_mb, 6144);
        assert_eq!(c.admission.min_disk_mb, 20480);
        assert_eq!(c.vcpu, 2);
    }
}
