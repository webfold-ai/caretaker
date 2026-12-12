//! `executor-microvm` — the Firecracker microVM executor.
//!
//! One job = one microVM. `prepare` admits the job (one heavy VM at a time, memory/disk floors),
//! spawns `firecracker`, brings the guest up either **cold** (kernel + rootfs) or from a **warm
//! snapshot** (`/snapshot/load`, `resume_vm`), and waits for the single READY signal (the guest
//! agent answering `ping`) so cold and restore are timed the same way. `run` sends the command to
//! the guest agent over vsock and streams its output. `cleanup` kills the VMM and removes the run
//! directory and the lock. The wire contract with the guest image is `deploy/proxmox/MICROVM-CONTRACT.md`.
//!
//! With `LORE_MICROVM_CACHE_HARVEST=<root>` a successful source (build) job feeds the shared cargo-reapi store: after
//! the job result is decided, a detached thread dumps the guest work drive's `/.reapi/upper` with debugfs (never
//! mounted), keeps only verified entries, merges them into `<root>/store` and moves `<root>/current` to the rebuilt
//! image ([`harvest`]). It runs in the idle I/O class, has its own budget
//! (`LORE_MICROVM_CACHE_HARVEST_TIMEOUT_S`, default 5 min), and records its outcome in
//! `<root>/harvest/<job id>.json` and the log.
//!
//! ## Not here yet (named, not hidden)
//! - `JobSpec::source` is accepted only for repositories mapped in `LORE_MICROVM_SOURCES` (https URL -> caretaker
//!   `tenant/repo`) and only with `LORE_MICROVM_LEASE_CMD` set: the guest then fetches the pinned commit and pushes
//!   `run/<wo>/attempt-1` through caretaker's runner git endpoint (vsock 5253), with a per-job lease delivered as a
//!   root-only file (`/run/m1/gitauth`), and builds with cargo-reapi against the read-only `cache` drive
//!   (`LORE_MICROVM_CACHE_IMG`). Any other source is refused.
//! - Only `NetworkPolicy::None`: the VM is created without a NIC.
//! - `ResourceLimits` are not mapped onto the VM; the host's `firecracker.slice` is the ceiling.

mod admission;
mod agent;
pub mod bridge;
mod fc_api;
pub mod harvest;

pub use admission::{lock_owner_exclusive, Admission, AdmissionError, VmClass};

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
    pub vcpu: u8,
    /// Guest RAM of a build VM (lazily committed by the host; admission charges `admission.build_charge_mb`).
    pub build_mem_mib: u32,
    pub light_mem_mib: u32,
    /// Guest RAM of the agent VM (charged 3072 MB, its real size).
    pub agent_mem_mib: u32,
    /// Size of the per-job sparse ext4 `work` drive (label `work`).
    pub work_size_mb: u64,
    /// Where guest-initiated vsock traffic to port 5253 goes (the loopback forwarder to caretaker). `None` = no bridge.
    /// When set, a VM is only started if the target is reachable: fail closed.
    pub caretaker_addr: Option<String>,
    pub ready_timeout: Duration,
    /// Personal persistent worker volume (ext4, 0600) attached as drive_id `home`; the guest mounts it. `None` = no home drive.
    pub home_img: Option<PathBuf>,
    /// Where personal home volumes live; a `home_img` under `<homes_root>/owner*` is the OWNER's login volume and is refused
    /// unless `allow_owner_home` (explicit, `LORE_MICROVM_ALLOW_OWNER_HOME=1`; the recipe, tests and m1ctl never set it).
    pub homes_root: PathBuf,
    pub allow_owner_home: bool,
    /// The shared compile cache (cargo-reapi store image), attached read-only as drive `cache`. A symlink is resolved
    /// once per job, so a cache rebuilt while the job runs never changes under it. `None` = the image's own `cache.img`.
    pub cache_img: Option<PathBuf>,
    /// Cache root to harvest into after a successful source (build) job (`LORE_MICROVM_CACHE_HARVEST`): new cargo-reapi
    /// entries from the guest work drive go into `<root>/store`, and `<root>/current` is moved to the rebuilt image (see
    /// [`harvest`]). Point `cache_img` at `<root>/current`. `None` = no harvest (the work drive is deleted unread).
    pub cache_harvest: Option<PathBuf>,
    /// Budget for one harvest (`LORE_MICROVM_CACHE_HARVEST_TIMEOUT_S`, default [`harvest::DEFAULT_TIMEOUT`]): the
    /// `debugfs` dump, the merge and the image rebuild share it. It runs after the job result, so this bounds the
    /// harvest thread, never the job.
    pub cache_harvest_timeout: Duration,
    /// `<lease_cmd> <tenant> <repo> <wo>` prints a per-job caretaker git lease on stdout (never logged). Required for
    /// source jobs; `None` = source jobs are refused.
    pub lease_cmd: Option<PathBuf>,
    /// `https://...` repo URL -> (caretaker tenant, repo). Only these sources are accepted.
    pub sources: Vec<(String, String, String)>,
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
            vcpu: 2,
            build_mem_mib: 8192,
            light_mem_mib: 1024,
            agent_mem_mib: 3072,
            work_size_mb: 16384,
            caretaker_addr: Some("127.0.0.1:7879".into()),
            ready_timeout: Duration::from_secs(60),
            home_img: None, // no home drive unless explicitly configured
            homes_root: format!("{root}/homes").into(),
            allow_owner_home: false,
            cache_img: None,
            cache_harvest: None,
            cache_harvest_timeout: harvest::DEFAULT_TIMEOUT,
            lease_cmd: None,
            sources: Vec::new(),
            admission: Admission {
                min_mem_mb: 6144,
                min_disk_mb: 20480,
                disk_path: root.into(),
                slots_dir: format!("{root}/slots").into(),
                build_charge_mb: 4096,
                light_charge_mb: 1024,
                agent_charge_mb: 3072,
                max_build: 2,
                budget_pct: 75,
                lock_wait: Duration::from_secs(30),
                queue_wait: Duration::ZERO,
            },
        }
    }
}

impl MicrovmConfig {
    /// Defaults overridden by `LORE_MICROVM_{FIRECRACKER,IMAGES_DIR,SNAP_DIR,RUN_DIR,LOCK,HOME_IMG,VCPU,MEM_MIB,MIN_MEM_MB,MIN_DISK_MB}`.
    #[must_use]
    pub fn from_env() -> Self {
        let mut c = Self::default();
        let var = |k: &str| std::env::var(format!("LORE_MICROVM_{k}")).ok();
        if let Some(v) = var("FIRECRACKER") {
            c.firecracker = v.into();
        }
        if let Some(v) = var("IMAGES_DIR") {
            c.images_dir = v.into();
        }
        if let Some(v) = var("SNAP_DIR") {
            c.snap_dir = v.into();
        }
        if let Some(v) = var("RUN_DIR") {
            c.run_dir = v.into();
        }
        if let Some(v) = var("SLOTS_DIR") {
            c.admission.slots_dir = v.into();
        }
        if let Some(v) = var("VCPU").and_then(|v| v.parse().ok()) {
            c.vcpu = v;
        }
        if let Some(v) = var("HOME_IMG") {
            c.home_img = Some(v.into());
        }
        c.allow_owner_home = var("ALLOW_OWNER_HOME").is_some_and(|v| v == "1");
        if let Some(v) = var("BUILD_MEM_MIB").and_then(|v| v.parse().ok()) {
            c.build_mem_mib = v;
        }
        if let Some(v) = var("WORK_SIZE_MB").and_then(|v| v.parse().ok()) {
            c.work_size_mb = v;
        }
        if let Some(v) = var("QUEUE_WAIT_S").and_then(|v| v.parse().ok()) {
            c.admission.queue_wait = Duration::from_secs(v);
        }
        if let Some(v) = var("CARETAKER_ADDR") {
            c.caretaker_addr = if v == "off" { None } else { Some(v) };
        }
        if let Some(v) = var("BUDGET_PCT").and_then(|v| v.parse().ok()) {
            c.admission.budget_pct = v;
        }
        if let Some(v) = var("MIN_MEM_MB").and_then(|v| v.parse().ok()) {
            c.admission.min_mem_mb = v;
        }
        if let Some(v) = var("MIN_DISK_MB").and_then(|v| v.parse().ok()) {
            c.admission.min_disk_mb = v;
        }
        if let Some(v) = var("CACHE_IMG") {
            c.cache_img = Some(v.into());
        }
        if let Some(v) = var("CACHE_HARVEST") {
            c.cache_harvest = Some(v.into());
        }
        if let Some(v) = var("CACHE_HARVEST_TIMEOUT_S").and_then(|v| v.parse().ok()) {
            c.cache_harvest_timeout = Duration::from_secs(v);
        }
        if let Some(v) = var("LEASE_CMD") {
            c.lease_cmd = Some(v.into());
        }
        if let Some(v) = var("SOURCES") {
            c.sources = parse_sources(&v);
        }
        c
    }
}

/// An image name is a single path component of `[A-Za-z0-9._-]`, so it can never escape `images_dir`.
fn is_safe_image_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `LORE_MICROVM_SOURCES`: `https://forge/a.git=tenant/repo,https://forge/b.git=tenant/other`. Malformed entries are dropped
/// (fail closed: an unmapped source is refused).
fn parse_sources(v: &str) -> Vec<(String, String, String)> {
    v.split(',')
        .filter_map(|e| {
            let (url, tr) = e.trim().split_once('=')?;
            let (t, r) = tr.split_once('/')?;
            let ok = |s: &str| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            };
            (url.starts_with("https://") && ok(t) && ok(r) && t != ".." && r != "..")
                .then(|| (url.to_owned(), t.to_owned(), r.to_owned()))
        })
        .collect()
}

/// A job whose source the guest fetches (and whose result it pushes) through caretaker.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceRun {
    tenant: String,
    repo: String,
    commit: String,
    /// Work order id: the lease name and the `run/<wo>/` ref namespace (56 hex: Kleis refuses longer ids).
    wo: String,
    /// `job.command` minus the leading `cargo`, handed to the guest's cargo-reapi as `M1_CARGO_ARGS`.
    cargo_args: String,
}

fn work_order_id(job: &JobSpec, tenant: &str, repo: &str, commit: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(
        format!(
            "roadrunner-microvm\0{}\0{tenant}\0{repo}\0{commit}",
            job.job_id
        )
        .as_bytes(),
    );
    d.iter().map(|b| format!("{b:02x}")).collect::<String>()[..56].to_owned()
}

/// Spec checks specific to this executor (the generic ones live in `JobSpec::validate`). A source job must name a mapped
/// repository and a plain `cargo <args>` command (the guest runs it under cargo-reapi after fetching through caretaker).
fn validate_spec(
    job: &JobSpec,
    sources: &[(String, String, String)],
) -> Result<Option<SourceRun>, String> {
    job.validate().map_err(|e| e.to_string())?;
    if job.executor != "microvm" {
        return Err(format!(
            "executor must be \"microvm\", got {:?}",
            job.executor
        ));
    }
    if !is_safe_image_name(&job.image) {
        return Err(format!(
            "image must be a plain image name ([A-Za-z0-9._-], <=64), got {:?}",
            job.image
        ));
    }
    if job.network != NetworkPolicy::None {
        return Err("microvm jobs get no network device yet; only NetworkPolicy::None".into());
    }
    let Some(src) = &job.source else {
        return Ok(None);
    };
    let Some((_, tenant, repo)) = sources.iter().find(|(u, _, _)| *u == src.repo_url) else {
        return Err(format!(
            "source {:?} is not mapped to a caretaker repository (LORE_MICROVM_SOURCES)",
            src.repo_url
        ));
    };
    if !src.subdir.is_empty() {
        return Err("source subdir is not supported for microvm jobs".into());
    }
    if job.command.first().map(String::as_str) != Some("cargo") || job.command.len() < 2 {
        return Err(
            "a microvm source job runs `cargo <args>` (under cargo-reapi in the guest)".into(),
        );
    }
    let args = &job.command[1..];
    if args
        .iter()
        .any(|a| a.is_empty() || !a.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err("cargo arguments must be non-empty printable words without spaces".into());
    }
    Ok(Some(SourceRun {
        tenant: tenant.clone(),
        repo: repo.clone(),
        commit: src.commit.clone(),
        wo: work_order_id(job, tenant, repo, &src.commit),
        cargo_args: args.join(" "),
    }))
}

/// The exec request for a source job: the guest supervisor with this job's work order and commit. Caller-supplied `M1_*`
/// variables are dropped so a job cannot redirect the tenant, repo or cargo arguments.
fn source_exec_job(job: &JobSpec, s: &SourceRun, now_unix: i64) -> JobSpec {
    let mut j = job.clone();
    j.command = vec!["/bin/m1-bootstrap".into(), s.wo.clone(), s.commit.clone()];
    j.workdir = None;
    j.env.retain(|(k, _)| !k.starts_with("M1_"));
    j.env.extend([
        ("M1_TENANT".to_owned(), s.tenant.clone()),
        ("M1_REPO".to_owned(), s.repo.clone()),
        ("M1_CARGO_ARGS".to_owned(), s.cargo_args.clone()),
        // A restored guest's clock and entropy are the snapshot's: the supervisor sets both first.
        ("M1_NOW".to_owned(), now_unix.to_string()),
        ("M1_SEED".to_owned(), seed()),
    ]);
    j
}

fn seed() -> String {
    use std::io::Read;
    let mut b = [0u8; 32];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Run `<lease_cmd> <tenant> <repo> <wo>`; its stdout is the bearer. Neither stdout nor the key is ever logged.
async fn issue_lease(cmd: &Path, s: &SourceRun) -> Result<String, String> {
    let out = Command::new(cmd)
        .args([&s.tenant, &s.repo, &s.wo])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("lease command {}: {e}", cmd.display()))?;
    if !out.status.success() {
        return Err(format!(
            "lease command failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let key = String::from_utf8(out.stdout)
        .map_err(|_| "lease is not UTF-8".to_owned())?
        .trim()
        .to_owned();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("lease command printed no usable key".into());
    }
    Ok(key)
}

struct Vm {
    child: Child,
    run: PathBuf,
    vsock: PathBuf,
    ready_ms: u128,
    restored: bool,
    // Held for the job's whole life: dropping it frees the admission ledger slot.
    _lock: admission::SlotLock,
    /// Relay task for guest -> caretaker vsock traffic; aborted with the VM.
    bridge: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    /// Exclusive flock on `<homes_root>/owner.lock` while the owner volume is attached (see `lock_owner_exclusive`).
    _owner_lock: Option<std::fs::File>,
    /// Set for a source job: the guest fetches, builds and pushes through caretaker.
    source: Option<SourceRun>,
    /// Set by `run` when a source job succeeded: only then does `cleanup` harvest its cache entries.
    harvestable: std::sync::atomic::AtomicBool,
}

/// Which admission class a job is: `M1_VM_CLASS=light` in the job env, otherwise a build VM.
fn class_of(job: &JobSpec) -> VmClass {
    job.env
        .iter()
        .find(|(k, _)| k == "M1_VM_CLASS")
        .and_then(|(_, v)| VmClass::parse(v))
        .unwrap_or(VmClass::Build)
}

/// A fresh sparse ext4 image labelled `work` (the guest tells drives apart by label and order).
async fn make_work_img(path: &Path, size_mb: u64) -> Result<(), String> {
    let f = std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.set_len(size_mb * 1024 * 1024)
        .map_err(|e| format!("size {}: {e}", path.display()))?;
    drop(f);
    let out = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-L", "work"])
        .arg(path)
        .output()
        .await
        .map_err(|e| format!("mke2fs: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "mke2fs -L work failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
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
        std::fs::create_dir_all(&run)
            .map_err(|e| ExecutorError::PrepareFailed(format!("run dir {}: {e}", run.display())))?;
        let (api, vsock) = (run.join("api.sock"), run.join("v.sock"));
        let child = Command::new(&self.cfg.firecracker)
            .arg("--api-sock")
            .arg(&api)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                ExecutorError::PrepareFailed(format!(
                    "spawn {}: {e}",
                    self.cfg.firecracker.display()
                ))
            })?;
        if let Some(pid) = child.id() {
            lock.set_pid(pid);
        } // the slot now lives and dies with the VMM itself
        let mut vm = Vm {
            child,
            run: run.clone(),
            vsock: vsock.clone(),
            ready_ms: 0,
            restored: false,
            _lock: lock,
            bridge: None,
            _owner_lock: None,
            source: None,
            harvestable: std::sync::atomic::AtomicBool::new(false),
        };
        // Listen for guest -> caretaker traffic BEFORE the guest can run (it may connect right after resume).
        if let Some(target) = &self.cfg.caretaker_addr {
            let uds = bridge::bridge_socket_path(&vsock, bridge::CARETAKER_VSOCK_PORT);
            vm.bridge = Some(tokio::spawn(bridge::serve(uds, target.clone())));
        }
        let class = class_of(job);
        let mem_mib = match class {
            VmClass::Light => self.cfg.light_mem_mib,
            VmClass::Agent => self.cfg.agent_mem_mib,
            VmClass::Build => self.cfg.build_mem_mib,
        };
        let work = run.join("work.img");
        let res = async {
            make_work_img(&work, self.cfg.work_size_mb).await?;
            fc_api::wait_for_socket(&api, Duration::from_secs(5)).await?;
            let home = self.cfg.home_img.as_deref();
            // Resolve the cache once: a store rebuilt (and its `current` link moved) during this job never changes under it.
            let cache = match &self.cfg.cache_img {
                Some(c) => Some(
                    std::fs::canonicalize(c)
                        .map_err(|e| format!("cache image {}: {e}", c.display()))?,
                ),
                None => None,
            };
            match self.snapshot_for(&job.image) {
                Some((state, mem)) => {
                    // Drive paths are baked into a snapshot: re-point work/home at this job's files before resuming.
                    fc_api::load_snapshot(
                        &api,
                        &state,
                        &mem,
                        &vsock,
                        &work,
                        home,
                        cache.as_deref(),
                    )
                    .await?;
                    vm.restored = true;
                }
                None => {
                    let img = self.cfg.images_dir.join(&job.image);
                    fc_api::cold_boot(
                        &api,
                        &img,
                        &vsock,
                        self.cfg.vcpu,
                        mem_mib,
                        &work,
                        home,
                        cache.as_deref(),
                    )
                    .await?;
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
                if let Some(b) = vm.bridge.take() {
                    b.abort();
                }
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
        if let Some(h) = &self.cfg.home_img {
            if !self.cfg.allow_owner_home && is_owner_home(h, &self.cfg.homes_root) {
                return Err(ExecutorError::PrepareFailed(format!("refused: {} is the owner home volume (set LORE_MICROVM_ALLOW_OWNER_HOME=1 only for the owner login)", h.display())));
            }
        }
        // The owner volume (only reachable with the explicit allow flag) is attached under an EXCLUSIVE flock on
        // homes/owner.lock; M1's launcher takes it SHARED only while copying owner.img to a per-run copy.
        let owner_lock = match &self.cfg.home_img {
            Some(h) if is_owner_home(h, &self.cfg.homes_root) => Some(
                admission::lock_owner_exclusive(&self.cfg.homes_root)
                    .map_err(|e| ExecutorError::PrepareFailed(format!("owner volume busy: {e}")))?,
            ),
            _ => None,
        };
        let source =
            validate_spec(&lease.job, &self.cfg.sources).map_err(ExecutorError::InvalidSpec)?;
        if source.is_some() && self.cfg.caretaker_addr.is_none() {
            return Err(ExecutorError::InvalidSpec(
                "source jobs need the caretaker bridge (LORE_MICROVM_CARETAKER_ADDR)".into(),
            ));
        }
        // A source job gets its lease before any VM exists (nothing to tear down if Kleis refuses).
        let lease_key = match (&source, &self.cfg.lease_cmd) {
            (Some(s), Some(cmd)) => Some(
                issue_lease(cmd, s)
                    .await
                    .map_err(ExecutorError::PrepareFailed)?,
            ),
            (Some(_), None) => {
                return Err(ExecutorError::InvalidSpec(
                    "source jobs need LORE_MICROVM_LEASE_CMD (no lease, no caretaker access)"
                        .into(),
                ))
            }
            (None, _) => None,
        };
        if let Some(target) = &self.cfg.caretaker_addr {
            bridge::probe(target)
                .await
                .map_err(|e| ExecutorError::PrepareFailed(format!("failing closed: {e}")))?;
        }
        let lock = self
            .cfg
            .admission
            .admit(class_of(&lease.job), &lease.job.job_id.to_string())
            .await
            .map_err(|e| ExecutorError::PrepareFailed(e.to_string()))?;
        let mut vm = self.boot(lease, lock).await?;
        vm._owner_lock = owner_lock;
        if let Some(key) = lease_key {
            // The lease reaches the guest as a root-only git config file, never as environment or a command argument.
            let gitauth = format!("[http]\n\textraHeader = Authorization: Bearer {key}\n");
            if let Err(e) = agent::put(&vm.vsock, "/run/m1/gitauth", &gitauth).await {
                if let Some(b) = vm.bridge.take() {
                    b.abort();
                }
                let _ = vm.child.kill().await;
                let _ = std::fs::remove_dir_all(&vm.run);
                return Err(ExecutorError::PrepareFailed(e));
            }
        }
        vm.source = source;
        Ok(PreparedJob::new(lease.clone(), vm))
    }

    async fn run(
        &self,
        prepared: &PreparedJob,
        events: &dyn EventSink,
    ) -> Result<JobResult, ExecutorError> {
        let vm = prepared.state::<Vm>();
        let job = &prepared.lease.job;
        let started_at = Utc::now();
        events.emit_progress(&format!(
            "microvm ready in {} ms ({})",
            vm.ready_ms,
            if vm.restored {
                "snapshot restore"
            } else {
                "cold boot"
            }
        ));
        let timeout = job.timeout_secs.map(Duration::from_secs);
        // A source job runs the guest's supervisor: fetch <commit> through caretaker, cargo-reapi <args> against the
        // read-only cache drive, push run/<wo>/attempt-1 through caretaker, print evidence. The host never mounts the
        // guest's work drive.
        let source_job = vm.source.as_ref().map(|s| {
            events.emit_progress(&format!(
                "source job: wo {} {}/{} at {} via caretaker",
                s.wo, s.tenant, s.repo, s.commit
            ));
            source_exec_job(job, s, Utc::now().timestamp())
        });
        let job = source_job.as_ref().unwrap_or(job);
        let exit = agent::exec(&vm.vsock, job, timeout, |stream, line| {
            events.emit_line(stream, line)
        })
        .await
        .map_err(ExecutorError::RunFailed)?;
        let outcome = match exit {
            agent::Exit::Code(c) => JobOutcome::from_exit_code(c),
            agent::Exit::Signal(s) => JobOutcome::Failed { exit_code: 128 + s },
            agent::Exit::TimedOut => JobOutcome::TimedOut,
        };
        // Only a build run that succeeded may feed the shared cache (an action entry cannot be checked by content).
        if vm.source.is_some() && outcome.is_success() {
            vm.harvestable
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(JobResult {
            job_id: job.job_id,
            lease_id: prepared.lease.lease_id,
            outcome,
            started_at,
            finished_at: Utc::now(),
            output: None,
        })
    }

    async fn cleanup(&self, prepared: PreparedJob) -> Result<(), ExecutorError> {
        // `Vm` is borrowed out of `prepared`; killing and removing the dir is idempotent, and dropping
        // `prepared` afterwards drops the lock.
        let vm = prepared.state::<Vm>();
        if let Some(b) = &vm.bridge {
            b.abort();
        }
        let pid = vm.child.id();
        if let Some(pid) = pid {
            // SAFETY: plain kill(2) on the VMM child we spawned.
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        }
        // The VMM is dead, so the work drive is quiescent. The harvest runs AFTER the job result: hand it to a
        // detached thread with its own budget and idle I/O class, never wait for it here. A failed harvest is
        // recorded and logged, and never fails the job: the build result is already decided.
        if let Some(root) = &self.cfg.cache_harvest {
            let job_id = prepared.lease.job.job_id.to_string();
            let timeout = self.cfg.cache_harvest_timeout;
            if vm.harvestable.load(std::sync::atomic::Ordering::SeqCst) {
                if let Err(e) = start_harvest(&vm.run, root, timeout, &job_id) {
                    tracing::error!(error = %e, job_id, "cache harvest could not be started");
                    harvest::record_failed(root, &job_id, &e, timeout);
                }
            } else {
                harvest::record_skipped(root, &job_id, timeout);
            }
        }
        std::fs::remove_dir_all(&vm.run).map_err(|e| {
            ExecutorError::CleanupFailed(format!("remove {}: {e}", vm.run.display()))
        })?;
        Ok(())
    }
}

/// Hand a successful build's work image to a detached harvest thread. `cleanup` runs before the
/// job result is reported, so it must never wait for the harvest: the thread gets its own budget
/// (`LORE_MICROVM_CACHE_HARVEST_TIMEOUT_S`), enters the idle I/O class, and records its outcome
/// (completed, timed_out, skipped) in `<root>/harvest/<job id>.json` and the log.
fn start_harvest(run: &Path, root: &Path, timeout: Duration, job_id: &str) -> Result<(), String> {
    start_harvest_with(run, root, timeout, job_id, harvest::debugfs_dump)
}

/// [`start_harvest`] with an injectable dump command (tests).
fn start_harvest_with(
    run: &Path,
    root: &Path,
    timeout: Duration,
    job_id: &str,
    dump: impl FnOnce(&Path, &Path) -> std::process::Command + Send + 'static,
) -> Result<(), String> {
    let pending = root.join(".pending").join(job_id);
    std::fs::create_dir_all(&pending).map_err(|e| format!("pending {}: {e}", pending.display()))?;
    // Move the work image out of the run dir so the run dir can go at once (both live under the
    // runner root in production, so this is a rename). Another filesystem: harvest in place,
    // bounded, before returning -- rare, and still recorded.
    if let Err(e) = std::fs::rename(run.join("work.img"), pending.join("work.img")) {
        tracing::warn!(error = %e, job_id, "cache harvest: cannot move the work image out of the run dir; harvesting in place");
        let _ = std::fs::remove_dir_all(&pending);
        let h = harvest::harvest(&run.join("work.img"), root, &run.join("harvest"), timeout);
        harvest::record(root, job_id, &h, timeout);
        return Ok(());
    }
    let (thread_root, thread_job, thread_pending) =
        (root.to_path_buf(), job_id.to_owned(), pending.clone());
    let spawned = std::thread::Builder::new()
        .name(format!("harvest-{job_id}"))
        .spawn(move || {
            if let Err(e) = harvest::set_idle_io_priority() {
                tracing::warn!(error = %e, job_id = %thread_job, "cache harvest: cannot enter the idle I/O class");
            }
            let (work, stage) = (thread_pending.join("work.img"), thread_pending.join("stage"));
            harvest::run_job(&work, &thread_root, &stage, timeout, &thread_job, dump(&work, &stage));
            let _ = std::fs::remove_dir_all(&thread_pending);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            let _ = std::fs::rename(pending.join("work.img"), run.join("work.img"));
            let _ = std::fs::remove_dir_all(&pending);
            Err(format!("spawn harvest thread: {e}"))
        }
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
        assert!(validate_spec(&spec(), &[]).is_ok());
    }

    #[test]
    fn image_names_cannot_escape_the_images_dir() {
        for bad in ["", ".", "..", "../x", "a/b", "a b", "x;rm", &"a".repeat(65)] {
            let mut s = spec();
            s.image = bad.into();
            assert!(validate_spec(&s, &[]).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn wrong_executor_network_and_source_are_refused() {
        let mut s = spec();
        s.executor = "oci".into();
        assert!(validate_spec(&s, &[]).unwrap_err().contains("microvm"));
        let mut s = spec();
        s.network = NetworkPolicy::Allowlist {
            hosts: vec!["example.com".into()],
        };
        assert!(validate_spec(&s, &[]).unwrap_err().contains("network"));
        let mut s = spec();
        s.source = Some(runner_protocol::SourceSpec {
            repo_url: "https://x/y".into(),
            commit: "a".repeat(40),
            subdir: String::new(),
        });
        assert!(validate_spec(&s, &[]).unwrap_err().contains("source"));
    }

    fn mapped() -> Vec<(String, String, String)> {
        parse_sources("https://forge.invalid/webfold/testrepo.git=webfold/testrepo")
    }

    fn source_spec(cmd: &[&str]) -> JobSpec {
        let mut s = spec();
        s.command = cmd.iter().map(|c| (*c).to_owned()).collect();
        s.source = Some(runner_protocol::SourceSpec {
            repo_url: "https://forge.invalid/webfold/testrepo.git".into(),
            commit: "d6a5ff310fb870ac97a460fc8da34afdf4b32d7f".into(),
            subdir: String::new(),
        });
        s
    }

    #[test]
    fn sources_parse_fail_closed() {
        assert_eq!(
            mapped(),
            vec![(
                "https://forge.invalid/webfold/testrepo.git".into(),
                "webfold".into(),
                "testrepo".into()
            )]
        );
        for bad in [
            "http://x/y=a/b",
            "https://x/y=a",
            "https://x/y=../b",
            "https://x/y=a/b c",
            "=a/b",
            "https://x/y",
        ] {
            assert!(parse_sources(bad).is_empty(), "{bad:?} must be dropped");
        }
    }

    #[test]
    fn a_mapped_source_job_becomes_a_caretaker_run() {
        let job = source_spec(&["cargo", "build", "--release", "--locked", "--offline"]);
        let s = validate_spec(&job, &mapped()).unwrap().expect("source run");
        assert_eq!(
            (s.tenant.as_str(), s.repo.as_str()),
            ("webfold", "testrepo")
        );
        assert_eq!(s.cargo_args, "build --release --locked --offline");
        assert_eq!(s.wo.len(), 56);
        assert!(s.wo.bytes().all(|b| b.is_ascii_hexdigit()));
        // Deterministic per job, distinct across jobs.
        assert_eq!(validate_spec(&job, &mapped()).unwrap().unwrap().wo, s.wo);
        let other = source_spec(&["cargo", "build"]);
        assert_ne!(validate_spec(&other, &mapped()).unwrap().unwrap().wo, s.wo);
    }

    #[test]
    fn source_jobs_refuse_unmapped_repos_non_cargo_commands_and_subdirs() {
        assert!(validate_spec(&source_spec(&["cargo", "build"]), &[])
            .unwrap_err()
            .contains("not mapped"));
        assert!(validate_spec(&source_spec(&["sh", "-c", "x"]), &mapped())
            .unwrap_err()
            .contains("cargo"));
        assert!(validate_spec(&source_spec(&["cargo"]), &mapped())
            .unwrap_err()
            .contains("cargo"));
        assert!(validate_spec(&source_spec(&["cargo", "build x"]), &mapped()).is_err());
        let mut j = source_spec(&["cargo", "build"]);
        j.source.as_mut().unwrap().subdir = "sub".into();
        assert!(validate_spec(&j, &mapped()).unwrap_err().contains("subdir"));
    }

    #[test]
    fn the_source_exec_runs_the_supervisor_and_drops_caller_m1_vars() {
        let mut job = source_spec(&["cargo", "build", "--release"]);
        job.env = vec![
            ("M1_REPO".into(), "evil".into()),
            ("RUST_LOG".into(), "info".into()),
        ];
        let s = validate_spec(&job, &mapped()).unwrap().unwrap();
        let x = source_exec_job(&job, &s, 1_796_000_000);
        assert_eq!(
            x.command,
            vec![
                "/bin/m1-bootstrap".to_owned(),
                s.wo.clone(),
                s.commit.clone()
            ]
        );
        let get = |k: &str| {
            x.env
                .iter()
                .filter(|(a, _)| a == k)
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(get("M1_REPO"), vec!["testrepo".to_owned()]);
        assert_eq!(get("M1_CARGO_ARGS"), vec!["build --release".to_owned()]);
        assert_eq!(get("M1_NOW"), vec!["1796000000".to_owned()]);
        assert_eq!(get("RUST_LOG"), vec!["info".to_owned()]);
        assert_eq!(get("M1_SEED")[0].len(), 64);
    }

    #[test]
    fn env_overrides_defaults() {
        let c = MicrovmConfig::default();
        assert_eq!(c.admission.min_mem_mb, 6144);
        assert_eq!(c.admission.min_disk_mb, 20480);
        assert_eq!(c.vcpu, 2);
    }
}

/// Lexical normalisation (`.` and `..` resolved without touching the filesystem).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Absolute, `..`-free and symlink-resolved as far as the path exists (a missing tail is appended unresolved), so a
/// relative path or a symlinked alias of `/srv` cannot hide. Relative paths resolve against the current directory.
fn canon(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut existing = normalize(&abs);
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(f) => {
                tail.push(f.to_owned());
                existing.pop();
            }
            None => break,
        }
    }
    let mut c = std::fs::canonicalize(&existing).unwrap_or(existing);
    for t in tail.iter().rev() {
        c.push(t);
    }
    c
}

/// Is `p` the owner's personal home volume? True when, with BOTH sides canonicalised, it is under `<homes_root>/owner*`,
/// or when it is the same file (device + inode) as any `owner*` image there, which catches hard links and bind-mounted
/// aliases under another name. This guards against MISTAKES (a default, an env override, a copied path), not an
/// adversary: a byte-for-byte copy is a different file, and root can always attach anything.
#[must_use]
pub fn is_owner_home(p: &Path, homes_root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let root = canon(homes_root);
    let under_owner = |q: &Path| {
        q.strip_prefix(&root)
            .ok()
            .and_then(|r| r.components().next())
            .is_some_and(|c| c.as_os_str().to_string_lossy().starts_with("owner"))
    };
    if under_owner(&canon(p)) || under_owner(&canon(&normalize(p))) {
        return true;
    }
    let Ok(cand) = std::fs::metadata(p) else {
        return false;
    };
    let Ok(rd) = std::fs::read_dir(&root) else {
        return false;
    };
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("owner"))
        .any(|e| {
            std::fs::metadata(e.path())
                .is_ok_and(|m| m.dev() == cand.dev() && m.ino() == cand.ino())
        })
}

#[cfg(test)]
mod owner_home_tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mvm-oh-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn no_home_drive_by_default_and_owner_flag_off() {
        let c = MicrovmConfig::default();
        assert!(c.home_img.is_none(), "default attaches nothing");
        assert!(!c.allow_owner_home);
    }

    #[test]
    fn owner_volume_is_recognised_even_through_dotdot() {
        let root = Path::new("/usr/local/lib/m1-fc/homes");
        assert!(is_owner_home(
            Path::new("/usr/local/lib/m1-fc/homes/owner.img"),
            root
        ));
        assert!(is_owner_home(
            Path::new("/usr/local/lib/m1-fc/homes/owner-2.img"),
            root
        ));
        assert!(is_owner_home(
            Path::new("/usr/local/lib/m1-fc/homes/x/../owner.img"),
            root
        ));
        assert!(is_owner_home(
            Path::new("/usr/local/lib/m1-fc/homes/./owner.img"),
            root
        ));
        assert!(!is_owner_home(
            Path::new("/usr/local/lib/m1-fc/homes/sandbox.img"),
            root
        ));
        assert!(!is_owner_home(Path::new("/tmp/owner.img"), root));
    }

    #[test]
    fn a_symlinked_alias_of_the_parent_does_not_hide_the_owner_volume() {
        let t = tmp("alias");
        let homes = t.join("real/homes");
        std::fs::create_dir_all(&homes).unwrap();
        std::fs::write(homes.join("owner.img"), b"x").unwrap();
        std::os::unix::fs::symlink(t.join("real"), t.join("alias")).unwrap(); // like a /srv alias
                                                                              // candidate through the alias, root real
        assert!(is_owner_home(&t.join("alias/homes/owner.img"), &homes));
        // root through the alias, candidate real
        assert!(is_owner_home(
            &homes.join("owner.img"),
            &t.join("alias/homes")
        ));
        // both through the alias, and a not-yet-existing owner name
        assert!(is_owner_home(
            &t.join("alias/homes/owner-new.img"),
            &t.join("alias/homes")
        ));
        assert!(!is_owner_home(
            &t.join("alias/homes/sandbox.img"),
            &t.join("alias/homes")
        ));
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn relative_candidate_paths_are_resolved_not_skipped() {
        let cwd = std::env::current_dir().unwrap();
        let root = cwd.join("homes-rel-test-root");
        assert!(is_owner_home(
            Path::new("homes-rel-test-root/owner.img"),
            &root
        ));
        assert!(is_owner_home(
            Path::new("./homes-rel-test-root/x/../owner.img"),
            &root
        ));
        assert!(!is_owner_home(
            Path::new("homes-rel-test-root/other.img"),
            &root
        ));
    }

    #[test]
    fn a_hard_link_to_the_owner_image_under_another_name_is_refused_but_a_copy_is_a_different_file()
    {
        let t = tmp("hl");
        let homes = t.join("homes");
        std::fs::create_dir_all(&homes).unwrap();
        std::fs::write(homes.join("owner.img"), b"login state").unwrap();
        std::fs::hard_link(homes.join("owner.img"), homes.join("work-home.img")).unwrap();
        std::fs::copy(homes.join("owner.img"), homes.join("copy.img")).unwrap();
        assert!(
            is_owner_home(&homes.join("work-home.img"), &homes),
            "same dev+inode"
        );
        assert!(
            !is_owner_home(&homes.join("copy.img"), &homes),
            "a copy is a different file (guards mistakes, not an adversary)"
        );
        let _ = std::fs::remove_dir_all(&t);
    }

    #[tokio::test]
    async fn prepare_refuses_the_owner_volume_without_the_flag_and_allows_a_non_owner_path() {
        let mut cfg = MicrovmConfig {
            caretaker_addr: None,
            ..MicrovmConfig::default()
        };
        cfg.home_img = Some("/usr/local/lib/m1-fc/homes/owner.img".into());
        let ex = MicrovmExecutor::new(cfg.clone());
        let lease = runner_core::testing::test_lease("microvm");
        let err = ex.prepare(&lease).await.err().expect("refused").to_string();
        assert!(err.contains("owner home volume"), "{err}");
        cfg.home_img = Some("/usr/local/lib/m1-fc/homes/sandbox.img".into());
        let err = MicrovmExecutor::new(cfg)
            .prepare(&lease)
            .await
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!err.contains("owner home volume"), "{err}");
    }

    /// The harvest is handed off, not awaited: cleanup returns while it is still running, and the
    /// outcome lands in `<root>/harvest/<job id>.json` afterwards.
    #[test]
    fn harvest_is_handed_off_and_returns_at_once() {
        use sha2::{Digest, Sha256};
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.test-data")
            .join(format!("harvest-async-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (run, root, src) = (d.join("run"), d.join("root"), d.join("upper-src"));
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(src.join("blobs")).unwrap();
        let blob = format!("{:x}", Sha256::digest(b"async"));
        std::fs::write(src.join("blobs").join(&blob), b"async").unwrap();
        std::fs::write(run.join("work.img"), b"the dump command is injected").unwrap();
        let dump = move |_work: &Path, stage: &Path| {
            let mut c = std::process::Command::new("sh");
            c.arg("-c").arg(format!(
                "sleep 1; mkdir -p {stage} && cp -r {src} {stage}/upper",
                stage = stage.display(),
                src = src.display()
            ));
            c
        };
        let t = Instant::now();
        start_harvest_with(&run, &root, Duration::from_secs(60), "job-async", dump).unwrap();
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "start_harvest waited {:?}",
            t.elapsed()
        );
        let rec = root.join("harvest/job-async.json");
        assert!(
            !rec.exists(),
            "the harvest finished before the handoff returned"
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while !rec.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&rec).unwrap()).unwrap();
        assert_eq!(v["outcome"], "completed");
        assert_eq!(
            v["io_class"], 3,
            "the harvest thread must run in the idle I/O class: {v}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
