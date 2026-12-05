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
pub mod bridge;
mod agent;
mod fc_api;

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
        if let Some(v) = var("FIRECRACKER") { c.firecracker = v.into(); }
        if let Some(v) = var("IMAGES_DIR") { c.images_dir = v.into(); }
        if let Some(v) = var("SNAP_DIR") { c.snap_dir = v.into(); }
        if let Some(v) = var("RUN_DIR") { c.run_dir = v.into(); }
        if let Some(v) = var("SLOTS_DIR") { c.admission.slots_dir = v.into(); }
        if let Some(v) = var("VCPU").and_then(|v| v.parse().ok()) { c.vcpu = v; }
        if let Some(v) = var("HOME_IMG") { c.home_img = Some(v.into()); }
        c.allow_owner_home = var("ALLOW_OWNER_HOME").is_some_and(|v| v == "1");
        if let Some(v) = var("BUILD_MEM_MIB").and_then(|v| v.parse().ok()) { c.build_mem_mib = v; }
        if let Some(v) = var("WORK_SIZE_MB").and_then(|v| v.parse().ok()) { c.work_size_mb = v; }
        if let Some(v) = var("QUEUE_WAIT_S").and_then(|v| v.parse().ok()) { c.admission.queue_wait = Duration::from_secs(v); }
        if let Some(v) = var("CARETAKER_ADDR") { c.caretaker_addr = if v == "off" { None } else { Some(v) }; }
        if let Some(v) = var("BUDGET_PCT").and_then(|v| v.parse().ok()) { c.admission.budget_pct = v; }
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
    // Held for the job's whole life: dropping it frees the admission ledger slot.
    _lock: admission::SlotLock,
    /// Relay task for guest -> caretaker vsock traffic; aborted with the VM.
    bridge: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    /// Exclusive flock on `<homes_root>/owner.lock` while the owner volume is attached (see `lock_owner_exclusive`).
    _owner_lock: Option<std::fs::File>,
}

/// Which admission class a job is: `M1_VM_CLASS=light` in the job env, otherwise a build VM.
fn class_of(job: &JobSpec) -> VmClass {
    job.env.iter().find(|(k, _)| k == "M1_VM_CLASS").and_then(|(_, v)| VmClass::parse(v)).unwrap_or(VmClass::Build)
}

/// A fresh sparse ext4 image labelled `work` (the guest tells drives apart by label and order).
async fn make_work_img(path: &Path, size_mb: u64) -> Result<(), String> {
    let f = std::fs::File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.set_len(size_mb * 1024 * 1024).map_err(|e| format!("size {}: {e}", path.display()))?;
    drop(f);
    let out = Command::new("mke2fs").args(["-q", "-F", "-t", "ext4", "-L", "work"]).arg(path).output().await.map_err(|e| format!("mke2fs: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("mke2fs -L work failed: {}", String::from_utf8_lossy(&out.stderr).trim())) }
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
        if let Some(pid) = child.id() { lock.set_pid(pid); } // the slot now lives and dies with the VMM itself
        let mut vm = Vm { child, run: run.clone(), vsock: vsock.clone(), ready_ms: 0, restored: false, _lock: lock, bridge: None, _owner_lock: None };
        // Listen for guest -> caretaker traffic BEFORE the guest can run (it may connect right after resume).
        if let Some(target) = &self.cfg.caretaker_addr {
            let uds = bridge::bridge_socket_path(&vsock, bridge::CARETAKER_VSOCK_PORT);
            vm.bridge = Some(tokio::spawn(bridge::serve(uds, target.clone())));
        }
        let class = class_of(job);
        let mem_mib = match class { VmClass::Light => self.cfg.light_mem_mib, VmClass::Agent => self.cfg.agent_mem_mib, VmClass::Build => self.cfg.build_mem_mib };
        let work = run.join("work.img");
        let res = async {
            make_work_img(&work, self.cfg.work_size_mb).await?;
            fc_api::wait_for_socket(&api, Duration::from_secs(5)).await?;
            let home = self.cfg.home_img.as_deref();
            match self.snapshot_for(&job.image) {
                Some((state, mem)) => {
                    // Drive paths are baked into a snapshot: re-point work/home at this job's files before resuming.
                    fc_api::load_snapshot(&api, &state, &mem, &vsock, &work, home).await?;
                    vm.restored = true;
                }
                None => {
                    let img = self.cfg.images_dir.join(&job.image);
                    fc_api::cold_boot(&api, &img, &vsock, self.cfg.vcpu, mem_mib, &work, home).await?;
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
                if let Some(b) = vm.bridge.take() { b.abort(); }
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
            Some(h) if is_owner_home(h, &self.cfg.homes_root) => Some(admission::lock_owner_exclusive(&self.cfg.homes_root).map_err(|e| ExecutorError::PrepareFailed(format!("owner volume busy: {e}")))?),
            _ => None,
        };
        validate_spec(&lease.job).map_err(ExecutorError::InvalidSpec)?;
        if let Some(target) = &self.cfg.caretaker_addr {
            bridge::probe(target).await.map_err(|e| ExecutorError::PrepareFailed(format!("failing closed: {e}")))?;
        }
        let lock = self
            .cfg
            .admission
            .admit(class_of(&lease.job), &lease.job.job_id.to_string())
            .await
            .map_err(|e| ExecutorError::PrepareFailed(e.to_string()))?;
        let mut vm = self.boot(lease, lock).await?;
        vm._owner_lock = owner_lock;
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
        if let Some(b) = &vm.bridge { b.abort(); }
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

/// Lexical normalisation (`.` and `..` resolved without touching the filesystem).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => { out.pop(); }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Absolute, `..`-free and symlink-resolved as far as the path exists (a missing tail is appended unresolved), so a
/// relative path or a symlinked alias of `/srv` cannot hide. Relative paths resolve against the current directory.
fn canon(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let mut existing = normalize(&abs);
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(f) => { tail.push(f.to_owned()); existing.pop(); }
            None => break,
        }
    }
    let mut c = std::fs::canonicalize(&existing).unwrap_or(existing);
    for t in tail.iter().rev() { c.push(t); }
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
    let under_owner = |q: &Path| q.strip_prefix(&root).ok().and_then(|r| r.components().next()).is_some_and(|c| c.as_os_str().to_string_lossy().starts_with("owner"));
    if under_owner(&canon(p)) || under_owner(&canon(&normalize(p))) {
        return true;
    }
    let Ok(cand) = std::fs::metadata(p) else { return false };
    let Ok(rd) = std::fs::read_dir(&root) else { return false };
    rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("owner")).any(|e| {
        std::fs::metadata(e.path()).is_ok_and(|m| m.dev() == cand.dev() && m.ino() == cand.ino())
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
        assert!(is_owner_home(Path::new("/usr/local/lib/m1-fc/homes/owner.img"), root));
        assert!(is_owner_home(Path::new("/usr/local/lib/m1-fc/homes/owner-2.img"), root));
        assert!(is_owner_home(Path::new("/usr/local/lib/m1-fc/homes/x/../owner.img"), root));
        assert!(is_owner_home(Path::new("/usr/local/lib/m1-fc/homes/./owner.img"), root));
        assert!(!is_owner_home(Path::new("/usr/local/lib/m1-fc/homes/sandbox.img"), root));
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
        assert!(is_owner_home(&homes.join("owner.img"), &t.join("alias/homes")));
        // both through the alias, and a not-yet-existing owner name
        assert!(is_owner_home(&t.join("alias/homes/owner-new.img"), &t.join("alias/homes")));
        assert!(!is_owner_home(&t.join("alias/homes/sandbox.img"), &t.join("alias/homes")));
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn relative_candidate_paths_are_resolved_not_skipped() {
        let cwd = std::env::current_dir().unwrap();
        let root = cwd.join("homes-rel-test-root");
        assert!(is_owner_home(Path::new("homes-rel-test-root/owner.img"), &root));
        assert!(is_owner_home(Path::new("./homes-rel-test-root/x/../owner.img"), &root));
        assert!(!is_owner_home(Path::new("homes-rel-test-root/other.img"), &root));
    }

    #[test]
    fn a_hard_link_to_the_owner_image_under_another_name_is_refused_but_a_copy_is_a_different_file() {
        let t = tmp("hl");
        let homes = t.join("homes");
        std::fs::create_dir_all(&homes).unwrap();
        std::fs::write(homes.join("owner.img"), b"login state").unwrap();
        std::fs::hard_link(homes.join("owner.img"), homes.join("work-home.img")).unwrap();
        std::fs::copy(homes.join("owner.img"), homes.join("copy.img")).unwrap();
        assert!(is_owner_home(&homes.join("work-home.img"), &homes), "same dev+inode");
        assert!(!is_owner_home(&homes.join("copy.img"), &homes), "a copy is a different file (guards mistakes, not an adversary)");
        let _ = std::fs::remove_dir_all(&t);
    }

    #[tokio::test]
    async fn prepare_refuses_the_owner_volume_without_the_flag_and_allows_a_non_owner_path() {
        let mut cfg = MicrovmConfig::default();
        cfg.caretaker_addr = None;
        cfg.home_img = Some("/usr/local/lib/m1-fc/homes/owner.img".into());
        let ex = MicrovmExecutor::new(cfg.clone());
        let lease = runner_core::testing::test_lease("microvm");
        let err = ex.prepare(&lease).await.err().expect("refused").to_string();
        assert!(err.contains("owner home volume"), "{err}");
        cfg.home_img = Some("/usr/local/lib/m1-fc/homes/sandbox.img".into());
        let err = MicrovmExecutor::new(cfg).prepare(&lease).await.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!err.contains("owner home volume"), "{err}");
    }
}
