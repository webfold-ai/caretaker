//! Admission for microVMs on the node (owner decision, item 188/M1): a build VM is an 8 GiB VM that is lazily
//! committed (measured working set < 2 GiB) but is CHARGED 4 GiB; at most 2 build VMs run at once; a light/reviewer VM is
//! charged 1 GiB. Floors stay: MemAvailable must be >= `min_mem_mb` PLUS the charge of the VM being admitted, and the
//! state dir must have `min_disk_mb` free. The ledger is a directory of files `<class>.<owner>` holding the owner's pid
//! (stale entries, pid gone, are reaped), changed only under a short flock. `m1-fc-admit` (shell) implements the same
//! ledger for non-roadrunner callers. A refusal is immediate unless the caller waits (`queue_wait`).

use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmClass {
    Build,
    Light,
    /// The 3 GiB agent VM (M1 `m1-agent-run`): charged its real size.
    Agent,
}

impl VmClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            VmClass::Build => "build",
            VmClass::Light => "light",
            VmClass::Agent => "agent",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "build" => Some(VmClass::Build),
            "light" => Some(VmClass::Light),
            "agent" => Some(VmClass::Agent),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Admission {
    pub min_mem_mb: u64,
    pub min_disk_mb: u64,
    /// Filesystem whose free space is checked (the VM state dir).
    pub disk_path: PathBuf,
    /// Directory holding the ledger (`<class>.<owner>` files) and its `.lock`.
    pub slots_dir: PathBuf,
    pub build_charge_mb: u64,
    pub light_charge_mb: u64,
    pub agent_charge_mb: u64,
    pub max_build: usize,
    /// Node budget: the summed charges of live VMs plus this one must stay within this percent of MemAvailable (70-80;
    /// default 75). Guests are lazily committed, so the charge, not the guest size, is what is budgeted: a guest that
    /// touches far more than its charge can still pressure the node (the slice MemoryMax is the hard ceiling).
    pub budget_pct: u64,
    /// How long to wait for the ledger lock itself.
    pub lock_wait: Duration,
    /// How long to queue when the class is at capacity (0 = refuse at once).
    pub queue_wait: Duration,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdmissionError {
    #[error("gave up after {0:?} waiting for the admission ledger lock")]
    LockTimeout(Duration),
    #[error("refused: {live} {class} VMs already running (max {max})")]
    Capacity { class: &'static str, live: usize, max: usize },
    #[error("refused: MemAvailable {have} MB < {need} MB (floor + {charge} MB charge)")]
    Memory { have: u64, need: u64, charge: u64 },
    #[error("refused: budget: live charges {live_charge} MB + {charge} MB > {budget} MB ({pct}% of MemAvailable)")]
    Budget { live_charge: u64, charge: u64, budget: u64, pct: u64 },
    #[error("refused: free disk {have} MB < {need} MB")]
    Disk { have: u64, need: u64 },
    #[error("admission: {0}")]
    Io(String),
}

/// A registered ledger entry; the slot is released (file removed) when this is dropped, on every exit path (cleanup,
/// a failed boot, a panic that unwinds). The entry holds the pid whose death frees the slot: it starts as the
/// runner's pid and is re-pointed at the VM's OWN pid (`set_pid`) once the VMM exists, so a VM that dies while the
/// runner lives is reaped by the next admission instead of occupying a slot until the runner exits.
#[derive(Debug)]
pub struct SlotLock(PathBuf);

impl SlotLock {
    pub fn set_pid(&self, pid: u32) {
        let _ = write_entry(&self.0, pid);
    }
}

/// Ledger files are 0644 owned by the writer (m1-fc); never world-writable.
fn write_entry(path: &Path, pid: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(path)?;
    f.write_all(pid.to_string().as_bytes())
}

impl Drop for SlotLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct LedgerLock(std::fs::File);

impl Admission {
    #[must_use]
    pub fn charge_mb(&self, class: VmClass) -> u64 {
        match class {
            VmClass::Build => self.build_charge_mb,
            VmClass::Light => self.light_charge_mb,
            VmClass::Agent => self.agent_charge_mb,
        }
    }

    /// Pure check, testable without touching the host.
    pub fn check(&self, class: VmClass, live_of_class: usize, live_charge_mb: u64, mem_avail_mb: u64, free_disk_mb: u64) -> Result<(), AdmissionError> {
        if class == VmClass::Build && live_of_class >= self.max_build {
            return Err(AdmissionError::Capacity { class: class.as_str(), live: live_of_class, max: self.max_build });
        }
        let charge = self.charge_mb(class);
        let need = self.min_mem_mb + charge;
        if mem_avail_mb < need {
            return Err(AdmissionError::Memory { have: mem_avail_mb, need, charge });
        }
        let budget = mem_avail_mb * self.budget_pct / 100;
        if live_charge_mb + charge > budget {
            return Err(AdmissionError::Budget { live_charge: live_charge_mb, charge, budget, pct: self.budget_pct });
        }
        if free_disk_mb < self.min_disk_mb {
            return Err(AdmissionError::Disk { have: free_disk_mb, need: self.min_disk_mb });
        }
        Ok(())
    }

    /// Register `owner` as a VM of `class`, or refuse. Holds the ledger lock only while checking and writing.
    pub async fn admit(&self, class: VmClass, owner: &str) -> Result<SlotLock, AdmissionError> {
        std::fs::create_dir_all(&self.slots_dir).map_err(|e| AdmissionError::Io(format!("{}: {e}", self.slots_dir.display())))?;
        let start = Instant::now();
        loop {
            let guard = self.lock_ledger().await?;
            let live = live_entries(&self.slots_dir);
            let n = live.iter().filter(|(c, _)| *c == class).count();
            let mem = mem_available_mb().map_err(AdmissionError::Io)?;
            let disk = free_disk_mb(&self.disk_path).map_err(AdmissionError::Io)?;
            let live_charge: u64 = live.iter().map(|(c, _)| self.charge_mb(*c)).sum();
            match self.check(class, n, live_charge, mem, disk) {
                Ok(()) => {
                    let path = self.slots_dir.join(format!("{}.{owner}", class.as_str()));
                    write_entry(&path, std::process::id()).map_err(|e| AdmissionError::Io(format!("{}: {e}", path.display())))?;
                    drop(guard);
                    return Ok(SlotLock(path));
                }
                Err(e @ (AdmissionError::Capacity { .. } | AdmissionError::Memory { .. } | AdmissionError::Budget { .. })) if start.elapsed() < self.queue_wait => {
                    drop(guard);
                    let _ = e;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn lock_ledger(&self) -> Result<LedgerLock, AdmissionError> {
        let p = self.slots_dir.join(".lock");
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new().create(true).append(true).mode(0o644).open(&p).map_err(|e| AdmissionError::Io(format!("open {}: {e}", p.display())))?;
        let start = Instant::now();
        loop {
            // SAFETY: flock(2) on a fd we own.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(LedgerLock(f));
            }
            if start.elapsed() >= self.lock_wait {
                return Err(AdmissionError::LockTimeout(self.lock_wait));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        // SAFETY: unlock our own fd; closing would release it anyway.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Live ledger entries `(class, pid)`; entries whose pid is gone are removed.
fn live_entries(dir: &Path) -> Vec<(VmClass, u32)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some((class, _owner)) = name.split_once('.').and_then(|(c, o)| VmClass::parse(c).map(|c| (c, o))) else { continue };
        let pid: u32 = std::fs::read_to_string(e.path()).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        if pid != 0 && Path::new(&format!("/proc/{pid}")).exists() {
            out.push((class, pid));
        } else {
            let _ = std::fs::remove_file(e.path());
        }
    }
    out
}

fn mem_available_mb() -> Result<u64, String> {
    let s = std::fs::read_to_string("/proc/meminfo").map_err(|e| format!("/proc/meminfo: {e}"))?;
    s.lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb / 1024)
        .ok_or_else(|| "MemAvailable not found".to_owned())
}

fn free_disk_mb(path: &Path) -> Result<u64, String> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: statvfs(3) with a valid C string and a zeroed out-struct.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(format!("statvfs {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64) / (1024 * 1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adm(dir: &Path) -> Admission {
        Admission {
            min_mem_mb: 6144,
            min_disk_mb: 20480,
            disk_path: ".".into(),
            slots_dir: dir.to_path_buf(),
            build_charge_mb: 4096,
            light_charge_mb: 1024,
            agent_charge_mb: 3072,
            max_build: 2,
            budget_pct: 75,
            lock_wait: Duration::from_secs(2),
            queue_wait: Duration::ZERO,
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mvm-adm-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn floors_include_the_per_class_charge_and_the_build_cap() {
        let a = adm(Path::new("."));
        // floor 6144 + build charge 4096 = 10240; light = 6144 + 1024 = 7168
        assert_eq!(a.check(VmClass::Build, 0, 0, 10239, 99999), Err(AdmissionError::Memory { have: 10239, need: 10240, charge: 4096 }));
        assert_eq!(a.check(VmClass::Build, 0, 0, 10240, 99999), Ok(()));
        assert_eq!(a.check(VmClass::Light, 0, 0, 7168, 99999), Ok(()));
        assert!(matches!(a.check(VmClass::Light, 0, 0, 7167, 99999), Err(AdmissionError::Memory { .. })));
        assert_eq!(a.check(VmClass::Build, 2, 0, 99999, 99999), Err(AdmissionError::Capacity { class: "build", live: 2, max: 2 }));
        assert_eq!(a.check(VmClass::Light, 9, 0, 99999, 99999), Ok(()), "the cap is for build VMs");
        assert_eq!(a.check(VmClass::Build, 0, 0, 99999, 20479), Err(AdmissionError::Disk { have: 20479, need: 20480 }));
    }

    #[tokio::test]
    async fn the_third_build_vm_is_refused_and_a_released_slot_is_reusable() {
        let dir = tmp("cap");
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        a.min_disk_mb = 0;
        a.build_charge_mb = 0; // this test is about the cap, not host memory
        let b1 = a.admit(VmClass::Build, "j1").await.expect("1st build admitted");
        let _b2 = a.admit(VmClass::Build, "j2").await.expect("2nd build admitted");
        assert_eq!(a.admit(VmClass::Build, "j3").await.unwrap_err(), AdmissionError::Capacity { class: "build", live: 2, max: 2 });
        let _l = a.admit(VmClass::Light, "l1").await.expect("a light VM is still admitted");
        drop(b1);
        a.admit(VmClass::Build, "j3").await.expect("slot free again after the first build ended");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stale_entries_of_dead_pids_are_reaped() {
        let dir = tmp("stale");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("build.dead1"), "4000000").unwrap(); // beyond pid_max: certainly not alive
        std::fs::write(dir.join("build.dead2"), "4000001").unwrap();
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        a.min_disk_mb = 0;
        a.build_charge_mb = 0;
        a.admit(VmClass::Build, "j1").await.expect("dead entries do not count");
        assert!(!dir.join("build.dead1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_probes_read_real_values() {
        assert!(mem_available_mb().unwrap() > 0);
        assert!(free_disk_mb(Path::new(".")).is_ok());
    }
}

#[cfg(test)]
mod budget_and_release_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn adm(dir: &Path) -> Admission {
        Admission {
            min_mem_mb: 6144,
            min_disk_mb: 0,
            disk_path: ".".into(),
            slots_dir: dir.to_path_buf(),
            build_charge_mb: 4096,
            light_charge_mb: 1024,
            agent_charge_mb: 3072,
            max_build: 2,
            budget_pct: 75,
            lock_wait: Duration::from_secs(2),
            queue_wait: Duration::ZERO,
        }
    }

    #[test]
    fn two_builds_and_lights_stop_at_the_node_budget() {
        let a = adm(Path::new("."));
        // MemAvailable 14000 MB -> budget 75% = 10500 MB. Two builds are charged 8192; lights are charged 1024 each.
        let mem = 14_000;
        assert_eq!(a.check(VmClass::Build, 1, 4096, mem, 99999), Ok(()), "2nd build: 4096 + 4096 = 8192 <= 10500");
        assert_eq!(a.check(VmClass::Light, 2, 8192, mem, 99999), Ok(()), "light #1: 9216 <= 10500");
        assert_eq!(a.check(VmClass::Light, 2, 9216, mem, 99999), Ok(()), "light #2: 10240 <= 10500");
        assert_eq!(
            a.check(VmClass::Light, 2, 10240, mem, 99999),
            Err(AdmissionError::Budget { live_charge: 10240, charge: 1024, budget: 10500, pct: 75 }),
            "light #3 would reach 11264 > 10500"
        );
        // the budget alone also stops a build that the max-2 cap would allow
        assert!(matches!(a.check(VmClass::Build, 1, 8192, mem, 99999), Err(AdmissionError::Budget { .. })));
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mvm-adm2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[tokio::test]
    async fn live_charges_are_summed_from_the_ledger_and_stop_admission_at_the_budget() {
        let dir = tmp("sum");
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        // budget = 75% of the real MemAvailable; make charges big enough that three lights cannot all fit
        let mem = mem_available_mb().unwrap();
        a.light_charge_mb = mem * 75 / 100 / 2 + 1; // two lights exceed the budget, one fits
        let l1 = a.admit(VmClass::Light, "l1").await.expect("first light fits");
        assert!(matches!(a.admit(VmClass::Light, "l2").await, Err(AdmissionError::Budget { .. })), "second would exceed the budget");
        drop(l1);
        a.admit(VmClass::Light, "l2").await.expect("fits again once the first is released");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_dead_job_pid_frees_its_slot_even_while_the_runner_lives() {
        let dir = tmp("dead");
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        a.build_charge_mb = 0;
        a.light_charge_mb = 0;
        let b1 = a.admit(VmClass::Build, "j1").await.unwrap();
        let _b2 = a.admit(VmClass::Build, "j2").await.unwrap();
        assert!(matches!(a.admit(VmClass::Build, "j3").await, Err(AdmissionError::Capacity { .. })));
        // the VMM of j1 dies (its own pid is gone) but the runner process (this test) lives on: no cleanup ran
        b1.set_pid(4_000_000);
        a.admit(VmClass::Build, "j3").await.expect("the dead job's slot was reaped by its own pid");
        assert!(!dir.join("build.j1").exists(), "stale entry removed");
        std::mem::forget(b1); // its file is already gone; do not double-remove
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_slot_is_released_when_the_holder_is_dropped_on_an_error_path() {
        let dir = tmp("drop");
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        a.build_charge_mb = 0;
        let r: Result<(), String> = (|| async {
            let _slot = a.admit(VmClass::Build, "j1").await.map_err(|e| e.to_string())?;
            Err("boot failed after admission".to_owned()) // early return drops `_slot`
        })()
        .await;
        assert!(r.is_err());
        assert!(!dir.join("build.j1").exists(), "released on the error path");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ledger_files_are_not_world_writable() {
        let dir = tmp("mode");
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        a.build_charge_mb = 0;
        let _s = a.admit(VmClass::Build, "j1").await.unwrap();
        for f in [".lock", "build.j1"] {
            let m = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(m & 0o022, 0, "{f} mode {m:o} must not be group/world writable");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Take an EXCLUSIVE, non-blocking flock on `<homes_root>/owner.lock` and hold it for as long as the returned file lives.
/// Anything that attaches `homes/owner*` (fc-console, the executor with the explicit allow flag) takes this; M1's launcher
/// takes it SHARED only while copying `owner.img` to a per-run copy, so an attach and a copy never overlap. Fails (does
/// not wait) when it is held.
pub fn lock_owner_exclusive(homes_root: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let p = homes_root.join("owner.lock");
    let f = OpenOptions::new().create(true).append(true).mode(0o644).open(&p).map_err(|e| format!("open {}: {e}", p.display()))?;
    // SAFETY: flock(2) on a fd we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(f)
    } else {
        Err(format!("{} is locked (an owner-volume copy or another attach is in progress)", p.display()))
    }
}

#[cfg(test)]
mod agent_and_owner_lock_tests {
    use super::*;

    fn adm(dir: &Path) -> Admission {
        Admission {
            min_mem_mb: 6144,
            min_disk_mb: 0,
            disk_path: ".".into(),
            slots_dir: dir.to_path_buf(),
            build_charge_mb: 4096,
            light_charge_mb: 1024,
            agent_charge_mb: 3072,
            max_build: 2,
            budget_pct: 75,
            lock_wait: Duration::from_secs(2),
            queue_wait: Duration::ZERO,
        }
    }

    #[test]
    fn the_agent_class_is_charged_3072_and_is_budgeted_not_capped() {
        let a = adm(Path::new("."));
        assert_eq!(VmClass::parse("agent"), Some(VmClass::Agent));
        assert_eq!(a.charge_mb(VmClass::Agent), 3072);
        // floor 6144 + 3072 = 9216
        assert_eq!(a.check(VmClass::Agent, 0, 0, 9216, 99999), Ok(()));
        assert_eq!(a.check(VmClass::Agent, 0, 0, 9215, 99999), Err(AdmissionError::Memory { have: 9215, need: 9216, charge: 3072 }));
        // MemAvailable 14000 -> budget 10500: with two builds live (8192) an agent (11264) is refused; with one build (4096) it fits (7168)
        assert!(matches!(a.check(VmClass::Agent, 0, 8192, 14_000, 99999), Err(AdmissionError::Budget { charge: 3072, budget: 10500, .. })));
        assert_eq!(a.check(VmClass::Agent, 0, 4096, 14_000, 99999), Ok(()));
        // three agents (9216) still fit; the fourth (12288 > 10500) does not
        assert_eq!(a.check(VmClass::Agent, 2, 6144, 14_000, 99999), Ok(()));
        assert!(matches!(a.check(VmClass::Agent, 3, 9216, 14_000, 99999), Err(AdmissionError::Budget { .. })));
    }

    #[tokio::test]
    async fn agent_entries_are_written_and_counted_in_the_ledger() {
        let dir = std::env::temp_dir().join(format!("mvm-adm3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = adm(&dir);
        a.min_mem_mb = 0;
        let mem = mem_available_mb().unwrap();
        a.agent_charge_mb = mem * 75 / 100 / 2 + 1; // one agent fits the budget, two do not
        let s = a.admit(VmClass::Agent, "a1").await.expect("agent admitted");
        assert!(dir.join("agent.a1").exists());
        assert!(matches!(a.admit(VmClass::Agent, "a2").await, Err(AdmissionError::Budget { .. })));
        drop(s);
        assert!(!dir.join("agent.a1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_lock_is_exclusive_and_blocked_by_a_shared_copy_in_progress() {
        let d = std::env::temp_dir().join(format!("mvm-ol-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let first = lock_owner_exclusive(&d).expect("free lock is taken");
        assert!(lock_owner_exclusive(&d).is_err(), "a second attach is refused while the first holds it");
        drop(first);
        // M1's launcher: SHARED while copying owner.img -> attach must be refused, then allowed after the copy
        let shared = OpenOptions::new().read(true).open(d.join("owner.lock")).unwrap();
        // SAFETY: flock(2) on a fd we own.
        assert_eq!(unsafe { libc::flock(shared.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) }, 0);
        assert!(lock_owner_exclusive(&d).is_err(), "attach waits out a copy in progress (refused)");
        drop(shared);
        lock_owner_exclusive(&d).expect("free again after the copy ended");
        let _ = std::fs::remove_dir_all(&d);
    }
}
