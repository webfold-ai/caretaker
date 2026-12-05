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
}

impl VmClass {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            VmClass::Build => "build",
            VmClass::Light => "light",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "build" => Some(VmClass::Build),
            "light" => Some(VmClass::Light),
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
    pub max_build: usize,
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
    #[error("refused: free disk {have} MB < {need} MB")]
    Disk { have: u64, need: u64 },
    #[error("admission: {0}")]
    Io(String),
}

/// A registered ledger entry; the slot is released (file removed) when this is dropped.
#[derive(Debug)]
pub struct SlotLock(PathBuf);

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
        }
    }

    /// Pure check, testable without touching the host.
    pub fn check(&self, class: VmClass, live_of_class: usize, mem_avail_mb: u64, free_disk_mb: u64) -> Result<(), AdmissionError> {
        if class == VmClass::Build && live_of_class >= self.max_build {
            return Err(AdmissionError::Capacity { class: class.as_str(), live: live_of_class, max: self.max_build });
        }
        let charge = self.charge_mb(class);
        let need = self.min_mem_mb + charge;
        if mem_avail_mb < need {
            return Err(AdmissionError::Memory { have: mem_avail_mb, need, charge });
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
            match self.check(class, n, mem, disk) {
                Ok(()) => {
                    let path = self.slots_dir.join(format!("{}.{owner}", class.as_str()));
                    std::fs::write(&path, std::process::id().to_string()).map_err(|e| AdmissionError::Io(format!("{}: {e}", path.display())))?;
                    drop(guard);
                    return Ok(SlotLock(path));
                }
                Err(e @ (AdmissionError::Capacity { .. } | AdmissionError::Memory { .. })) if start.elapsed() < self.queue_wait => {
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
        let f = OpenOptions::new().create(true).append(true).open(&p).map_err(|e| AdmissionError::Io(format!("open {}: {e}", p.display())))?;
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
            max_build: 2,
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
        assert_eq!(a.check(VmClass::Build, 0, 10239, 99999), Err(AdmissionError::Memory { have: 10239, need: 10240, charge: 4096 }));
        assert_eq!(a.check(VmClass::Build, 0, 10240, 99999), Ok(()));
        assert_eq!(a.check(VmClass::Light, 0, 7168, 99999), Ok(()));
        assert!(matches!(a.check(VmClass::Light, 0, 7167, 99999), Err(AdmissionError::Memory { .. })));
        assert_eq!(a.check(VmClass::Build, 2, 99999, 99999), Err(AdmissionError::Capacity { class: "build", live: 2, max: 2 }));
        assert_eq!(a.check(VmClass::Light, 9, 99999, 99999), Ok(()), "the cap is for build VMs");
        assert_eq!(a.check(VmClass::Build, 0, 99999, 20479), Err(AdmissionError::Disk { have: 20479, need: 20480 }));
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
