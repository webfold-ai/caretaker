//! Admission: one heavy VM job at a time on the node (flock) and refusal below memory/disk floors.
//! Logic lifted from `cargo-slot2`; the host wrapper `m1-fc-admit` takes the same lock file.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Admission {
    pub min_mem_mb: u64,
    pub min_disk_mb: u64,
    /// Filesystem whose free space is checked (the VM state dir).
    pub disk_path: PathBuf,
    pub lock_wait: Duration,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdmissionError {
    #[error("gave up after {0:?} waiting for the one heavy-job slot")]
    LockTimeout(Duration),
    #[error("refused: MemAvailable {have} MB < {need} MB")]
    Memory { have: u64, need: u64 },
    #[error("refused: free disk {have} MB < {need} MB")]
    Disk { have: u64, need: u64 },
    #[error("admission: {0}")]
    Io(String),
}

/// Holds the node-wide slot for as long as it lives (the flock is released when the file closes).
#[derive(Debug)]
pub struct SlotLock(#[allow(dead_code)] File);

impl Admission {
    /// Pure floor check, so it is testable without touching the host.
    pub fn check(&self, mem_avail_mb: u64, free_disk_mb: u64) -> Result<(), AdmissionError> {
        if mem_avail_mb < self.min_mem_mb {
            return Err(AdmissionError::Memory { have: mem_avail_mb, need: self.min_mem_mb });
        }
        if free_disk_mb < self.min_disk_mb {
            return Err(AdmissionError::Disk { have: free_disk_mb, need: self.min_disk_mb });
        }
        Ok(())
    }

    /// Take the slot (waiting up to `lock_wait`), then check the floors while holding it.
    pub async fn admit(&self, lock_path: &Path) -> Result<SlotLock, AdmissionError> {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(lock_path)
            .map_err(|e| AdmissionError::Io(format!("open {}: {e}", lock_path.display())))?;
        let start = Instant::now();
        loop {
            // SAFETY: flock(2) on a fd we own.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            if start.elapsed() >= self.lock_wait {
                return Err(AdmissionError::LockTimeout(self.lock_wait));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let mem = mem_available_mb().map_err(AdmissionError::Io)?;
        let disk = free_disk_mb(&self.disk_path).map_err(AdmissionError::Io)?;
        self.check(mem, disk)?; // refusal drops `f`, releasing the slot
        Ok(SlotLock(f))
    }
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

    fn adm() -> Admission {
        Admission { min_mem_mb: 6144, min_disk_mb: 20480, disk_path: ".".into(), lock_wait: Duration::from_millis(200) }
    }

    #[test]
    fn refuses_below_the_floors_and_admits_at_them() {
        let a = adm();
        assert_eq!(a.check(6143, 99999), Err(AdmissionError::Memory { have: 6143, need: 6144 }));
        assert_eq!(a.check(99999, 20479), Err(AdmissionError::Disk { have: 20479, need: 20480 }));
        assert_eq!(a.check(6144, 20480), Ok(()));
    }

    #[tokio::test]
    async fn only_one_holder_at_a_time() {
        let dir = std::env::temp_dir().join(format!("mvm-adm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join("build.lock");
        let mut a = adm();
        a.min_mem_mb = 0;
        a.min_disk_mb = 0;
        a.disk_path = dir.clone();
        let first = a.admit(&lock).await.expect("first admitted");
        assert_eq!(a.admit(&lock).await.unwrap_err(), AdmissionError::LockTimeout(a.lock_wait));
        drop(first);
        a.admit(&lock).await.expect("slot is free again after the first job ends");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_probes_read_real_values() {
        assert!(mem_available_mb().unwrap() > 0);
        assert!(free_disk_mb(Path::new(".")).is_ok());
    }
}
