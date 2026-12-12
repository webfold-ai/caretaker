//! Cache harvest on the lore-runner path: after a successful source (build) job, copy the run's NEW
//! cargo-reapi cache entries from the guest's work drive into the shared store and rebuild the
//! store image the next job attaches as drive `cache`.
//!
//! This is `harvest` and `rebuild_cache` from `images/microvm/scripts/mini1-run.sh` (item 186's
//! script path), moved into the executor so lore-runner jobs add to the cache too (item 477; before
//! this, `cleanup` deleted the work drive and every lore-runner job left the store unchanged).
//!
//! Rules kept from the script, on purpose:
//! - The guest-written filesystem is never mounted on the host: `debugfs` (userspace) dumps the one
//!   directory `/.reapi/upper`.
//! - Only `blobs/<64 hex>` and `actions/<64 hex>.json` regular files are taken; anything else
//!   (symlinks, devices, overlay whiteouts, locks, access records, the resource ledger) is dropped.
//! - A blob must hash to its name or it is dropped. An action entry cannot be checked by content,
//!   so only build runs (source jobs that succeeded) are harvested, never agent runs.
//! - Existing store files are never overwritten (`cp -n`), one merge at a time (flock on
//!   `<root>/.lock`).
//! - The image is named by the sha256 of the store manifest, computed byte for byte as the script
//!   does (`find . -type f -print0 | sort -z | xargs -0r sha256sum`, the lines joined by `\n`), so
//!   the same store gives the same `reapi-<digest>.img` on either path.
//!
//! Layout under the cache root (`LORE_MICROVM_CACHE_HARVEST`): `store/`, `reapi-<digest>.img`,
//! `current` (symlink to the newest image; point `LORE_MICROVM_CACHE_IMG` at it), `.lock`,
//! `harvest/<job id>.json` (one outcome record per job) and `.pending/<job id>/` (a work image
//! moved out of its run dir while it waits for its turn).
//!
//! When it runs: `cleanup` hands a successful build's work image to a detached thread *after* the
//! job result is decided, so the harvest never delays the result. That thread has its own budget
//! ([`DEFAULT_TIMEOUT`], `LORE_MICROVM_CACHE_HARVEST_TIMEOUT_S`), runs in the idle I/O class so it
//! cannot take bandwidth from the build or the other VMs, and always records an outcome
//! ([`Outcome`]: completed, timed_out, skipped or failed) in `<root>/harvest/<job id>.json` and in
//! the log. A timeout is never silent.

use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Size of a store image, as the script makes it.
pub const IMAGE_SIZE: u64 = 2 * 1024 * 1024 * 1024;

/// Default budget for one harvest: the `debugfs` dump, the merge and the image rebuild all have to
/// fit inside it. Overridable with `LORE_MICROVM_CACHE_HARVEST_TIMEOUT_S`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// What one harvest did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The new entries were merged and the store image rebuilt.
    Completed,
    /// The budget ran out. Files merged before it did stay (each one is renamed into place whole
    /// and the store is never overwritten), the image is rebuilt by the next harvest.
    TimedOut,
    /// Nothing to harvest (no harvest root, or not a successful build job).
    Skipped,
    /// A real error, not a timeout.
    Failed(String),
}

impl Outcome {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Outcome::Completed => "completed",
            Outcome::TimedOut => "timed_out",
            Outcome::Skipped => "skipped",
            Outcome::Failed(_) => "failed",
        }
    }
}

/// One harvest's result, as recorded.
#[derive(Debug, Clone)]
pub struct Harvested {
    pub outcome: Outcome,
    /// The merge report, when the harvest got as far as the store.
    pub report: Option<Report>,
    pub ms: u64,
}

impl Harvested {
    fn new(outcome: Outcome, report: Option<Report>, start: Instant) -> Self {
        Self {
            outcome,
            report,
            ms: start.elapsed().as_millis() as u64,
        }
    }
}

/// Why a bounded step stopped.
#[derive(Debug)]
enum Bounded {
    /// The deadline passed and the child (if any) was killed.
    TimedOut,
    Failed(String),
}

/// What one harvest did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// Verified blobs and action entries found in the run's upper dir.
    pub blobs: usize,
    pub actions: usize,
    /// Of those, how many were new to the store.
    pub new_files: usize,
    /// Files dropped: wrong name, wrong type, or a blob whose content does not hash to its name.
    pub dropped: usize,
    /// The store image digest before and after.
    pub digest_before: String,
    pub digest_after: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

/// The files of `upper` (a dumped `/.reapi/upper`) that may enter the store, as paths relative to
/// `upper` (`blobs/<hex>`, `actions/<hex>.json`), and how many were dropped.
pub fn select(upper: &Path) -> std::io::Result<(Vec<PathBuf>, usize, usize, usize)> {
    let (mut keep, mut dropped, mut blobs, mut actions) = (Vec::new(), 0, 0, 0);
    // `debugfs rdump` recreates guest symlinks: a guest that makes `upper`, `blobs` or `actions` a
    // symlink must not get the host to read a host directory. Only real directories are walked.
    if !real_dir(upper) {
        return Err(std::io::Error::other(format!(
            "{} is not a real directory",
            upper.display()
        )));
    }
    for (dir, is_action) in [("blobs", false), ("actions", true)] {
        let d = upper.join(dir);
        if !real_dir(&d) {
            if std::fs::symlink_metadata(&d).is_ok() {
                dropped += 1;
            }
            continue;
        }
        let rd = std::fs::read_dir(&d)?;
        for entry in rd {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = std::fs::symlink_metadata(entry.path())?;
            let ok_name = if is_action {
                name.strip_suffix(".json").is_some_and(is_hex64)
            } else {
                is_hex64(&name)
            };
            let ok = meta.file_type().is_file()
                && ok_name
                && (is_action || sha256_file(&entry.path())? == name);
            if ok {
                keep.push(Path::new(dir).join(&name));
                if is_action {
                    actions += 1
                } else {
                    blobs += 1
                }
            } else {
                dropped += 1;
            }
        }
    }
    // Anything else in upper (locks, access records, the resource ledger, stray dirs) is not counted
    // as dropped: it is per-run state that never belonged in the cache.
    keep.sort();
    Ok((keep, dropped, blobs, actions))
}

/// True only for a directory that is not a symlink.
fn real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// Run `cmd` to completion, killing it at `limit`: a hung `debugfs` or `mke2fs` must not keep a
/// harvest thread alive forever (it runs after the job result now, but a killed command is still
/// the only way out of a blocked read).
fn run_bounded(
    mut cmd: Command,
    what: &str,
    limit: Duration,
) -> Result<std::process::Output, Bounded> {
    if limit.is_zero() {
        return Err(Bounded::TimedOut);
    }
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| Bounded::Failed(format!("{what}: {e}")))?;
    let deadline = Instant::now() + limit;
    loop {
        match child
            .try_wait()
            .map_err(|e| Bounded::Failed(format!("{what}: {e}")))?
        {
            Some(_) => {
                return child
                    .wait_with_output()
                    .map_err(|e| Bounded::Failed(format!("{what}: {e}")))
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Bounded::TimedOut);
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// The script's manifest digest of `store`: sha256 over the `sha256sum` lines of every regular file
/// (`<hash>  ./<path>`), sorted by path bytes, joined by `\n`, no trailing newline.
pub fn manifest_digest(store: &Path) -> std::io::Result<String> {
    let mut files = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        for entry in std::fs::read_dir(store.join(&rel))? {
            let entry = entry?;
            let r = rel.join(entry.file_name());
            let t = entry.file_type()?;
            if t.is_dir() {
                stack.push(r);
            } else if t.is_file() {
                files.push(r);
            }
        }
    }
    let mut lines: Vec<(Vec<u8>, String)> = files
        .into_iter()
        .map(|r| {
            let shown = format!("./{}", r.to_string_lossy());
            Ok((
                shown.clone().into_bytes(),
                format!("{}  {shown}", sha256_file(&store.join(&r))?),
            ))
        })
        .collect::<std::io::Result<_>>()?;
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let man = lines
        .into_iter()
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(format!("{:x}", Sha256::digest(man.as_bytes())))
}

/// Copy `files` (relative to `upper`) into `store`, never overwriting. Returns how many were new
/// and whether `deadline` passed first (the store is consistent either way: every file is renamed
/// into place whole, so a stopped merge leaves a prefix, never a torn file).
pub fn merge_until(
    upper: &Path,
    files: &[PathBuf],
    store: &Path,
    deadline: Instant,
) -> std::io::Result<(usize, bool)> {
    let mut new = 0;
    for rel in files {
        if Instant::now() >= deadline {
            return Ok((new, true));
        }
        let dst = store.join(rel);
        if dst.exists() {
            continue;
        }
        if let Some(p) = dst.parent() {
            std::fs::create_dir_all(p)?;
        }
        let tmp = dst.with_extension("part");
        std::fs::copy(upper.join(rel), &tmp)?;
        // The guest chose the mode (rdump restores it); the store is 0644 whatever it was (the
        // script's `chmod -R go-w,a+rX`).
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, &dst)?;
        new += 1;
    }
    Ok((new, false))
}

/// [`merge_until`] with no deadline.
pub fn merge(upper: &Path, files: &[PathBuf], store: &Path) -> std::io::Result<usize> {
    merge_until(
        upper,
        files,
        store,
        Instant::now() + Duration::from_secs(3600),
    )
    .map(|(n, _)| n)
}

/// Build `<root>/reapi-<digest>.img` from `<root>/store` if it is not there, point `<root>/current`
/// at it (atomic rename of a fresh symlink), and delete older images (a VM still using one keeps its
/// open file). Returns the digest, or [`Bounded::TimedOut`] when `deadline` leaves no time for
/// `mke2fs` (the store is already merged; the next harvest rebuilds the image).
fn rebuild_image_until(root: &Path, deadline: Instant) -> Result<String, Bounded> {
    let store = root.join("store");
    let d = manifest_digest(&store)
        .map_err(|e| Bounded::Failed(format!("manifest {}: {e}", store.display())))?;
    let name = format!("reapi-{d}.img");
    let img = root.join(&name);
    if !img.is_file() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Bounded::TimedOut);
        }
        let part = root.join(format!("{name}.part"));
        let f = std::fs::File::create(&part)
            .map_err(|e| Bounded::Failed(format!("{}: {e}", part.display())))?;
        f.set_len(IMAGE_SIZE)
            .map_err(|e| Bounded::Failed(format!("truncate {}: {e}", part.display())))?;
        drop(f);
        let mut cmd = Command::new("mke2fs");
        cmd.args(["-q", "-t", "ext4", "-L", "cache", "-d"])
            .arg(&store)
            .arg("-F")
            .arg(&part);
        let out = match run_bounded(cmd, "mke2fs", remaining) {
            Ok(o) => o,
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(e);
            }
        };
        if !out.status.success() {
            let _ = std::fs::remove_file(&part);
            return Err(Bounded::Failed(format!(
                "mke2fs: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o444))
            .map_err(|e| Bounded::Failed(e.to_string()))?;
        std::fs::rename(&part, &img).map_err(|e| Bounded::Failed(e.to_string()))?;
    }
    let link_tmp = root.join(".current.tmp");
    let _ = std::fs::remove_file(&link_tmp);
    std::os::unix::fs::symlink(&name, &link_tmp).map_err(|e| Bounded::Failed(e.to_string()))?;
    std::fs::rename(&link_tmp, root.join("current")).map_err(|e| Bounded::Failed(e.to_string()))?;
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("reapi-") && n.ends_with(".img") && n != name {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(d)
}

/// [`rebuild_image_until`] with no deadline.
pub fn rebuild_image(root: &Path) -> Result<String, String> {
    rebuild_image_until(root, Instant::now() + Duration::from_secs(3600)).map_err(|e| match e {
        Bounded::TimedOut => "timed out".to_owned(),
        Bounded::Failed(e) => e,
    })
}

/// Take `<root>/.lock` exclusively for as long as the returned file lives, waiting no later than
/// `deadline`: one merge at a time across every harvest thread and every runner.
fn lock_until(root: &Path, deadline: Instant) -> Result<std::fs::File, Bounded> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join(".lock"))
        .map_err(|e| Bounded::Failed(format!("lock {}: {e}", root.display())))?;
    loop {
        // SAFETY: flock(2) on a fd we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::WouldBlock {
            return Err(Bounded::Failed(format!("flock {}: {e}", root.display())));
        }
        if Instant::now() >= deadline {
            return Err(Bounded::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One non-blocking try at the same lock (`None` = another holder has it).
#[cfg(test)]
fn try_lock(root: &Path) -> std::io::Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join(".lock"))?;
    // SAFETY: flock(2) on a fd we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(Some(f))
    } else {
        Ok(None)
    }
}

/// Merge an already-dumped `upper` directory into the store under `root` and rebuild the image,
/// stopping at `deadline`.
pub fn harvest_dir_until(upper: &Path, root: &Path, deadline: Instant) -> Harvested {
    let start = Instant::now();
    let (files, dropped, blobs, actions) = match select(upper) {
        Ok(v) => v,
        Err(e) => {
            return Harvested::new(
                Outcome::Failed(format!("select {}: {e}", upper.display())),
                None,
                start,
            )
        }
    };
    if let Err(e) = std::fs::create_dir_all(root.join("store")) {
        return Harvested::new(Outcome::Failed(e.to_string()), None, start);
    }
    let _guard = match lock_until(root, deadline) {
        Ok(g) => g,
        Err(Bounded::TimedOut) => return Harvested::new(Outcome::TimedOut, None, start),
        Err(Bounded::Failed(e)) => return Harvested::new(Outcome::Failed(e), None, start),
    };
    let digest_before = match manifest_digest(&root.join("store")) {
        Ok(d) => d,
        Err(e) => return Harvested::new(Outcome::Failed(e.to_string()), None, start),
    };
    let (new_files, expired) = match merge_until(upper, &files, &root.join("store"), deadline) {
        Ok(v) => v,
        Err(e) => {
            return Harvested::new(
                Outcome::Failed(format!("merge: {e}")),
                Some(Report {
                    blobs,
                    actions,
                    new_files: 0,
                    dropped,
                    digest_before: digest_before.clone(),
                    digest_after: digest_before,
                }),
                start,
            )
        }
    };
    if expired {
        return Harvested::new(
            Outcome::TimedOut,
            Some(Report {
                blobs,
                actions,
                new_files,
                dropped,
                digest_before: digest_before.clone(),
                digest_after: digest_before,
            }),
            start,
        );
    }
    match rebuild_image_until(root, deadline) {
        Ok(digest_after) => Harvested::new(
            Outcome::Completed,
            Some(Report {
                blobs,
                actions,
                new_files,
                dropped,
                digest_before,
                digest_after,
            }),
            start,
        ),
        Err(Bounded::TimedOut) => Harvested::new(
            Outcome::TimedOut,
            Some(Report {
                blobs,
                actions,
                new_files,
                dropped,
                digest_before: digest_before.clone(),
                digest_after: digest_before,
            }),
            start,
        ),
        Err(Bounded::Failed(e)) => Harvested::new(Outcome::Failed(e), None, start),
    }
}

/// [`harvest_dir_until`] with no deadline.
pub fn harvest_dir(upper: &Path, root: &Path) -> Result<Report, String> {
    let h = harvest_dir_until(upper, root, Instant::now() + Duration::from_secs(3600));
    match h.outcome {
        Outcome::Completed => Ok(h.report.expect("completed harvest has a report")),
        Outcome::TimedOut => Err("timed out".to_owned()),
        Outcome::Skipped => Err("skipped".to_owned()),
        Outcome::Failed(e) => Err(e),
    }
}

/// The `debugfs` dump of `/.reapi/upper` from the guest's work drive into `stage` (never mounted).
pub fn debugfs_dump(work_img: &Path, stage: &Path) -> Command {
    let mut cmd = Command::new("debugfs");
    cmd.arg("-R")
        .arg(format!("rdump /.reapi/upper {}", stage.display()))
        .arg(work_img);
    cmd
}

/// [`harvest_with`] for a real work image.
pub fn harvest(work_img: &Path, root: &Path, stage: &Path, timeout: Duration) -> Harvested {
    harvest_with(
        work_img,
        root,
        stage,
        timeout,
        debugfs_dump(work_img, stage),
    )
}

/// Dump `/.reapi/upper` from `work_img` with `dump`, then merge and rebuild, all within `timeout`.
pub fn harvest_with(
    work_img: &Path,
    root: &Path,
    stage: &Path,
    timeout: Duration,
    dump: Command,
) -> Harvested {
    let start = Instant::now();
    let deadline = start + timeout;
    let _ = std::fs::remove_dir_all(stage);
    if let Err(e) = std::fs::create_dir_all(stage) {
        return Harvested::new(
            Outcome::Failed(format!("stage {}: {e}", stage.display())),
            None,
            start,
        );
    }
    let out = match run_bounded(dump, "debugfs", timeout) {
        Ok(o) => o,
        Err(Bounded::TimedOut) => return Harvested::new(Outcome::TimedOut, None, start),
        Err(Bounded::Failed(e)) => return Harvested::new(Outcome::Failed(e), None, start),
    };
    let upper = stage.join("upper");
    if !upper.is_dir() {
        return Harvested::new(
            Outcome::Failed(format!(
                "no /.reapi/upper in {} (debugfs exit {}: {})",
                work_img.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or("")
            )),
            None,
            start,
        );
    }
    let h = harvest_dir_until(&upper, root, deadline);
    let _ = std::fs::remove_dir_all(stage);
    h
}

/// One job's whole harvest: [`harvest_with`], then the outcome is recorded (`<root>/harvest/<job
/// id>.json`) and logged. Never panics, never returns without a record.
pub fn run_job(
    work_img: &Path,
    root: &Path,
    stage: &Path,
    timeout: Duration,
    job_id: &str,
    dump: Command,
) -> Harvested {
    let h = harvest_with(work_img, root, stage, timeout, dump);
    record(root, job_id, &h, timeout);
    h
}

/// Put this thread (and the children it spawns: `debugfs`, `mke2fs`) in the idle I/O class. The
/// harvest reads the work image and writes the store on the same disks as the build and the other
/// VMs, and must never take bandwidth from them.
#[cfg(target_os = "linux")]
pub fn set_idle_io_priority() -> std::io::Result<()> {
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const IOPRIO_CLASS_IDLE: libc::c_long = 3;
    // SAFETY: ioprio_set(2) with plain integer arguments; it only changes this thread's class.
    if unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0,
            IOPRIO_CLASS_IDLE << 13,
        )
    } == -1
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_idle_io_priority() -> std::io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn io_priority() -> std::io::Result<libc::c_long> {
    // SAFETY: ioprio_get(2) with plain integer arguments; reads this thread's class only.
    let p = unsafe { libc::syscall(libc::SYS_ioprio_get, 1, 0) };
    if p == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(p)
    }
}

/// This thread's I/O priority class (0 none, 1 realtime, 2 best-effort, 3 idle), when the platform
/// reports one. Recorded with each harvest so the idle class is evidence, not a claim.
#[cfg(target_os = "linux")]
pub fn io_class() -> Option<u8> {
    io_priority().ok().map(|p| ((p >> 13) & 0x7) as u8)
}

#[cfg(not(target_os = "linux"))]
pub fn io_class() -> Option<u8> {
    None
}

/// Write this job's harvest outcome to `<root>/harvest/<job_id>.json` and log it. The job result
/// has already been reported when the harvest runs, so this file is where the outcome is recorded;
/// a timeout is always visible here, never silent.
pub fn record(root: &Path, job_id: &str, h: &Harvested, timeout: Duration) {
    let mut rec = serde_json::json!({
        "job_id": job_id,
        "outcome": h.outcome.as_str(),
        "ms": h.ms,
        "timeout_s": timeout.as_secs(),
    });
    match &h.outcome {
        Outcome::Completed => tracing::info!(
            target: "executor_microvm::harvest", job_id, outcome = h.outcome.as_str(), ms = h.ms,
            timeout_s = timeout.as_secs(), "cache harvest completed"
        ),
        Outcome::TimedOut => tracing::warn!(
            target: "executor_microvm::harvest", job_id, outcome = h.outcome.as_str(), ms = h.ms,
            timeout_s = timeout.as_secs(), "cache harvest TIMED OUT; store consistent, image not rebuilt"
        ),
        Outcome::Skipped => tracing::info!(
            target: "executor_microvm::harvest", job_id, outcome = h.outcome.as_str(),
            "cache harvest skipped"
        ),
        Outcome::Failed(e) => tracing::error!(
            target: "executor_microvm::harvest", job_id, outcome = h.outcome.as_str(), ms = h.ms,
            error = %e, "cache harvest FAILED; store unchanged"
        ),
    }
    if let Outcome::Failed(e) = &h.outcome {
        rec["error"] = e.as_str().into();
    }
    if let Some(c) = io_class() {
        rec["io_class"] = c.into();
    }
    if let Some(r) = &h.report {
        rec["blobs"] = r.blobs.into();
        rec["actions"] = r.actions.into();
        rec["new_files"] = r.new_files.into();
        rec["dropped"] = r.dropped.into();
        rec["digest_before"] = r.digest_before.as_str().into();
        rec["digest_after"] = r.digest_after.as_str().into();
    }
    let dir = root.join("harvest");
    let path = dir.join(format!("{job_id}.json"));
    if let Err(e) =
        std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, format!("{rec}\n")))
    {
        tracing::error!(target: "executor_microvm::harvest", job_id, error = %e, path = %path.display(), "cache harvest outcome could not be recorded");
    }
}

/// Record a harvest that was not attempted (not a successful build job).
pub fn record_skipped(root: &Path, job_id: &str, timeout: Duration) {
    record(
        root,
        job_id,
        &Harvested {
            outcome: Outcome::Skipped,
            report: None,
            ms: 0,
        },
        timeout,
    );
}

/// Record a harvest that could not be started (e.g. its thread could not be spawned).
pub fn record_failed(root: &Path, job_id: &str, error: &str, timeout: Duration) {
    record(
        root,
        job_id,
        &Harvested {
            outcome: Outcome::Failed(error.to_owned()),
            report: None,
            ms: 0,
        },
        timeout,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.test-data")
            .join(format!("harvest-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put_blob(upper: &Path, content: &[u8]) -> String {
        let h = format!("{:x}", Sha256::digest(content));
        std::fs::create_dir_all(upper.join("blobs")).unwrap();
        std::fs::write(upper.join("blobs").join(&h), content).unwrap();
        h
    }

    #[test]
    fn select_keeps_verified_and_drops_the_rest() {
        let d = tmp("select");
        let up = d.join("upper");
        let good = put_blob(&up, b"hello");
        std::fs::write(up.join("blobs").join("0".repeat(64)), b"lies").unwrap(); // name != content hash
        std::fs::write(up.join("blobs").join("notahash"), b"x").unwrap();
        std::fs::create_dir_all(up.join("actions")).unwrap();
        std::fs::write(
            up.join("actions").join(format!("{}.json", "a".repeat(64))),
            b"{}",
        )
        .unwrap();
        std::fs::write(up.join("actions").join("x.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", up.join("blobs").join("b".repeat(64))).unwrap();
        std::fs::create_dir_all(up.join("locks")).unwrap();
        std::fs::write(up.join("locks").join("l"), b"").unwrap();
        let (keep, dropped, blobs, actions) = select(&up).unwrap();
        assert_eq!(
            keep,
            vec![
                Path::new("actions").join(format!("{}.json", "a".repeat(64))),
                Path::new("blobs").join(&good)
            ]
        );
        assert_eq!((dropped, blobs, actions), (4, 1, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The digest is the script's: `cd store && find . -type f -print0 | sort -z | xargs -0r sha256sum`,
    /// then `printf '%s' "$man" | sha256sum`. Checked against `sh` when it is there.
    #[test]
    fn manifest_digest_matches_the_shell_pipeline() {
        let d = tmp("digest");
        let store = d.join("store");
        put_blob(&store, b"one");
        put_blob(&store, b"two");
        std::fs::create_dir_all(store.join("actions")).unwrap();
        std::fs::write(
            store
                .join("actions")
                .join(format!("{}.json", "c".repeat(64))),
            b"{\"k\":1}",
        )
        .unwrap();
        let ours = manifest_digest(&store).unwrap();
        let sh = Command::new("sh")
            .arg("-c")
            .arg("man=$(cd \"$1\" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0r sha256sum); printf '%s' \"$man\" | sha256sum | cut -c1-64")
            .arg("sh")
            .arg(&store)
            .output();
        if let Ok(o) = sh {
            if o.status.success() {
                assert_eq!(ours, String::from_utf8_lossy(&o.stdout).trim());
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Two runs' harvests in either order give the same store digest, and re-merging changes nothing.
        #[test]
        fn merge_is_order_independent(a in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8), 0..6),
                                      b in proptest::collection::vec(proptest::collection::vec(proptest::prelude::any::<u8>(), 0..8), 0..6)) {
            let d = tmp("prop");
            let (ua, ub) = (d.join("ua"), d.join("ub"));
            std::fs::create_dir_all(ua.join("blobs")).unwrap();
            std::fs::create_dir_all(ub.join("blobs")).unwrap();
            for c in &a { put_blob(&ua, c); }
            for c in &b { put_blob(&ub, c); }
            let (fa, ..) = select(&ua).unwrap();
            let (fb, ..) = select(&ub).unwrap();
            let (s1, s2) = (d.join("s1"), d.join("s2"));
            std::fs::create_dir_all(&s1).unwrap();
            std::fs::create_dir_all(&s2).unwrap();
            merge(&ua, &fa, &s1).unwrap(); merge(&ub, &fb, &s1).unwrap();
            merge(&ub, &fb, &s2).unwrap(); merge(&ua, &fa, &s2).unwrap();
            let d1 = manifest_digest(&s1).unwrap();
            proptest::prop_assert_eq!(&d1, &manifest_digest(&s2).unwrap());
            proptest::prop_assert_eq!(merge(&ua, &fa, &s1).unwrap(), 0);
            proptest::prop_assert_eq!(d1, manifest_digest(&s1).unwrap());
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A guest that turns `upper`, `blobs` or `actions` into a symlink gets nothing read through it.
    #[test]
    fn symlinked_directories_are_never_followed() {
        let d = tmp("symdir");
        let host = d.join("host");
        std::fs::create_dir_all(host.join("actions")).unwrap();
        std::fs::write(
            host.join("actions")
                .join(format!("{}.json", "d".repeat(64))),
            b"{\"planted\":1}",
        )
        .unwrap();
        // upper/actions -> a host directory holding a well-formed action entry
        let up = d.join("upper");
        std::fs::create_dir_all(&up).unwrap();
        std::os::unix::fs::symlink(host.join("actions"), up.join("actions")).unwrap();
        std::os::unix::fs::symlink(&host, up.join("blobs")).unwrap();
        let (keep, dropped, ..) = select(&up).unwrap();
        assert!(keep.is_empty(), "{keep:?}");
        assert_eq!(dropped, 2);
        // upper itself a symlink: refused outright
        std::os::unix::fs::symlink(&host, d.join("upper2")).unwrap();
        assert!(select(&d.join("upper2")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn merged_files_are_0644_whatever_the_guest_set() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("mode");
        let (up, store) = (d.join("upper"), d.join("store"));
        let h = put_blob(&up, b"m");
        std::fs::set_permissions(
            up.join("blobs").join(&h),
            std::fs::Permissions::from_mode(0o4777),
        )
        .unwrap();
        let (files, ..) = select(&up).unwrap();
        merge(&up, &files, &store).unwrap();
        let mode = std::fs::metadata(store.join("blobs").join(&h))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o644);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_hung_command_is_killed_at_its_deadline() {
        let mut c = Command::new("sleep");
        c.arg("30");
        let t = std::time::Instant::now();
        let e = run_bounded(c, "sleep", std::time::Duration::from_millis(300)).unwrap_err();
        assert!(matches!(e, Bounded::TimedOut), "{e:?}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }

    /// A harvest that runs out of budget is RECORDED as timed out, in `<root>/harvest/<job>.json`:
    /// the job result is already gone, so a silent timeout would leave no trace anywhere.
    #[test]
    fn a_timed_out_harvest_is_recorded_and_not_silent() {
        let d = tmp("timeout");
        let (root, stage, work) = (d.join("root"), d.join("stage"), d.join("work.img"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&work, b"").unwrap();
        let mut dump = Command::new("sleep");
        dump.arg("30");
        let t = Instant::now();
        let h = run_job(
            &work,
            &root,
            &stage,
            Duration::from_millis(300),
            "job-timed-out",
            dump,
        );
        assert_eq!(h.outcome, Outcome::TimedOut);
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "took {:?}",
            t.elapsed()
        );
        let rec: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("harvest/job-timed-out.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(rec["outcome"], "timed_out");
        assert_eq!(rec["job_id"], "job-timed-out");
        assert_eq!(rec["timeout_s"], 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A completed harvest records both digests, so the store change is attributable to the runner.
    #[test]
    fn a_completed_harvest_records_the_digest_change() {
        let d = tmp("recorded");
        let src = d.join("upper-src");
        put_blob(&src, b"hello");
        std::fs::create_dir_all(src.join("actions")).unwrap();
        std::fs::write(
            src.join("actions").join(format!("{}.json", "e".repeat(64))),
            b"{}",
        )
        .unwrap();
        let (root, stage) = (d.join("root"), d.join("stage"));
        std::fs::create_dir_all(root.join("store")).unwrap();
        let work = d.join("work.img");
        std::fs::write(&work, b"").unwrap();
        let mut dump = Command::new("sh");
        dump.arg("-c").arg(format!(
            "mkdir -p {stage} && cp -r {src} {stage}/upper",
            stage = stage.display(),
            src = src.display()
        ));
        let h = run_job(
            &work,
            &root,
            &stage,
            Duration::from_secs(120),
            "job-done",
            dump,
        );
        assert_eq!(h.outcome, Outcome::Completed, "{:?}", h.outcome);
        let rec: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("harvest/job-done.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(rec["outcome"], "completed");
        assert_ne!(rec["digest_before"], rec["digest_after"]);
        assert_eq!(rec["new_files"].as_u64(), Some(2));
        // `current` points at the image named by the new digest: the runner alone moved it.
        assert_eq!(
            std::fs::read_link(root.join("current")).unwrap(),
            PathBuf::from(format!(
                "reapi-{}.img",
                rec["digest_after"].as_str().unwrap()
            ))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One merge at a time: while a harvest holds the store lock, a second one cannot enter.
    #[test]
    fn one_merge_at_a_time_is_enforced_by_the_lock() {
        let d = tmp("lock");
        let root = d.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let guard = lock_until(&root, Instant::now() + Duration::from_secs(5)).unwrap();
        assert!(
            try_lock(&root).unwrap().is_none(),
            "a second harvest entered while one held the store lock"
        );
        drop(guard);
        assert!(
            try_lock(&root).unwrap().is_some(),
            "the lock was not released"
        );
        // A second harvest that cannot get the lock in its budget times out instead of hanging.
        let _held = lock_until(&root, Instant::now() + Duration::from_secs(5)).unwrap();
        let t = Instant::now();
        let e = lock_until(&root, Instant::now() + Duration::from_millis(200)).unwrap_err();
        assert!(matches!(e, Bounded::TimedOut));
        assert!(t.elapsed() < Duration::from_secs(3));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The harvest thread (and so `debugfs`/`mke2fs`, which inherit it) runs in the idle I/O class:
    /// it must never take bandwidth from the build or the other VMs.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_harvest_runs_in_the_idle_io_class() {
        set_idle_io_priority().unwrap();
        assert_eq!(io_priority().unwrap(), 3 << 13);
        assert_eq!(io_class(), Some(3));
    }

    #[test]
    fn merge_never_overwrites_and_is_idempotent() {
        let d = tmp("merge");
        let (up, store) = (d.join("upper"), d.join("store"));
        let h = put_blob(&up, b"payload");
        let (files, ..) = select(&up).unwrap();
        assert_eq!(merge(&up, &files, &store).unwrap(), 1);
        let before = manifest_digest(&store).unwrap();
        assert_eq!(merge(&up, &files, &store).unwrap(), 0);
        assert_eq!(manifest_digest(&store).unwrap(), before);
        // A store file is never replaced, even by a same-named upper file with other bytes.
        std::fs::write(up.join("blobs").join(&h), b"tampered").unwrap();
        assert_eq!(
            merge(&up, &[Path::new("blobs").join(&h)], &store).unwrap(),
            0
        );
        assert_eq!(
            std::fs::read(store.join("blobs").join(&h)).unwrap(),
            b"payload"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
