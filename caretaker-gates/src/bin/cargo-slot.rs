//! `cargo-slot`: the build box's single cargo lane. Same arguments as cargo.
//!
//! ```text
//! cargo-slot test -j3 --test foo
//! ```
//!
//! 1. Resource gate ([`caretaker_gates::build_slot::evaluate`]): waits, bounded by `CARGO_SLOT_WAIT_S`,
//!    until disk, memory, swap churn and swap headroom allow one more capped build. Every wait line says
//!    which condition failed and with what numbers.
//! 2. One slot: an exclusive lock on `/var/tmp/ufp-cargo.lock`.
//! 3. cargo runs in `systemd-run --user --scope` (MemoryMax 3500M, MemoryHigh 3000M, MemorySwapMax 256M,
//!    CPUWeight 20), `nice -n 15`, `timeout 5400`, with `CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
//!    CARGO_PROFILE_DEV_DEBUG=0`.
//!
//! Exit 75 = could not start in time (it prints why). Otherwise cargo's own exit code.
//! Knobs: `CARGO_SLOT_MIN_MEM_MB` (3800), `CARGO_SLOT_MIN_DISK_MB` (8000), `CARGO_SLOT_WAIT_S` (3600),
//! `CARGO_SLOT_MAX_CHURN` KB/s (2048), `CARGO_SLOT_MAX_SWAP_MB` (swap total minus 768).

use std::fs::{File, OpenOptions, TryLockError};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use caretaker_gates::build_slot::{
    churn_kb_s, describe, evaluate, parse_df_avail_mb, parse_meminfo, parse_vmstat, Readings, SlotError,
    Thresholds, EXIT_NOT_STARTED, LOCK_PATH,
};

const POLL: Duration = Duration::from_secs(30);
const CHURN_WINDOW: Duration = Duration::from_secs(2);
const LOCK_POLL: Duration = Duration::from_secs(2);

fn say(msg: &str) {
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        % 86_400;
    eprintln!(
        "[cargo-slot {:02}:{:02}:{:02}Z] {msg}",
        s / 3600,
        s % 3600 / 60,
        s % 60
    );
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn read_vmstat() -> Result<(u64, u64), String> {
    parse_vmstat(&read("/proc/vmstat")?).map_err(|e: SlotError| e.to_string())
}

fn disk_free_mb() -> Result<u64, String> {
    let out = Command::new("df")
        .args(["-m", "--output=avail", "/"])
        .output()
        .map_err(|e| format!("cannot run df: {e}"))?;
    parse_df_avail_mb(&String::from_utf8_lossy(&out.stdout)).map_err(|e| e.to_string())
}

/// One reading of the box. Takes `CHURN_WINDOW` because churn is a rate.
fn sample() -> Result<Readings, String> {
    let before = read_vmstat()?;
    let t0 = Instant::now();
    sleep(CHURN_WINDOW);
    let after = read_vmstat()?;
    let secs = t0.elapsed().as_secs_f64();
    let (mem_available_mb, swap_total_mb, swap_free_mb) =
        parse_meminfo(&read("/proc/meminfo")?).map_err(|e| e.to_string())?;
    Ok(Readings {
        disk_free_mb: disk_free_mb()?,
        mem_available_mb,
        swap_total_mb,
        swap_used_mb: swap_total_mb.saturating_sub(swap_free_mb),
        swap_churn_kb_s: churn_kb_s(before, after, secs),
    })
}

fn cargo_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cargo/bin/cargo"))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("cargo"))
}

fn exit_code_of(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    match status.code() {
        Some(c) => c as u8,
        None => 128u8.wrapping_add(status.signal().unwrap_or(0) as u8),
    }
}

fn run() -> Result<u8, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let t = Thresholds::from_env(|k| std::env::var(k).ok()).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(t.wait_s);

    // 1) resource gate
    let readings = loop {
        let r = sample()?;
        let blocks = evaluate(&r, &t);
        if blocks.is_empty() {
            break r;
        }
        let why = describe(&blocks);
        if Instant::now() >= deadline {
            say(&format!(
                "gave up after {}s: {why}. Report this line to the coordinator.",
                t.wait_s
            ));
            return Ok(EXIT_NOT_STARTED);
        }
        say(&format!("waiting (resource gate): {why}"));
        sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    };

    // 2) the single slot
    let lock: File = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(LOCK_PATH)
        .map_err(|e| format!("cannot open {LOCK_PATH}: {e}"))?;
    say(&format!(
        "gate open (mem {} MB, swap {}/{} MB, churn {:.0} KB/s, disk {} MB); queued for the build slot: cargo {}",
        readings.mem_available_mb,
        readings.swap_used_mb,
        readings.swap_total_mb,
        readings.swap_churn_kb_s,
        readings.disk_free_mb,
        args.join(" ")
    ));
    // Waiting for the lock may use whatever is left of the wait budget, but at least 60 s.
    let lock_deadline = deadline.max(Instant::now() + Duration::from_secs(60));
    let mut next_note = Instant::now() + POLL;
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= lock_deadline {
                    say("gave up waiting for the lane's build slot (lock held by another cargo-slot). Report this line to the coordinator.");
                    return Ok(EXIT_NOT_STARTED);
                }
                if Instant::now() >= next_note {
                    say(&format!(
                        "waiting (build slot): {LOCK_PATH} is held by another build, {}s waited",
                        start.elapsed().as_secs()
                    ));
                    next_note = Instant::now() + POLL;
                }
                sleep(LOCK_POLL);
            }
            Err(TryLockError::Error(e)) => return Err(format!("cannot lock {LOCK_PATH}: {e}")),
        }
    }

    // 3) cargo, capped. The lock file stays open (and locked) until this process exits.
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| {
        let home = std::env::var("HOME").unwrap_or_default();
        format!("{home}/.cache/cargo-target-unified")
    });
    let status = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet"])
        .args([
            "-p",
            "MemoryMax=3500M",
            "-p",
            "MemoryHigh=3000M",
            "-p",
            "MemorySwapMax=256M",
            "-p",
            "CPUWeight=20",
        ])
        .args(["nice", "-n", "15", "timeout", "-k", "30", "5400"])
        .arg(cargo_path())
        .args(&args)
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_BUILD_JOBS", "2")
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_TARGET_DIR", target)
        .status()
        .map_err(|e| format!("cannot run systemd-run: {e}"))?;
    drop(lock);
    Ok(exit_code_of(status))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            say(&format!("error: {e}"));
            ExitCode::from(2)
        }
    }
}
