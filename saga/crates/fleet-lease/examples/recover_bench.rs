//! Recovery cost of the file log, old vs new, on the same SYNTHETIC events.
//!
//! - old: the pre-refactor `FileLog` recovery (`scan_tail` over `[u32 LE
//!   length][payload]` records, copied from main 5fb69a1). It checks lengths
//!   only.
//! - new: `fleet_lease::frame::recover` over `[len BE][crc32 BE][payload]`
//!   frames. It also checks every CRC32 (bitwise, no table) and copies each
//!   payload out.
//!
//! In memory, no file I/O: the numbers are the recovery decision itself.
//! Usage: `recover_bench [events] [runs]` (defaults 20000, 21); build with
//! `--release`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "measurement binary: a failure aborts the run"
)]

use std::hint::black_box;
use std::io::{self, Write};
use std::time::Instant;

use fleet_lease::file_log::encode_event;
use fleet_lease::frame;
use fleet_lease::{Event, Spec};

/// SYNTHETIC events cycling through the variants.
fn events(n: usize) -> Vec<Event> {
    let spec = Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: 60,
    };
    (0..n as u64)
        .map(|i| match i % 6 {
            0 => Event::Requested {
                job_id: i,
                project: "SYNTHETIC/project".into(),
                spec: spec.clone(),
                fence: i,
            },
            1 => Event::Spawned {
                job_id: i,
                handle: i,
                fence: i,
            },
            2 => Event::Renewed {
                job_id: i,
                fence: i,
                new_deadline_tick: i,
            },
            3 => Event::Tick { now: i },
            4 => Event::Released {
                job_id: i,
                fence: i,
            },
            _ => Event::Destroyed {
                job_id: i,
                handle: i,
                fence: i,
            },
        })
        .collect()
}

/// `scan_tail` from main 5fb69a1, without the file handle: the end offset
/// it would keep.
fn legacy_scan(bytes: &[u8]) -> u64 {
    const LENGTH_BYTES: usize = 4;
    let mut cursor = 0usize;
    let mut end = 0u64;
    while cursor + LENGTH_BYTES <= bytes.len() {
        let mut len_arr = [0u8; LENGTH_BYTES];
        len_arr.copy_from_slice(&bytes[cursor..cursor + LENGTH_BYTES]);
        let length = u32::from_le_bytes(len_arr) as usize;
        let next = cursor.saturating_add(LENGTH_BYTES).saturating_add(length);
        if next > bytes.len() {
            return end;
        }
        cursor = next;
        end = end.saturating_add(next as u64);
    }
    bytes.len() as u64
}

fn median_us(runs: usize, mut f: impl FnMut()) -> f64 {
    let mut samples: Vec<f64> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            f();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().map_or(20_000, |a| a.parse().unwrap());
    let runs: usize = args.next().map_or(21, |a| a.parse().unwrap());

    let payloads: Vec<Vec<u8>> = events(n).iter().map(encode_event).collect();
    let mut legacy = Vec::new();
    let mut framed = Vec::new();
    for p in &payloads {
        legacy.extend_from_slice(&(p.len() as u32).to_le_bytes());
        legacy.extend_from_slice(p);
        framed.extend_from_slice(&frame::encode_frame(p).expect("small payload"));
    }
    // A torn tail: half of one more record.
    let extra = &payloads[0];
    let mut legacy_torn = legacy.clone();
    legacy_torn.extend_from_slice(&(extra.len() as u32).to_le_bytes());
    legacy_torn.extend_from_slice(&extra[..extra.len() / 2]);
    let mut framed_torn = framed.clone();
    let extra_frame = frame::encode_frame(extra).expect("small payload");
    framed_torn.extend_from_slice(&extra_frame[..extra_frame.len() / 2]);

    assert_eq!(frame::recover(&framed).records.len(), n);
    assert_eq!(frame::recover(&framed_torn).valid_len, framed.len());

    let mb = |bytes: usize, us: f64| bytes as f64 / us; // bytes/us = MB/s
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "SYNTHETIC: {n} events, median of {runs} runs, in memory"
    )?;
    writeln!(out, "| recovery | input | bytes | median us | MB/s |")?;
    writeln!(out, "|---|---|---|---|---|")?;
    for (name, input, bytes) in [
        ("old scan_tail", "clean", &legacy),
        ("old scan_tail", "torn tail", &legacy_torn),
    ] {
        let us = median_us(runs, || {
            black_box(legacy_scan(black_box(bytes)));
        });
        writeln!(
            out,
            "| {name} | {input} | {} | {us:.0} | {:.0} |",
            bytes.len(),
            mb(bytes.len(), us)
        )?;
    }
    for (name, input, bytes) in [
        ("frame::recover", "clean", &framed),
        ("frame::recover", "torn tail", &framed_torn),
    ] {
        let us = median_us(runs, || {
            black_box(frame::recover(black_box(bytes)));
        });
        writeln!(
            out,
            "| {name} | {input} | {} | {us:.0} | {:.0} |",
            bytes.len(),
            mb(bytes.len(), us)
        )?;
    }
    let us = median_us(runs, || {
        black_box(frame::crc32(black_box(&framed)));
    });
    writeln!(
        out,
        "| frame::crc32 alone | clean | {} | {us:.0} | {:.0} |",
        framed.len(),
        mb(framed.len(), us)
    )?;
    Ok(())
}
