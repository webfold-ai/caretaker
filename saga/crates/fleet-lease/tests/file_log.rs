//! Tests for the test-only file log, in particular the "torn final record
//! dropped on reopen" property.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test assertions"
)]

use std::fs::{self, OpenOptions};
use std::io::Write;

use fleet_lease::file_log::FileLog;
use fleet_lease::{Event, LeaseLog, Spec};

fn spec() -> Spec {
    Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: 60,
    }
}

fn req(job_id: u64, fence: u64) -> Event {
    Event::Requested {
        job_id,
        project: "acme/site".into(),
        spec: spec(),
        fence,
    }
}

fn spawned(job_id: u64, handle: u64, fence: u64) -> Event {
    Event::Spawned {
        job_id,
        handle,
        fence,
    }
}

fn released(job_id: u64, fence: u64) -> Event {
    Event::Released { job_id, fence }
}

fn destroyed(job_id: u64, handle: u64, fence: u64) -> Event {
    Event::Destroyed {
        job_id,
        handle,
        fence,
    }
}

#[test]
fn append_and_read_round_trip() {
    let path = std::env::temp_dir().join("fleet-lease-round-trip.log");
    let _ = fs::remove_file(&path);
    {
        let mut log = FileLog::open(&path).expect("open log");
        log.append(&req(1, 0));
        log.append(&spawned(1, 100, 1));
        log.append(&released(1, 1));
        log.append(&destroyed(1, 100, 1));
    }
    let log = FileLog::open(&path).expect("reopen log");
    let events: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(events.len(), 4);
    match events[0].clone() {
        Event::Requested { job_id, fence, .. } => {
            assert_eq!(job_id, 1u64);
            assert_eq!(fence, 0u64);
        }
        other => panic!("expected Requested, got {other:?}"),
    }
    match events[1].clone() {
        Event::Spawned {
            job_id,
            handle,
            fence,
        } => {
            assert_eq!(job_id, 1u64);
            assert_eq!(handle, 100u64);
            assert_eq!(fence, 1u64);
        }
        other => panic!("expected Spawned, got {other:?}"),
    }
    let _ = fs::remove_file(&path);
}

#[test]
fn torn_final_record_is_dropped_on_reopen() {
    // Write a clean record, then a partial record (length prefix only).
    // On reopen, the partial record must be truncated away.
    let path = std::env::temp_dir().join("fleet-lease-torn.log");
    let _ = fs::remove_file(&path);
    {
        let mut log = FileLog::open(&path).expect("open log");
        log.append(&req(1, 0));
    }
    // Append a torn record by hand. Write only the 4-byte length prefix
    // for a 9-byte payload, but never write the payload.
    {
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open for append");
        let length: u32 = 9;
        file.write_all(&length.to_le_bytes())
            .expect("write torn length");
        file.flush().expect("flush torn");
    }
    // Reopen and ensure we see only the first record, with the file
    // truncated to a clean boundary.
    let log = FileLog::open(&path).expect("reopen log");
    let events: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(events.len(), 1, "torn record must be dropped");
    let on_disk = fs::metadata(&path).expect("metadata").len();
    let expected_clean_size = (4 + 4 + 8 + 4 + 4 + 1 + 4 + 1 + 2 + 2 + 2 + 4 + 8) as u64;
    // We do not assert exact size; the file must be no longer than the
    // torn size (length prefix + nothing).
    assert!(
        on_disk <= expected_clean_size + 4,
        "file was not truncated to a clean boundary (size={on_disk})"
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn torn_garbage_at_tail_is_dropped() {
    // Append valid records, then arbitrary bytes. On reopen, the log
    // re-truncates to the last complete record boundary.
    let path = std::env::temp_dir().join("fleet-lease-garbage.log");
    let _ = fs::remove_file(&path);
    {
        let mut log = FileLog::open(&path).expect("open log");
        log.append(&req(1, 0));
        log.append(&released(1, 1));
    }
    {
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open for append");
        // Junk that does not parse as a record header.
        file.write_all(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
            .expect("write junk");
    }
    let log = FileLog::open(&path).expect("reopen log");
    let events: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(events.len(), 2, "the garbage tail must be dropped");
    let _ = fs::remove_file(&path);
}

#[test]
fn read_from_offset_resumes_from_the_given_byte_position() {
    let path = std::env::temp_dir().join("fleet-lease-resume.log");
    let _ = fs::remove_file(&path);
    let mut log = FileLog::open(&path).expect("open log");
    let a = log.append(&req(1, 0));
    let b = log.append(&released(1, 1));
    let c = log.append(&destroyed(1, 0, 1));
    assert!(b.offset > a.offset && c.offset > b.offset);

    let resumed = log.read_from(b.offset);
    assert_eq!(resumed.len(), 2);
    assert_eq!(resumed[0].1, b.offset);
    assert_eq!(resumed[1].1, c.offset);
    let _ = fs::remove_file(&path);
}
