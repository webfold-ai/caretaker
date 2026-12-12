//! `fleet_lease::frame`, the pure framing and torn-tail recovery core of the
//! file log, plus a differential check of the file log's recovery before and
//! after the refactor.
//!
//! All payloads and events here are SYNTHETIC, generated in the test.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test assertions; the differential reports its counts"
)]

use std::fs;
use std::path::PathBuf;

use fleet_lease::file_log::{decode_event, encode_event, FileLog};
use fleet_lease::frame::{crc32, encode_frame, frame_end, recover, Recovered, HEADER_LEN};
use fleet_lease::{Event, LeaseLog, Spec};

// ----- SYNTHETIC inputs -------------------------------------------------------

/// SYNTHETIC payloads: lengths 1, 2, 5, 13, 40, 255 of xorshift bytes.
fn payloads() -> Vec<Vec<u8>> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };
    [1usize, 2, 5, 13, 40, 255]
        .iter()
        .map(|&n| (0..n).map(|_| next()).collect())
        .collect()
}

fn log_of(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        out.extend_from_slice(&encode_frame(record).expect("small payload"));
    }
    out
}

/// `bounds[k]` = byte length of the first `k` frames.
fn bounds(records: &[Vec<u8>]) -> Vec<usize> {
    let mut out = vec![0];
    for record in records {
        out.push(out.last().unwrap() + HEADER_LEN + record.len());
    }
    out
}

/// SYNTHETIC events, one of every variant.
fn events() -> Vec<Event> {
    let spec = Spec {
        lane: 1,
        cpu: 4,
        mem_gb: 8,
        disk_gb: 20,
        ttl_secs: 60,
    };
    vec![
        Event::Requested {
            job_id: 1,
            project: "acme/site".into(),
            spec,
            fence: 0,
        },
        Event::Spawned {
            job_id: 1,
            handle: 100,
            fence: 1,
        },
        Event::MarkedBusy {
            job_id: 1,
            fence: 1,
        },
        Event::Renewed {
            job_id: 1,
            fence: 1,
            new_deadline_tick: 300,
        },
        Event::Tick { now: 42 },
        Event::Released {
            job_id: 1,
            fence: 1,
        },
        Event::DestroyFailed {
            job_id: 1,
            handle: 100,
            fence: 1,
        },
        Event::Destroyed {
            job_id: 1,
            handle: 100,
            fence: 1,
        },
        Event::SpawnFailed {
            job_id: 2,
            fence: 3,
        },
        Event::ReleasedNoLease {
            job_id: 3,
            fence: 4,
        },
        Event::Expired {
            job_id: 4,
            fence: 5,
        },
    ]
}

fn scratch(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("frame-{name}.log"));
    let _ = fs::remove_file(&path);
    path
}

// ----- The pure core ----------------------------------------------------------

#[test]
fn crc32_matches_the_ieee_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn frame_layout_is_len_be_crc_be_payload() {
    let frame = encode_frame(b"hi").unwrap();
    let crc = crc32(b"hi").to_be_bytes();
    assert_eq!(
        frame,
        [0, 0, 0, 2, crc[0], crc[1], crc[2], crc[3], b'h', b'i']
    );
    assert_eq!(frame_end(&frame, 0), Some(frame.len()));
    assert_eq!(encode_frame(b""), None);
    // An all-zero header (length 0, CRC32 of nothing) is not a frame.
    assert_eq!(frame_end(&[0; 8], 0), None);
}

/// L4 (and L1) on SYNTHETIC data: every byte truncation of a well-formed log
/// recovers exactly the frames that fit, and no more.
#[test]
fn every_truncation_recovers_the_longest_prefix() {
    let records = payloads();
    let log = log_of(&records);
    let bounds = bounds(&records);
    for cut in 0..=log.len() {
        let got = recover(&log[..cut]);
        let k = got.records.len();
        assert_eq!(got.records, records[..k], "cut {cut}");
        assert_eq!(got.valid_len, bounds[k], "cut {cut}");
        assert!(bounds[k] <= cut, "cut {cut}");
        if k < records.len() {
            assert!(bounds[k + 1] > cut, "cut {cut}: a whole frame was dropped");
        }
    }
}

/// L2: recovering the recovered prefix gives the same result.
#[test]
fn recover_is_idempotent() {
    let records = payloads();
    let log = log_of(&records);
    let mut inputs: Vec<Vec<u8>> = (0..=log.len()).map(|cut| log[..cut].to_vec()).collect();
    for bit in 0..log.len() * 8 {
        let mut flipped = log.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        inputs.push(flipped);
    }
    for input in inputs {
        let once = recover(&input);
        assert_eq!(recover(&input[..once.valid_len]), once);
    }
}

/// L3: append after recovery returns the previous records plus the new one.
#[test]
fn append_after_recover_adds_exactly_one_record() {
    let records = payloads();
    let log = log_of(&records);
    let extra = b"SYNTHETIC appended record".to_vec();
    for cut in 0..=log.len() {
        let before = recover(&log[..cut]);
        let mut grown = log[..before.valid_len].to_vec();
        grown.extend_from_slice(&encode_frame(&extra).unwrap());
        let after = recover(&grown);
        let mut expected = before.records.clone();
        expected.push(extra.clone());
        assert_eq!(
            after,
            Recovered {
                records: expected,
                valid_len: grown.len()
            },
            "cut {cut}"
        );
    }
}

/// A flipped bit anywhere in the last frame (length, CRC or payload) drops
/// that frame and keeps every earlier one: the CRC is checked.
#[test]
fn a_flipped_bit_in_the_last_frame_drops_only_that_frame() {
    let records = payloads();
    let log = log_of(&records);
    let bounds = bounds(&records);
    let last = bounds[records.len() - 1];
    for bit in last * 8..log.len() * 8 {
        let mut flipped = log.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        let got = recover(&flipped);
        assert_eq!(got.records, records[..records.len() - 1], "bit {bit}");
        assert_eq!(got.valid_len, last, "bit {bit}");
    }
}

// ----- FileLog recovery: before (length-prefixed scan_tail) vs after (frame) --

/// What reopening the pre-refactor `FileLog` (main 5fb69a1) does to a file
/// of old `[u32 LE length][payload]` records: `scan_tail`, the `set_len`,
/// then `read_from(0)`, copied line for line. Returns the file length after
/// reopen and the events read back.
fn legacy_reopen(mut bytes: Vec<u8>) -> Reopened {
    const LENGTH_BYTES: usize = 4;
    // scan_tail
    let mut cursor = 0usize;
    let mut end = 0u64;
    let mut torn = None;
    while cursor + LENGTH_BYTES <= bytes.len() {
        let mut len_arr = [0u8; LENGTH_BYTES];
        len_arr.copy_from_slice(&bytes[cursor..cursor + LENGTH_BYTES]);
        let length = u32::from_le_bytes(len_arr) as usize;
        let next = cursor.saturating_add(LENGTH_BYTES).saturating_add(length);
        if next > bytes.len() {
            torn = Some(end);
            break;
        }
        cursor = next;
        end = end.saturating_add(next as u64);
    }
    if torn.is_none() && cursor != bytes.len() {
        torn = Some(end);
    }
    if let Some(good_end) = torn {
        // file.set_len(good_end): truncates, or zero-extends past the end.
        bytes.resize(good_end as usize, 0);
    }
    // read_from(0)
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor + LENGTH_BYTES <= bytes.len() {
        let mut len_arr = [0u8; LENGTH_BYTES];
        len_arr.copy_from_slice(&bytes[cursor..cursor + LENGTH_BYTES]);
        let length = u32::from_le_bytes(len_arr) as usize;
        cursor = cursor.saturating_add(LENGTH_BYTES);
        if cursor.saturating_add(length) > bytes.len() {
            break;
        }
        match decode_event(&bytes[cursor..cursor + length]) {
            Some(event) => {
                cursor = cursor.saturating_add(length);
                out.push(event);
            }
            None => break,
        }
    }
    (bytes.len(), out)
}

fn legacy_log_of(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        out.extend_from_slice(&(record.len() as u32).to_le_bytes());
        out.extend_from_slice(record);
    }
    out
}

/// A reopened log: the file length it leaves and the events read back.
type Reopened = (usize, Vec<Event>);

/// The new `FileLog` reopening `bytes`: the events it reads back and the
/// file length it leaves.
fn new_reopen(bytes: &[u8]) -> Reopened {
    let path = scratch("reopen");
    fs::write(&path, bytes).unwrap();
    let log = FileLog::open(&path).unwrap();
    let events = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    let len = fs::metadata(&path).unwrap().len() as usize;
    let _ = fs::remove_file(&path);
    (len, events)
}

/// Every torn-tail shape of the SYNTHETIC event log: a cut `j` bytes into
/// record `i` (`j = 0` is a clean boundary, `1..=3` a torn length, then a
/// torn payload; the new frame's header is 4 bytes longer, so the cut moves
/// with it). Returns `(i, j, old, new)` for each shape.
fn torn_shapes() -> Vec<(usize, usize, Reopened, Reopened)> {
    let events = events();
    let payloads: Vec<Vec<u8>> = events.iter().map(encode_event).collect();
    let legacy = legacy_log_of(&payloads);
    let framed = log_of(&payloads);
    let new_bounds = bounds(&payloads);
    let mut out = Vec::new();
    let mut old_start = 0;
    for (i, payload) in payloads.iter().enumerate() {
        for j in 0..4 + payload.len() {
            let new_j = if j < 4 { j } else { j + 4 };
            let old = legacy_reopen(legacy[..old_start + j].to_vec());
            let new = new_reopen(&framed[..new_bounds[i] + new_j]);
            out.push((i, j, old, new));
        }
        old_start += 4 + payload.len();
    }
    out
}

/// The differential. The new recovery keeps exactly the whole records and
/// truncates the file to them, for every shape. The old one agrees on every
/// shape it handled correctly: any clean boundary, and any tear with at most
/// one whole record before it. On the remaining shapes the old `scan_tail`
/// summed absolute offsets (`end += next`), so `set_len` moved the file end
/// *past* the torn bytes and padded with zeros; this test pins that every
/// such shape is one of those overshoots, and counts how often the old read
/// path then decoded a zero-padded torn record into an event that was never
/// appended.
#[test]
fn old_and_new_file_log_recovery_agree_where_the_old_one_was_correct() {
    let events = events();
    let payload_len: Vec<usize> = events.iter().map(|e| encode_event(e).len()).collect();
    let (mut agree, mut overshoot, mut invented) = (0usize, 0usize, 0usize);
    for (i, j, (old_len, old_events), (new_len, new_events)) in torn_shapes() {
        assert_eq!(new_events, events[..i], "new: record {i} cut {j}");
        let whole: usize = payload_len[..i].iter().map(|n| HEADER_LEN + n).sum();
        assert_eq!(new_len, whole, "new: record {i} cut {j}");
        if j == 0 || i <= 1 {
            assert_eq!(old_events, new_events, "old: record {i} cut {j}");
            agree += 1;
        } else {
            let torn_len: usize = payload_len[..i].iter().map(|n| 4 + n).sum::<usize>() + j;
            assert!(old_len > torn_len, "old: record {i} cut {j}: no overshoot");
            overshoot += 1;
            if old_events.len() > i {
                invented += 1;
            }
        }
    }
    assert_eq!(
        agree + overshoot,
        events.iter().map(|e| 4 + encode_event(e).len()).sum()
    );
    assert!(agree > 0 && overshoot > 0);
    eprintln!(
        "old vs new FileLog recovery: {agree} shapes agree, {overshoot} old overshoots \
         ({invented} of them read back an event that was never appended)"
    );
}

/// Regression for the overshoot: records appended after a torn reopen with
/// two whole records before the tear are read back by the new log.
#[test]
fn records_appended_after_a_torn_reopen_are_kept() {
    let events = events();
    let payloads: Vec<Vec<u8>> = events.iter().map(encode_event).collect();
    let framed = log_of(&payloads[..3]);
    let path = scratch("append-after-torn");
    fs::write(&path, &framed[..bounds(&payloads)[2] + 1]).unwrap();
    {
        let mut log = FileLog::open(&path).unwrap();
        log.append(&events[3]);
    }
    let log = FileLog::open(&path).unwrap();
    let got: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(
        got,
        [events[0].clone(), events[1].clone(), events[3].clone()]
    );
    let _ = fs::remove_file(&path);
}

/// A zero-filled tail (the file size moved past bytes that never reached
/// the disk) is truncated, so the next append is read back. Both the old
/// `FileLog` (a 4-byte zero length was a complete empty record) and a
/// recovery that accepts iotadb-log's empty frame would keep the zeros and
/// lose every later record.
#[test]
fn a_zero_filled_tail_is_truncated() {
    let events = events();
    let payloads: Vec<Vec<u8>> = events.iter().map(encode_event).collect();
    let mut bytes = log_of(&payloads[..2]);
    let clean = bytes.len();
    bytes.extend_from_slice(&[0; 24]);
    let path = scratch("zero-tail");
    fs::write(&path, &bytes).unwrap();
    {
        let mut log = FileLog::open(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), clean as u64);
        log.append(&events[2]);
    }
    let log = FileLog::open(&path).unwrap();
    let got: Vec<Event> = log.read_from(0).into_iter().map(|(e, _)| e).collect();
    assert_eq!(got, events[..3]);
    // The old log kept the zeros (six empty records), appended after them,
    // and its read path stopped at the first empty record.
    let mut old = legacy_log_of(&payloads[..2]);
    old.extend_from_slice(&[0; 24]);
    assert_eq!(legacy_reopen(old.clone()).0, old.len());
    old.extend_from_slice(&legacy_log_of(&payloads[2..3]));
    assert_eq!(legacy_reopen(old).1, events[..2]);
    let _ = fs::remove_file(&path);
}
