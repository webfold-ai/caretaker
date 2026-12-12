//! Test-only file-backed [`LeaseLog`].
//!
//! Every record is one [`crate::frame`] frame, `[len u32 BE][crc32 u32
//! BE][payload]` (the `iotadb-log` frame `fleet-lease-store` writes); the
//! payload is a deterministic binary encoding of the [`Event`] variant.
//!
//! On reopen, [`crate::frame::recover`] finds the longest prefix of valid
//! frames and the file is truncated to it: a torn or corrupt tail from a
//! crash cannot corrupt the read path. The recovery decision is that pure
//! function (extracted to Lean and proved, see `proofs/README.md`); this
//! module only reads the file and calls `set_len`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only log: panics here would fail the test, not the host"
)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::frame;
use crate::log::{Appended, LeaseLog};
use crate::model::Event;

const MAX_RECORD_BYTES: usize = 1024;

/// A file-backed append-only log.
///
/// Only used in tests (see the `#[cfg(any(test, feature = "file_log"))]`
/// gate at the crate root). Tests open it through [`FileLog::open`] with a
/// unique path; production callers wire their own durability layer around
/// [`LeaseLog`].
pub struct FileLog {
    file: File,
    path: std::path::PathBuf,
    len: u64,
}

impl FileLog {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        let valid_len = frame::recover(&bytes).valid_len;
        let len = valid_len as u64;
        if valid_len != bytes.len() {
            file.set_len(len)?;
        }
        file.seek(SeekFrom::Start(len))?;
        Ok(Self { file, path, len })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn encode(event: &Event) -> Vec<u8> {
        encode_event(event)
    }
}

impl LeaseLog for FileLog {
    fn append(&mut self, event: &Event) -> Appended {
        let payload = Self::encode(event);
        if payload.len() > MAX_RECORD_BYTES {
            panic!("event payload too large for the test log");
        }
        let record = frame::encode_frame(&payload).expect("payload within MAX_RECORD_BYTES");
        let offset = self.len;
        self.file.write_all(&record).expect("write frame");
        self.file.flush().expect("flush");
        self.len = self.len.saturating_add(record.len() as u64);
        Appended { offset }
    }

    fn read_from(&self, offset: u64) -> Vec<(Event, u64)> {
        let mut file = self.file.try_clone().expect("clone file handle");
        file.seek(SeekFrom::Start(offset))
            .expect("seek to read offset");
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .expect("read cannot fail on a file");
        let mut out = Vec::new();
        let mut next_offset = offset;
        for payload in frame::recover(&bytes).records {
            match decode_event(&payload) {
                Some(event) => {
                    out.push((event, next_offset));
                    next_offset =
                        next_offset.saturating_add((frame::HEADER_LEN + payload.len()) as u64);
                }
                None => break,
            }
        }
        out
    }

    fn len(&self) -> u64 {
        self.len
    }
}

// ----- Event binary encoding -----------------------------------------------
//
// Deterministic, hand-rolled. No serde. The payload codec is outside the
// Aeneas extraction (it builds a `String` through `from_utf8`); the framing
// around it is `crate::frame`, which is extracted.
//
// Layout per record: [u32 BE length][u32 BE crc32][payload] (crate::frame)
// Layout per payload: [tag u8][then fixed-width fields, see Section 3]

const TAG_TICK: u8 = 0x01;
const TAG_REQUESTED: u8 = 0x02;
const TAG_SPAWNED: u8 = 0x03;
const TAG_SPAWN_FAILED: u8 = 0x04;
const TAG_MARKED_BUSY: u8 = 0x05;
const TAG_RELEASED: u8 = 0x06;
const TAG_DESTROYED: u8 = 0x07;
const TAG_DESTROY_FAILED: u8 = 0x08;
const TAG_RELEASED_NO_LEASE: u8 = 0x09;
const TAG_RENEWED: u8 = 0x0A;
const TAG_EXPIRED: u8 = 0x0B;

/// The record payload for `event` (public for the recovery differential test).
pub fn encode_event(event: &Event) -> Vec<u8> {
    let mut out = Vec::new();
    match event {
        Event::Tick { now } => {
            out.push(TAG_TICK);
            out.extend_from_slice(&now.to_le_bytes());
        }
        Event::Requested {
            job_id,
            project,
            spec,
            fence,
        } => {
            out.push(TAG_REQUESTED);
            out.extend_from_slice(&job_id.to_le_bytes());
            encode_string(&mut out, project);
            encode_spec(&mut out, spec);
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::Spawned {
            job_id,
            handle,
            fence,
        } => {
            out.push(TAG_SPAWNED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&handle.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::SpawnFailed { job_id, fence } => {
            out.push(TAG_SPAWN_FAILED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::MarkedBusy { job_id, fence } => {
            out.push(TAG_MARKED_BUSY);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::Released { job_id, fence } => {
            out.push(TAG_RELEASED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::Destroyed {
            job_id,
            handle,
            fence,
        } => {
            out.push(TAG_DESTROYED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&handle.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::DestroyFailed {
            job_id,
            handle,
            fence,
        } => {
            out.push(TAG_DESTROY_FAILED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&handle.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::ReleasedNoLease { job_id, fence } => {
            out.push(TAG_RELEASED_NO_LEASE);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
        Event::Renewed {
            job_id,
            fence,
            new_deadline_tick,
        } => {
            out.push(TAG_RENEWED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
            out.extend_from_slice(&new_deadline_tick.to_le_bytes());
        }
        Event::Expired { job_id, fence } => {
            out.push(TAG_EXPIRED);
            out.extend_from_slice(&job_id.to_le_bytes());
            out.extend_from_slice(&fence.to_le_bytes());
        }
    }
    out
}

/// Inverse of [`encode_event`]; `None` unless `bytes` is exactly one encoded event.
pub fn decode_event(bytes: &[u8]) -> Option<Event> {
    if bytes.is_empty() {
        return None;
    }
    let tag = bytes[0];
    let mut r = Reader::new(&bytes[1..]);
    match tag {
        TAG_TICK => {
            let now = r.read_u64()?;
            r.finish()?;
            Some(Event::Tick { now })
        }
        TAG_REQUESTED => {
            let job_id = r.read_u64()?;
            let project = r.read_string()?;
            let spec = r.read_spec()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::Requested {
                job_id,
                project,
                spec,
                fence,
            })
        }
        TAG_SPAWNED => {
            let job_id = r.read_u64()?;
            let handle = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::Spawned {
                job_id,
                handle,
                fence,
            })
        }
        TAG_SPAWN_FAILED => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::SpawnFailed { job_id, fence })
        }
        TAG_MARKED_BUSY => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::MarkedBusy { job_id, fence })
        }
        TAG_RELEASED => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::Released { job_id, fence })
        }
        TAG_DESTROYED => {
            let job_id = r.read_u64()?;
            let handle = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::Destroyed {
                job_id,
                handle,
                fence,
            })
        }
        TAG_DESTROY_FAILED => {
            let job_id = r.read_u64()?;
            let handle = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::DestroyFailed {
                job_id,
                handle,
                fence,
            })
        }
        TAG_RELEASED_NO_LEASE => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::ReleasedNoLease { job_id, fence })
        }
        TAG_RENEWED => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            let new_deadline_tick = r.read_u64()?;
            r.finish()?;
            Some(Event::Renewed {
                job_id,
                fence,
                new_deadline_tick,
            })
        }
        TAG_EXPIRED => {
            let job_id = r.read_u64()?;
            let fence = r.read_u64()?;
            r.finish()?;
            Some(Event::Expired { job_id, fence })
        }
        _ => None,
    }
}

fn encode_string(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_spec(out: &mut Vec<u8>, spec: &crate::model::Spec) {
    out.push(spec.lane);
    out.extend_from_slice(&spec.cpu.to_le_bytes());
    out.extend_from_slice(&spec.mem_gb.to_le_bytes());
    out.extend_from_slice(&spec.disk_gb.to_le_bytes());
    out.extend_from_slice(&spec.ttl_secs.to_le_bytes());
}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn read_u64(&mut self) -> Option<u64> {
        if self.cursor.saturating_add(8) > self.bytes.len() {
            return None;
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.bytes[self.cursor..self.cursor + 8]);
        self.cursor = self.cursor.saturating_add(8);
        Some(u64::from_le_bytes(arr))
    }

    fn read_u16(&mut self) -> Option<u16> {
        if self.cursor.saturating_add(2) > self.bytes.len() {
            return None;
        }
        let mut arr = [0u8; 2];
        arr.copy_from_slice(&self.bytes[self.cursor..self.cursor + 2]);
        self.cursor = self.cursor.saturating_add(2);
        Some(u16::from_le_bytes(arr))
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.cursor.saturating_add(4) > self.bytes.len() {
            return None;
        }
        let mut arr = [0u8; 4];
        arr.copy_from_slice(&self.bytes[self.cursor..self.cursor + 4]);
        self.cursor = self.cursor.saturating_add(4);
        Some(u32::from_le_bytes(arr))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.cursor.saturating_add(len) > self.bytes.len() {
            return None;
        }
        let slice = &self.bytes[self.cursor..self.cursor + len];
        self.cursor = self.cursor.saturating_add(len);
        Some(slice)
    }

    fn read_string(&mut self) -> Option<String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }

    fn read_spec(&mut self) -> Option<crate::model::Spec> {
        let lane = *self.bytes.get(self.cursor)?;
        self.cursor = self.cursor.saturating_add(1);
        let cpu = self.read_u16()?;
        let mem_gb = self.read_u16()?;
        let disk_gb = self.read_u16()?;
        let ttl_secs = self.read_u32()?;
        Some(crate::model::Spec {
            lane,
            cpu,
            mem_gb,
            disk_gb,
            ttl_secs,
        })
    }

    fn finish(&self) -> Option<()> {
        if self.cursor == self.bytes.len() {
            Some(())
        } else {
            None
        }
    }
}
