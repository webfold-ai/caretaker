//! Pure record framing and torn-tail recovery for byte logs.
//!
//! The frame is the `iotadb-log` frame that `fleet-lease-store` writes:
//!
//! ```text
//! [len: u32 BE][crc32(payload): u32 BE][payload: len bytes]
//! ```
//!
//! with the IEEE (zlib) CRC32 and payloads of 1 to [`MAX_LEN`] bytes. A
//! length of 0 is not a frame: a zero-filled tail (what a crash can leave
//! once the file size was extended) is torn, never a run of empty records.
//! iotadb-log's read path rejects length 0 the same way; its recovery scan
//! keeps it (`fleet-lease-store/tests/frame_differential.rs`).
//! [`crate::file_log::FileLog`] writes, reads and recovers through this
//! module; its only I/O is reading the file and truncating it to
//! [`Recovered::valid_len`]. `fleet-lease-store` keeps iotadb-log's own
//! recovery; `tests/frame_differential.rs` there compares the two.
//!
//! The module is the second Aeneas extraction target
//! (`proofs/lean/ExtractedLog.lean`): no iterators, no early return inside a
//! loop, no `Option` combinators.

/// Bytes in a frame header: the length, then the CRC32.
pub const HEADER_LEN: usize = 8;

/// Largest payload a frame may carry (1 GiB, iotadb-log's `MAX_LEN`). A
/// larger length field is a corrupt frame.
pub const MAX_LEN: u32 = 0x4000_0000;

/// IEEE 802.3 CRC32, reflected polynomial.
const POLY: u32 = 0xEDB8_8320;

/// The longest valid frame prefix of a byte log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// The payloads of the valid frames, in order.
    pub records: Vec<Vec<u8>>,
    /// Bytes covered by those frames; everything after is a torn tail.
    pub valid_len: usize,
}

const fn crc_bit(c: u32) -> u32 {
    if c & 1 == 1 {
        (c >> 1) ^ POLY
    } else {
        c >> 1
    }
}

const fn crc_byte(c: u32, b: u8) -> u32 {
    let c = crc_bit(crc_bit(crc_bit(crc_bit(c ^ (b as u32)))));
    crc_bit(crc_bit(crc_bit(crc_bit(c))))
}

/// CRC32 (IEEE, zlib convention) of `bytes`.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    let mut k = 0;
    while k < bytes.len() {
        c = crc_byte(c, bytes[k]);
        k += 1;
    }
    c ^ 0xFFFF_FFFF
}

/// Big-endian `u32` at `bytes[at..at + 4]`; the caller checked the bounds.
fn read_be_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The frame for `payload`, or `None` if it is empty or longer than
/// [`MAX_LEN`].
pub fn encode_frame(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_LEN as usize {
        return None;
    }
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&crc32(payload).to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// `Some(end)` when `bytes[start..end]` is one complete frame whose length
/// is 1 to [`MAX_LEN`] and whose CRC32 matches its payload; `None` for a
/// short header, a zero or oversized length, a short payload, or a CRC
/// mismatch.
pub fn frame_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.len() < start || bytes.len() - start < HEADER_LEN {
        return None;
    }
    let len = read_be_u32(bytes, start);
    let crc = read_be_u32(bytes, start + 4);
    if len == 0 || len > MAX_LEN {
        return None;
    }
    let payload_start = start + HEADER_LEN;
    if bytes.len() - payload_start < len as usize {
        return None;
    }
    let end = payload_start + len as usize;
    if crc32(&bytes[payload_start..end]) == crc {
        Some(end)
    } else {
        None
    }
}

/// Walk frames from offset 0 and stop at the first one that is not valid.
/// A crashed append leaves at most a torn tail after the last valid frame;
/// the caller truncates the log to `valid_len`.
pub fn recover(bytes: &[u8]) -> Recovered {
    let mut records = Vec::new();
    let mut pos = 0;
    let mut scanning = true;
    while scanning {
        match frame_end(bytes, pos) {
            Some(end) => {
                records.push(bytes[pos + HEADER_LEN..end].to_vec());
                pos = end;
            }
            None => scanning = false,
        }
    }
    Recovered {
        records,
        valid_len: pos,
    }
}
