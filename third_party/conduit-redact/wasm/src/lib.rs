//! The reference wasm32 binding of `conduit-redact`: the contract README.md
//! states, as an executable.
//!
//! The ABI is deliberately small and allocation-explicit so a TypeScript loader
//! needs no wasm-bindgen toolchain and the module imports nothing:
//!
//! * `lw_alloc(len)` / `lw_free(ptr, len)` hand the host a buffer to write into.
//! * `lw_redact_output_at(ptr, len, now_unix_ms)` reads UTF-8 from that buffer
//!   and runs [`conduit_redact::redact_output_at`] - the output seam, every
//!   secret layer - against the host's clock. It returns the output length, or
//!   `usize::MAX` when the input is not UTF-8.
//! * `lw_output_ptr()` is where the last successful output lives.
//!
//! # The clock is the host's
//!
//! `wasm32-unknown-unknown` has no clock: `SystemTime::now()` panics there
//! ("time not implemented on this platform"). One rule in the core needs a
//! clock - the upper bound of the ULID window - so the core takes it as a
//! parameter here and reads none itself. `now_unix_ms` is a wasm `i64`: the
//! host passes `BigInt(Date.now())`. A binding that called the clock-less
//! `conduit_redact::redact_output` instead would not compile for this target;
//! before the clock became a parameter, it trapped on the first ULID.
//!
//! No I/O, no logging, no panics on content: the caller treats a trap or
//! `usize::MAX` as a redaction failure and refuses the write.

use std::cell::RefCell;

thread_local! {
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn layout(len: usize) -> std::alloc::Layout {
    // A zero-length allocation is not allowed; one byte keeps the pair
    // (pointer, len) round-tripping through lw_alloc/lw_free unchanged.
    std::alloc::Layout::from_size_align(len.max(1), 1).expect("1-byte alignment is valid")
}

/// Allocate `len` bytes for the host to write the input into.
#[no_mangle]
pub extern "C" fn lw_alloc(len: usize) -> *mut u8 {
    // SAFETY: the layout is non-zero-sized, and the returned pointer is freed
    // only by lw_free with the same len.
    unsafe { std::alloc::alloc(layout(len)) }
}

/// Free a buffer from [`lw_alloc`] with the same length.
#[no_mangle]
pub extern "C" fn lw_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: the pointer came from lw_alloc with this len.
    unsafe { std::alloc::dealloc(ptr, layout(len)) }
}

/// Redact one UTF-8 string at the output seam, against the host's clock in
/// milliseconds since the Unix epoch; returns the output length, or `usize::MAX`
/// when the input is not UTF-8.
#[no_mangle]
pub extern "C" fn lw_redact_output_at(ptr: *const u8, len: usize, now_unix_ms: u64) -> usize {
    if len > 0 && ptr.is_null() {
        return usize::MAX;
    }
    // SAFETY: the host wrote len bytes at ptr before calling.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let Ok(input) = std::str::from_utf8(bytes) else {
        return usize::MAX;
    };
    let redacted = conduit_redact::redact_output_text_at(input, now_unix_ms);
    OUTPUT.with(|out| {
        let mut out = out.borrow_mut();
        out.clear();
        out.extend_from_slice(redacted.as_bytes());
        out.len()
    })
}

/// The start of the last successful output.
#[no_mangle]
pub extern "C" fn lw_output_ptr() -> *const u8 {
    OUTPUT.with(|out| out.borrow().as_ptr())
}
