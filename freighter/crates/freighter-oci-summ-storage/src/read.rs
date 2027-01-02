// SPDX-License-Identifier: Apache-2.0
// Lifted from summcr/summ summ-storage at 1b1604b943e951e278477294b783d72d5707eec7; see UPSTREAM.md
//! The read path: an open blob, a byte range, and a chunked stream.
//!
//! R2 settled the shape of this and the answer was "do the simple thing well".
//! Measured on an 8-vCPU box at line rate, moving bytes from page cache to
//! socket costs 11-15 % of the machine with a naive 4 KiB `ReaderStream`, 5-11 %
//! at 64 KiB, **2-5 % at 1 MiB**, and 2-2.4 % with true `sendfile`. So chunk
//! size is worth 3-5x and zero-copy is worth about 1 % - bought at the price of
//! fighting hyper for the socket, breaking under TLS, and blocking the reactor
//! on page-cache misses. Use positional reads in `spawn_blocking`, 1 MiB chunks,
//! `Bytes` handed to hyper's `writev`. No `sendfile`, no `mmap`, no io_uring
//! runtime.
//!
//! Each read carries the chunk's absolute offset, so concurrent requests
//! never need to seek a shared handle before issuing a separate read.

use std::fs::File;
use std::future::Future;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use tokio::task::JoinHandle;

/// A `Range` header value, parsed but not yet resolved against a size.
///
/// Parsing the header is the HTTP layer's job; deciding what it means is not,
/// because that needs the blob's length. The conformance suite exercises six
/// cases against a 2048-byte blob and all six fall out of
/// [`ByteRange::resolve`].
///
/// containerd only ever sends [`ByteRange::From`] - `bytes=N-` to resume an
/// interrupted layer fetch - so that is the case to care about most, not the
/// one to treat as an afterthought.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// `bytes=<start>-<end>`, inclusive at both ends.
    Inclusive { start: u64, end: u64 },
    /// `bytes=<start>-`, open ended.
    From { start: u64 },
    /// `bytes=-<len>`, the last `len` bytes.
    Suffix { len: u64 },
}

impl ByteRange {
    /// Resolve against a known blob size.
    ///
    /// `None` means unsatisfiable, which the caller turns into a `416`. Note
    /// that an over-long *end* is clamped rather than rejected (`bytes=2000-5000`
    /// on a 2048-byte blob is a `206` of 48 bytes), while an over-long *start*
    /// is unsatisfiable - RFC 9110 §14.1.1, and both are tested by the suite.
    pub fn resolve(self, size: u64) -> Option<ResolvedRange> {
        match self {
            ByteRange::Inclusive { start, end } => {
                if start > end || start >= size {
                    return None;
                }
                Some(ResolvedRange {
                    start,
                    end: end.min(size - 1),
                })
            }
            ByteRange::From { start } => {
                if start >= size {
                    return None;
                }
                Some(ResolvedRange {
                    start,
                    end: size - 1,
                })
            }
            ByteRange::Suffix { len } => {
                // A zero-length suffix is unsatisfiable, and so is any suffix of
                // an empty blob.
                if len == 0 || size == 0 {
                    return None;
                }
                Some(ResolvedRange {
                    start: size.saturating_sub(len),
                    end: size - 1,
                })
            }
        }
    }
}

/// A range known to lie inside a specific blob.
///
/// Constructed only by [`ByteRange::resolve`] or [`Blob::resolve`], so a
/// `ResolvedRange` in hand means the `416` decision has already been made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRange {
    start: u64,
    end: u64,
}

impl ResolvedRange {
    pub fn start(self) -> u64 {
        self.start
    }

    /// Inclusive, matching the `Content-Range: bytes <start>-<end>/<total>` form
    /// the download path uses. (The *upload* path's `Content-Range` is a
    /// different grammar entirely - a bare `0-1023` with no `bytes ` prefix -
    /// which is why neither is parsed in this crate.)
    pub fn end(self) -> u64 {
        self.end
    }

    /// The `Content-Length` of the `206`.
    pub fn len(self) -> u64 {
        self.end - self.start + 1
    }

    /// Always false: a resolved range covers at least one byte, because an
    /// empty range is unsatisfiable and resolves to `None`.
    pub fn is_empty(self) -> bool {
        false
    }
}

/// An open blob. Holds the file descriptor; carries the size so the caller can
/// build `Content-Length` and `Content-Range` without a second `stat`.
pub struct Blob {
    kind: BlobKind,
    size: u64,
}

enum BlobKind {
    File { file: Arc<File>, chunk_size: usize },
    Source(Arc<dyn BlobSource>),
}

/// A blob's bytes wherever they live: the registry streams a [`Blob`] without caring whether it is a local file or an object held by a
/// remote store. The filesystem store is the original implementation (an open file, read with `pread`); a remote backend implements this
/// trait and hands the registry [`Blob::from_source`].
pub trait BlobSource: Send + Sync + 'static {
    /// The blob's full size in bytes.
    fn size(&self) -> u64;

    /// A stream of the `len` bytes starting at `start` (the caller has already clamped the range to the blob). It must end after exactly `len`
    /// bytes or yield an error: a short body is an error, never a silent truncation.
    fn read(&self, start: u64, len: u64) -> ByteStream;
}

/// A stream of body chunks.
pub type ByteStream = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

impl Blob {
    /// Serve a verified snapshot through the same positioned reads as local blobs.
    /// The descriptor pins the bytes even when the file has no directory entry.
    pub fn from_snapshot(file: File, size: u64) -> Self {
        Self::new(file, size, crate::DEFAULT_READ_CHUNK_SIZE)
    }

    pub(crate) fn new(file: File, size: u64, chunk_size: usize) -> Self {
        Self {
            kind: BlobKind::File {
                file: Arc::new(file),
                chunk_size,
            },
            size,
        }
    }

    /// A blob read from `source`.
    pub fn from_source(source: Arc<dyn BlobSource>) -> Self {
        let size = source.size();
        Self {
            kind: BlobKind::Source(source),
            size,
        }
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Resolve a `Range` against this blob. `None` is a `416`.
    pub fn resolve(&self, range: ByteRange) -> Option<ResolvedRange> {
        range.resolve(self.size)
    }

    /// Stream the whole blob.
    pub fn stream(self) -> BlobStream {
        let size = self.size;
        self.stream_from(0, size)
    }

    /// Stream one resolved range.
    pub fn stream_range(self, range: ResolvedRange) -> BlobStream {
        // Clamp defensively: a `ResolvedRange` is only constructible against a
        // size, but nothing stops a caller resolving against one blob and
        // streaming another. Reading past EOF would otherwise abort the
        // response mid-body.
        let start = range.start.min(self.size);
        let end = range.end.min(self.size.saturating_sub(1));
        let len = if self.size == 0 || start > end {
            0
        } else {
            end - start + 1
        };
        self.stream_from(start, len)
    }

    fn stream_from(self, offset: u64, len: u64) -> BlobStream {
        let inner = match self.kind {
            BlobKind::File { file, chunk_size } => StreamKind::File(FileStream {
                file,
                next_offset: offset,
                end_offset: offset + len,
                chunk_size,
                inflight: None,
            }),
            BlobKind::Source(source) => StreamKind::Source {
                stream: source.read(offset, len),
                remaining: len,
            },
        };
        BlobStream { inner }
    }
}

/// A blob body, delivered as `Bytes`: from a local file ([`FileStream`], `pread` with one read in flight ahead) or from a [`BlobSource`].
pub struct BlobStream {
    inner: StreamKind,
}

enum StreamKind {
    File(FileStream),
    Source { stream: ByteStream, remaining: u64 },
}

impl BlobStream {
    /// Bytes this stream has yet to yield: the `Content-Length` of the response, before anything has been consumed.
    pub fn len(&self) -> u64 {
        match &self.inner {
            StreamKind::File(f) => f.len(),
            StreamKind::Source { remaining, .. } => *remaining,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Stream for BlobStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.get_mut().inner {
            StreamKind::File(f) => Pin::new(f).poll_next(cx),
            StreamKind::Source { stream, remaining } => {
                let polled = stream.as_mut().poll_next(cx);
                if let Poll::Ready(Some(Ok(chunk))) = &polled {
                    *remaining = remaining.saturating_sub(chunk.len() as u64);
                }
                polled
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.inner {
            StreamKind::File(f) => f.size_hint(),
            StreamKind::Source { .. } => (0, None),
        }
    }
}

/// A blob body, delivered as `Bytes` for hyper to `writev`.
///
/// One read is always in flight ahead of the chunk being yielded, so the socket
/// is fed while the next `pread` runs. Raise
/// `hyper::server::conn::http1::Builder::max_buf_size` to a few MiB or hyper
/// will refuse to queue the prefetched chunk and the pipeline collapses back to
/// read-then-write.
///
/// **Aborted reads.** containerd 2.1+ requests `bytes=N-`, reads 8 MiB, and
/// kills the connection; Bottlerocket ships that on by default. Dropping this
/// stream cancels nothing already issued - a `spawn_blocking` task cannot be
/// interrupted - so the wasted work is bounded by exactly one chunk, and the
/// descriptor is released as soon as that read returns, because the blocking
/// task holds the only other `Arc<File>`. That is the reason to prefetch exactly
/// one chunk and not a window of them.
struct FileStream {
    file: Arc<File>,
    /// Next byte to issue a read for.
    next_offset: u64,
    /// One past the last byte of the slice being served.
    end_offset: u64,
    chunk_size: usize,
    /// The prefetched read, with the length it will produce.
    inflight: Option<(JoinHandle<io::Result<Bytes>>, u64)>,
}

impl FileStream {
    /// Bytes this stream has yet to yield - the `Content-Length` of the
    /// response, before anything has been consumed.
    pub fn len(&self) -> u64 {
        let queued = self.inflight.as_ref().map_or(0, |(_, len)| *len);
        (self.end_offset - self.next_offset) + queued
    }

    #[allow(dead_code)] // kept as lifted; unused since BlobStream wraps a BlobSource (UPSTREAM.md, IotaDbBlobBackend delta)
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn spawn_next(&mut self) {
        let remaining = self.end_offset - self.next_offset;
        if remaining == 0 {
            return;
        }
        let len = remaining.min(self.chunk_size as u64) as usize;
        let offset = self.next_offset;
        self.next_offset += len as u64;
        let file = Arc::clone(&self.file);
        let handle = tokio::task::spawn_blocking(move || read_exact_at(&file, offset, len));
        self.inflight = Some((handle, len as u64));
    }
}

impl Stream for FileStream {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.inflight.is_none() {
            // Lazy so that constructing a stream needs no runtime; a no-op once
            // the last chunk has been issued, which is what ends the stream.
            this.spawn_next();
        }
        let handle = match this.inflight.as_mut() {
            Some((h, _)) => h,
            None => return Poll::Ready(None),
        };

        match Pin::new(handle).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(joined) => {
                this.inflight = None;
                match joined {
                    // Abort, do not apologise. The stream ends here rather than
                    // skipping to the chunk after the one that failed: a
                    // consumer that logged the error and kept polling would
                    // otherwise send a body with a hole in it, turning a
                    // retryable read failure into a digest mismatch on the
                    // client.
                    Err(e) => {
                        this.next_offset = this.end_offset;
                        Poll::Ready(Some(Err(io::Error::other(e))))
                    }
                    Ok(Err(e)) => {
                        this.next_offset = this.end_offset;
                        Poll::Ready(Some(Err(e)))
                    }
                    Ok(Ok(chunk)) => {
                        // Issue the next read *before* yielding this one, so the
                        // disk and the socket are busy at the same time.
                        this.spawn_next();
                        Poll::Ready(Some(Ok(chunk)))
                    }
                }
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let chunk = self.chunk_size as u64;
        let total = self.len();
        let chunks = total.div_ceil(chunk.max(1));
        let chunks = usize::try_from(chunks).unwrap_or(usize::MAX);
        (chunks, Some(chunks))
    }
}

/// `pread` until the chunk is full.
///
/// A short read here means the blob shrank underneath us, which can only happen
/// if something outside this crate truncated it. Report it as an error and let
/// the connection tear down: appending anything, or padding, converts a
/// retryable short read into a digest mismatch on the client.
fn read_exact_at(file: &File, offset: u64, len: usize) -> io::Result<Bytes> {
    let mut buf = vec![0u8; len];
    fill_at(file, &mut buf, offset)?;
    Ok(Bytes::from(buf))
}

pub(crate) fn fill_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let at = offset
            .checked_add(filled as u64)
            .ok_or(io::ErrorKind::InvalidInput)?;
        #[cfg(unix)]
        let read = file.read_at(&mut buf[filled..], at);
        #[cfg(windows)]
        let read = file.seek_read(&mut buf[filled..], at);
        match read {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "blob truncated while it was being served",
                ))
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The six cases the conformance suite runs against a 2048-byte blob,
    // verbatim from R1 §12.
    #[test]
    fn conformance_range_cases() {
        let size = 2048;
        let r = ByteRange::Inclusive {
            start: 500,
            end: 1499,
        }
        .resolve(size)
        .expect("500-1499");
        assert_eq!((r.start(), r.end(), r.len()), (500, 1499, 1000));

        let r = ByteRange::From { start: 500 }.resolve(size).expect("500-");
        assert_eq!((r.start(), r.end(), r.len()), (500, 2047, 1548));

        let r = ByteRange::Suffix { len: 500 }.resolve(size).expect("-500");
        assert_eq!((r.start(), r.end(), r.len()), (1548, 2047, 500));

        let r = ByteRange::Inclusive {
            start: 2000,
            end: 5000,
        }
        .resolve(size)
        .expect("2000-5000 clamps to EOF");
        assert_eq!((r.start(), r.end(), r.len()), (2000, 2047, 48));

        assert_eq!(
            ByteRange::Inclusive { start: 500, end: 0 }.resolve(size),
            None,
            "start > end must be a 416"
        );
        assert_eq!(
            ByteRange::Inclusive {
                start: 5000,
                end: 10000
            }
            .resolve(size),
            None,
            "start past EOF must be a 416"
        );
    }

    #[test]
    fn degenerate_ranges() {
        assert_eq!(ByteRange::From { start: 0 }.resolve(0), None);
        assert_eq!(ByteRange::Suffix { len: 0 }.resolve(2048), None);
        // A suffix longer than the blob is the whole blob, not an error.
        let r = ByteRange::Suffix { len: 9999 }
            .resolve(2048)
            .expect("-9999");
        assert_eq!((r.start(), r.end()), (0, 2047));
        // A single byte at the last offset.
        let r = ByteRange::Inclusive {
            start: 2047,
            end: 2047,
        }
        .resolve(2048)
        .expect("last byte");
        assert_eq!(r.len(), 1);
    }
}
