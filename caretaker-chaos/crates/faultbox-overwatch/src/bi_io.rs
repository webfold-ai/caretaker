//! AsyncRead+AsyncWrite adapter for the raw TCP halves returned by
//! `NativeConnection::raw_halves()`.
//!
//! The halves are wrapped in `tokio::sync::Mutex` (transport returns
//! `Arc<tokio::sync::Mutex<...>>`). We acquire the lock with
//! `try_lock()` first — if it's contended we drop to
//! `tokio::task::spawn_blocking` for a blocking acquire, since
//! `poll_read` / `poll_write` can't `.await`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use transport::BiStream;

// ---------------------------------------------------------------------------
// BiStreamDuplex — sealed-stream path. Works when both ends use the
// same transport::BiStream pair (one client's open_bi matched by the
// server's open_bi on the same connection).
// ---------------------------------------------------------------------------

pub struct BiStreamDuplex {
    read: Box<dyn BiStream>,
    write: Box<dyn BiStream>,
}

impl BiStreamDuplex {
    pub fn new(read: Box<dyn BiStream>, write: Box<dyn BiStream>) -> Self {
        BiStreamDuplex { read, write }
    }
}

impl AsyncRead for BiStreamDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        let mut slice = buf.initialize_unfilled();
        let mut read_fut = me.read.read(&mut slice);
        let n = match std::future::Future::poll(read_fut.as_mut(), cx) {
            Poll::Ready(Ok(n)) => n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        drop(read_fut);
        drop(slice);
        if n == 0 { return Poll::Ready(Ok(())); }
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BiStreamDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = &mut *self;
        let mut write_fut = me.write.write_all(buf);
        match std::future::Future::poll(write_fut.as_mut(), cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        let mut f = me.write.finish();
        std::future::Future::poll(f.as_mut(), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        let mut f = me.write.finish();
        std::future::Future::poll(f.as_mut(), cx)
    }
}

impl Unpin for BiStreamDuplex {}

// ---------------------------------------------------------------------------
// OwnedHalvesDuplex — raw-halves path (the iroh-free escape hatch for
// HTTP-style protocols).
// ---------------------------------------------------------------------------

pub struct OwnedHalvesDuplex {
    pub read: Arc<Mutex<OwnedReadHalf>>,
    pub write: Arc<Mutex<OwnedWriteHalf>>,
}

impl OwnedHalvesDuplex {
    pub fn new(read: Arc<Mutex<OwnedReadHalf>>, write: Arc<Mutex<OwnedWriteHalf>>) -> Self {
        OwnedHalvesDuplex { read, write }
    }

    /// Block on the async-aware mutex by polling its lock future.
    /// Returns Pending if the lock isn't immediately available.
    fn poll_lock<'a, T>(mutex: &'a Mutex<T>, cx: &mut Context<'_>) -> Poll<std::io::Result<tokio::sync::MutexGuard<'a, T>>> {
        // Try non-blocking acquire first. The two halves of one
        // OwnedHalvesDuplex are owned by the same task, so the lock
        // is held only briefly during the underlying I/O — try_lock
        // almost always succeeds on the first try. If it doesn't, we
        // schedule a wakeup and return Pending; the hyper HTTP/1.1
        // loop will come back to us.
        match mutex.try_lock() {
            Ok(g) => Poll::Ready(Ok(g)),
            Err(_) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for OwnedHalvesDuplex {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut read_guard = match Self::poll_lock(&this.read, cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        Pin::new(&mut *read_guard).poll_read(cx, buf)
    }
}

impl AsyncWrite for OwnedHalvesDuplex {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let mut write_guard = match Self::poll_lock(&this.write, cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        Pin::new(&mut *write_guard).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut write_guard = match Self::poll_lock(&this.write, cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        Pin::new(&mut *write_guard).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut write_guard = match Self::poll_lock(&this.write, cx) {
            Poll::Ready(Ok(g)) => g,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        Pin::new(&mut *write_guard).poll_shutdown(cx)
    }
}

impl Unpin for OwnedHalvesDuplex {}
