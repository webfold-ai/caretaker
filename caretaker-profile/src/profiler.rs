use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

/// A monotonic nanosecond clock.
pub trait Clock: Send + Sync {
    fn now_ns(&self) -> u64;
}

/// Wall-clock time since the clock was created.
pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        SystemClock(Instant::now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// A clock that only moves when told to; for exact tests.
#[derive(Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub fn advance(&self, ns: u64) {
        self.0.fetch_add(ns, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// One closed scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeRecord {
    pub name: &'static str,
    /// `file:line` of the scope, or empty.
    pub location: &'static str,
    pub start_ns: u64,
    pub end_ns: u64,
    /// Nesting depth on its thread, 0 for a top-level scope.
    pub depth: u32,
}

/// One thread's scopes within a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadFrame {
    pub thread: String,
    pub scopes: Vec<ScopeRecord>,
}

/// Everything recorded between two [`Profiler::new_frame`] calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameData {
    pub index: u64,
    pub start_ns: u64,
    pub end_ns: u64,
    /// Threads that recorded at least one scope, ordered by name.
    pub threads: Vec<ThreadFrame>,
}

struct Open {
    name: &'static str,
    location: &'static str,
    start_ns: u64,
}

#[derive(Default)]
struct BufState {
    stack: Vec<Open>,
    done: Vec<ScopeRecord>,
}

struct ThreadBuf {
    name: String,
    state: Mutex<BufState>,
}

struct Inner {
    id: u64,
    enabled: AtomicBool,
    clock: Arc<dyn Clock>,
    threads: Mutex<Vec<Arc<ThreadBuf>>>,
    frames: Mutex<VecDeque<Arc<FrameData>>>,
    max_frames: usize,
    next_index: AtomicU64,
    frame_start: AtomicU64,
}

/// Locking that survives a panic in another thread: profiling must never take the process down.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// This thread's buffer for each profiler it has recorded into, by profiler id.
    static BUFS: RefCell<HashMap<u64, Arc<ThreadBuf>>> = RefCell::new(HashMap::new());
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A profiler: collects scopes from every thread and keeps the most recent frames.
#[derive(Clone)]
pub struct Profiler {
    inner: Arc<Inner>,
}

impl Default for Profiler {
    fn default() -> Self {
        Self::new()
    }
}

impl Profiler {
    /// Wall-clock profiler keeping the last 600 frames.
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock::new()), 600)
    }

    pub fn with_clock(clock: Arc<dyn Clock>, max_frames: usize) -> Self {
        let start = clock.now_ns();
        Profiler {
            inner: Arc::new(Inner {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                enabled: AtomicBool::new(true),
                clock,
                threads: Mutex::new(Vec::new()),
                frames: Mutex::new(VecDeque::new()),
                max_frames: max_frames.max(1),
                next_index: AtomicU64::new(0),
                frame_start: AtomicU64::new(start),
            }),
        }
    }

    /// The process-wide profiler used by [`profile_scope!`](crate::profile_scope).
    pub fn global() -> &'static Profiler {
        static G: OnceLock<Profiler> = OnceLock::new();
        G.get_or_init(Profiler::new)
    }

    /// While disabled, scopes record nothing and cost one atomic load.
    pub fn set_enabled(&self, on: bool) {
        self.inner.enabled.store(on, Ordering::Relaxed);
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::Relaxed)
    }

    /// Open a scope; it closes when the guard drops.
    pub fn scope(&self, name: &'static str) -> ScopeGuard {
        self.scope_at(name, "")
    }

    /// [`Profiler::scope`] with a `file:line` location.
    pub fn scope_at(&self, name: &'static str, location: &'static str) -> ScopeGuard {
        if !self.is_enabled() {
            return ScopeGuard {
                buf: None,
                clock: None,
            };
        }
        let buf = self.thread_buf();
        lock(&buf.state).stack.push(Open {
            name,
            location,
            start_ns: self.inner.clock.now_ns(),
        });
        ScopeGuard {
            buf: Some(buf),
            clock: Some(Arc::clone(&self.inner.clock)),
        }
    }

    fn thread_buf(&self) -> Arc<ThreadBuf> {
        BUFS.with(|m| {
            let mut m = m.borrow_mut();
            if let Some(b) = m.get(&self.inner.id) {
                return Arc::clone(b);
            }
            let cur = std::thread::current();
            let name = cur
                .name()
                .map_or_else(|| format!("{:?}", cur.id()), str::to_owned);
            let b = Arc::new(ThreadBuf {
                name,
                state: Mutex::new(BufState::default()),
            });
            lock(&self.inner.threads).push(Arc::clone(&b));
            m.insert(self.inner.id, Arc::clone(&b));
            b
        })
    }

    /// Close the current frame: gather the scopes closed since the last call from every thread.
    pub fn new_frame(&self) -> Arc<FrameData> {
        let end = self.inner.clock.now_ns();
        let start = self.inner.frame_start.swap(end, Ordering::SeqCst);
        let bufs: Vec<Arc<ThreadBuf>> = lock(&self.inner.threads).clone();
        let mut threads: Vec<ThreadFrame> = bufs
            .iter()
            .filter_map(|b| {
                let scopes = std::mem::take(&mut lock(&b.state).done);
                (!scopes.is_empty()).then(|| ThreadFrame {
                    thread: b.name.clone(),
                    scopes,
                })
            })
            .collect();
        threads.sort_by(|a, b| a.thread.cmp(&b.thread));
        let frame = Arc::new(FrameData {
            index: self.inner.next_index.fetch_add(1, Ordering::SeqCst),
            start_ns: start,
            end_ns: end,
            threads,
        });
        let mut frames = lock(&self.inner.frames);
        frames.push_back(Arc::clone(&frame));
        while frames.len() > self.inner.max_frames {
            frames.pop_front();
        }
        frame
    }

    /// The most recent frame, if any frame has been closed.
    pub fn latest_frame(&self) -> Option<Arc<FrameData>> {
        lock(&self.inner.frames).back().cloned()
    }

    /// A kept frame by index.
    pub fn frame(&self, index: u64) -> Option<Arc<FrameData>> {
        lock(&self.inner.frames)
            .iter()
            .find(|f| f.index == index)
            .cloned()
    }

    /// Kept frames, oldest first.
    pub fn frames(&self) -> Vec<Arc<FrameData>> {
        lock(&self.inner.frames).iter().cloned().collect()
    }
}

/// Closes its scope on drop.
#[must_use = "a scope closes when this guard is dropped; bind it to a variable"]
pub struct ScopeGuard {
    buf: Option<Arc<ThreadBuf>>,
    clock: Option<Arc<dyn Clock>>,
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        let (Some(buf), Some(clock)) = (&self.buf, &self.clock) else {
            return;
        };
        let end = clock.now_ns();
        let mut st = lock(&buf.state);
        if let Some(o) = st.stack.pop() {
            let depth = u32::try_from(st.stack.len()).unwrap_or(u32::MAX);
            st.done.push(ScopeRecord {
                name: o.name,
                location: o.location,
                start_ns: o.start_ns,
                end_ns: end.max(o.start_ns),
                depth,
            });
        }
    }
}
