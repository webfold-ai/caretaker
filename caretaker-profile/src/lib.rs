//! `caretaker-profile`: a frame-based instrumentation profiler.
//!
//! Reimplements the capability of [`puffin`](https://github.com/EmbarkStudios/puffin) (Apache-2.0, Embark
//! Studios): mark scopes in code, close a *frame* at a natural boundary (a request, a reconcile tick, a bench
//! iteration), and get that frame's scopes per thread, as a merged tree, as folded stacks, as an SVG
//! flamegraph, and over HTTP for a remote viewer.
//!
//! ```
//! use caretaker_profile::{profile_scope, Profiler};
//! let p = Profiler::new();
//! {
//!     let _s = p.scope("reconcile");
//!     let _t = p.scope("plan");
//! }
//! p.new_frame();
//! assert_eq!(p.latest_frame().unwrap().threads.len(), 1);
//! ```
//!
//! Differences from puffin, on purpose: scopes are recorded as plain `(name, start, end, depth)` records, not a
//! packed byte stream, so there is no compression and no `unsafe`; the viewer is an HTTP page (`viewer`), not a
//! bespoke TCP protocol plus egui app; the clock is injectable so frame contents are testable exactly. A scope
//! costs two clock reads and one uncontended mutex lock per thread.

#![forbid(unsafe_code)]

mod flame;
mod profiler;
pub mod viewer;

pub use flame::{ScopeNode, ThreadTree};
pub use profiler::{
    Clock, FrameData, ManualClock, Profiler, ScopeGuard, ScopeRecord, SystemClock, ThreadFrame,
};

/// Open a scope on the global profiler that closes at the end of the enclosing block.
#[macro_export]
macro_rules! profile_scope {
    ($name:expr) => {
        let _caretaker_profile_scope =
            $crate::Profiler::global().scope_at($name, concat!(file!(), ":", line!()));
    };
}

/// [`profile_scope!`] named after the enclosing function.
#[macro_export]
macro_rules! profile_function {
    () => {
        fn __caretaker_profile_f() {}
        let _caretaker_profile_scope = $crate::Profiler::global().scope_at(
            {
                let n = ::std::any::type_name_of_val(&__caretaker_profile_f);
                n.strip_suffix("::__caretaker_profile_f").unwrap_or(n)
            },
            concat!(file!(), ":", line!()),
        );
    };
}
