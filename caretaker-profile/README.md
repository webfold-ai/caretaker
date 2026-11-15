# caretaker-profile

A frame-based instrumentation profiler with the capability of `EmbarkStudios/puffin`: mark scopes, close a frame at a
natural boundary, read it as per-thread records, a merged tree, folded stacks or an SVG flamegraph, or watch a running
process through an HTTP viewer.

```rust
use caretaker_profile::{profile_function, profile_scope, Profiler};

fn reconcile() {
    profile_function!();
    { profile_scope!("plan"); /* ... */ }
    Profiler::global().new_frame();           // once per tick / request / iteration
}
// serve: tokio::spawn(caretaker_profile::viewer::serve(Profiler::global().clone(), listener));
```

Routes: `/` (page), `/api/frames`, `/api/frames/latest`, `/api/frames/:i`, `/api/frames/:i/folded`,
`/api/frames/:i/flamegraph.svg`. The folded output feeds `inferno` or `flamegraph.pl` unchanged.
