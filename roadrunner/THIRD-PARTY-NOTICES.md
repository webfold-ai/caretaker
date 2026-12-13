# Third-party attribution

This workspace's license is Apache-2.0 (see `Cargo.toml`'s `workspace.package.license`).
Two crates adapt patterns and, in places, near-verbatim logic from other permissively-licensed
projects. Per each project's own license terms, that adaptation is recorded here.

## `runner-core` — adapted from `cirun-agent`

Source: <https://github.com/cirunlabs/cirun-agent>
License: MIT
Copyright (c) 2021-2025 Cirun Labs

```
The MIT License (MIT)

Copyright (c) 2021-2025 Cirun Labs

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

**What was kept, adapted, and dropped** (see `runner-core/src/lib.rs`'s own crate doc for the
short version, and each module's doc comment for the per-file detail):

- Kept, closely: the `Executor` trait's `prepare`/`run`/`cleanup` shape carries the *idea* of
  cirun-agent's `Executor` trait (`inspect`/`spawn`/`kill`/`list_owned` + default-impl
  `provision()` orchestration) — a small set of executor-supplied primitives behind a larger,
  shared state-machine method. The daemon lifecycle (persistent identity file, host capability
  probe via `sysinfo`, poll → dispatch → drain-completed → report loop, `JoinSet`-based
  concurrent dispatch) is adapted directly from `bootstrap.rs`/`main.rs`/`cirun_client.rs`.
- Adapted, not kept verbatim: cirun-agent's `Executor` primitives (`inspect`/`spawn`/`kill`) exist
  because cirun-agent *provisions long-lived runner VMs/containers that themselves register with
  GitHub/GitLab* — a fundamentally different job than this workspace's, which executes one leased
  job directly and reports a result. `runner-core::Executor` uses `prepare`/`run`/`cleanup`
  instead, matching this workspace's own job-execution model rather than cirun's runner-lifecycle
  model.
- Explicitly dropped: cirun-agent's control-plane client (`CirunClient`, all `cirun.io` API calls,
  the `AgentEvent`/`ProvisionEvent` reporting vocabulary) — replaced entirely by
  `runner-protocol`'s native `JobLease`/`JobResult`/`SignedEnvelope` types and `runner-core`'s own
  `LeaseClient` trait. Nothing in this workspace talks to `cirun.io`.

## `executor-oci` — adapted from `rustwide`

Source: <https://github.com/rust-lang/rustwide>
License: MIT OR Apache-2.0 (dual). Neither license file in the upstream repository names a
specific copyright holder or year (both leave the standard `[yyyy] [name of copyright owner]`-
style placeholder unfilled — confirmed by reading the raw license files, not inferred) — this
notice therefore credits the project and repository by name per each license's own terms.

MIT text (verbatim from the upstream `LICENSE-MIT`):

```
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

Apache-2.0: standard Apache License, Version 2.0 — full text at
<https://www.apache.org/licenses/LICENSE-2.0>.

**What was kept, adapted, and dropped**:

- Kept, closely: the Docker sandbox construction pattern — `docker create` with `-m`/`--cpus`/
  `--cpuset-cpus`/`--network none`/bind-mount flags, then `docker exec` for the actual command
  (keeping the container alive across multiple commands rather than one `docker run` per
  command), then `docker rm -f` for cleanup. `executor-oci`'s mount/network/limit flag mapping is
  a direct adaptation of rustwide's `SandboxBuilder::create`.
- Adapted, not kept verbatim: rustwide shells to the `docker` CLI directly (no client library) —
  kept, since it matches this workspace's other executors' style (`saga`'s `tofu-runner` shells to
  the real `tofu` binary the same way — see `tascloud-saga-galvanize-runner-architecture`). The
  ~80% of rustwide (`Workspace`, `Toolchain`, `Crate`, `Build`) that exists for "fetch a Rust
  crate, install a rustup toolchain, build/doc it" was not adapted at all — `executor-oci` has no
  Rust-ecosystem concept anywhere in it.
- Explicitly dropped: rustwide's cgroup-based memory/OOM telemetry reader
  (`sandbox/docker.rs`/`CgroupStatsReader`) — real and useful, but a distinct piece of scope not
  needed for `executor-oci`'s first pass; `log-stream`/observability work is where richer
  telemetry belongs when it's built.

## `cargo-remote` — hard fork of `sgeisler/cargo-remote`

Source: <https://github.com/sgeisler/cargo-remote> at `a7680240a11795a1b3f554e9d4fcdd6a6d201fc2`
License: MIT (the crate stays MIT; `roadrunner/crates/cargo-remote/LICENSE` is the upstream file verbatim)
Copyright (c) 2018 Sebastian Geisler

What was kept, changed and dropped, file by file: `roadrunner/crates/cargo-remote/UPSTREAM.md`.
