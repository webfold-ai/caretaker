# Handoff: caretaker-runner must accept the `microvm` executor

Orca item 477, step 3. Written 2026-12-12 by (session id omitted) for the caretaker
writer. This is a spec, not code: everything in caretaker is the caretaker writer's. Each roadrunner fact below is cited
at this repository's file and line, and each caretaker fact at **webfold-ai/caretaker main `89007d94ff856bcd4ee5d297a049026370c10c35`**
(2026-12-11T21:05:06Z). Re-check the caretaker lines if main has moved.

## 1. What is there now (caretaker `89007d9`)

| where | what | why it blocks microvm |
|---|---|---|
| `caretaker-runner/src/lib.rs:42` | `REMOTE_SUBCOMMANDS = ["fmt", "check", "test", "clippy"]` | `build` is refused; see 3.3 for which of the four the microvm image can run |
| `caretaker-runner/src/lib.rs:163` | `executor: "oci".to_owned()` hard-coded in `job_for_cargo` | a microvm runner refuses any other executor (`executor-microvm/src/lib.rs` `validate_spec`, "executor must be \"microvm\"") |
| `caretaker-runner/src/lib.rs:125` | default env `CARGO_TERM_COLOR=never` | every `CARGO*` variable is part of cargo-reapi's action key (3.4) |
| `caretaker-runner/src/lib.rs:126,171` | `wait` (900 s) is both the job `timeout_secs` and the client wait | the client gives up at the same instant the job may still be reporting (3.6) |
| `caretaker-runner/src/lib.rs:140-144` | `with_registry` sets `NetworkPolicy::Allowlist` | microvm jobs accept only `NetworkPolicy::None` (`validate_spec`, "only NetworkPolicy::None") |
| `caretaker-runner/src/transport.rs:24,106` | `CARETAKER_RUNNER_IMAGE` is one OCI reference for every job | a microvm image is a plain snapshot name (`[A-Za-z0-9._-]`, at most 64 chars, e.g. `m1-8g`); `rust:1.89` (with `:`) is refused (`is_safe_image_name`) |
| `caretaker-runner/src/transport.rs:30,108-110` | one queue, default `tq` | queues are not routed by executor (`lease-client-iotadb/src/lib.rs` crate doc, "routing by executor kind is the caller's choice of queue"); microvm jobs must go to a queue only microvm runners serve |
| `caretaker-runner/src/transport.rs:76` | `await_result` polls every 2 s | fine; keep |
| `caretaker-verification/src/lib.rs:461-465,775-776` | `is_remote_cargo` sends a profile command remotely only if its first word is in `REMOTE_SUBCOMMANDS` | the list must become per-executor (3.3) |

## 2. The required change (caretaker side)

1. **An executor setting.** Add `enum RemoteExecutor { Oci, Microvm }` (wire names `"oci"`, `"microvm"`) to
   `RemoteRunner`, and set it in `job_for_cargo` (`lib.rs:163`) instead of the literal. Configure it with a new
   `CARETAKER_RUNNER_EXECUTOR=oci|microvm`. Unset means `oci`, so today's behaviour is unchanged. Any other value is a
   `RunnerError::Config` naming the variable, never a silent fallback (the existing rule, `transport.rs:4-7`).
2. **Per-executor validation, done in `job_for_cargo` before any submit**, so a misconfigured opt-in fails locally with a reason:
   - `microvm`: the image matches `^[A-Za-z0-9._-]{1,64}$` and is not `.` or `..`; the network is `None` (so `with_registry` +
     microvm is a `Config` error); `subdir` is empty; every cargo argument is non-empty printable ASCII with no
     spaces. These mirror `executor-microvm/src/lib.rs` `validate_spec` exactly, so the runner never sees a job it refuses.
   - `oci`: unchanged.
3. **A per-executor subcommand set** replacing the single constant (`lib.rs:42`), used by both `job_for_cargo` and
   `caretaker-verification`'s `is_remote_cargo` (`lib.rs:461-465`):
   - `oci`: `fmt`, `check`, `test`, `clippy` (unchanged).
   - `microvm`: **`check`, `test`, `build`** today. `fmt` and `clippy` are NOT in the guest toolchain
     (`images/microvm/flake.nix:33`: `rust-bin.stable."1.99.0".minimal`, which has no rustfmt and no clippy). They stay
     local (they are cheap) until roadrunner ships an image with those components (section 4, R1).
4. **Env.** For `microvm`, send **no default env**: drop `CARGO_TERM_COLOR=never` (`lib.rs:125`). Section 3.4 has the measurement.
   A caller-supplied env must be identical across producers that share a store, or the cache splits.
5. **Wait.** Client wait = job `timeout_secs` + a margin (60 s is what `cargo remote` uses,
   `crates/cargo-remote/src/cli.rs` `Budget::from_timeout(timeout + 60 s, ...)`), so a job that times out on the runner
   comes back as `TimedOut`, not as a client-side transport timeout.
6. **Config, as `transport.rs` reads it:** `CARETAKER_RUNNER_EXECUTOR=microvm`, `CARETAKER_RUNNER_IMAGE=m1-8g`,
   `CARETAKER_RUNNER_QUEUE=<the microvm runners' queue>`, `CARETAKER_RUNNER_REPO_URL` = **exactly** the key the runner maps
   in `LORE_MICROVM_SOURCES` (a URL that is not mapped is refused: "not mapped to a caretaker repository"), and
   `CARETAKER_RUNNER_IOTADB_ADDR`, `CARETAKER_RUNNER_SIGNING_KEY_FILE` and `IOTADB_KEY_FILE` as today.
7. **Evidence mapping**: no change. `RemoteOutcome::from_result` (`lib.rs:75-90`) already treats only `Succeeded` as a pass. The
   microvm executor maps a guest signal to `Failed { 128+n }` and an agent timeout to `TimedOut`.

## 3. Facts the change rests on (roadrunner side, measured or read)

3.1 **Accepted job shape** (`crates/executor-microvm/src/lib.rs`, `validate_spec`):
- `executor == "microvm"`, a plain image name, `NetworkPolicy::None`, `source` mapped in `LORE_MICROVM_SOURCES`, and `subdir` empty;
- `command = ["cargo", <args>...]`, with each arg printable and without spaces;
- the guest runs `cargo-reapi reapi --backend cache --cache-dir /reapi $M1_CARGO_ARGS` (`images/microvm/guest/bootstrap.sh:37`),
  then pushes `refs/heads/run/<wo>/attempt-1` through caretaker for **every** source job, check and test included.

3.2 **No network in the guest.** Crates come only from a `vendor/` directory in the commit (`bootstrap.sh:29,35`, which writes
`[source.vendored-sources]` and `net.offline=true` when `/work/vendor` exists). **A repository without `vendor/` cannot build any
dependency on microvm.** For caretaker's own workspace that means either committing `cargo vendor` output, or a
roadrunner-side crate mirror (section 4, R2).

3.3 **Subcommands.** cargo-reapi documents `check`, `test` and `clippy` (cargo-reapi 0.3.0 README "Usage"), and caches
library and metadata compiles; link steps (tests, binaries) always run. `clippy` needs the clippy component, which the image lacks. `fmt`
runs no rustc and needs rustfmt, which the image also lacks. Measured live on the build node 2026-12-12 through `cargo remote` → lore-runner
→ microvm (testrepo `d6a5ff31`, live warm store `9217c118`):

| args | clock (UTC) | result |
|---|---|---|
| `check --locked --offline` | 03:27:34–03:27:58Z | **exit 0**, 72 actions, 0 hits / 52 misses (metadata compiles are separate entries from the build store's rlibs), pushed `d7e8aa8c` |
| `test --locked --offline` | 03:27:58–03:28:49Z | **runs**: 65 unit tests pass; the workload's `action_cache` integration suite fails 12/14 inside the VM, so exit 101 comes back as a failed job (exit 101), not a pass; pushed `5761b157` |

So `check` and `test` arguments reach cargo through `bootstrap.sh` without a `--` separator. An argument cargo-reapi itself
defines (see its `--help`) could still be taken as its own flag, so keep R3 if caretaker sends such arguments. Whether a
repository's tests pass inside the VM (no network, no host tools) is the repository's matter, not the path's.

3.4 **Env is part of the cache key.** cargo-reapi keeps every `CARGO*` and `RUST*` variable (and a fixed list of others) in each
compile's key (README, "a compile receives"). Measured on the build node 2026-12-12, same warm store `9217c118`, back to back through
lore-submit: `env: []` gave **51 hits / 0 misses** (03:11:01–03:11:44Z); `env: RUST_BACKTRACE=1` gave **0 hits / 51 misses**
(03:11:44–03:12:34Z). The same for caretaker's default, measured through `cargo remote -b CARGO_TERM_COLOR=never` on the same
store: **0 hits / 51 misses** (03:28:49–03:29:34Z). So caretaker jobs carrying it would never share a cache with jobs that do not.

3.5 **Cache harvest.** From roadrunner #24 (stacked on #23), a successful build-run job feeds the store when the runner has
`LORE_MICROVM_CACHE_HARVEST`. The live receipt went from an empty store to 0/51, then to image `9217c118`, then to 51/0. caretaker
needs no change for this; it only must keep env stable (3.4).

3.6 **Timing on the build node** (for picking `wait`): submit → result 39–51 s for the cargo-reapi seed workload (#23/#24 receipts), with
the job's own `build_s` at 24–30 s under CPU contention. The runner's slice is capped (CPUWeight 20, CPUQuota 400 %).

3.7 **Reachability.** the microVM runners' queue (`CARETAKER_RUNNER_QUEUE`) serves **loopback only** (`127.0.0.1:6390`, unit description "loopback
only"). caretaker-runner, wherever it runs, cannot reach it today. One of these, as a deploy decision for the owner:
(a) a key-authenticated listener on a reachable address (iotadb already requires a key; `IOTADB_KEY_FILE`), (b) an
ssh-forwarded local port from the caretaker host, (c) run the producer on the build node. Until then the acceptance run uses (c).

## 4. Roadrunner-side follow-ups this depends on (not caretaker's)

- **R1:** add `extensions = [ "clippy" "rustfmt" ]` to `images/microvm/flake.nix:33`, rebuild the image and its snapshot on
  the build node, then move `clippy` (and `fmt` if wanted) into the microvm set.
- **R2:** a crate source for repositories without `vendor/` (a read-only vendored mirror drive, or an allowlisted registry once
  microvm has a NIC). Until then, microvm verification is for vendored repositories only.
- **R3:** if section 5 shows cargo-reapi reading cargo flags, change `bootstrap.sh:37` to pass `-- $M1_CARGO_ARGS`.
- **R4:** reachability of the queue (3.7).

## 5. Acceptance (what "done" means for the caretaker writer)

Unit tests in `caretaker-runner` (the existing `Fake` `JobPort`, `lib.rs:200-237`):
1. With `executor = Microvm`, the job has `executor == "microvm"`, an empty env, `NetworkPolicy::None`, an empty subdir, and
   `timeout_secs` = the configured job timeout, while the client wait is larger.
2. Microvm + `fmt` or `clippy` gives `UnsupportedCommand`; microvm + `check`, `test` or `build` is accepted; oci keeps exactly today's four.
3. Microvm + an image with `:` or `/`, microvm + `with_registry`, and microvm + an argument containing a space each give `Config` or
   `InvalidJob` before submit, with nothing submitted.
4. `from_vars`: `CARETAKER_RUNNER_EXECUTOR` unset means oci; `microvm` is parsed; any other value is a `Config` error naming the variable.
5. A property test (proptest, or Hegel per `docs/practices/property-and-ui-testing.md`) that every spec `job_for_cargo`
   returns for microvm passes a copy of roadrunner's `validate_spec` rules. Either vendor the predicate, or depend on
   `executor-microvm` once it exposes `validate_spec`, which would be a roadrunner change.

Live, on the build node (producer on the build node per 3.7(c), a vendored repository mapped in `LORE_MICROVM_SOURCES`):

6. `caretakerctl verify --profile toolchain` with `CARETAKER_RUNNER=roadrunner CARETAKER_RUNNER_EXECUTOR=microvm`
   produces `roadrunner` evidence rows for `check` and `test` with exit 0. Each row's job shows in the runner journal and in
   caretakerd's evidence log (8 signed events per wo, as in CHECKPOINT-10), and `fmt`/`clippy` rows come from the local
   runner.
7. Re-run 6 unchanged: the second `check` reports cache hits greater than 0 in its `M1-EVIDENCE` line (needs #24's harvest
   enabled on that runner).
8. A negative: the same with `CARETAKER_RUNNER_REPO_URL` not mapped gives a failed evidence row whose detail names
   `LORE_MICROVM_SOURCES`, not a pass and not a hang.
