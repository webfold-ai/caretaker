# Practice: the build slot (`cargo-slot`)

One cargo at a time in the unified-platform lane, inside a memory-capped systemd scope, started only when
the box can carry it. The gate is `caretaker_gates::build_slot::evaluate`, a pure function over a struct of
readings; the binary is `cargo-slot` in `caretaker-gates`. It replaces the bash `~/.local/bin/cargo-slot`
(R23: no new shell for gates).

## Why the old gate was wrong

The bash gate refused to start while swap **occupancy** was above 13500 MB. Builds run in a scope with
`MemorySwapMax=256M`, so pages other processes parked in swap long ago cannot slow a build down. Occupancy
is not pressure. On 2026-11-29 it blocked 6+ workers for hours while the box was not thrashing (swap-in
20-350 KB/s, 4.8 GB available). What hurts a build is pages moving *now*, and no room left to swap.

## The gate

All four must hold; every failing one is named, with its numbers, on each wait line.

| Condition | Default | Knob |
|---|---|---|
| free disk on `/` (`df -m`) >= | 8000 MB | `CARGO_SLOT_MIN_DISK_MB` |
| `MemAvailable` (`/proc/meminfo`) >= | 3800 MB | `CARGO_SLOT_MIN_MEM_MB` |
| swap-in + swap-out (`pswpin`/`pswpout` in `/proc/vmstat`, two samples 2 s apart) <= | 2048 KB/s | `CARGO_SLOT_MAX_CHURN` |
| swap used <= | `SwapTotal - 768 MB` | `CARGO_SLOT_MAX_SWAP_MB` (absolute cap) |

Disk, memory and the 768 MB headroom are the owner's numbers. **The 2048 KB/s churn default is a choice,
not a fit**: the healthy box was observed at 20-350 KB/s, so it leaves ~6x. It has no held-out measurement
behind it; change the knob if it blocks a healthy box or passes a thrashing one.

`CARGO_SLOT_WAIT_S` (3600) bounds the whole wait. Exit **75** = could not start in time (resource gate or
build slot); the last line says why. Any other exit code is cargo's own.

Then: an exclusive lock on `/var/tmp/ufp-cargo.lock` (the one slot), and cargo runs as

```text
systemd-run --user --scope -p MemoryMax=3500M -p MemoryHigh=3000M -p MemorySwapMax=256M -p CPUWeight=20 \
  nice -n 15 timeout -k 30 5400 cargo <args>
  env: CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR=<default ~/.cache/cargo-target-unified>
```

## Install (owner, one line)

`~/.local/bin` is off limits to workers. Build it, then put it on `PATH` under the name `cargo-slot`
(this replaces the bash script of the same name):

```sh
cargo-slot build --release -p caretaker-gates --bin cargo-slot && install -m 755 "${CARGO_TARGET_DIR:-$HOME/.cache/cargo-target-unified}/release/cargo-slot" ~/.local/bin/cargo-slot
```

## Recommendation: `CARGO_PROFILE_DEV_DEBUG=0`

The slot sets it for every build it runs. Debug info is the largest part of what rustc and the linker hold
and write in the dev profile, and nothing in the worker loop (`cargo test`, `cargo check`, `cargo build`)
reads it. Turning it off lowers peak link memory and target-dir size, which are the two things this lane is
capped on (3500M scope, 8000 MB disk floor). Repos that want the same outside the slot can set
`[profile.dev] debug = 0` (or `"line-tables-only"` to keep readable panic backtraces) in their manifest.

Not measured here: this change does not include a before/after of peak RSS, build time or target size on
the same crate, so the size of the saving is unquantified. It costs a debugger session its symbols; a
worker that needs gdb runs `CARGO_PROFILE_DEV_DEBUG=2 cargo ...` directly, outside the lane, and says so.
