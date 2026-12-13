# Upstream

This crate is a hard fork of **sgeisler/cargo-remote**, taken in as a crate of roadrunner (no
separate repository, no GitHub fork). Orca item 477, on the item-186 inventory
(webfold-ai/roadrunner#22, comment 7642433241).

- Upstream: <https://github.com/sgeisler/cargo-remote>
- Upstream commit: `a7680240a11795a1b3f554e9d4fcdd6a6d201fc2` (2021-04-24, "link readme in manifest"; the
  default branch head when read on 2026-12-12)
- Licence: MIT, Copyright (c) 2018 Sebastian Geisler. `LICENSE` here is the upstream file, byte for
  byte (sha256 `65216e21ecfe884a2a277d36ae8818789b79ddc029746d72a11ba81f2194d833`). This crate stays
  MIT (`license = "MIT"` in `Cargo.toml`), unlike the rest of the workspace (Apache-2.0).
- SPDX: the upstream files carry no SPDX headers, so there were none to keep. Every file here
  derived from upstream carries `SPDX-License-Identifier: MIT` and the upstream copyright line;
  files with no upstream counterpart carry `SPDX-License-Identifier: MIT` as well, so the crate
  has one licence.
- Upstream source sha256 at that commit: `src/main.rs`
  `14565d483b6f98cce91f2cddfd5621d040d01e902a31cf5493d24b569e62d87a`, `src/config.rs`
  `d8d77e1b5d9b7537fd2bd972809ed1876dfc40d15b0f132fe1ed55f289d0efb6`.

## Map

| our crate | upstream path | upstream commit | changes |
|---|---|---|---|
| `LICENSE` | `LICENSE` | a7680240 | none (verbatim) |
| `src/cli.rs` | `src/main.rs` (`Opts::Remote`, `RemoteOpts`, `main`) | a7680240 | `structopt` replaced by a hand-written parser. Kept: `-r/--remote`, `--manifest-path`, `-b/--build-env` (now repeatable, and with **no default**: upstream's `RUST_BACKTRACE=1` default is dropped because the job env is part of cargo-reapi's action key; on the build node it turned 51 warm hits into 0), `--no-copy-lock` (accepted, no effect). Refused with a reason: `-H/-p/-t/-e/-d/-h/-c`, because they describe ssh, rsync and rustup. New: `--executor`, `--image`, `--timeout`, `--commit`, `--print-spec`. Exit codes are now defined (0, the job's code, 2, 3, 124) and were previously the ssh status or `-3..-7`. |
| `src/source.rs` | `src/main.rs` (rsync of the project dir to `<temp_dir>/<hash>/`) | a7680240 | The working tree is no longer copied. The job carries the commit sha and the manifest subdir, and the runner fetches that commit from `repo_url` (through caretaker on the build node). A dirty tracked file or a HEAD on no remote-tracking ref is refused. |
| `src/driver.rs` | `src/main.rs` (`ssh -t host "source env; rustup default; cd; cargo ..."`, then rsync back) | a7680240 | Submits a signed `runner_protocol::JobSpec` with `IotadbLeaseClient::submit_job` (the lore-submit path to lore-runner), then polls the signed result key once per poll. Every state change goes through `machine::step`. Copying `target/` and `Cargo.lock` back is **not delivered**: artifacts are only printed by digest when the executor reports them. |
| `src/config.rs` | `src/config.rs` (`Remote`, `PartialRemote`, `Config::new`, `get_remote`) | a7680240 | Same shape: a list under `remote`, picked by name or first, with flags overriding. The fields changed from ssh host/port/temp_dir/profile to iotadb addr, queue, executor, image, repo_url, key files, timeout and env. `config` (TOML) and `xdg` are replaced by wirefold's YAML surface (`serde_bridge::from_surface(Surface::Yaml, ..)`; wirefold has no TOML surface), `wirefold::Validate` and `#[derive(wirefold::Error)]`. Files: `.cargo-remote.yaml` and `$XDG_CONFIG_HOME/cargo-remote/cargo-remote.yaml`. |
| `src/machine.rs` | none | n/a | New. The client job state machine as a pure total function, enum-only. |
| `src/lib.rs`, `src/main.rs` | `src/main.rs` | a7680240 | Split into library and binary; `simple_logger`/`log` dropped (plain stderr lines). |
| `proofs/JobMachine.lean`, `proofs/RECEIPT`, `tests/proofs_gate.rs` | none | n/a | New. The formal-verification gate, following wirefold's `proofs/` pattern. |
| `tests/properties.rs` | none | n/a | New. Hegel and proptest properties of the driver, each with a seeded-defect control. |
| upstream `README.md`, `Cargo.toml` | `README.md`, `Cargo.toml` | a7680240 | Not taken. The crate doc (`src/lib.rs`) and this file replace the README. |

## "apeiron/wirefold basis": what that means here, and what it does not

- **wirefold** (the serialization core built on apeiron) supplies this crate's error derive, its
  validation trait, and its config surface, at the wirefold rev that iotadb already pins in
  `Cargo.lock` (`28d8757`). The proofs follow wirefold's `proofs/` discipline: the generated model,
  hand-written theorems with no `sorry`, an axiom audit, and a receipt bound by sha256 that
  `cargo test` checks.
- **The queue wire is not wirefold.** lore-runner decodes a signed JSON `JobSpec` from iotadb. A
  wirefold-encoded envelope would need a change to lore-runner and every other producer
  (caretaker-runner, pipeline-intake), so it is out of scope here and named as a follow-up.

## What is proved, and what is not

The Lean kernel proves the following about the Rust `step`. Its full graph is in the generated
block, which is byte-checked against the Rust:
- an end state accepts no event;
- exit 0 holds exactly in `succeeded`;
- an exit status exists exactly in the end states;
- `succeeded` is entered only from `queued` on a verified successful result;
- a deadline never yields a pass;
- every open state has an event that ends the run;
- every event list from `planned` that reaches `succeeded` contains `validateOk`, `submitOk` and
  `pollSucceeded`;
- a failed job's exit status is in 1..=255.

Not proved (tested only):
- the driver's use of the machine: the Hegel and proptest properties, against an oracle written
  without the machine;
- `job_exit` equals `failExit`: the same formula, tested;
- anything on the server side: the `BLPOP` claim, the lease and the executor;
- the signature check, which lives in `lease-client-iotadb`.

The bridge from Rust to Lean is the enumerated table, not Charon/Aeneas. The machine is finite,
so the table is the whole function.
