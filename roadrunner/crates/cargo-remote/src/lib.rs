// SPDX-License-Identifier: MIT
// Copyright (c) 2018 Sebastian Geisler (upstream cargo-remote); rewritten for roadrunner, see UPSTREAM.md.

//! `cargo remote`: run a cargo command on a roadrunner lore-runner (executor-microvm on the build node by
//! default) instead of on this machine.
//!
//! A hard fork of sgeisler/cargo-remote (MIT, commit a7680240, see `UPSTREAM.md` and `LICENSE`),
//! rewritten for roadrunner on the apeiron/wirefold basis:
//!
//! | upstream | here |
//! |---|---|
//! | `rsync` the working tree over ssh | the commit, by sha, inside a signed `JobSpec` ([`source`]) |
//! | `ssh -t host "source profile; rustup default; cargo ..."` | `IotadbLeaseClient::submit_job` to the lore-runner queue (the lore-submit path), executor chosen per remote |
//! | exit with the remote ssh status | a verified `JobResult`, through a checked state machine ([`machine`], [`driver`]) |
//! | `rsync` `target/` and `Cargo.lock` back | not delivered: artifacts come back by digest only once the executor reports them |
//! | `structopt`, `config` (TOML), `xdg`, `simple_logger` | hand-written argument parser ([`cli`]), wirefold YAML surface + `wirefold::Validate` + `#[derive(wirefold::Error)]` ([`config`]) |
//!
//! The wire to lore-runner is unchanged (a signed JSON `JobSpec` on iotadb): lore-runner decodes
//! that, so wirefold is used for this crate's own types and files, not for the queue envelope.

pub mod cli;
pub mod config;
pub mod driver;
pub mod machine;
pub mod source;

use runner_protocol::{JobId, JobSpec, NetworkPolicy, ResourceLimits, SourceSpec, TrustClass};

/// Build the `JobSpec` for `cargo <command...>` at `source` on `remote`.
#[must_use]
pub fn job_spec(
    remote: &config::Remote,
    source: &source::Source,
    cargo_args: &[String],
    extra_env: &[String],
) -> JobSpec {
    let mut command = vec!["cargo".to_owned()];
    command.extend(cargo_args.iter().cloned());
    let env = remote
        .env
        .iter()
        .chain(extra_env)
        .filter_map(|kv| {
            kv.split_once('=')
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        })
        .collect();
    JobSpec {
        job_id: JobId::new(),
        executor: remote.executor.clone(),
        image: remote.image.clone().unwrap_or_default(),
        command,
        env,
        workdir: None,
        trust_class: TrustClass::Trusted,
        network: NetworkPolicy::None,
        resources: ResourceLimits::default(),
        timeout_secs: Some(remote.timeout_secs),
        source: Some(SourceSpec {
            repo_url: remote.repo_url.clone().unwrap_or_default(),
            commit: source.commit.clone(),
            subdir: source.subdir.clone(),
        }),
    }
}
