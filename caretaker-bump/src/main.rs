//! `caretakers-bump` CLI entrypoint.
//!
//! Subcommands:
//!   - `plan`  — dry-run; print the next version + the changelog
//!     section draft as JSON or text.
//!   - `apply` — rewrite Cargo.toml/Cargo.lock/CHANGELOG.md, commit,
//!     tag, optionally push. Used by the release workflow.
//!   - `tag`   — tag an existing commit without rewriting files.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;

use caretaker_bump::apply::{apply, ApplyRequest, RegistryGuardOptions};
use caretaker_bump::basis::refuse_unreleased_basis;
use caretaker_bump::commit::ConventionalCommit;
use caretaker_bump::crates::CrateReleaseOptions;
use caretaker_bump::history::{git_log, latest_tag, release_range};
use caretaker_bump::image::{ImageReleaseOptions, ImageTagRecovery};
use caretaker_bump::plan::{forced_bump_note, plan_bump};
use caretaker_bump::publish_seam::{self, CarrierKey, PublishSeamRequest};
use caretaker_bump::registry::{
    check_repo_registry, load_release_targets, validate_unverified_allowance, HttpRegistrySource,
    RegistryCheckReport, RegistryStatus,
};
use caretaker_bump::version::SemVer;

#[derive(Debug, Parser)]
#[command(
    name = "caretakers-bump",
    about = "caretakers' internal replacement for release-plz. Conventional-commit → semver bump + Cargo.toml/lockfile/CHANGELOG.md rewrite + git tag.",
    version
)]
struct Cli {
    /// Repository root. Defaults to `.`.
    #[arg(long, env = "CARETAKERS_BUMP_REPO", default_value = ".")]
    repo: PathBuf,

    /// Path to the workspace `Cargo.toml` relative to `--repo`.
    #[arg(long, default_value = "Cargo.toml")]
    cargo_toml: PathBuf,

    /// Path to `CHANGELOG.md` relative to `--repo`.
    #[arg(long, default_value = "CHANGELOG.md")]
    changelog: PathBuf,

    /// Crate name to tag the version bump on (must match
    /// `[package] name`).
    #[arg(long, env = "CARETAKERS_BUMP_PACKAGE")]
    package: String,

    /// Create unsigned annotated tags instead of GPG-signed ones. Signing stays the default:
    /// an unsigned release must be asked for, never fallen back to.
    #[arg(long, env = "CARETAKERS_BUMP_NO_SIGN", value_parser = clap::builder::BoolishValueParser::new())]
    no_sign: bool,

    /// File holding the evidence signing seed (64 hex characters). Without it the bump's evidence is
    /// signed by a key generated for that bump and thrown away, and the receipt says it cannot be
    /// verified.
    #[arg(long, env = "CARETAKERS_BUMP_SIGNING_KEY_FILE")]
    signing_key_file: Option<PathBuf>,

    /// Path to the release-targets config (defaults to `.caretaker/release-targets.toml` under
    /// `--repo` if present).
    #[arg(long)]
    release_targets: Option<PathBuf>,

    /// Git remote queried via `git ls-remote --tags` when verifying published registry tags.
    #[arg(long, default_value = "origin")]
    remote: String,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Print the would-be version + changelog. No mutation.
    Plan {
        /// Optional existing release tag, e.g. `v0.1.0`. If
        /// omitted, we read it off the latest reachable tag.
        #[arg(long)]
        from_version: Option<String>,

        /// Git revision range to consider, e.g. `v0.1.0..HEAD`. Defaults to everything since the
        /// latest tag (or all of `HEAD` when there is no tag yet).
        #[arg(long)]
        range: Option<String>,

        /// Render JSON instead of text.
        #[arg(long)]
        json: bool,
    },

    /// Apply the planned bump: rewrite files, commit, tag.
    Apply {
        /// Pass `--auto-push` to also push the commit + tag.
        #[arg(long)]
        auto_push: bool,

        /// Force a specific bump kind, ignoring commits. Needs --reason.
        #[arg(long, value_parser = ["none", "patch", "minor", "major"], requires = "reason")]
        force: Option<String>,

        /// Why the bump is forced. Required with --force, refused without it, and recorded in the
        /// commit body. The same rule `caretakerctl bump` applies.
        #[arg(long, requires = "force")]
        reason: Option<String>,

        /// Conventional-commit range to consider. Defaults to everything since the latest tag (or
        /// all of `HEAD` when there is no tag yet).
        #[arg(long)]
        range: Option<String>,

        /// Refused: the bump's evidence is committed with the release and is not optional.
        #[arg(long)]
        no_evidence: bool,

        /// Allow `apply` when a configured registry cannot be read (`registry-unverified`).
        /// Requires a non-blank reason, recorded in the release commit body and signed evidence
        /// receipt. Never waives `registry-ahead-of-history` or `registry-tag-history-never-earned`.
        #[arg(long = "allow-unverified-registry", value_name = "REASON")]
        allow_unverified_registry: Option<String>,

        /// A prebuilt OCI image layout directory for `kind = "image"` release targets (built at the
        /// reviewed head). Without it, `--image-build-command` must produce the layout.
        #[arg(long)]
        image_layout: Option<PathBuf>,

        /// A command that builds the OCI image layout for `kind = "image"` targets. It runs at the
        /// repository root, in the ephemeral build infrastructure the caller points it at; it is
        /// never run on the workstation by default.
        #[arg(long)]
        image_build_command: Option<String>,

        /// Do not publish crate targets: record the deferral in the release commit and still tag.
        #[arg(long)]
        no_publish: bool,

        /// After the bump, run the publish seam (item 785 slice 2): build the carrier bundle,
        /// write and ML-DSA-87-sign the update manifest with the item-654 anchor, sign the bundle
        /// with the seam-owned carrier key, and emit the publishable artefacts under the
        /// release's update-evidence directory. Default off.
        #[arg(long)]
        publish_seam: bool,

        /// The release binary the seam publishes (required with --publish-seam).
        #[arg(long, requires = "publish_seam")]
        update_artifact: Option<PathBuf>,

        /// The previous release's binary, recorded as the bundle's delta base.
        #[arg(long, requires = "publish_seam")]
        update_base_artifact: Option<PathBuf>,

        /// The carrier key slot (64 hex, owner-only, mode 0400). Required with --publish-seam.
        #[arg(long, env = "CARETAKER_UPDATE_CARRIER_KEY_FILE", requires = "publish_seam")]
        update_carrier_key: Option<PathBuf>,

        /// The target platform (default: this host's, `os-arch`).
        #[arg(long, requires = "publish_seam")]
        update_platform: Option<String>,

        /// Where the update artefacts go (default:
        /// `<repo>/target/caretaker-update-evidence/v<version>`).
        #[arg(long, requires = "publish_seam")]
        update_evidence_dir: Option<PathBuf>,
    },

    /// Generate the seam-owned Ed25519 carrier key ONCE, at an owner-only slot (item 785).
    /// The owner runs this in his own session: the private half never leaves his hands.
    CarrierKeygen {
        /// The slot to create (must not exist; written mode 0400).
        #[arg(long, env = "CARETAKER_UPDATE_CARRIER_KEY_FILE")]
        key_file: PathBuf,
    },

    /// Tag an existing commit without rewriting files.
    Tag {
        /// The version to tag (e.g. `0.1.1`).
        #[arg(long)]
        version: String,

        /// Push the tag.
        #[arg(long)]
        push: bool,
    },

    /// Write the registry tag for an image release whose git release already exists (recovery
    /// after a failed tag write: the manifests are in the registry by digest).
    ImageTag {
        /// The released version whose tag (`v<version>`) to write.
        #[arg(long)]
        version: String,

        /// The OCI image layout directory of the release (defaults to
        /// `<repo>/.caretaker/image-layout`).
        #[arg(long)]
        image_layout: Option<PathBuf>,

        /// The signed evidence to read (defaults to `<repo>/evidence.jsonl`).
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct PlanOutput<'a> {
    current: &'a SemVer,
    next: SemVer,
    bump: String,
    commits: usize,
    changelog: &'a str,
    registry: &'a RegistryCheckReport,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut cargo_path = cli.cargo_toml.clone();
    let mut changelog_path = cli.changelog.clone();
    if cargo_path.is_relative() {
        cargo_path = cli.repo.join(cargo_path);
    }
    if changelog_path.is_relative() {
        changelog_path = cli.repo.join(changelog_path);
    }

    match cli.cmd {
        Cmd::Plan {
            from_version,
            range,
            json,
        } => {
            // The basis is judged before anything else: a release whose first-party dependencies
            // are not on release tags is not a ladder rung (item 772), and no override exists.
            refuse_unreleased_basis(&cli.repo)?;
            let from_version = match from_version {
                Some(v) => Some(SemVer::parse(v.trim_start_matches('v'))?),
                None => latest_tag(&cli.repo)?,
            };
            let range = release_range(&cli.repo, range)?;
            let log = git_log(&cli.repo, &range)?;
            let commits: Vec<ConventionalCommit> = log
                .into_iter()
                .filter(|c| c.scope.as_deref() != Some("meta"))
                .collect();
            let plan = plan_bump(&cargo_path, from_version, commits)?;
            let source = HttpRegistrySource::from_env();
            let registry_report = check_repo_registry(
                &cli.repo,
                cli.release_targets.as_deref(),
                &cli.remote,
                plan.next,
                &source,
                None,
            )?;

            // Rule (a) / (b): refuse to plan a release while a registry holds a version or tag
            // history never earned.
            if registry_report.status == RegistryStatus::Refused {
                registry_report.enforce_for_plan()?;
            }

            if json {
                let out = PlanOutput {
                    current: &plan.current,
                    next: plan.next,
                    bump: format!("{:?}", plan.bump).to_lowercase(),
                    commits: plan.commits.len(),
                    changelog: &plan.changelog,
                    registry: &registry_report,
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("current version: {}", plan.current);
                println!("next version:    {}", plan.next);
                println!("bump:            {}", format!("{:?}", plan.bump).to_lowercase());
                println!("commits:         {}", plan.commits.len());
                match registry_report.status {
                    RegistryStatus::NotConfigured => {}
                    RegistryStatus::Verified => {
                        println!(
                            "registry:        verified ({} target(s))",
                            registry_report.targets.len()
                        );
                    }
                    RegistryStatus::Unverified => {
                        println!("registry:        registry-unverified");
                        for finding in &registry_report.findings {
                            println!("  {finding}");
                        }
                    }
                    RegistryStatus::Refused => {}
                }
                if let Some(cfg) = load_release_targets(&cli.repo, cli.release_targets.as_deref())? {
                    for target in cfg.targets.iter().filter(|t| t.is_image()) {
                        println!(
                            "image:           {} {} (built at HEAD, pushed to the private registry)",
                            target.display_id(),
                            caretaker_bump::image::image_tag(target, plan.next)
                        );
                    }
                }
                println!();
                println!("---");
                println!();
                print!("{}", plan.changelog);
            }
            // Rule (c): an unreadable registry is reported as `registry-unverified` above and is
            // never a pass (exits non-zero).
            registry_report.enforce_for_plan()?;
        }
        Cmd::Apply {
            auto_push,
            force,
            reason,
            range,
            no_evidence,
            allow_unverified_registry,
            image_layout,
            image_build_command,
            no_publish,
            publish_seam,
            update_artifact,
            update_base_artifact,
            update_carrier_key,
            update_platform,
            update_evidence_dir,
        } => {
            if no_evidence {
                anyhow::bail!(
                    "--no-evidence is refused: evidence is not optional; the bump's signed evidence is committed \
                     with the release. To control where it is signed from, set --signing-key-file"
                );
            }
            // The basis is judged before anything is read or written (item 772): `apply` refuses
            // again inside the library, so `caretakerctl bump` and the release workflow get the
            // same refusal; no override exists.
            refuse_unreleased_basis(&cli.repo)?;
            // The rules are checked before anything is read or written.
            let note = forced_bump_note(force.as_deref(), reason.as_deref())?;
            validate_unverified_allowance(allow_unverified_registry.as_deref())?;
            let from_version = latest_tag(&cli.repo)?;
            let range = release_range(&cli.repo, range)?;
            let log = git_log(&cli.repo, &range)?;
            let commits: Vec<ConventionalCommit> = log;
            let plan = plan_bump(&cargo_path, from_version, commits.clone())?;
            let history_earned = plan.next;

            // The seam's prerequisites are checked BEFORE the release is cut: an unreachable
            // anchor, a loose carrier slot or a missing artifact refuses with nothing written or
            // tagged. Only after apply succeeds are the artefacts signed and emitted.
            let seam_inputs = if publish_seam {
                let artifact_path = update_artifact.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("--publish-seam requires --update-artifact <the built release binary>")
                })?;
                let artifact = std::fs::read(artifact_path)
                    .with_context(|| format!("reading {}", artifact_path.display()))?;
                let base_artifact = match update_base_artifact.as_deref() {
                    Some(path) => {
                        Some(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)
                    }
                    None => None,
                };
                let carrier_path = update_carrier_key.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "--publish-seam requires --update-carrier-key <slot> (or {})",
                        publish_seam::CARRIER_KEY_ENV
                    )
                })?;
                let carrier = CarrierKey::from_key_file(carrier_path)?;
                // Refuses here, before any mutation, if the ML-DSA anchor is unreachable.
                let anchor = publish_seam::connect_anchor_from_env()?;
                Some((artifact, base_artifact, carrier, anchor))
            } else {
                None
            };

            let final_plan = match force {
                Some(s) => {
                    use caretaker_bump::version::BumpKind;
                    let kind =
                        BumpKind::parse_forced(&s).context("--force must be none, patch, minor or major")?;
                    plan.with_forced_bump(kind)
                }
                None => plan,
            };
            let outcome = apply(ApplyRequest {
                repo_root: &cli.repo,
                cargo_toml: &cargo_path,
                changelog: &changelog_path,
                package_name: &cli.package,
                plan: final_plan.clone(),
                commits: &final_plan.commits,
                auto_push,
                sign: !cli.no_sign,
                note: note.as_deref(),
                signing_key_file: cli.signing_key_file.as_deref(),
                registry: RegistryGuardOptions {
                    targets_file: cli.release_targets.as_deref(),
                    git_remote: &cli.remote,
                    allow_unverified_reason: allow_unverified_registry.as_deref(),
                    history_earned: Some(history_earned),
                    source: None,
                    remote_tags_override: None,
                },
                images: ImageReleaseOptions {
                    publisher: None,
                    layout_dir: image_layout.as_deref(),
                    build_command: image_build_command.as_deref(),
                    slot_dir: None,
                },
                crates: CrateReleaseOptions {
                    no_publish,
                    ..Default::default()
                },
            })?;
            if caretaker_bump::apply::fleet_managed(&cli.repo) {
                println!(
                    "proposed {} at {} (no tag or publication)",
                    outcome.to, outcome.commit_sha
                );
            } else {
                println!(
                    "bumped {} {} → {} (tag {})",
                    cli.package, outcome.from, outcome.to, outcome.tag
                );
            }
            if let Some(reg_line) = outcome.registry.describe() {
                println!("{reg_line}");
            }
            for image in &outcome.images {
                println!("image:           {image}");
            }
            for krate in &outcome.crates {
                println!("crate:           {krate}");
            }
            if let Some(note) = &outcome.crate_deferral {
                println!("{note}");
            }
            if let Some(note) = &outcome.changelog {
                println!("{note}");
            }
            println!("{}", outcome.evidence.describe());
            if !outcome.evidence.is_verifiable() {
                eprintln!("warning: {}", outcome.evidence.describe());
            }

            if let Some((artifact, base_artifact, carrier, anchor)) = seam_inputs {
                let version = outcome.to.to_string();
                let platform = update_platform.unwrap_or_else(publish_seam::host_platform);
                let out_dir = update_evidence_dir.unwrap_or_else(|| {
                    cli.repo
                        .join("target/caretaker-update-evidence")
                        .join(format!("v{version}"))
                });
                let published = publish_seam::publish_update(PublishSeamRequest {
                    version: &version,
                    platform: &platform,
                    artifact: &artifact,
                    base_artifact: base_artifact.as_deref(),
                    carrier: &carrier,
                    anchor: &anchor,
                    out_dir: &out_dir,
                })?;
                println!("update manifest: {}", published.manifest_path.display());
                println!("update bundle:   {}", published.bundle_path.display());
                println!("carrier sig:     {}", published.carrier_signature_path.display());
                println!(
                    "update anchor:   {} ({} {})",
                    published.manifest.anchor_key_id, platform, version
                );
            }
        }
        Cmd::CarrierKeygen { key_file } => {
            let key = CarrierKey::keygen_file(&key_file)?;
            println!("carrier key written to {} (mode 0400)", key_file.display());
            println!("carrier key id:  {}", key.key_id());
            println!("public half:     {} (hex)", key.public_key_hex());
            println!(
                "                 {} (z-base-32, for the rustpatcher embed)",
                key.public_key_z32()
            );
            println!(
                "embed it on the release build: {}={}",
                publish_seam::CARRIER_PUBKEY_ENV,
                key.public_key_hex()
            );
        }
        Cmd::Tag { version, push } => {
            anyhow::ensure!(
                !caretaker_bump::apply::fleet_managed(&cli.repo),
                "Managed releases require a separately verified human tag"
            );
            let v = SemVer::parse(&version)?;
            let tag = format!("v{v}");
            let status = std::process::Command::new("git")
                .arg("tag")
                .arg(if cli.no_sign { "-a" } else { "-s" })
                .arg(&tag)
                .arg("-m")
                .arg(format!("release({}): tag {v}", cli.package))
                .current_dir(&cli.repo)
                .status()
                .context("git tag")?;
            if !status.success() {
                anyhow::bail!("git tag failed");
            }
            if push {
                let status = std::process::Command::new("git")
                    .arg("push")
                    .arg("origin")
                    .arg(&tag)
                    .current_dir(&cli.repo)
                    .status()
                    .context("git push")?;
                if !status.success() {
                    anyhow::bail!("git push failed");
                }
            }
            println!("tagged {tag}");
        }
        Cmd::ImageTag {
            version,
            image_layout,
            evidence,
        } => {
            let v = SemVer::parse(version.trim_start_matches('v'))?;
            let cfg = load_release_targets(&cli.repo, cli.release_targets.as_deref())?
                .ok_or_else(|| anyhow::anyhow!("no .caretaker/release-targets.toml: nothing to tag"))?;
            let recovery = ImageTagRecovery {
                package: &cli.package,
                version: v,
                repo_root: &cli.repo,
                evidence_path: evidence.as_deref(),
                layout_dir: image_layout.as_deref(),
                publisher: None,
                slot_dir: None,
            };
            for digest in caretaker_bump::image::tag_image_layout(&cfg.targets, &recovery)? {
                println!("image:           {digest}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &std::path::Path, args: &[&str]) {
        let st = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?}");
    }

    /// The binary and `caretakerctl bump` share `caretaker_bump::history`; this keeps the binary's
    /// own regression test (same name as before the move) exercising it through the binary's imports.
    #[test]
    fn the_default_range_starts_at_the_latest_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        git(d, &["init", "-q", "-b", "main"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "feat: first"]);
        assert_eq!(release_range(d, None).unwrap(), "HEAD");

        git(d, &["tag", "v0.1.0"]);
        git(d, &["commit", "-q", "--allow-empty", "-m", "fix(deps): bump x"]);
        assert_eq!(release_range(d, None).unwrap(), "v0.1.0..HEAD");
        let log = git_log(d, &release_range(d, None).unwrap()).unwrap();
        assert_eq!(
            log.len(),
            1,
            "the feat before the tag must not be counted again: {log:?}"
        );
        assert_eq!(release_range(d, Some("HEAD".into())).unwrap(), "HEAD");
    }
}
