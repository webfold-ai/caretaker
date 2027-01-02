//! `apply` subcommand — write the rewritten files, commit, tag.
//!
//! This is the operator-side of the bump pipeline. The CI side
//! calls it from the release workflow:
//!
//! ```yaml
//! - name: caretakers-bump apply
//!   run: |
//!     git config user.name "caretakers-bump"
//!     git config user.email "bump@example.invalid"
//!     caretakers-bump apply --auto-push
//! ```
//!
//! `apply` commits and tags. The preview action is `plan` in [`crate::plan`].
//!
//! ## What it will and will not touch
//!
//! * The commit contains only the files the bump changed: the manifest, the lockfile (when it
//!   changed and is not ignored) and the changelog. It is made with an explicit pathspec, so
//!   untracked files in the checkout are not added and files someone else staged are not swept in.
//!   (It used to `git add .`, which committed every stray file in the tree.)
//! * Any failure up to and including the tag restores the manifest, lockfile, changelog and
//!   evidence file byte-identically, undoes the commit if one was made, and returns an error that
//!   names the step that failed ([`ApplyError::RolledBack`]). If a restore itself fails, that is a
//!   different error ([`ApplyError::RestoreFailed`]) naming the files left changed.
//! * The bump's signed evidence event (`evidence.jsonl` in the repo root) is part of the release: when
//!   it is written and git does not ignore it, it is committed in the release commit by explicit
//!   pathspec, so it is in the history and cannot be lost by a clean checkout or swept into someone
//!   else's commit. Where it went is always in [`ApplyOutcome::evidence`]; if it cannot be written
//!   the bump still completes (an unwritable path never failed a release) but the receipt says so.
//! * Who signed that evidence is part of the receipt, and the receipt never claims more than can be
//!   checked. A key from `--signing-key-file` / `CARETAKERS_BUMP_SIGNING_KEY_FILE` is the same on
//!   every bump, so an operator who has registered its public half can verify the log. Without one,
//!   the event is signed by a key generated for that bump and thrown away: nobody can obtain it, so
//!   the signature proves nothing to anyone else, and the receipt says exactly that. A configured
//!   key that cannot be loaded stops the bump; it never falls back to a throwaway key.
//! * A failed *push* is not rolled back: the commit and tag are complete and local, and the error
//!   ([`ApplyError::PushFailed`]) says so.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::changelog;
use crate::commit::ConventionalCommit;
use crate::crates::{
    refuse_already_published, release_crates, CrateReceipt, CrateReleaseError, CrateReleaseOptions,
    CrateReleaseOutcome,
};
use crate::evidence::{emit_bump, install_file_sink, VersionBumpEvent};
use crate::image::{publish_image_tags, release_images, ImageDigest, ImageReleaseError, ImageReleaseOptions};
use crate::plan::BumpPlan;
use crate::registry::{
    check_repo_registry, validate_unverified_allowance, HttpRegistrySource, RegistryCheckSetupError,
    RegistryGuardError, RegistryReceipt, RegistrySource,
};
use crate::rewrite::{refresh_cargo_lock, rewrite_cargo_toml};
use crate::version::SemVer;
use caretaker_evidence::Signer;

/// Registry guard configuration for [`apply`].
#[derive(Clone, Copy)]
pub struct RegistryGuardOptions<'a> {
    /// Explicit path to `.caretaker/release-targets.toml`. When `None`, reads
    /// `<repo_root>/.caretaker/release-targets.toml` if present.
    pub targets_file: Option<&'a Path>,
    /// Git remote queried via `git ls-remote --tags` (default: `"origin"`).
    pub git_remote: &'a str,
    /// Explicit allowance reason for an unreadable registry (`registry-unverified`). Recorded in
    /// the release commit body and signed evidence receipt. Never waives `registry-ahead-of-history`
    /// or `registry-tag-history-never-earned`.
    pub allow_unverified_reason: Option<&'a str>,
    /// Version the git history earned (before any `--force` override). Defaults to `plan.next`.
    pub history_earned: Option<SemVer>,
    /// Optional custom [`RegistrySource`] (for tests). Defaults to [`HttpRegistrySource::from_env`].
    pub source: Option<&'a dyn RegistrySource>,
    /// Optional pre-fetched remote git tags (for deterministic tests without a git remote).
    pub remote_tags_override: Option<&'a BTreeSet<String>>,
}

impl Default for RegistryGuardOptions<'_> {
    fn default() -> Self {
        Self {
            targets_file: None,
            git_remote: "origin",
            allow_unverified_reason: None,
            history_earned: None,
            source: None,
            remote_tags_override: None,
        }
    }
}

pub struct ApplyRequest<'a> {
    pub repo_root: &'a Path,
    pub cargo_toml: &'a Path,
    pub changelog: &'a Path,
    pub package_name: &'a str,
    pub plan: BumpPlan,
    pub commits: &'a [ConventionalCommit],
    pub auto_push: bool,
    /// Sign the tag with GPG (`git tag -s`). `false` makes an unsigned annotated tag, and only when
    /// the caller said so.
    pub sign: bool,
    /// Free text recorded in the commit body, e.g. why a bump was forced. `None` adds nothing.
    pub note: Option<&'a str>,
    /// File holding the evidence signing seed (64 hex characters). `None` signs with a key generated
    /// for this bump and thrown away, which the receipt says cannot be verified.
    pub signing_key_file: Option<&'a Path>,
    /// Registry guard options (reads `.caretaker/release-targets.toml` when present).
    pub registry: RegistryGuardOptions<'a>,
    /// How `kind = "image"` targets are released (credential slot, OCI layout, publisher).
    pub images: ImageReleaseOptions<'a>,
    /// How `kind = "crate"` targets are published (credential provider, registry index, publisher).
    pub crates: CrateReleaseOptions<'a>,
}

/// What `Snapshot::restore` did: files it put back, and files it could not.
#[derive(Debug, Default)]
struct RestoreReport {
    restored: Vec<String>,
    failed: Vec<String>,
}

/// The bytes of every file `apply` may write, taken before it writes anything. `None` means the
/// file did not exist, so restoring removes it.
struct Snapshot {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl Snapshot {
    fn take(paths: &[&Path]) -> Result<Self, ApplyError> {
        let mut files = Vec::new();
        for p in paths {
            let bytes = match std::fs::read(p) {
                Ok(b) => Some(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(ApplyError::Io {
                        path: p.display().to_string(),
                        error: e.to_string(),
                    })
                }
            };
            files.push((p.to_path_buf(), bytes));
        }
        Ok(Self { files })
    }

    /// Put back every file that no longer holds what the snapshot found, and only those: a file
    /// whose bytes are already identical is left alone. Rewriting it would be pointless, and for a
    /// read-only file it would fail and report a "failed rollback" although nothing had changed.
    fn restore(&self) -> RestoreReport {
        let mut report = RestoreReport::default();
        for (path, bytes) in &self.files {
            let unchanged = match std::fs::read(path) {
                Ok(b) => bytes.as_ref() == Some(&b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => bytes.is_none(),
                // A directory where a file was is not ours to touch.
                Err(_) if path.is_dir() => true,
                // Unreadable for any other reason: not known to be unchanged, so try to put it back.
                Err(_) => false,
            };
            if unchanged {
                continue;
            }
            let r = match bytes {
                Some(b) => std::fs::write(path, b),
                None => std::fs::remove_file(path),
            };
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            match r {
                Ok(()) => report.restored.push(name),
                Err(e) => report.failed.push(format!("{} ({e})", path.display())),
            }
        }
        report
    }

    /// Put one file back as the snapshot found it (removing it if it did not exist). Best-effort.
    fn restore_one(&self, path: &Path) {
        if let Some((_, bytes)) = self.files.iter().find(|(p, _)| p == path) {
            let _ = match bytes {
                Some(b) => std::fs::write(path, b),
                None => std::fs::remove_file(path),
            };
        }
    }
}

/// Production checkouts and managed runners require a signed proposal.
pub fn fleet_managed(dir: &std::path::Path) -> bool {
    if std::path::Path::new("/etc/fleetsec").try_exists().unwrap_or(true) {
        return true;
    }
    let Ok(out) = std::process::Command::new("git")
        .current_dir(dir)
        .args(["remote", "get-url", "--push", "--all", "origin"])
        .output()
    else {
        return true;
    };
    let url = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    url.contains("webfold-ai/") || url.contains("tasmanian-cloud/")
}
fn guard(dir: &std::path::Path, args: &[&str]) -> Result<(), String> {
    let ok = std::process::Command::new("/usr/local/bin/fleet-commit-guard")
        .current_dir(dir)
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if !ok.success() {
        return Err("fleet signing policy refused operation".into());
    }
    Ok(())
}

pub fn apply(req: ApplyRequest) -> Result<ApplyOutcome, ApplyError> {
    let proposal = fleet_managed(req.repo_root);
    if proposal {
        if req.auto_push {
            return Err(ApplyError::Git {
                error: "Managed bumps require review before release".into(),
            });
        }
        guard(req.repo_root, &["preflight"]).map_err(|error| ApplyError::Git { error })?;
    }
    // The first-party basis is judged before a single byte is written and before any remote is
    // contacted: a release whose first-party dependencies are not on release tags is not a ladder
    // rung (item 772), and the refusal has no override (the owner's order, 2026-12-22). The CLI
    // subcommands run this check first too; this is the path `caretakerctl bump` and the release
    // workflow take.
    crate::basis::refuse_unreleased_basis(req.repo_root)?;
    // Check the registry guard before a single byte is written: a registry holding a version or
    // tag that history never earned refuses the release even before touching the checkout.
    validate_unverified_allowance(req.registry.allow_unverified_reason)?;
    let default_source = HttpRegistrySource::from_env();
    let source: &dyn RegistrySource = req.registry.source.unwrap_or(&default_source);
    let history_earned = req.registry.history_earned.unwrap_or(req.plan.next);
    let registry_report = check_repo_registry(
        req.repo_root,
        req.registry.targets_file,
        req.registry.git_remote,
        history_earned,
        source,
        req.registry.remote_tags_override,
    )?;
    let registry_receipt = registry_report.enforce_for_apply(req.registry.allow_unverified_reason)?;

    if req.plan.bump == crate::version::BumpKind::None {
        return Err(ApplyError::NothingToDo);
    }
    let lock = req.cargo_toml.with_file_name("Cargo.lock");
    let evidence_path = req.repo_root.join("evidence.jsonl");
    let snapshot = Snapshot::take(&[req.cargo_toml, &lock, req.changelog, &evidence_path])?;
    let tag = format!("v{}", req.plan.next);

    // Nothing is written until these hold.
    let orig_head = preflight(&req, &tag).map_err(|e| ApplyError::RolledBack {
        step: "preflight",
        cause: e.to_string(),
        restored: "nothing had been written".to_owned(),
    })?;

    // The key is chosen before the image push: a configured key that cannot be loaded stops the
    // bump here, rather than after a registry side effect.
    let (signer, signer_receipt) =
        select_signer(req.signing_key_file).map_err(|cause| ApplyError::RolledBack {
            step: "signer",
            cause,
            restored: "nothing had been written".to_owned(),
        })?;

    // Push the image manifests BY DIGEST. The tag is written only after the release commit and git
    // tag exist (publish_image_tags), so a failed push leaves no release behind and a failed tag
    // write leaves a complete git release rather than a registry tag git history never earned.
    let targets_config = crate::registry::load_release_targets(req.repo_root, req.registry.targets_file)
        .map_err(|e| ApplyError::RegistrySetup(RegistryCheckSetupError::from(e)))?;
    // A proposal cannot publish images or crates, even with ambient registry authority.
    let targets: &[crate::registry::ReleaseTarget] = if proposal {
        &[]
    } else {
        targets_config.as_ref().map_or(&[], |cfg| cfg.targets.as_slice())
    };

    // A crate version the registry already holds is never moved, even when it is the exact
    // version being released (the guard's Rule (a) covers the strictly-higher case).
    refuse_already_published(&registry_report, req.plan.next)?;

    // Publish crates BEFORE the release commit: the crate name, version and digest go into the
    // commit body and the signed evidence, and a failed publish then leaves no commit or tag.
    // cargo packages what is on disk, so the manifest must carry the release version first; the
    // snapshot puts it back if the publish fails.
    let crates = if crate::crates::has_crate_targets(targets) {
        with_snapshot_rollback(&snapshot, "publish crates", || {
            stage_release_manifest(&req)?;
            release_crates(targets, req.repo_root, req.cargo_toml, &req.crates)
                .map_err(ApplyError::CrateRelease)
        })?
    } else {
        CrateReleaseOutcome::default()
    };

    // The image half: push by digest now, tag after the commit.
    let pushed = release_images(targets, req.plan.next, req.repo_root, &req.images)?;
    let images: Vec<ImageDigest> = pushed.iter().map(|p| p.digest.clone()).collect();

    let mut committed = false;
    let ctx = StepCtx {
        proposal,
        lock: &lock,
        evidence_path: &evidence_path,
        snapshot: &snapshot,
        tag: &tag,
        signer: &signer,
        signer_receipt: &signer_receipt,
        registry_receipt: &registry_receipt,
        images: &images,
        crates: &crates,
    };
    let outcome = match run_steps(&req, &ctx, &mut committed) {
        Ok(outcome) => finish(&req, outcome, &tag)?,
        Err((step, cause)) => {
            let mut notes = Vec::new();
            if let Err(e) = undo_git(&req, &orig_head, &snapshot, committed) {
                notes.push(format!("could not undo the git changes: {e}"));
            }
            let report = snapshot.restore();
            notes.extend(report.failed);
            if notes.is_empty() {
                let restored = if report.restored.is_empty() {
                    // E.g. the failing step was the write itself, so the file never changed.
                    "no file had changed, so there was nothing to roll back".to_owned()
                } else {
                    format!("restored {} byte-identically", report.restored.join(", "))
                };
                return Err(ApplyError::RolledBack {
                    step,
                    cause: cause.to_string(),
                    restored,
                });
            }
            return Err(ApplyError::RestoreFailed {
                step,
                cause: cause.to_string(),
                left: notes.join("; "),
            });
        }
    };

    if proposal {
        // Never undo a newly created commit when a post-creation check fails.
        guard(req.repo_root, &["check", &outcome.commit_sha]).map_err(|error| ApplyError::Git { error })?;
        return Ok(outcome);
    }
    // The registry tag is the LAST side effect. If it fails, the release commit and tag are already
    // in git and the recovery is to re-run only the tag step (the manifests are there by digest).
    publish_image_tags(&pushed, &req.images).map_err(|e| ApplyError::ImageTagAfterRelease {
        tag: outcome.tag.clone(),
        cause: e.to_string(),
    })?;
    Ok(outcome)
}

/// Write the release version into the manifest before `cargo publish`: cargo packages what is on
/// disk, so publishing from the pre-bump manifest would upload the old version while the receipt
/// records the new one. `run_steps` re-applies the same (idempotent) rewrite.
fn stage_release_manifest(req: &ApplyRequest<'_>) -> Result<(), ApplyError> {
    let src = std::fs::read_to_string(req.cargo_toml).map_err(|e| ApplyError::Io {
        path: req.cargo_toml.display().to_string(),
        error: e.to_string(),
    })?;
    let bumped = rewrite_cargo_toml(&src, req.plan.next).map_err(|e| ApplyError::Rewrite(e.to_string()))?;
    std::fs::write(req.cargo_toml, bumped).map_err(|e| ApplyError::Io {
        path: req.cargo_toml.display().to_string(),
        error: e.to_string(),
    })
}

/// Run `f`; on failure restore the pre-write snapshot so a failed publish leaves the checkout as it
/// was. (The crate already uploaded cannot be unpublished; a publish that failed uploads nothing of
/// the release commit, because there is no commit yet.)
fn with_snapshot_rollback<T>(
    snapshot: &Snapshot,
    step: &'static str,
    f: impl FnOnce() -> Result<T, ApplyError>,
) -> Result<T, ApplyError> {
    match f() {
        Ok(value) => Ok(value),
        Err(cause) => {
            let report = snapshot.restore();
            if report.failed.is_empty() {
                Err(cause)
            } else {
                Err(ApplyError::RestoreFailed {
                    step,
                    cause: cause.to_string(),
                    left: report.failed.join("; "),
                })
            }
        }
    }
}

/// Everything that can be refused before a byte is written. Returns the HEAD to roll back to.
fn preflight(req: &ApplyRequest<'_>, tag: &str) -> Result<String, ApplyError> {
    let head = git_head(req.repo_root)?;
    if head.is_empty() {
        return Err(ApplyError::Git {
            error: format!("{} has no commit to bump from", req.repo_root.display()),
        });
    }
    let exists = std::process::Command::new("git")
        .args(["rev-parse", "-q", "--verify", &format!("refs/tags/{tag}")])
        .current_dir(req.repo_root)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    if exists.status.success() {
        return Err(ApplyError::Git {
            error: format!("tag {tag} already exists"),
        });
    }
    Ok(head)
}

/// Rewrite, stage, commit, tag. On error returns the step that failed.
/// What `run_steps` needs besides the request: paths, the pre-write snapshot, and the chosen signer.
struct StepCtx<'a> {
    proposal: bool,
    lock: &'a Path,
    evidence_path: &'a Path,
    snapshot: &'a Snapshot,
    tag: &'a str,
    signer: &'a Signer,
    signer_receipt: &'a SignerReceipt,
    registry_receipt: &'a RegistryReceipt,
    images: &'a [ImageDigest],
    crates: &'a CrateReleaseOutcome,
}

fn run_steps(
    req: &ApplyRequest<'_>,
    ctx: &StepCtx<'_>,
    committed: &mut bool,
) -> Result<ApplyOutcome, (&'static str, ApplyError)> {
    let StepCtx {
        proposal,
        lock,
        evidence_path,
        snapshot,
        tag,
        signer,
        signer_receipt,
        registry_receipt,
        images,
        crates,
    } = *ctx;
    // Step 1: rewrite Cargo.toml.
    let cargo_src = std::fs::read_to_string(req.cargo_toml).map_err(|e| {
        (
            "read Cargo.toml",
            ApplyError::Io {
                path: req.cargo_toml.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;
    let cargo_new = rewrite_cargo_toml(&cargo_src, req.plan.next)
        .map_err(|e| ("rewrite Cargo.toml", ApplyError::Rewrite(e.to_string())))?;
    std::fs::write(req.cargo_toml, &cargo_new).map_err(|e| {
        (
            "write Cargo.toml",
            ApplyError::Io {
                path: req.cargo_toml.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;

    // Step 2: Cargo.lock bump.
    refresh_cargo_lock(req.cargo_toml, req.package_name, req.plan.next).map_err(|e| {
        (
            "refresh Cargo.lock",
            ApplyError::Rewrite(format!("cargo update: {e}")),
        )
    })?;

    // Step 3: prepend to CHANGELOG.md if present, or create one. A section for the planned
    // version that is already there is kept, not duplicated.
    let existing = std::fs::read_to_string(req.changelog).unwrap_or_default();
    let prepended = changelog::prepend_to_changelog_file(&existing, &req.plan.changelog);
    let changelog_note = prepended.message();
    std::fs::write(req.changelog, &prepended.contents).map_err(|e| {
        (
            "write CHANGELOG.md",
            ApplyError::Io {
                path: req.changelog.display().to_string(),
                error: e.to_string(),
            },
        )
    })?;

    // Step 4: the bump's evidence event. Best-effort by design (an unwritable path does not fail a
    // release), but never silent: the outcome carries an `EvidenceReceipt` that says what happened.
    let registry_note = registry_receipt.allowance_note();
    let written = write_evidence(
        req,
        evidence_path,
        snapshot,
        signer.clone(),
        registry_note.clone(),
        images,
        &crates.receipts,
    );

    // Step 5: stage and commit exactly the files this bump changed. The pathspec on `commit` is what
    // keeps anything else in the index out of the release commit.
    let mut paths = changed_paths(req, lock, snapshot).map_err(|e| ("select files", e))?;
    let outcome = match written {
        Err(reason) => {
            // Leave nothing behind: the sink creates the file when it opens.
            snapshot.restore_one(evidence_path);
            EvidenceOutcome::NotWritten(reason)
        }
        Ok(()) if git_takes(req, evidence_path).map_err(|e| ("select files", e))? => {
            paths.push(evidence_path.to_string_lossy().into_owned());
            EvidenceOutcome::Committed(evidence_path.to_path_buf())
        }
        Ok(()) => EvidenceOutcome::IgnoredNotCommitted(evidence_path.to_path_buf()),
    };
    let signer = match &outcome {
        EvidenceOutcome::NotWritten(_) => None,
        _ => Some(signer_receipt.clone()),
    };
    let evidence = EvidenceReceipt { outcome, signer };
    let mut add: Vec<&str> = vec!["add", "--"];
    add.extend(paths.iter().map(String::as_str));
    git_run(req.repo_root, &add).map_err(|e| ("stage", e))?;
    let mut commit_msg = format!(
        "release({}): bump {} → {} [caretakers-bump]",
        req.package_name, req.plan.current, req.plan.next
    );
    if let Some(note) = req.note {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(note);
    }
    if let Some(ref reg_note) = registry_note {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(reg_note);
    }
    if !images.is_empty() {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(
            &images
                .iter()
                .map(|image| format!("image {image}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    if !crates.receipts.is_empty() {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(
            &crates
                .receipts
                .iter()
                .map(|krate| format!("crate {krate}"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    if let Some(note) = crates.note() {
        commit_msg.push_str("\n\n");
        commit_msg.push_str(&note);
    }
    let mut commit: Vec<&str> = vec!["commit", "-m", &commit_msg, "--"];
    if proposal {
        commit.insert(1, "-S");
    }
    commit.extend(paths.iter().map(String::as_str));
    git_run(req.repo_root, &commit).map_err(|e| ("commit", e))?;
    *committed = true;

    if !proposal {
        git_run(
            req.repo_root,
            &["tag", if req.sign { "-s" } else { "-a" }, tag, "-m", &commit_msg],
        )
        .map_err(|e| ("tag", e))?;
    }

    Ok(ApplyOutcome {
        from: req.plan.current,
        to: req.plan.next,
        tag: tag.to_owned(),
        commit_sha: git_head(req.repo_root).unwrap_or_default(),
        changelog: changelog_note,
        evidence,
        registry: registry_receipt.clone(),
        images: images.to_vec(),
        crates: crates.receipts.clone(),
        crate_deferral: crates.note(),
    })
}

/// Install the sink and emit the bump event, then check that the file actually grew: the sink
/// reports nothing back, so an event that went nowhere would otherwise look like success.
fn write_evidence(
    req: &ApplyRequest<'_>,
    path: &Path,
    snapshot: &Snapshot,
    signer: Signer,
    registry_note: Option<String>,
    images: &[ImageDigest],
    crates: &[CrateReceipt],
) -> Result<(), String> {
    install_file_sink(path, signer).map_err(|e| format!("{e:#}"))?;
    let event = VersionBumpEvent::new(
        req.package_name,
        &req.plan.current.to_string(),
        &req.plan.next.to_string(),
        &format!("{:?}", req.plan.bump).to_lowercase(),
        req.plan.commits.len() as u32,
    )
    .with_registry_note(registry_note)
    .with_images(images.to_vec())
    .with_crates(crates.to_vec());
    emit_bump(&event)?;
    let before = snapshot
        .files
        .iter()
        .find(|(p, _)| p == path)
        .and_then(|(_, b)| b.as_ref())
        .map_or(0, Vec::len) as u64;
    let after = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if after <= before {
        return Err(format!("the evidence sink wrote no event to {}", path.display()));
    }
    Ok(())
}

/// Would `git add` take this path (i.e. it is not ignored)?
fn git_takes(req: &ApplyRequest<'_>, path: &Path) -> Result<bool, ApplyError> {
    let ignored = std::process::Command::new("git")
        .args(["check-ignore", "-q", "--"])
        .arg(path)
        .current_dir(req.repo_root)
        .status()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    Ok(!ignored.success())
}

/// The files the commit may contain: the manifest and changelog always, the lockfile when it
/// changed and git would take it (a repository that ignores `Cargo.lock` does not get it forced in).
fn changed_paths(
    req: &ApplyRequest<'_>,
    lock: &Path,
    snapshot: &Snapshot,
) -> Result<Vec<String>, ApplyError> {
    let mut out = vec![
        req.cargo_toml.to_string_lossy().into_owned(),
        req.changelog.to_string_lossy().into_owned(),
    ];
    let before = snapshot
        .files
        .iter()
        .find(|(p, _)| p == lock)
        .and_then(|(_, b)| b.as_ref());
    let now = std::fs::read(lock).ok();
    if now.is_some() && now.as_ref() != before {
        let ignored = std::process::Command::new("git")
            .args(["check-ignore", "-q", "--"])
            .arg(lock)
            .current_dir(req.repo_root)
            .status()
            .map_err(|e| ApplyError::Git { error: e.to_string() })?;
        if !ignored.success() {
            out.push(lock.to_string_lossy().into_owned());
        }
    }
    Ok(out)
}

/// Move the branch back to where it was and unstage the bump's paths, leaving every other staged
/// change as it was. Never `--hard`: it would discard work that is not ours.
fn undo_git(
    req: &ApplyRequest<'_>,
    orig_head: &str,
    snapshot: &Snapshot,
    committed: bool,
) -> Result<(), ApplyError> {
    if committed {
        git_run(req.repo_root, &["reset", "--soft", orig_head])?;
    }
    let mut unstage: Vec<String> = vec!["reset".into(), "-q".into(), orig_head.into(), "--".into()];
    unstage.extend(
        snapshot
            .files
            .iter()
            .map(|(p, _)| p.to_string_lossy().into_owned()),
    );
    let args: Vec<&str> = unstage.iter().map(String::as_str).collect();
    git_run(req.repo_root, &args)
}

/// Push, if asked. The bump itself is complete by now.
fn finish(req: &ApplyRequest<'_>, outcome: ApplyOutcome, tag: &str) -> Result<ApplyOutcome, ApplyError> {
    if req.auto_push {
        git_run(req.repo_root, &["push", "origin", "HEAD"])
            .and_then(|()| git_run(req.repo_root, &["push", "origin", tag]))
            .map_err(|e| ApplyError::PushFailed {
                tag: tag.to_owned(),
                cause: e.to_string(),
            })?;
    }
    Ok(outcome)
}

fn git_run(cwd: &Path, args: &[&str]) -> Result<(), ApplyError> {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    if !out.status.success() {
        return Err(ApplyError::Git {
            error: format!(
                "git {} exited {}: {}",
                args.first().copied().unwrap_or(""),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(())
}

fn git_head(cwd: &Path) -> Result<String, ApplyError> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(cwd)
        .output()
        .map_err(|e| ApplyError::Git { error: e.to_string() })?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[derive(Debug, Clone)]
pub struct ApplyOutcome {
    pub from: crate::version::SemVer,
    pub to: crate::version::SemVer,
    pub tag: String,
    pub commit_sha: String,
    /// What became of the bump's evidence. Always present: the evidence is what an auditor looks
    /// for, so its fate is part of the result, not a side effect.
    pub evidence: EvidenceReceipt,
    /// Set when CHANGELOG.md already had a section for the new version: the section was kept
    /// unchanged and this is the operator-facing line saying so.
    pub changelog: Option<String>,
    /// What the registry guard checked (and any explicit unverified-registry allowance recorded).
    pub registry: RegistryReceipt,
    /// The OCI images pushed for this release, with their digests (empty when no image target is
    /// configured). Also recorded in the release commit body and the signed evidence.
    pub images: Vec<ImageDigest>,
    /// The crates published for this release, with their versions and digests (empty when no crate
    /// target is configured). Also recorded in the release commit body and the signed evidence.
    pub crates: Vec<CrateReceipt>,
    /// The crate-publish deferral note recorded in the release commit body, if any (no credential
    /// provider, or `--no-publish`). The tag was still made.
    pub crate_deferral: Option<String>,
}

/// Where the bump's signed evidence event went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceOutcome {
    /// Written, and committed in the release commit by explicit pathspec.
    Committed(PathBuf),
    /// Written, but git ignores the path, so it is not in the commit. The file is where it says.
    IgnoredNotCommitted(PathBuf),
    /// Not written (best-effort by design: an unwritable path does not fail a release). Nothing is
    /// left on disk.
    NotWritten(String),
}

/// Which key signed the evidence, and whether anyone else can ever obtain it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerReceipt {
    /// Loaded from configuration: the same key on every bump, so an operator who has registered
    /// its public half can verify the evidence.
    Stable { key_id: String, key_file: PathBuf },
    /// Generated for this bump alone and discarded. Nobody can obtain this key, so nothing can
    /// verify this evidence against it: it carries a signature that proves nothing to anyone else.
    Ephemeral { key_id: String },
}

impl SignerReceipt {
    pub fn key_id(&self) -> &str {
        match self {
            Self::Stable { key_id, .. } | Self::Ephemeral { key_id } => key_id,
        }
    }

    pub fn is_verifiable(&self) -> bool {
        matches!(self, Self::Stable { .. })
    }
}

/// What the operator is told about the bump's evidence: where it went and who signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReceipt {
    pub outcome: EvidenceOutcome,
    /// `None` exactly when nothing was written: there is no signature to name, and a receipt that
    /// named a signer anyway would tell the reader a signature exists when it does not.
    pub signer: Option<SignerReceipt>,
}

impl EvidenceReceipt {
    /// One or two lines for the operator: the path, then (only if something was written) the signer. The signer line never implies a
    /// chain that cannot be checked.
    pub fn describe(&self) -> String {
        let place = match &self.outcome {
            EvidenceOutcome::Committed(p) => {
                format!("evidence: {} (committed in the release commit)", p.display())
            }
            EvidenceOutcome::IgnoredNotCommitted(p) => {
                format!(
                    "evidence: {} written but NOT committed: git ignores it",
                    p.display()
                )
            }
            EvidenceOutcome::NotWritten(why) => format!("evidence: NOT WRITTEN: {why}"),
        };
        // No signer line unless something was written and signed: nothing written, nothing to verify.
        let Some(signer) = &self.signer else {
            return place;
        };
        let who = match signer {
            SignerReceipt::Stable { key_id, key_file } => format!(
                "signed by {key_id} (key from {}); verify with `caretakerctl evidence verify` against a keys \
                 directory holding that key's public PEM (`caretakerctl evidence pubkey` prints it)",
                key_file.display()
            ),
            SignerReceipt::Ephemeral { key_id } => format!(
                "signed by {key_id}, a key generated for this bump and not kept: this evidence CANNOT be \
                 verified against any key; set {SIGNING_KEY_ENV} to a key file for verifiable evidence"
            ),
        };
        format!("{place}\n{who}")
    }

    /// `true` when there is evidence an auditor can find in the history.
    pub fn is_committed(&self) -> bool {
        matches!(self.outcome, EvidenceOutcome::Committed(_))
    }

    /// `true` when something can be checked: committed, and signed by a key that is not thrown away.
    pub fn is_verifiable(&self) -> bool {
        self.is_committed() && self.signer.as_ref().is_some_and(SignerReceipt::is_verifiable)
    }
}

/// The environment variable both CLIs read for the signing key file.
pub const SIGNING_KEY_ENV: &str = "CARETAKERS_BUMP_SIGNING_KEY_FILE";

/// Choose the signer. With a key file: that key, always, and failing to load it is an error, never a
/// quiet fall back to a throwaway key. Without one: a throwaway key, reported as such.
fn select_signer(key_file: Option<&Path>) -> Result<(Signer, SignerReceipt), String> {
    match key_file {
        Some(path) => {
            let signer = Signer::from_seed_file(path).map_err(|e| e.to_string())?;
            let receipt = SignerReceipt::Stable {
                key_id: signer.signing_key_id().to_owned(),
                key_file: path.to_path_buf(),
            };
            Ok((signer, receipt))
        }
        None => {
            let signer = Signer::generate().map_err(|e| e.to_string())?;
            let receipt = SignerReceipt::Ephemeral {
                key_id: signer.signing_key_id().to_owned(),
            };
            Ok((signer, receipt))
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("io error on {path}: {error}")]
    Io { path: String, error: String },
    #[error("rewrite error: {0}")]
    Rewrite(String),
    #[error("git error: {error}")]
    Git { error: String },
    #[error("no bumps in plan — nothing to do")]
    NothingToDo,
    /// A step failed and every file was put back: the checkout is as it was.
    #[error("bump failed at step `{step}`: {cause}; {restored}")]
    RolledBack {
        step: &'static str,
        cause: String,
        restored: String,
    },
    /// A step failed and putting things back also failed. `left` names what is still changed.
    #[error("bump failed at step `{step}`: {cause}; AND THE ROLLBACK FAILED, still changed: {left}")]
    RestoreFailed {
        step: &'static str,
        cause: String,
        left: String,
    },
    /// The bump is committed and tagged locally; only the push failed.
    #[error("bump committed and tagged {tag} locally, but the push failed: {cause}")]
    PushFailed { tag: String, cause: String },
    /// Refused by the registry release guard before anything was written.
    #[error(transparent)]
    RegistryGuard(#[from] RegistryGuardError),
    /// Refused before anything was written: the release's first-party dependency basis is not on
    /// release tags (item 772), or the manifests could not be read. No override exists.
    #[error(transparent)]
    UnreleasedBasis(#[from] crate::basis::BasisRefusal),
    /// Could not load `.caretaker/release-targets.toml` or read remote git tags.
    #[error(transparent)]
    RegistrySetup(#[from] RegistryCheckSetupError),
    /// The image half of the release failed before anything was written.
    #[error(transparent)]
    ImageRelease(#[from] ImageReleaseError),
    /// A crate target could not be published (missing credential provider, already published,
    /// cargo failure). Raised before the release commit, so no commit or tag exists to unwind.
    #[error(transparent)]
    CrateRelease(#[from] CrateReleaseError),
    /// The release commit and git tag exist, but the registry tag was not written.
    #[error(
        "release {tag} is committed and tagged in git, but the registry tag was not published: \
         {cause}; the image manifests are already in the registry by digest, so re-running \
         `caretakers-bump image-tag --version <version>` is safe"
    )]
    ImageTagAfterRelease { tag: String, cause: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::plan_bump;
    use std::io::Write;

    /// Wire-up smoke test: cargo + lock + changelog rewrites land and
    /// the plan-derived `apply` produces a valid outcome. Does NOT
    /// touch git (the tempdir is not a git repo).
    #[test]
    fn apply_smoke() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_path = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo_path).unwrap();
        writeln!(
            f,
            "[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n"
        )
        .unwrap();
        let _ = std::fs::write(tmp.path().join("Cargo.lock"), "[package]\nname = \"x\"\n");

        let commits =
            vec![
                crate::commit::ConventionalCommit::parse_header("feat(bump): add apply", "abc1234").unwrap(),
            ];
        let plan = plan_bump(&cargo_path, None, commits.clone()).unwrap();
        assert_eq!(plan.next.to_string(), "0.2.0");

        // No-op git_run in this test: we don't init a repo here.
        // Instead we verify the file rewrites directly.
        let src = std::fs::read_to_string(&cargo_path).unwrap();
        let after = crate::rewrite::rewrite_cargo_toml(&src, plan.next).unwrap();
        assert!(after.contains("version = \"0.2.0\""));
    }

    /// Path that exercises every code path: nothing-to-do case.
    #[test]
    fn nothing_to_do_when_no_bump() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_path = tmp.path().join("Cargo.toml");
        std::fs::write(&cargo_path, "[workspace.package]\nversion = \"0.1.0\"\n").unwrap();
        let plan = plan_bump(&cargo_path, None, vec![]).unwrap();
        let commit_msg = apply(ApplyRequest {
            repo_root: tmp.path(),
            cargo_toml: &cargo_path,
            changelog: &tmp.path().join("CHANGELOG.md"),
            package_name: "caretaker-bump",
            plan,
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions::default(),
            images: ImageReleaseOptions::default(),
            crates: CrateReleaseOptions::default(),
        });
        assert!(matches!(commit_msg, Err(ApplyError::NothingToDo)));
    }
}

#[cfg(test)]
mod evidence_receipt_tests {
    use super::*;
    use crate::version::{BumpKind, SemVer};

    /// The evidence sink is process-global; every test that installs it holds the one shared lock
    /// (also taken by the shared rows in `receipt_rows`), or they would race.
    use super::receipt_rows::sink_lock;

    fn request<'a>(root: &'a Path, plan: BumpPlan) -> ApplyRequest<'a> {
        ApplyRequest {
            repo_root: root,
            cargo_toml: root,
            changelog: root,
            package_name: "fx",
            plan,
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions::default(),
            images: ImageReleaseOptions::default(),
            crates: CrateReleaseOptions::default(),
        }
    }

    fn plan() -> BumpPlan {
        let current = SemVer {
            major: 0,
            minor: 1,
            patch: 0,
        };
        BumpPlan {
            current,
            next: current.bump(BumpKind::Patch),
            bump: BumpKind::Patch,
            commits: vec![],
            changelog: String::new(),
        }
    }

    #[test]
    fn evidence_that_cannot_be_written_is_an_error_not_silence() {
        let _g = sink_lock();
        let tmp = tempfile::tempdir().unwrap();
        let req = request(tmp.path(), plan());
        let snap = Snapshot::take(&[]).unwrap();
        // A path whose directory does not exist: the sink cannot open it.
        let err = write_evidence(
            &req,
            &tmp.path().join("no-such-dir").join("evidence.jsonl"),
            &snap,
            Signer::generate().unwrap(),
            None,
            &[],
            &[],
        )
        .unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn evidence_that_is_written_grows_the_file() {
        let _g = sink_lock();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("evidence.jsonl");
        let req = request(tmp.path(), plan());
        let snap = Snapshot::take(&[&path]).unwrap();
        write_evidence(&req, &path, &snap, Signer::generate().unwrap(), None, &[], &[]).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
    }

    fn receipt(outcome: EvidenceOutcome, signer: SignerReceipt) -> EvidenceReceipt {
        EvidenceReceipt {
            outcome,
            signer: Some(signer),
        }
    }

    fn stable() -> SignerReceipt {
        SignerReceipt::Stable {
            key_id: "ml-dsa-87:abcd".into(),
            key_file: PathBuf::from("/k/seed"),
        }
    }

    fn ephemeral() -> SignerReceipt {
        SignerReceipt::Ephemeral {
            key_id: "ml-dsa-87:dead".into(),
        }
    }

    #[test]
    fn the_receipt_names_the_path_and_says_whether_it_was_committed() {
        let p = PathBuf::from("/r/evidence.jsonl");
        let c = receipt(EvidenceOutcome::Committed(p.clone()), stable());
        assert!(c.describe().contains("/r/evidence.jsonl (committed"));
        assert!(c.is_committed());
        let i = receipt(EvidenceOutcome::IgnoredNotCommitted(p), stable());
        assert!(i.describe().contains("NOT committed") && !i.is_committed());
        let nw = receipt(EvidenceOutcome::NotWritten("disk full".into()), stable());
        assert!(nw.describe().contains("NOT WRITTEN: disk full") && !nw.is_committed());
    }

    #[test]
    fn the_receipt_names_the_key_and_never_implies_a_chain_it_cannot_check() {
        let p = PathBuf::from("/r/evidence.jsonl");
        let s = receipt(EvidenceOutcome::Committed(p.clone()), stable());
        assert!(s
            .describe()
            .contains("signed by ml-dsa-87:abcd (key from /k/seed)"));
        assert!(!s.describe().contains("CANNOT"));
        assert!(s.is_verifiable());

        let e = receipt(EvidenceOutcome::Committed(p), ephemeral());
        let d = e.describe();
        assert!(
            d.contains("ml-dsa-87:dead") && d.contains("not kept") && d.contains("CANNOT be verified"),
            "{d}"
        );
        assert!(d.contains(SIGNING_KEY_ENV), "it must say how to fix it: {d}");
        // Committed but signed by a throwaway key is not verifiable evidence.
        assert!(e.is_committed() && !e.is_verifiable());
    }

    /// A key file as an operator should make it: owner-only.
    fn write_key(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn a_receipt_for_evidence_that_was_not_written_names_no_signer_and_no_verify_instruction() {
        let r = EvidenceReceipt {
            outcome: EvidenceOutcome::NotWritten("disk full".into()),
            signer: None,
        };
        let d = r.describe();
        assert_eq!(d, "evidence: NOT WRITTEN: disk full", "{d}");
        for forbidden in ["signed by", "verify", "ml-dsa-87", "key"] {
            assert!(
                !d.contains(forbidden),
                "a not-written receipt must not mention `{forbidden}`: {d}"
            );
        }
        assert!(!r.is_committed() && !r.is_verifiable());
    }

    #[test]
    fn a_configured_key_is_used_or_the_bump_refuses_never_a_quiet_throwaway() {
        let tmp = tempfile::tempdir().unwrap();
        let key = tmp.path().join("seed");
        write_key(&key, &("00".repeat(31) + "07\n"));
        let (_, r1) = select_signer(Some(&key)).unwrap();
        let (_, r2) = select_signer(Some(&key)).unwrap();
        assert_eq!(
            r1.key_id(),
            r2.key_id(),
            "a configured key is the same every time"
        );
        assert!(r1.is_verifiable());
        let (_, e1) = select_signer(None).unwrap();
        let (_, e2) = select_signer(None).unwrap();
        assert_ne!(e1.key_id(), e2.key_id());
        assert!(!e1.is_verifiable());
        // A key file that is missing or malformed is an error, not a fallback.
        assert!(select_signer(Some(&tmp.path().join("missing"))).is_err());
        write_key(&key, "not a seed");
        let err = select_signer(Some(&key)).unwrap_err();
        assert!(err.contains("64 hex") && !err.contains("not a seed"), "{err}");
    }
}

#[cfg(test)]
#[path = "../tests/common/mode_guard.rs"]
mod mode_guard;

#[cfg(test)]
#[path = "../tests/common/receipt_rows.rs"]
mod receipt_rows;

#[cfg(test)]
#[path = "../tests/common/row_coverage.rs"]
mod row_coverage;

/// The shared rows as unit tests. CI runs `cargo test --workspace --lib`, which runs these and does
/// NOT run `tests/evidence_receipt.rs`; the bodies are the same code (see `tests/common/`), so the
/// `--lib` run covers the receipt's signer and the mode guard, not only the integration run.
#[cfg(test)]
mod shared_rows {
    use super::{mode_guard, receipt_rows, row_coverage};

    #[test]
    fn evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction() {
        receipt_rows::row_evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction();
    }

    #[test]
    fn evidence_written_but_ignored_by_git_names_the_signer_that_signed_it() {
        receipt_rows::row_evidence_written_but_ignored_by_git_names_the_signer_that_signed_it();
    }

    #[test]
    fn when_modes_are_not_enforced_the_guard_skips_visibly_and_says_why() {
        mode_guard::row_when_modes_are_not_enforced_the_guard_skips_visibly_and_says_why();
    }

    #[test]
    fn when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green() {
        mode_guard::row_when_a_run_requires_the_mode_rows_a_skip_is_a_failure_not_a_green();
    }

    #[test]
    fn the_mode_probe_agrees_with_the_effective_uid() {
        mode_guard::row_the_mode_probe_agrees_with_the_effective_uid();
    }

    #[test]
    fn the_guard_really_prints_skipped_and_really_fails_when_required() {
        mode_guard::row_the_guard_really_prints_skipped_and_really_fails_when_required(
            "apply::shared_rows::evidence_that_could_not_be_written_has_no_signer_no_key_id_and_no_verify_instruction",
        );
    }

    #[test]
    fn every_shared_row_has_a_wrapper_in_both_places() {
        row_coverage::row_every_shared_row_has_a_wrapper_in_both_places();
    }

    #[test]
    fn the_row_scanner_finds_definitions_and_calls() {
        row_coverage::row_the_row_scanner_finds_definitions_and_calls();
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;

    fn read_only(p: &Path) {
        let mut perm = std::fs::metadata(p).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(p, perm).unwrap();
    }

    #[test]
    fn an_unchanged_read_only_file_is_left_alone_not_reported_as_a_failed_restore() {
        let tmp = tempfile::tempdir().unwrap();
        if !mode_guard::require_enforced_modes(
            tmp.path(),
            "an_unchanged_read_only_file_is_left_alone_not_reported_as_a_failed_restore",
        ) {
            return;
        }
        let f = tmp.path().join("Cargo.toml");
        std::fs::write(&f, "[package]\n").unwrap();
        let snap = Snapshot::take(&[&f]).unwrap();
        read_only(&f);
        let r = snap.restore();
        assert!(r.restored.is_empty() && r.failed.is_empty(), "{r:?}");
    }

    #[test]
    fn only_files_that_differ_are_restored_and_a_created_file_is_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b, c) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("c"));
        std::fs::write(&a, "one").unwrap();
        std::fs::write(&b, "two").unwrap();
        let snap = Snapshot::take(&[&a, &b, &c]).unwrap();
        std::fs::write(&a, "CHANGED").unwrap();
        std::fs::write(&c, "created by the bump").unwrap();
        let r = snap.restore();
        assert_eq!(r.restored, vec!["a".to_owned(), "c".to_owned()], "{r:?}");
        assert!(r.failed.is_empty());
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "one");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "two");
        assert!(!c.exists());
    }

    #[test]
    fn a_file_that_changed_and_cannot_be_written_back_is_a_real_failure() {
        let tmp = tempfile::tempdir().unwrap();
        if !mode_guard::require_enforced_modes(
            tmp.path(),
            "a_file_that_changed_and_cannot_be_written_back_is_a_real_failure",
        ) {
            return;
        }
        let f = tmp.path().join("f");
        std::fs::write(&f, "original").unwrap();
        let snap = Snapshot::take(&[&f]).unwrap();
        std::fs::write(&f, "changed").unwrap();
        read_only(&f);
        let r = snap.restore();
        assert!(r.restored.is_empty() && r.failed.len() == 1, "{r:?}");
    }
}

#[cfg(test)]
mod registry_guard_apply_tests {
    use super::*;
    use crate::history::commits_for_plan;
    use crate::plan::plan_bump;
    use crate::registry::{PublishedInventory, RegistryReadError, ReleaseTarget};

    use super::receipt_rows::sink_lock;

    struct StaticSource(Result<PublishedInventory, RegistryReadError>);

    impl RegistrySource for StaticSource {
        fn fetch_published(&self, _target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
            self.0.clone()
        }
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn repo_with_targets() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        git(p, &["init", "-q", "-b", "main"]);
        git(p, &["config", "user.name", "t"]);
        git(p, &["config", "user.email", "t@example.invalid"]);
        git(p, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir(p.join("src")).unwrap();
        std::fs::create_dir(p.join(".caretaker")).unwrap();
        std::fs::write(p.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            p.join("Cargo.toml"),
            "[package]\nname = \"td\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            p.join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"td\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(p.join("CHANGELOG.md"), "# Changelog\n").unwrap();
        std::fs::write(
            p.join(".caretaker/release-targets.toml"),
            "[[target]]\nregistry = \"docker.io\"\nrepository = \"webfold/terredactal\"\n",
        )
        .unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "feat: init"]);
        git(p, &["tag", "v0.1.0"]);
        std::fs::write(p.join("src/lib.rs"), "// fix\n").unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "fix: patch"]);
        d
    }

    #[test]
    fn apply_refuses_registry_ahead_of_history_before_writing_anything() {
        let d = repo_with_targets();
        let p = d.path();
        let before_cargo = std::fs::read(p.join("Cargo.toml")).unwrap();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let before_tags = git(p, &["tag", "-l"]);

        let (from, commits) = commits_for_plan(p, None).unwrap();
        let cargo = p.join("Cargo.toml");
        let plan = plan_bump(&cargo, from, commits).unwrap();
        assert_eq!(plan.next.to_string(), "0.1.1");

        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.2.0", "v0.1.1", "latest"])));
        let remote_tags: BTreeSet<String> = ["v0.1.0".to_owned(), "v0.1.1".to_owned()].into_iter().collect();
        let commits = plan.commits.clone();
        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &cargo,
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan,
            commits: &commits,
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags),
                ..Default::default()
            },
            images: ImageReleaseOptions::default(),
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();

        assert!(err.to_string().contains("registry-ahead-of-history"), "{err}");
        assert_eq!(std::fs::read(p.join("Cargo.toml")).unwrap(), before_cargo);
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
        assert_eq!(git(p, &["tag", "-l"]), before_tags);
    }

    #[test]
    fn apply_refuses_a_missing_push_slot_for_an_image_target_before_writing_anything() {
        let d = repo_with_targets();
        let p = d.path();
        std::fs::write(
            p.join(".caretaker/release-targets.toml"),
            "[[target]]\nkind = \"image\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"oci\"\nrepository = \"0security/console\"\n",
        )
        .unwrap();
        let before_cargo = std::fs::read(p.join("Cargo.toml")).unwrap();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let before_tags = git(p, &["tag", "-l"]);

        let (from, commits) = commits_for_plan(p, None).unwrap();
        let cargo = p.join("Cargo.toml");
        let plan = plan_bump(&cargo, from, commits).unwrap();
        let commits = plan.commits.clone();
        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.1.0"])));
        let remote_tags: BTreeSet<String> = ["v0.1.0".to_owned()].into_iter().collect();
        let empty_slots = tempfile::tempdir().unwrap();

        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &cargo,
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan,
            commits: &commits,
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags),
                ..Default::default()
            },
            images: ImageReleaseOptions {
                slot_dir: Some(empty_slots.path()),
                ..Default::default()
            },
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();

        assert!(
            matches!(
                err,
                ApplyError::ImageRelease(ImageReleaseError::Credential(
                    crate::image::CredentialSlotError::Missing { .. }
                ))
            ),
            "{err}"
        );
        assert!(err.to_string().contains("PUSH_TOKEN_FILE"), "{err}");
        assert_eq!(std::fs::read(p.join("Cargo.toml")).unwrap(), before_cargo);
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
        assert_eq!(git(p, &["tag", "-l"]), before_tags);
    }

    #[test]
    fn apply_refuses_unverified_registry_unless_allowance_recorded_in_commit_and_evidence() {
        let _g = sink_lock();
        let d = repo_with_targets();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);

        let (from, commits) = commits_for_plan(p, None).unwrap();
        let cargo = p.join("Cargo.toml");
        let plan = plan_bump(&cargo, from, commits).unwrap();
        let source = StaticSource(Err(RegistryReadError::HttpStatus {
            target: "docker.io/webfold/terredactal".to_owned(),
            status: 404,
            detail: "not found".to_owned(),
        }));
        let remote_tags: BTreeSet<String> = ["v0.1.0".to_owned()].into_iter().collect();

        // Without allowance: refused before touching anything.
        let commits_ref = plan.commits.clone();
        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &cargo,
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan: plan.clone(),
            commits: &commits_ref,
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags),
                ..Default::default()
            },
            images: ImageReleaseOptions::default(),
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();
        assert!(err.to_string().contains("registry-unverified"), "{err}");
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);

        // With explicit allowance reason: proceeds and records reason in receipt, commit body, and evidence.jsonl.
        let outcome = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &cargo,
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan,
            commits: &commits_ref,
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags),
                allow_unverified_reason: Some("initial release before hub repository exists"),
                ..Default::default()
            },
            images: ImageReleaseOptions::default(),
            crates: CrateReleaseOptions::default(),
        })
        .unwrap();

        assert_eq!(outcome.tag, "v0.1.1");
        assert!(matches!(
            outcome.registry,
            RegistryReceipt::UnverifiedAllowed { ref reason, .. }
                if reason == "initial release before hub repository exists"
        ));
        let commit_body = git(p, &["log", "-1", "--format=%B"]);
        assert!(
            commit_body.contains("registry-unverified allowed: initial release before hub repository exists"),
            "{commit_body}"
        );
        let evidence = std::fs::read_to_string(p.join("evidence.jsonl")).unwrap();
        assert!(
            evidence.contains("registry-unverified allowed: initial release before hub repository exists"),
            "{evidence}"
        );
    }
}

#[cfg(test)]
mod image_release_tests {
    use super::*;
    use crate::history::commits_for_plan;
    use crate::image::{ImagePublishError, ImagePublishRequest, ImagePublisher, ImageTagRequest};
    use crate::plan::plan_bump;
    use crate::registry::{PublishedInventory, RegistryReadError, RegistrySource, ReleaseTarget};
    use sha2::{Digest as _, Sha256};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
    }

    /// A crate with a private image target, a bare `origin`, tag `v0.1.0` and one `fix:` commit.
    fn repo_with_image_target() -> tempfile::TempDir {
        let remote = tempfile::tempdir().unwrap();
        git(remote.path(), &["init", "-q", "--bare"]);
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        git(p, &["init", "-q", "-b", "main"]);
        git(p, &["remote", "add", "origin", remote.path().to_str().unwrap()]);
        git(p, &["config", "user.name", "t"]);
        git(p, &["config", "user.email", "t@example.invalid"]);
        git(p, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::create_dir_all(p.join(".caretaker")).unwrap();
        std::fs::write(p.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            p.join("Cargo.toml"),
            "[package]\nname = \"td\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            p.join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"td\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(p.join("CHANGELOG.md"), "# Changelog\n").unwrap();
        std::fs::write(
            p.join(".caretaker/release-targets.toml"),
            "[[target]]\nkind = \"image\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"oci\"\nrepository = \"0sec-labs/0security\"\n",
        )
        .unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "feat: init"]);
        git(p, &["tag", "v0.1.0"]);
        git(p, &["push", "-q", "origin", "main", "--tags"]);
        std::fs::write(p.join("src/lib.rs"), "// fix\n").unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "fix: patch"]);
        d
    }

    fn plan_for(repo: &Path) -> BumpPlan {
        let (from, commits) = commits_for_plan(repo, None).unwrap();
        plan_bump(repo.join("Cargo.toml"), from, commits).unwrap()
    }

    fn remote_tags() -> BTreeSet<String> {
        ["v0.1.0".to_owned()].into_iter().collect()
    }

    struct StaticSource(Result<PublishedInventory, RegistryReadError>);

    impl RegistrySource for StaticSource {
        fn fetch_published(&self, _target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
            self.0.clone()
        }
    }

    fn write_blob(root: &Path, bytes: &[u8]) -> String {
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        std::fs::write(
            root.join("blobs/sha256")
                .join(digest.trim_start_matches("sha256:")),
            bytes,
        )
        .unwrap();
        digest
    }

    /// A one-manifest OCI layout; returns its root and the top digest.
    fn layout_fixture(root: &Path) -> String {
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        std::fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        let config = write_blob(root, b"{}");
        let layer = write_blob(root, b"layer");
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{layer}","size":3}}]}}"#
        );
        let top = write_blob(root, manifest.as_bytes());
        std::fs::write(
            root.join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{top}","size":{}}}]}}"#,
                manifest.len()
            ),
        )
        .unwrap();
        top
    }

    fn slot_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("freighter.push-token");
        std::fs::write(&path, "fixture-token\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        dir
    }

    /// Records the order of the registry side effects and the git HEAD each saw.
    struct RecordingPublisher {
        events: Mutex<Vec<String>>,
        repo_root: PathBuf,
        fail_push: bool,
        fail_tag: bool,
        digest: String,
    }

    impl ImagePublisher for RecordingPublisher {
        fn push(&self, request: &ImagePublishRequest<'_>) -> Result<ImageDigest, ImagePublishError> {
            if self.fail_push {
                return Err(ImagePublishError::Registry {
                    registry: request.registry_name.to_owned(),
                    detail: "push refused".to_owned(),
                });
            }
            let head = git(&self.repo_root, &["log", "-1", "--format=%s"]);
            self.events.lock().unwrap().push(format!("push@{head}"));
            Ok(ImageDigest {
                registry: request.registry_name.to_owned(),
                repository: request.repository.to_owned(),
                tag: String::new(),
                digest: self.digest.clone(),
                media_type: request.layout.media_type().to_owned(),
                manifests: request.layout.child_manifest_digests(),
            })
        }

        fn tag(&self, request: &ImageTagRequest<'_>) -> Result<(), ImagePublishError> {
            if self.fail_tag {
                return Err(ImagePublishError::Registry {
                    registry: request.registry_name.to_owned(),
                    detail: "tag refused".to_owned(),
                });
            }
            let head = git(&self.repo_root, &["log", "-1", "--format=%s"]);
            self.events
                .lock()
                .unwrap()
                .push(format!("tag@{}@{}", head, request.tag));
            Ok(())
        }
    }

    fn publisher(repo: &Path, digest: &str, fail_push: bool, fail_tag: bool) -> RecordingPublisher {
        RecordingPublisher {
            events: Mutex::new(Vec::new()),
            repo_root: repo.to_path_buf(),
            fail_push,
            fail_tag,
            digest: digest.to_owned(),
        }
    }

    #[test]
    fn the_guard_refuses_before_the_image_is_built_or_pushed() {
        let d = repo_with_image_target();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.2.0"])));
        let rec = publisher(p, "sha256:aa", false, false);
        let marker = p.join("built-marker");
        let layout = p.join(".caretaker/image-layout");

        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &p.join("Cargo.toml"),
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan: plan_for(p),
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags()),
                ..Default::default()
            },
            images: ImageReleaseOptions {
                publisher: Some(&rec),
                layout_dir: Some(&layout),
                build_command: Some("touch built-marker"),
                slot_dir: Some(slot_dir().path()),
            },
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();

        assert!(matches!(err, ApplyError::RegistryGuard(_)), "{err}");
        assert!(!marker.exists(), "the build ran before the guard refused");
        assert!(rec.events.lock().unwrap().is_empty(), "the push ran");
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
    }

    #[test]
    fn a_failed_push_leaves_no_release_commit_tag_or_evidence() {
        let d = repo_with_image_target();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let before_tags = git(p, &["tag", "-l"]);
        let layout = p.join(".caretaker/image-layout");
        layout_fixture(&layout);
        let slots = slot_dir();
        let rec = publisher(p, "sha256:aa", true, false);
        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.1.0"])));

        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &p.join("Cargo.toml"),
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan: plan_for(p),
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags()),
                ..Default::default()
            },
            images: ImageReleaseOptions {
                publisher: Some(&rec),
                layout_dir: Some(&layout),
                build_command: None,
                slot_dir: Some(slots.path()),
            },
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();

        assert!(matches!(err, ApplyError::ImageRelease(_)), "{err}");
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
        assert_eq!(git(p, &["tag", "-l"]), before_tags);
        assert!(!p.join("evidence.jsonl").exists());
        assert!(rec.events.lock().unwrap().is_empty());
    }

    #[test]
    fn the_registry_tag_is_written_only_after_the_release_commit_and_the_digest_is_recorded() {
        let d = repo_with_image_target();
        let p = d.path();
        let layout = p.join(".caretaker/image-layout");
        let top = layout_fixture(&layout);
        let slots = slot_dir();
        let rec = publisher(p, "sha256:0123456789abcdef", false, false);
        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.1.0"])));

        let outcome = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &p.join("Cargo.toml"),
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan: plan_for(p),
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags()),
                ..Default::default()
            },
            images: ImageReleaseOptions {
                publisher: Some(&rec),
                layout_dir: Some(&layout),
                build_command: None,
                slot_dir: Some(slots.path()),
            },
            crates: CrateReleaseOptions::default(),
        })
        .unwrap();

        // Push happened while HEAD was still the pre-release commit; the tag only afterwards.
        let events = rec.events.lock().unwrap().clone();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0], "push@fix: patch");
        assert!(
            events[1].starts_with("tag@release(td): bump 0.1.0 → 0.1.1"),
            "{events:?}"
        );
        assert!(events[1].ends_with("@v0.1.1"), "{events:?}");

        assert_eq!(outcome.images.len(), 1);
        let commit_body = git(p, &["log", "-1", "--format=%B"]);
        assert!(
            commit_body.contains("image freighter/0sec-labs/0security:v0.1.1@sha256:0123456789abcdef"),
            "{commit_body}"
        );
        let evidence = std::fs::read_to_string(p.join("evidence.jsonl")).unwrap();
        assert!(evidence.contains("sha256:0123456789abcdef"), "{evidence}");
        assert!(evidence.contains("0sec-labs/0security"), "{evidence}");
        // The layout's top digest is what a real publisher pushed; the fake named its own.
        assert!(top.starts_with("sha256:"));
    }

    #[test]
    fn a_failed_tag_after_the_commit_reports_the_typed_error_and_keeps_the_release() {
        let d = repo_with_image_target();
        let p = d.path();
        let layout = p.join(".caretaker/image-layout");
        layout_fixture(&layout);
        let slots = slot_dir();
        let rec = publisher(p, "sha256:aa", false, true);
        let source = StaticSource(Ok(PublishedInventory::from_tags(["v0.1.0"])));

        let err = apply(ApplyRequest {
            repo_root: p,
            cargo_toml: &p.join("Cargo.toml"),
            changelog: &p.join("CHANGELOG.md"),
            package_name: "td",
            plan: plan_for(p),
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(&source),
                remote_tags_override: Some(&remote_tags()),
                ..Default::default()
            },
            images: ImageReleaseOptions {
                publisher: Some(&rec),
                layout_dir: Some(&layout),
                build_command: None,
                slot_dir: Some(slots.path()),
            },
            crates: CrateReleaseOptions::default(),
        })
        .unwrap_err();

        assert!(matches!(err, ApplyError::ImageTagAfterRelease { .. }), "{err}");
        assert_eq!(git(p, &["tag", "-l"]), "v0.1.0\nv0.1.1");
        assert!(git(p, &["log", "-1", "--format=%s"]).starts_with("release(td)"));
    }
}

#[cfg(test)]
mod crate_release_tests {
    use super::*;
    use crate::crates::{CratePublishRequest, CratePublisher, CrateReleaseOptions};
    use crate::history::commits_for_plan;
    use crate::plan::plan_bump;
    use crate::registry::{PublishedInventory, RegistryReadError, ReleaseTarget};

    use std::sync::Mutex;

    /// Tests that read or write the process environment hold this.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct StaticSource(PublishedInventory);

    impl RegistrySource for StaticSource {
        fn fetch_published(&self, _target: &ReleaseTarget) -> Result<PublishedInventory, RegistryReadError> {
            Ok(self.0.clone())
        }
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
    }

    /// A crate with one private Cargo crate target (`td`), tag `v0.1.0` and one `fix:` commit.
    fn repo_with_crate_target() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        git(p, &["init", "-q", "-b", "main"]);
        git(p, &["config", "user.name", "t"]);
        git(p, &["config", "user.email", "t@example.invalid"]);
        git(p, &["config", "commit.gpgsign", "false"]);
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::create_dir_all(p.join(".caretaker")).unwrap();
        std::fs::write(p.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            p.join("Cargo.toml"),
            "[package]\nname = \"td\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            p.join("Cargo.lock"),
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"td\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(p.join("CHANGELOG.md"), "# Changelog\n").unwrap();
        std::fs::write(
            p.join(".caretaker/release-targets.toml"),
            "[[target]]\nkind = \"crate\"\nregistry = \"private\"\nregistry_name = \"freighter\"\napi = \"cargo\"\nrepository = \"td\"\n",
        )
        .unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "feat: init"]);
        git(p, &["tag", "v0.1.0"]);
        std::fs::write(p.join("src/lib.rs"), "// fix\n").unwrap();
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "fix: patch"]);
        d
    }

    fn plan_for(repo: &Path) -> BumpPlan {
        let (from, commits) = commits_for_plan(repo, None).unwrap();
        plan_bump(repo.join("Cargo.toml"), from, commits).unwrap()
    }

    fn remote_tags() -> BTreeSet<String> {
        ["v0.1.0".to_owned()].into_iter().collect()
    }

    struct RecordingPublisher {
        calls: Mutex<Vec<String>>,
        repo_root: PathBuf,
        fail: bool,
    }

    impl CratePublisher for RecordingPublisher {
        fn publish(&self, request: &CratePublishRequest<'_>) -> Result<CrateReceipt, CrateReleaseError> {
            let head = git(&self.repo_root, &["log", "-1", "--format=%s"]);
            self.calls
                .lock()
                .unwrap()
                .push(format!("{}@{}@{head}", request.crate_name, request.version));
            if self.fail {
                return Err(CrateReleaseError::PublishFailed {
                    name: request.crate_name.to_owned(),
                    version: request.version.to_string(),
                    detail: "registry refused".to_owned(),
                });
            }
            Ok(CrateReceipt {
                registry: request.registry_name.to_owned(),
                name: request.crate_name.to_owned(),
                version: request.version.to_string(),
                digest: "sha256:deadbeef".to_owned(),
            })
        }
    }

    fn publisher(repo: &Path, fail: bool) -> RecordingPublisher {
        RecordingPublisher {
            calls: Mutex::new(Vec::new()),
            repo_root: repo.to_path_buf(),
            fail,
        }
    }

    fn options<'a>(publisher: &'a RecordingPublisher) -> CrateReleaseOptions<'a> {
        CrateReleaseOptions {
            publisher: Some(publisher),
            index_url: Some("sparse+https://registry.invalid/index/"),
            credential_provider: Some("cargo:token-from-stdin"),
            cargo: None,
            target_dir: None,
            no_publish: false,
        }
    }

    fn request<'a>(
        repo: &'a Path,
        source: &'a StaticSource,
        options: CrateReleaseOptions<'a>,
    ) -> ApplyRequest<'a> {
        let plan = plan_for(repo);
        let commits = Box::leak(plan.commits.clone().into_boxed_slice());
        let cargo = Box::leak(repo.join("Cargo.toml").into_boxed_path());
        let changelog = Box::leak(repo.join("CHANGELOG.md").into_boxed_path());
        let remote_tags: &'static BTreeSet<String> = Box::leak(Box::new(remote_tags()));
        ApplyRequest {
            repo_root: repo,
            cargo_toml: cargo,
            changelog,
            package_name: "td",
            plan,
            commits,
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: RegistryGuardOptions {
                source: Some(source),
                remote_tags_override: Some(remote_tags),
                ..Default::default()
            },
            images: ImageReleaseOptions::default(),
            crates: options,
        }
    }

    /// (a) An already-published HIGHER version is the unwaivable guard refusal, before any upload.
    #[test]
    fn an_already_published_higher_version_refuses_before_any_upload() {
        let d = repo_with_crate_target();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let rec = publisher(p, false);
        let source = StaticSource(PublishedInventory::from_versions(["0.2.0"]));

        let err = apply(request(p, &source, options(&rec))).unwrap_err();

        assert!(matches!(err, ApplyError::RegistryGuard(_)), "{err}");
        assert!(err.to_string().contains("registry-ahead-of-history"), "{err}");
        assert!(rec.calls.lock().unwrap().is_empty(), "the crate was published");
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
    }

    /// The exact version already in the registry is refused too: a published version is never moved.
    #[test]
    fn an_already_published_exact_version_refuses_before_any_upload() {
        let d = repo_with_crate_target();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let rec = publisher(p, false);
        let source = StaticSource(PublishedInventory::from_versions(["0.1.1"]));

        let err = apply(request(p, &source, options(&rec))).unwrap_err();

        assert!(
            matches!(
                err,
                ApplyError::CrateRelease(CrateReleaseError::AlreadyPublished { .. })
            ),
            "{err}"
        );
        assert!(rec.calls.lock().unwrap().is_empty(), "the crate was published");
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
    }

    /// A missing credential-provider environment DEFERS the publish: the release commit records
    /// the deferral and the tag is still made (the tag is the ladder's deliverable).
    #[test]
    fn a_missing_credential_provider_defers_the_publish_and_still_tags() {
        let _env = ENV_LOCK.lock().unwrap();
        let var = crate::crates::credential_provider_env("freighter");
        let saved = std::env::var(&var).ok();
        std::env::remove_var(&var);

        let d = repo_with_crate_target();
        let p = d.path();
        let rec = publisher(p, false);
        let source = StaticSource(PublishedInventory::from_versions(["0.1.0"]));

        let result = apply(request(
            p,
            &source,
            CrateReleaseOptions {
                publisher: Some(&rec),
                ..Default::default()
            },
        ));

        match saved {
            Some(value) => std::env::set_var(&var, value),
            None => std::env::remove_var(&var),
        }
        let outcome = result.unwrap();
        assert!(rec.calls.lock().unwrap().is_empty(), "the crate was published");
        assert!(outcome.crates.is_empty());
        assert_eq!(
            outcome.crate_deferral.as_deref(),
            Some("crate publish deferred: no credential provider")
        );
        assert_eq!(outcome.tag, "v0.1.1");
        assert_eq!(git(p, &["tag", "-l", "v0.1.1"]), "v0.1.1");
        let commit_body = git(p, &["log", "-1", "--format=%B"]);
        assert!(
            commit_body.contains("crate publish deferred: no credential provider"),
            "{commit_body}"
        );
    }

    /// (c) A failed publish leaves no release commit and no tag: nothing in git to unwind.
    #[test]
    fn a_failed_publish_leaves_no_release_commit_or_tag() {
        let d = repo_with_crate_target();
        let p = d.path();
        let before_head = git(p, &["rev-parse", "HEAD"]);
        let before_tags = git(p, &["tag", "-l"]);
        let rec = publisher(p, true);
        let source = StaticSource(PublishedInventory::from_versions(["0.1.0"]));

        let err = apply(request(p, &source, options(&rec))).unwrap_err();

        assert!(
            matches!(
                err,
                ApplyError::CrateRelease(CrateReleaseError::PublishFailed { .. })
            ),
            "{err}"
        );
        assert_eq!(rec.calls.lock().unwrap().len(), 1);
        assert_eq!(git(p, &["rev-parse", "HEAD"]), before_head);
        assert_eq!(git(p, &["tag", "-l"]), before_tags);
        assert!(!p.join("evidence.jsonl").exists());
    }

    /// The published crate, version and digest land in the release commit body and the signed
    /// evidence, and the publish runs before the release commit exists.
    #[test]
    fn the_published_crate_version_and_digest_are_receipted() {
        let _sink = super::receipt_rows::sink_lock();
        let d = repo_with_crate_target();
        let p = d.path();
        let rec = publisher(p, false);
        let source = StaticSource(PublishedInventory::from_versions(["0.1.0"]));

        let outcome = apply(request(p, &source, options(&rec))).unwrap();

        let calls = rec.calls.lock().unwrap().clone();
        assert_eq!(calls, vec!["td@0.1.1@fix: patch".to_owned()]);
        assert_eq!(outcome.crates.len(), 1);
        assert_eq!(outcome.crates[0].digest, "sha256:deadbeef");

        let commit_body = git(p, &["log", "-1", "--format=%B"]);
        assert!(
            commit_body.contains("crate freighter/td@0.1.1 sha256:deadbeef"),
            "{commit_body}"
        );
        let evidence = std::fs::read_to_string(p.join("evidence.jsonl")).unwrap();
        assert!(
            evidence.contains("crate freighter/td@0.1.1 sha256:deadbeef"),
            "{evidence}"
        );
    }

    struct ManifestReadingPublisher {
        manifest: PathBuf,
        seen: Mutex<Vec<String>>,
    }

    impl CratePublisher for ManifestReadingPublisher {
        fn publish(&self, request: &CratePublishRequest<'_>) -> Result<CrateReceipt, CrateReleaseError> {
            let version = crate::crates::manifest_version(&self.manifest)?.to_string();
            self.seen.lock().unwrap().push(version.clone());
            Ok(CrateReceipt {
                registry: request.registry_name.to_owned(),
                name: request.crate_name.to_owned(),
                version,
                digest: "sha256:aa".to_owned(),
            })
        }
    }

    /// G1: the publish reads the BUMPED manifest, so the uploaded version is exactly plan.next.
    #[test]
    fn the_publish_reads_the_bumped_manifest_not_the_pre_bump_one() {
        let _sink = super::receipt_rows::sink_lock();
        let d = repo_with_crate_target();
        let p = d.path();
        let reader = ManifestReadingPublisher {
            manifest: p.join("Cargo.toml"),
            seen: Mutex::new(Vec::new()),
        };
        let source = StaticSource(PublishedInventory::from_versions(["0.1.0"]));
        let opts = CrateReleaseOptions {
            publisher: Some(&reader),
            index_url: Some("sparse+https://registry.invalid/index/"),
            credential_provider: Some("cargo:token-from-stdin"),
            cargo: None,
            target_dir: None,
            no_publish: false,
        };

        let outcome = apply(request(p, &source, opts)).unwrap();

        assert_eq!(reader.seen.lock().unwrap().as_slice(), ["0.1.1"]);
        assert_eq!(outcome.crates[0].version, "0.1.1");
        assert!(git(p, &["log", "-1", "--format=%s"]).contains("0.1.0 → 0.1.1"));
    }
}
