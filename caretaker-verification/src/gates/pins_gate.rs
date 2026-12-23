//! `Pins`: every git dependency pin is current, every first-party dependency sits on a release
//! tag, and every git source has exactly one copy.
//!
//! This is `caretaker-pins check` as a gate. It runs the datasource's own audit
//! ([`caretaker_datasource::pins::audit_tree`]: `scan_tree`, `resolve`, `reconcile_with_lock`,
//! `read_lock`, `duplicate_git_sources`); nothing is re-implemented here. It fails when a pin is
//! stale (behind its remote's default tip, or on a leftover work branch), when a remote cannot be
//! read, when `Cargo.lock` holds more than one commit of one git source, when a first-party
//! dependency (`webfold-ai`, `Tasmanian-Cloud`) is pinned by `rev`, `branch`, or nothing at all —
//! a release on top of that is not a ladder rung — when a git URL names a retired organization
//! (`Ptyktos`), or when a lockfile resolves a git source under one (a transitive dependency's own
//! pin), and it prints the fix.

use std::path::Path;

use async_trait::async_trait;
use chrono::Utc;
use tracing::instrument;

use caretaker_cargo::runner::CargoRunner;
use caretaker_datasource::gitref::GitRefDatasource;
use caretaker_datasource::pins::{self, PinAudit, Policy, RefKind, Verdict};
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence};
use crate::{Driver, VerificationResult};

/// The command that fixes stale pins and the lockfile they imply.
pub const FIX_COMMAND: &str = "caretaker-pins apply --update-lock";

fn rel<'a>(workdir: &Path, path: &'a Path) -> std::path::Display<'a> {
    path.strip_prefix(workdir).unwrap_or(path).display()
}

fn short(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

/// How a pin is pinned, for a failure line that must name it.
fn kind_word(kind: &RefKind) -> &'static str {
    match kind {
        RefKind::Rev => "rev",
        RefKind::Tag => "tag",
        RefKind::Branch => "branch",
        RefKind::Floating => "no ref",
    }
}

/// What the audit means for the gate: `None` when every pin is current and every source has one
/// copy, else the failure text naming each pin and source and the fix.
///
/// A pin that is *held* (behind, but another git crate in the graph pins the same source, so it
/// cannot move first) does not fail the gate, as in `caretaker-pins check`; it is listed.
#[must_use]
pub fn pins_failure(workdir: &Path, audit: &PinAudit) -> Option<String> {
    if audit.exit_code() == 0 {
        return None;
    }
    let mut lines: Vec<String> = Vec::new();
    for (pin, verdict) in audit.unreleased() {
        if let Verdict::UnreleasedBasis { fix } = verdict {
            lines.push(format!(
                "UNRELEASED  {} `{}` ({}) pinned by {}{}: {fix}",
                rel(workdir, &pin.manifest),
                pin.dep,
                pin.url,
                kind_word(&pin.kind),
                pin.value
                    .as_deref()
                    .map_or_else(String::new, |v| format!(" = {}", short(v))),
            ));
        }
    }
    for (pin, verdict) in audit.retired() {
        if let Verdict::RetiredOrg { org } = verdict {
            lines.push(format!(
                "RETIRED  {} `{}` ({}) under github.com/{org}: the organization is retired, so the pin names a dead basis whatever its ref; repoint it at the successor repository and pin it by tag",
                rel(workdir, &pin.manifest),
                pin.dep,
                pin.url
            ));
        }
    }
    for src in &audit.retired_sources {
        let pulled = if src.dependents.is_empty() {
            "no git crate in this lockfile names it".to_owned()
        } else {
            format!("pulled in by {}", src.dependents.join(", "))
        };
        lines.push(format!(
            "RETIRED  {} resolves `{}` from {} under github.com/{} ({pulled}): the organization is retired, so the tree builds from a dead basis; release the dependency off the retired org and relock",
            rel(workdir, &src.lockfile),
            src.package,
            src.url,
            src.org
        ));
    }
    for (pin, verdict) in audit.stale() {
        if let Verdict::Stale { to, why } = verdict {
            lines.push(format!(
                "STALE  {} `{}` ({}) {} -> {}: {why}",
                rel(workdir, &pin.manifest),
                pin.dep,
                pin.url,
                pin.value
                    .as_deref()
                    .map_or("<no ref>".to_owned(), |v| short(v).to_owned()),
                short(&to.value),
            ));
        }
    }
    for (pin, verdict) in audit.unreachable() {
        if let Verdict::Unreachable { detail } = verdict {
            lines.push(format!(
                "UNREACHABLE  {} `{}` ({}): {detail}",
                rel(workdir, &pin.manifest),
                pin.dep,
                pin.url
            ));
        }
    }
    for (lock, dups) in &audit.duplicates {
        for d in dups {
            lines.push(format!(
                "DUPLICATE  {} resolves at {} in {} (two copies of one crate compile)",
                d.url,
                d.commits
                    .iter()
                    .map(|c| short(c))
                    .collect::<Vec<_>>()
                    .join(" and "),
                rel(workdir, lock)
            ));
        }
    }
    let mut fix = Vec::new();
    if !audit.unreleased().is_empty() {
        fix.push(
            "fix: pin the dependency by its release tag (`caretaker-pins apply --prefer-tags --update-lock` adopts the release at its tip; release the dependency repository first when it has none) — a tag on a rev- or branch-pinned basis is not a ladder rung"
                .to_owned(),
        );
    }
    if !audit.retired().is_empty() || !audit.retired_sources.is_empty() {
        fix.push(
            "fix: repoint the pin at the successor repository and pin it by tag; nothing under a retired organization can be released onto"
                .to_owned(),
        );
    }
    if !audit.stale().is_empty() || audit.duplicate_count() > 0 {
        fix.push(format!(
            "fix: run `{FIX_COMMAND}` (aligns pins to one commit per source and refreshes Cargo.lock), then re-run"
        ));
    }
    if !audit.unreachable().is_empty() {
        fix.push(
            "an unreachable remote is a failure, not a pass: restore network/credentials and re-run"
                .to_owned(),
        );
    }
    Some(format!(
        "{} unreleased-basis, {} retired-org, {} retired lockfile source(s), {} stale, {} unreachable, {} duplicate source(s):\n{}\n{}",
        audit.unreleased().len(),
        audit.retired().len(),
        audit.retired_sources.len(),
        audit.stale().len(),
        audit.unreachable().len(),
        audit.duplicate_count(),
        lines.join("\n"),
        fix.join("\n")
    ))
}

/// The one-line pass text.
#[must_use]
pub fn pins_pass_summary(audit: &PinAudit) -> String {
    let held = audit.held();
    let held_note = if held.is_empty() {
        String::new()
    } else {
        format!(
            "; {} held behind another crate's pin: {}",
            held.len(),
            held.iter()
                .map(|(p, _)| p.dep.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    format!(
        "{} git pin(s) current, no git source at more than one commit{held_note}",
        audit.plan.len()
    )
}

/// Fails on any stale pin, unreachable remote or duplicate git source.
#[derive(Debug, Default, Clone)]
pub struct PinsDriver {
    source: GitRefDatasource,
}

impl PinsDriver {
    /// Resolve remotes with a specific `git` executable.
    #[must_use]
    pub fn with_git(git: impl Into<String>) -> Self {
        Self {
            source: GitRefDatasource::with_git(git),
        }
    }

    /// Run the audit.
    ///
    /// # Errors
    /// [`pins::PinError`] when a manifest or lockfile cannot be read.
    #[instrument(err, skip_all, fields(workdir = %workdir.display()))]
    pub async fn audit(&self, workdir: &Path) -> Result<PinAudit, pins::PinError> {
        // `audit_tree` confines lockfile discovery to `root`, so it must be the real path.
        let root = std::fs::canonicalize(workdir).unwrap_or_else(|_| workdir.to_path_buf());
        pins::audit_tree(&root, &self.source, &Policy::default()).await
    }
}

#[async_trait]
impl Driver for PinsDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::PinFreshness
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-pins";
        Ok(match self.audit(workdir).await {
            Err(e) => failed(
                subject,
                self.kind(),
                producer,
                format!("pins could not be audited: {e}"),
                started,
            ),
            Ok(audit) => match pins_failure(workdir, &audit) {
                Some(text) => failed(subject, self.kind(), producer, text, started),
                None => gate_evidence(
                    subject,
                    self.kind(),
                    producer,
                    EvidenceStatus::Passed,
                    pins_pass_summary(&audit),
                    started,
                ),
            },
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::gates::testkit::{commit_file, git as tgit, scratch, write};
    use caretaker_datasource::pins::{DuplicateSource, GitPin, RefKind, RetiredSource, Update};
    use caretaker_domain::{
        digest::Digest,
        identifier::{GitSha, PatchId, RepositoryId},
    };
    use std::path::PathBuf;

    fn subject() -> EvaluationSubject {
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("a"),
            base_sha: GitSha::new("b"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("p"),
            profile_digest: Digest::sha256_hex("q"),
            environment: None,
        }
    }

    async fn gate(workdir: &Path) -> Evidence {
        PinsDriver::default()
            .execute(&subject(), &CargoRunner::default(), workdir)
            .await
            .unwrap()
    }

    fn pin(dep: &str, rev: &str) -> GitPin {
        GitPin {
            manifest: PathBuf::from("/w/Cargo.toml"),
            path: Vec::new(),
            dep: dep.into(),
            package: dep.into(),
            url: format!("https://github.com/webfold-ai/{dep}"),
            kind: RefKind::Rev,
            value: Some(rev.into()),
        }
    }

    fn stale(to: &str) -> Verdict {
        Verdict::Stale {
            to: Update {
                kind: RefKind::Rev,
                value: to.into(),
                commit: Some(to.into()),
            },
            why: "0123456 is not the tip of `main`".into(),
        }
    }

    #[test]
    fn failure_text_names_each_pin_and_source_and_prints_the_fix() {
        let audit = PinAudit {
            plan: vec![
                (pin("wirefold", "0123456789"), stale("fedcba9876")),
                (
                    pin("iotadb", "aaaaaaaa"),
                    Verdict::Unreachable {
                        detail: "repository not found".into(),
                    },
                ),
                (pin("current", "bbbbbbbb"), Verdict::Current),
            ],
            duplicates: vec![(
                PathBuf::from("/w/Cargo.lock"),
                vec![DuplicateSource {
                    url: "https://github.com/webfold-ai/apeiron".into(),
                    commits: vec!["1111111aaaa".into(), "2222222bbbb".into()],
                }],
            )],
            retired_sources: Vec::new(),
        };
        let text = pins_failure(Path::new("/w"), &audit).unwrap();
        for needle in [
            "1 stale, 1 unreachable, 1 duplicate",
            "STALE  Cargo.toml `wirefold`",
            "0123456 -> fedcba9",
            "UNREACHABLE  Cargo.toml `iotadb`",
            "repository not found",
            "DUPLICATE  https://github.com/webfold-ai/apeiron resolves at 1111111 and 2222222 in Cargo.lock",
            "caretaker-pins apply --update-lock",
        ] {
            assert!(text.contains(needle), "{needle} missing from:\n{text}");
        }
        assert!(!text.contains("`current`"));
    }

    #[test]
    fn current_and_held_pins_are_not_failures() {
        let audit = PinAudit {
            plan: vec![
                (pin("a", "1111111"), Verdict::Current),
                (
                    pin("b", "2222222"),
                    Verdict::Held {
                        why: "bump c first".into(),
                    },
                ),
            ],
            duplicates: Vec::new(),
            retired_sources: Vec::new(),
        };
        assert!(pins_failure(Path::new("/w"), &audit).is_none());
        let pass = pins_pass_summary(&audit);
        assert!(
            pass.contains("2 git pin(s) current") && pass.contains("held") && pass.contains('b'),
            "{pass}"
        );
    }

    const LOCK_HEAD: &str = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";
    const APEIRON: &str = "https://github.com/webfold-ai/apeiron";

    fn lock_with(commits: &[&str]) -> String {
        let mut text = LOCK_HEAD.to_owned();
        for c in commits {
            text.push_str(&format!(
                "\n[[package]]\nname = \"apeiron\"\nversion = \"0.1.0\"\nsource = \"git+{APEIRON}?rev={c}#{c}\"\n"
            ));
        }
        text
    }

    const PLAIN_MANIFEST: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

    #[tokio::test]
    async fn fails_when_cargo_lock_holds_two_commits_of_one_git_source() {
        let dir = scratch();
        // No git pin in any manifest: only the lockfile shows the second copy.
        write(dir.path(), "Cargo.toml", PLAIN_MANIFEST);
        write(
            dir.path(),
            "Cargo.lock",
            &lock_with(&[
                "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
                "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
            ]),
        );
        let ev = gate(dir.path()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert_eq!(ev.kind, EvidenceKind::PinFreshness);
        assert!(
            ev.summary.contains("DUPLICATE") && ev.summary.contains(APEIRON),
            "{}",
            ev.summary
        );
        assert!(ev.summary.contains("a1a1a1a and b2b2b2b"), "{}", ev.summary);
        assert!(
            ev.summary.contains("caretaker-pins apply --update-lock"),
            "{}",
            ev.summary
        );
    }

    #[tokio::test]
    async fn passes_when_the_lockfile_has_one_copy_of_the_source() {
        let dir = scratch();
        write(dir.path(), "Cargo.toml", PLAIN_MANIFEST);
        write(
            dir.path(),
            "Cargo.lock",
            &lock_with(&["a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"]),
        );
        let ev = gate(dir.path()).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
    }

    /// A git repository on disk standing in for a pinned dependency's remote: `(url, first, tip)`.
    fn remote_with_two_commits(root: &Path) -> (String, String, String) {
        let remote = root.join("dep-remote");
        std::fs::create_dir_all(&remote).unwrap();
        tgit(&remote, &["init", "-q", "-b", "main"]);
        let first = commit_file(&remote, "lib.rs", "// 1", "first");
        let tip = commit_file(&remote, "lib.rs", "// 2", "second");
        (format!("file://{}", remote.display()), first, tip)
    }

    fn manifest_pinning(url: &str, rev: &str) -> String {
        format!("{PLAIN_MANIFEST}\n[dependencies]\ndep = {{ git = \"{url}\", rev = \"{rev}\" }}\n")
    }

    #[tokio::test]
    async fn fails_when_a_pin_is_behind_its_remotes_tip() {
        let dir = scratch();
        let (url, first, tip) = remote_with_two_commits(dir.path());
        let app = dir.path().join("app");
        write(&app, "Cargo.toml", &manifest_pinning(&url, &first));
        let ev = gate(&app).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(
            ev.summary.contains("STALE") && ev.summary.contains("`dep`"),
            "{}",
            ev.summary
        );
        assert!(
            ev.summary.contains(&format!("{} -> {}", &first[..7], &tip[..7])),
            "{}",
            ev.summary
        );
        assert!(
            ev.summary.contains("caretaker-pins apply --update-lock"),
            "{}",
            ev.summary
        );
    }

    #[tokio::test]
    async fn passes_when_the_pin_is_the_remotes_tip() {
        let dir = scratch();
        let (url, _first, tip) = remote_with_two_commits(dir.path());
        let app = dir.path().join("app");
        // The one fact that differs from the failing case: the pin is at the tip.
        write(&app, "Cargo.toml", &manifest_pinning(&url, &tip));
        let ev = gate(&app).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
    }

    #[tokio::test]
    async fn fails_when_a_remote_is_unreachable() {
        let dir = scratch();
        let app = dir.path().join("app");
        let missing = format!("file://{}/no-such-remote", dir.path().display());
        write(
            &app,
            "Cargo.toml",
            &manifest_pinning(&missing, "0123456789abcdef"),
        );
        let ev = gate(&app).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("UNREACHABLE"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn a_pin_under_dot_caretaker_is_not_part_of_this_repository() {
        // The base worktree (a whole older copy of the repo) lives there; it must not be audited.
        let dir = scratch();
        write(dir.path(), "Cargo.toml", PLAIN_MANIFEST);
        write(
            dir.path(),
            ".caretaker/base-worktree/Cargo.toml",
            &manifest_pinning("file:///nonexistent/remote", "0123456789abcdef"),
        );
        let ev = gate(dir.path()).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
    }

    #[test]
    fn fails_when_a_first_party_pin_is_not_on_a_release_tag() {
        // The verdict the datasource produces for a first-party `rev`/`branch` pin (unit-tested
        // there): the gate fails on it and names the fix — a tag on such a basis is not a rung.
        let audit = PinAudit {
            plan: vec![(
                pin("wirefold", "28d87579"),
                Verdict::UnreleasedBasis {
                    fix: "release this repository first (no release tag sits on the tip of `main`), then pin it by tag"
                        .into(),
                },
            )],
            duplicates: Vec::new(),
            retired_sources: Vec::new(),
        };
        let text = pins_failure(Path::new("/w"), &audit).unwrap();
        assert!(text.contains("UNRELEASED"), "{text}");
        assert!(text.contains("`wirefold`"), "{text}");
        assert!(text.contains("pinned by rev = 28d8757"), "{text}");
        assert!(text.contains("release this repository first"), "{text}");
        assert!(text.contains("--prefer-tags"), "{text}");
    }

    #[test]
    fn fails_when_a_pin_is_on_a_retired_org() {
        let mut p = pin("relayfold", "c8ffabe");
        p.url = "https://github.com/Ptyktos/relayfold".into();
        let audit = PinAudit {
            plan: vec![(
                p,
                Verdict::RetiredOrg {
                    org: "Ptyktos".into(),
                },
            )],
            duplicates: Vec::new(),
            retired_sources: Vec::new(),
        };
        let text = pins_failure(Path::new("/w"), &audit).unwrap();
        assert!(text.contains("RETIRED"), "{text}");
        assert!(text.contains("github.com/Ptyktos"), "{text}");
        assert!(text.contains("repoint it at the successor repository"), "{text}");
    }

    #[test]
    fn fails_when_a_lockfile_resolves_a_source_under_a_retired_org() {
        // No manifest names the retired org; the lock still builds from it (a transitive
        // dependency's own pin). The gate names the lockfile and the dependents, so the fix has
        // an address: measured on caretaker itself, where `transport` pins `relayfold` by rev
        // from the retired org and the lock carries the result.
        let audit = PinAudit {
            plan: Vec::new(),
            duplicates: Vec::new(),
            retired_sources: vec![RetiredSource {
                lockfile: PathBuf::from("/w/Cargo.lock"),
                package: "relayfold".into(),
                org: "Ptyktos".into(),
                url: "https://github.com/Ptyktos/relayfold".into(),
                dependents: vec!["transport".into()],
            }],
        };
        let text = pins_failure(Path::new("/w"), &audit).unwrap();
        assert!(text.contains("RETIRED"), "{text}");
        assert!(text.contains("Cargo.lock resolves `relayfold`"), "{text}");
        assert!(text.contains("pulled in by transport"), "{text}");
        assert!(text.contains("relock"), "{text}");
    }
}
