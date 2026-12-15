//! Bump planning — given conventional commits since the last
//! release tag, decide the next semver and what would change.

use std::path::Path;

use serde::{Deserialize, Serialize};
use toml_edit::DocumentMut;

use crate::commit::{CommitKind, ConventionalCommit};
use crate::version::{BumpKind, SemVer};

/// A plan produced by `plan_bump`: current version, next
/// version, list of commits folded, and the human-readable
/// CHANGELOG entry draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BumpPlan {
    pub current: SemVer,
    pub next: SemVer,
    pub bump: BumpKind,
    pub commits: Vec<ConventionalCommit>,
    pub changelog: String,
}

/// Why a `--force` was refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ForceError {
    #[error("--force needs --reason saying why the commits are being overridden")]
    MissingReason,
    #[error("--reason must say why the bump is forced; it is empty")]
    BlankReason,
    #[error("--reason only goes with --force")]
    ReasonWithoutForce,
}

/// The one rule for forcing a bump, shared by `caretakers-bump apply` and `caretakerctl bump` so the
/// two entry points cannot drift apart: a forced bump needs a non-blank reason, and a reason without
/// a force is a mistake. Returns the line to record in the commit body (`None` when not forced).
pub fn forced_bump_note(force: Option<&str>, reason: Option<&str>) -> Result<Option<String>, ForceError> {
    match (force, reason.map(str::trim)) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ForceError::ReasonWithoutForce),
        (Some(_), None) => Err(ForceError::MissingReason),
        (Some(_), Some("")) => Err(ForceError::BlankReason),
        (Some(kind), Some(why)) => Ok(Some(format!("forced {kind} bump: {why}"))),
    }
}

impl BumpPlan {
    /// The same plan with the bump kind chosen by the caller instead of read off the commits.
    /// `next` is recomputed from `current`; the commits and changelog draft are kept.
    #[must_use]
    pub fn with_forced_bump(self, kind: BumpKind) -> Self {
        Self {
            next: self.current.bump(kind),
            bump: kind,
            ..self
        }
    }
}

/// Decides what the next bump should be. Exposed for callers
/// (CLI, CI) that want to know *why* a particular BumpKind was
/// chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BumpDecision {
    pub bump: BumpKind,
    pub rationale: String,
    pub commits: Vec<ConventionalCommit>,
}

/// Choose the next bump across a list of conventional commits,
/// preferring higher-impact bumps. Mirrors `release-plz`'s
/// `commit_kind_to_bump` plus a `breaking!` -> MAJOR override.
fn decide_bump(commits: &[ConventionalCommit]) -> BumpDecision {
    let mut bump = BumpKind::None;
    let mut reasons: Vec<String> = Vec::new();

    for commit in commits {
        let b = if commit.breaking {
            bump = bump.merge(BumpKind::Major);
            reasons.push(format!("BREAKING CHANGE in {} ({})", commit.sha, commit.summary));
            BumpKind::Major
        } else {
            let b = match commit.kind {
                CommitKind::Feature => BumpKind::Minor,
                CommitKind::Fix => BumpKind::Patch,
                CommitKind::Performance => BumpKind::Patch,
                CommitKind::Refactor => BumpKind::Patch,
                CommitKind::Dependencies => BumpKind::Patch,
                CommitKind::Other => BumpKind::None,
            };
            if b != BumpKind::None {
                bump = bump.merge(b);
                reasons.push(format!(
                    "{:?} commit {} ({})",
                    commit.kind, commit.sha, commit.summary
                ));
            }
            b
        };
        let _ = b;
    }

    let rationale = if reasons.is_empty() {
        "no conventional-commits between last release and HEAD".to_owned()
    } else {
        reasons.join("; ")
    };
    BumpDecision {
        bump,
        rationale,
        commits: commits.to_vec(),
    }
}

/// Build a full BumpPlan from the current `Cargo.toml` and a list
/// of conventional commits since the last release tag.
///
/// `cargo_toml_path` is the workspace-root `Cargo.toml`; the
/// current version is read off `[workspace.package] version`
/// (or, failing that, the package's own `version` field). The
/// next step's CHANGELOG entry is rendered into `changelog`.
pub fn plan_bump(
    cargo_toml_path: impl AsRef<Path>,
    last_release: Option<SemVer>,
    commits: Vec<ConventionalCommit>,
) -> Result<BumpPlan, PlanError> {
    let current = read_workspace_version(cargo_toml_path.as_ref())?
        .or(last_release)
        .ok_or(PlanError::NoVersionFound)?;
    let decision = decide_bump(&commits);
    let next = current.bump(decision.bump);
    let changelog = crate::changelog::render_changelog_section(&current, &next, &commits);

    Ok(BumpPlan {
        current,
        next,
        bump: decision.bump,
        commits,
        changelog,
    })
}

fn read_workspace_version(path: &Path) -> Result<Option<SemVer>, PlanError> {
    let bytes = std::fs::read(path).map_err(|e| PlanError::Io {
        path: path.display().to_string(),
        error: e.to_string(),
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|e| PlanError::Parse {
        path: path.display().to_string(),
        error: format!("not utf-8: {e}"),
    })?;
    let doc: DocumentMut = text.parse().map_err(|e: toml_edit::TomlError| PlanError::Parse {
        path: path.display().to_string(),
        error: e.to_string(),
    })?;

    // Prefer `[workspace.package] version`; fall back to `[package]`.
    let version_str = doc
        .get("workspace")
        .and_then(|t| t.get("package"))
        .and_then(|t| t.get("version"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            doc.get("package")
                .and_then(|t| t.get("version"))
                .and_then(|v| v.as_str())
        });

    match version_str {
        Some(s) => SemVer::parse(s).map(Some).map_err(|e| PlanError::Parse {
            path: path.display().to_string(),
            error: format!("invalid version {s:?}: {e}"),
        }),
        None => Ok(None),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("could not read {path}: {error}")]
    Io { path: String, error: String },
    #[error("could not parse {path}: {error}")]
    Parse { path: String, error: String },
    #[error("no version found — pass --from-version 0.1.0 explicitly")]
    NoVersionFound,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn plan_no_commits_keeps_version() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo).unwrap();
        writeln!(
            f,
            "[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n"
        )
        .unwrap();

        let plan = plan_bump(&cargo, None, vec![]).unwrap();
        assert_eq!(plan.current, plan.next);
        assert_eq!(plan.bump, BumpKind::None);
    }

    #[test]
    fn a_forced_bump_recomputes_next_and_keeps_the_commits() {
        let plan = BumpPlan {
            current: SemVer {
                major: 1,
                minor: 2,
                patch: 3,
            },
            next: SemVer {
                major: 1,
                minor: 2,
                patch: 3,
            },
            bump: BumpKind::None,
            commits: vec![],
            changelog: "x".to_owned(),
        };
        let forced = plan.with_forced_bump(BumpKind::parse_forced("minor").unwrap());
        assert_eq!(
            forced.next,
            SemVer {
                major: 1,
                minor: 3,
                patch: 0
            }
        );
        assert_eq!(forced.changelog, "x");
        assert!(BumpKind::parse_forced("huge").is_none());
    }

    #[test]
    fn plan_feature_is_minor() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo).unwrap();
        writeln!(f, "[workspace.package]\nversion = \"1.2.3\"\n").unwrap();

        let commit =
            ConventionalCommit::parse_header("feat(bump): apply semver automation", "deadbeef").unwrap();
        let plan = plan_bump(&cargo, None, vec![commit]).unwrap();
        assert_eq!(plan.next.to_string(), "1.3.0");
        assert_eq!(plan.bump, BumpKind::Minor);
    }

    #[test]
    fn plan_fix_is_patch() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo).unwrap();
        writeln!(f, "[package]\nversion = \"1.2.3\"\n").unwrap();

        let commit = ConventionalCommit::parse_header("fix: patch the thing", "f00d").unwrap();
        let plan = plan_bump(&cargo, None, vec![commit]).unwrap();
        assert_eq!(plan.next.to_string(), "1.2.4");
    }

    #[test]
    fn plan_breaking_is_major() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo = tmp.path().join("Cargo.toml");
        let mut f = std::fs::File::create(&cargo).unwrap();
        writeln!(f, "[workspace.package]\nversion = \"1.2.3\"\n").unwrap();

        let commit = ConventionalCommit::parse_header("feat(bump)!: drop legacy flag", "abcdef0").unwrap();
        let plan = plan_bump(&cargo, None, vec![commit]).unwrap();
        assert_eq!(plan.next.to_string(), "2.0.0");
    }

    fn bump_for(headers: &[&str]) -> BumpKind {
        let commits: Vec<ConventionalCommit> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| ConventionalCommit::parse_header(h, &format!("sha{i}")).unwrap())
            .collect();
        decide_bump(&commits).bump
    }

    #[test]
    fn dependency_bumps_are_a_patch_release() {
        for h in [
            "chore(deps): bump serde to 1.0.220",
            "build(deps): bump hashtrinity",
            "chore(dependencies): bump tokio",
            "deps: bump apeiron",
            "deps(apeiron): bump",
            "fix(deps): bump a, b to latest",
        ] {
            assert_eq!(bump_for(&[h]), BumpKind::Patch, "{h}");
        }
    }

    #[test]
    fn things_that_do_not_change_what_the_crate_builds_against_are_not_a_release() {
        for h in [
            "chore: tidy",
            "ci(deps): bump actions/checkout",
            "docs(deps): explain",
            "chore(release): 0.2.0",
            "test: more",
        ] {
            assert_eq!(bump_for(&[h]), BumpKind::None, "{h}");
        }
    }

    #[test]
    fn a_dependency_bump_never_outranks_a_feature_or_breaking_change() {
        assert_eq!(
            bump_for(&["chore(deps): bump x", "feat: new thing"]),
            BumpKind::Minor
        );
        assert_eq!(
            bump_for(&["chore(deps): bump x", "feat!: break"]),
            BumpKind::Major
        );
        assert_eq!(
            bump_for(&["chore(deps)!: bump x past a breaking change"]),
            BumpKind::Major
        );
    }
}

#[cfg(test)]
mod force_rule_tests {
    use super::*;

    #[test]
    fn a_forced_bump_needs_a_real_reason_and_a_reason_needs_a_force() {
        assert_eq!(forced_bump_note(None, None), Ok(None));
        assert_eq!(
            forced_bump_note(Some("major"), None),
            Err(ForceError::MissingReason)
        );
        assert_eq!(
            forced_bump_note(Some("major"), Some(" \t")),
            Err(ForceError::BlankReason)
        );
        assert_eq!(
            forced_bump_note(None, Some("why")),
            Err(ForceError::ReasonWithoutForce)
        );
        assert_eq!(
            forced_bump_note(Some("minor"), Some("  api break  "))
                .unwrap()
                .as_deref(),
            Some("forced minor bump: api break")
        );
    }
}
