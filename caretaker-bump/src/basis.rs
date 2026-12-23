//! The first-party dependency basis a release is allowed to sit on.
//!
//! Item 772, rung 2: a tag was about to be cut on a tree whose every first-party git dependency
//! was pinned by `rev`. A tag on a rev-pinned main is not a ladder rung — the release names a
//! basis nobody can name back, and every consumer of the release inherits pins that neither float
//! nor move. The owner's order (2026-12-22, quoted verbatim in the rung 2 chat): "I never want to
//! have this class of issue on any repo ever in Tasmanian cloud or webfold."
//!
//! So `caretakers-bump plan` **and** `apply` refuse a release whose first-party basis is not on
//! release tags, before anything is read or written, and the refusal names every offending
//! manifest line and its fix. There is no override flag: the registry guard has allowances for
//! *unreadable* registries; an unreleased basis is not unreadable, it is not a basis.
//!
//! The org classification lives in [`caretaker_datasource::pins`] (the same module the
//! `caretaker-pins` audit and the `Pins` gate use), so the three surfaces cannot drift apart.

use std::fmt;
use std::path::{Path, PathBuf};

use thiserror::Error;
use tracing::instrument;

use caretaker_datasource::pins::{self, GitPin, OrgClass, PinError, RefKind};

/// One first-party dependency not on a release tag, as the refusal names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offender {
    /// The manifest that declares it.
    pub manifest: PathBuf,
    /// The 1-based line of the declaration (best effort: the line naming the dependency that
    /// carries the git URL, or the nearest table header above it).
    pub line: usize,
    /// The dependency key.
    pub dep: String,
    /// The git URL.
    pub url: String,
    /// How it is pinned: `rev`, `branch`, `no ref`, or `retired` (a URL on a retired organization).
    pub kind: String,
    /// The ref value, when there is one.
    pub value: Option<String>,
    /// The fix, in `caretaker-pins`' words.
    pub fix: String,
}

impl fmt::Display for Offender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self
            .value
            .as_deref()
            .map_or_else(String::new, |v| format!(" = {}", v.get(..12).unwrap_or(v)));
        write!(
            f,
            "  {}:{}: `{}` ({}) pinned by {}{value} — fix: {fix}",
            self.manifest.display(),
            self.line,
            self.dep,
            self.url,
            self.kind,
            fix = self.fix
        )
    }
}

/// Why the release was refused: the manifests could not be read (a failure, never a pass), or
/// the first-party basis is not on release tags.
#[derive(Debug, Error)]
pub enum BasisRefusal {
    #[error("the dependency manifests could not be read, so the basis cannot be judged: {0}")]
    Scan(#[from] PinError),
    #[error(
        "refusing: this release's first-party dependency basis is not on release tags (item 772: a \
         tag on a rev- or branch-pinned basis is not a ladder rung; there is no override)\n{}",
        offenders.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
    )]
    Unreleased {
        /// Every offending pin, manifest line and fix.
        offenders: Vec<Offender>,
    },
}

impl BasisRefusal {
    /// The offending pins, when the refusal is the basis itself.
    #[must_use]
    pub fn offenders(&self) -> &[Offender] {
        match self {
            BasisRefusal::Scan(_) => &[],
            BasisRefusal::Unreleased { offenders } => offenders,
        }
    }
}

/// The pin's declaration line in its manifest text. Best effort: the line naming the dependency
/// that also carries the git URL (the common inline-table form), else the nearest per-dependency
/// table header above the URL line, else the URL line itself. This addresses an error message; it
/// is not a parser, and the manifest itself is only ever read by TOML.
fn manifest_line(text: &str, pin: &GitPin) -> usize {
    let mut declared_at: Option<usize> = None;
    let mut last_named = None;
    for (idx, line) in text.lines().enumerate() {
        let n = idx + 1;
        let trimmed = line.trim_start();
        let names_dep = (trimmed.starts_with('[') && trimmed.contains(&format!(".{}]", pin.dep)))
            || trimmed.starts_with(&format!("{} =", pin.dep))
            || trimmed.starts_with(&format!("{}=", pin.dep));
        if names_dep {
            last_named = Some(n);
        }
        if line.contains(&pin.url) {
            // A table header just above its git URL, or a multi-line inline table, still names
            // the dependency; a header from a table before this one does not.
            if let Some(d) = last_named.filter(|d| n - *d <= 12) {
                return d;
            }
            declared_at.get_or_insert(n);
        }
    }
    declared_at.unwrap_or(1)
}

/// The fix each kind of offender names. No network is used here: the release plan must not
/// depend on the remote, and `caretaker-pins apply --prefer-tags --update-lock` looks the tip up
/// when it runs.
fn offender_from(pin: &GitPin, line: usize) -> Option<Offender> {
    let (kind, fix) = match (pins::classify_org(&pin.url), &pin.kind) {
        (OrgClass::Retired, _) => (
            "retired",
            "the organization is retired: repoint the pin at the successor repository and pin it by tag; nothing under a retired organization can be released onto".to_owned(),
        ),
        (OrgClass::FirstParty, RefKind::Rev | RefKind::Branch | RefKind::Floating) => (
            match pin.kind {
                RefKind::Rev => "rev",
                RefKind::Branch => "branch",
                RefKind::Floating => "no ref",
                RefKind::Tag => "tag",
            },
            "pin it by `tag` (`caretaker-pins apply --prefer-tags --update-lock` adopts the release at the dependency's tip; release that repository first when it has none)".to_owned(),
        ),
        _ => return None,
    };
    Some(Offender {
        manifest: pin.manifest.clone(),
        line,
        dep: pin.dep.clone(),
        url: pin.url.clone(),
        kind: kind.to_owned(),
        value: pin.value.clone(),
        fix,
    })
}

/// Every first-party pin in the tree at `repo_root` that is not on a release tag. Read-only.
///
/// # Errors
/// [`PinError`] when a manifest cannot be read or parsed (a failure, never a pass).
#[instrument(err, skip_all, fields(repo_root = %repo_root.display()))]
pub fn unreleased_basis(repo_root: &Path) -> Result<Vec<Offender>, PinError> {
    let pins = pins::scan_tree(repo_root)?;
    let mut out = Vec::new();
    for pin in &pins {
        let text = std::fs::read_to_string(&pin.manifest).map_err(|e| PinError::Io {
            path: pin.manifest.display().to_string(),
            message: e.to_string(),
        })?;
        if let Some(o) = offender_from(pin, manifest_line(&text, pin)) {
            out.push(o);
        }
    }
    Ok(out)
}

/// The check `caretakers-bump plan` and `apply` run before anything else: `Ok` when the tree's
/// first-party basis is all release tags (or third-party), `Err` naming every offending manifest
/// line and its fix. There is no override.
///
/// # Errors
/// [`BasisRefusal::Scan`] when a manifest cannot be read; [`BasisRefusal::Unreleased`] naming
/// every offending pin.
#[instrument(err, skip_all, fields(repo_root = %repo_root.display()))]
pub fn refuse_unreleased_basis(repo_root: &Path) -> Result<(), BasisRefusal> {
    let offenders = unreleased_basis(repo_root)?;
    if offenders.is_empty() {
        return Ok(());
    }
    Err(BasisRefusal::Unreleased { offenders })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .status()
            .expect("git runs");
        assert!(st.success(), "git {args:?}");
    }

    /// A git repository whose manifest pins one first-party dependency by `rev`, one by `tag`,
    /// one under a retired org, one third-party by `rev`, and one first-party by no ref at all.
    fn fixture() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        git(tmp.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            r#"[package]
name = "consumer"
version = "0.1.0"

[dependencies]
by_rev = { git = "https://github.com/webfold-ai/wirefold", rev = "28d87579" }
by_tag = { git = "https://github.com/webfold-ai/apeiron", tag = "v0.2.0" }
retired = { git = "https://github.com/Ptyktos/relayfold", rev = "c8ffabe" }
third_party = { git = "https://github.com/someone-else/their-lib", rev = "abc1234" }
floating = { git = "https://github.com/webfold-ai/talon" }
"#,
        )
        .unwrap();
        git(tmp.path(), &["add", "."]);
        git(tmp.path(), &["commit", "-q", "-m", "init"]);
        tmp
    }

    /// The plan path runs this first; the refusal must name the manifest, the line and the fix.
    #[test]
    fn plan_refuses_a_rev_pinned_first_party_basis_naming_each_manifest_line() {
        let tmp = fixture();
        match refuse_unreleased_basis(tmp.path()).unwrap_err() {
            BasisRefusal::Unreleased { offenders } => {
                assert_eq!(offenders.len(), 3, "{offenders:?}");
                let rev = offenders.iter().find(|o| o.dep == "by_rev").unwrap();
                assert_eq!(rev.line, 6, "the manifest line the dependency is declared on");
                assert_eq!(rev.kind, "rev");
                assert_eq!(rev.value.as_deref(), Some("28d87579"));
                assert!(rev.fix.contains("--prefer-tags"), "{}", rev.fix);
                let retired = offenders.iter().find(|o| o.dep == "retired").unwrap();
                assert_eq!(retired.kind, "retired", "{retired:?}");
                let message = refuse_unreleased_basis(tmp.path()).unwrap_err().to_string();
                assert!(message.contains("Cargo.toml:6"), "{message}");
                assert!(message.contains("by_rev"), "{message}");
                assert!(message.contains("item 772"), "{message}");
                assert!(message.contains("no override"), "{message}");
                // The tag pin and the third-party rev are not offenders.
                assert!(!offenders.iter().any(|o| o.dep == "by_tag"));
                assert!(!offenders.iter().any(|o| o.dep == "third_party"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// A first-party dependency with no ref at all tracks the default branch — the same basis
    /// hole in its weakest form, and the refusal names it as such.
    #[test]
    fn plan_refuses_a_ref_less_first_party_pin_as_no_ref() {
        let tmp = fixture();
        match refuse_unreleased_basis(tmp.path()).unwrap_err() {
            BasisRefusal::Unreleased { offenders } => {
                let floating = offenders.iter().find(|o| o.dep == "floating").unwrap();
                assert_eq!(floating.kind, "no ref", "{floating:?}");
                assert_eq!(floating.value, None);
                assert!(floating.fix.contains("--prefer-tags"), "{}", floating.fix);
                let message = refuse_unreleased_basis(tmp.path()).unwrap_err().to_string();
                assert!(message.contains("floating"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The apply path (the binary's `apply`, `caretakerctl bump`, the release workflow) refuses
    /// inside `caretaker_bump::apply::apply` before a single byte is written.
    #[test]
    fn apply_refuses_a_rev_pinned_first_party_basis_before_anything_is_written() {
        let tmp = fixture();
        let cargo = tmp.path().join("Cargo.toml");
        let before = std::fs::read_to_string(&cargo).unwrap();
        let repo = git2::Repository::open(tmp.path()).unwrap();
        let head_before = repo.revparse_single("HEAD").unwrap().id();
        let req = crate::apply::ApplyRequest {
            repo_root: tmp.path(),
            cargo_toml: &cargo,
            changelog: &tmp.path().join("CHANGELOG.md"),
            package_name: "consumer",
            plan: crate::plan::BumpPlan {
                current: crate::version::SemVer::parse("0.1.0").unwrap(),
                next: crate::version::SemVer::parse("0.1.1").unwrap(),
                bump: crate::version::BumpKind::Patch,
                commits: Vec::new(),
                changelog: String::new(),
            },
            commits: &[],
            auto_push: false,
            sign: false,
            note: None,
            signing_key_file: None,
            registry: crate::apply::RegistryGuardOptions::default(),
            images: crate::image::ImageReleaseOptions {
                publisher: None,
                layout_dir: None,
                build_command: None,
                slot_dir: None,
            },
            crates: crate::crates::CrateReleaseOptions::default(),
        };
        let err = crate::apply::apply(req).unwrap_err();
        let crate::apply::ApplyError::UnreleasedBasis(refusal) = err else {
            panic!("expected the basis refusal, got {err:?}");
        };
        assert_eq!(refusal.offenders().len(), 3, "{refusal}");
        // Nothing was written: the checkout is byte-identical and no release commit exists.
        assert_eq!(std::fs::read_to_string(&cargo).unwrap(), before);
        assert!(!tmp.path().join("CHANGELOG.md").exists());
        assert_eq!(
            repo.revparse_single("HEAD").unwrap().id(),
            head_before,
            "nothing was committed"
        );
    }

    #[test]
    fn a_manifest_that_cannot_be_read_is_a_failure_never_a_pass() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("Cargo.toml"), "[dependencies\nbroken =").unwrap();
        assert!(matches!(
            refuse_unreleased_basis(tmp.path()).unwrap_err(),
            BasisRefusal::Scan(_)
        ));
    }

    #[test]
    fn the_line_number_follows_table_form_and_multi_line_tables() {
        let pin = |dep: &str, url: &str| GitPin {
            manifest: PathBuf::from("Cargo.toml"),
            path: vec!["dependencies".into(), dep.into()],
            dep: dep.into(),
            package: dep.into(),
            url: url.into(),
            kind: RefKind::Rev,
            value: Some("abc".into()),
        };
        let text = "[dependencies.first]\ngit = \"https://github.com/webfold-ai/wirefold\"\nrev = \"abc\"\n\n[dependencies.second]\ngit = \"https://github.com/webfold-ai/telos\"\n";
        assert_eq!(
            manifest_line(text, &pin("first", "https://github.com/webfold-ai/wirefold")),
            1
        );
        assert_eq!(
            manifest_line(text, &pin("second", "https://github.com/webfold-ai/telos")),
            5
        );
        let multi =
            "wirefold = {\n  git = \"https://github.com/webfold-ai/wirefold\",\n  rev = \"abc\",\n}\n";
        assert_eq!(
            manifest_line(multi, &pin("wirefold", "https://github.com/webfold-ai/wirefold")),
            1
        );
    }
}
