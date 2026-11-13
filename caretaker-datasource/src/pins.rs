//! Keeping `git` dependency pins current.
//!
//! The fleet's crates depend on each other through `git = "..."` dependencies pinned to a `rev`,
//! a `tag` or a `branch`. Nothing used to move those: a pin stayed where it was written until a
//! person edited it, so pins drifted behind the repositories they name, and a pin to a branch
//! that had been deleted, a repository that had been renamed, or a work branch left over from a
//! change all kept "working" until the day they did not.
//!
//! This module finds every git pin in a tree, asks each remote what it offers
//! ([`crate::gitref`]), decides what each pin should be ([`decide`], pure and tested without a
//! network), and rewrites manifests in place keeping their comments and layout ([`apply`]).
//!
//! ## The rules
//!
//! | Pin | Becomes |
//! |---|---|
//! | `rev` | the tip of the remote's default branch, or its newest semver tag when `prefer_tags` and a tag sits on that tip |
//! | `tag` (a semver) | the newest stable semver tag, when newer (a pre-release pin may move to a newer pre-release) |
//! | `branch` that looks like a work branch (`claude/…`, `ccr-…`, …) or no longer exists | the default branch |
//! | any other `branch`, or no ref at all | unchanged: it floats, and `Cargo.lock` holds the commit |
//!
//! A `rev` is compared by prefix, so a short or full SHA both match the tip. A `rev` that is not
//! at the tip is reported stale without checking whether it is an ancestor of it: that needs a
//! clone, and for a fleet that wants everything on the latest default branch the distinction
//! does not change the answer. A pin that must stay where it is goes in `exclude`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;
use toml_edit::{DocumentMut, Item, TableLike, Value};

use tracing::instrument;

use crate::gitref::{parse_tag, tag_prefix, GitRefDatasource, RemoteRefs};

/// What went wrong reading or writing a manifest.
#[derive(Debug, Error)]
pub enum PinError {
    #[error("{path}: {message}")]
    Io { path: String, message: String },
    #[error("{path}: not valid TOML: {message}")]
    Parse { path: String, message: String },
}

/// Which of `rev`/`tag`/`branch` a dependency is pinned by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Rev,
    Tag,
    Branch,
    /// A git dependency with no ref: it tracks the default branch.
    Floating,
}

impl RefKind {
    fn key(self) -> Option<&'static str> {
        match self {
            RefKind::Rev => Some("rev"),
            RefKind::Tag => Some("tag"),
            RefKind::Branch => Some("branch"),
            RefKind::Floating => None,
        }
    }
}

/// One git dependency found in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitPin {
    pub manifest: PathBuf,
    /// Where the dependency's table sits in the document, e.g. `["workspace","dependencies","x"]`.
    #[serde(skip)]
    pub path: Vec<String>,
    /// The key it is declared under.
    pub dep: String,
    /// The crate it names (`package = "..."` if renamed, otherwise `dep`).
    pub package: String,
    pub url: String,
    pub kind: RefKind,
    pub value: Option<String>,
}

/// What a pin should become.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Update {
    pub kind: RefKind,
    /// The new `rev`, `tag` or `branch` value.
    pub value: String,
    /// The commit that value names on the remote, when known. `--update-lock` passes it to
    /// `cargo update -p … --precise <commit>`, the one sanctioned way to move a locked source.
    pub commit: Option<String>,
}

/// The decision for one pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    Current,
    Stale {
        to: Update,
        why: String,
    },
    /// Tracks a branch (or the default); nothing to change.
    Floating,
    /// The remote could not be read (not found, no access, moved). Nothing is changed.
    Unreachable {
        detail: String,
    },
    Skipped {
        why: String,
    },
}

/// How pins are decided.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Convert a `rev` to the newest semver tag when one sits on the remote's tip.
    pub prefer_tags: bool,
    /// A `branch` pin starting with one of these is treated as a leftover work branch.
    pub work_branch_prefixes: Vec<String>,
    /// Dependency or package names never to touch.
    pub exclude: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            prefer_tags: false,
            work_branch_prefixes: ["claude/", "ccr-", "wip/", "tmp/", "dependabot/", "renovate/"]
                .map(str::to_owned)
                .to_vec(),
            exclude: Vec::new(),
        }
    }
}

/// The `[package].name` of the manifest at `path`, or `None` for a manifest with no `[package]`
/// (a virtual workspace root). Read with a TOML parser, so `name = 'x'`, a trailing comment, and a
/// `name` key in some other table are all handled; a line-matching `sed` gets each of them wrong.
///
/// # Errors
/// [`PinError`] if the file cannot be read or is not TOML.
#[instrument(err, skip_all, fields(manifest = %path.display()))]
pub fn package_name(path: &Path) -> Result<Option<String>, PinError> {
    let doc = read_doc(path)?;
    Ok(doc
        .as_item()
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(Item::as_str)
        .map(str::to_owned))
}

// ---------------------------------------------------------------- scanning

const DEP_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// Every git dependency declared in the manifest at `path`.
///
/// Looks in `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
/// `[workspace.dependencies]`, `[target.*.…dependencies]` and `[patch.*]`. A dependency that
/// inherits from the workspace (`workspace = true`) has no `git` key and is not reported: its
/// pin is the one in `[workspace.dependencies]`.
///
/// # Errors
/// [`PinError`] if the file cannot be read or is not TOML.
#[instrument(err, skip_all, fields(manifest = %path.display()))]
pub fn scan_manifest(path: &Path) -> Result<Vec<GitPin>, PinError> {
    let doc = read_doc(path)?;
    let mut out = Vec::new();
    let mut visit = |prefix: Vec<String>, item: &Item| {
        let Some(table) = item.as_table_like() else { return };
        for (name, dep) in table.iter() {
            if let Some(pin) = pin_from(path, &prefix, name, dep) {
                out.push(pin);
            }
        }
    };
    let root = doc.as_item();
    for t in DEP_TABLES {
        if let Some(item) = root.get(t) {
            visit(vec![t.to_owned()], item);
        }
    }
    if let Some(item) = root.get("workspace").and_then(|w| w.get("dependencies")) {
        visit(vec!["workspace".into(), "dependencies".into()], item);
    }
    if let Some(targets) = root.get("target").and_then(Item::as_table_like) {
        for (cfg, body) in targets.iter() {
            for t in DEP_TABLES {
                if let Some(item) = body.get(t) {
                    visit(vec!["target".into(), cfg.to_owned(), t.to_owned()], item);
                }
            }
        }
    }
    if let Some(patches) = root.get("patch").and_then(Item::as_table_like) {
        for (source, body) in patches.iter() {
            visit(vec!["patch".into(), source.to_owned()], body);
        }
    }
    Ok(out)
}

fn pin_from(manifest: &Path, prefix: &[String], name: &str, dep: &Item) -> Option<GitPin> {
    let table = dep.as_table_like()?;
    let url = table.get("git")?.as_str()?.to_owned();
    let pick = |k: &str| table.get(k).and_then(Item::as_str).map(str::to_owned);
    let (kind, value) = match (pick("rev"), pick("tag"), pick("branch")) {
        (Some(v), _, _) => (RefKind::Rev, Some(v)),
        (None, Some(v), _) => (RefKind::Tag, Some(v)),
        (None, None, Some(v)) => (RefKind::Branch, Some(v)),
        _ => (RefKind::Floating, None),
    };
    let mut path = prefix.to_vec();
    path.push(name.to_owned());
    Some(GitPin {
        manifest: manifest.to_path_buf(),
        path,
        dep: name.to_owned(),
        package: pick("package").unwrap_or_else(|| name.to_owned()),
        url,
        kind,
        value,
    })
}

/// Every git dependency in every `Cargo.toml` under `root` (skipping `target`, `.git`,
/// `node_modules` and `vendor`).
///
/// # Errors
/// [`PinError`] on the first manifest that cannot be read or parsed.
#[instrument(err, skip_all, fields(root = %root.display()))]
pub fn scan_tree(root: &Path) -> Result<Vec<GitPin>, PinError> {
    let mut manifests = Vec::new();
    collect_manifests(root, &mut manifests)?;
    manifests.sort();
    let mut pins = Vec::new();
    for m in manifests {
        pins.extend(scan_manifest(&m)?);
    }
    Ok(pins)
}

fn collect_manifests(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), PinError> {
    let io = |e: std::io::Error| PinError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    };
    for entry in std::fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type().map_err(io)?.is_dir() {
            if !matches!(name.as_ref(), "target" | ".git" | "node_modules" | "vendor") {
                collect_manifests(&path, out)?;
            }
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
    Ok(())
}

fn read_doc(path: &Path) -> Result<DocumentMut, PinError> {
    let text = std::fs::read_to_string(path).map_err(|e| PinError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    text.parse::<DocumentMut>().map_err(|e| PinError::Parse {
        path: path.display().to_string(),
        message: e.to_string(),
    })
}

// ---------------------------------------------------------------- deciding

fn sha_matches(pin: &str, head: &str) -> bool {
    let (a, b) = (pin.to_ascii_lowercase(), head.to_ascii_lowercase());
    !a.is_empty() && (b.starts_with(&a) || a.starts_with(&b))
}

fn is_excluded(pin: &GitPin, policy: &Policy) -> bool {
    policy.exclude.iter().any(|x| x == &pin.dep || x == &pin.package)
}

/// What `pin` should become given what its remote offers. Pure.
#[must_use]
pub fn decide(pin: &GitPin, refs: &RemoteRefs, policy: &Policy) -> Verdict {
    if is_excluded(pin, policy) {
        return Verdict::Skipped {
            why: "excluded".into(),
        };
    }
    let value = pin.value.as_deref().unwrap_or("");
    match pin.kind {
        RefKind::Floating => Verdict::Floating,
        RefKind::Branch => {
            let work = policy
                .work_branch_prefixes
                .iter()
                .any(|p| value.starts_with(p.as_str()));
            let gone = !refs.branches.contains_key(value);
            match (&refs.head_branch, work || gone) {
                (Some(default), true) if default != value => Verdict::Stale {
                    to: Update {
                        kind: RefKind::Branch,
                        value: default.clone(),
                        commit: refs.branches.get(default).cloned().or_else(|| refs.head.clone()),
                    },
                    why: if work {
                        format!("`{value}` is a work branch, not a release line")
                    } else {
                        format!("branch `{value}` no longer exists")
                    },
                },
                _ => Verdict::Floating,
            }
        }
        RefKind::Tag => {
            let Some(current) = parse_tag(value) else {
                return Verdict::Skipped {
                    why: format!("tag `{value}` is not a semver"),
                };
            };
            // Only this pin's own line of releases: a package-scoped pin (`foo-v1.0.0`) must never be
            // offered another package's tag just because its version is higher.
            match refs.semver_tags_in(tag_prefix(value), current.is_pre()).pop() {
                Some((latest, tag)) if latest > current => Verdict::Stale {
                    to: Update {
                        commit: refs.tags.get(&tag).cloned(),
                        kind: RefKind::Tag,
                        value: tag,
                    },
                    why: format!("{current} -> {latest}"),
                },
                _ => Verdict::Current,
            }
        }
        RefKind::Rev => {
            let Some(head) = refs.head.as_deref() else {
                return Verdict::Skipped {
                    why: "the remote has no HEAD".into(),
                };
            };
            if policy.prefer_tags {
                // A rev names no package, so only unscoped release tags (`v1.2.3`, `1.2.3`) are
                // candidates: converting to `foo-v1.2.3` would be a guess about which package.
                let mut candidates = refs.semver_tags_in("v", false);
                candidates.extend(refs.semver_tags_in("", false));
                candidates.sort_by(|a, b| a.0.cmp(&b.0));
                let at_head = candidates
                    .into_iter()
                    .rev()
                    .find(|(_, tag)| refs.tags.get(tag).is_some_and(|sha| sha_matches(sha, head)));
                if let Some((v, tag)) = at_head {
                    return Verdict::Stale {
                        to: Update {
                            commit: Some(head.to_owned()),
                            kind: RefKind::Tag,
                            value: tag,
                        },
                        why: format!("pinned by commit; release {v} is at the tip"),
                    };
                }
            }
            if sha_matches(value, head) {
                Verdict::Current
            } else {
                let branch = refs.head_branch.as_deref().unwrap_or("HEAD");
                Verdict::Stale {
                    to: Update {
                        kind: RefKind::Rev,
                        value: head.to_owned(),
                        commit: Some(head.to_owned()),
                    },
                    why: format!("{} is not the tip of `{branch}`", value.get(..7).unwrap_or(value)),
                }
            }
        }
    }
}

/// Look up every distinct remote once and decide every pin.
///
/// Excluded pins are skipped **before** any lookup: an excluded dependency (typically a private
/// one this tool should not touch) is never contacted, so its remote being unreachable cannot
/// turn a clean check into a failure. The lookups are composed with `join_all` and run on the
/// caller's executor; nothing is spawned here (`AGENTS.md`: only the daemon schedules work).
pub async fn resolve(
    pins: Vec<GitPin>,
    source: &GitRefDatasource,
    policy: &Policy,
) -> Vec<(GitPin, Verdict)> {
    let urls: std::collections::BTreeSet<&String> = pins
        .iter()
        .filter(|p| !is_excluded(p, policy))
        .map(|p| &p.url)
        .collect();
    let lookups = urls.into_iter().map(|url| async move {
        (
            url.clone(),
            source.ls_remote(url).await.map_err(|e| e.to_string()),
        )
    });
    let remotes: BTreeMap<String, Result<RemoteRefs, String>> =
        futures::future::join_all(lookups).await.into_iter().collect();
    pins.into_iter()
        .map(|pin| {
            let verdict = if is_excluded(&pin, policy) {
                Verdict::Skipped {
                    why: "excluded".into(),
                }
            } else {
                match remotes.get(&pin.url) {
                    Some(Ok(refs)) => decide(&pin, refs, policy),
                    Some(Err(detail)) => Verdict::Unreachable {
                        detail: detail.clone(),
                    },
                    None => Verdict::Unreachable {
                        detail: "lookup did not complete".into(),
                    },
                }
            };
            (pin, verdict)
        })
        .collect()
}

// ---------------------------------------------------------------- applying

fn item_at_mut<'a>(doc: &'a mut DocumentMut, path: &[String]) -> Option<&'a mut Item> {
    let mut cur: &mut Item = doc.as_item_mut();
    for key in path {
        cur = cur.get_mut(key.as_str())?;
    }
    Some(cur)
}

/// Replace a string value keeping its surrounding whitespace and trailing comment.
fn set_str(table: &mut dyn TableLike, key: &str, new: &str) {
    let decor = table.get(key).and_then(Item::as_value).map(|v| v.decor().clone());
    let mut value = Value::from(new);
    if let Some(d) = decor {
        *value.decor_mut() = d;
    }
    table.insert(key, Item::Value(value));
}

/// Write every [`Verdict::Stale`] into its manifest, leaving everything else in the file as it
/// was. Returns the manifests that changed.
///
/// # Errors
/// [`PinError`] if a manifest cannot be read, parsed or written.
#[instrument(err, skip_all)]
pub fn apply(plan: &[(GitPin, Verdict)]) -> Result<Vec<PathBuf>, PinError> {
    let mut by_manifest: BTreeMap<&Path, Vec<(&GitPin, &Update)>> = BTreeMap::new();
    for (pin, verdict) in plan {
        if let Verdict::Stale { to, .. } = verdict {
            by_manifest
                .entry(pin.manifest.as_path())
                .or_default()
                .push((pin, to));
        }
    }
    let mut changed = Vec::new();
    for (manifest, edits) in by_manifest {
        let mut doc = read_doc(manifest)?;
        for (pin, to) in edits {
            let Some(item) = item_at_mut(&mut doc, &pin.path) else {
                continue; // the file changed under us; leave it alone
            };
            let Some(key) = to.kind.key() else { continue };
            let existed = item.as_table_like().is_some_and(|t| t.contains_key(key));
            let Some(table) = item.as_table_like_mut() else {
                continue;
            };
            set_str(table, key, &to.value);
            for other in ["rev", "tag", "branch"] {
                if other != key {
                    table.remove(other);
                }
            }
            // A newly added key lands after the others with whatever spacing the previous last
            // value carried; normalise just this inline table so it reads `{ a, b, tag = ".." }`.
            // (Comments after the table belong to the outer value and are untouched.)
            if !existed {
                if let Some(inline) = item.as_value_mut().and_then(Value::as_inline_table_mut) {
                    inline.fmt();
                }
            }
        }
        let text = doc.to_string();
        if std::fs::read_to_string(manifest).map_or(true, |old| old != text) {
            std::fs::write(manifest, text).map_err(|e| PinError::Io {
                path: manifest.display().to_string(),
                message: e.to_string(),
            })?;
            changed.push(manifest.to_path_buf());
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn refs() -> RemoteRefs {
        RemoteRefs {
            head: Some("1111111111111111111111111111111111111111".into()),
            head_branch: Some("main".into()),
            branches: BTreeMap::from([
                ("main".into(), "1111111111111111111111111111111111111111".into()),
                (
                    "claude/work".into(),
                    "2222222222222222222222222222222222222222".into(),
                ),
                (
                    "release".into(),
                    "3333333333333333333333333333333333333333".into(),
                ),
            ]),
            tags: BTreeMap::from([
                ("v0.1.0".into(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                ("v0.2.0".into(), "1111111111111111111111111111111111111111".into()),
                (
                    "v0.10.0-rc.1".into(),
                    "4444444444444444444444444444444444444444".into(),
                ),
            ]),
        }
    }

    fn pin(kind: RefKind, value: Option<&str>) -> GitPin {
        GitPin {
            manifest: "Cargo.toml".into(),
            path: vec!["dependencies".into(), "dep".into()],
            dep: "dep".into(),
            package: "dep".into(),
            url: "u".into(),
            kind,
            value: value.map(str::to_owned),
        }
    }

    #[test]
    fn rev_behind_head_moves_to_head() {
        let v = decide(
            &pin(RefKind::Rev, Some("92a88636ab0e59ffe366ace07c019cd1f35a0bfa")),
            &refs(),
            &Policy::default(),
        );
        match v {
            Verdict::Stale { to, .. } => {
                assert_eq!(to.kind, RefKind::Rev);
                assert_eq!(to.value, "1111111111111111111111111111111111111111");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rev_at_head_is_current_by_full_or_short_sha() {
        for r in [
            "1111111111111111111111111111111111111111",
            "1111111",
            "1111111111111111111111111111111111111111".to_uppercase().as_str(),
        ] {
            assert_eq!(
                decide(&pin(RefKind::Rev, Some(r)), &refs(), &Policy::default()),
                Verdict::Current,
                "{r}"
            );
        }
    }

    #[test]
    fn an_empty_rev_is_never_current() {
        assert!(matches!(
            decide(&pin(RefKind::Rev, Some("")), &refs(), &Policy::default()),
            Verdict::Stale { .. }
        ));
    }

    #[test]
    fn prefer_tags_converts_a_rev_when_a_release_is_at_the_tip() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        // Converts even a rev that is already at the tip: the point is to stop pinning by commit.
        for r in ["1111111", "92a8863"] {
            match decide(&pin(RefKind::Rev, Some(r)), &refs(), &policy) {
                Verdict::Stale { to, .. } => {
                    assert_eq!((to.kind, to.value.as_str()), (RefKind::Tag, "v0.2.0"))
                }
                other => panic!("{other:?}"),
            }
        }
        // No release at the tip: stays a rev at the tip.
        let mut r = refs();
        r.tags.remove("v0.2.0");
        match decide(&pin(RefKind::Rev, Some("92a8863")), &r, &policy) {
            Verdict::Stale { to, .. } => assert_eq!(to.kind, RefKind::Rev),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tag_moves_to_the_newest_stable_and_numerically() {
        match decide(&pin(RefKind::Tag, Some("v0.1.0")), &refs(), &Policy::default()) {
            // v0.10.0-rc.1 is newer than v0.2.0 but is a pre-release: not a target for a stable pin.
            Verdict::Stale { to, .. } => assert_eq!(to.value, "v0.2.0"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            decide(&pin(RefKind::Tag, Some("v0.2.0")), &refs(), &Policy::default()),
            Verdict::Current
        );
    }

    #[test]
    fn a_prerelease_pin_may_move_to_a_newer_prerelease_but_a_stable_pin_never_downgrades() {
        match decide(
            &pin(RefKind::Tag, Some("v0.3.0-rc.1")),
            &refs(),
            &Policy::default(),
        ) {
            Verdict::Stale { to, .. } => assert_eq!(to.value, "v0.10.0-rc.1"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            decide(&pin(RefKind::Tag, Some("v9.0.0")), &refs(), &Policy::default()),
            Verdict::Current
        );
    }

    #[test]
    fn a_non_semver_tag_is_skipped_not_guessed() {
        assert!(matches!(
            decide(&pin(RefKind::Tag, Some("nightly")), &refs(), &Policy::default()),
            Verdict::Skipped { .. }
        ));
    }

    #[test]
    fn work_branches_and_vanished_branches_move_to_the_default() {
        for b in [
            "claude/confident-hamilton-u5lcc4",
            "ccr-abc123",
            "claude/work",
            "deleted-long-ago",
        ] {
            match decide(&pin(RefKind::Branch, Some(b)), &refs(), &Policy::default()) {
                Verdict::Stale { to, .. } => {
                    assert_eq!((to.kind, to.value.as_str()), (RefKind::Branch, "main"), "{b}")
                }
                other => panic!("{b}: {other:?}"),
            }
        }
        // A real, existing branch that is not a work branch floats.
        assert_eq!(
            decide(
                &pin(RefKind::Branch, Some("release")),
                &refs(),
                &Policy::default()
            ),
            Verdict::Floating
        );
        assert_eq!(
            decide(&pin(RefKind::Branch, Some("main")), &refs(), &Policy::default()),
            Verdict::Floating
        );
        assert_eq!(
            decide(&pin(RefKind::Floating, None), &refs(), &Policy::default()),
            Verdict::Floating
        );
    }

    #[test]
    fn exclude_matches_the_key_or_the_package_name() {
        let mut p = pin(RefKind::Rev, Some("92a8863"));
        p.package = "real-name".into();
        for x in ["dep", "real-name"] {
            let policy = Policy {
                exclude: vec![x.into()],
                ..Policy::default()
            };
            assert!(
                matches!(decide(&p, &refs(), &policy), Verdict::Skipped { .. }),
                "{x}"
            );
        }
    }

    #[test]
    fn a_remote_with_no_head_is_skipped() {
        let empty = RemoteRefs::default();
        assert!(matches!(
            decide(&pin(RefKind::Rev, Some("abc")), &empty, &Policy::default()),
            Verdict::Skipped { .. }
        ));
    }

    #[test]
    fn a_package_scoped_tag_pin_never_moves_onto_another_packages_release() {
        let mut r = refs();
        r.tags.clear();
        for (t, c) in [("foo-v1.0.0", "a"), ("foo-v1.1.0", "b"), ("bar-v9.0.0", "c")] {
            r.tags.insert(t.into(), c.repeat(40));
        }
        match decide(&pin(RefKind::Tag, Some("foo-v1.0.0")), &r, &Policy::default()) {
            Verdict::Stale { to, .. } => assert_eq!(to.value, "foo-v1.1.0", "not bar-v9.0.0"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            decide(&pin(RefKind::Tag, Some("foo-v1.1.0")), &r, &Policy::default()),
            Verdict::Current
        );
    }

    #[test]
    fn converting_a_rev_to_a_tag_only_considers_unscoped_release_tags() {
        let mut r = refs();
        r.tags.clear();
        // The tip carries only a package-scoped tag: a rev names no package, so do not guess one.
        r.tags.insert(
            "foo-v1.0.0".into(),
            "1111111111111111111111111111111111111111".into(),
        );
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        match decide(&pin(RefKind::Rev, Some("92a8863")), &r, &policy) {
            Verdict::Stale { to, .. } => assert_eq!(to.kind, RefKind::Rev),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_update_carries_the_commit_it_names() {
        match decide(&pin(RefKind::Tag, Some("v0.1.0")), &refs(), &Policy::default()) {
            Verdict::Stale { to, .. } => assert_eq!(
                to.commit.as_deref(),
                Some("1111111111111111111111111111111111111111")
            ),
            other => panic!("{other:?}"),
        }
        match decide(&pin(RefKind::Rev, Some("92a8863")), &refs(), &Policy::default()) {
            Verdict::Stale { to, .. } => assert_eq!(
                to.commit.as_deref(),
                Some("1111111111111111111111111111111111111111")
            ),
            other => panic!("{other:?}"),
        }
        match decide(
            &pin(RefKind::Branch, Some("claude/work")),
            &refs(),
            &Policy::default(),
        ) {
            Verdict::Stale { to, .. } => assert_eq!(
                to.commit.as_deref(),
                Some("1111111111111111111111111111111111111111")
            ),
            other => panic!("{other:?}"),
        }
    }
}

#[cfg(test)]
mod e2e {
    //! Real git repositories on disk: scan, resolve and apply together.
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// A repo with `v0.1.0` (lightweight) on c1 and an annotated `v0.2.0` on c2 = HEAD of `main`,
    /// plus a leftover `claude/work` branch. Returns (path, c1, c2).
    fn remote(root: &Path) -> (PathBuf, String, String) {
        let dir = root.join("remote");
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("f"), "1").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "one"]);
        git(&dir, &["tag", "v0.1.0"]);
        let c1 = git(&dir, &["rev-parse", "HEAD"]);
        git(&dir, &["branch", "claude/work"]);
        std::fs::write(dir.join("f"), "2").unwrap();
        git(&dir, &["commit", "-q", "-am", "two"]);
        git(&dir, &["tag", "-a", "v0.2.0", "-m", "release"]);
        let c2 = git(&dir, &["rev-parse", "HEAD"]);
        (dir, c1, c2)
    }

    const MANIFEST: &str = r#"[package]
name = "consumer"
version = "0.1.0"

[dependencies]
# pinned by commit
by_rev = { git = "URL", rev = "92a88636ab0e59ffe366ace07c019cd1f35a0bfa", features = ["x"] } # keep me
by_tag = { git = "URL", tag = "v0.1.0" }
renamed = { package = "real", git = "URL", branch = "claude/confident-hamilton-u5lcc4" }
floating = { git = "URL" }
local = { path = "../elsewhere" }
from_registry = "1"
gone = { git = "/nonexistent/repo", rev = "abc1234" }

[dev-dependencies.dev_table]
git = "URL"
rev = "deadbee"

[workspace.dependencies]
ws = { git = "URL", rev = "0000000" }

[target.'cfg(unix)'.dependencies]
unixy = { git = "URL", tag = "v0.1.0" }

[patch."https://example.com/x"]
patched = { git = "URL", rev = "1234567" }
"#;

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, String, String) {
        let tmp = tempfile::tempdir().unwrap();
        let (remote, c1, c2) = remote(tmp.path());
        let manifest = tmp.path().join("Cargo.toml");
        std::fs::write(&manifest, MANIFEST.replace("URL", remote.to_str().unwrap())).unwrap();
        (tmp, remote, manifest, c1, c2)
    }

    #[test]
    fn scan_finds_every_git_pin_and_only_those() {
        let (_t, _r, manifest, _c1, _c2) = setup();
        let pins = scan_manifest(&manifest).unwrap();
        let names: Vec<&str> = pins.iter().map(|p| p.dep.as_str()).collect();
        assert_eq!(
            names,
            [
                "by_rev",
                "by_tag",
                "renamed",
                "floating",
                "gone",
                "dev_table",
                "ws",
                "unixy",
                "patched"
            ],
            "local path and registry deps are not git pins"
        );
        let renamed = pins.iter().find(|p| p.dep == "renamed").unwrap();
        assert_eq!(renamed.package, "real");
        assert_eq!(renamed.kind, RefKind::Branch);
        assert_eq!(
            pins.iter().find(|p| p.dep == "floating").unwrap().kind,
            RefKind::Floating
        );
    }

    #[tokio::test]
    async fn resolve_and_apply_bump_pins_keeping_formatting() {
        let (_t, remote, manifest, c1, c2) = setup();
        let plan = resolve(
            scan_manifest(&manifest).unwrap(),
            &GitRefDatasource::new(),
            &Policy::default(),
        )
        .await;
        let verdict = |name: &str| plan.iter().find(|(p, _)| p.dep == name).unwrap().1.clone();

        assert!(
            matches!(verdict("gone"), Verdict::Unreachable { .. }),
            "an unreadable remote is reported, not guessed"
        );
        assert_eq!(verdict("floating"), Verdict::Floating);

        let changed = apply(&plan).unwrap();
        assert_eq!(changed, vec![manifest.clone()]);
        let after = std::fs::read_to_string(&manifest).unwrap();

        // Everything we did not decide to change is byte-for-byte as written, including the
        // comments and the inline-table layout.
        assert!(after.contains("# pinned by commit\n"));
        assert!(
            after.contains(&format!("rev = \"{c2}\", features = [\"x\"] }} # keep me")),
            "{after}"
        );
        assert!(
            after.contains("floating = { git = \"") && after.contains("local = { path = \"../elsewhere\" }")
        );
        assert!(
            after.contains("gone = { git = \"/nonexistent/repo\", rev = \"abc1234\" }"),
            "unreachable left untouched"
        );
        // by_tag v0.1.0 -> v0.2.0, the leftover work branch -> main.
        assert!(
            after.contains("by_tag = { git = ") && after.contains("tag = \"v0.2.0\" }"),
            "{after}"
        );
        assert!(after.contains("branch = \"main\" }"), "{after}");
        assert!(!after.contains("claude/confident"));
        // Table-form, workspace, target and patch deps all moved to the tip.
        assert!(after.matches(&format!("rev = \"{c2}\"")).count() >= 4, "{after}");
        let _ = (remote, c1);

        // Re-scanning shows the new pins, and a second pass changes nothing.
        let again = resolve(
            scan_manifest(&manifest).unwrap(),
            &GitRefDatasource::new(),
            &Policy::default(),
        )
        .await;
        assert!(
            again.iter().all(|(_, v)| !matches!(v, Verdict::Stale { .. })),
            "{again:?}"
        );
        assert!(apply(&again).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(&manifest).unwrap(), after);
    }

    #[tokio::test]
    async fn prefer_tags_rewrites_a_rev_into_a_tag() {
        let (_t, remote, manifest, _c1, _c2) = setup();
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let plan = resolve(
            scan_manifest(&manifest).unwrap(),
            &GitRefDatasource::new(),
            &policy,
        )
        .await;
        apply(&plan).unwrap();
        let after = std::fs::read_to_string(&manifest).unwrap();
        let by_rev = after.lines().find(|l| l.starts_with("by_rev")).unwrap();
        // The rev became a tag, the other keys and the trailing comment survived, and the
        // spacing is clean.
        let want = format!(
            "by_rev = {{ git = \"{}\", features = [\"x\"], tag = \"v0.2.0\" }} # keep me",
            remote.display()
        );
        assert_eq!(by_rev, want);
    }

    #[test]
    fn scan_tree_walks_subdirectories_and_skips_target() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["a", "b/c", "target/debug", "node_modules/x"] {
            std::fs::create_dir_all(tmp.path().join(d)).unwrap();
            std::fs::write(
                tmp.path().join(d).join("Cargo.toml"),
                "[dependencies]\nx = { git = \"u\", rev = \"1\" }\n",
            )
            .unwrap();
        }
        let pins = scan_tree(tmp.path()).unwrap();
        assert_eq!(pins.len(), 2, "{pins:?}");
    }

    #[test]
    fn a_broken_manifest_is_an_error_naming_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("Cargo.toml");
        std::fs::write(&p, "[dependencies\nx =").unwrap();
        let e = scan_manifest(&p).unwrap_err().to_string();
        assert!(e.contains("Cargo.toml"), "{e}");
    }

    #[tokio::test]
    async fn an_excluded_pin_is_skipped_without_contacting_its_remote() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("Cargo.toml");
        std::fs::write(
            &manifest,
            "[dependencies]\nprivate = { git = \"/nonexistent/private\", rev = \"abc1234\" }\nother = { git = \"/nonexistent/other\", rev = \"def5678\" }\n",
        )
        .unwrap();
        let policy = Policy {
            exclude: vec!["private".into()],
            ..Policy::default()
        };
        let plan = resolve(
            scan_manifest(&manifest).unwrap(),
            &GitRefDatasource::new(),
            &policy,
        )
        .await;
        let v = |n: &str| plan.iter().find(|(p, _)| p.dep == n).unwrap().1.clone();
        assert!(
            matches!(v("private"), Verdict::Skipped { .. }),
            "an excluded, unreachable remote is skipped, not unreachable"
        );
        assert!(
            matches!(v("other"), Verdict::Unreachable { .. }),
            "a non-excluded one still reports"
        );
    }

    #[test]
    fn the_package_name_comes_from_a_toml_parser() {
        let tmp = tempfile::tempdir().unwrap();
        let name = |body: &str| {
            let p = tmp.path().join("Cargo.toml");
            std::fs::write(&p, body).unwrap();
            package_name(&p).unwrap()
        };
        assert_eq!(
            name("[package]\nname = \"consumer\"\n").as_deref(),
            Some("consumer")
        );
        assert_eq!(
            name("[package]\nname = 'consumer'\n").as_deref(),
            Some("consumer"),
            "single quotes"
        );
        assert_eq!(
            name("[package]\nname = \"consumer\" # \"display name\"\n").as_deref(),
            Some("consumer"),
            "trailing comment"
        );
        assert_eq!(
            name("[dependencies]\nname = \"x\"\n[package]\nname = \"real\"\n").as_deref(),
            Some("real"),
            "another table's name key"
        );
        assert_eq!(
            name("[workspace]\nmembers = [\"a\"]\n"),
            None,
            "a virtual workspace root has none"
        );
    }
}
