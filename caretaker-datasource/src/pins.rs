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
//! | `rev` | the tip of the remote's default branch, or its newest semver tag when `prefer_tags` and a tag
//! sits on that tip; with `prefer_tags` and no tag there, a `branch` pin on the default branch |
//! | `tag` (a semver) | the newest stable semver tag, when newer (a pre-release pin may move to a newer pre-release) |
//! | `branch` that looks like a work branch (`claude/…`, `ccr-…`, …) or no longer exists | the default branch |
//! | any other `branch`, or no ref at all | unchanged: it floats, and `Cargo.lock` holds the commit |
//! | any other `branch`, or no ref at all, under `prefer_tags` | the newest stable semver tag that names **the same commit**, when there is one |
//!
//! A `rev` is compared by prefix, so a short or full SHA both match the tip. A `rev` that is not
//! at the tip is reported stale without checking whether it is an ancestor of it: that needs a
//! clone, and for a fleet that wants everything on the latest default branch the distinction
//! does not change the answer. A pin that must stay where it is goes in `exclude`.
//!
//! ## The first-party basis
//!
//! An organization decides what a pin is allowed to say ([`orgs`], [`classify_org`]). A dependency
//! under a first-party org (`webfold-ai`, `Tasmanian-Cloud`) is part of the consuming tree's basis,
//! and is releasable only when pinned by `tag`: a first-party pin by `rev` or `branch` is
//! [`Verdict::UnreleasedBasis`] — including one the old rules passed (`Current` at the remote tip,
//! a live branch, or a `Stale` at a commit that is not a release), because a tag cut on top of it
//! is not a ladder rung (the item 772 class). A URL under a retired org (`Ptyktos`, the archived
//! pre-webfold basis) is [`Verdict::RetiredOrg`] whatever its ref, even under `exclude`, and its
//! remote is never contacted. Third-party pins keep the policy they always had: a `rev` there is
//! still allowed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;
use thiserror::Error;
use toml_edit::{DocumentMut, Item, TableLike, Value};

use tracing::instrument;

use crate::gitref::{parse_tag, tag_prefix, GitRefDatasource, RemoteRefs};
use caretaker_cargo::SemVer;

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
    /// Not changed because the lockfile shows another git crate in the graph pins the same source:
    /// moving this pin alone would compile two copies of it (`Table<K, V>` from one would not be the
    /// `Table<K, V>` of the other). Bump the crate that pins it first.
    Held {
        why: String,
    },
    /// The remote could not be read (not found, no access, moved). Nothing is changed.
    Unreachable {
        detail: String,
    },
    Skipped {
        why: String,
    },
    /// A first-party dependency is not pinned by a release tag: a `rev`, a `branch`, or no ref
    /// at all names a basis that is not a release, and a tag cut on top of it is not a ladder
    /// rung — a tag on a rev-pinned main is the item 772 class. Not [`Verdict::Stale`] even when
    /// the pin also sits behind the remote's tip: the fix is the release, not another commit hash.
    UnreleasedBasis {
        /// The fix: the release to adopt with `caretaker-pins apply --prefer-tags --update-lock`,
        /// or "release this repository first" when the dependency's tip carries none.
        fix: String,
    },
    /// The git URL is under a retired organization (the archived pre-webfold basis): the pin
    /// points at a dead basis whatever its ref, and nothing the remote offers can fix it.
    RetiredOrg {
        /// The retired organization the URL is under.
        org: String,
    },
}

/// The organizations a git URL can belong to: the fleet's own basis, a retired org, or anything
/// else (third-party, whose pins keep the policy they always had).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgClass {
    /// `github.com/webfold-ai/*` or `github.com/Tasmanian-Cloud/*`: this fleet's own code. A
    /// dependency under one of these orgs is part of the consuming tree's basis, and is
    /// releasable only when pinned by `tag`.
    FirstParty,
    /// An organization retired by policy. `github.com/Ptyktos/*` is the archived pre-webfold
    /// basis the tag ladder migrated off (2026-12, Orca item 426). The organization and its
    /// repositories still resolve on GitHub — `gh api orgs/Ptyktos` answers, and
    /// `Ptyktos/relayfold` reaches its successor by rename redirect — so "no longer exists"
    /// would be false; what is retired is the right to release onto it. The renames that emptied
    /// the org are recorded in this repository's `CHANGELOG.md` (`59197bd`, "rename Ptyktos to
    /// Webfold across docs, code identifiers and URLs"; `4b7f923`, "rev- and tag-pinned git
    /// sources name webfold-ai, not Ptyktos"). Its repositories are frozen, and a pin under it
    /// fails the audit whatever its ref.
    Retired,
    /// Any other org or host: not this fleet's basis.
    Other,
}

/// The organizations whose repositories are the fleet's own basis, and the ones that are retired.
///
/// First-party is a property of the URL's organization, not of the crate: every repository these
/// two orgs publish is part of the fleet, known or not. Matching is by organization so a newly
/// created repo under a first-party org is first-party from its first commit.
pub mod orgs {
    /// Repositories under these GitHub orgs are first-party. Compare case-insensitively: GitHub
    /// org names are not case-sensitive.
    pub const FIRST_PARTY: [&str; 2] = ["webfold-ai", "Tasmanian-Cloud"];

    /// Organizations retired by policy. `Ptyktos` is the archived pre-webfold basis the tag
    /// ladder migrated off (2026-12, Orca item 426; the renames are recorded in `CHANGELOG.md`,
    /// `59197bd` and `4b7f923` — the organization still resolves on GitHub, retired is not
    /// deleted); its repositories are frozen, so a pin under it names a basis nobody can update.
    pub const RETIRED: [&str; 1] = ["Ptyktos"];
}

/// The GitHub organization a git URL is under, as written in the URL, or `None` when the URL does
/// not name a GitHub repository. `https://`, `git+https://`, `ssh://` and the scp-like
/// `git@github.com:org/repo` forms all resolve; a URL on another host does not.
#[must_use]
pub fn org_of(url: &str) -> Option<String> {
    let u = normalize_url(url);
    let after_scheme = u.split_once("://").map_or(u.as_str(), |(_, r)| r);
    // The authority ends at the first `/`; at a `:` it ends there too, unless what follows reads
    // like a port (`host:8443/…`) rather than an scp-like path (`git@github.com:org/repo`).
    let (authority, path) = match after_scheme.find(['/', ':']) {
        Some(i) if after_scheme.as_bytes()[i] == b':' => {
            let after = &after_scheme[i + 1..];
            let port_like = after
                .split('/')
                .next()
                .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()));
            if port_like {
                let (_, rest) = after.split_once('/')?;
                (&after_scheme[..i], rest)
            } else {
                (&after_scheme[..i], after)
            }
        }
        Some(i) => (&after_scheme[..i], &after_scheme[i + 1..]),
        None => return None,
    };
    let host = authority.rsplit('@').next()?;
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let org = path.split('/').next().unwrap_or_default();
    if org.is_empty() {
        return None;
    }
    Some(org.to_owned())
}

/// Which class of organization `url` belongs to ([`OrgClass::FirstParty`], [`OrgClass::Retired`] or
/// [`OrgClass::Other`]).
#[must_use]
pub fn classify_org(url: &str) -> OrgClass {
    match org_of(url) {
        Some(org) if orgs::RETIRED.iter().any(|r| r.eq_ignore_ascii_case(&org)) => OrgClass::Retired,
        Some(org) if orgs::FIRST_PARTY.iter().any(|f| f.eq_ignore_ascii_case(&org)) => OrgClass::FirstParty,
        _ => OrgClass::Other,
    }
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

/// Every git dependency in every `Cargo.toml` under `root` (skipping `target`, `.git`, `.caretaker`,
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
        // A scaffold template (`{{CRATE_NAME}} = { path = ".." }`) is not a manifest cargo reads.
        // Any other manifest that does not parse is an error: skipping it would hide its pins.
        if is_template(&m) {
            continue;
        }
        pins.extend(scan_manifest(&m)?);
    }
    Ok(pins)
}

/// A manifest with `{{placeholder}}` template syntax, which is a file to be rendered, not TOML.
fn is_template(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .is_ok_and(|text| text.contains("{{") && text.parse::<DocumentMut>().is_err())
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
            if !matches!(
                name.as_ref(),
                "target" | ".git" | ".caretaker" | "node_modules" | "vendor"
            ) {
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

/// The release a `branch` (or ref-less) pin can be replaced by: the newest stable semver tag that
/// names **the same commit** the pin resolves to now.
///
/// Only that commit is offered, and the restriction is the point. A tag *behind* the branch would move
/// a consumer onto an older tree — a silent downgrade that no build would complain about — and a tag
/// *ahead* of it names a commit this pin does not build, so adopting it would be a different change
/// pretending to be a tidy-up. A release cut from the branch's tip satisfies the test, which is what
/// `fleet-release.sh` and `release-on-main.yml` do; anything else leaves the pin floating until the two
/// agree.
///
/// The namespace is the package's own when the repository versions packages separately
/// (`foo-v1.2.3`), else the plain `v1.2.3`. Pre-releases are never offered: promoting onto an `-rc` is
/// not what a fleet wants by default.
fn promote_to_release(pin: &GitPin, refs: &RemoteRefs, at: Option<&str>) -> Option<(Update, String)> {
    let at = at?;
    // The package's own line of releases wins; the plain `v…` line is the fallback for a repository
    // that versions one package or uses unscoped tags.
    let mut chosen: Option<String> = None;
    for namespace in [format!("{}-v", pin.package), "v".to_owned()] {
        let mut best: Option<(SemVer, String)> = None;
        for (version, tag) in refs.semver_tags_in(&namespace, false) {
            if refs.tags.get(&tag).is_none_or(|commit| commit != at) {
                continue;
            }
            let higher = match &best {
                None => true,
                Some((seen, _)) => version > *seen,
            };
            if higher {
                best = Some((version, tag));
            }
        }
        if let Some((_, tag)) = best {
            chosen = Some(tag);
            break;
        }
    }
    let tag = chosen?;
    let to = Update {
        commit: refs.tags.get(&tag).cloned(),
        kind: RefKind::Tag,
        value: tag.clone(),
    };
    Some((to, format!("the tip is released as `{tag}`")))
}

/// The newest stable semver tag on the unscoped release line (`v1.2.3`, `1.2.3`) that names `at`.
fn unscoped_release_at(refs: &RemoteRefs, at: &str) -> Option<String> {
    let mut candidates = refs.semver_tags_in("v", false);
    candidates.extend(refs.semver_tags_in("", false));
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates
        .into_iter()
        .rev()
        .find(|(_, tag)| refs.tags.get(tag).is_some_and(|sha| sha_matches(sha, at)))
        .map(|(_, tag)| tag)
}

/// What `pin` should become given what its remote offers. Pure.
///
/// The organization decides first: a URL on a retired organization is [`Verdict::RetiredOrg`] whatever
/// its ref (and even when `exclude` names it — the org is dead, and hiding that is how releases ended
/// up on the archived basis). Then the basis rules, which also run before `exclude` (the owner's
/// "never" has no override to switch off): a first-party dependency pinned by `rev`, by `branch`, or
/// by no ref at all becomes [`Verdict::UnreleasedBasis`] wherever the usual rules would have passed
/// it (`Current` at the tip, `Floating` on a live branch, or `Stale` at a commit that is not a
/// release) — and a first-party `rev` or `branch` is unreleased even when the remote has nothing to
/// offer, an empty repository being an answer and not an exemption. Last, the usual rules decide by
/// remote.
#[must_use]
pub fn decide(pin: &GitPin, refs: &RemoteRefs, policy: &Policy) -> Verdict {
    if let OrgClass::Retired = classify_org(&pin.url) {
        return Verdict::RetiredOrg {
            org: org_of(&pin.url).unwrap_or_default(),
        };
    }
    // The basis verdicts do not need the remote's cooperation: a first-party pin is unreleased
    // whatever the remote turns out to be, and a remote with no HEAD is consulted nothing into
    // evidence. Judged before the remote's rules so their skip cannot read as a pass.
    if matches!(classify_org(&pin.url), OrgClass::FirstParty)
        && matches!(pin.kind, RefKind::Rev | RefKind::Branch)
        && refs.head.is_none()
    {
        return Verdict::UnreleasedBasis {
            fix: basis_fix(pin, refs),
        };
    }
    let verdict = decide_by_remote(pin, refs, policy);
    // The basis hole: a first-party `rev` at the remote's tip decides `Current`, a live
    // first-party `branch` decides `Floating`, and a ref-less one — the default branch by another
    // spelling — decides the same without even naming a branch. None of them is stale, so all
    // three used to pass, and a release was cut on top of them. A first-party basis is releasable
    // only on a tag. One exception keeps the fixer working: a `Stale` that already names a release
    // tag IS the fix (`--prefer-tags` adopts it), so it stands.
    if matches!(classify_org(&pin.url), OrgClass::FirstParty)
        && matches!(pin.kind, RefKind::Rev | RefKind::Branch | RefKind::Floating)
    {
        match &verdict {
            Verdict::Stale { to, .. } if to.kind == RefKind::Tag => {}
            Verdict::Current | Verdict::Floating | Verdict::Stale { .. } => {
                return Verdict::UnreleasedBasis {
                    fix: basis_fix(pin, refs),
                };
            }
            _ => {}
        }
    }
    // `exclude` silences the usual rules, not the basis verdicts: those are judged above, as the
    // retired-org verdict is, and survive it.
    if is_excluded(pin, policy) {
        return Verdict::Skipped {
            why: "excluded".into(),
        };
    }
    verdict
}

/// The fix a [`Verdict::UnreleasedBasis`] names: the release the pin's tip carries, which
/// `--prefer-tags` adopts, or "release this repository first" when the tip has none.
fn basis_fix(pin: &GitPin, refs: &RemoteRefs) -> String {
    let at = match pin.kind {
        RefKind::Branch => refs
            .branches
            .get(pin.value.as_deref().unwrap_or_default())
            .map(String::as_str),
        _ => refs.head.as_deref(),
    };
    let Some(at) = at else {
        return "release this repository first, then pin it by tag".to_owned();
    };
    // The same release `--prefer-tags` would adopt: the package's own tag line for a branch pin
    // (a branch names a package), the unscoped line only for a `rev` (a rev names no package).
    let tag = match pin.kind {
        RefKind::Branch => promote_to_release(pin, refs, Some(at)).map(|(to, _)| to.value),
        _ => unscoped_release_at(refs, at),
    };
    if let Some(tag) = tag {
        format!("pin it to `{tag}`: `caretaker-pins apply --prefer-tags --update-lock`")
    } else {
        let branch = refs.head_branch.as_deref().unwrap_or("HEAD");
        format!(
            "release this repository first (no release tag sits on the tip of `{branch}`), then pin it by tag"
        )
    }
}

/// What the remote's refs say `pin` should become, before the organization rules apply. Pure.
fn decide_by_remote(pin: &GitPin, refs: &RemoteRefs, policy: &Policy) -> Verdict {
    let value = pin.value.as_deref().unwrap_or("");
    match pin.kind {
        RefKind::Floating => {
            // No ref: the pin tracks the default branch. With `--prefer-tags`, a release cut from that
            // branch's tip replaces the floating ref with a name.
            if policy.prefer_tags {
                if let Some((to, why)) = promote_to_release(pin, refs, refs.head.as_deref()) {
                    return Verdict::Stale { to, why };
                }
            }
            Verdict::Floating
        }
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
                _ => {
                    // A live branch is left to float, unless `--prefer-tags` and its tip is released:
                    // then the pin stops tracking a branch and names a version.
                    if policy.prefer_tags {
                        if let Some((to, why)) =
                            promote_to_release(pin, refs, refs.branches.get(value).map(String::as_str))
                        {
                            return Verdict::Stale { to, why };
                        }
                    }
                    Verdict::Floating
                }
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
                if let Some(tag) = unscoped_release_at(refs, head) {
                    let why = match parse_tag(&tag) {
                        Some(v) => format!("pinned by commit; release {v} is at the tip"),
                        None => format!("pinned by commit; release {tag} is at the tip"),
                    };
                    return Verdict::Stale {
                        to: Update {
                            commit: Some(head.to_owned()),
                            kind: RefKind::Tag,
                            value: tag,
                        },
                        why,
                    };
                }
                // No release on the tip. A rev is the one pin that neither floats nor moves, and
                // `--prefer-tags` is the request to stop pinning by commit: track the branch the commits
                // come from instead, so a later release is picked up without a hand-edit.
                if let Some(default) = refs.head_branch.as_deref() {
                    return Verdict::Stale {
                        to: Update {
                            commit: Some(head.to_owned()),
                            kind: RefKind::Branch,
                            value: default.to_owned(),
                        },
                        why: format!("pinned by commit; no release at the tip, so it tracks `{default}`"),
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
/// Excluded pins are skipped before any lookup: an excluded dependency (typically a private one
/// this tool should not touch) is never contacted, so its remote being unreachable cannot turn a
/// clean check into a failure. Two verdicts survive that skip, judged without the remote exactly
/// because it is not contacted: the retired organization (its URL fails whatever the remote would
/// say) and the first-party basis (a `rev`, a `branch` or no ref at all is unreleased whatever
/// the remote would offer — `exclude` is not an override). The lookups are composed with
/// `join_all` and run on the caller's executor; nothing is spawned here (`AGENTS.md`: only the
/// daemon schedules work).
pub async fn resolve(
    pins: Vec<GitPin>,
    source: &GitRefDatasource,
    policy: &Policy,
) -> Vec<(GitPin, Verdict)> {
    let urls: std::collections::BTreeSet<&String> = pins
        .iter()
        // A retired organization is never contacted: its URL fails whatever the remote would say.
        .filter(|p| !is_excluded(p, policy) && !matches!(classify_org(&p.url), OrgClass::Retired))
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
            let verdict = if let OrgClass::Retired = classify_org(&pin.url) {
                Verdict::RetiredOrg {
                    org: org_of(&pin.url).unwrap_or_default(),
                }
            } else if is_excluded(&pin, policy)
                && matches!(classify_org(&pin.url), OrgClass::FirstParty)
                && matches!(pin.kind, RefKind::Rev | RefKind::Branch | RefKind::Floating)
            {
                // The basis is judged whatever `exclude` says, as the retired org is — and
                // without the remote, which `exclude` keeps untouched. The ref kind alone
                // decides; the fix is the one a remote with nothing to offer names.
                Verdict::UnreleasedBasis {
                    fix: basis_fix(&pin, &RemoteRefs::default()),
                }
            } else if is_excluded(&pin, policy) {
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

// ---------------------------------------------------------------- the lockfile

/// One `[[package]]` of a `Cargo.lock`, reduced to what pin reconciliation needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockPackage {
    pub name: String,
    /// `git+https://…?rev=…#<commit>`, a registry, or `None` for a workspace member.
    pub source: Option<String>,
    /// Entries as Cargo writes them: `name`, `name version`, or `name version (source)`.
    pub dependencies: Vec<String>,
}

/// One `flake.nix` git input whose `rev=` differs from the commit `Cargo.lock` builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlakeSync {
    pub url: String,
    pub from: String,
    pub to: String,
}

/// The git sources a lockfile builds: `(normalized url, commit)`, only those at exactly one commit
/// (a source locked at two commits is a duplicate; which one the flake should name is not decidable).
#[must_use]
pub fn locked_git_commits(packages: &[LockPackage]) -> Vec<(String, String)> {
    let mut by_url: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for p in packages.iter().filter(|p| is_git(p)) {
        if let Some(src) = &p.source {
            if let Some(c) = source_commit(src) {
                by_url.entry(normalize_url(src)).or_default().insert(c.to_owned());
            }
        }
    }
    by_url
        .into_iter()
        .filter_map(|(u, c)| (c.len() == 1).then(|| (u, c.into_iter().next().unwrap_or_default())))
        .collect()
}

/// Rewrite `flake.nix` git inputs (`git+https://…?…rev=<40 hex>…`) so each names the commit the
/// lockfile builds. A flake input that does not match a locked source (the toolchain flake, say) is
/// left alone. Pure: returns the new text and what changed.
#[must_use]
pub fn sync_flake(src: &str, locked: &[(String, String)]) -> (String, Vec<FlakeSync>) {
    let mut out = String::with_capacity(src.len());
    let mut changes = Vec::new();
    let mut rest = src;
    while let Some(pos) = rest.find("git+") {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        // The URL ends at the closing quote (or whitespace).
        let end = tail.find(['"', '\'', ' ', '\n', ';']).unwrap_or(tail.len());
        let url = &tail[..end];
        let mut piece = url.to_owned();
        if let Some(rpos) = url.find("rev=") {
            let from: String = url[rpos + 4..]
                .chars()
                .take_while(char::is_ascii_hexdigit)
                .collect();
            if from.len() == 40 {
                let norm = normalize_url(url);
                if let Some((_, to)) = locked.iter().find(|(u, _)| *u == norm) {
                    if *to != from {
                        piece = url.replacen(&from, to, 1);
                        changes.push(FlakeSync {
                            url: norm,
                            from,
                            to: to.clone(),
                        });
                    }
                }
            }
        }
        out.push_str(&piece);
        rest = &tail[end..];
    }
    out.push_str(rest);
    (out, changes)
}

/// The packages of the `Cargo.lock` at `path`.
///
/// # Errors
/// [`PinError`] if the file cannot be read or is not TOML.
#[instrument(err, skip_all, fields(lock = %path.display()))]
pub fn read_lock(path: &Path) -> Result<Vec<LockPackage>, PinError> {
    let doc = read_doc(path)?;
    let Some(tables) = doc.as_item().get("package").and_then(Item::as_array_of_tables) else {
        return Ok(Vec::new());
    };
    Ok(tables
        .iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?.to_owned();
            let source = t.get("source").and_then(Item::as_str).map(str::to_owned);
            let dependencies = t
                .get("dependencies")
                .and_then(Item::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            Some(LockPackage {
                name,
                source,
                dependencies,
            })
        })
        .collect())
}

/// The nearest `Cargo.lock` at or above `manifest`, not above `stop` when given. For a workspace
/// member that is the workspace root's, not a sibling file.
#[must_use]
pub fn lockfile_for(manifest: &Path, stop: Option<&Path>) -> Option<PathBuf> {
    let mut dir = manifest.parent()?.to_path_buf();
    loop {
        let candidate = dir.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        if stop.is_some_and(|s| s == dir) || !dir.pop() {
            return None;
        }
    }
}

/// `git+https://github.com/o/r.git?rev=x#sha` and `https://github.com/o/r` are the same source.
#[must_use]
pub fn normalize_url(url: &str) -> String {
    let u = url.strip_prefix("git+").unwrap_or(url);
    let u = u.split(['?', '#']).next().unwrap_or(u);
    u.trim_end_matches('/').trim_end_matches(".git").to_owned()
}

fn source_commit(source: &str) -> Option<&str> {
    source.split_once('#').map(|(_, c)| c)
}

fn is_git(p: &LockPackage) -> bool {
    p.source.as_deref().is_some_and(|s| s.starts_with("git+"))
}

/// A git repository the lockfile resolves at more than one commit: two copies compile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DuplicateSource {
    pub url: String,
    pub commits: Vec<String>,
}

/// A git source a lockfile resolves under a retired organization. A manifest can pin nothing
/// under one while its lock still builds from it: the pin lives in another repository's manifest
/// (a transitive dependency's own pin), and this tree compiles from the result all the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetiredSource {
    /// The lockfile that resolves it.
    pub lockfile: PathBuf,
    /// The crate the source builds.
    pub package: String,
    /// The retired organization the source URL is under.
    pub org: String,
    /// The source URL as the lockfile resolves it (normalized: scheme, query and commit stripped).
    pub url: String,
    /// Git crates in the same lockfile that pull `package` from this source — the pins this
    /// workspace does not control. Empty when no git crate in this lockfile depends on it.
    pub dependents: Vec<String>,
}

/// Every git source resolved at more than one commit.
#[must_use]
pub fn duplicate_git_sources(packages: &[LockPackage]) -> Vec<DuplicateSource> {
    let mut by_url: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for p in packages.iter().filter(|p| is_git(p)) {
        if let Some(src) = &p.source {
            if let Some(commit) = source_commit(src) {
                by_url
                    .entry(normalize_url(src))
                    .or_default()
                    .insert(commit.to_owned());
            }
        }
    }
    by_url
        .into_iter()
        .filter(|(_, c)| c.len() > 1)
        .map(|(url, c)| DuplicateSource {
            url,
            commits: c.into_iter().collect(),
        })
        .collect()
}

/// Git crates (not workspace members, not registry crates) that depend on `package` as resolved
/// from `url`: the ones whose own pin of it this workspace does not control.
fn external_dependents<'a>(packages: &'a [LockPackage], package: &str, url: &str) -> Vec<&'a str> {
    packages
        .iter()
        .filter(|p| is_git(p))
        .filter(|p| {
            p.dependencies.iter().any(|d| {
                let mut parts = d.splitn(2, ' ');
                if parts.next() != Some(package) {
                    return false;
                }
                // `name version (source)` names the source when the name is ambiguous.
                match d.split_once('(').and_then(|(_, rest)| rest.strip_suffix(')')) {
                    Some(src) => normalize_url(src) == url,
                    None => true,
                }
            })
        })
        .map(|p| p.name.as_str())
        .collect()
}

/// Enforce one copy of every git source. A pin another git crate in the graph also pins is not
/// bumped on its own:
///
/// - the other crate pins one different commit: move this pin to **that** commit (aligned), even
///   if the remote's tip is newer or the pin looked current;
/// - the other crate pins the same commit: a bump would split them, so it is [`Verdict::Held`];
/// - several other commits: [`Verdict::Held`], the graph already has more than two copies.
///
/// Only `rev` pins are aligned (a tag or branch names no commit to align to).
pub fn reconcile_with_lock(plan: &mut [(GitPin, Verdict)], packages: &[LockPackage]) {
    // Crates of one git source that are all pinned here (`servelet-core`, `servelet-h1`, ... from one
    // repository) depend on each other; they are one thing and must move together, so they are not
    // each other's "other dependents", and a bump of one is a bump of all (below).
    let siblings: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = {
        let mut m: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        for (pin, _) in plan.iter() {
            m.entry(normalize_url(&pin.url))
                .or_default()
                .insert(pin.package.clone());
        }
        m
    };
    converge_siblings(plan);
    for (pin, verdict) in plan.iter_mut() {
        if matches!(
            verdict,
            Verdict::Skipped { .. }
                | Verdict::Unreachable { .. }
                | Verdict::Floating
                | Verdict::UnreleasedBasis { .. }
                | Verdict::RetiredOrg { .. }
        ) {
            continue;
        }
        let url = normalize_url(&pin.url);
        let mut dependents = external_dependents(packages, &pin.package, &url);
        if let Some(group) = siblings.get(&url) {
            dependents.retain(|d| !group.contains(*d));
        }
        if dependents.is_empty() {
            continue;
        }
        let ours = pin.value.as_deref().unwrap_or("");
        // The lockfile must actually contain this pin's commit, or "the others" are meaningless
        // (the manifest was edited and the lock not refreshed): refuse to guess.
        let in_lock = packages
            .iter()
            .filter(|p| p.name == pin.package && is_git(p))
            .filter_map(|p| p.source.as_deref())
            .filter(|src| normalize_url(src) == url)
            .filter_map(source_commit)
            .any(|c| sha_matches(ours, c));
        if pin.kind == RefKind::Rev && !in_lock {
            *verdict = Verdict::Held {
                why: format!(
                    "Cargo.lock does not contain {}; refresh the lockfile first",
                    ours.get(..7).unwrap_or(ours)
                ),
            };
            continue;
        }
        let others: std::collections::BTreeSet<&str> = packages
            .iter()
            .filter(|p| p.name == pin.package && is_git(p))
            .filter_map(|p| p.source.as_deref())
            .filter(|src| normalize_url(src) == url)
            .filter_map(source_commit)
            .filter(|c| !sha_matches(ours, c))
            .collect();
        let via = dependents.join(", ");
        *verdict = match (pin.kind, others.len(), &*verdict) {
            (RefKind::Rev, 1, _) => {
                let other = others.iter().next().copied().unwrap_or_default().to_owned();
                Verdict::Stale {
                    to: Update {
                        kind: RefKind::Rev,
                        value: other.clone(),
                        commit: Some(other.clone()),
                    },
                    why: format!(
                        "aligned with {via}, which pins {} at {}",
                        pin.package,
                        other.get(..7).unwrap_or(&other)
                    ),
                }
            }
            (_, _, Verdict::Stale { .. }) => Verdict::Held {
                why: format!(
                    "{via} also pins {}; bump {via} first, or two copies would compile",
                    pin.package
                ),
            },
            _ => continue,
        };
    }
}

/// Pins of one git source (the same URL) in one manifest-set move together: when any of them is to
/// move to a commit, the others that name a different commit move to it too, or two revisions of the
/// repository compile and its types stop being the same type.
fn converge_siblings(plan: &mut [(GitPin, Verdict)]) {
    use std::collections::BTreeMap;
    let mut target: BTreeMap<String, Update> = BTreeMap::new();
    for (pin, v) in plan.iter() {
        if let Verdict::Stale { to, .. } = v {
            if pin.kind == RefKind::Rev && to.commit.is_some() {
                target
                    .entry(normalize_url(&pin.url))
                    .or_insert_with(|| to.clone());
            }
        }
    }
    for (pin, v) in plan.iter_mut() {
        if pin.kind != RefKind::Rev {
            continue;
        }
        let Some(t) = target.get(&normalize_url(&pin.url)) else {
            continue;
        };
        let ours = pin.value.as_deref().unwrap_or("");
        let moves = match v {
            Verdict::Stale { to, .. } => to.value != t.value,
            Verdict::Current | Verdict::Held { .. } => {
                !sha_matches(&t.value, ours) && !sha_matches(ours, &t.value)
            }
            _ => false,
        };
        if moves {
            *v = Verdict::Stale {
                to: t.clone(),
                why: "moved with the other crates of the same git source".to_owned(),
            };
        }
    }
}

// ---------------------------------------------------------------- auditing

/// Everything `caretaker-pins check` knows about a tree: a decision for every pin, reconciled with
/// the lockfile that builds it, and every git source a lockfile resolves at more than one commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinAudit {
    pub plan: Vec<(GitPin, Verdict)>,
    pub duplicates: Vec<(PathBuf, Vec<DuplicateSource>)>,
    /// Git sources the lockfiles resolve under a retired organization, named by lockfile and
    /// dependents. A manifest pin under a retired org lands in `plan` as [`Verdict::RetiredOrg`];
    /// these are the ones no manifest here names.
    pub retired_sources: Vec<RetiredSource>,
}

impl PinAudit {
    /// Pins that are behind their remote (or on a leftover work branch) and could be bumped.
    #[must_use]
    pub fn stale(&self) -> Vec<&(GitPin, Verdict)> {
        self.plan
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Stale { .. }))
            .collect()
    }

    /// Pins whose remote could not be read.
    #[must_use]
    pub fn unreachable(&self) -> Vec<&(GitPin, Verdict)> {
        self.plan
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Unreachable { .. }))
            .collect()
    }

    /// First-party pins not on a release tag: pinned by `rev`, by `branch`, or by no ref at all.
    #[must_use]
    pub fn unreleased(&self) -> Vec<&(GitPin, Verdict)> {
        self.plan
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::UnreleasedBasis { .. }))
            .collect()
    }

    /// Pins whose git URL is under a retired organization.
    #[must_use]
    pub fn retired(&self) -> Vec<&(GitPin, Verdict)> {
        self.plan
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::RetiredOrg { .. }))
            .collect()
    }

    /// Pins that are behind but cannot move before another crate in the graph does.
    #[must_use]
    pub fn held(&self) -> Vec<&(GitPin, Verdict)> {
        self.plan
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Held { .. }))
            .collect()
    }

    /// How many git sources resolve at more than one commit, across every lockfile read.
    #[must_use]
    pub fn duplicate_count(&self) -> usize {
        self.duplicates.iter().map(|(_, d)| d.len()).sum()
    }

    /// The `caretaker-pins check` exit code for this audit: `8` when the first-party basis is not
    /// released (a first-party pin by `rev`/`branch`/no ref, or a retired organization — named by
    /// a manifest or resolved by a lockfile) — checked first, because a tree with a broken basis is
    /// not releasable whatever else is wrong; `1` stale, `2` unreachable, `4` duplicate source,
    /// `0` clean. Held pins do not count (they cannot move yet).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if !self.unreleased().is_empty() || !self.retired().is_empty() || !self.retired_sources.is_empty() {
            8
        } else if !self.stale().is_empty() {
            1
        } else if !self.unreachable().is_empty() {
            2
        } else if self.duplicate_count() > 0 {
            4
        } else {
            0
        }
    }
}

/// Decide every pin in `pins` against its remote, reconcile the decisions with the lockfile that
/// builds each manifest, and list the git sources a lockfile resolves at more than one commit.
///
/// A lockfile is read for every pin's manifest (searching upward, not above `stop` when given) and
/// for every path in `extra_locks`, so a duplicate source is reported even when no manifest names a
/// git dependency directly (a transitive pair of copies).
///
/// # Errors
/// [`PinError`] if a lockfile cannot be read or parsed.
#[instrument(err, skip_all, fields(pins = pins.len()))]
pub async fn audit_pins(
    pins: Vec<GitPin>,
    source: &GitRefDatasource,
    policy: &Policy,
    stop: Option<&Path>,
    extra_locks: &[PathBuf],
) -> Result<PinAudit, PinError> {
    let mut plan = resolve(pins, source, policy).await;
    let mut duplicates: Vec<(PathBuf, Vec<DuplicateSource>)> = Vec::new();
    let mut retired_sources: Vec<RetiredSource> = Vec::new();
    let mut locks: std::collections::BTreeSet<PathBuf> = plan
        .iter()
        .filter_map(|(p, _)| lockfile_for(&p.manifest, stop))
        .collect();
    locks.extend(extra_locks.iter().filter(|l| l.is_file()).cloned());
    for lock in locks {
        let packages = read_lock(&lock)?;
        let mut mine: Vec<(GitPin, Verdict)> = Vec::new();
        let mut rest: Vec<(GitPin, Verdict)> = Vec::new();
        for item in plan.drain(..) {
            if lockfile_for(&item.0.manifest, stop).as_ref() == Some(&lock) {
                mine.push(item);
            } else {
                rest.push(item);
            }
        }
        reconcile_with_lock(&mut mine, &packages);
        plan = rest;
        plan.extend(mine);
        let dups = duplicate_git_sources(&packages);
        if !dups.is_empty() {
            duplicates.push((lock.clone(), dups));
        }
        // The verdict also reads the lockfile: every git source it resolves is classified, so a
        // retired organization named only by a transitive dependency's own pin fails here too.
        for p in packages.iter().filter(|p| is_git(p)) {
            let Some(src) = p.source.as_deref() else { continue };
            let url = normalize_url(src);
            if let OrgClass::Retired = classify_org(&url) {
                let dependents = external_dependents(&packages, &p.name, &url)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                retired_sources.push(RetiredSource {
                    lockfile: lock.clone(),
                    package: p.name.clone(),
                    org: org_of(&url).unwrap_or_default(),
                    url,
                    dependents,
                });
            }
        }
    }
    Ok(PinAudit {
        plan,
        duplicates,
        retired_sources,
    })
}

/// [`audit_pins`] over every manifest under `root`, confined to `root`: only lockfiles at or below
/// it are consulted, and `root/Cargo.lock` is always read.
///
/// # Errors
/// [`PinError`] if a manifest or lockfile cannot be read or parsed.
#[instrument(err, skip_all, fields(root = %root.display()))]
pub async fn audit_tree(
    root: &Path,
    source: &GitRefDatasource,
    policy: &Policy,
) -> Result<PinAudit, PinError> {
    let pins = scan_tree(root)?;
    audit_pins(pins, source, policy, Some(root), &[root.join("Cargo.lock")]).await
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
        // No release at the tip: it stops pinning by commit and tracks the default branch.
        let mut r = refs();
        r.tags.remove("v0.2.0");
        match decide(&pin(RefKind::Rev, Some("92a8863")), &r, &policy) {
            Verdict::Stale { to, why } => {
                assert_eq!((to.kind, to.value.as_str()), (RefKind::Branch, "main"), "{why}");
                assert!(to.commit.is_some(), "the tip commit feeds --update-lock");
            }
            other => panic!("{other:?}"),
        }
        // Without a reported default branch there is nothing to track: it still moves to the tip.
        let mut r2 = r.clone();
        r2.head_branch = None;
        match decide(&pin(RefKind::Rev, Some("92a8863")), &r2, &policy) {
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
    fn prefer_tags_promotes_a_branch_whose_tip_is_released() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        // The fixture has v0.2.0 on main's tip (1111…) and v0.1.0 on an older commit (aaaa…).
        match decide(&pin(RefKind::Branch, Some("main")), &refs(), &policy) {
            Verdict::Stale { to, why } => {
                assert_eq!((to.kind, to.value.as_str()), (RefKind::Tag, "v0.2.0"));
                assert!(
                    to.commit.is_some(),
                    "the tag's commit is what --update-lock needs"
                );
                assert!(why.contains("v0.2.0"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // Without the flag it floats, exactly as before.
        assert_eq!(
            decide(&pin(RefKind::Branch, Some("main")), &refs(), &Policy::default()),
            Verdict::Floating
        );
    }

    #[test]
    fn a_tag_behind_the_branch_tip_is_never_a_promotion() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        // `release` points at 3333…, which no tag names: adopting any tag here would move the consumer
        // onto a different tree than the branch it pins.
        assert_eq!(
            decide(&pin(RefKind::Branch, Some("release")), &refs(), &policy),
            Verdict::Floating
        );
        // main's tip released, then that release removed: it stays floating rather than going backwards
        // onto v0.1.0.
        let mut r = refs();
        r.tags.remove("v0.2.0");
        assert_eq!(
            decide(&pin(RefKind::Branch, Some("main")), &r, &policy),
            Verdict::Floating
        );
    }

    #[test]
    fn a_prerelease_is_never_a_promotion_target() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let mut r = refs();
        let tip = r.head.clone().unwrap();
        r.tags.clear();
        r.tags.insert("v1.0.0-rc.1".into(), tip);
        assert_eq!(
            decide(&pin(RefKind::Branch, Some("main")), &r, &policy),
            Verdict::Floating
        );
    }

    #[test]
    fn prefer_tags_promotes_a_ref_less_pin_on_the_default_branch_tip() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        match decide(&pin(RefKind::Floating, None), &refs(), &policy) {
            Verdict::Stale { to, .. } => {
                assert_eq!((to.kind, to.value.as_str()), (RefKind::Tag, "v0.2.0"))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_package_scoped_tag_namespace_is_preferred_over_the_plain_one() {
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let mut r = refs();
        let tip = r.head.clone().unwrap();
        r.tags.insert("dep-v0.5.0".into(), tip.clone());
        r.tags.insert("other-v9.9.9".into(), tip);
        let mut p = pin(RefKind::Branch, Some("main"));
        p.package = "dep".into();
        match decide(&p, &r, &policy) {
            Verdict::Stale { to, .. } => assert_eq!(to.value, "dep-v0.5.0"),
            other => panic!("{other:?}"),
        }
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
    fn a_remote_with_no_head_is_still_judged_by_its_organization() {
        // The basis verdicts do not need the remote: an org that decides the pin is dead decides
        // without one, and a first-party pin is unreleased whatever the remote turns out to be.
        let empty = RemoteRefs::default();
        let retired = GitPin {
            url: "https://github.com/Ptyktos/relayfold".into(),
            ..pin(RefKind::Rev, Some("abc"))
        };
        assert!(matches!(
            decide(&retired, &empty, &Policy::default()),
            Verdict::RetiredOrg { .. }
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
        // No unscoped release at the tip, so the rev must not become `foo-v1.0.0`; with `--prefer-tags` it
        // stops pinning by commit and tracks the default branch instead.
        match decide(&pin(RefKind::Rev, Some("92a8863")), &r, &policy) {
            Verdict::Stale { to, .. } => {
                assert_eq!((to.kind, to.value.as_str()), (RefKind::Branch, "main"))
            }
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

    const A_OLD: &str = "d0eda3226193542949306f767d7280404921546f";
    const A_NEW: &str = "3e29f0368132b1b547259bffd3df384733997528";

    /// Shaped like transport's real lockfile: a workspace member that pins `apeiron` directly at one
    /// commit, and `wirefold` (a git crate) that pins it at another.
    fn lock_with_two_apeirons() -> Vec<LockPackage> {
        let src = |c: &str| format!("git+https://github.com/webfold-ai/apeiron?rev={c}#{c}");
        vec![
            LockPackage { name: "apeiron".into(), source: Some(src(A_NEW)), dependencies: vec![] },
            LockPackage { name: "apeiron".into(), source: Some(src(A_OLD)), dependencies: vec![] },
            LockPackage {
                name: "transport".into(),
                source: None,
                dependencies: vec![format!("apeiron 0.1.0 ({})", src(A_NEW)), "relayfold".into()],
            },
            LockPackage {
                name: "wirefold".into(),
                source: Some("git+https://github.com/webfold-ai/wirefold?rev=ba9a712#ba9a71284844cd1a7f14ae3b7105ad972aaa9e07".into()),
                dependencies: vec![format!("apeiron 0.1.0 ({})", src(A_OLD))],
            },
            LockPackage {
                name: "relayfold".into(),
                source: Some("git+https://github.com/Ptyktos/relayfold?rev=c8ffabe#c8ffabecd6aed43ac4806bb5da41b195689bcdd9".into()),
                dependencies: vec!["wirefold".into()],
            },
        ]
    }

    fn apeiron_pin(rev: &str) -> GitPin {
        GitPin {
            manifest: "Cargo.toml".into(),
            path: vec!["dependencies".into(), "apeiron".into()],
            dep: "apeiron".into(),
            package: "apeiron".into(),
            url: "https://github.com/webfold-ai/apeiron".into(),
            kind: RefKind::Rev,
            value: Some(rev.into()),
        }
    }

    fn stale_to_tip() -> Verdict {
        Verdict::Stale {
            to: Update {
                kind: RefKind::Rev,
                value: "f".repeat(40),
                commit: Some("f".repeat(40)),
            },
            why: "behind".into(),
        }
    }

    #[test]
    fn two_commits_of_one_git_source_are_reported_as_a_duplicate() {
        let dups = duplicate_git_sources(&lock_with_two_apeirons());
        assert_eq!(dups.len(), 1, "{dups:?}");
        assert_eq!(dups[0].url, "https://github.com/webfold-ai/apeiron");
        assert_eq!(dups[0].commits.len(), 2);
        assert!(duplicate_git_sources(&lock_with_two_apeirons()[..1]).is_empty());
    }

    #[test]
    fn a_direct_pin_is_aligned_with_the_commit_another_git_crate_already_uses() {
        // transport pins apeiron at A_NEW; wirefold pins A_OLD. Whatever the tip is, the one copy
        // the graph can have is the one wirefold uses.
        let mut plan = vec![(apeiron_pin(A_NEW), stale_to_tip())];
        reconcile_with_lock(&mut plan, &lock_with_two_apeirons());
        match &plan[0].1 {
            Verdict::Stale { to, why } => {
                assert_eq!(to.value, A_OLD);
                assert_eq!(to.commit.as_deref(), Some(A_OLD));
                assert!(why.contains("wirefold"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // Even a pin that looked current is aligned.
        let mut plan = vec![(apeiron_pin(A_NEW), Verdict::Current)];
        reconcile_with_lock(&mut plan, &lock_with_two_apeirons());
        assert!(matches!(&plan[0].1, Verdict::Stale { to, .. } if to.value == A_OLD));
    }

    #[test]
    fn a_bump_that_would_split_a_shared_pin_is_held() {
        // One copy, shared with wirefold: moving only transport's pin would create the second copy.
        let mut lock = lock_with_two_apeirons();
        lock.remove(0); // drop the A_NEW source: only A_OLD remains, used by transport and wirefold
        lock[1].dependencies = vec![format!(
            "apeiron 0.1.0 (git+https://github.com/webfold-ai/apeiron?rev={A_OLD}#{A_OLD})"
        )];
        let mut plan = vec![(apeiron_pin(A_OLD), stale_to_tip())];
        reconcile_with_lock(&mut plan, &lock);
        match &plan[0].1 {
            Verdict::Held { why } => assert!(why.contains("wirefold"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Not stale, nothing to hold.
        let mut plan = vec![(apeiron_pin(A_OLD), Verdict::Current)];
        reconcile_with_lock(&mut plan, &lock);
        assert_eq!(plan[0].1, Verdict::Current);
    }

    #[test]
    fn a_lockfile_that_does_not_contain_the_pin_is_not_trusted() {
        // Cargo.toml says A_OLD but the lock only has A_NEW (edited by hand, lock not refreshed).
        let mut lock = lock_with_two_apeirons();
        lock.remove(1);
        lock[1].dependencies = vec![];
        let mut plan = vec![(apeiron_pin(A_OLD), stale_to_tip())];
        reconcile_with_lock(&mut plan, &lock);
        assert!(
            matches!(&plan[0].1, Verdict::Held { why } if why.contains("Cargo.lock does not contain")),
            "{:?}",
            plan[0].1
        );
    }

    #[test]
    fn a_pin_nothing_else_in_the_graph_depends_on_is_left_to_the_normal_rules() {
        let lock = lock_with_two_apeirons();
        let relayfold = GitPin {
            package: "relayfold".into(),
            dep: "relayfold".into(),
            url: "https://github.com/Ptyktos/relayfold".into(),
            value: Some("c8ffabe".into()),
            ..apeiron_pin("")
        };
        // Only a workspace member depends on it, and a workspace member is not an external pin.
        let mut plan = vec![(relayfold, stale_to_tip())];
        reconcile_with_lock(&mut plan, &lock);
        assert!(matches!(plan[0].1, Verdict::Stale { .. }), "{:?}", plan[0].1);
    }

    #[test]
    fn urls_are_compared_without_scheme_decoration() {
        let a = normalize_url("git+https://github.com/o/r.git?rev=abc#def");
        assert_eq!(a, "https://github.com/o/r");
        assert_eq!(normalize_url("https://github.com/o/r/"), a);
        assert_eq!(normalize_url("https://github.com/o/r"), a);
    }

    #[test]
    fn a_lockfile_is_read_and_the_nearest_one_is_found_for_a_workspace_member() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("crates/app")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"apeiron\",\n]\n\n[[package]]\nname = \"apeiron\"\nversion = \"0.1.0\"\nsource = \"git+https://github.com/webfold-ai/apeiron?rev=abc#abc\"\n",
        )
        .unwrap();
        let member = tmp.path().join("crates/app/Cargo.toml");
        std::fs::write(&member, "[package]\nname = \"app\"\n").unwrap();
        let lock = lockfile_for(&member, Some(tmp.path())).expect("the workspace root's lock");
        assert_eq!(lock, tmp.path().join("Cargo.lock"));
        let pkgs = read_lock(&lock).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].dependencies, ["apeiron"]);
        assert!(pkgs[0].source.is_none() && pkgs[1].source.is_some());
        // Not above the stop directory.
        assert!(lockfile_for(&member, Some(&tmp.path().join("crates"))).is_none());
    }

    // ---------------------------------------------------------------- the first-party basis

    fn party_pin(org: &str, repo: &str, kind: RefKind, value: Option<&str>) -> GitPin {
        GitPin {
            manifest: "Cargo.toml".into(),
            path: vec!["dependencies".into(), repo.into()],
            dep: repo.into(),
            package: repo.into(),
            url: format!("https://github.com/{org}/{repo}"),
            kind,
            value: value.map(str::to_owned),
        }
    }

    #[test]
    fn org_of_parses_every_github_url_form() {
        assert_eq!(
            org_of("https://github.com/webfold-ai/apeiron").as_deref(),
            Some("webfold-ai")
        );
        assert_eq!(
            org_of("git+https://github.com/Tasmanian-Cloud/kleis.git").as_deref(),
            Some("Tasmanian-Cloud")
        );
        assert_eq!(
            org_of("ssh://git@github.com/Ptyktos/relayfold").as_deref(),
            Some("Ptyktos")
        );
        assert_eq!(
            org_of("git@github.com:webfold-ai/wirefold.git").as_deref(),
            Some("webfold-ai")
        );
        assert_eq!(
            org_of("https://github.com/webfold-ai/caretaker?rev=abc#def").as_deref(),
            Some("webfold-ai")
        );
        assert_eq!(org_of("https://gitlab.com/webfold-ai/x"), None, "another host");
        assert_eq!(org_of("https://github.com/"), None, "no org segment");
        assert_eq!(org_of("file:///tmp/remote"), None, "not a URL with a host");
    }

    #[test]
    fn the_org_class_is_matched_case_insensitively() {
        assert_eq!(
            classify_org("https://github.com/WEBFOLD-AI/x"),
            OrgClass::FirstParty
        );
        assert_eq!(
            classify_org("https://github.com/tasmanian-cloud/x"),
            OrgClass::FirstParty
        );
        assert_eq!(classify_org("https://github.com/ptyktos/x"), OrgClass::Retired);
        assert_eq!(classify_org("https://github.com/someone-else/x"), OrgClass::Other);
        assert_eq!(
            classify_org("https://github.com/webfold-ai.evil.example/x"),
            OrgClass::Other
        );
    }

    #[test]
    fn a_first_party_rev_at_the_remote_tip_is_an_unreleased_basis() {
        // At the tip the usual rules say Current — that is the hole this verdict closes.
        let p = party_pin(
            "webfold-ai",
            "wirefold",
            RefKind::Rev,
            Some("1111111111111111111111111111111111111111"),
        );
        match decide(&p, &refs(), &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("v0.2.0"), "the release at the tip is the fix: {fix}");
                assert!(fix.contains("--prefer-tags"), "{fix}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_rev_on_a_tip_without_a_release_says_release_first() {
        let mut r = refs();
        r.tags.remove("v0.2.0");
        let p = party_pin(
            "Tasmanian-Cloud",
            "relayfold",
            RefKind::Rev,
            Some("1111111111111111111111111111111111111111"),
        );
        match decide(&p, &r, &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("release this repository first"), "{fix}");
                assert!(fix.contains("main"), "names the default branch: {fix}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_rev_behind_the_tip_is_not_reported_stale() {
        // `92a8863` is behind the tip: the old rules said Stale and offered another commit hash.
        // The fix is the release, not another rev.
        let p = party_pin(
            "webfold-ai",
            "wirefold",
            RefKind::Rev,
            Some("92a88636ab0e59ffe366ace07c019cd1f35a0bfa"),
        );
        match decide(&p, &refs(), &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => assert!(fix.contains("v0.2.0"), "{fix}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_branch_pin_is_an_unreleased_basis() {
        // `release` exists and is not a work branch: the old rules said Floating. So does `main`.
        for b in ["release", "main"] {
            let p = party_pin("webfold-ai", "wirefold", RefKind::Branch, Some(b));
            assert!(
                matches!(
                    decide(&p, &refs(), &Policy::default()),
                    Verdict::UnreleasedBasis { .. }
                ),
                "{b}"
            );
        }
    }

    #[tokio::test]
    async fn an_excluded_first_party_pin_is_an_unreleased_basis_not_a_skip() {
        // The resolve-level form of the same finding: an excluded first-party pin is never
        // contacted, and its basis is judged without that contact — never a `skipped` row.
        let p = party_pin("webfold-ai", "wirefold", RefKind::Rev, Some("92a8863"));
        let other = party_pin("someone-else", "their-lib", RefKind::Rev, Some("92a8863"));
        let policy = Policy {
            exclude: vec!["wirefold".into(), "their-lib".into()],
            ..Policy::default()
        };
        let plan = resolve(vec![p, other], &GitRefDatasource::new(), &policy).await;
        match &plan[0].1 {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("release this repository first"), "{fix}");
            }
            other_v => panic!("{:?}", other_v),
        }
        assert!(
            matches!(&plan[1].1, Verdict::Skipped { .. }),
            "an excluded non-first-party pin is still just skipped: {:?}",
            plan[1].1
        );
    }

    #[test]
    fn a_first_party_tag_pin_passes() {
        let p = party_pin("webfold-ai", "wirefold", RefKind::Tag, Some("v0.2.0"));
        assert_eq!(decide(&p, &refs(), &Policy::default()), Verdict::Current);
    }

    #[test]
    fn a_non_first_party_rev_still_passes_at_the_tip() {
        let p = party_pin(
            "someone-else",
            "their-lib",
            RefKind::Rev,
            Some("1111111111111111111111111111111111111111"),
        );
        assert_eq!(decide(&p, &refs(), &Policy::default()), Verdict::Current);
    }

    #[test]
    fn a_retired_org_url_fails_whatever_the_ref() {
        for (kind, value) in [
            (RefKind::Rev, Some("1111111111111111111111111111111111111111")),
            (RefKind::Rev, Some("92a8863")),
            (RefKind::Branch, Some("main")),
            (RefKind::Tag, Some("v0.2.0")),
            (RefKind::Floating, None),
        ] {
            let p = party_pin("Ptyktos", "relayfold", kind, value);
            match decide(&p, &refs(), &Policy::default()) {
                Verdict::RetiredOrg { org } => assert_eq!(org, "Ptyktos", "{kind:?}"),
                other => panic!("{kind:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_retired_org_verdict_survives_exclude() {
        let p = party_pin("Ptyktos", "relayfold", RefKind::Rev, Some("92a8863"));
        let policy = Policy {
            exclude: vec!["relayfold".into()],
            ..Policy::default()
        };
        assert!(matches!(decide(&p, &refs(), &policy), Verdict::RetiredOrg { .. }));
    }

    #[test]
    fn a_first_party_floating_pin_is_an_unreleased_basis() {
        // No ref is the default branch by another spelling — the same hole, in its weakest form.
        // At a released tip the fix is the release `--prefer-tags` would adopt.
        let p = party_pin("webfold-ai", "wirefold", RefKind::Floating, None);
        match decide(&p, &refs(), &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("v0.2.0"), "{fix}");
                assert!(fix.contains("--prefer-tags"), "{fix}");
            }
            other => panic!("{other:?}"),
        }
        // With nothing released at the tip the fix is the release itself.
        let mut r = refs();
        r.tags.remove("v0.2.0");
        match decide(&p, &r, &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("release this repository first"), "{fix}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_basis_verdict_survives_exclude() {
        // Measured finding: `caretaker-pins check --exclude wirefold` on a first-party rev at the
        // tip exited 0 with the row `skipped … (excluded)`. The basis verdict is judged before
        // `exclude`, as the retired-org verdict already is.
        let p = party_pin(
            "webfold-ai",
            "wirefold",
            RefKind::Rev,
            Some("1111111111111111111111111111111111111111"),
        );
        let policy = Policy {
            exclude: vec!["wirefold".into()],
            ..Policy::default()
        };
        match decide(&p, &refs(), &policy) {
            Verdict::UnreleasedBasis { .. } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_pin_on_a_remote_with_no_head_is_an_unreleased_basis() {
        // An empty repository answers too: the remote's skip must not read as a pass (the rule
        // the comment above `a_remote_with_no_head_is_still_judged_by_its_organization` states).
        let rev = party_pin("webfold-ai", "wirefold", RefKind::Rev, Some("92a8863"));
        match decide(&rev, &RemoteRefs::default(), &Policy::default()) {
            Verdict::UnreleasedBasis { fix } => {
                assert!(fix.contains("release this repository first"), "{fix}");
            }
            other => panic!("{other:?}"),
        }
        let branch = party_pin("webfold-ai", "wirefold", RefKind::Branch, Some("main"));
        assert!(matches!(
            decide(&branch, &RemoteRefs::default(), &Policy::default()),
            Verdict::UnreleasedBasis { .. }
        ));
    }

    #[tokio::test]
    async fn a_retired_org_url_is_reported_without_its_remote_mattering() {
        // The org decides; whether the remote could be read does not. (The lookup is skipped for a
        // retired URL entirely.)
        let pins = vec![party_pin("Ptyktos", "relayfold", RefKind::Rev, Some("92a8863"))];
        let plan = resolve(pins, &GitRefDatasource::new(), &Policy::default()).await;
        match &plan[0].1 {
            Verdict::RetiredOrg { org } => assert_eq!(org, "Ptyktos"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn prefer_tags_still_offers_the_release_to_a_first_party_rev() {
        // The fixer must keep working: with --prefer-tags and a release at the tip, the pin is
        // Stale to the tag and `caretaker-pins apply` rewrites it.
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let p = party_pin(
            "webfold-ai",
            "wirefold",
            RefKind::Rev,
            Some("92a88636ab0e59ffe366ace07c019cd1f35a0bfa"),
        );
        match decide(&p, &refs(), &policy) {
            Verdict::Stale { to, .. } => {
                assert_eq!((to.kind, to.value.as_str()), (RefKind::Tag, "v0.2.0"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_first_party_pin_without_a_release_at_the_tip_is_not_moved_onto_a_branch() {
        // No release at the tip: the old `--prefer-tags` path moved the rev onto the default
        // branch; now the basis verdict says what is actually missing — a release.
        let mut r = refs();
        r.tags.remove("v0.2.0");
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let p = party_pin(
            "webfold-ai",
            "wirefold",
            RefKind::Rev,
            Some("92a88636ab0e59ffe366ace07c019cd1f35a0bfa"),
        );
        assert!(matches!(decide(&p, &r, &policy), Verdict::UnreleasedBasis { .. }));
    }

    #[test]
    fn an_unreleased_basis_fails_the_exit_code_before_anything_else() {
        let audit = PinAudit {
            plan: vec![
                (
                    party_pin(
                        "webfold-ai",
                        "wirefold",
                        RefKind::Rev,
                        Some("1111111111111111111111111111111111111111"),
                    ),
                    Verdict::UnreleasedBasis { fix: "x".into() },
                ),
                (
                    party_pin("webfold-ai", "apeiron", RefKind::Rev, Some("92a8863")),
                    Verdict::Unreachable { detail: "x".into() },
                ),
            ],
            duplicates: vec![(
                PathBuf::from("Cargo.lock"),
                vec![DuplicateSource {
                    url: "https://github.com/webfold-ai/apeiron".into(),
                    commits: vec!["a".into(), "b".into()],
                }],
            )],
            retired_sources: Vec::new(),
        };
        assert_eq!(audit.exit_code(), 8, "the basis failure is checked first");
        assert_eq!(audit.unreleased().len(), 1);
        assert_eq!(audit.retired().len(), 0);
    }

    #[test]
    fn a_retired_org_url_fails_the_exit_code_too() {
        let audit = PinAudit {
            plan: vec![(
                party_pin("Ptyktos", "relayfold", RefKind::Tag, Some("v0.1.0")),
                Verdict::RetiredOrg {
                    org: "Ptyktos".into(),
                },
            )],
            duplicates: Vec::new(),
            retired_sources: Vec::new(),
        };
        assert_eq!(audit.exit_code(), 8);
        assert_eq!(audit.retired().len(), 1);
    }

    #[test]
    fn a_lockfile_retired_source_fails_the_exit_code_too() {
        // No manifest here names a retired org; the lock still resolves one. Same verdict, same
        // exit: the tree is not releasable onto that basis either.
        let audit = PinAudit {
            plan: Vec::new(),
            duplicates: Vec::new(),
            retired_sources: vec![RetiredSource {
                lockfile: PathBuf::from("Cargo.lock"),
                package: "relayfold".into(),
                org: "Ptyktos".into(),
                url: "https://github.com/Ptyktos/relayfold".into(),
                dependents: vec!["transport".into()],
            }],
        };
        assert_eq!(audit.exit_code(), 8);
    }

    /// The lockfile shape the finding measured: caretaker's own lock builds `relayfold` from the
    /// retired org through `transport`, whose manifest pins it by rev. No manifest here names
    /// `Ptyktos`.
    const LOCK_WITH_RETIREMENT_TRANSITIVELY: &str = r#"
[[package]]
name = "relayfold"
version = "0.1.0"
source = "git+https://github.com/Ptyktos/relayfold?rev=afed03555c8bf0b1e3f57e02f423d32e6919c34d#afed03555c8bf0b1e3f57e02f423d32e6919c34d"
dependencies = [
    "transport",
]

[[package]]
name = "transport"
version = "0.1.0"
source = "git+https://github.com/webfold-ai/transport?rev=74e3ce1b177e95e35b21ba3d1ee36a17c17d22e1#74e3ce1b177e95e35b21ba3d1ee36a17c17d22e1"
dependencies = [
    "relayfold 0.1.0 (git+https://github.com/Ptyktos/relayfold?rev=afed03555c8bf0b1e3f57e02f423d32e6919c34d#afed03555c8bf0b1e3f57e02f423d32e6919c34d)",
]

[[package]]
name = "consumer"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

    #[tokio::test]
    async fn a_lockfile_source_under_a_retired_org_is_a_retired_source() {
        let tmp = tempfile::tempdir().unwrap();
        let lock = tmp.path().join("Cargo.lock");
        std::fs::write(&lock, LOCK_WITH_RETIREMENT_TRANSITIVELY).unwrap();
        let audit = audit_pins(
            Vec::new(),
            &GitRefDatasource::new(),
            &Policy::default(),
            None,
            std::slice::from_ref(&lock),
        )
        .await
        .unwrap();
        assert!(audit.plan.is_empty());
        assert_eq!(audit.retired_sources.len(), 1, "{:?}", audit.retired_sources);
        let src = &audit.retired_sources[0];
        assert_eq!(src.lockfile, lock);
        assert_eq!(src.package, "relayfold");
        assert_eq!(src.org, "Ptyktos");
        assert_eq!(src.url, "https://github.com/Ptyktos/relayfold");
        assert_eq!(
            src.dependents,
            vec!["transport"],
            "the git crate that pulls it in"
        );
        assert_eq!(
            audit.exit_code(),
            8,
            "a retired source the lock resolves fails the audit"
        );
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

    #[tokio::test]
    async fn prefer_tags_rewrites_a_branch_pin_into_a_tag() {
        let (_t, remote, _manifest, _c1, _c2) = setup();
        // A manifest of its own: `main`'s tip (c2) carries v0.2.0, so the branch names exactly the commit
        // the release names and the pin can stop tracking a branch.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Cargo.toml");
        std::fs::write(
            &path,
            format!(
                "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\n\n[dependencies]\nbranchy = {{ git = \"{}\", branch = \"main\" }} # keep me\n",
                remote.display()
            ),
        )
        .unwrap();
        let policy = Policy {
            prefer_tags: true,
            ..Policy::default()
        };
        let plan = resolve(scan_manifest(&path).unwrap(), &GitRefDatasource::new(), &policy).await;
        apply(&plan).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        let line = after.lines().find(|l| l.starts_with("branchy")).unwrap();
        // The branch key is gone, the tag is in its place, and the trailing comment survived.
        assert_eq!(
            line,
            format!(
                "branchy = {{ git = \"{}\", tag = \"v0.2.0\" }} # keep me",
                remote.display()
            )
        );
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
    fn scan_tree_skips_scaffold_templates_but_not_broken_manifests() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(".caretaker")
            .join("test-scratch");
        std::fs::create_dir_all(&root).unwrap();
        let tmp = tempfile::Builder::new().prefix("scan-").tempdir_in(root).unwrap();
        std::fs::create_dir_all(tmp.path().join("templates")).unwrap();
        std::fs::write(
            tmp.path().join("templates/Cargo.toml"),
            "[dependencies]\n{{CRATE_NAME}} = { path = \"..\" }\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[dependencies]\nx = { git = \"u\", rev = \"1\" }\n",
        )
        .unwrap();
        assert_eq!(scan_tree(tmp.path()).unwrap().len(), 1);
        // The same tree with a genuinely broken manifest is still an error.
        std::fs::write(tmp.path().join("templates/Cargo.toml"), "[dependencies\nx =").unwrap();
        assert!(scan_tree(tmp.path()).is_err());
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

#[cfg(test)]
mod flake_sync_tests {
    use super::*;

    #[test]
    fn flake_inputs_follow_the_lockfile_and_unrelated_inputs_are_untouched() {
        let flake = "inputs = {\n  a.url = \"git+https://github.com/o/a?rev=1111111111111111111111111111111111111111&shallow=1\";\n  tas.url = \"git+https://github.com/o/caretaker?dir=nix&rev=2222222222222222222222222222222222222222\";\n  b.url = \"git+https://github.com/o/b.git?ref=main&rev=3333333333333333333333333333333333333333\";\n};\n";
        let locked = vec![
            (
                "https://github.com/o/a".to_owned(),
                "4444444444444444444444444444444444444444".to_owned(),
            ),
            (
                "https://github.com/o/b".to_owned(),
                "3333333333333333333333333333333333333333".to_owned(),
            ),
        ];
        let (new, ch) = sync_flake(flake, &locked);
        assert_eq!(ch.len(), 1, "{ch:?}");
        assert_eq!(ch[0].from, "1111111111111111111111111111111111111111");
        assert!(new.contains("o/a?rev=4444444444444444444444444444444444444444&shallow=1"));
        assert!(
            new.contains("2222222222222222222222222222222222222222"),
            "not in the lockfile: untouched"
        );
        assert!(
            new.contains("3333333333333333333333333333333333333333"),
            "already equal: untouched"
        );
        assert_eq!(sync_flake(&new, &locked).1.len(), 0, "idempotent");
    }

    #[test]
    fn a_source_locked_at_two_commits_is_not_guessed() {
        let pkg = |c: &str| LockPackage {
            name: "x".into(),
            source: Some(format!("git+https://github.com/o/x?rev={c}#{c}")),
            dependencies: vec![],
        };
        let two = [
            pkg("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            pkg("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ];
        assert!(locked_git_commits(&two).is_empty());
        assert_eq!(locked_git_commits(&two[..1]).len(), 1);
    }
}

#[cfg(test)]
mod sibling_tests {
    use super::*;

    fn pin(package: &str, rev: &str) -> GitPin {
        GitPin {
            manifest: PathBuf::from("/x/Cargo.toml"),
            path: vec!["dependencies".into(), package.into()],
            dep: package.into(),
            package: package.into(),
            url: "https://github.com/o/servelet".into(),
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
            why: "tip".into(),
        }
    }

    #[test]
    fn crates_of_one_source_move_together_and_do_not_hold_each_other() {
        let old = "9c3dbaa5091b3565ef056c702d560d04da19a978";
        let new = "ad8a0d88cb7867cffcdaa83ccf9afabd87730e65";
        // servelet-tls already moved; core/router/h1 sit on the old commit (one held, one stale, one current).
        let mut plan = vec![
            (pin("servelet-tls", new), Verdict::Current),
            (pin("servelet-core", old), Verdict::Held { why: "x".into() }),
            (pin("servelet-router", old), stale(new)),
            (pin("servelet-h1", old), Verdict::Current),
        ];
        // The lock: the siblings depend on each other, as they do in reality.
        let src = |c: &str| format!("git+https://github.com/o/servelet?rev={c}#{c}");
        let lock: Vec<LockPackage> = [
            ("servelet-core", old),
            ("servelet-router", old),
            ("servelet-h1", old),
            ("servelet-tls", new),
        ]
        .iter()
        .map(|(n, c)| LockPackage {
            name: (*n).into(),
            source: Some(src(c)),
            dependencies: vec!["servelet-core".into()],
        })
        .collect();
        reconcile_with_lock(&mut plan, &lock);
        for (p, v) in &plan {
            if p.package == "servelet-tls" {
                continue;
            }
            assert!(
                matches!(v, Verdict::Stale { to, .. } if to.value == new),
                "{} should move to the new commit with its siblings: {v:?}",
                p.package
            );
        }
    }
}
