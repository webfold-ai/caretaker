//! Release gates: what a release config, the install docs and the installed binary say must agree
//! with the repository.
//!
//! Three failures reached a user because no gate looked:
//!
//! * a release config whose body described another project, and a packaging workflow whose archive
//!   name carried no version (so `latest` could not be told from a stale download);
//! * install docs that said no release exists while a release tag existed;
//! * an installed binary on `PATH` that was not the version the checkout builds (or was shadowed
//!   by an older copy earlier on `PATH`).
//!
//! | Command | Fails when |
//! |---|---|
//! | [`ProfileCommand::ReleaseConfig`](crate::ProfileCommand::ReleaseConfig) | `Cargo.toml` is below the highest `vX.Y.Z` tag or published GitHub release; a `release-plz.toml` release body names no workspace package; a packaging workflow names an archive without a version variable, or builds archives without `SHA256SUMS` |
//! | [`ProfileCommand::DocClaim`](crate::ProfileCommand::DocClaim) | an install or release doc says a release or tag is absent while a semver tag or published GitHub release exists |
//! | [`ProfileCommand::InstalledBinary`](crate::ProfileCommand::InstalledBinary) | a binary is not on `PATH`, reports a version other than `Cargo.toml`'s, or a second copy on `PATH` reports a different one |
//!
//! What they read: files, `git tag`, `<bin> --version`, and the published GitHub releases from
//! `gh release list`. The release lookup is optional: when `gh` is missing, not logged in, offline or
//! the origin is not a `github.com` remote, the gate passes with `releases not checked: <reason>` and
//! judges on git tags alone. The lookup never fails a gate by itself. They do not judge whether a
//! doc's positive claim ("verified") is true. Every other gate here fails when it cannot establish its
//! answer; a repository with nothing to check passes and says `VACUOUS`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use regex::Regex;
use semver::Version;
use serde::Deserialize;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence, git, run_captured};
use crate::{Driver, VerificationResult};

/// How long `<bin> --version` may take.
const VERSION_TIMEOUT: Duration = Duration::from_secs(15);

// ---------------------------------------------------------------------------------------------
// Shared readers
// ---------------------------------------------------------------------------------------------

/// The crate names and the version the checkout builds, from the root `Cargo.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Every package name found (root package plus, for a workspace, the members' `[package].name`).
    pub names: Vec<String>,
    /// The primary binary: the root package name when it has a `[[bin]]` of that name or `src/main.rs`.
    /// Empty for a virtual workspace. Dev and bench binaries are never included.
    pub bins: Vec<String>,
    pub version: Version,
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Read `Cargo.toml` under `workdir`.
///
/// # Errors
/// A reason when the manifest is missing, is not TOML, or has no resolvable semver version.
pub fn read_manifest(workdir: &Path) -> Result<Manifest, String> {
    let text = read(&workdir.join("Cargo.toml"))?;
    let doc: toml::Value = toml::from_str(&text).map_err(|e| format!("Cargo.toml is not valid TOML: {e}"))?;
    let ws_version = doc
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(toml::Value::as_str);
    let pkg = doc.get("package");
    let pkg_version = match pkg.and_then(|p| p.get("version")) {
        Some(toml::Value::String(s)) => Some(s.as_str()),
        // `version.workspace = true`
        Some(t) if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) => ws_version,
        _ => ws_version,
    };
    let raw = pkg_version
        .ok_or_else(|| "Cargo.toml has no [package].version or [workspace.package].version".to_owned())?;
    let version =
        Version::parse(raw).map_err(|e| format!("Cargo.toml version {raw:?} is not semver: {e}"))?;
    let mut names = Vec::new();
    if let Some(n) = pkg.and_then(|p| p.get("name")).and_then(toml::Value::as_str) {
        names.push(n.to_owned());
    }
    if let Some(members) = doc
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
    {
        for m in members.iter().filter_map(toml::Value::as_str) {
            if m.contains('*') {
                continue;
            }
            if let Ok(t) = read(&workdir.join(m).join("Cargo.toml")) {
                if let Ok(d) = toml::from_str::<toml::Value>(&t) {
                    if let Some(n) = d
                        .get("package")
                        .and_then(|p| p.get("name"))
                        .and_then(toml::Value::as_str)
                    {
                        names.push(n.to_owned());
                    }
                }
            }
        }
    }
    // Only the primary binary (named like the root package) is assumed to be installed. A crate
    // often carries dev and bench binaries that are never installed, and running an arbitrary
    // binary with `--version` can start a server, so every other binary must be named in the profile.
    let mut bins: Vec<String> = Vec::new();
    if let Some(n) = pkg.and_then(|p| p.get("name")).and_then(toml::Value::as_str) {
        let declared = doc.get("bin").and_then(toml::Value::as_array).is_some_and(|a| {
            a.iter()
                .any(|b| b.get("name").and_then(toml::Value::as_str) == Some(n))
        });
        if declared || workdir.join("src").join("main.rs").is_file() {
            bins.push(n.to_owned());
        }
    }
    Ok(Manifest { names, bins, version })
}

/// The semver value of every `vX.Y.Z` tag in the checkout (non-semver tags are ignored), highest
/// first.
///
/// # Errors
/// A reason when `git tag` cannot be run.
pub async fn semver_tags(workdir: &Path) -> Result<Vec<Version>, String> {
    // Best effort: tags that exist only on the remote still count. No origin is not a failure here.
    let _ = git(workdir, &["fetch", "--quiet", "--tags", "origin"]).await;
    let out = git(workdir, &["tag", "--list"]).await?;
    if !out.success() {
        return Err(format!("`git tag --list` failed: {}", out.message()));
    }
    let mut tags: Vec<Version> = out
        .stdout
        .lines()
        .filter_map(|l| l.trim().strip_prefix('v'))
        .filter_map(|v| Version::parse(v).ok())
        .collect();
    tags.sort();
    tags.reverse();
    Ok(tags)
}

// ---------------------------------------------------------------------------------------------
// GitHub releases (optional lookup)
// ---------------------------------------------------------------------------------------------

/// How long `gh release list` may take.
const GH_TIMEOUT: Duration = Duration::from_secs(30);

/// One row of `gh release list --json tagName,isDraft,isPrerelease`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GhRelease {
    pub tag_name: String,
    #[serde(default)]
    pub is_draft: bool,
    #[serde(default)]
    pub is_prerelease: bool,
}

/// Lists the releases of a GitHub repository (`owner/repo`), as the JSON `gh` prints them.
#[async_trait]
pub trait ReleaseLookup: Send + Sync {
    /// # Errors
    /// A reason when the listing cannot be obtained: no `gh`, not logged in, offline, a timeout.
    async fn list_json(&self, repo: &str) -> Result<String, String>;
}

/// The real lookup: `gh release list` through [`run_captured`].
#[derive(Debug, Default, Clone, Copy)]
pub struct GhCli;

#[async_trait]
impl ReleaseLookup for GhCli {
    async fn list_json(&self, repo: &str) -> Result<String, String> {
        let args: Vec<String> = [
            "release",
            "list",
            "--repo",
            repo,
            "--json",
            "tagName,isDraft,isPrerelease",
            "--limit",
            "100",
        ]
        .iter()
        .map(|a| (*a).to_owned())
        .collect();
        // A gate must never block on a login prompt.
        let env = [("GH_PROMPT_DISABLED".to_owned(), "1".to_owned())];
        let out = run_captured("gh", &args, Path::new("/"), &env, GH_TIMEOUT).await?;
        if !out.success() {
            return Err(format!("`gh release list` failed: {}", out.message()));
        }
        Ok(out.stdout)
    }
}

/// `owner/repo` for a `github.com` remote in the https, `ssh://` or scp-like form. Any credentials
/// in the URL are dropped and never returned. `None` for another host or a malformed path.
#[must_use]
pub fn github_slug(remote: &str) -> Option<String> {
    let remote = remote.trim();
    let (authority, path) = match remote.split_once("://") {
        Some((_, rest)) => rest.split_once('/')?,
        // scp-like: [user@]host:owner/repo
        None => remote.split_once(':')?,
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = host.split(':').next().unwrap_or(host);
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

/// Parse `gh release list --json` output.
///
/// # Errors
/// A reason when the text is not a JSON array of release rows.
pub fn parse_gh_releases(json: &str) -> Result<Vec<GhRelease>, String> {
    serde_json::from_str(json).map_err(|e| format!("gh printed no release JSON: {e}"))
}

/// The `vX.Y.Z` versions of the published releases, highest first. Drafts, prereleases and tags
/// that are not plain `vX.Y.Z` semver are ignored.
#[must_use]
pub fn published_versions(releases: &[GhRelease]) -> Vec<Version> {
    let mut v: Vec<Version> = releases
        .iter()
        .filter(|r| !r.is_draft && !r.is_prerelease)
        .filter_map(|r| r.tag_name.strip_prefix('v'))
        .filter_map(|s| Version::parse(s).ok())
        .filter(|v| v.pre.is_empty() && v.build.is_empty())
        .collect();
    v.sort();
    v.reverse();
    v
}

async fn github_repo(workdir: &Path) -> Result<String, String> {
    let out = git(workdir, &["remote", "get-url", "origin"]).await?;
    if !out.success() {
        return Err("the checkout has no origin remote".to_owned());
    }
    github_slug(&out.stdout).ok_or_else(|| "origin is not a github.com repository".to_owned())
}

/// The published GitHub release versions (highest first) and, when the lookup could not run, the
/// note `releases not checked: <reason>`. Never fails: every reason becomes a note.
pub async fn lookup_releases(workdir: &Path, source: &dyn ReleaseLookup) -> (Vec<Version>, Option<String>) {
    let repo = match github_repo(workdir).await {
        Ok(repo) => repo,
        Err(reason) => return (Vec::new(), Some(format!("releases not checked: {reason}"))),
    };
    let json = match source.list_json(&repo).await {
        Ok(json) => json,
        Err(reason) => return (Vec::new(), Some(format!("releases not checked: {reason}"))),
    };
    match parse_gh_releases(&json) {
        Ok(releases) => (published_versions(&releases), None),
        Err(reason) => (Vec::new(), Some(format!("releases not checked: {reason}"))),
    }
}

/// What the release gates know about the published versions of a checkout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseView {
    /// `vX.Y.Z` git tags, highest first.
    pub tags: Vec<Version>,
    /// Published GitHub release versions, highest first. Empty when the lookup did not run.
    pub releases: Vec<Version>,
    /// `releases not checked: <reason>` when the GitHub lookup could not run.
    pub note: Option<String>,
}

/// The highest published version and where it was published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Published {
    Tag(Version),
    Release(Version),
}

impl Published {
    fn describe(&self) -> String {
        match self {
            Self::Tag(v) => format!("tag v{v} exists"),
            Self::Release(v) => format!("GitHub release v{v} exists"),
        }
    }
}

impl ReleaseView {
    /// The highest published version from git tags or GitHub releases. A tie goes to the tag. A
    /// release with no tag counts.
    #[must_use]
    pub fn highest(&self) -> Option<Published> {
        match (self.tags.first(), self.releases.first()) {
            (Some(t), Some(r)) if r > t => Some(Published::Release(r.clone())),
            (Some(t), _) => Some(Published::Tag(t.clone())),
            (None, Some(r)) => Some(Published::Release(r.clone())),
            (None, None) => None,
        }
    }
}

/// Tags and GitHub releases of a checkout.
///
/// # Errors
/// A reason when `git tag --list` cannot run. A failed release lookup is a note, not an error.
#[tracing::instrument(skip_all, err)]
pub async fn release_view(workdir: &Path, source: &dyn ReleaseLookup) -> Result<ReleaseView, String> {
    let tags = semver_tags(workdir).await?;
    let (releases, note) = lookup_releases(workdir, source).await;
    Ok(ReleaseView { tags, releases, note })
}

/// A passing or failing evidence row. A release-lookup `note` is appended to the summary either way.
fn finish(
    subject: &EvaluationSubject,
    kind: EvidenceKind,
    producer: &str,
    started: chrono::DateTime<Utc>,
    findings: Vec<String>,
    ok_text: String,
    note: Option<&str>,
) -> Evidence {
    let suffix = note.map_or_else(String::new, |n| format!("; {n}"));
    if findings.is_empty() {
        gate_evidence(
            subject,
            kind,
            producer,
            EvidenceStatus::Passed,
            format!("{ok_text}{suffix}"),
            started,
        )
    } else {
        failed(
            subject,
            kind,
            producer,
            format!("{}{suffix}", findings.join("; ")),
            started,
        )
    }
}

// ---------------------------------------------------------------------------------------------
// ReleaseConfig
// ---------------------------------------------------------------------------------------------

/// Does a workflow archive name carry a version? `${TAG}`, `${VERSION}`, `$TAG`,
/// `${{ github.ref_name }}`, `${{ env.TAG }}`: an expansion whose name says tag, version or ref.
#[must_use]
pub fn name_has_version(name: &str) -> bool {
    let Ok(re) = Regex::new(
        r"(?i)\$\{\{[^}]*(tag|version|ref_name|ref)[^}]*\}\}|\$\{?[A-Za-z_]*(tag|version)[A-Za-z_]*\}?",
    ) else {
        return false;
    };
    re.is_match(name)
}

/// Findings for a release workflow's text: archive names without a version, archives without sums.
#[must_use]
pub fn workflow_findings(file: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(archive) = Regex::new(r#"[^\s"'`]*\.tar\.gz"#) else {
        return out;
    };
    let mut builds_archives = false;
    // Comment lines describe archives, they do not build them.
    let code: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for m in archive.find_iter(&code) {
        let name = m.as_str();
        // A glob, or a placeholder in angle brackets, names no single archive.
        if name.contains('*') || name.contains('<') {
            continue;
        }
        builds_archives = true;
        if !name_has_version(name) {
            out.push(format!(
                "{file}: archive name {name:?} has no version or tag variable, so a release cannot be told from another"
            ));
        }
    }
    if builds_archives && !text.contains("SHA256SUMS") && !text.contains("sha256sum") {
        out.push(format!(
            "{file}: builds release archives but never writes SHA256SUMS"
        ));
    }
    out
}

/// Findings for `release-plz.toml`: a release body that names none of the workspace's packages.
#[must_use]
pub fn release_plz_findings(text: &str, names: &[String]) -> Vec<String> {
    let doc = match toml::from_str::<toml::Value>(text) {
        Ok(d) => d,
        Err(e) => return vec![format!("release-plz.toml is not valid TOML: {e}")],
    };
    let mut bodies = Vec::new();
    collect_bodies(&doc, &mut bodies);
    let mut out = Vec::new();
    for body in bodies {
        let lower = body.to_lowercase();
        let names_a_package = names.iter().any(|n| lower.contains(&n.to_lowercase()));
        if !names_a_package && !body.contains("{{ package }}") && !body.contains("{{package}}") {
            let first = body.lines().next().unwrap_or("").trim();
            out.push(format!(
                "release-plz.toml: a release body names no workspace package ({}) and uses no `{{{{ package }}}}`; it starts {first:?}",
                names.join(", ")
            ));
        }
    }
    out
}

fn collect_bodies(v: &toml::Value, out: &mut Vec<String>) {
    match v {
        toml::Value::Table(t) => {
            for (k, val) in t {
                if k == "git_release_body" {
                    if let Some(s) = val.as_str() {
                        out.push(s.to_owned());
                    }
                } else {
                    collect_bodies(val, out);
                }
            }
        }
        toml::Value::Array(a) => a.iter().for_each(|x| collect_bodies(x, out)),
        _ => {}
    }
}

fn workflow_files(workdir: &Path) -> Vec<PathBuf> {
    let dir = workdir.join(".github").join("workflows");
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Run the release-config checks over a checkout, against its tags and GitHub releases.
///
/// # Errors
/// A reason when the manifest cannot be read.
pub fn check_release_config(workdir: &Path, view: &ReleaseView) -> Result<(Vec<String>, bool), String> {
    let manifest = read_manifest(workdir)?;
    let mut findings = Vec::new();
    let mut checked = false;
    if let Some(top) = view.tags.first() {
        checked = true;
        if manifest.version < *top {
            findings.push(format!(
                "Cargo.toml version {} is below the highest release tag v{top}",
                manifest.version
            ));
        }
    }
    if let Some(top) = view.releases.first() {
        checked = true;
        if manifest.version < *top {
            findings.push(format!(
                "Cargo.toml version {} is below the published GitHub release v{top}",
                manifest.version
            ));
        }
    }
    let plz = workdir.join("release-plz.toml");
    if plz.exists() {
        checked = true;
        findings.extend(release_plz_findings(&read(&plz)?, &manifest.names));
    }
    for wf in workflow_files(workdir) {
        let text = read(&wf)?;
        // Only a workflow that publishes a release is a release workflow.
        let publishes =
            text.contains("gh release") || text.contains("action-gh-release") || text.contains("softprops");
        let packages = text.contains(".tar.gz");
        if publishes || packages {
            checked = true;
            let rel = wf.strip_prefix(workdir).unwrap_or(&wf).display().to_string();
            findings.extend(workflow_findings(&rel, &text));
        }
    }
    Ok((findings, checked))
}

/// Fails when the release configuration contradicts the repository.
#[derive(Debug, Default, Clone)]
pub struct ReleaseConfigDriver;

#[async_trait]
impl Driver for ReleaseConfigDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::ReleaseConsistency
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-release-config";
        let view = match release_view(workdir, &GhCli).await {
            Ok(view) => view,
            Err(reason) => {
                return Ok(failed(
                    subject,
                    self.kind(),
                    producer,
                    format!("release config could not be checked: {reason}"),
                    started,
                ))
            }
        };
        Ok(match check_release_config(workdir, &view) {
            Ok((findings, checked)) => {
                let ok = if checked {
                    "release config agrees with Cargo.toml, the tags and the releases".to_owned()
                } else {
                    "VACUOUS: no release tag, release, release-plz.toml or packaging workflow to check"
                        .to_owned()
                };
                finish(
                    subject,
                    self.kind(),
                    producer,
                    started,
                    findings,
                    ok,
                    view.note.as_deref(),
                )
            }
            Err(reason) => failed(
                subject,
                self.kind(),
                producer,
                format!("release config could not be checked: {reason}"),
                started,
            ),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// DocClaim
// ---------------------------------------------------------------------------------------------

/// Phrases that say a release or tag is absent.
fn absence_patterns() -> Vec<Regex> {
    [
        r"(?i)\bno (stable |tagged |published )?releases?\b[^.\n]{0,40}\b(exists?|published|yet|available|has been)\b",
        r"(?i)\bno (git )?tags?\b[^.\n]{0,30}\b(exists?|published|yet)\b",
        r"(?i)\b(not|never) (yet )?(been )?(released|published|tagged)\b",
        r"(?i)\bhas not (yet )?been (released|published|tagged)\b",
        r"(?i)\btag `?v?\d+\.\d+\.\d+`?[^.\n]{0,30}\bdoes not exist\b",
        r"(?i)\bneeds? (the )?tag `?v?\d+\.\d+\.\d+`?,? which does not exist\b",
    ]
    .iter()
    .filter_map(|p| Regex::new(p).ok())
    .collect()
}

/// `(line number, line)` for every line of `text` that claims a release or tag is absent.
#[must_use]
pub fn absence_claims(text: &str) -> Vec<(usize, String)> {
    let pats = absence_patterns();
    text.lines()
        .enumerate()
        .filter(|(_, l)| pats.iter().any(|p| p.is_match(l)))
        .map(|(i, l)| (i + 1, l.trim().chars().take(160).collect()))
        .collect()
}

fn doc_files(workdir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for rel in [
        "README.md",
        "INSTALL.md",
        "RELEASING.md",
        "docs/INSTALL.md",
        "docs/install.md",
        "docs/RELEASING.md",
    ] {
        let p = workdir.join(rel);
        if p.is_file() {
            v.push(p);
        }
    }
    for dir in ["docs/install", "docs/releases"] {
        if let Ok(rd) = std::fs::read_dir(workdir.join(dir)) {
            let mut files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
                .collect();
            files.sort();
            v.extend(files);
        }
    }
    v
}

/// The banned product name, assembled at run time so this checker is not itself an
/// occurrence of it: the owner's ruling bans it from every living surface.
fn banned_name() -> String {
    ["sang", "sec"].concat()
}

/// A signed evidence ledger is immutable history, not a living surface: rewriting a
/// signed record invalidates its signature, so the name check skips it.
fn is_immutable_history(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("evidence.jsonl")
}

/// Every living first-party file line that carries the banned name, case-insensitively.
///
/// Walks the checkout, skipping build output, VCS metadata and the test scratch space.
fn banned_name_findings(workdir: &Path) -> Vec<String> {
    let needle = banned_name().to_lowercase();
    let mut findings = Vec::new();
    let mut stack = vec![workdir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                if matches!(name.as_ref(), ".git" | "target" | "node_modules" | ".caretaker") {
                    continue;
                }
                stack.push(path);
            } else if kind.is_file() && !is_immutable_history(&path) {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let rel = path.strip_prefix(workdir).unwrap_or(&path);
                for (n, line) in text.lines().enumerate() {
                    if line.to_lowercase().contains(&needle) {
                        findings.push(format!(
                            "{}:{} names the banned product name",
                            rel.display(),
                            n + 1
                        ));
                    }
                }
            }
        }
    }
    findings.sort();
    findings
}

/// Run the doc-claim check over a checkout, against its tags and GitHub releases, and
/// the banned-name check over its living files.
///
/// # Errors
/// A reason when a doc cannot be read.
pub fn check_doc_claims(workdir: &Path, view: &ReleaseView) -> Result<(Vec<String>, usize), String> {
    let docs = doc_files(workdir);
    let published = view.highest();
    let mut findings = Vec::new();
    for doc in &docs {
        let rel = doc.strip_prefix(workdir).unwrap_or(doc).display().to_string();
        for (n, line) in absence_claims(&read(doc)?) {
            if let Some(top) = &published {
                findings.push(caretaker_domain::redact::redact_text(&format!(
                    "{rel}:{n} says a release or tag is absent ({line:?}) but {}",
                    top.describe()
                )));
            }
        }
    }
    findings.extend(banned_name_findings(workdir));
    Ok((findings, docs.len()))
}

/// Fails when an install or release doc denies a release that a tag or a published GitHub release
/// proves exists.
#[derive(Debug, Default, Clone)]
pub struct DocClaimDriver;

#[async_trait]
impl Driver for DocClaimDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::DocClaim
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-doc-claim";
        let view = match release_view(workdir, &GhCli).await {
            Ok(view) => view,
            Err(reason) => {
                return Ok(failed(
                    subject,
                    self.kind(),
                    producer,
                    format!("doc claims could not be checked: {reason}"),
                    started,
                ))
            }
        };
        Ok(match check_doc_claims(workdir, &view) {
            Ok((findings, docs)) => {
                let ok = if docs == 0 {
                    "VACUOUS: no install or release doc found".to_owned()
                } else {
                    format!(
                        "{docs} install/release doc(s) deny no release that a tag or release proves; no living first-party file names the banned product name"
                    )
                };
                finish(
                    subject,
                    self.kind(),
                    producer,
                    started,
                    findings,
                    ok,
                    view.note.as_deref(),
                )
            }
            Err(reason) => failed(
                subject,
                self.kind(),
                producer,
                format!("doc claims could not be checked: {reason}"),
                started,
            ),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// InstalledBinary
// ---------------------------------------------------------------------------------------------

/// The first semver in `--version` output (`webfold v0.2.0`, `0.2.0`, `tool 1.2.3-rc.1 (abc)`).
#[must_use]
pub fn parse_reported(output: &str) -> Option<Version> {
    let re = Regex::new(r"v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)").ok()?;
    let found = re
        .captures_iter(output)
        .find_map(|c| Version::parse(c.get(1)?.as_str()).ok());
    found
}

/// Every executable called `bin` on `path_env`, in `PATH` order, without duplicates.
#[must_use]
pub fn find_on_path(bin: &str, path_env: &str) -> Vec<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in path_env.split(':').filter(|d| !d.is_empty()) {
        let p = Path::new(dir).join(bin);
        let runnable = p
            .metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
        if runnable && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

async fn reported_version(bin: &Path) -> Result<Version, String> {
    let out = run_captured(
        &bin.display().to_string(),
        &["--version".to_owned()],
        Path::new("/"),
        &[],
        VERSION_TIMEOUT,
    )
    .await?;
    if !out.success() {
        return Err(format!(
            "`{} --version` exited {:?}: {}",
            bin.display(),
            out.code,
            out.message()
        ));
    }
    parse_reported(&format!("{}{}", out.stdout, out.stderr)).ok_or_else(|| {
        format!(
            "`{} --version` printed no semver: {:?}",
            bin.display(),
            out.stdout.trim()
        )
    })
}

/// Check each binary in `bins` against `want`.
pub async fn check_installed(bins: &[String], want: &Version, path_env: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for bin in bins {
        let copies = find_on_path(bin, path_env);
        let Some(first) = copies.first() else {
            findings.push(format!("{bin} is not installed on PATH"));
            continue;
        };
        for (i, copy) in copies.iter().enumerate() {
            match reported_version(copy).await {
                Err(e) => findings.push(e),
                Ok(v) if v != *want => findings.push(if i == 0 {
                    format!(
                        "{bin} on PATH ({}) reports {v}, the checkout builds {want}",
                        first.display()
                    )
                } else {
                    format!(
                        "{} is shadowed: it reports {v}, the checkout builds {want}",
                        copy.display()
                    )
                }),
                Ok(_) => {}
            }
        }
    }
    findings
}

/// Fails when the binary on `PATH` is not the version the checkout builds.
#[derive(Debug, Default, Clone)]
pub struct InstalledBinaryDriver {
    bins: Vec<String>,
    path_env: Option<String>,
}

impl InstalledBinaryDriver {
    /// `bins` empty means the checkout's own binaries; `path_env` `None` means the process `PATH`.
    #[must_use]
    pub fn new(bins: Vec<String>, path_env: Option<String>) -> Self {
        Self { bins, path_env }
    }
}

#[async_trait]
impl Driver for InstalledBinaryDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::InstalledBinary
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-installed-binary";
        let manifest = match read_manifest(workdir) {
            Ok(m) => m,
            Err(reason) => {
                return Ok(failed(
                    subject,
                    self.kind(),
                    producer,
                    format!("installed binary could not be checked: {reason}"),
                    started,
                ))
            }
        };
        let bins = if self.bins.is_empty() {
            manifest.bins.clone()
        } else {
            self.bins.clone()
        };
        if bins.is_empty() {
            return Ok(failed(
                subject,
                self.kind(),
                producer,
                "installed binary could not be checked: Cargo.toml has no primary binary (a root package with a bin of its own name) and the profile lists none; set `bins`".to_owned(),
                started,
            ));
        }
        let path_env = self
            .path_env
            .clone()
            .unwrap_or_else(|| std::env::var("PATH").unwrap_or_default());
        let findings = check_installed(&bins, &manifest.version, &path_env).await;
        Ok(finish(
            subject,
            self.kind(),
            producer,
            started,
            findings,
            format!("{} on PATH report {}", bins.join(", "), manifest.version),
            None,
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::gates::testkit::{git as tgit, origin_and_work, scratch, write};
    use std::os::unix::fs::PermissionsExt;

    fn subject() -> EvaluationSubject {
        use caretaker_domain::{
            digest::Digest,
            identifier::{GitSha, PatchId, RepositoryId},
        };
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

    const CARGO: &str = "[package]\nname = \"widget\"\nversion = \"0.2.0\"\nedition = \"2021\"\n";
    const GOOD_WF: &str = "run: |\n  tar -czf \"dist/widget-${TAG}-${TARGET}.tar.gz\" x\n  sha256sum *.tar.gz > SHA256SUMS\n  gh release upload \"$TAG\" dist/*\n";
    const GOOD_BODY: &str = "[workspace]\ngit_release_body = \"\"\"\\\n# widget v{{ version }}\n\"\"\"\n";

    async fn status(driver: &dyn Driver, work: &Path) -> (EvidenceStatus, String) {
        let ev = driver
            .execute(&subject(), &CargoRunner::default(), work)
            .await
            .unwrap();
        (ev.status, ev.summary)
    }

    fn repo_with(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let s = scratch();
        let (_origin, work) = origin_and_work(s.path());
        write(&work, "Cargo.toml", CARGO);
        write(&work, "src/main.rs", "fn main() {}\n");
        for (p, c) in files {
            write(&work, p, c);
        }
        tgit(&work, &["add", "-A"]);
        tgit(&work, &["commit", "-q", "-m", "files"]);
        (s, work)
    }

    // ---- ReleaseConfig ------------------------------------------------------------------

    #[tokio::test]
    async fn release_config_passes_when_everything_agrees() {
        let (_s, w) = repo_with(&[
            ("release-plz.toml", GOOD_BODY),
            (".github/workflows/rel.yml", GOOD_WF),
        ]);
        tgit(&w, &["tag", "v0.2.0"]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(!msg.contains("VACUOUS"));
    }

    #[tokio::test]
    async fn control_a_release_body_for_another_project_fails() {
        // The shipped defect: the body described `Webfold-coding-agent` in the webfold repo.
        let other =
            "[workspace]\ngit_release_body = \"\"\"\\\n# Webfold-coding-agent v{{ version }}\n\"\"\"\n";
        let (_s, w) = repo_with(&[("release-plz.toml", other)]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("names no workspace package"), "{msg}");
        assert!(msg.contains("Webfold-coding-agent"), "{msg}");
    }

    #[tokio::test]
    async fn control_an_archive_name_without_a_version_fails() {
        // The shipped defect: `dist/webfold-${TARGET}.tar.gz`.
        let wf = "run: |\n  tar -czf \"dist/widget-${TARGET}.tar.gz\" x\n  sha256sum *.tar.gz > SHA256SUMS\n";
        let (_s, w) = repo_with(&[(".github/workflows/rel.yml", wf)]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("no version or tag variable"), "{msg}");
    }

    #[tokio::test]
    async fn control_archives_without_sums_fail() {
        let wf = "run: |\n  tar -czf \"dist/widget-${TAG}.tar.gz\" x\n";
        let (_s, w) = repo_with(&[(".github/workflows/rel.yml", wf)]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("SHA256SUMS"), "{msg}");
    }

    #[tokio::test]
    async fn control_a_version_below_the_highest_tag_fails() {
        let (_s, w) = repo_with(&[]);
        tgit(&w, &["tag", "v0.3.0"]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("below the highest release tag v0.3.0"), "{msg}");
    }

    #[tokio::test]
    async fn nothing_to_check_is_vacuous_not_silent() {
        let (_s, w) = repo_with(&[]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(msg.starts_with("VACUOUS"), "{msg}");
    }

    #[tokio::test]
    async fn an_unreadable_manifest_fails() {
        let s = scratch();
        let (_o, w) = origin_and_work(s.path());
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("could not be checked"), "{msg}");
    }

    #[test]
    fn control_comments_and_placeholders_name_no_archive() {
        let wf = "# (webfold-v0.1.0-<target>.tar.gz is the old name)\nrun: tar -czf \"dist/w-${TAG}.tar.gz\" x\n  sha256sum * > SHA256SUMS\n";
        assert!(
            workflow_findings("w.yml", wf).is_empty(),
            "{:?}",
            workflow_findings("w.yml", wf)
        );
        let bad = "# tag in a comment: ${TAG}\nrun: tar -czf dist/w.tar.gz x\n  sha256sum * > SHA256SUMS\n";
        assert_eq!(workflow_findings("w.yml", bad).len(), 1);
    }

    #[tokio::test]
    async fn control_an_unparseable_release_plz_fails() {
        // The shipped defect: a stray `EOF` line after the closing quotes.
        let broken = format!("{GOOD_BODY}EOF\n");
        let (_s, w) = repo_with(&[("release-plz.toml", broken.as_str())]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("not valid TOML"), "{msg}");
    }

    #[test]
    fn version_variables_are_recognised() {
        for good in [
            "a-${TAG}.tar.gz",
            "a-$VERSION.tar.gz",
            "a-${{ github.ref_name }}.tar.gz",
            "a-${{ env.TAG }}.tar.gz",
        ] {
            assert!(name_has_version(good), "{good}");
        }
        for bad in ["a-${TARGET}.tar.gz", "a-${{ matrix.target }}.tar.gz", "a.tar.gz"] {
            assert!(!name_has_version(bad), "{bad}");
        }
    }

    // ---- DocClaim -----------------------------------------------------------------------

    #[tokio::test]
    async fn control_a_doc_denying_a_release_that_a_tag_proves_fails() {
        let doc = "# Install\n\nNo release is published yet.\n";
        let (_s, w) = repo_with(&[("docs/INSTALL.md", doc)]);
        tgit(&w, &["tag", "v0.1.0"]);
        let (st, msg) = status(&DocClaimDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(
            msg.contains("docs/INSTALL.md:3") && msg.contains("v0.1.0 exists"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn the_same_doc_passes_when_no_tag_exists() {
        let doc = "# Install\n\nNo release is published yet.\n";
        let (_s, w) = repo_with(&[("docs/INSTALL.md", doc)]);
        let (st, msg) = status(&DocClaimDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
    }

    #[tokio::test]
    async fn a_doc_that_names_the_release_passes() {
        let doc = "# Install\n\nThe latest release is v0.1.0; download it.\n";
        let (_s, w) = repo_with(&[("README.md", doc)]);
        tgit(&w, &["tag", "v0.1.0"]);
        let (st, msg) = status(&DocClaimDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
    }

    #[test]
    fn absence_phrases_are_found_and_neutral_text_is_not() {
        for bad in [
            "No release is published yet.",
            "There is no tag yet.",
            "It has not been released.",
            "Needs tag v0.1.0, which does not exist.",
            "The tag v0.1.0 does not exist.",
        ] {
            assert!(!absence_claims(bad).is_empty(), "{bad}");
        }
        for ok in [
            "Download the release from GitHub.",
            "Releases are built by CI.",
            "Use the latest tag.",
        ] {
            assert!(absence_claims(ok).is_empty(), "{ok}");
        }
    }

    #[tokio::test]
    async fn no_docs_is_vacuous() {
        let (_s, w) = repo_with(&[]);
        tgit(&w, &["tag", "v0.1.0"]);
        let (st, msg) = status(&DocClaimDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(msg.starts_with("VACUOUS"), "{msg}");
    }

    // ---- InstalledBinary ----------------------------------------------------------------

    fn fake_bin(dir: &Path, name: &str, says: &str) {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\necho '{says}'\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn driver(path: &str) -> InstalledBinaryDriver {
        InstalledBinaryDriver::new(vec![], Some(path.to_owned()))
    }

    #[tokio::test]
    async fn installed_binary_passes_when_versions_match() {
        let (s, w) = repo_with(&[]);
        let bin = s.path().join("bin");
        fake_bin(&bin, "widget", "widget v0.2.0");
        let (st, msg) = status(&driver(&bin.display().to_string()), &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
    }

    #[tokio::test]
    async fn control_a_stale_installed_binary_fails() {
        let (s, w) = repo_with(&[]);
        let bin = s.path().join("bin");
        fake_bin(&bin, "widget", "widget v0.1.0");
        let (st, msg) = status(&driver(&bin.display().to_string()), &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(
            msg.contains("reports 0.1.0") && msg.contains("builds 0.2.0"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn control_a_missing_binary_fails() {
        let (s, w) = repo_with(&[]);
        let empty = s.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let (st, msg) = status(&driver(&empty.display().to_string()), &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("not installed on PATH"), "{msg}");
    }

    #[tokio::test]
    async fn control_a_shadowed_old_copy_fails_even_when_the_first_is_right() {
        let (s, w) = repo_with(&[]);
        let (good, old) = (s.path().join("good"), s.path().join("old"));
        fake_bin(&good, "widget", "widget v0.2.0");
        fake_bin(&old, "widget", "widget v0.1.0");
        let path = format!("{}:{}", good.display(), old.display());
        let (st, msg) = status(&driver(&path), &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("is shadowed"), "{msg}");
    }

    #[tokio::test]
    async fn control_a_binary_that_prints_no_version_fails() {
        let (s, w) = repo_with(&[]);
        let bin = s.path().join("bin");
        fake_bin(&bin, "widget", "hello");
        let (st, msg) = status(&driver(&bin.display().to_string()), &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("printed no semver"), "{msg}");
    }

    #[test]
    fn reported_versions_parse() {
        assert_eq!(parse_reported("webfold v0.2.0\n"), Version::parse("0.2.0").ok());
        assert_eq!(
            parse_reported("t 1.2.3-rc.1 (abc)"),
            Version::parse("1.2.3-rc.1").ok()
        );
        assert_eq!(parse_reported("no version"), None);
    }

    #[test]
    fn control_dev_and_bench_binaries_are_not_assumed_installed() {
        let s = scratch();
        write(
            s.path(),
            "Cargo.toml",
            "[package]\nname=\"widget\"\nversion=\"1.0.0\"\n[[bin]]\nname=\"widget\"\npath=\"src/main.rs\"\n[[bin]]\nname=\"bench\"\npath=\"src/bench.rs\"\n[[bin]]\nname=\"widget-server\"\npath=\"src/s.rs\"\n",
        );
        assert_eq!(read_manifest(s.path()).unwrap().bins, vec!["widget".to_owned()]);
    }

    #[tokio::test]
    async fn control_a_virtual_workspace_must_name_its_binaries() {
        let s = scratch();
        let (_o, w) = origin_and_work(s.path());
        write(
            &w,
            "Cargo.toml",
            "[workspace]\nmembers=[]\n[workspace.package]\nversion=\"1.0.0\"\n",
        );
        let (st, msg) = status(&InstalledBinaryDriver::default(), &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("no primary binary"), "{msg}");
    }

    #[test]
    fn manifest_reads_workspace_version_and_bins() {
        let s = scratch();
        write(
            s.path(),
            "Cargo.toml",
            "[workspace]\nmembers=[\"a\"]\n[workspace.package]\nversion=\"1.4.0\"\n",
        );
        write(
            s.path(),
            "a/Cargo.toml",
            "[package]\nname=\"a\"\nversion.workspace=true\n",
        );
        let m = read_manifest(s.path()).unwrap();
        assert_eq!(m.version, Version::new(1, 4, 0));
        assert_eq!(m.names, vec!["a".to_owned()]);
        assert!(m.bins.is_empty(), "a virtual workspace has no primary binary");
    }

    // ---- GitHub releases (optional lookup) ----------------------------------------------

    /// Shaped like real `gh release list --json tagName,isDraft,isPrerelease,...` output.
    const GH_REAL: &str = r#"[
  {"isDraft":false,"isLatest":true,"isPrerelease":false,"name":"widget 0.2.0","publishedAt":"2026-11-01T10:00:00Z","tagName":"v0.2.0"},
  {"isDraft":true,"isLatest":false,"isPrerelease":false,"name":"widget 0.9.0 (draft)","publishedAt":null,"tagName":"v0.9.0"},
  {"isDraft":false,"isLatest":false,"isPrerelease":true,"name":"widget 0.8.0-rc.1","publishedAt":"2026-10-01T10:00:00Z","tagName":"v0.8.0"},
  {"isDraft":false,"isLatest":false,"isPrerelease":false,"name":"nightly","publishedAt":"2026-10-02T10:00:00Z","tagName":"nightly"},
  {"isDraft":false,"isLatest":false,"isPrerelease":false,"name":"widget 0.1.0","publishedAt":"2026-09-01T10:00:00Z","tagName":"v0.1.0"}
]"#;

    /// A lookup that never touches the network: it returns a canned answer.
    struct Canned(Result<String, String>);

    #[async_trait]
    impl ReleaseLookup for Canned {
        async fn list_json(&self, _repo: &str) -> Result<String, String> {
            self.0.clone()
        }
    }

    fn view(tags: &[&str], releases: &[&str]) -> ReleaseView {
        ReleaseView {
            tags: tags.iter().map(|t| Version::parse(t).unwrap()).collect(),
            releases: releases.iter().map(|t| Version::parse(t).unwrap()).collect(),
            note: None,
        }
    }

    #[test]
    fn real_gh_listing_drops_drafts_prereleases_and_non_semver() {
        let rows = parse_gh_releases(GH_REAL).unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(
            published_versions(&rows),
            vec![Version::new(0, 2, 0), Version::new(0, 1, 0)]
        );
        assert!(parse_gh_releases("not json").is_err());
        assert_eq!(published_versions(&parse_gh_releases("[]").unwrap()), vec![]);
    }

    #[test]
    fn github_slug_handles_the_remote_forms_and_drops_credentials() {
        assert_eq!(
            github_slug("https://github.com/webfold-ai/caretaker.git").as_deref(),
            Some("webfold-ai/caretaker")
        );
        let with_token = "https://x-access-token:SECRET123@github.com/webfold-ai/caretaker.git";
        let slug = github_slug(with_token).unwrap();
        assert_eq!(slug, "webfold-ai/caretaker");
        assert!(!slug.contains("SECRET123"));
        assert_eq!(
            github_slug("git@github.com:webfold-ai/caretaker.git").as_deref(),
            Some("webfold-ai/caretaker")
        );
        assert_eq!(
            github_slug("ssh://git@github.com/webfold-ai/caretaker").as_deref(),
            Some("webfold-ai/caretaker")
        );
        assert_eq!(github_slug("https://gitlab.com/a/b.git"), None);
        assert_eq!(github_slug("https://github.com/only-owner"), None);
        assert_eq!(github_slug("/home/user/origin.git"), None);
    }

    #[test]
    fn highest_counts_a_release_with_no_tag_and_a_tie_goes_to_the_tag() {
        assert_eq!(
            view(&[], &["0.1.0"]).highest(),
            Some(Published::Release(Version::new(0, 1, 0)))
        );
        assert_eq!(
            view(&["0.1.0"], &["0.2.0"]).highest(),
            Some(Published::Release(Version::new(0, 2, 0)))
        );
        assert_eq!(
            view(&["0.3.0"], &["0.2.0"]).highest(),
            Some(Published::Tag(Version::new(0, 3, 0)))
        );
        assert_eq!(view(&[], &[]).highest(), None);
    }

    #[test]
    fn control_a_doc_denying_a_release_that_only_github_has_fails() {
        // No git tag at all: only a published GitHub release exists.
        let doc = "# Install\n\nNo release is published yet.\n";
        let s = scratch();
        write(s.path(), "docs/INSTALL.md", doc);
        let (findings, docs) = check_doc_claims(s.path(), &view(&[], &["0.1.0"])).unwrap();
        assert_eq!(docs, 1);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("docs/INSTALL.md:3"), "{findings:?}");
        assert!(
            findings[0].contains("GitHub release v0.1.0 exists"),
            "{findings:?}"
        );
        // And the same doc passes when neither a tag nor a release exists.
        let (none, _) = check_doc_claims(s.path(), &view(&[], &[])).unwrap();
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn the_name_check_is_red_on_a_planted_occurrence_and_green_on_a_clean_tree() {
        let s = scratch();
        write(s.path(), "README.md", "# clean\n\nnothing to see\n");
        let (clean, _) = check_doc_claims(s.path(), &view(&[], &[])).unwrap();
        assert!(clean.is_empty(), "{clean:?}");

        write(s.path(), "docs/notes.md", &format!("# {}\n", banned_name()));
        let (found, _) = check_doc_claims(s.path(), &view(&[], &[])).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("docs/notes.md:1"), "{found:?}");

        // Case-insensitive, and the signed ledger is immutable history, not a living surface.
        write(s.path(), "src/NAME.txt", &banned_name().to_uppercase());
        write(s.path(), "evidence.jsonl", &banned_name());
        let (found, _) = check_doc_claims(s.path(), &view(&[], &[])).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|f| f.contains("src/NAME.txt:1")), "{found:?}");
        assert!(!found.iter().any(|f| f.contains("evidence.jsonl")), "{found:?}");
    }

    #[test]
    fn a_doc_claim_finding_does_not_carry_a_synthetic_secret() {
        // The quoted line is output. It goes through the ONE redaction
        // function; the mutation control is that the raw doc does carry the
        // shapes, so removing the redaction turns this red.
        let doc = "# Install\n\nNo release is published yet: ghp_SYNTHETIC0000000000000000000000000000 jane.doe@example.com 123-45-6789 https://a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2@x.io\n";
        assert!(doc.contains("SYNTHETIC0000000000000000000000000000"));
        let s = scratch();
        write(s.path(), "docs/INSTALL.md", doc);
        let (findings, docs) = check_doc_claims(s.path(), &view(&[], &["0.1.0"])).unwrap();
        assert_eq!(docs, 1);
        assert_eq!(findings.len(), 1, "{findings:?}");
        let finding = &findings[0];
        for needle in [
            "SYNTHETIC0000000000000000000000000000",
            "a3f9c2e1b74d6058f1a2c3e4d5b6a7c8d9e0f1a2",
            "jane.doe@example.com",
            "123-45-6789",
        ] {
            assert!(
                !finding.contains(needle),
                "the doc-claim output leaked {needle:?}: {finding}"
            );
        }
        assert!(
            finding.contains("[REDACTED]") || finding.contains("[GITHUB_TOKEN]"),
            "no redaction marker: {finding}"
        );
    }

    #[test]
    fn control_cargo_below_a_published_release_fails_and_names_both() {
        let s = scratch();
        write(s.path(), "Cargo.toml", CARGO); // 0.2.0
        let (findings, checked) = check_release_config(s.path(), &view(&[], &["0.3.0"])).unwrap();
        assert!(checked);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].contains("Cargo.toml version 0.2.0")
                && findings[0].contains("published GitHub release v0.3.0"),
            "{findings:?}"
        );
    }

    #[test]
    fn cargo_at_or_above_every_published_release_passes() {
        let s = scratch();
        write(s.path(), "Cargo.toml", CARGO); // 0.2.0
        for releases in [&["0.2.0"][..], &["0.1.0"][..]] {
            let (findings, checked) = check_release_config(s.path(), &view(&[], releases)).unwrap();
            assert!(checked);
            assert!(findings.is_empty(), "{releases:?}: {findings:?}");
        }
    }

    #[tokio::test]
    async fn a_missing_gh_is_a_pass_with_a_note_not_a_failure() {
        // The lookup itself fails (no `gh` on PATH): the note names the reason, nothing fails.
        let s = scratch();
        let (_o, w) = origin_and_work(s.path());
        tgit(
            &w,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/acme/widget.git",
            ],
        );
        let missing = Canned(Err(
            "cannot run `gh release list`: No such file or directory".to_owned()
        ));
        let (releases, note) = lookup_releases(&w, &missing).await;
        assert!(releases.is_empty());
        assert_eq!(
            note.as_deref(),
            Some("releases not checked: cannot run `gh release list`: No such file or directory")
        );
        let view = ReleaseView {
            note,
            ..ReleaseView::default()
        };
        write(&w, "Cargo.toml", CARGO);
        let (findings, checked) = check_release_config(&w, &view).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        assert!(!checked, "no tag or release was seen, so nothing was checked");
    }

    #[tokio::test]
    async fn drivers_pass_with_a_note_when_the_origin_is_not_github() {
        // A local origin: no `gh` call is made, and the summary says why releases were not checked.
        let (_s, w) = repo_with(&[("docs/INSTALL.md", "# Install\n\nNo release is published yet.\n")]);
        let (st, msg) = status(&DocClaimDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(
            msg.contains("releases not checked: origin is not a github.com repository"),
            "{msg}"
        );
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(msg.contains("releases not checked:"), "{msg}");
    }

    #[tokio::test]
    async fn a_github_listing_that_is_not_json_is_a_note_not_a_failure() {
        let s = scratch();
        let (_o, w) = origin_and_work(s.path());
        tgit(
            &w,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/acme/widget.git",
            ],
        );
        let junk = Canned(Ok("<html>rate limited</html>".to_owned()));
        let (releases, note) = lookup_releases(&w, &junk).await;
        assert!(releases.is_empty());
        assert!(note
            .unwrap()
            .starts_with("releases not checked: gh printed no release JSON"));
    }
}

/// Run the three gates against a real checkout: `RELEASE_GATE_DIR=/path cargo test -p
/// caretaker-verification --lib real_checkout -- --ignored --nocapture`. Prints each verdict.
#[cfg(test)]
mod real_checkout {
    use super::*;

    #[tokio::test]
    #[ignore = "needs RELEASE_GATE_DIR"]
    async fn prints_the_verdicts() {
        let dir = std::env::var("RELEASE_GATE_DIR").expect("RELEASE_GATE_DIR");
        let dir = Path::new(&dir);
        let view = release_view(dir, &GhCli).await.expect("tags");
        println!("releases={:?} note={:?}", view.releases, view.note);
        let (cfg, checked) = check_release_config(dir, &view).expect("release config");
        println!("ReleaseConfig checked={checked} findings={cfg:#?}");
        let (docs, n) = check_doc_claims(dir, &view).expect("doc claims");
        println!("DocClaim docs={n} findings={docs:#?}");
    }
}
