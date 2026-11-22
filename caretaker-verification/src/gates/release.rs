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
//! | [`ProfileCommand::ReleaseConfig`](crate::ProfileCommand::ReleaseConfig) | `Cargo.toml` is below the highest `vX.Y.Z` tag; a `release-plz.toml` release body names no workspace package; a packaging workflow names an archive without a version variable, or builds archives without `SHA256SUMS` |
//! | [`ProfileCommand::DocClaim`](crate::ProfileCommand::DocClaim) | an install or release doc says a release or tag is absent while a semver tag exists |
//! | [`ProfileCommand::InstalledBinary`](crate::ProfileCommand::InstalledBinary) | a binary is not on `PATH`, reports a version other than `Cargo.toml`'s, or a second copy on `PATH` reports a different one |
//!
//! What they do **not** do: they read files, `git tag` and `<bin> --version`. They do not ask GitHub
//! whether a release exists (a release with no git tag is invisible to `DocClaim`), and they do not
//! judge whether a doc's positive claim ("verified") is true. Like every gate here a gate that cannot
//! establish its answer fails; a repository with nothing to check passes and says `VACUOUS`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use regex::Regex;
use semver::Version;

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

fn finish(
    subject: &EvaluationSubject,
    kind: EvidenceKind,
    producer: &str,
    started: chrono::DateTime<Utc>,
    findings: Vec<String>,
    ok_text: String,
) -> Evidence {
    if findings.is_empty() {
        gate_evidence(subject, kind, producer, EvidenceStatus::Passed, ok_text, started)
    } else {
        failed(subject, kind, producer, findings.join("; "), started)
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

/// Run the release-config checks over a checkout.
///
/// # Errors
/// A reason when the manifest cannot be read or `git tag` cannot be run.
pub async fn check_release_config(workdir: &Path) -> Result<(Vec<String>, bool), String> {
    let manifest = read_manifest(workdir)?;
    let tags = semver_tags(workdir).await?;
    let mut findings = Vec::new();
    let mut checked = false;
    if let Some(top) = tags.first() {
        checked = true;
        if manifest.version < *top {
            findings.push(format!(
                "Cargo.toml version {} is below the highest release tag v{top}",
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
        Ok(match check_release_config(workdir).await {
            Ok((findings, checked)) => {
                let ok = if checked {
                    "release config agrees with Cargo.toml and the tags".to_owned()
                } else {
                    "VACUOUS: no release tag, release-plz.toml or packaging workflow to check".to_owned()
                };
                finish(subject, self.kind(), producer, started, findings, ok)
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

/// Run the doc-claim check over a checkout.
///
/// # Errors
/// A reason when `git tag` cannot be run or a doc cannot be read.
pub async fn check_doc_claims(workdir: &Path) -> Result<(Vec<String>, usize), String> {
    let tags = semver_tags(workdir).await?;
    let docs = doc_files(workdir);
    let mut findings = Vec::new();
    for doc in &docs {
        let rel = doc.strip_prefix(workdir).unwrap_or(doc).display().to_string();
        for (n, line) in absence_claims(&read(doc)?) {
            if let Some(top) = tags.first() {
                findings.push(format!(
                    "{rel}:{n} says a release or tag is absent ({line:?}) but tag v{top} exists"
                ));
            }
        }
    }
    Ok((findings, docs.len()))
}

/// Fails when an install or release doc denies a release that a tag proves exists.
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
        Ok(match check_doc_claims(workdir).await {
            Ok((findings, docs)) => {
                let ok = if docs == 0 {
                    "VACUOUS: no install or release doc found".to_owned()
                } else {
                    format!("{docs} install/release doc(s) deny no release that a tag proves")
                };
                finish(subject, self.kind(), producer, started, findings, ok)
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
        // The shipped defect: the body described `Ptyktos-coding-agent` in the webfold repo.
        let other =
            "[workspace]\ngit_release_body = \"\"\"\\\n# Ptyktos-coding-agent v{{ version }}\n\"\"\"\n";
        let (_s, w) = repo_with(&[("release-plz.toml", other)]);
        let (st, msg) = status(&ReleaseConfigDriver, &w).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("names no workspace package"), "{msg}");
        assert!(msg.contains("Ptyktos-coding-agent"), "{msg}");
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
        let (cfg, checked) = check_release_config(dir).await.expect("release config");
        println!("ReleaseConfig checked={checked} findings={cfg:#?}");
        let (docs, n) = check_doc_claims(dir).await.expect("doc claims");
        println!("DocClaim docs={n} findings={docs:#?}");
    }
}
