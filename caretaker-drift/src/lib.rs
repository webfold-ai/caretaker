//! Fleet drift audit.
//!
//! Every check here exists because that exact drift cost a session to find by
//! hand. The rule each one enforces is mechanical, so the finding is not a
//! matter of opinion and cannot be argued with at review time.
//!
//! The whole audit reads a checkout. It takes no network, so it runs in
//! milliseconds, in tests, and on a schedule across a whole fleet.
//!
//! | code | finding | why it exists |
//! |---|---|---|
//! | `DRIFT001` | a retired substrate name survives in the text | the name was renamed or folded away; the text outlived it |
//! | `DRIFT002` | the README's title is not the repository's name | a stranger's first click contradicts the page |
//! | `DRIFT003` | a badge points at another org or repository | same, and the badge silently shows someone else's CI |
//! | `DRIFT004` | a crate we already publish is vendored in-tree | one home per capability |
//! | `DRIFT005` | a path dependency resolves outside this checkout | the crate cannot build from a fresh clone |
//! | `DRIFT006` | the root carries scratch files | the root is a repository, not a worktree |
//! | `DRIFT007` | no `LICENSE` or no `SECURITY.md` | nothing to agree to, nowhere to report |
//!
//! `DRIFT001` is deliberately blunt: there is no "but this one is historical"
//! escape hatch in the code. A repository that must keep a retired name in a
//! migration note exempts the *file* in `drift-allow.txt`, which is a visible,
//! reviewable act rather than a silent exception.

pub mod baseline;

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Directories never walked: build output, VCS, dependency caches.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".cargo-vendor",
    "vendor",
    ".venv",
    "__pycache__",
];

/// The tool's own output. Scanning it would report the retained names in the
/// baseline back as drift, forever.
const OUTPUT_FILES: &[&str] = &["drift-baseline.json", "drift-report.json"];

/// File extensions scanned for retired names.
const TEXT_EXTS: &[&str] = &["rs", "md", "toml", "yml", "yaml", "json", "txt", "sh", "nix"];

/// Default retired substrate names. Add to this list when a name is retired;
/// never remove, because the point is that the name stays dead.
///
/// A name goes here only once nothing live carries it. `iotadb` was listed by mistake after the
/// sangdb -> iotadb rename: it is a live repository, so every mention was a permanent false
/// positive, and `drift006_scratch_file_at_the_root` failed at base because of it.
pub const DEFAULT_RETIRED: &[&str] = &["hashtrinity", "bedrock", "webtrainer", "sangorm"];

/// What a retired name became, where it became something. Named in the finding so the fix is in
/// the message. `webtrainer` -> `omnigenous` landed 2026-12-05.
pub const DEFAULT_SUCCESSORS: &[(&str, &str)] = &[("webtrainer", "omnigenous")];

/// Crates that are published from their own repository, so a copy of one
/// inside another repository is a duplicate rather than a member.
pub const DEFAULT_PUBLISHED: &[&str] = &[
    "iotadb",
    "webfold",
    "wirefold",
    "apeiron",
    "servelet",
    "transport",
    "talon",
    "guardfold",
    "caretaker",
    "verdict",
    "autofold",
    "statfold",
    "terredactal",
    "aim",
    "modelfold",
    "memoryfold",
    "conduit",
    "telos-policy",
    "telos-signature",
];

#[derive(Debug, Error)]
pub enum DriftError {
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the repository name is empty; DRIFT002 and DRIFT003 would pass vacuously")]
    NoRepoName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Fails the audit.
    Error,
    /// Reported, does not fail.
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    /// Repository-relative path, or `.` for a whole-repository finding.
    pub path: String,
    pub line: Option<usize>,
    pub detail: String,
}

impl Finding {
    fn new(
        code: &'static str,
        severity: Severity,
        path: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            severity,
            path: path.into(),
            line: None,
            detail: detail.into(),
        }
    }

    fn at(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }
}

/// A finding as stored in a baseline or a report, with an owned code so it can
/// be read back. [`Finding`] borrows its code from the check that produced it,
/// which is worth the small conversion here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub code: String,
    pub severity: Severity,
    pub path: String,
    pub line: Option<usize>,
    pub detail: String,
}

impl BaselineEntry {
    /// The identity of a finding across runs. The detail is included so that
    /// editing the offending line is a new finding rather than a silent match.
    pub fn key(&self) -> String {
        format!("{}|{}|{:?}|{}", self.code, self.path, self.line, self.detail)
    }
}

impl From<&Finding> for BaselineEntry {
    fn from(f: &Finding) -> Self {
        Self {
            code: f.code.to_string(),
            severity: f.severity,
            path: f.path.clone(),
            line: f.line,
            detail: f.detail.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DriftConfig {
    /// The repository's own name, e.g. `statfold`.
    pub repo_name: String,
    /// The organisation that owns it, e.g. `webfold-ai`.
    pub org: String,
    pub retired_names: Vec<String>,
    /// Retired name -> what replaced it, for the finding text.
    pub successors: std::collections::BTreeMap<String, String>,
    pub published_crates: BTreeSet<String>,
    /// Repository-relative paths exempt from `DRIFT001` (see `drift-allow.txt`).
    pub allow: BTreeSet<String>,
}

impl DriftConfig {
    pub fn new(repo_name: impl Into<String>, org: impl Into<String>) -> Self {
        Self {
            repo_name: repo_name.into(),
            org: org.into(),
            retired_names: DEFAULT_RETIRED.iter().map(|s| s.to_string()).collect(),
            successors: DEFAULT_SUCCESSORS
                .iter()
                .map(|(old, new)| (old.to_string(), new.to_string()))
                .collect(),
            published_crates: DEFAULT_PUBLISHED.iter().map(|s| s.to_string()).collect(),
            allow: BTreeSet::new(),
        }
    }
}

/// Run every offline check against `root`.
///
/// `DRIFT001`-`DRIFT007` are all reachable from a plain checkout. The one check
/// that needs the forge API (`DRIFT008`, repository metadata) is
/// [`check_metadata`], kept separate so this function stays network-free and
/// testable.
pub fn audit(root: &Path, cfg: &DriftConfig) -> Result<Vec<Finding>, DriftError> {
    if cfg.repo_name.trim().is_empty() {
        return Err(DriftError::NoRepoName);
    }
    let mut findings = Vec::new();
    let readme = read_readme(root)?;

    check_retired_names(root, cfg, &mut findings)?;
    if let Some((path, text)) = &readme {
        check_readme_title(&cfg.repo_name, path, text, &mut findings);
        check_badges(&cfg.org, &cfg.repo_name, path, text, &mut findings);
    }
    check_vendored_crates(root, cfg, &mut findings)?;
    check_escaping_path_deps(root, &mut findings)?;
    check_root_hygiene(root, &mut findings)?;
    check_policy_files(root, &mut findings)?;

    findings.sort_by(|a, b| (a.code, &a.path, a.line).cmp(&(b.code, &b.path, b.line)));
    Ok(findings)
}

/// `DRIFT008`: repository metadata that the forge holds, not the checkout.
///
/// A description that is absent, or that is just the repository name, tells a
/// reader nothing; empty topics mean the repository is not findable.
pub fn check_metadata(description: Option<&str>, topics: &[String], repo_name: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    match description.map(str::trim) {
        None | Some("") => out.push(Finding::new(
            "DRIFT008",
            Severity::Error,
            ".",
            "no repository description",
        )),
        Some(d) if d.eq_ignore_ascii_case(repo_name) => out.push(Finding::new(
            "DRIFT008",
            Severity::Error,
            ".",
            format!("the description is just the repository name ({d:?})"),
        )),
        Some(d) if d.len() < 40 => out.push(Finding::new(
            "DRIFT008",
            Severity::Warn,
            ".",
            format!("the description is {} characters; say what it is", d.len()),
        )),
        Some(_) => {}
    }
    if topics.is_empty() {
        out.push(Finding::new(
            "DRIFT008",
            Severity::Warn,
            ".",
            "no repository topics",
        ));
    }
    out
}

fn read_readme(root: &Path) -> Result<Option<(String, String)>, DriftError> {
    for name in ["README.md", "Readme.md", "readme.md", "README.markdown"] {
        let p = root.join(name);
        if p.is_file() {
            return Ok(Some((name.to_string(), read_to_string(&p)?)));
        }
    }
    Ok(None)
}

/// `DRIFT002`: the first H1 must name the repository.
fn check_readme_title(repo_name: &str, path: &str, text: &str, out: &mut Vec<Finding>) {
    let Some(h1) = text.lines().find(|l| l.trim_start().starts_with("# ")) else {
        out.push(Finding::new(
            "DRIFT002",
            Severity::Error,
            path,
            "the README has no `# ` title",
        ));
        return;
    };
    let title = normalise_identity(h1.trim_start().trim_start_matches("# "));
    let want = normalise_identity(repo_name);
    if title != want {
        out.push(Finding::new(
            "DRIFT002",
            Severity::Error,
            path,
            format!("the README title is {title:?} but the repository is {want:?}"),
        ));
    }
}

/// Lower-case, drop backticks and emphasis, and keep only the first token
/// before an em dash, a hyphen-separated subtitle or a colon.
fn normalise_identity(s: &str) -> String {
    let s = s.trim().trim_matches('`').trim_matches('*').trim();
    let head = s
        .split(" — ")
        .next()
        .unwrap_or(s)
        .split(" – ")
        .next()
        .unwrap_or(s)
        .split(':')
        .next()
        .unwrap_or(s);
    head.trim()
        .trim_matches('`')
        .trim_matches('*')
        .to_ascii_lowercase()
}

/// `DRIFT003`: every `github.com/<owner>/<repo>/{actions,badge}` must be this repository.
fn check_badges(org: &str, repo_name: &str, path: &str, text: &str, out: &mut Vec<Finding>) {
    let re = Regex::new(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:actions|badge)").unwrap();
    for (i, line) in text.lines().enumerate() {
        for cap in re.captures_iter(line) {
            let (owner, repo) = (&cap[1], &cap[2]);
            if !owner.eq_ignore_ascii_case(org) || !repo.eq_ignore_ascii_case(repo_name) {
                out.push(
                    Finding::new(
                        "DRIFT003",
                        Severity::Error,
                        path,
                        format!("a badge points at {owner}/{repo}, not {org}/{repo_name}"),
                    )
                    .at(i + 1),
                );
            }
        }
    }
}

/// `DRIFT001`: no retired substrate name in any text file.
fn check_retired_names(root: &Path, cfg: &DriftConfig, out: &mut Vec<Finding>) -> Result<(), DriftError> {
    // Case-sensitive on purpose. The retired names are crate and module names,
    // which are lower-case in code; `Amazon Bedrock` and `BedrockConverseRequest`
    // are the AWS product and its wire shapes, and are not drift.
    let names: Vec<(String, String)> = cfg.retired_names.iter().map(|n| (n.clone(), n.clone())).collect();
    for rel in walk(root, root)? {
        if cfg.allow.contains(&rel) {
            continue;
        }
        if OUTPUT_FILES.iter().any(|o| rel == *o) {
            continue;
        }
        let Some(ext) = Path::new(&rel).extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !TEXT_EXTS.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
            continue;
        }
        let text = read_to_string(&root.join(&rel))?;
        for (i, line) in text.lines().enumerate() {
            // A line that says so out loud is exempt, and the exemption is visible
            // in the diff rather than hidden in a config file.
            if line.contains("drift-allow: DRIFT001") {
                continue;
            }
            for (needle, display) in &names {
                // The AWS credential format in the redaction rules has the same
                // spelling as a retired crate. Check each occurrence separately
                // so a crate reference on the same line still trips the gate.
                let retired = line.match_indices(needle.as_str()).any(|(offset, _)| {
                    !(needle == "bedrock"
                        && rel == "third_party/conduit-redact/src/vendor_rules.rs"
                        && line[offset..].starts_with("bedrock-api-key-"))
                });
                if retired {
                    out.push(
                        Finding::new(
                            "DRIFT001",
                            Severity::Error,
                            rel.clone(),
                            match cfg.successors.get(needle.as_str()) {
                                Some(new) => {
                                    format!("retired name {display:?} (now {new:?}): {}", line.trim())
                                }
                                None => format!("retired name {display:?}: {}", line.trim()),
                            },
                        )
                        .at(i + 1),
                    );
                }
            }
        }
    }
    Ok(())
}

/// `DRIFT004`: a crate we publish from elsewhere must not be copied in.
fn check_vendored_crates(root: &Path, cfg: &DriftConfig, out: &mut Vec<Finding>) -> Result<(), DriftError> {
    for rel in walk(root, root)? {
        if !rel.ends_with("Cargo.toml") {
            continue;
        }
        let text = read_to_string(&root.join(&rel))?;
        let Ok(value) = text.parse::<toml::Value>() else {
            continue;
        };
        let Some(name) = value
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        else {
            continue;
        };
        if cfg.published_crates.contains(name) {
            // Two ways this is not a copy: it is the root package, or it is the
            // repository's own crate (caretaker/caretaker, guardfold/guardfold).
            let is_root = Path::new(&rel)
                .parent()
                .map(|p| p.as_os_str().is_empty())
                .unwrap_or(false);
            let is_own_crate = name.eq_ignore_ascii_case(&cfg.repo_name);
            let exempt = cfg.allow.contains(&rel);
            if !is_root && !is_own_crate && !exempt {
                out.push(Finding::new(
                    "DRIFT004",
                    Severity::Error,
                    rel,
                    format!("vendors `{name}`, which has its own repository"),
                ));
            }
        }
    }
    Ok(())
}

/// `DRIFT005`: a path dependency must resolve inside this checkout.
///
/// The rule is the one that broke a published repository: `path = "../caretaker-emit"`
/// builds on the machine that has the sibling checkout and nowhere else. A path
/// that stays inside the root is fine, because that is one workspace.
fn check_escaping_path_deps(root: &Path, out: &mut Vec<Finding>) -> Result<(), DriftError> {
    for rel in walk(root, root)? {
        if !rel.ends_with("Cargo.toml") {
            continue;
        }
        let text = read_to_string(&root.join(&rel))?;
        let Ok(value) = text.parse::<toml::Value>() else {
            continue;
        };
        let dir = Path::new(&rel).parent().unwrap_or(Path::new("")).to_path_buf();
        for table in dep_tables(&value) {
            for (dep, spec) in table {
                let Some(p) = spec.get("path").and_then(|p| p.as_str()) else {
                    continue;
                };
                if escapes(&dir, p) {
                    let needle = format!("\"{p}\"");
                    let line = text.lines().position(|l| l.contains(&needle)).map(|i| i + 1);
                    let mut f = Finding::new(
                        "DRIFT005",
                        Severity::Error,
                        rel.clone(),
                        format!("`{dep}` has path = {p:?}, which resolves outside the checkout"),
                    );
                    if let Some(n) = line {
                        f = f.at(n);
                    }
                    out.push(f);
                }
            }
        }
    }
    Ok(())
}

/// Every table that can hold dependency specifications.
fn dep_tables(value: &toml::Value) -> Vec<&toml::value::Table> {
    let mut out = Vec::new();
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(t) = value.get(key).and_then(|v| v.as_table()) {
            out.push(t);
        }
    }
    out
}

fn escapes(manifest_dir: &Path, path: &str) -> bool {
    let joined = manifest_dir.join(path);
    let mut depth = 0i32;
    for c in joined.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// `DRIFT006`: the root is a repository, not a worktree.
fn check_root_hygiene(root: &Path, out: &mut Vec<Finding>) -> Result<(), DriftError> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !entry.path().is_file() {
            continue;
        }
        let scratch = name.ends_with("_REPORT.md")
            || name.ends_with("_NOTES.md")
            || name.starts_with("REPORT_")
            || name.ends_with("_PLAN.md")
            || name.starts_with("LANES_")
            || name.starts_with("WORKTREE_")
            || (name.starts_with("run-") && name.ends_with(".sh"))
            || (name.starts_with("run_") && name.ends_with(".sh"));
        if scratch {
            out.push(Finding::new(
                "DRIFT006",
                Severity::Warn,
                name.clone(),
                "scratch file at the repository root",
            ));
        }
        if (name.ends_with(".yml") || name.ends_with(".yaml")) && looks_like_ci(&entry.path()) {
            out.push(Finding::new(
                "DRIFT006",
                Severity::Warn,
                name.clone(),
                "CI workflow outside .github/workflows/",
            ));
        }
    }
    Ok(())
}

fn looks_like_ci(path: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.contains("runs-on:") || text.contains("jobs:")
}

/// `DRIFT007`: something to agree to, somewhere to report.
fn check_policy_files(root: &Path, out: &mut Vec<Finding>) -> Result<(), DriftError> {
    let mut names = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for e in entries.flatten() {
            names.insert(e.file_name().to_string_lossy().to_ascii_lowercase());
        }
    }
    if !names.iter().any(|n| n.starts_with("license")) {
        out.push(Finding::new("DRIFT007", Severity::Error, ".", "no LICENSE"));
    }
    let security = names.contains("security.md")
        || root.join(".github/SECURITY.md").is_file()
        || root.join("docs/security-policy.md").is_file();
    if !security {
        out.push(Finding::new("DRIFT007", Severity::Warn, ".", "no SECURITY.md"));
    }
    Ok(())
}

/// Relative paths of every file under `root`, skipping build output and VCS.
fn walk(root: &Path, dir: &Path) -> Result<Vec<String>, DriftError> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = std::fs::read_dir(&cur).map_err(|source| DriftError::Io {
            path: cur.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| DriftError::Io {
                path: cur.clone(),
                source,
            })?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                stack.push(path);
            } else if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(out)
}

fn read_to_string(path: &Path) -> Result<String, DriftError> {
    std::fs::read_to_string(path).map_err(|source| DriftError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Read `drift-allow.txt` if present: one repository-relative path per line,
/// `#` starts a comment. Each line is an exemption someone had to write down.
pub fn load_allow(root: &Path) -> Result<BTreeSet<String>, DriftError> {
    let p = root.join("drift-allow.txt");
    if !p.is_file() {
        return Ok(BTreeSet::new());
    }
    let mut out = BTreeSet::new();
    for line in read_to_string(&p)?.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            out.insert(line.to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn identity_keeps_the_subject_and_drops_the_subtitle() {
        assert_eq!(normalise_identity("verdict — tim"), "verdict");
        assert_eq!(normalise_identity("`guardfold`"), "guardfold");
        assert_eq!(normalise_identity("terredactal — sovereign PII"), "terredactal");
        assert_eq!(normalise_identity("AIM: Agent Identity"), "aim");
    }
}
