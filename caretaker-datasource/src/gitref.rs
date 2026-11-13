//! Git datasource. Resolves what a remote repository currently offers:
//! its default branch and tip, its branches, and its tags.
//!
//! This is what lets caretaker keep `git = "..."` dependencies current. Those are how the
//! fleet's crates depend on each other, and until this resolved anything they were never
//! updated: a pin written once stayed at that commit until someone edited it by hand, and when a
//! repository moved or was renamed the pin simply went stale and stopped building.
//!
//! It shells out to `git ls-remote` rather than speaking the protocol itself, so it inherits the
//! operator's git configuration: credential helpers, `url.<base>.insteadOf` rewrites and SSH
//! keys. That is the only way a private repository resolves the same way it does for `cargo`
//! with `net.git-fetch-with-cli`.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use caretaker_cargo::SemVer;
use tracing::instrument;

use crate::{Datasource, DatasourceError, DatasourceResult, LookupKey, VersionEntry, VersionSet};

/// What `git ls-remote` reported for one repository.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RemoteRefs {
    /// The commit `HEAD` points at (the default branch's tip), if the repository has one.
    pub head: Option<String>,
    /// The default branch's name (`main`), when the server reported the symref.
    pub head_branch: Option<String>,
    /// Branch name to tip commit.
    pub branches: BTreeMap<String, String>,
    /// Tag name to the **commit** it names (an annotated tag is peeled to its commit).
    pub tags: BTreeMap<String, String>,
}

impl RemoteRefs {
    /// The tags that are semantic versions (`v1.2.3` or `1.2.3`), parsed, highest last.
    /// Pre-releases are left out unless `include_pre` is set.
    ///
    /// This mixes every package's tags in a repository that versions several packages
    /// independently (`foo-v1.0.0`, `bar-v9.0.0`); to pick a release for one pin use
    /// [`Self::semver_tags_in`].
    #[must_use]
    pub fn semver_tags(&self, include_pre: bool) -> Vec<(SemVer, String)> {
        self.semver_tags_matching(include_pre, |_| true)
    }

    /// As [`Self::semver_tags`], restricted to one tag namespace (see [`tag_prefix`]): a pin to
    /// `foo-v1.0.0` is only ever offered `foo-v…` tags, never another package's release.
    #[must_use]
    pub fn semver_tags_in(&self, namespace: &str, include_pre: bool) -> Vec<(SemVer, String)> {
        self.semver_tags_matching(include_pre, |t| tag_prefix(t) == namespace)
    }

    fn semver_tags_matching(&self, include_pre: bool, keep: impl Fn(&str) -> bool) -> Vec<(SemVer, String)> {
        let mut out: Vec<(SemVer, String)> = self
            .tags
            .keys()
            .filter(|t| keep(t))
            .filter_map(|t| parse_tag(t).map(|v| (v, t.clone())))
            .filter(|(v, _)| include_pre || !v.is_pre())
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// The part of a version tag before the version: `"v"` for `v1.2.3`, `""` for `1.2.3`, and
/// `"foo-v"` for `foo-v1.2.3` (a package-scoped tag). Two tags are the same line of releases only
/// if their prefixes are equal. A tag that is not a version has no namespace worth comparing, and
/// returns itself so it matches nothing else.
#[must_use]
pub fn tag_prefix(tag: &str) -> &str {
    if let Some((pkg, _)) = tag.rsplit_once("-v") {
        if parse_tag(tag).is_some() {
            return &tag[..pkg.len() + 2];
        }
    }
    if parse_tag(tag).is_some() {
        return if tag.starts_with('v') { "v" } else { "" };
    }
    tag
}

/// `v1.2.3`, `1.2.3` and `pkg-v1.2.3` style tags. A tag that is not a version is `None`.
#[must_use]
pub fn parse_tag(tag: &str) -> Option<SemVer> {
    let core = tag.rsplit_once("-v").map_or(tag, |(_, v)| v);
    let core = core.strip_prefix('v').unwrap_or(core);
    if !core.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        return None;
    }
    core.parse().ok()
}

/// Parse the output of `git ls-remote --symref <url> HEAD 'refs/heads/*' 'refs/tags/*'`.
///
/// Pure, so it is tested without a network. A peeled line (`refs/tags/v1^{}`) overrides the tag
/// object's own id, so a tag always maps to the commit it points at.
#[must_use]
pub fn parse_ls_remote(output: &str) -> RemoteRefs {
    let mut refs = RemoteRefs::default();
    let mut peeled: BTreeMap<String, String> = BTreeMap::new();
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("ref: ") {
            // `ref: refs/heads/main\tHEAD`
            if let Some((target, name)) = rest.split_once('\t') {
                if name == "HEAD" {
                    refs.head_branch = target.strip_prefix("refs/heads/").map(str::to_owned);
                }
            }
            continue;
        }
        let Some((sha, name)) = line.split_once('\t') else {
            continue;
        };
        let sha = sha.trim().to_owned();
        if name == "HEAD" {
            refs.head = Some(sha);
        } else if let Some(branch) = name.strip_prefix("refs/heads/") {
            refs.branches.insert(branch.to_owned(), sha);
        } else if let Some(tag) = name.strip_prefix("refs/tags/") {
            match tag.strip_suffix("^{}") {
                Some(base) => {
                    peeled.insert(base.to_owned(), sha);
                }
                None => {
                    refs.tags.insert(tag.to_owned(), sha);
                }
            }
        }
    }
    refs.tags.extend(peeled);
    refs
}

/// Resolves refs of a remote git repository.
#[derive(Debug, Clone)]
pub struct GitRefDatasource {
    git: String,
}

impl Default for GitRefDatasource {
    fn default() -> Self {
        Self::new()
    }
}

impl GitRefDatasource {
    #[must_use]
    pub fn new() -> Self {
        Self {
            git: "git".to_owned(),
        }
    }

    /// Use a specific `git` executable.
    #[must_use]
    pub fn with_git(git: impl Into<String>) -> Self {
        Self { git: git.into() }
    }

    /// `git ls-remote` against `url` (a URL or a local path).
    ///
    /// Never prompts for credentials (`GIT_TERMINAL_PROMPT=0`), gives up on a stalled transfer
    /// (`http.lowSpeedLimit`/`lowSpeedTime`) and on a call that takes longer than a minute, so an
    /// unreachable or private repository fails fast and distinctly instead of hanging a
    /// fleet-wide run. It returns a future and schedules nothing: the caller decides how lookups
    /// run (see `pins::resolve`).
    ///
    /// # Errors
    /// [`DatasourceError::NotFound`] when git cannot read the repository (not found, no access,
    /// moved), carrying git's own message so the cause is visible.
    #[instrument(err, skip(self))]
    pub async fn ls_remote(&self, url: &str) -> DatasourceResult<RemoteRefs> {
        const LIMIT: Duration = Duration::from_secs(60);
        let mut cmd = tokio::process::Command::new(&self.git);
        cmd.args(["-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=30"])
            .args([
                "ls-remote",
                "--symref",
                url,
                "HEAD",
                "refs/heads/*",
                "refs/tags/*",
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(LIMIT, cmd.output())
            .await
            .map_err(|_| {
                DatasourceError::NotFound(format!(
                    "{url}: git ls-remote took longer than {}s",
                    LIMIT.as_secs()
                ))
            })?
            .map_err(|e| DatasourceError::NotFound(format!("{url}: cannot run git: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let first = err
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("git ls-remote failed");
            return Err(DatasourceError::NotFound(format!("{url}: {}", first.trim())));
        }
        Ok(parse_ls_remote(&String::from_utf8_lossy(&out.stdout)))
    }
}

/// Does `tag` match `pattern`? An empty pattern or `*` matches all; a trailing `*` is a prefix;
/// anything else must match exactly.
fn tag_matches(pattern: &str, tag: &str) -> bool {
    match pattern {
        "" | "*" => true,
        p => p
            .strip_suffix('*')
            .map_or(p == tag, |prefix| tag.starts_with(prefix)),
    }
}

#[async_trait]
impl Datasource for GitRefDatasource {
    fn name(&self) -> &'static str {
        "git-tag"
    }

    #[instrument(skip(self))]
    async fn lookup(&self, key: &LookupKey) -> DatasourceResult<VersionSet> {
        let (clone_url, pattern) = match key {
            LookupKey::GitTag {
                clone_url, pattern, ..
            } => (clone_url.clone(), pattern.clone()),
            _ => return Err(DatasourceError::Unsupported),
        };
        let refs = self.ls_remote(&clone_url).await?;
        let versions = refs
            .semver_tags(true)
            .into_iter()
            .filter(|(_, tag)| tag_matches(&pattern, tag))
            .map(|(v, tag)| VersionEntry {
                version: v.to_string(),
                yanked: false,
                release_date: None,
                pre_release: v.is_pre(),
                source_ref: refs.tags.get(&tag).cloned(),
                checksum: None,
            })
            .collect();
        Ok(VersionSet {
            name: clone_url,
            versions,
            advisories: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "ref: refs/heads/main\tHEAD\n\
        1111111111111111111111111111111111111111\tHEAD\n\
        1111111111111111111111111111111111111111\trefs/heads/main\n\
        2222222222222222222222222222222222222222\trefs/heads/claude/work\n\
        aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/tags/v0.1.0\n\
        bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\trefs/tags/v0.2.0\n\
        cccccccccccccccccccccccccccccccccccccccc\trefs/tags/v0.2.0^{}\n\
        dddddddddddddddddddddddddddddddddddddddd\trefs/tags/v0.10.0\n\
        eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\trefs/tags/v1.0.0-rc.1\n\
        ffffffffffffffffffffffffffffffffffffffff\trefs/tags/nightly\n";

    #[test]
    fn parses_head_branches_and_peeled_tags() {
        let r = parse_ls_remote(SAMPLE);
        assert_eq!(
            r.head.as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert_eq!(r.head_branch.as_deref(), Some("main"));
        assert_eq!(r.branches.len(), 2);
        // The annotated tag maps to its commit, not to the tag object.
        assert_eq!(r.tags["v0.2.0"], "cccccccccccccccccccccccccccccccccccccccc");
        assert!(!r.tags.contains_key("v0.2.0^{}"));
    }

    #[test]
    fn semver_tags_sort_numerically_and_skip_non_versions() {
        let r = parse_ls_remote(SAMPLE);
        let stable: Vec<String> = r.semver_tags(false).into_iter().map(|(_, t)| t).collect();
        // 0.10.0 sorts after 0.2.0 (not lexically); `nightly` and the rc are excluded.
        assert_eq!(stable, ["v0.1.0", "v0.2.0", "v0.10.0"]);
        let with_pre: Vec<String> = r.semver_tags(true).into_iter().map(|(_, t)| t).collect();
        assert_eq!(with_pre.last().map(String::as_str), Some("v1.0.0-rc.1"));
    }

    #[test]
    fn tag_styles() {
        assert_eq!(
            parse_tag("v1.2.3").map(|v| v.to_string()).as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            parse_tag("1.2.3").map(|v| v.to_string()).as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            parse_tag("pkg-v1.2.3").map(|v| v.to_string()).as_deref(),
            Some("1.2.3")
        );
        assert!(parse_tag("latest").is_none());
        assert!(parse_tag("vNext").is_none());
        assert!(parse_tag("").is_none());
    }

    #[test]
    fn a_package_scoped_pin_is_only_offered_its_own_releases() {
        let refs = RemoteRefs {
            tags: [
                ("foo-v1.0.0", "a"),
                ("foo-v1.1.0", "b"),
                ("bar-v9.0.0", "c"),
                ("v0.5.0", "d"),
                ("2.0.0", "e"),
            ]
            .into_iter()
            .map(|(t, c)| (t.to_owned(), c.to_owned()))
            .collect(),
            ..RemoteRefs::default()
        };
        let in_ns = |ns: &str| -> Vec<String> {
            refs.semver_tags_in(ns, false)
                .into_iter()
                .map(|(_, t)| t)
                .collect()
        };
        assert_eq!(in_ns("foo-v"), ["foo-v1.0.0", "foo-v1.1.0"]);
        assert_eq!(in_ns("bar-v"), ["bar-v9.0.0"]);
        assert_eq!(in_ns("v"), ["v0.5.0"]);
        assert_eq!(in_ns(""), ["2.0.0"]);
        assert_eq!(
            refs.semver_tags(false).len(),
            5,
            "the unscoped view still sees them all"
        );
        assert_eq!(tag_prefix("foo-v1.0.0"), "foo-v");
        assert_eq!(tag_prefix("v1.0.0"), "v");
        assert_eq!(tag_prefix("1.0.0"), "");
        assert_eq!(tag_prefix("nightly"), "nightly");
    }

    #[test]
    fn patterns() {
        assert!(tag_matches("", "v1.0.0"));
        assert!(tag_matches("*", "v1.0.0"));
        assert!(tag_matches("v*", "v1.0.0"));
        assert!(!tag_matches("v*", "1.0.0"));
        assert!(tag_matches("v1.0.0", "v1.0.0"));
        assert!(!tag_matches("v1.0.0", "v1.0.1"));
    }

    #[tokio::test]
    async fn unreachable_remote_is_an_error_not_an_empty_set() {
        let ds = GitRefDatasource::new();
        let err = ds.ls_remote("/nonexistent/definitely/not/a/repo").await;
        assert!(matches!(err, Err(DatasourceError::NotFound(_))), "{err:?}");
    }
}
