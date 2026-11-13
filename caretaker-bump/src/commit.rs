//! Conventional-commit parsing. The subset we honour matches
//! `release-plz`'s default parser: typed prefix, scope in parens,
//! `!` for breaking change, and `BREAKING CHANGE:` (case-sensitive)
//! in body or footer.

use serde::{Deserialize, Serialize};

/// Type of conventional commit. The `release-plz` set we keep is:
/// `feat`, `fix`, `perf`, `refactor`, plus `docs` / `chore` /
/// `test` / `ci` / `build` / `style` / `revert` which we categorise
/// as `Other`. Custom types map to `Other` too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommitKind {
    Feature,
    Fix,
    Performance,
    Refactor,
    /// A dependency update: `chore(deps)`, `build(deps)` or `deps(...)`. It changes what the crate
    /// builds against, so it is a release (patch) even though its type is a "chore" — without this
    /// a dependency bump never produced a version and downstream pins could not follow it.
    Dependencies,
    /// Any other conventional-commit type (docs / chore / test /
    /// ci / build / style / revert / custom).
    Other,
}

impl CommitKind {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "feat" | "feature" => CommitKind::Feature,
            "fix" | "bugfix" => CommitKind::Fix,
            "perf" => CommitKind::Performance,
            "refactor" => CommitKind::Refactor,
            _ => CommitKind::Other,
        }
    }
}

/// One parsed conventional commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConventionalCommit {
    pub kind: CommitKind,
    /// Free-text scope, e.g. `caretaker-bump` for `feat(caretaker-bump): …`.
    pub scope: Option<String>,
    /// Commit summary, after the `type(scope): ` prefix and after any
    /// trailing `!`.
    pub summary: String,
    /// True if either the subject ends with `!` or `BREAKING CHANGE:`
    /// appears anywhere in the body/footer.
    pub breaking: bool,
    /// Raw commit SHA.
    pub sha: String,
}

impl ConventionalCommit {
    pub fn parse_header(header: &str, sha: &str) -> Option<Self> {
        let header = header.trim();
        // Conventional commit: type(scope)!: summary
        let colon_idx = header.find(':')?;
        let prefix = &header[..colon_idx];
        let summary = header[colon_idx + 1..].trim().to_owned();

        let (prefix, breaking_subject) = if let Some(stripped) = prefix.strip_suffix('!') {
            (stripped, true)
        } else {
            (prefix, false)
        };

        let (kind_str, scope) = if let Some(open) = prefix.find('(') {
            let close = prefix.find(')').unwrap_or(prefix.len());
            if close <= open {
                return None;
            }
            let kind_str = &prefix[..open];
            let scope = Some(prefix[open + 1..close].to_owned());
            (kind_str, scope)
        } else {
            (prefix, None)
        };
        let mut kind = CommitKind::from_str(kind_str);
        let type_lower = kind_str.to_ascii_lowercase();
        let dependency_scope = scope
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("deps") || s.eq_ignore_ascii_case("dependencies"));
        // `chore(deps)` / `build(deps)` are dependency updates; so is the type `deps` itself.
        // `ci(deps)` (a workflow action bump) and `docs(deps)` are not: they change nothing the
        // crate builds against.
        let dependency_type = matches!(type_lower.as_str(), "chore" | "build");
        if kind == CommitKind::Other && (type_lower == "deps" || (dependency_type && dependency_scope)) {
            kind = CommitKind::Dependencies;
        }
        let sha = sha.to_owned();
        Some(Self {
            kind,
            scope,
            summary,
            breaking: breaking_subject,
            sha,
        })
    }

    /// Inspect body/footer lines for the literal `BREAKING CHANGE:`
    /// marker. Per conventional-commits.org §16, the marker must
    /// be at the start of a footer paragraph or follow another
    /// recognized footer token. We accept either form.
    pub fn observe_body(&mut self, body: &str) {
        if self.breaking {
            return;
        }
        for line in body.lines() {
            if line.trim_start().starts_with("BREAKING CHANGE:") {
                self.breaking = true;
                return;
            }
        }
    }
}

/// Parse a `git log` output range — one line per commit, headers
/// followed by a blank line. Handles the conventional `git log`
/// `--pretty=format:` flavor with `%H%x00%s%n%x00%b%x00%n` for
/// SHA, subject, body, separated by NULs.
///
/// Caller passes whatever the env produces; if you don't have a
/// NUL separator use [`parse_log_lines_separator`] with the
/// literal line you parsed.
pub fn parse_log_range(raw: &str) -> Vec<ConventionalCommit> {
    let mut out = Vec::new();
    let mut iter = raw.split('\0');
    while let Some(sha) = iter.next() {
        if sha.is_empty() {
            continue;
        }
        let subject = iter.next().unwrap_or("");
        let body = iter.next().unwrap_or("");
        // The trailing empty "next sha" is just the \0 between commits.
        if let Some(mut commit) = ConventionalCommit::parse_header(subject, sha) {
            commit.observe_body(body);
            out.push(commit);
        }
    }
    out
}

/// Parse a list of text lines by splitting on the given separator.
/// Used for ad-hoc tests and for the GitHub-Logs flavor where the
/// separator is a blank line rather than NUL.
#[cfg(test)]
pub fn parse_log_lines_separator(raw: &str, commit_sep: &str) -> Vec<ConventionalCommit> {
    let mut out = Vec::new();
    for chunk in raw.split(commit_sep) {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let (sha, rest) = match chunk.split_once('\n') {
            Some(pair) => pair,
            None => (chunk, ""),
        };
        let (subject, body) = match rest.split_once('\n') {
            Some(pair) => pair,
            None => (rest.trim(), ""),
        };
        if let Some(mut commit) = ConventionalCommit::parse_header(subject.trim(), sha.trim()) {
            commit.observe_body(body);
            out.push(commit);
        }
    }
    out
}

/// Read NUL-separated commit entries from a `git log` pipe and
/// parse them as conventional commits. This is the production
/// helper; `git log --pretty=format:%H%x00%s%x00%b%x00%x00` is the
/// canonical command.
pub fn from_git_log(input: &str) -> Vec<ConventionalCommit> {
    parse_log_range(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_feat_with_scope() {
        let c = ConventionalCommit::parse_header("feat(caretaker-bump): add apply subcommand", "abc1234")
            .unwrap();
        assert_eq!(c.kind, CommitKind::Feature);
        assert_eq!(c.scope.as_deref(), Some("caretaker-bump"));
        assert!(!c.breaking);
    }

    #[test]
    fn parses_fix() {
        let c = ConventionalCommit::parse_header("fix(version): handle missing patch component", "def4567")
            .unwrap();
        assert_eq!(c.kind, CommitKind::Fix);
    }

    #[test]
    fn parses_breaking_change_marker_in_body() {
        let mut c =
            ConventionalCommit::parse_header("feat: lift release-plz into caretakers", "abc1234").unwrap();
        assert!(!c.breaking);
        c.observe_body(
            "Many things change.\n\nBREAKING CHANGE: caretakers-evidence API renamed to evidence::Emit.\n",
        );
        assert!(c.breaking);
    }

    #[test]
    fn parses_breaking_bang_in_subject() {
        let c = ConventionalCommit::parse_header("feat(caretaker-bump)!: drop legacy `--no` flag", "abc1234")
            .unwrap();
        assert!(c.breaking);
    }

    #[test]
    fn parses_commit_range() {
        let raw = "abc1234\0feat: add apply\0\n\0def5678\0fix(bump): typo\0\nfixed\n\0";
        let commits = parse_log_range(raw);
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].kind, CommitKind::Feature);
        assert_eq!(commits[1].kind, CommitKind::Fix);
        assert!(!commits[1].breaking);
    }

    #[test]
    fn parses_log_lines_separator() {
        let log = "abc1234\nfeat: add apply\n\ndef5678\nfix: typo\nbroken change\n";
        let commits = parse_log_lines_separator(log, "\n\n");
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[1].kind, CommitKind::Fix);
    }
}
