//! The forge: the only place a review proof comes from.
//!
//! A commit's text is not evidence of a review: a direct push can end in `(#N)` and anybody can make a local
//! `--no-ff` merge. The proof asks the forge instead (Operately T3, fix round 1, G1). For the commit that last
//! touched the artefact on the base branch it asks three questions and takes the first answer that is not a
//! review as final:
//!
//! 1. which pull requests does the forge associate with that commit, and is one of them **merged** with that
//!    commit as its `merge_commit_sha` (a merge commit or a squash: a rebase-and-merge is not recognised)?
//! 2. does that pull request's head hold, for the artefact, the **same blob** as the reviewed commit (so the
//!    merged tree is the head, not an "evil merge")?
//! 3. does it carry an **approving review by a login other than its author**?
//!
//! Every answer that is not three yeses is `unreviewed-change`; a forge that cannot be asked at all (no
//! origin, a forge this cannot query, `gh` failing, a token without the scope) is `review-unverifiable`. Both
//! refuse, and both are recorded: the proof fails closed.
//!
//! The implementation of [`PullRequests`] that ships asks GitHub through `gh api`; the tests supply their
//! own answers, and the CLI test drives the real binary with a stand-in `gh` on `PATH`.

use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

/// One pull request as the forge states it, pared to what the proof reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestRef {
    pub number: u64,
    pub author: Option<String>,
    pub head_sha: Option<String>,
    /// The commit the pull request's merge put on the base branch, when it merged.
    pub merge_commit: Option<String>,
    pub merged_at: Option<String>,
}

/// One review of a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRef {
    pub id: u64,
    /// `APPROVED`, `CHANGES_REQUESTED`, `COMMENTED`, `DISMISSED`.
    pub state: String,
    pub user: Option<String>,
}

/// One file of a pull request, with the blob its head holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub filename: String,
    pub sha: Option<String>,
}

/// Why the forge could not be asked. Each is a refusal, never a pass.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForgeError {
    #[error("the repository has no `origin` remote: the review proof needs the forge")]
    NoOrigin,
    #[error("origin {0} is not a GitHub repository: the review proof asks GitHub only")]
    Unsupported(String),
    #[error("the forge could not be asked: {0}")]
    Unreachable(String),
}

/// What the proof needs from a forge.
pub trait PullRequests: Send + Sync {
    /// The pull requests the forge associates with a commit.
    fn pulls_for_commit(&self, sha: &str) -> Result<Vec<PullRequestRef>, ForgeError>;
    /// The reviews of a pull request.
    fn reviews(&self, number: u64) -> Result<Vec<ReviewRef>, ForgeError>;
    /// The files a pull request changed, each with the blob at its head.
    fn files(&self, number: u64) -> Result<Vec<FileRef>, ForgeError>;
}

/// A forge that cannot be asked: every question is the one error. What [`forge_for`] returns when the
/// repository has no origin the proof can query, so the refusal is recorded like any other.
#[derive(Debug, Clone)]
pub struct Closed {
    error: ForgeError,
}

impl Closed {
    pub fn new(error: ForgeError) -> Self {
        Self { error }
    }
}

impl PullRequests for Closed {
    fn pulls_for_commit(&self, _sha: &str) -> Result<Vec<PullRequestRef>, ForgeError> {
        Err(self.error.clone())
    }

    fn reviews(&self, _number: u64) -> Result<Vec<ReviewRef>, ForgeError> {
        Err(self.error.clone())
    }

    fn files(&self, _number: u64) -> Result<Vec<FileRef>, ForgeError> {
        Err(self.error.clone())
    }
}

/// GitHub through `gh api` (the token, its scopes and the network are the host's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhApi {
    owner: String,
    repo: String,
    /// The program asked: `gh`; a test names one that does not exist.
    program: String,
}

impl GhApi {
    /// `https://github.com/{owner}/{repo}(.git)`, `git@github.com:{owner}/{repo}(.git)` or
    /// `ssh://git@github.com/{owner}/{repo}(.git)`; anything else is not a GitHub repository.
    pub fn from_origin(url: &str) -> Result<Self, ForgeError> {
        let unsupported = || ForgeError::Unsupported(url.to_owned());
        let path = url
            .strip_prefix("https://github.com/")
            .or_else(|| url.strip_prefix("ssh://git@github.com/"))
            .or_else(|| url.strip_prefix("git@github.com:"))
            .ok_or_else(unsupported)?;
        let path = path.trim_end_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        let mut parts = path.split('/');
        let owner = parts.next().filter(|s| !s.is_empty()).ok_or_else(unsupported)?;
        let repo = parts.next().filter(|s| !s.is_empty()).ok_or_else(unsupported)?;
        if parts.next().is_some() || owner.contains(':') {
            return Err(unsupported());
        }
        Ok(Self {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            program: "gh".to_owned(),
        })
    }

    /// The owner and the repository, for the tests that check the origin parser.
    #[cfg(test)]
    pub(crate) fn owner(&self) -> &str {
        &self.owner
    }

    #[cfg(test)]
    pub(crate) fn repo(&self) -> &str {
        &self.repo
    }

    /// One `gh api <endpoint>` call, answered with its JSON; a failure is `Unreachable` with `gh`'s own
    /// message (which names a missing login, a missing scope or the network).
    fn get(&self, endpoint: &str) -> Result<Value, ForgeError> {
        let out = Command::new(&self.program)
            .arg("api")
            .arg(endpoint)
            .stdin(Stdio::null())
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            .map_err(|e| ForgeError::Unreachable(format!("gh: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let message = String::from_utf8_lossy(if stderr.trim().is_empty() {
                &out.stdout
            } else {
                &out.stderr
            });
            return Err(ForgeError::Unreachable(format!(
                "gh api {endpoint}: {}",
                message.trim()
            )));
        }
        serde_json::from_slice(&out.stdout)
            .map_err(|e| ForgeError::Unreachable(format!("gh api {endpoint}: not JSON: {e}")))
    }
}

fn string(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn number(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

impl PullRequests for GhApi {
    fn pulls_for_commit(&self, sha: &str) -> Result<Vec<PullRequestRef>, ForgeError> {
        let v = self.get(&format!("repos/{}/{}/commits/{sha}/pulls", self.owner, self.repo))?;
        let Some(list) = v.as_array() else {
            return Err(ForgeError::Unreachable("commit pulls: not a list".to_owned()));
        };
        Ok(list
            .iter()
            .map(|p| PullRequestRef {
                number: number(p, "number").unwrap_or(0),
                author: p.get("user").and_then(|u| string(u, "login")),
                head_sha: p.get("head").and_then(|h| string(h, "sha")),
                merge_commit: string(p, "merge_commit_sha"),
                merged_at: string(p, "merged_at"),
            })
            .collect())
    }

    fn reviews(&self, n: u64) -> Result<Vec<ReviewRef>, ForgeError> {
        let v = self.get(&format!("repos/{}/{}/pulls/{n}/reviews", self.owner, self.repo))?;
        let Some(list) = v.as_array() else {
            return Err(ForgeError::Unreachable("reviews: not a list".to_owned()));
        };
        Ok(list
            .iter()
            .map(|r| ReviewRef {
                id: number(r, "id").unwrap_or(0),
                state: string(r, "state").unwrap_or_default(),
                user: r.get("user").and_then(|u| string(u, "login")),
            })
            .collect())
    }

    fn files(&self, n: u64) -> Result<Vec<FileRef>, ForgeError> {
        let v = self.get(&format!("repos/{}/{}/pulls/{n}/files", self.owner, self.repo))?;
        let Some(list) = v.as_array() else {
            return Err(ForgeError::Unreachable("files: not a list".to_owned()));
        };
        Ok(list
            .iter()
            .map(|f| FileRef {
                filename: string(f, "filename").unwrap_or_default(),
                sha: string(f, "sha"),
            })
            .collect())
    }
}

/// The forge to ask for `repo`: GitHub through `gh` when `origin` is a GitHub repository, otherwise one
/// that answers every question with why it could not be asked (recorded as `review-unverifiable`).
pub fn forge_for(repo: &Path) -> Box<dyn PullRequests> {
    let forge: Box<dyn PullRequests> = match crate::review::origin(repo) {
        Err(_) => Box::new(Closed::new(ForgeError::NoOrigin)),
        Ok(None) => Box::new(Closed::new(ForgeError::NoOrigin)),
        Ok(Some(url)) => match GhApi::from_origin(&url) {
            Ok(api) => Box::new(api),
            Err(e) => Box::new(Closed::new(e)),
        },
    };
    forge
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_github_origin_is_owner_and_repo_and_nothing_else_is() {
        for url in [
            "https://github.com/webfold-ai/caretaker.git",
            "https://github.com/webfold-ai/caretaker",
            "https://github.com/webfold-ai/caretaker/",
            "git@github.com:webfold-ai/caretaker.git",
            "ssh://git@github.com/webfold-ai/caretaker.git",
        ] {
            let api = GhApi::from_origin(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(
                (api.owner.as_str(), api.repo.as_str()),
                ("webfold-ai", "caretaker"),
                "{url}"
            );
        }
        for url in [
            "https://gitlab.com/webfold-ai/caretaker.git",
            "https://github.com/webfold-ai",
            "https://github.com/webfold-ai/caretaker/pull/1",
            "/srv/git/caretaker.git",
            "",
        ] {
            assert!(
                matches!(GhApi::from_origin(url), Err(ForgeError::Unsupported(_))),
                "{url}"
            );
        }
    }

    #[test]
    fn a_closed_forge_answers_every_question_with_its_one_error() {
        let closed = Closed::new(ForgeError::NoOrigin);
        assert_eq!(closed.pulls_for_commit("abc"), Err(ForgeError::NoOrigin));
        assert_eq!(closed.reviews(1), Err(ForgeError::NoOrigin));
        assert_eq!(closed.files(1), Err(ForgeError::NoOrigin));
    }

    #[test]
    fn without_gh_the_forge_is_unreachable_named_not_a_pass() {
        let api = GhApi {
            owner: "o".to_owned(),
            repo: "r".to_owned(),
            program: "no-such-gh-anywhere".to_owned(),
        };
        let err = api.pulls_for_commit("abc").unwrap_err();
        assert!(matches!(err, ForgeError::Unreachable(_)), "{err}");
        assert!(err.to_string().contains("could not be asked"), "{err}");
    }
}
