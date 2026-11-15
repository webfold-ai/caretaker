//! `BaseFresh`: the work is built on the current tip of its base branch.
//!
//! Agents kept developing against an outdated base. This fetches `origin`, resolves the base ref
//! and fails unless the base tip is an ancestor of `HEAD` (`git merge-base --is-ancestor`). It
//! fails, never passes, when it cannot find out: no `origin` remote, no network, no base ref.

use std::collections::BTreeSet;
use std::path::Path;

use async_trait::async_trait;
use chrono::Utc;
use tracing::instrument;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence, git, git_ok};
use crate::{Driver, VerificationResult};

/// The environment variable that names the base explicitly (`origin/main`, a branch, a sha).
pub const BASE_ENV: &str = "CARETAKER_BASE";

/// A base ref that resolved to a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBase {
    /// The ref as given or discovered (`refs/remotes/origin/main`).
    pub name: String,
    pub sha: String,
}

/// The refs to try, in order. An explicit base is the only candidate: naming a base and silently
/// falling back to another one would verify against the wrong branch.
#[must_use]
pub fn base_candidates(explicit: Option<&str>, origin_head: Option<&str>) -> Vec<String> {
    if let Some(e) = explicit.map(str::trim).filter(|e| !e.is_empty()) {
        return vec![e.to_owned()];
    }
    let mut out: Vec<String> = Vec::new();
    if let Some(h) = origin_head.map(str::trim).filter(|h| !h.is_empty()) {
        out.push(h.to_owned());
    }
    for fallback in ["refs/remotes/origin/main", "refs/remotes/origin/master"] {
        if !out.iter().any(|c| c == fallback) {
            out.push(fallback.to_owned());
        }
    }
    out
}

/// The first candidate that exists.
///
/// # Errors
/// A reason naming every candidate tried (and the environment variable that would fix it).
pub fn choose_base_ref(
    explicit: Option<&str>,
    origin_head: Option<&str>,
    exists: impl Fn(&str) -> bool,
) -> Result<String, String> {
    let candidates = base_candidates(explicit, origin_head);
    if let Some(found) = candidates.iter().find(|c| exists(c)) {
        return Ok(found.clone());
    }
    if explicit.is_some_and(|e| !e.trim().is_empty()) {
        Err(format!(
            "{BASE_ENV}={} does not name a commit in this repository",
            candidates.join("")
        ))
    } else {
        Err(format!(
            "no base ref found (tried {}); set {BASE_ENV} to the branch this work targets",
            candidates.join(", ")
        ))
    }
}

/// `refs/remotes/origin/main` as `origin/main`, for a command a person will copy.
#[must_use]
pub fn short_ref(name: &str) -> &str {
    name.strip_prefix("refs/remotes/")
        .or_else(|| name.strip_prefix("refs/heads/"))
        .unwrap_or(name)
}

fn short_sha(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

/// The failure text: how far behind, and the exact command that fixes it.
#[must_use]
pub fn behind_message(base: &ResolvedBase, behind: u64, ahead: u64) -> String {
    let short = short_ref(&base.name);
    let plural = if behind == 1 { "" } else { "s" };
    let diverged = if ahead > 0 {
        format!(" ({ahead} commit(s) of your own sit on top of the old base)")
    } else {
        String::new()
    };
    format!(
        "HEAD is {behind} commit{plural} behind {short} ({}){diverged}; \
         the work is built on an outdated base. Rebase it: git rebase {short}",
        short_sha(&base.sha)
    )
}

/// What the freshness check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    Fresh {
        base: ResolvedBase,
    },
    Behind {
        base: ResolvedBase,
        behind: u64,
        ahead: u64,
    },
}

/// Resolve the base without fetching: `explicit`, else `refs/remotes/origin/HEAD`, else
/// `origin/main`, else `origin/master`.
///
/// # Errors
/// A reason when no candidate names a commit.
#[instrument(err, skip_all, fields(workdir = %workdir.display()))]
pub async fn resolve_base(workdir: &Path, explicit: Option<&str>) -> Result<ResolvedBase, String> {
    let origin_head = match git(workdir, &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"]).await {
        Ok(out) if out.success() => Some(out.stdout.trim().to_owned()),
        _ => None,
    };
    let mut existing: BTreeSet<String> = BTreeSet::new();
    for candidate in base_candidates(explicit, origin_head.as_deref()) {
        let spec = format!("{candidate}^{{commit}}");
        if let Ok(out) = git(workdir, &["rev-parse", "--verify", "--quiet", &spec]).await {
            if out.success() {
                existing.insert(candidate);
            }
        }
    }
    let name = choose_base_ref(explicit, origin_head.as_deref(), |c| existing.contains(c))?;
    let spec = format!("{name}^{{commit}}");
    let sha = git_ok(workdir, &["rev-parse", "--verify", &spec]).await?;
    Ok(ResolvedBase { name, sha })
}

/// Fetch `origin`, resolve the base and decide whether it is an ancestor of `HEAD`.
///
/// # Errors
/// A reason whenever the answer cannot be established: not a git work tree, no `origin`, the fetch
/// fails (no network, no access), no base ref, or git itself errors.
#[instrument(err, skip_all, fields(workdir = %workdir.display()))]
pub async fn check_freshness(workdir: &Path, explicit: Option<&str>) -> Result<Freshness, String> {
    git_ok(workdir, &["rev-parse", "--is-inside-work-tree"])
        .await
        .map_err(|e| format!("{} is not a git work tree ({e})", workdir.display()))?;
    git_ok(workdir, &["remote", "get-url", "origin"])
        .await
        .map_err(|_| {
            "this repository has no `origin` remote, so the base cannot be fetched or checked".to_owned()
        })?;
    let fetch = git(workdir, &["fetch", "--quiet", "origin"]).await?;
    if !fetch.success() {
        return Err(format!(
            "`git fetch --quiet origin` failed (no network or no access?), so freshness is unknown: {}",
            fetch.message()
        ));
    }
    let base = resolve_base(workdir, explicit).await?;
    let ancestor = git(workdir, &["merge-base", "--is-ancestor", &base.sha, "HEAD"]).await?;
    match ancestor.code {
        Some(0) => Ok(Freshness::Fresh { base }),
        Some(1) => {
            let behind = count(workdir, &format!("HEAD..{}", base.sha)).await?;
            let ahead = count(workdir, &format!("{}..HEAD", base.sha)).await?;
            Ok(Freshness::Behind { base, behind, ahead })
        }
        _ => Err(format!(
            "`git merge-base --is-ancestor {} HEAD` errored: {}",
            short_sha(&base.sha),
            ancestor.message()
        )),
    }
}

async fn count(workdir: &Path, range: &str) -> Result<u64, String> {
    let text = git_ok(workdir, &["rev-list", "--count", range]).await?;
    text.parse::<u64>()
        .map_err(|e| format!("`git rev-list --count {range}` printed {text:?}: {e}"))
}

/// Fails unless the base branch's tip is an ancestor of `HEAD`.
#[derive(Debug, Default, Clone)]
pub struct BaseFreshDriver {
    explicit: Option<String>,
}

impl BaseFreshDriver {
    /// Take the base from `CARETAKER_BASE` when it is set.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            explicit: std::env::var(BASE_ENV).ok().filter(|v| !v.trim().is_empty()),
        }
    }

    /// Use `base` instead of the environment (tests, callers that know the target branch).
    #[must_use]
    pub fn with_base(base: impl Into<String>) -> Self {
        Self {
            explicit: Some(base.into()),
        }
    }
}

#[async_trait]
impl Driver for BaseFreshDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::BaseFreshness
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-base-fresh";
        Ok(match check_freshness(workdir, self.explicit.as_deref()).await {
            Ok(Freshness::Fresh { base }) => gate_evidence(
                subject,
                self.kind(),
                producer,
                EvidenceStatus::Passed,
                format!(
                    "HEAD contains the tip of {} ({})",
                    short_ref(&base.name),
                    short_sha(&base.sha)
                ),
                started,
            ),
            Ok(Freshness::Behind { base, behind, ahead }) => failed(
                subject,
                self.kind(),
                producer,
                behind_message(&base, behind, ahead),
                started,
            ),
            Err(reason) => failed(
                subject,
                self.kind(),
                producer,
                format!("base freshness could not be established: {reason}"),
                started,
            ),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::gates::testkit::{advance_origin, commit_file, git as tgit, origin_and_work, scratch};
    use caretaker_domain::{
        digest::Digest,
        identifier::{GitSha, PatchId, RepositoryId},
    };

    fn subject() -> EvaluationSubject {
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

    async fn run(workdir: &Path, driver: &BaseFreshDriver) -> Evidence {
        driver
            .execute(&subject(), &CargoRunner::default(), workdir)
            .await
            .unwrap()
    }

    #[test]
    fn explicit_base_is_the_only_candidate() {
        assert_eq!(
            base_candidates(Some("origin/dev"), Some("refs/remotes/origin/main")),
            vec!["origin/dev".to_owned()]
        );
        // An explicit base that does not exist is an error, never a fallback to another branch.
        let err = choose_base_ref(Some("origin/dev"), Some("refs/remotes/origin/main"), |c| {
            c == "refs/remotes/origin/main"
        })
        .unwrap_err();
        assert!(err.contains("origin/dev") && err.contains(BASE_ENV), "{err}");
    }

    #[test]
    fn base_falls_back_origin_head_then_main_then_master() {
        let all = |_: &str| true;
        assert_eq!(
            choose_base_ref(None, Some("refs/remotes/origin/trunk"), all).unwrap(),
            "refs/remotes/origin/trunk"
        );
        assert_eq!(
            choose_base_ref(None, None, all).unwrap(),
            "refs/remotes/origin/main"
        );
        assert_eq!(
            choose_base_ref(None, None, |c| c == "refs/remotes/origin/master").unwrap(),
            "refs/remotes/origin/master"
        );
        // origin/HEAD that does not resolve falls through to main.
        assert_eq!(
            choose_base_ref(None, Some("refs/remotes/origin/gone"), |c| c
                == "refs/remotes/origin/main")
            .unwrap(),
            "refs/remotes/origin/main"
        );
        let err = choose_base_ref(None, None, |_| false).unwrap_err();
        assert!(err.contains("origin/master") && err.contains(BASE_ENV), "{err}");
    }

    #[test]
    fn behind_message_gives_the_count_and_the_exact_rebase_command() {
        let base = ResolvedBase {
            name: "refs/remotes/origin/main".into(),
            sha: "0123456789abcdef".into(),
        };
        let m = behind_message(&base, 3, 0);
        assert!(m.contains("3 commits behind origin/main (0123456)"), "{m}");
        assert!(m.ends_with("git rebase origin/main"), "{m}");
        assert!(behind_message(&base, 1, 2).contains("1 commit behind"));
        assert!(behind_message(&base, 1, 2).contains("2 commit(s) of your own"));
    }

    #[tokio::test]
    async fn fails_when_origin_has_a_newer_commit_than_head() {
        let dir = scratch();
        let (origin, work) = origin_and_work(dir.path());
        advance_origin(dir.path(), &origin);
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert_eq!(ev.kind, EvidenceKind::BaseFreshness);
        assert!(
            ev.summary.contains("1 commit behind origin/main"),
            "{}",
            ev.summary
        );
        assert!(ev.summary.contains("git rebase origin/main"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn passes_when_head_contains_the_base_tip() {
        let dir = scratch();
        let (origin, work) = origin_and_work(dir.path());
        advance_origin(dir.path(), &origin);
        // The one fact that differs from the failing case: head has caught up.
        tgit(&work, &["pull", "-q", "--ff-only", "origin", "main"]);
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
        // And local commits on top of the base are still fresh.
        commit_file(&work, "mine", "x", "mine");
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
    }

    #[tokio::test]
    async fn a_rebased_branch_is_fresh_and_a_diverged_one_is_not() {
        let dir = scratch();
        let (origin, work) = origin_and_work(dir.path());
        commit_file(&work, "mine", "x", "mine");
        advance_origin(dir.path(), &origin);
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("1 commit(s) of your own"), "{}", ev.summary);
        tgit(&work, &["rebase", "-q", "origin/main"]);
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
    }

    #[tokio::test]
    async fn no_origin_remote_is_a_failure_not_a_pass() {
        let dir = scratch();
        tgit(dir.path(), &["init", "-q", "-b", "main"]);
        commit_file(dir.path(), "a", "a", "a");
        let ev = run(dir.path(), &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("no `origin` remote"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn an_unreachable_origin_is_a_failure_not_a_pass() {
        let dir = scratch();
        let (origin, work) = origin_and_work(dir.path());
        std::fs::remove_dir_all(&origin).unwrap();
        let ev = run(&work, &BaseFreshDriver::default()).await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("fetch"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn an_explicit_base_that_does_not_exist_fails_even_when_main_does() {
        let dir = scratch();
        let (_origin, work) = origin_and_work(dir.path());
        let ev = run(&work, &BaseFreshDriver::with_base("origin/nope")).await;
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("origin/nope"), "{}", ev.summary);
        let ok = run(&work, &BaseFreshDriver::with_base("origin/main")).await;
        assert_eq!(ok.status, EvidenceStatus::Passed, "{}", ok.summary);
    }
}
