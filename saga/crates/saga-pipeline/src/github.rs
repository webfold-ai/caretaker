//! GitHub webhook intake: authenticate the delivery, then turn the event into a [`Trigger`].
//!
//! Push to the default branch builds for production (staging, then approval). Any other branch,
//! and same-repo pull requests, build a branch preview. A PR from a fork is untrusted and gets
//! its own `pr:<n>` preview key. Closing a PR or deleting a branch tears its preview down.
//! `workflow_job` events drive cirun-style ephemeral runners ([`crate::runner`]).
//!
//! Tag pushes are ignored for now: release management (semver tags -> release builds) is a
//! separate trigger kind that has not been designed yet.

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

use crate::build::Trust;
use crate::preview::{branch_key, fork_pr_key};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GithubError {
    #[error("missing or malformed X-Hub-Signature-256 header")]
    BadSignatureHeader,
    #[error("signature does not match")]
    SignatureMismatch,
    #[error("payload is not valid for event {event:?}: {reason}")]
    BadPayload { event: String, reason: String },
}

/// Check `X-Hub-Signature-256` (`sha256=<hex>`) against the raw body, in constant time.
///
/// Must run on the exact bytes received, before any parsing.
pub fn verify_signature(secret: &[u8], body: &[u8], header: &str) -> Result<(), GithubError> {
    let hex_part = header
        .strip_prefix("sha256=")
        .ok_or(GithubError::BadSignatureHeader)?;
    let expected = hex::decode(hex_part).map_err(|_| GithubError::BadSignatureHeader)?;
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|_| GithubError::BadSignatureHeader)?;
    mac.update(body);
    mac.verify_slice(&expected)
        .map_err(|_| GithubError::SignatureMismatch)
}

// ── payloads (only the fields we use) ───────────────────────────────────

#[derive(Debug, Deserialize)]
struct Repo {
    full_name: String,
    #[serde(default)]
    clone_url: String,
    #[serde(default)]
    default_branch: String,
}

#[derive(Debug, Deserialize)]
struct User {
    login: String,
}

#[derive(Debug, Deserialize)]
struct PushPayload {
    #[serde(rename = "ref")]
    git_ref: String,
    after: String,
    #[serde(default)]
    deleted: bool,
    repository: Repo,
    sender: User,
}

#[derive(Debug, Deserialize)]
struct PrSide {
    sha: String,
    #[serde(rename = "ref")]
    branch: String,
    repo: Option<Repo>,
}

#[derive(Debug, Deserialize)]
struct Pr {
    head: PrSide,
}

#[derive(Debug, Deserialize)]
struct PrPayload {
    action: String,
    number: u64,
    pull_request: Pr,
    repository: Repo,
    sender: User,
}

#[derive(Debug, Deserialize)]
struct Job {
    id: u64,
    #[serde(default)]
    labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JobPayload {
    action: String,
    workflow_job: Job,
    repository: Repo,
}

// ── triggers ────────────────────────────────────────────────────────────

/// What a build is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildKind {
    /// Default-branch push: staging, verify, approval, promote.
    Production,
    /// Branch or fork-PR preview, keyed by [`crate::preview`] key.
    Preview { key: String },
}

/// What a webhook delivery asks the platform to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    Build {
        project: String,
        repo_url: String,
        commit: String,
        kind: BuildKind,
        trust: Trust,
        actor: String,
    },
    TearDownPreview {
        project: String,
        key: String,
    },
    /// A queued job whose labels may claim an ephemeral runner.
    RunnerRequested {
        project: String,
        job_id: u64,
        labels: Vec<String>,
    },
    /// The job finished; its runner can be released.
    RunnerReleased {
        job_id: u64,
    },
}

fn bad(event: &str, e: &serde_json::Error) -> GithubError {
    GithubError::BadPayload {
        event: event.to_string(),
        reason: e.to_string(),
    }
}

/// Turn one authenticated delivery into zero or one trigger. Unknown events and uninteresting
/// actions return `Ok(None)`: GitHub sends many events we never subscribed to deliberately.
pub fn to_trigger(event: &str, body: &[u8]) -> Result<Option<Trigger>, GithubError> {
    match event {
        "push" => {
            let p: PushPayload = serde_json::from_slice(body).map_err(|e| bad(event, &e))?;
            Ok(push_trigger(p))
        }
        "pull_request" => {
            let p: PrPayload = serde_json::from_slice(body).map_err(|e| bad(event, &e))?;
            Ok(pr_trigger(p))
        }
        "workflow_job" => {
            let p: JobPayload = serde_json::from_slice(body).map_err(|e| bad(event, &e))?;
            Ok(match p.action.as_str() {
                "queued" => Some(Trigger::RunnerRequested {
                    project: p.repository.full_name,
                    job_id: p.workflow_job.id,
                    labels: p.workflow_job.labels,
                }),
                "completed" => Some(Trigger::RunnerReleased {
                    job_id: p.workflow_job.id,
                }),
                _ => None,
            })
        }
        _ => Ok(None),
    }
}

fn push_trigger(p: PushPayload) -> Option<Trigger> {
    let branch = p.git_ref.strip_prefix("refs/heads/")?; // tags and other refs: ignored
    let project = p.repository.full_name;
    let is_default = branch == p.repository.default_branch;
    if p.deleted {
        // Deleting the default branch is not a preview event.
        return (!is_default).then(|| Trigger::TearDownPreview {
            project,
            key: branch_key(branch),
        });
    }
    let kind = if is_default {
        BuildKind::Production
    } else {
        BuildKind::Preview {
            key: branch_key(branch),
        }
    };
    Some(Trigger::Build {
        project,
        repo_url: p.repository.clone_url,
        commit: p.after,
        kind,
        // A push needs write access to the repository, so the pusher is trusted.
        trust: Trust::Trusted,
        actor: p.sender.login,
    })
}

fn pr_trigger(p: PrPayload) -> Option<Trigger> {
    let project = p.repository.full_name.clone();
    let same_repo = p
        .pull_request
        .head
        .repo
        .as_ref()
        .is_some_and(|r| r.full_name == project);
    let key = if same_repo {
        branch_key(&p.pull_request.head.branch)
    } else {
        fork_pr_key(p.number)
    };
    match p.action.as_str() {
        "opened" | "reopened" | "synchronize" => {
            // The commit is built from the *head repo*: for a fork that is the fork's clone URL.
            let repo_url = p
                .pull_request
                .head
                .repo
                .as_ref()
                .map(|r| r.clone_url.clone())
                .filter(|u| !u.is_empty())?;
            Some(Trigger::Build {
                project,
                repo_url,
                commit: p.pull_request.head.sha,
                kind: BuildKind::Preview { key },
                trust: if same_repo {
                    Trust::Trusted
                } else {
                    Trust::Untrusted
                },
                actor: p.sender.login,
            })
        }
        "closed" => Some(Trigger::TearDownPreview { project, key }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::unwrap_used, reason = "test assertions")]
    #![expect(
        clippy::panic,
        reason = "test assertions via panic! on the unexpected arm"
    )]
    use serde_json::json;

    use super::*;

    fn sign(secret: &[u8], body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    fn repo() -> serde_json::Value {
        json!({"full_name": "acme/site", "clone_url": "https://github.com/acme/site.git", "default_branch": "main"})
    }

    fn run(event: &str, v: &serde_json::Value) -> Option<Trigger> {
        to_trigger(event, &serde_json::to_vec(v).unwrap()).unwrap()
    }

    #[test]
    fn a_valid_signature_passes_and_any_change_fails() {
        let body = b"{\"x\":1}";
        let h = sign(b"s3cret", body);
        verify_signature(b"s3cret", body, &h).unwrap();
        assert_eq!(
            verify_signature(b"other", body, &h),
            Err(GithubError::SignatureMismatch)
        );
        assert_eq!(
            verify_signature(b"s3cret", b"{\"x\":2}", &h),
            Err(GithubError::SignatureMismatch)
        );
    }

    #[test]
    fn malformed_signature_headers_are_rejected_not_matched() {
        for h in ["", "sha1=abcd", "sha256=", "sha256=zz", "abcd"] {
            let r = verify_signature(b"k", b"body", h);
            assert!(r.is_err(), "{h:?} must not verify");
        }
        // An empty hex decodes to an empty MAC, which must still fail verification.
        assert_eq!(
            verify_signature(b"k", b"body", "sha256="),
            Err(GithubError::SignatureMismatch)
        );
    }

    #[test]
    fn default_branch_push_builds_for_production() {
        let t = run(
            "push",
            &json!({"ref": "refs/heads/main", "after": "a".repeat(40), "repository": repo(), "sender": {"login": "alice"}}),
        );
        assert!(matches!(
            t,
            Some(Trigger::Build {
                kind: BuildKind::Production,
                trust: Trust::Trusted,
                ..
            })
        ));
    }

    #[test]
    fn other_branches_build_a_preview() {
        let t = run(
            "push",
            &json!({"ref": "refs/heads/feat/login", "after": "b".repeat(40), "repository": repo(), "sender": {"login": "alice"}}),
        );
        match t {
            Some(Trigger::Build {
                kind: BuildKind::Preview { key },
                commit,
                ..
            }) => {
                assert_eq!(key, "b:feat/login");
                assert_eq!(commit, "b".repeat(40));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn tags_are_ignored() {
        let t = run(
            "push",
            &json!({"ref": "refs/tags/v1.0.0", "after": "a".repeat(40), "repository": repo(), "sender": {"login": "a"}}),
        );
        assert_eq!(t, None);
    }

    #[test]
    fn deleting_a_branch_tears_down_its_preview_but_deleting_main_does_not() {
        let del = |branch: &str| {
            run(
                "push",
                &json!({"ref": format!("refs/heads/{branch}"), "after": "0".repeat(40), "deleted": true, "repository": repo(), "sender": {"login": "a"}}),
            )
        };
        assert_eq!(
            del("feat/x"),
            Some(Trigger::TearDownPreview {
                project: "acme/site".into(),
                key: "b:feat/x".into()
            })
        );
        assert_eq!(del("main"), None);
    }

    fn pr(action: &str, head_repo: &str) -> serde_json::Value {
        json!({
            "action": action, "number": 7,
            "pull_request": {"head": {"sha": "c".repeat(40), "ref": "patch-1",
                "repo": {"full_name": head_repo, "clone_url": format!("https://github.com/{head_repo}.git")}}},
            "repository": repo(), "sender": {"login": "mallory"},
        })
    }

    #[test]
    fn same_repo_prs_share_the_branch_preview_and_are_trusted() {
        match run("pull_request", &pr("synchronize", "acme/site")) {
            Some(Trigger::Build {
                kind: BuildKind::Preview { key },
                trust,
                ..
            }) => {
                assert_eq!(key, "b:patch-1");
                assert_eq!(trust, Trust::Trusted);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn fork_prs_are_untrusted_build_the_fork_and_get_their_own_key() {
        match run("pull_request", &pr("opened", "mallory/site")) {
            Some(Trigger::Build {
                kind: BuildKind::Preview { key },
                trust,
                repo_url,
                ..
            }) => {
                assert_eq!(key, "pr:7");
                assert_eq!(trust, Trust::Untrusted);
                assert_eq!(repo_url, "https://github.com/mallory/site.git");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_deleted_fork_repo_cannot_build_but_can_still_tear_down() {
        let mut v = pr("opened", "x/y");
        v["pull_request"]["head"]["repo"] = serde_json::Value::Null;
        assert_eq!(run("pull_request", &v), None);
        v["action"] = json!("closed");
        assert_eq!(
            run("pull_request", &v),
            Some(Trigger::TearDownPreview {
                project: "acme/site".into(),
                key: "pr:7".into()
            })
        );
    }

    #[test]
    fn uninteresting_pr_actions_and_events_are_ignored() {
        assert_eq!(run("pull_request", &pr("labeled", "acme/site")), None);
        assert_eq!(run("star", &json!({})), None);
    }

    #[test]
    fn workflow_job_events_drive_runner_requests() {
        let job = |action: &str| json!({"action": action, "workflow_job": {"id": 99, "labels": ["self-hosted", "tc-lane-youki"]}, "repository": repo()});
        assert_eq!(
            run("workflow_job", &job("queued")),
            Some(Trigger::RunnerRequested {
                project: "acme/site".into(),
                job_id: 99,
                labels: vec!["self-hosted".into(), "tc-lane-youki".into()]
            })
        );
        assert_eq!(
            run("workflow_job", &job("completed")),
            Some(Trigger::RunnerReleased { job_id: 99 })
        );
        assert_eq!(run("workflow_job", &job("in_progress")), None);
    }

    #[test]
    fn a_bad_payload_is_an_error_not_a_silent_skip() {
        assert!(matches!(
            to_trigger("push", b"{}"),
            Err(GithubError::BadPayload { .. })
        ));
    }
}
