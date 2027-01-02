//! Review-only GitHub App path. Invoke from a trusted controller after the host
//! guard verifies the exact publication range. Never expose this object as a tool.
use crate::GitHubAppTokenProvider;
use caretaker_forge::ForgeError;
use serde_json::{json, Value};

#[derive(Clone, PartialEq, Eq)]
pub struct CheckedRange {
    pub repository: String,
    pub repo_id: u64,
    pub installation_id: u64,
    pub app_id: u64,
    pub tenant: String,
    pub work_order: String,
    pub subject: String,
    pub base: String,
    pub branch: String,
    pub base_sha: String,
    pub head: String,
    pub commits: Vec<String>,
    pub expires: i64,
}

fn refused() -> ForgeError {
    ForgeError::Other("GitHub draft evidence mismatch. Check the ref and PR before retrying.".into())
}

fn component(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.ends_with(".lock")
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn oid(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

/// Operator-supplied pins. Check the installation on the credential host
/// without exporting a token, persisting a grant or opening a proposal.
pub struct ReviewTarget<'a> {
    pub repository: &'a str,
    pub repo_id: u64,
    pub app_id: u64,
    pub installation_id: u64,
    pub base: &'a str,
    pub base_sha: &'a str,
}

impl ReviewTarget<'_> {
    pub async fn check(&self, provider: &GitHubAppTokenProvider) -> Result<(), ForgeError> {
        self.connect(provider).await.map(|_| ())
    }

    async fn connect(
        &self,
        provider: &GitHubAppTokenProvider,
    ) -> Result<(reqwest::Client, crate::MintedToken, String), ForgeError> {
        if self.repository.split('/').count() != 2
            || !self.repository.split('/').all(component)
            || !component(self.base)
            || !oid(self.base_sha)
        {
            return Err(refused());
        }
        let token = provider
            .review_token(self.app_id, self.installation_id, self.repo_id)
            .await?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("caretaker-review")
            .build()?;
        let root = format!("{}/repos/{}", provider.review_origin()?, self.repository);
        let get = |path: &str| {
            client
                .get(format!("{root}{path}"))
                .bearer_auth(token.expose())
                .header("X-GitHub-Api-Version", "2026-03-10")
        };
        let repo: Value = get("").send().await?.error_for_status()?.json().await?;
        if repo["id"] != self.repo_id
            || repo["full_name"] != self.repository
            || repo["default_branch"] != self.base
        {
            return Err(refused());
        }
        let base: Value = get(&format!("/branches/{}", self.base))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if base["protected"] != true || base["commit"]["sha"] != self.base_sha {
            return Err(refused());
        }
        Ok((client, token, root))
    }
}

impl CheckedRange {
    fn valid(&self, now: i64) -> bool {
        self.repository.split('/').count() == 2
            && self.repository.split('/').all(component)
            && component(&self.base)
            && self.branch.split('/').all(component)
            && self.branch != self.base
            && !self.tenant.is_empty()
            && !self.work_order.is_empty()
            && self.subject.len() == 64
            && self.subject.bytes().any(|b| b != b'0')
            && !self.subject.bytes().any(|b| b.is_ascii_uppercase())
            && self.subject.bytes().all(|b| b.is_ascii_hexdigit())
            && self.expires > now
            && self.expires <= now.saturating_add(120)
            && oid(&self.base_sha)
            && self.base_sha != self.head
            && self.commits.last() == Some(&self.head)
            && self.commits.len() <= 250
            && self.commits.iter().all(|id| oid(id))
    }

    /// The host callback rechecks signed policy, scope, live revocation and range.
    /// A race after POST returns an error and never triggers another POST.
    pub async fn draft<F>(provider: &GitHubAppTokenProvider, guard: F) -> Result<u64, ForgeError>
    where
        F: Fn() -> Result<Self, ForgeError>,
    {
        let r = guard()?;
        if !r.valid(chrono::Utc::now().timestamp()) {
            return Err(refused());
        }
        let (client, token, root) = ReviewTarget {
            repository: &r.repository,
            repo_id: r.repo_id,
            app_id: r.app_id,
            installation_id: r.installation_id,
            base: &r.base,
            base_sha: &r.base_sha,
        }
        .connect(provider)
        .await?;
        let get = |path: &str| {
            client
                .get(format!("{root}{path}"))
                .bearer_auth(token.expose())
                .header("X-GitHub-Api-Version", "2026-03-10")
        };
        let comparison: Value = get(&format!("/compare/{}...{}", r.base_sha, r.head))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        r.check_comparison(&comparison)?;
        let head: Value = get(&format!("/git/ref/heads/{}", r.branch))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if head["object"]["sha"] != r.head || guard()? != r || !r.valid(chrono::Utc::now().timestamp()) {
            return Err(refused());
        }
        let created: Value = client
            .post(format!("{root}/pulls"))
            .bearer_auth(token.expose())
            .header("X-GitHub-Api-Version", "2026-03-10")
            .json(&json!({
                "base": r.base, "head": r.branch, "title": "Review verified agent changes",
                "body": format!("Caretaker publication subject `{}`. Human review and applicable certification required.", r.subject),
                "maintainer_can_modify": false, "draft": true
            }))
            .send().await?.error_for_status()?.json().await?;
        if created["draft"] != true
            || created["head"]["sha"] != r.head
            || created["base"]["sha"] != r.base_sha
            || created["head"]["repo"]["id"] != r.repo_id
            || created["base"]["repo"]["id"] != r.repo_id
            || created["head"]["ref"] != r.branch
            || created["base"]["ref"] != r.base
            || guard()? != r
            || !r.valid(chrono::Utc::now().timestamp())
        {
            return Err(refused());
        }
        created["number"].as_u64().filter(|n| *n > 0).ok_or_else(refused)
    }

    fn check_comparison(&self, comparison: &Value) -> Result<(), ForgeError> {
        if comparison["status"] != "ahead"
            || comparison["total_commits"] != self.commits.len()
            || comparison["merge_base_commit"]["sha"] != self.base_sha
        {
            return Err(refused());
        }
        let list = comparison["commits"].as_array().ok_or_else(refused)?;
        if list.len() != self.commits.len()
            || !list.iter().zip(&self.commits).all(|(c, id)| {
                c["sha"] == id.as_str()
                    && c["commit"]["verification"]["verified"] == true
                    && c["commit"]["verification"]["reason"] == "valid"
            })
        {
            return Err(refused());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn range() -> CheckedRange {
        CheckedRange {
            repository: "example/repo".into(),
            repo_id: 12,
            installation_id: 23,
            app_id: 34,
            tenant: "tenant".into(),
            work_order: "job".into(),
            subject: "1".repeat(64),
            base: "main".into(),
            branch: "agent/test".into(),
            base_sha: "a".repeat(40),
            head: "b".repeat(40),
            commits: vec!["b".repeat(40)],
            expires: 100,
        }
    }

    #[test]
    fn exact_range_and_fresh_proposal_are_required() {
        let mut r = range();
        assert!(r.valid(50));
        assert!(!r.valid(100));
        r.branch = "main".into();
        assert!(!r.valid(50));
        r.branch = "agent/../main".into();
        assert!(!r.valid(50));
        r.branch = "agent/test".into();
        r.head = "c".repeat(40);
        assert!(!r.valid(50));
    }

    #[test]
    fn reject_partial_stale_or_unverified_comparisons() {
        let r = range();
        let v = json!({"status":"ahead","total_commits":1,"merge_base_commit":{"sha":r.base_sha},
            "commits":[{"sha":r.head,"commit":{"verification":{"verified":true,"reason":"valid"}}}]});
        assert!(r.check_comparison(&v).is_ok());
        for (path, bad) in [
            ("/status", json!("diverged")),
            ("/total_commits", json!(2)),
            ("/merge_base_commit/sha", json!("c".repeat(40))),
            ("/commits/0/sha", json!("d".repeat(40))),
            ("/commits/0/commit/verification/verified", json!(false)),
            ("/commits/0/commit/verification/reason", json!("unsigned")),
        ] {
            let mut denied = v.clone();
            *denied.pointer_mut(path).unwrap() = bad;
            assert!(r.check_comparison(&denied).is_err(), "{path}");
        }
    }
}
