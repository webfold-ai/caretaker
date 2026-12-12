//! The production [`StatusPort`]: GitHub's commit-status API.
//!
//! One `POST /repos/{owner}/{repo}/statuses/{sha}` per state change. The token comes from the
//! deployment's secret slot (see `INTAKE_GITHUB_STATUS_TOKEN[_FILE]` in `main.rs`); it is held in
//! this struct, never formatted, and never put in an error message. A status is what branch
//! protection requires, so it is written for every run that has a repository and a commit.

use std::time::Duration;

use async_trait::async_trait;

use crate::ports::{Status, StatusPort};

/// GitHub's limit on `description`.
const MAX_DESCRIPTION: usize = 140;

pub struct GithubStatus {
    api: String,
    token: String,
    client: reqwest::Client,
}

impl GithubStatus {
    /// Against `https://api.github.com`.
    pub fn new(token: impl Into<String>) -> Result<Self, String> {
        Self::with_api("https://api.github.com", token)
    }

    /// Against an explicit API root (a GitHub Enterprise host, or a fake in tests).
    pub fn with_api(api: &str, token: impl Into<String>) -> Result<Self, String> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err("the GitHub status token is empty".to_string());
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // A status POST must never be replayed to another host.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            api: api.trim_end_matches('/').to_string(),
            token,
            client,
        })
    }
}

/// Cut to GitHub's cap on a character boundary, never mid-UTF-8.
fn short(s: &str) -> String {
    if s.chars().count() <= MAX_DESCRIPTION {
        return s.to_string();
    }
    let mut out: String = s.chars().take(MAX_DESCRIPTION - 1).collect();
    out.push('…');
    out
}

#[async_trait]
impl StatusPort for GithubStatus {
    async fn set(&self, status: &Status) -> Result<(), String> {
        let url = format!("{}/repos/{}/statuses/{}", self.api, status.repo, status.sha);
        let mut body = serde_json::json!({
            "state": status.state.as_github(),
            "context": status.context,
            "description": short(&status.description),
        });
        if let Some(target) = &status.target_url {
            body["target_url"] = serde_json::Value::String(target.clone());
        }
        let resp = self
            .client
            .post(&url)
            .header("authorization", format!("Bearer {}", self.token))
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header("user-agent", "webfold-roadrunner-intake")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("github status request failed: {e}"))?;
        let code = resp.status();
        if !code.is_success() {
            // The response body is GitHub's error; it never echoes the token.
            let text = resp.text().await.unwrap_or_default();
            return Err(format!(
                "github refused the status for {}@{}: {code} {}",
                status.repo,
                status.sha,
                text.chars().take(200).collect::<String>()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::short;

    #[test]
    fn descriptions_are_cut_to_githubs_cap_on_a_character_boundary() {
        assert_eq!(short("ok"), "ok");
        let long = "é".repeat(200);
        let s = short(&long);
        assert_eq!(s.chars().count(), 140);
        assert!(s.ends_with('…'));
    }

    #[tokio::test]
    async fn a_status_is_posted_to_the_repos_sha_endpoint_as_json() {
        use crate::ports::{Status, StatusPort, StatusState};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            sock.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\n{}")
                .await
                .unwrap();
            text
        });
        let port = super::GithubStatus::with_api(&format!("http://{addr}"), "test-token").unwrap();
        let status = Status {
            repo: "acme/site".to_string(),
            sha: "a".repeat(40),
            context: "webfold-ci/site".to_string(),
            state: StatusState::Success,
            description: "gate passed".to_string(),
            target_url: None,
        };
        port.set(&status).await.unwrap();
        let request = server.await.unwrap();
        let lower = request.to_lowercase();
        assert!(
            request.starts_with("POST /repos/acme/site/statuses/"),
            "{request}"
        );
        assert!(lower.contains("authorization: bearer test-token"));
        assert!(
            request.contains("\"context\":\"webfold-ci/site\""),
            "{request}"
        );
        assert!(request.contains("\"state\":\"success\""), "{request}");
    }
}
