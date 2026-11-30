//! Forge provider kinds.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The forge provider a `Change`/`Repository`/`Evidence` is bound to.
///
/// Gitea and Forgejo share the same API and are intentionally a single
/// adapter surface — they differ only in branding and a few header
/// behaviours. If that ever diverges, splitting them is a small change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Github,
    Gitlab,
    Gitea,
    Forgejo,
    Bitbucket,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Gitea => "gitea",
            Self::Forgejo => "forgejo",
            Self::Bitbucket => "bitbucket",
        }
    }

    pub fn detects_native_change_url(self, host: &str, ns: &str, repo: &str, id: &str) -> String {
        let h = host.trim_end_matches('/');
        match self {
            Self::Github => format!("{h}/{ns}/{repo}/pull/{id}"),
            Self::Gitlab | Self::Gitea | Self::Forgejo => {
                format!("{h}/{ns}/{repo}/-/merge_requests/{id}")
            }
            Self::Bitbucket => format!("{h}/{ns}/{repo}/pull-requests/{id}"),
        }
    }

    /// Does this provider support auto-merge at the native level?
    pub fn native_auto_merge(self) -> bool {
        matches!(
            self,
            Self::Github | Self::Gitlab | Self::Gitea | Self::Forgejo | Self::Bitbucket
        )
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_change_url() {
        assert_eq!(
            ProviderKind::Github.detects_native_change_url(
                "https://github.com",
                "webfold-ai",
                "caretaker",
                "42"
            ),
            "https://github.com/webfold-ai/caretaker/pull/42"
        );
        assert_eq!(
            ProviderKind::Gitlab.detects_native_change_url(
                "https://gitlab.example.internal",
                "platform",
                "telemetry-agent",
                "1842"
            ),
            "https://gitlab.example.internal/platform/telemetry-agent/-/merge_requests/1842"
        );
    }
}
