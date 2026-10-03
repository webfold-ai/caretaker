//! Desired-state assets for OpenSSF Scorecard compliance.

use serde::{Deserialize, Serialize};

use crate::error::OssfError;
use crate::template_table::{template_source, TEMPLATE_FILES};

/// The four check families this profile closes, for reporting.
pub const PROFILE_TARGET_CHECKS: &[&str] = &[
    "Pinned-Dependencies",
    "SAST",
    "Fuzzing",
    "Packaging",
    "Signed-Releases",
    "Branch-Protection",
    "Token-Permissions",
    "Dependency-Update-Tool",
];

/// A file the profile wants at a repo path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileWrite {
    pub path: String,
    pub content: String,
}

/// Identity inputs that parameterise the templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentity {
    /// `owner/repo` as used by the forge (GitHub: lowercase path).
    pub repo_path: String,
    /// Crate/binary name (manifest `[package].name`).
    pub crate_name: String,
    /// Fully-qualified lib entry the parser fuzzer drives, e.g.
    /// `figma_import::fig::import`. Service crates without a parser
    /// entry point may drop the parser target via `parser_entry`.
    pub import_entry: String,
    /// CODEOWNERS owners line, e.g. `@org/team-a @user-b`.
    pub code_owners: String,
}

impl RepoIdentity {
    pub fn new(
        repo_path: impl Into<String>,
        crate_name: impl Into<String>,
        import_entry: impl Into<String>,
        code_owners: impl Into<String>,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            crate_name: crate_name.into(),
            import_entry: import_entry.into(),
            code_owners: code_owners.into(),
        }
    }

    fn substitutions(&self) -> Vec<(String, String)> {
        vec![
            ("{{REPO_PATH}}".to_owned(), self.repo_path.clone()),
            ("{{CRATE_NAME}}".to_owned(), self.crate_name.clone()),
            ("{{IMPORT_ENTRY}}".to_owned(), self.import_entry.clone()),
            ("{{CODE_OWNERS}}".to_owned(), self.code_owners.clone()),
        ]
    }
}

/// Name of the default-branch ruleset the profile upserts.
pub const RULESET_NAME: &str = "default branch protection (OpenSSF)";

/// The canonical GitHub ruleset payload mirroring the full OpenSSF
/// Branch-Protection tier ladder: block force push and deletion (tier 1),
/// require two approving reviews + PR + last-push approval + up-to-date
/// branches (tier 2), require status checks (tier 3), code-owner review
/// (tier 4), dismiss stale reviews with no admin bypass (tier 5).
pub fn default_branch_ruleset_payload() -> serde_json::Value {
    serde_json::json!({
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": []
            }
        },
        "bypass_actors": [],
        "rules": [
            { "type": "deletion" },
            { "type": "non_fast_forward" },
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 2,
                    "dismiss_stale_reviews_on_push": true,
                    "require_code_owner_review": true,
                    "require_last_push_approval": true,
                    "required_review_thread_resolution": true,
                    "allowed_merge_methods": ["squash", "rebase", "merge"]
                }
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": true,
                    "required_status_checks": [
                        { "context": "Rust checks", "integration_id": 15368 }
                    ]
                }
            }
        ]
    })
}

/// Render the full desired file set for a Rust service repo.
///
/// Assets (paths are repo-relative):
///
/// | path | closes |
/// |---|---|
/// | `.github/workflows/ci.yml` | CI-Tests, status check context |
/// | `.github/workflows/codeql.yml` | SAST (CodeQL, security-extended) |
/// | `.github/workflows/supply-chain.yml` | Dependency-Update-Tool, SBOM |
/// | `.github/workflows/fuzz.yml` | Fuzzing (cargo-fuzz, PR + schedule) |
/// | `.github/workflows/release.yml` | Signed-Releases, Packaging |
/// | `.github/dependabot.yml` | Dependency-Update-Tool |
/// | `.github/CODEOWNERS` | Branch-Protection (code-owner review) |
/// | `fuzz/*` | Fuzzing (libfuzzer targets the CI job drives) |
pub fn rust_service_files(identity: &RepoIdentity) -> Result<Vec<FileWrite>, OssfError> {
    if identity.code_owners.trim().is_empty() {
        return Err(OssfError::EmptyCodeOwners);
    }
    // At least two owners so an authoring owner is never locked out of
    // merging. Bot accounts must not be listed here at all — the caller
    // passes a human list; this guard catches the single-owner mistake.
    let owner_count = identity
        .code_owners
        .split_whitespace()
        .filter(|o| o.starts_with('@'))
        .count();
    if owner_count < 2 {
        return Err(OssfError::TooFewCodeOwners(owner_count as u32));
    }
    let subs = identity.substitutions();
    let mut files = Vec::new();
    for (template_path, repo_path) in TEMPLATE_FILES.iter().copied() {
        let raw = template_source(template_path);
        let mut content = raw.to_owned();
        for (needle, replacement) in &subs {
            content = content.replace(needle.as_str(), replacement);
        }
        for (needle, _replacement) in &subs {
            if content.contains(needle.as_str()) {
                return Err(OssfError::UnresolvedPlaceholder {
                    placeholder: needle.clone(),
                    path: repo_path.to_owned(),
                });
            }
        }
        files.push(FileWrite {
            path: repo_path.to_owned(),
            content,
        });
    }
    Ok(files)
}
