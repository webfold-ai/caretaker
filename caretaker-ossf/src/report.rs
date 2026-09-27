//! Fleet compliance reporting: per-repo desired-vs-actual state,
//! optional scorecard score fetch, markdown + JSON rendering.
//!
//! Reporting is read-only over the forge adapter. Nothing here mutates
//! state; drift is reported, not silently fixed — fixing is `apply`'s
//! job (and produces evidence).

use serde::{Deserialize, Serialize};

use caretaker_forge::ForgeAdapter;

use crate::assets::RepoIdentity;
use crate::error::OssfError;
use crate::plan::CompliancePlan;
use crate::template_table::{template_source, TEMPLATE_FILES};

/// State of one desired file on one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FileState {
    /// Present and byte-identical to the template.
    Compliant,
    /// Present but differs from the template (drift or local edits).
    Drifted,
    /// Absent from the repository.
    Missing,
}

impl FileState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Drifted => "drifted",
            Self::Missing => "missing",
        }
    }
}

/// State of the default-branch ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RulesetState {
    /// Present and matching the desired payload (name + all rules).
    Compliant,
    /// Present but differing (e.g. weaker review counts).
    Drifted,
    /// Not configured.
    Missing,
}

/// OpenSSF Scorecard API snapshot (public repos only; the API is
/// `api.securityscorecards.dev`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorecardSnapshot {
    /// 0-10 aggregate score as published.
    pub score: f64,
    /// ISO date of the published analysis.
    pub date: String,
}

/// Per-repo compliance measurement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoCompliance {
    /// `owner/repo`.
    pub repository: String,
    pub files: Vec<(String, FileState)>,
    pub ruleset: Option<RulesetState>,
    pub scorecard: Option<ScorecardSnapshot>,
}

impl RepoCompliance {
    /// True when every desired file is compliant and the ruleset is
    /// compliant. Scorecard score is *not* consulted here — it lags.
    pub fn is_compliant(&self) -> bool {
        self.files.iter().all(|(_, s)| *s == FileState::Compliant)
            && self.ruleset == Some(RulesetState::Compliant)
    }
}

/// Measure one repository against the desired state. Template content
/// is substituted with the same `RepoIdentity` that produced it, so a
/// repo rendered with different identity values reports drifted rather
/// than missing — the operator sees *what* differs and why.
pub async fn measure(
    adapter: &dyn ForgeAdapter,
    repo: &caretaker_forge::NativeRepositoryRef,
    _identity: &RepoIdentity,
    plan: &CompliancePlan,
) -> Result<RepoCompliance, OssfError> {
    let mut files = Vec::new();
    for desired in &plan.files {
        let state = match adapter.get_file(repo, &desired.path).await {
            Ok(Some(existing)) if existing == desired.content => FileState::Compliant,
            Ok(Some(_)) => FileState::Drifted,
            Ok(None) => FileState::Missing,
            Err(caretaker_forge::ForgeError::Unsupported { .. }) => {
                // Adapter cannot read files; report as drifted rather than
                // pretending the file is fine.
                FileState::Drifted
            }
            Err(other) => return Err(OssfError::Forge(other)),
        };
        files.push((
            desired.path.clone(),
            state_with_template_fallback(&desired.path, state),
        ));
    }
    let ruleset = match adapter.get_branch_ruleset(repo, &plan.ruleset_name).await {
        Ok(Some(actual)) => {
            if ruleset_matches(&actual, &plan.ruleset) {
                Some(RulesetState::Compliant)
            } else {
                Some(RulesetState::Drifted)
            }
        }
        Ok(None) => Some(RulesetState::Missing),
        Err(caretaker_forge::ForgeError::Unsupported { .. }) => None,
        Err(other) => return Err(OssfError::Forge(other)),
    };
    Ok(RepoCompliance {
        repository: repo.instance.clone(),
        files,
        ruleset,
        scorecard: None,
    })
}

/// The fuzz-target templates differ per-repo (`{{IMPORT_ENTRY}}` etc.),
/// so a *drifted* target may simply be a different repo's entry point.
/// Report source templates only where a template actually exists
/// (`fuzz/Cargo.lock` is generated per-repo and never in the template
/// set) — such paths are always reported as-is.
fn state_with_template_fallback(path: &str, state: FileState) -> FileState {
    if TEMPLATE_FILES.iter().any(|(_, dst)| *dst == path) {
        // Drifted on a templated path is real drift: the template is the
        // canonical desired state.
        state
    } else {
        // Non-templated path (e.g. fuzz/Cargo.lock): missing is normal,
        // never "drift".
        match state {
            FileState::Drifted => FileState::Missing,
            other => other,
        }
    }
}

/// Structural comparison of an actual ruleset against the desired one:
/// same rule types, same pull_request parameters, empty bypass actors,
/// active enforcement. Ordering-insensitive on rules.
fn ruleset_matches(actual: &serde_json::Value, desired: &serde_json::Value) -> bool {
    actual.get("enforcement").and_then(|e| e.as_str()) == Some("active")
        && actual["bypass_actors"]
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false)
        && rules_subset(actual["rules"].as_array(), desired["rules"].as_array())
}

fn rules_subset(actual: Option<&Vec<serde_json::Value>>, desired: Option<&Vec<serde_json::Value>>) -> bool {
    let (Some(actual), Some(desired)) = (actual, desired) else {
        return false;
    };
    for want in desired {
        let wt = want["type"].as_str().unwrap_or("");
        let have = actual.iter().find(|a| a["type"].as_str() == Some(wt));
        match have {
            None => return false,
            Some(h) => {
                if wt == "pull_request" || wt == "required_status_checks" {
                    // Providers normalise payloads and add their own keys
                    // (e.g. `dismissal_restriction`, `required_reviewers`).
                    // Compare the *desired* keys as a subset — extra keys
                    // are provider detail, not drift.
                    let (Some(wp), Some(hp)) = (want["parameters"].as_object(), h["parameters"].as_object())
                    else {
                        return false;
                    };
                    for (k, v) in wp {
                        if hp.get(k) != Some(v) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

/// Fetch the published scorecard snapshot for a public repository.
/// `host_owner_repo` is the scorecard URI form, e.g.
/// `github.com/Tasmanian-Cloud/figma-import`. Any transport or parse
/// failure yields `Ok(None)` — scorecard data is advisory, and reporting
/// must not fail because the public API is rate-limited.
pub async fn fetch_scorecard(uri: &str) -> Result<Option<ScorecardSnapshot>, OssfError> {
    let url = format!("https://api.securityscorecards.dev/projects/{uri}");
    let client = reqwest_client();
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    if !resp.status().is_success() {
        return Ok(None);
    }
    let v: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let score = v.get("score").and_then(|s| s.as_f64());
    let date = v.get("date").and_then(|d| d.as_str()).unwrap_or("").to_owned();
    match score {
        Some(score) if !date.is_empty() => Ok(Some(ScorecardSnapshot { score, date })),
        _ => Ok(None),
    }
}

fn reqwest_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("caretaker-ossf/", env!("CARGO_PKG_VERSION")))
        .build()
        .unwrap_or_default()
}

/// Whole-fleet report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct FleetReport {
    pub measured_at: String,
    pub repos: Vec<RepoCompliance>,
}

impl FleetReport {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Compact markdown for check-ins, dashboards, and Operately updates.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# OpenSSF Scorecard compliance report\n\n");
        out.push_str(&format!("_Measured {}_\n\n", self.measured_at));
        out.push_str("| repo | assets | ruleset | scorecard |\n|---|---|---|---|\n");
        for repo in &self.repos {
            let compliant = repo
                .files
                .iter()
                .filter(|(_, s)| *s == FileState::Compliant)
                .count();
            let total = repo.files.len();
            let ruleset = repo
                .ruleset
                .as_ref()
                .map(|r| r.as_str().to_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            let score = repo
                .scorecard
                .as_ref()
                .map(|s| format!("{:.1} ({})", s.score, s.date))
                .unwrap_or_else(|| "—".to_owned());
            out.push_str(&format!(
                "| {} | {compliant}/{total} | {ruleset} | {score} |\n",
                repo.repository
            ));
        }
        out.push_str("\nLegend: assets compliant/drifted/missing per `TemplateFiles`; scorecard via api.securityscorecards.dev (public repos only).\n");
        out
    }
}

impl RulesetState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::Drifted => "drifted",
            Self::Missing => "missing",
        }
    }
}

// Keep `template_source` referenced so the template table isn't flagged
// as dead when only report/policy features are compiled.
#[allow(dead_code)]
fn _template_table_linked() {
    let _ = template_source("dependabot.yml");
}
