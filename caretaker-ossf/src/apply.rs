//! Apply a compliance plan over a forge adapter.

use serde::{Deserialize, Serialize};

use caretaker_forge::{BranchRuleset, ForgeAdapter, NativeRepositoryRef};
use tracing::instrument;

use crate::plan::CompliancePlan;
use crate::{assets::RepoIdentity, error::OssfError};

/// Branch that carries the compliance change.
pub fn compliance_branch_name(plan: &CompliancePlan) -> String {
    // Short digest of the plan so repeated applies with unchanged desired
    // state produce the same branch name and a no-op change.
    let raw = serde_json::to_string(plan).unwrap_or_default();
    let digest = simple_hash(&raw);
    format!("caretaker/ossf-scorecard-{digest}")
}

fn simple_hash(input: &str) -> String {
    // FNV-1a 64: deterministic, no extra dependency.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Summary of an applied plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub struct AppliedSummary {
    /// Files written, `path` per entry.
    pub files_written: Vec<String>,
    /// Files already identical to the desired content (skipped).
    pub files_unchanged: Vec<String>,
    pub branch: Option<String>,
    pub change_url: Option<String>,
    pub ruleset_upserted: bool,
}

/// Apply the plan: branch + file commits + PR. `skip_ruleset` leaves the
/// default-branch ruleset for the operator to flip once the compliance
/// change merges (recommended for first application on an unprotected
/// repo with open PRs).
#[instrument(skip(adapter))]
pub async fn apply(
    adapter: &dyn ForgeAdapter,
    repo: &NativeRepositoryRef,
    identity: &RepoIdentity,
    plan: &CompliancePlan,
    profile: &str,
    skip_ruleset: bool,
) -> Result<AppliedSummary, OssfError> {
    let mut summary = AppliedSummary::default();

    if !skip_ruleset {
        let ruleset = BranchRuleset {
            name: plan.ruleset_name.clone(),
            payload: plan.ruleset.clone(),
        };
        adapter.upsert_branch_ruleset(repo, &ruleset).await?;
        summary.ruleset_upserted = true;
    }

    let head = adapter.branch_head_sha(repo).await?;
    let branch_name = caretaker_domain::identifier::BranchName::new(compliance_branch_name(plan));
    adapter.create_branch(repo.clone(), &branch_name, head).await?;

    for file in &plan.files {
        match adapter.get_file(repo, &file.path).await {
            Ok(Some(existing)) if existing == file.content => {
                summary.files_unchanged.push(file.path.clone());
                continue;
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(caretaker_forge::ForgeError::Unsupported { .. }) => {}
            Err(other) => return Err(OssfError::Forge(other)),
        }
        let message = format!(
            "chore(compliance): ensure {} (OpenSSF Scorecard profile)",
            file.path
        );
        adapter
            .put_file(repo, &branch_name, &file.path, &message, &file.content)
            .await?;
        summary.files_written.push(file.path.clone());
    }

    let change = caretaker_forge::CreateNativeChange {
        repository: repo.clone(),
        source_branch: branch_name.clone(),
        target_branch: repo.default_branch.clone(),
        title: "chore(compliance): OpenSSF Scorecard profile (workflows, fuzz, ruleset)".to_owned(),
        body: compliance_change_body(plan, skip_ruleset),
        labels: vec!["caretaker".to_owned(), "compliance".to_owned()],
        assignees: Vec::new(),
        requested_reviewers: Vec::new(),
        draft: false,
    };
    let created = adapter.create_change(change).await?;
    summary.branch = Some(branch_name.as_str().to_owned());
    summary.change_url = Some(created.web_url);

    // Fire-and-forget evidence event (§3.12). No sink installed (CLI
    // runs, tests) → the event is dropped by design.
    let event = caretaker_evidence::EvidenceEvent::OssfCompliance(crate::evidence::from_apply(
        repo.provider.as_str(),
        &repo.instance,
        profile,
        &summary,
        plan,
    ));
    caretaker_evidence::emit(&event);

    Ok(summary)
}

fn compliance_change_body(plan: &CompliancePlan, skip_ruleset: bool) -> String {
    let mut body = String::from("## OpenSSF Scorecard compliance\n\n");
    body.push_str("Ensures the fleet-standard workflow set, fuzz targets, and ");
    body.push_str("CODEOWNERS for the scorecard profile:\n\n");
    for file in &plan.files {
        body.push_str(&format!("- `{}`\n", file.path));
    }
    body.push_str("\n<!-- caretaker:ossf -->\n");
    if skip_ruleset {
        body.push_str(
            "\nThe default-branch ruleset is intentionally not applied by this change; \
             run `caretakerctl ossf ruleset` after merge.\n",
        );
    } else {
        body.push_str(
            "\nThe default-branch ruleset was applied immediately; open changes \
             now require two approving reviews (one from a code owner), the \
             `Rust checks` status check, and last-push approval.\n",
        );
    }
    body
}
