//! `caretakerctl qa ...` - QA checks from the terminal.
//!
//! * `qa diffs|show|findings <change-id>` read the daemon's QA API.
//! * `qa accept|reject <baseline-id>` are the **human** baseline decisions.
//!   They need a human bearer token in an environment variable (default
//!   `CARETAKERCTL_HUMAN_TOKEN`); the token is never accepted as an
//!   argument, read from a file, or printed. Service principals and agents
//!   have no such token, and the daemon denies any non-human actor anyway.
//! * `qa check` runs the configured checks locally, standalone (no daemon,
//!   no database): ingest a CI report or run an allowlisted producer, then
//!   print what the gate decides. It exits non-zero unless every check
//!   passes, like `caretakerctl verify`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use url::Url;

use caretaker_domain::qa_api::{
    ApiErrorBody, BaselineView, ChangeQaView, DecisionRequest, FindingsView, PendingDiffsView, VisualDiffView,
};
use caretaker_domain::{
    BaselineId, BranchName, ChangeId, Digest, EvaluationSubject, GitSha, PatchId, QaVerdict, RepositoryId,
};
use caretaker_verification::qa::{
    effective_policy_digest, merge_base, BaselineDecisions, ProducerAllowlist, QaCheckContext, QaChecksFile,
    QaGatePolicy, SuppressionSet,
};
use caretaker_verification::Verifier;

pub const DEFAULT_TOKEN_ENV: &str = "CARETAKERCTL_HUMAN_TOKEN";
pub const ALLOWLIST_ENV: &str = "CARETAKER_QA_ALLOWLIST_JSON";

#[derive(Debug, Subcommand)]
pub enum QaCmd {
    /// Latest QA runs of a change and its pending visual diffs.
    Show { change: String },
    /// Pending visual diffs of a change (hashes and links, not image bytes).
    Diffs { change: String },
    /// Accessibility and web-security findings of a change's latest runs.
    Findings { change: String },
    /// Accept a baseline candidate. Human only: needs a human token.
    Accept {
        baseline: String,
        #[arg(long)]
        reason: Option<String>,
        /// Environment variable holding the human bearer token.
        #[arg(long, default_value = DEFAULT_TOKEN_ENV)]
        token_env: String,
    },
    /// Reject a baseline candidate. Human only; a reason is required.
    Reject {
        baseline: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = DEFAULT_TOKEN_ENV)]
        token_env: String,
    },
    /// Run the configured QA checks locally (standalone, no daemon).
    Check {
        /// qa-checks.toml (see docs/qa-checks.md).
        #[arg(long)]
        config: PathBuf,
        /// Gate policy TOML (`[visual]`, `[a11y]`, `[security]`). Defaults apply when omitted.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Suppression file TOML; every entry needs a reason and an expiry.
        #[arg(long)]
        suppressions: Option<PathBuf>,
        /// Checkout the producers run in and reports are read from.
        #[arg(long, default_value = ".")]
        workdir: PathBuf,
        /// `owner/repo` (used to derive the repository id).
        #[arg(long)]
        repository: String,
        /// Branch of the change.
        #[arg(long)]
        branch: String,
        /// Default-branch ref for the merge-base (`origin/main`). When set,
        /// the merge-base is recorded as the run's base revision.
        #[arg(long)]
        default_ref: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

fn api_url(base: &Url, path: &str) -> Result<Url> {
    base.join(path)
        .with_context(|| format!("building URL for {path}"))
}

async fn parse_response<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    if status.is_success() {
        return resp.json::<T>().await.context("decoding the response");
    }
    let body = resp.text().await.unwrap_or_default();
    match serde_json::from_str::<ApiErrorBody>(&body) {
        Ok(e) => bail!("{} ({}): {}", status, e.error, e.detail),
        Err(_) => bail!("{status}: unexpected response"),
    }
}

pub async fn fetch_change(client: &reqwest::Client, base: &Url, change: &ChangeId) -> Result<ChangeQaView> {
    parse_response(
        client
            .get(api_url(base, &format!("/api/v1/qa/changes/{change}"))?)
            .send()
            .await?,
    )
    .await
}

pub async fn fetch_diffs(
    client: &reqwest::Client,
    base: &Url,
    change: &ChangeId,
) -> Result<PendingDiffsView> {
    parse_response(
        client
            .get(api_url(base, &format!("/api/v1/qa/changes/{change}/diffs"))?)
            .send()
            .await?,
    )
    .await
}

pub async fn fetch_findings(client: &reqwest::Client, base: &Url, change: &ChangeId) -> Result<FindingsView> {
    parse_response(
        client
            .get(api_url(base, &format!("/api/v1/qa/changes/{change}/findings"))?)
            .send()
            .await?,
    )
    .await
}

/// `verb` is `accept` or `reject`.
pub async fn post_decision(
    client: &reqwest::Client,
    base: &Url,
    baseline: &BaselineId,
    verb: &str,
    reason: Option<String>,
    token: &str,
) -> Result<BaselineView> {
    let resp = client
        .post(api_url(base, &format!("/api/v1/qa/baselines/{baseline}/{verb}"))?)
        .bearer_auth(token)
        .json(&DecisionRequest { reason })
        .send()
        .await?;
    parse_response(resp).await
}

fn token_from_env(var: &str) -> Result<String> {
    match std::env::var(var) {
        Ok(t) if !t.trim().is_empty() => Ok(t.trim().to_owned()),
        _ => bail!("set {var} to your human bearer token (it is never read from arguments or files)"),
    }
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------

fn short(h: &str) -> &str {
    h.get(..12).unwrap_or(h)
}

pub fn render_diffs(v: &PendingDiffsView) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} pending visual diff(s) for {}", v.count, v.change_id);
    for d in &v.diffs {
        render_diff(&mut out, d);
    }
    out
}

fn render_diff(out: &mut String, d: &VisualDiffView) {
    let _ = writeln!(out, "\n{}  [{}]", d.target_label, d.baseline_id);
    let state = match (&d.proposed_by, d.status) {
        (Some(p), _) => format!("proposed by {p} (needs a human decision)"),
        (None, s) => format!("{s:?}").to_lowercase(),
    };
    let _ = writeln!(out, "  status:    {state}");
    if let Some(r) = d.result {
        let _ = writeln!(out, "  producer:  {}", r.as_str());
    }
    let _ = writeln!(
        out,
        "  baseline:  {}",
        d.baseline_blake3
            .as_ref()
            .map_or("(none: new target)", |h| short(h.as_str()))
    );
    let _ = writeln!(
        out,
        "  candidate: {}  {}x{}",
        short(d.candidate_blake3.as_str()),
        d.candidate_size.width,
        d.candidate_size.height
    );
    if let Some(c) = &d.changed {
        let _ = writeln!(
            out,
            "  changed:   {} region(s), {} px ({:.2}%)",
            c.region_count, c.changed_pixels, c.changed_percentage
        );
    }
    for (name, img) in [
        ("baseline image", &d.baseline_image),
        ("candidate image", &d.candidate_image),
        ("diff image", &d.diff_image),
    ] {
        if let Some(link) = &img.link {
            let hash = img
                .blake3
                .as_ref()
                .map_or(String::new(), |h| format!("  (blake3 {})", short(h.as_str())));
            let _ = writeln!(out, "  {name}: {link}{hash}");
        }
    }
    if let Some(reason) = &d.proposal_reason {
        let _ = writeln!(out, "  proposal:  {reason}");
    }
}

pub fn render_change(v: &ChangeQaView) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "QA for {}", v.change_id);
    for r in &v.runs {
        let _ = writeln!(
            out,
            "  {:<20} {:<16} {}",
            r.kind.as_str(),
            r.verdict.as_str(),
            r.description
        );
    }
    if v.runs.is_empty() {
        let _ = writeln!(out, "  (no QA runs recorded)");
    }
    let _ = writeln!(out, "  {} pending visual diff(s)", v.pending_diffs.len());
    out
}

pub fn render_findings(v: &FindingsView) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Findings for {}", v.change_id);
    let _ = writeln!(out, "  accessibility: {}", v.a11y.len());
    for f in &v.a11y {
        let supp = f
            .suppression
            .as_ref()
            .map_or(String::new(), |s| format!("  [suppressed until {}]", s.expires));
        let _ = writeln!(
            out,
            "    {:<8} SC {:<7} {:<3} {}  {}{}",
            f.severity.as_str(),
            f.sc,
            f.level.as_str(),
            f.selector.as_deref().unwrap_or("-"),
            f.message,
            supp
        );
    }
    let _ = writeln!(out, "  web security: {}", v.security.len());
    for f in &v.security {
        let supp = f
            .suppression
            .as_ref()
            .map_or(String::new(), |s| format!("  [suppressed until {}]", s.expires));
        let _ = writeln!(
            out,
            "    {:<8} {:<16} {}{}",
            f.severity.map_or("unrated", |s| s.as_str()),
            f.rule,
            f.location,
            supp
        );
    }
    out
}

pub fn render_decision(b: &BaselineView) -> String {
    format!(
        "{}: {} is now {} by {}\n",
        b.id,
        b.target_label,
        format!("{:?}", b.status).to_lowercase(),
        b.decided_by
            .as_ref()
            .map_or_else(|| "-".to_owned(), ToString::to_string)
    )
}

// ---------------------------------------------------------------------------
// dispatch
// ---------------------------------------------------------------------------

pub async fn run(client: &reqwest::Client, base: &Url, cmd: QaCmd) -> Result<()> {
    match cmd {
        QaCmd::Show { change } => {
            let id = parse_change(&change)?;
            print!("{}", render_change(&fetch_change(client, base, &id).await?));
        }
        QaCmd::Diffs { change } => {
            let id = parse_change(&change)?;
            print!("{}", render_diffs(&fetch_diffs(client, base, &id).await?));
        }
        QaCmd::Findings { change } => {
            let id = parse_change(&change)?;
            print!("{}", render_findings(&fetch_findings(client, base, &id).await?));
        }
        QaCmd::Accept {
            baseline,
            reason,
            token_env,
        } => {
            let id = parse_baseline(&baseline)?;
            let token = token_from_env(&token_env)?;
            print!(
                "{}",
                render_decision(&post_decision(client, base, &id, "accept", reason, &token).await?)
            );
        }
        QaCmd::Reject {
            baseline,
            reason,
            token_env,
        } => {
            let id = parse_baseline(&baseline)?;
            let token = token_from_env(&token_env)?;
            print!(
                "{}",
                render_decision(&post_decision(client, base, &id, "reject", Some(reason), &token).await?)
            );
        }
        QaCmd::Check {
            config,
            policy,
            suppressions,
            workdir,
            repository,
            branch,
            default_ref,
        } => {
            let ok = check(
                &config,
                policy.as_deref(),
                suppressions.as_deref(),
                &workdir,
                &repository,
                &branch,
                default_ref.as_deref(),
            )
            .await?;
            if !ok {
                bail!("one or more QA checks did not pass");
            }
        }
    }
    Ok(())
}

fn parse_change(raw: &str) -> Result<ChangeId> {
    raw.parse::<ChangeId>()
        .with_context(|| format!("`{raw}` is not a change id (chg_...)"))
}

fn parse_baseline(raw: &str) -> Result<BaselineId> {
    raw.parse::<BaselineId>()
        .with_context(|| format!("`{raw}` is not a baseline id (bsl_...)"))
}

fn git_head(workdir: &Path) -> Result<GitSha> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workdir)
        .output()
        .context("running `git rev-parse HEAD`")?;
    if !out.status.success() {
        bail!("`git rev-parse HEAD` failed in {}", workdir.display());
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<GitSha>()
        .context("HEAD is not a commit id")
}

async fn check(
    config: &Path,
    policy: Option<&Path>,
    suppressions: Option<&Path>,
    workdir: &Path,
    repository: &str,
    branch: &str,
    default_ref: Option<&str>,
) -> Result<bool> {
    let checks = QaChecksFile::from_toml(
        &std::fs::read_to_string(config).with_context(|| format!("reading {}", config.display()))?,
    )?;
    let policy = match policy {
        Some(p) => QaGatePolicy::from_toml(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )?,
        None => QaGatePolicy::default(),
    };
    let suppressions = match suppressions {
        Some(p) => SuppressionSet::from_toml(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )?,
        None => SuppressionSet::default(),
    };
    // The operator allowlist comes from the environment (a JSON object), never from the repository.
    let allowlist = match std::env::var(ALLOWLIST_ENV) {
        Ok(json) if !json.trim().is_empty() => ProducerAllowlist::from_json(&json)?,
        _ => ProducerAllowlist::new(),
    };
    let env: BTreeMap<String, String> = std::env::vars().collect();

    let head = git_head(workdir)?;
    let base = match default_ref {
        Some(r) => merge_base::resolve_merge_base(workdir, &head, r)?,
        None => head.clone(),
    };
    let branch = BranchName::new(branch);
    let subject = EvaluationSubject {
        repository_id: RepositoryId::from_stable_key(repository),
        head_sha: head,
        base_sha: base,
        patch_id: PatchId::generate(),
        policy_digest: effective_policy_digest(&policy, &suppressions),
        profile_digest: Digest::sha256_hex("qa-checks"),
        environment: None,
    };
    let decisions = BaselineDecisions::new();
    let ctx = QaCheckContext {
        subject: &subject,
        change_id: None,
        branch: &branch,
        workdir,
        allowlist: &allowlist,
        env: &env,
        policy: &policy,
        suppressions: &suppressions,
        decisions: &decisions,
        today: chrono::Utc::now().date_naive(),
        now: chrono::Utc::now(),
    };
    let outcomes = Verifier::default().run_qa(&checks.checks, &ctx).await;
    let mut all_pass = true;
    for o in &outcomes {
        all_pass &= o.run.verdict == QaVerdict::Passed;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "run": o.run,
                "reasons": o.evaluation.reasons,
                "warnings": o.evaluation.warnings,
                "candidates": o.candidates.iter().map(|c| c.id.to_string()).collect::<Vec<_>>(),
            }))?
        );
    }
    if outcomes.is_empty() {
        bail!("{} defines no checks", config.display());
    }
    Ok(all_pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use caretaker_dashboard::qa::{router, QaApi, StaticTokenAuthenticator};
    use caretaker_domain::{
        BaselineRecord, BaselineStatus, Blake3Hash, HumanId, QaKind, QaRepository, QaRun, QaSummary,
        QaVisualRecord, SchemaVersion, SnapshotId, TargetKey, TargetName, TenantId, ViewportSpec,
        VisualCheckResult, VisualStatus,
    };
    use caretaker_policy::baseline::BaselineService;

    const TOKEN: &str = "alice-human-token";

    fn hash(c: char) -> Blake3Hash {
        Blake3Hash::parse(&c.to_string().repeat(64)).unwrap()
    }

    struct Server {
        base: Url,
        baseline: BaselineRecord,
        change: ChangeId,
        repo: QaRepository,
    }

    async fn serve() -> Server {
        let repo = QaRepository::in_memory();
        let repo_id = RepositoryId::from_stable_key("github/acme/web");
        let change = ChangeId::from_stable_key("c7");
        let head = GitSha::new("abcdef0");
        let rd = Digest::sha256_hex("r");
        let pd = Digest::sha256_hex("p");
        let now = chrono::Utc::now();
        let run = QaRun {
            id: QaRun::stable_id(&repo_id, &head, QaKind::VisualRegression, &rd, &pd),
            repository_id: repo_id.clone(),
            change_id: Some(change.clone()),
            kind: QaKind::VisualRegression,
            branch: BranchName::new("feat/x"),
            head_sha: head,
            base_sha: None,
            producer: "ptyktos-qa".into(),
            producer_version: "1".into(),
            schema_version: SchemaVersion::CURRENT,
            report_digest: rd,
            report_url: Some("https://ci.example/r/report.html".into()),
            policy_digest: pd,
            verdict: QaVerdict::Failed,
            summary: QaSummary {
                targets: 1,
                awaiting_review: 1,
                ..QaSummary::default()
            },
            started_at: now,
            completed_at: now,
        };
        repo.record_run(&run).unwrap();
        let target = TargetKey {
            name: TargetName::parse("home").unwrap(),
            viewport: ViewportSpec {
                name: "d".into(),
                width: 1280,
                height: 720,
            },
            theme: "light".into(),
            locale: "en-US".into(),
        };
        let content = hash('b');
        let snap: SnapshotId = QaVisualRecord::snapshot_id_for(&run.id, &target);
        repo.record_visual(&[QaVisualRecord {
            run_id: run.id.clone(),
            snapshot_id: snap.clone(),
            result: VisualCheckResult {
                target: target.clone(),
                status: VisualStatus::Changed,
                baseline_blake3: Some(hash('a')),
                current_blake3: Some(content.clone()),
                baseline_branch: None,
                current_size: None,
                changed: None,
                baseline_image: None,
                current_image: None,
                diff_image: None,
                error: None,
            },
        }])
        .unwrap();
        let baseline = BaselineRecord {
            id: BaselineRecord::stable_id(&repo_id, &run.branch, &target, &content),
            repository_id: repo_id,
            branch: run.branch.clone(),
            target,
            content,
            width: 1280,
            height: 720,
            snapshot_id: snap,
            status: BaselineStatus::Pending,
            proposed_by: None,
            proposed_at: None,
            decided_by: None,
            decided_at: None,
            reason: None,
            replaces: Some(hash('a')),
            source_run: Some(run.id.clone()),
            change_id: Some(change.clone()),
            promoted_from: None,
            promoted_sha: None,
            created_at: now,
        };
        repo.record_candidates(std::slice::from_ref(&baseline)).unwrap();

        let mut auth = StaticTokenAuthenticator::new();
        auth.add_token(TOKEN, HumanId::new("alice").unwrap());
        let app = router(QaApi::new(
            BaselineService::new(repo.clone(), TenantId::generate()),
            Arc::new(auth),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Server {
            base: Url::parse(&format!("http://{addr}/")).unwrap(),
            baseline,
            change,
            repo,
        }
    }

    #[tokio::test]
    async fn diffs_then_human_accept_then_nothing_pending() {
        let s = serve().await;
        let client = reqwest::Client::new();
        let diffs = fetch_diffs(&client, &s.base, &s.change).await.unwrap();
        assert_eq!(diffs.count, 1);
        let text = render_diffs(&diffs);
        assert!(text.contains("home @1280x720 light en-US"), "{text}");
        assert!(text.contains(&"b".repeat(12)));
        assert!(text.contains("1280x720"));

        // No token / wrong token: refused by the server with a typed error.
        let err = post_decision(&client, &s.base, &s.baseline.id, "accept", None, "wrong")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unauthenticated"), "{err}");
        assert_eq!(
            s.repo.get_baseline(&s.baseline.id).unwrap().unwrap().status,
            BaselineStatus::Pending
        );

        let done = post_decision(
            &client,
            &s.base,
            &s.baseline.id,
            "accept",
            Some("intended".into()),
            TOKEN,
        )
        .await
        .unwrap();
        assert_eq!(done.status, BaselineStatus::Accepted);
        assert!(render_decision(&done).contains("accepted by human_alice"));
        assert_eq!(fetch_diffs(&client, &s.base, &s.change).await.unwrap().count, 0);

        // Second decision: conflict surfaced as an error message.
        let err = post_decision(
            &client,
            &s.base,
            &s.baseline.id,
            "reject",
            Some("no".into()),
            TOKEN,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("conflict"), "{err}");
    }

    #[tokio::test]
    async fn change_and_findings_views_render() {
        let s = serve().await;
        let client = reqwest::Client::new();
        let v = fetch_change(&client, &s.base, &s.change).await.unwrap();
        let text = render_change(&v);
        assert!(text.contains("visual_regression"));
        assert!(text.contains("failed"));
        let f = fetch_findings(&client, &s.base, &s.change).await.unwrap();
        assert!(render_findings(&f).contains("accessibility: 0"));
    }

    fn git(dir: &Path, args: &[&str]) {
        let st = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.test",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(st.success(), "{args:?}");
    }

    #[tokio::test]
    async fn local_check_ingests_a_ci_report_and_fails_closed_on_unreviewed_changes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        git(d, &["init", "-q", "-b", "main"]);
        std::fs::write(d.join("README"), "x").unwrap();
        git(d, &["add", "."]);
        git(d, &["commit", "-q", "-m", "init"]);
        let h = "a".repeat(64);
        let report = serde_json::json!({
            "version": 1, "summary": {},
            "items": [{"id": "x", "name": "home", "viewport": {"name": "d", "width": 300, "height": 200},
                       "theme": "light", "locale": "en-US", "status": "failed",
                       "baseline_blake3": h, "current_blake3": "b".repeat(64), "files": {}}]
        });
        std::fs::write(d.join("report.json"), report.to_string()).unwrap();
        std::fs::write(
            d.join("qa-checks.toml"),
            "[[check]]\nkind = \"visual_regression\"\nmode = \"ingest\"\nreport = \"report.json\"\n",
        )
        .unwrap();
        let passed = check(
            &d.join("qa-checks.toml"),
            None,
            None,
            d,
            "acme/web",
            "feat/x",
            None,
        )
        .await
        .unwrap();
        assert!(!passed, "an unreviewed visual change must not pass");

        // A config with no checks is an error, not a silent pass.
        std::fs::write(d.join("empty.toml"), "version = 1\n").unwrap();
        assert!(
            check(&d.join("empty.toml"), None, None, d, "acme/web", "feat/x", None)
                .await
                .is_err()
        );
    }

    #[test]
    fn ids_are_parsed_before_any_request() {
        assert!(parse_change("chg_01ABC").is_ok());
        assert!(parse_change("pr-7").is_err());
        assert!(parse_baseline("bsl_abc").is_ok());
        assert!(parse_baseline("chg_abc").is_err());
    }

    #[test]
    fn the_token_comes_only_from_the_environment() {
        std::env::remove_var("CARETAKERCTL_TEST_TOKEN_ABSENT");
        let err = token_from_env("CARETAKERCTL_TEST_TOKEN_ABSENT")
            .unwrap_err()
            .to_string();
        assert!(err.contains("never read from arguments or files"));
    }
}
