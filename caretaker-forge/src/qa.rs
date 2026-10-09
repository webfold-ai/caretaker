//! Publishing QA results as required forge checks.
//!
//! Results go out through the existing `ForgeAdapter::publish_status` path
//! (commit statuses on GitHub, GitLab and Gitea/Forgejo), one status context
//! per check kind:
//!
//! | kind                  | context                          |
//! |-----------------------|----------------------------------|
//! | `visual_regression`   | `caretaker/qa/visual-regression` |
//! | `accessibility_audit` | `caretaker/qa/accessibility`     |
//! | `web_security_scan`   | `caretaker/qa/web-security`      |
//!
//! Branch protection requires those contexts. `QaVerdict` maps to the states
//! every adapter understands: `success`, `failure`, `pending`
//! (awaiting human review) and `error` (the check could not run: fails
//! closed).
//!
//! ## Principal
//!
//! Publishing is a `PublishStatus` action by the `forge-status-writer`
//! service principal and nobody else: every publish passes the
//! [`Authorizer`] first, and the adapter handed to [`QaStatusPublisher`] must
//! be the one authenticated with that principal's credential (the daemon
//! constructs it that way; this crate cannot check which token an adapter
//! holds). Nothing here can merge, comment, push or decide a baseline.
//!
//! ## Reconciliation
//!
//! Webhooks are never the only source of truth. [`QaStatusPublisher::reconcile`]
//! runs on the daemon's schedule over the active heads: for each
//! (repository, head, kind) it compares the latest stored run with what was
//! last published (`QaPublication`) and republishes anything missing,
//! stale (a newer run, a changed verdict, a human decision that flipped the
//! verdict), previously failed, or older than `max_age`. A required check
//! with no run at all is published as `pending`, so a commit can never merge
//! because a check silently never appeared.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use thiserror::Error;
use tracing::{instrument, warn};
use url::Url;

use caretaker_domain::authorize::{is_allowed, Action, Authorizer, Principal, Resource};
use caretaker_domain::{
    GitSha, QaKind, QaPublication, QaRepoError, QaRepository, QaRun, QaRunId, QaVerdict, RepositoryId,
};

use crate::{CommitOrChange, ForgeAdapter, ForgeError, NativeStatus};

/// The slice of a forge adapter the QA publisher needs.
#[async_trait]
pub trait StatusSink: Send + Sync {
    async fn publish(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError>;
}

#[async_trait]
impl<T: ForgeAdapter + ?Sized> StatusSink for T {
    async fn publish(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError> {
        self.publish_status(target, status).await
    }
}

#[derive(Debug, Error)]
pub enum QaPublishError {
    #[error("publishing denied by policy: {0}")]
    Denied(String),

    #[error("forge rejected the status: {0}")]
    Forge(#[from] ForgeError),

    #[error(transparent)]
    Store(#[from] QaRepoError),
}

/// Where a status goes.
#[derive(Debug, Clone)]
pub struct PublishTarget {
    pub resource: Resource,
    pub target: CommitOrChange,
    pub repository_id: RepositoryId,
    pub head_sha: GitSha,
}

/// One (target, kind) the reconciler should look at.
#[derive(Debug, Clone)]
pub struct ReconcileItem {
    pub target: PublishTarget,
    pub kind: QaKind,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub up_to_date: usize,
    pub published: usize,
    /// Published as `pending` because no run exists yet for a required check.
    pub published_missing: usize,
    pub denied: usize,
    pub failed: usize,
}

/// Build the `NativeStatus` for a verdict. `target_url` is dropped unless it
/// is a plain `http(s)` URL without embedded credentials.
pub fn build_status(
    kind: QaKind,
    verdict: QaVerdict,
    description: &str,
    target_url: Option<&str>,
) -> NativeStatus {
    NativeStatus {
        state: verdict.native_state().to_owned(),
        description: description.chars().take(140).collect(),
        context: kind.status_context().to_owned(),
        target_url: target_url.and_then(safe_url),
    }
}

fn safe_url(raw: &str) -> Option<String> {
    let u = Url::parse(raw).ok()?;
    let ok = matches!(u.scheme(), "http" | "https") && u.username().is_empty() && u.password().is_none();
    ok.then(|| u.to_string())
}

/// The status that should be on the forge for one (head, kind).
struct Desired {
    run_id: QaRunId,
    verdict: QaVerdict,
    description: String,
    link: Option<String>,
}

/// Publishes QA verdicts and keeps them reconciled.
pub struct QaStatusPublisher<'a, S: StatusSink + ?Sized> {
    sink: &'a S,
    authorizer: &'a dyn Authorizer,
    store: &'a QaRepository,
    /// Dashboard base URL used for the status link when a run has no report URL.
    details_base: Option<Url>,
}

impl<'a, S: StatusSink + ?Sized> QaStatusPublisher<'a, S> {
    pub fn new(sink: &'a S, authorizer: &'a dyn Authorizer, store: &'a QaRepository) -> Self {
        Self {
            sink,
            authorizer,
            store,
            details_base: None,
        }
    }

    pub fn with_details_base(mut self, base: Url) -> Self {
        self.details_base = Some(base);
        self
    }

    fn link_for(&self, run: &QaRun) -> Option<String> {
        if let Some(u) = run.report_url.as_deref().and_then(safe_url) {
            return Some(u);
        }
        let base = self.details_base.as_ref()?;
        let change = run.change_id.as_ref()?;
        base.join(&format!("api/v1/qa/changes/{change}"))
            .ok()
            .map(|u| u.to_string())
    }

    fn desired_for(&self, run: &QaRun) -> Desired {
        Desired {
            run_id: run.id.clone(),
            verdict: run.verdict,
            description: run.status_description(),
            link: self.link_for(run),
        }
    }

    fn authorize(&self, resource: &Resource) -> Result<(), QaPublishError> {
        if is_allowed(
            self.authorizer,
            Principal::ForgeStatusWriter,
            Action::PublishStatus,
            resource,
        ) {
            Ok(())
        } else {
            Err(QaPublishError::Denied(format!(
                "{} may not publish status for change {}",
                Principal::ForgeStatusWriter.as_str(),
                resource.change_id
            )))
        }
    }

    async fn push(
        &self,
        t: &PublishTarget,
        kind: QaKind,
        desired: Desired,
        now: DateTime<Utc>,
    ) -> Result<QaPublication, QaPublishError> {
        let Desired {
            run_id,
            verdict,
            description,
            link,
        } = desired;
        self.authorize(&t.resource)?;
        let previous = self.store.get_publication(&t.repository_id, &t.head_sha, kind)?;
        let status = build_status(kind, verdict, &description, link.as_deref());
        let result = self.sink.publish(t.target.clone(), status).await;
        let mut record = QaPublication {
            repository_id: t.repository_id.clone(),
            head_sha: t.head_sha.clone(),
            kind,
            run_id,
            verdict,
            description,
            target_url: link,
            published_at: now,
            failed_attempts: 0,
            last_error: None,
        };
        match result {
            Ok(()) => {
                self.store.record_publication(&record)?;
                Ok(record)
            }
            Err(err) => {
                record.failed_attempts = previous.map_or(0, |p| p.failed_attempts).saturating_add(1);
                record.last_error = Some(short_error(&err));
                self.store.record_publication(&record)?;
                Err(QaPublishError::Forge(err))
            }
        }
    }

    /// Publish the verdict of `run`.
    #[instrument(skip(self, t, run), fields(run = %run.id, kind = %run.kind, verdict = ?run.verdict), err)]
    pub async fn publish_run(
        &self,
        t: &PublishTarget,
        run: &QaRun,
        now: DateTime<Utc>,
    ) -> Result<QaPublication, QaPublishError> {
        self.push(t, run.kind, self.desired_for(run), now).await
    }

    /// Reconcile every item: see the module docs for the rules.
    #[instrument(skip(self, items), fields(items = items.len()))]
    pub async fn reconcile(
        &self,
        items: &[ReconcileItem],
        now: DateTime<Utc>,
        max_age: Duration,
    ) -> ReconcileReport {
        let mut report = ReconcileReport::default();
        for item in items {
            let t = &item.target;
            let run = match self.store.latest_run(&t.repository_id, &t.head_sha, item.kind) {
                Ok(r) => r,
                Err(e) => {
                    warn!(error = %e, "could not read the latest QA run; skipping");
                    report.failed += 1;
                    continue;
                }
            };
            let published = match self
                .store
                .get_publication(&t.repository_id, &t.head_sha, item.kind)
            {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "could not read the publication ledger; skipping");
                    report.failed += 1;
                    continue;
                }
            };
            let (desired, missing) = match &run {
                Some(r) => (self.desired_for(r), false),
                None => (
                    Desired {
                        run_id: QaRunId::from_stable_key(&format!(
                            "pending|{}|{}|{}",
                            t.repository_id, t.head_sha, item.kind
                        )),
                        verdict: QaVerdict::AwaitingReview,
                        description: describe_pending(),
                        link: None,
                    },
                    true,
                ),
            };
            let current = published.as_ref().is_some_and(|p| {
                p.run_id == desired.run_id
                    && p.verdict == desired.verdict
                    && p.description == desired.description
                    && p.failed_attempts == 0
                    && now - p.published_at <= max_age
            });
            if current {
                report.up_to_date += 1;
                continue;
            }
            match self.push(t, item.kind, desired, now).await {
                Ok(_) if missing => report.published_missing += 1,
                Ok(_) => report.published += 1,
                Err(QaPublishError::Denied(reason)) => {
                    warn!(%reason, "QA status publish denied");
                    report.denied += 1;
                }
                Err(e) => {
                    warn!(error = %e, kind = %item.kind, "QA status publish failed; will retry next tick");
                    report.failed += 1;
                }
            }
        }
        report
    }
}

fn describe_pending() -> String {
    "QA check pending: no result for this commit yet".to_owned()
}

fn short_error(err: &ForgeError) -> String {
    let s: String = err
        .to_string()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use caretaker_domain::authorize::{AuthorizeError, DenyAllAuthorizer, Verdict};
    use caretaker_domain::{BranchName, ChangeId, Digest, QaSummary, SchemaVersion, TenantId};
    use chrono::TimeZone;

    use crate::NativeChangeRef;

    #[derive(Default)]
    struct Recorder {
        sent: Mutex<Vec<(CommitOrChange, NativeStatus)>>,
        fail: Mutex<bool>,
    }

    #[async_trait]
    impl StatusSink for Recorder {
        async fn publish(&self, target: CommitOrChange, status: NativeStatus) -> Result<(), ForgeError> {
            if *self.fail.lock().unwrap() {
                return Err(ForgeError::Provider {
                    status: 502,
                    body: "bad\ngateway".into(),
                });
            }
            self.sent.lock().unwrap().push((target, status));
            Ok(())
        }
    }

    /// Allows exactly (forge-status-writer, publish-status).
    struct StatusWriterOnly;

    impl Authorizer for StatusWriterOnly {
        fn authorize(
            &self,
            principal: Principal,
            action: Action,
            _resource: &Resource,
        ) -> Result<Verdict, AuthorizeError> {
            Ok(
                if principal == Principal::ForgeStatusWriter && action == Action::PublishStatus {
                    Verdict::allow("test")
                } else {
                    Verdict::deny("test")
                },
            )
        }
        fn policy_digest(&self) -> Digest {
            Digest::sha256_hex("test")
        }
    }

    fn ts(h: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 9, h, 0, 0).unwrap()
    }

    fn target() -> PublishTarget {
        let repo = RepositoryId::from_stable_key("github/acme/web");
        PublishTarget {
            resource: Resource {
                tenant_id: TenantId::generate(),
                repository_id: repo.clone(),
                change_id: ChangeId::from_stable_key("c"),
            },
            target: CommitOrChange::Change(NativeChangeRef {
                provider: caretaker_domain::ProviderKind::Github,
                instance: "acme/web".into(),
                native_id: "7".into(),
                web_url: "https://github.com/acme/web/pull/7".into(),
            }),
            repository_id: repo,
            head_sha: GitSha::new("abcdef0"),
        }
    }

    fn run(t: &PublishTarget, kind: QaKind, verdict: QaVerdict, tag: &str) -> QaRun {
        let rd = Digest::sha256_hex(tag);
        let pd = Digest::sha256_hex("p");
        QaRun {
            id: QaRun::stable_id(&t.repository_id, &t.head_sha, kind, &rd, &pd),
            repository_id: t.repository_id.clone(),
            change_id: Some(t.resource.change_id.clone()),
            kind,
            branch: BranchName::new("feat/x"),
            head_sha: t.head_sha.clone(),
            base_sha: None,
            producer: "ptyktos-qa".into(),
            producer_version: "1".into(),
            schema_version: SchemaVersion::CURRENT,
            report_digest: rd,
            report_url: Some("https://ci.example/run/1/report.html".into()),
            policy_digest: pd,
            verdict,
            summary: QaSummary {
                targets: 3,
                awaiting_review: 2,
                ..QaSummary::default()
            },
            started_at: ts(1),
            completed_at: ts(1),
        }
    }

    #[test]
    fn verdicts_map_to_states_every_adapter_understands() {
        for (v, s) in [
            (QaVerdict::Passed, "success"),
            (QaVerdict::Failed, "failure"),
            (QaVerdict::AwaitingReview, "pending"),
            (QaVerdict::Errored, "error"),
        ] {
            let st = build_status(QaKind::VisualRegression, v, "d", None);
            assert_eq!(st.state, s);
            assert!(["pending", "success", "failure", "error"].contains(&st.state.as_str()));
            assert_eq!(st.context, "caretaker/qa/visual-regression");
        }
        assert_eq!(
            build_status(QaKind::AccessibilityAudit, QaVerdict::Passed, "d", None).context,
            "caretaker/qa/accessibility"
        );
        assert_eq!(
            build_status(QaKind::WebSecurityScan, QaVerdict::Passed, "d", None).context,
            "caretaker/qa/web-security"
        );
    }

    #[test]
    fn description_is_capped_and_urls_are_sanitised() {
        let long = "x".repeat(400);
        assert_eq!(
            build_status(QaKind::WebSecurityScan, QaVerdict::Failed, &long, None)
                .description
                .len(),
            140
        );
        for (raw, kept) in [
            ("https://ci.example/r.html", true),
            ("http://ci.example/r", true),
            ("https://user:token@ci.example/r", false),
            ("https://token@ci.example/r", false),
            ("javascript:alert(1)", false),
            ("file:///etc/passwd", false),
            ("not a url", false),
        ] {
            let st = build_status(QaKind::WebSecurityScan, QaVerdict::Failed, "d", Some(raw));
            assert_eq!(st.target_url.is_some(), kept, "{raw}");
        }
    }

    #[tokio::test]
    async fn publishes_a_concise_summary_with_a_report_link() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let auth = StatusWriterOnly;
        let p = QaStatusPublisher::new(&sink, &auth, &store);
        let t = target();
        let r = run(&t, QaKind::VisualRegression, QaVerdict::Failed, "a");
        let rec = p.publish_run(&t, &r, ts(2)).await.unwrap();
        assert_eq!(rec.failed_attempts, 0);
        let sent = sink.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let st = &sent[0].1;
        assert_eq!(st.state, "failure");
        assert_eq!(st.context, "caretaker/qa/visual-regression");
        assert_eq!(
            st.target_url.as_deref(),
            Some("https://ci.example/run/1/report.html")
        );
        assert!(st.description.contains("2 unreviewed"));
        assert!(st.description.chars().count() <= 140);
    }

    #[tokio::test]
    async fn falls_back_to_the_dashboard_link() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let auth = StatusWriterOnly;
        let p = QaStatusPublisher::new(&sink, &auth, &store)
            .with_details_base(Url::parse("https://caretaker.example/").unwrap());
        let t = target();
        let mut r = run(&t, QaKind::AccessibilityAudit, QaVerdict::Passed, "a");
        r.report_url = None;
        p.publish_run(&t, &r, ts(2)).await.unwrap();
        let url = sink.sent.lock().unwrap()[0].1.target_url.clone().unwrap();
        assert!(
            url.starts_with("https://caretaker.example/api/v1/qa/changes/chg_"),
            "{url}"
        );
    }

    #[tokio::test]
    async fn only_the_forge_status_writer_may_publish() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let t = target();
        let r = run(&t, QaKind::VisualRegression, QaVerdict::Passed, "a");

        let deny = DenyAllAuthorizer::new();
        let p = QaStatusPublisher::new(&sink, &deny, &store);
        assert!(matches!(
            p.publish_run(&t, &r, ts(2)).await,
            Err(QaPublishError::Denied(_))
        ));
        assert!(
            sink.sent.lock().unwrap().is_empty(),
            "the adapter must not be called when denied"
        );
        assert!(store
            .get_publication(&t.repository_id, &t.head_sha, QaKind::VisualRegression)
            .unwrap()
            .is_none());

        let ok = StatusWriterOnly;
        let p = QaStatusPublisher::new(&sink, &ok, &store);
        assert!(p.publish_run(&t, &r, ts(2)).await.is_ok());
    }

    #[tokio::test]
    async fn forge_failures_are_recorded_and_retried_by_reconcile() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let auth = StatusWriterOnly;
        let p = QaStatusPublisher::new(&sink, &auth, &store);
        let t = target();
        let r = run(&t, QaKind::VisualRegression, QaVerdict::Failed, "a");
        store.record_run(&r).unwrap();

        *sink.fail.lock().unwrap() = true;
        assert!(matches!(
            p.publish_run(&t, &r, ts(2)).await,
            Err(QaPublishError::Forge(_))
        ));
        let pubrec = store
            .get_publication(&t.repository_id, &t.head_sha, QaKind::VisualRegression)
            .unwrap()
            .unwrap();
        assert_eq!(pubrec.failed_attempts, 1);
        assert!(!pubrec.last_error.unwrap().contains('\n'));

        let items = [ReconcileItem {
            target: t.clone(),
            kind: QaKind::VisualRegression,
        }];
        // Still failing: counted, attempts grow.
        let rep = p.reconcile(&items, ts(3), Duration::hours(6)).await;
        assert_eq!(rep.failed, 1);
        assert_eq!(
            store
                .get_publication(&t.repository_id, &t.head_sha, QaKind::VisualRegression)
                .unwrap()
                .unwrap()
                .failed_attempts,
            2
        );
        // Forge recovers: the next tick publishes and clears the failure.
        *sink.fail.lock().unwrap() = false;
        let rep = p.reconcile(&items, ts(4), Duration::hours(6)).await;
        assert_eq!(rep.published, 1);
        assert_eq!(
            store
                .get_publication(&t.repository_id, &t.head_sha, QaKind::VisualRegression)
                .unwrap()
                .unwrap()
                .failed_attempts,
            0
        );
    }

    #[tokio::test]
    async fn reconcile_publishes_missing_and_stale_and_skips_current() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let auth = StatusWriterOnly;
        let p = QaStatusPublisher::new(&sink, &auth, &store);
        let t = target();
        let items = [
            ReconcileItem {
                target: t.clone(),
                kind: QaKind::VisualRegression,
            },
            ReconcileItem {
                target: t.clone(),
                kind: QaKind::WebSecurityScan,
            },
        ];
        let age = Duration::hours(6);

        // No runs yet: both required checks appear as pending.
        let rep = p.reconcile(&items, ts(1), age).await;
        assert_eq!(
            rep,
            ReconcileReport {
                published_missing: 2,
                ..Default::default()
            }
        );
        assert!(sink
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(|(_, s)| s.state == "pending"));
        // Idempotent: nothing to do on the next tick.
        let rep = p.reconcile(&items, ts(2), age).await;
        assert_eq!(
            rep,
            ReconcileReport {
                up_to_date: 2,
                ..Default::default()
            }
        );
        assert_eq!(sink.sent.lock().unwrap().len(), 2);

        // A run lands for the visual check: the pending status is stale.
        let failed = run(&t, QaKind::VisualRegression, QaVerdict::Failed, "a");
        store.record_run(&failed).unwrap();
        let rep = p.reconcile(&items, ts(3), age).await;
        assert_eq!(rep.published, 1);
        assert_eq!(rep.up_to_date, 1);
        assert_eq!(sink.sent.lock().unwrap().last().unwrap().1.state, "failure");

        // A human accepts: same run id, new verdict -> republished as success.
        let mut passed = failed.clone();
        passed.verdict = QaVerdict::Passed;
        passed.completed_at = ts(4);
        store.record_run(&passed).unwrap();
        let rep = p.reconcile(&items, ts(4), age).await;
        assert_eq!(rep.published, 1);
        assert_eq!(sink.sent.lock().unwrap().last().unwrap().1.state, "success");

        // Past max_age the status is refreshed even if nothing changed.
        let rep = p.reconcile(&items, ts(4) + Duration::hours(7), age).await;
        assert_eq!(rep.published + rep.published_missing, 2);
    }

    #[tokio::test]
    async fn reconcile_counts_denials() {
        let sink = Recorder::default();
        let store = QaRepository::in_memory();
        let deny = DenyAllAuthorizer::new();
        let p = QaStatusPublisher::new(&sink, &deny, &store);
        let items = [ReconcileItem {
            target: target(),
            kind: QaKind::VisualRegression,
        }];
        let rep = p.reconcile(&items, ts(1), Duration::hours(6)).await;
        assert_eq!(rep.denied, 1);
        assert!(sink.sent.lock().unwrap().is_empty());
    }
}
