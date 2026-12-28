//! Official program-roster observation and explicit annual acceptance rollover.
//!
//! The year-specific public program endpoints are evidenced for 2026:
//! https://summerofcode.withgoogle.com/api/program/2026/
//! https://summerofcode.withgoogle.com/api/program/2026/organizations/
//! They are distinct from the historical archive, and not a guaranteed API.
//! Do not query an unannounced/future year based on this path constructor alone;
//! the host must establish that source independently. No transport lives here.

use super::{
    sha256, slug, title, valid_sha256, ArchiveCohort, CohortSource, CohortStatus, Organization,
    MAX_ARCHIVE_BYTES, MAX_ORGANIZATIONS,
};
use crate::digest::Digest;
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap};

const MAX_PROGRAM_BYTES: usize = 64 * 1024;

/// One externally retrieved, independently authenticated public response.
/// URL, bytes and original retrieval time are retained as evidence; this
/// local parser cannot prove transport authenticity.
#[derive(Debug, Clone, Copy)]
pub struct SourceResponse<'a> {
    pub url: &'a str,
    pub body: &'a [u8],
    pub observed_at: DateTime<Utc>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceReceipt {
    pub url: String,
    pub observed_at: DateTime<Utc>,
    pub sha256: Digest,
    pub response_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramCountCoverage {
    Match,
    Mismatch,
    Unknown,
}

/// A reached publication window is necessary but NOT evidence that an
/// announced roster is currently authoritative or complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramStage {
    BeforeAnnouncement,
    PublicationWindow,
    EndedOrInactive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramError {
    InvalidYear,
    InvalidSource,
    InvalidClock,
    BodyTooLarge,
    InvalidJson,
    RevisionChangedDuringRead,
    InvalidProgram,
    InvalidOrganization,
    TooManyOrganizations,
    DuplicateOrganization,
    CountMismatch,
    PublicationUnavailable,
    PublicationReviewMismatch,
    CrossTarget,
    StaleRefresh,
    ConflictingRefresh,
}

#[derive(Debug, Deserialize)]
struct ProgramMetadata {
    slug: String,
    name: String,
    is_active: bool,
    phase: String,
    date_created: DateTime<Utc>,
    date_updated: DateTime<Utc>,
    milestones: Vec<Milestone>,
    stats: Stats,
}
#[derive(Debug, Deserialize)]
struct Milestone {
    name: String,
    datetime: Option<DateTime<Utc>>,
}
#[derive(Debug, Deserialize)]
struct Stats {
    orgs_accepted: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ProgramOrg<'a> {
    #[serde(borrow)]
    slug: Cow<'a, str>,
    #[serde(borrow)]
    name: Cow<'a, str>,
    #[serde(default, borrow)]
    program_slug: Option<Cow<'a, str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProgramRosterObservation {
    source: CohortSource,
    year: u16,
    metadata_before: SourceReceipt,
    roster: SourceReceipt,
    metadata_after: SourceReceipt,
    revision: DateTime<Utc>,
    phase: String,
    active: bool,
    announced_at: DateTime<Utc>,
    program_end: DateTime<Utc>,
    expected_count: Option<usize>,
    coverage: ProgramCountCoverage,
    stage_at_read: ProgramStage,
    organizations: Vec<Organization>,
}

fn urls(year: u16) -> (String, String) {
    (
        format!("https://summerofcode.withgoogle.com/api/program/{year}/"),
        format!("https://summerofcode.withgoogle.com/api/program/{year}/organizations/"),
    )
}
fn publication_url(year: u16) -> String {
    format!("https://summerofcode.withgoogle.com/programs/{year}/organizations")
}
fn receipt(r: SourceResponse<'_>) -> SourceReceipt {
    SourceReceipt {
        url: r.url.to_owned(),
        observed_at: r.observed_at,
        sha256: sha256(r.body),
        response_bytes: r.body.len(),
    }
}
fn unique_milestone(meta: &ProgramMetadata, key: &str) -> Result<DateTime<Utc>, ProgramError> {
    let mut matching = meta.milestones.iter().filter(|m| m.name == key);
    let value = matching
        .next()
        .and_then(|m| m.datetime)
        .ok_or(ProgramError::InvalidProgram)?;
    if matching.next().is_some() {
        return Err(ProgramError::InvalidProgram);
    }
    Ok(value)
}
fn stage(
    active: bool,
    phase: &str,
    announced: DateTime<Utc>,
    end: DateTime<Utc>,
    as_of: DateTime<Utc>,
) -> ProgramStage {
    if !active || phase == "program_archived" || as_of >= end {
        ProgramStage::EndedOrInactive
    } else if as_of < announced {
        ProgramStage::BeforeAnnouncement
    } else {
        ProgramStage::PublicationWindow
    }
}

/// Parse a year-specific public program observation. The roster rows may not
/// carry program_slug (as observed in 2026). Instead bind the roster to the
/// exact year URL and identical program metadata bytes observed before and
/// after the roster read. Retain separate source receipts and never re-clock.
/// This is not proof that intermediate changes were impossible.
pub fn observe_program_roster(
    year: u16,
    before: SourceResponse<'_>,
    roster: SourceResponse<'_>,
    after: SourceResponse<'_>,
    as_of: DateTime<Utc>,
) -> Result<ProgramRosterObservation, ProgramError> {
    use ProgramError::*;
    if !(2005..=9999).contains(&year) || i32::from(year) > as_of.year() {
        return Err(InvalidYear);
    }
    let (program, organizations) = urls(year);
    if before.url != program || after.url != program || roster.url != organizations {
        return Err(InvalidSource);
    }
    if before.observed_at > roster.observed_at
        || roster.observed_at > after.observed_at
        || after.observed_at > as_of
    {
        return Err(InvalidClock);
    }
    if before.body.len() > MAX_PROGRAM_BYTES
        || after.body.len() > MAX_PROGRAM_BYTES
        || roster.body.len() > MAX_ARCHIVE_BYTES
    {
        return Err(BodyTooLarge);
    }
    if before.body != after.body {
        return Err(RevisionChangedDuringRead);
    }
    let meta: ProgramMetadata = serde_json::from_slice(before.body).map_err(|_| InvalidJson)?;
    let y = year.to_string();
    if meta.slug != y
        || meta.name != y
        || !title(&meta.phase)
        || meta.date_created > meta.date_updated
        || meta.date_updated > before.observed_at
        || meta
            .stats
            .orgs_accepted
            .is_some_and(|n| n > MAX_ORGANIZATIONS)
    {
        return Err(InvalidProgram);
    }
    let announced_at = unique_milestone(&meta, "org_announce_public")?;
    let program_end = unique_milestone(&meta, "program_end")?;
    if announced_at.year() != i32::from(year)
        || announced_at >= program_end
        || meta.date_created > announced_at
    {
        return Err(InvalidProgram);
    }
    let input: Vec<ProgramOrg<'_>> =
        serde_json::from_slice(roster.body).map_err(|_| InvalidJson)?;
    if input.len() > MAX_ORGANIZATIONS {
        return Err(TooManyOrganizations);
    }
    let mut normalized = BTreeMap::new();
    for org in input {
        if !slug(&org.slug)
            || !title(&org.name)
            || org.program_slug.as_deref().is_some_and(|p| p != y)
        {
            return Err(InvalidOrganization);
        }
        let key = org.slug.into_owned();
        let value = Organization {
            official_page_url: format!("{}/{}", publication_url(year), key),
            slug: key.clone(),
            name: org.name.into_owned(),
        };
        if normalized.insert(key, value).is_some() {
            return Err(DuplicateOrganization);
        }
    }
    let coverage = match meta.stats.orgs_accepted {
        Some(n) if n == normalized.len() => ProgramCountCoverage::Match,
        Some(_) => ProgramCountCoverage::Mismatch,
        None => ProgramCountCoverage::Unknown,
    };
    Ok(ProgramRosterObservation {
        source: CohortSource::GoogleOfficialProgram,
        year,
        metadata_before: receipt(before),
        roster: receipt(roster),
        metadata_after: receipt(after),
        revision: meta.date_updated,
        phase: meta.phase.clone(),
        active: meta.is_active,
        announced_at,
        program_end,
        expected_count: meta.stats.orgs_accepted,
        coverage,
        stage_at_read: stage(
            meta.is_active,
            &meta.phase,
            announced_at,
            program_end,
            as_of,
        ),
        organizations: normalized.into_values().collect(),
    })
}

impl ProgramRosterObservation {
    pub fn source(&self) -> CohortSource {
        self.source
    }
    pub fn year(&self) -> u16 {
        self.year
    }
    pub fn metadata_before(&self) -> &SourceReceipt {
        &self.metadata_before
    }
    pub fn metadata_after(&self) -> &SourceReceipt {
        &self.metadata_after
    }
    pub fn roster_receipt(&self) -> &SourceReceipt {
        &self.roster
    }
    pub fn revision(&self) -> DateTime<Utc> {
        self.revision
    }
    pub fn phase(&self) -> &str {
        &self.phase
    }
    pub fn announced_at(&self) -> DateTime<Utc> {
        self.announced_at
    }
    pub fn expected_count(&self) -> Option<usize> {
        self.expected_count
    }
    pub fn coverage(&self) -> ProgramCountCoverage {
        self.coverage
    }
    pub fn stage_at_read(&self) -> ProgramStage {
        self.stage_at_read
    }
    pub fn organizations(&self) -> &[Organization] {
        &self.organizations
    }
    /// A source observation, even when counts match, is not current acceptance.
    pub fn accepted_target_year(&self) -> bool {
        false
    }
}

/// Independently reviewed evidence that Google actually published an accepted
/// roster, not merely that an API milestone date has passed. Bind review to
/// the exact metadata and roster revisions. The source material's bytes,
/// meaning and authority must have been verified by the caller. This is
/// neither an authorization token nor a claim to have fetched a future year.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewedCurrentPublication {
    pub year: u16,
    pub program_revision: DateTime<Utc>,
    pub metadata_sha256: Digest,
    pub roster_sha256: Digest,
    pub expected_count: usize,
    pub official_page_url: String,
    pub publication_sha256: Digest,
    pub publication_observed_at: DateTime<Utc>,
    pub review_ref: String,
    pub reviewed_at: DateTime<Utc>,
    /// Explicit expiry from the caller's reviewed source-freshness policy.
    /// Do not extend a stale observation by re-clocking it.
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ConfirmedCurrentRoster<'a> {
    observation: &'a ProgramRosterObservation,
    review: &'a ReviewedCurrentPublication,
    qualified_at: DateTime<Utc>,
}

impl ProgramRosterObservation {
    /// Promote only a complete current, publicly announced roster with an
    /// independently reviewed official publication bound to exact sources.
    /// No synthesis from archive rows, calendar dates or provider mapping.
    pub fn qualify_current<'a>(
        &'a self,
        review: &'a ReviewedCurrentPublication,
        as_of: DateTime<Utc>,
    ) -> Result<ConfirmedCurrentRoster<'a>, ProgramError> {
        use ProgramError::*;
        if as_of < self.metadata_after.observed_at
            || self.stage_at_read != ProgramStage::PublicationWindow
            || stage(
                self.active,
                &self.phase,
                self.announced_at,
                self.program_end,
                as_of,
            ) != ProgramStage::PublicationWindow
            || self.roster.observed_at < self.announced_at
        {
            return Err(PublicationUnavailable);
        }
        if self.coverage != ProgramCountCoverage::Match || self.organizations.is_empty() {
            return Err(CountMismatch);
        }
        if review.year != self.year
            || review.program_revision != self.revision
            || review.metadata_sha256 != self.metadata_after.sha256
            || review.roster_sha256 != self.roster.sha256
            || Some(review.expected_count) != self.expected_count
            || review.official_page_url != publication_url(self.year)
            || !valid_sha256(&review.publication_sha256)
            || !title(&review.review_ref)
            || review.publication_observed_at < self.announced_at
            || review.publication_observed_at > review.reviewed_at
            || review.reviewed_at < self.metadata_after.observed_at
            || review.reviewed_at > as_of
            || review.expires_at <= as_of
            || review.expires_at <= review.reviewed_at
            || review.expires_at > self.program_end
        {
            return Err(PublicationReviewMismatch);
        }
        Ok(ConfirmedCurrentRoster {
            observation: self,
            review,
            qualified_at: as_of,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramRefreshDecision {
    SameRevision,
    ReplaceCurrent,
}

impl<'a> ConfirmedCurrentRoster<'a> {
    pub fn observation(&self) -> &'a ProgramRosterObservation {
        self.observation
    }
    pub fn review(&self) -> &'a ReviewedCurrentPublication {
        self.review
    }
    /// True only at a time still inside the previously qualified publication
    /// window. This is program membership, not an issue slot/mentor claim.
    pub fn accepted_target_year_at(&self, as_of: DateTime<Utc>) -> bool {
        as_of >= self.qualified_at
            && as_of < self.observation.program_end
            && as_of < self.review.expires_at
    }
    /// Compare already qualified candidates; no automatic destructive
    /// replacement for same-revision conflicting roster or metadata bytes.
    pub fn compare_refresh(
        &self,
        candidate: &Self,
    ) -> Result<ProgramRefreshDecision, ProgramError> {
        use ProgramError::*;
        let a = self.observation;
        let b = candidate.observation;
        if a.year != b.year {
            return Err(CrossTarget);
        }
        if b.revision < a.revision
            || b.metadata_after.observed_at < a.metadata_after.observed_at
            || candidate.qualified_at < self.qualified_at
        {
            return Err(StaleRefresh);
        }
        let identical = a.metadata_after.sha256 == b.metadata_after.sha256
            && a.roster.sha256 == b.roster.sha256;
        if a.revision == b.revision {
            if identical {
                return Ok(ProgramRefreshDecision::SameRevision);
            }
            return Err(ConflictingRefresh);
        }
        if b.metadata_after.observed_at <= a.metadata_after.observed_at {
            return Err(ConflictingRefresh);
        }
        Ok(ProgramRefreshDecision::ReplaceCurrent)
    }
}

/// Both snapshots are kept distinct; no conversion/mutation of the archive.
#[derive(Debug, Serialize)]
pub struct AnnualRollover<'a> {
    prior: &'a ArchiveCohort,
    current: ConfirmedCurrentRoster<'a>,
}
impl<'a> AnnualRollover<'a> {
    pub fn prior(&self) -> &'a ArchiveCohort {
        self.prior
    }
    pub fn current(&self) -> &ConfirmedCurrentRoster<'a> {
        &self.current
    }
}
impl ArchiveCohort {
    pub fn qualify_rollover<'a>(
        &'a self,
        current: &'a ProgramRosterObservation,
        review: &'a ReviewedCurrentPublication,
        as_of: DateTime<Utc>,
    ) -> Result<AnnualRollover<'a>, ProgramError> {
        if self.status() != CohortStatus::PriorYearWatchlist
            || self.target_year() != current.year
            || self.source_year() >= current.year
        {
            return Err(ProgramError::CrossTarget);
        }
        Ok(AnnualRollover {
            prior: self,
            current: current.qualify_current(review, as_of)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gsoc::{archive_source_url, normalize_archive};
    fn t(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }
    fn meta(phase: &str, count: Option<usize>, rev: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"name":"2027","slug":"2027","is_active":true,"phase":phase,
            "date_created":"2026-12-01T00:00:00Z","date_updated":rev,"stats":{"orgs_accepted":count},
            "milestones":[{"name":"org_announce_public","datetime":"2027-02-20T00:00:00Z"},{"name":"program_end","datetime":"2027-11-01T00:00:00Z"}]})).unwrap()
    }
    const ROSTER: &[u8] =
        br#"[{"slug":"new-org","name":"Synthetic New","contact_links":["ignored"]}]"#;
    fn observation(
        meta: &[u8],
        roster: &[u8],
        after_meta: &[u8],
        start: &str,
        end: &str,
    ) -> Result<ProgramRosterObservation, ProgramError> {
        let (p, o) = urls(2027);
        let a = t(start);
        let b = t(end);
        observe_program_roster(
            2027,
            SourceResponse {
                url: &p,
                body: meta,
                observed_at: a,
            },
            SourceResponse {
                url: &o,
                body: roster,
                observed_at: a,
            },
            SourceResponse {
                url: &p,
                body: after_meta,
                observed_at: b,
            },
            b,
        )
    }
    fn review(p: &ProgramRosterObservation, when: &str) -> ReviewedCurrentPublication {
        let when = t(when);
        ReviewedCurrentPublication {
            year: p.year,
            program_revision: p.revision,
            metadata_sha256: p.metadata_after.sha256.clone(),
            roster_sha256: p.roster.sha256.clone(),
            expected_count: p.expected_count.unwrap_or(0),
            official_page_url: publication_url(p.year),
            publication_sha256: sha256(b"synthetic publication"),
            publication_observed_at: when,
            review_ref: "synthetic-review".into(),
            reviewed_at: when,
            expires_at: when + chrono::Duration::days(1),
        }
    }
    #[test]
    fn rollover_requires_exact_current_publication_and_preserves_archive() {
        let archive = normalize_archive(
            2026,
            2027,
            &archive_source_url(2026),
            br#"[{"slug":"old-org","name":"Synthetic Old","program_slug":"2026"}]"#,
            t("2026-12-28T00:00:00Z"),
            t("2026-12-28T00:00:00Z"),
            None,
        )
        .unwrap();
        let m = meta("project_work", Some(1), "2027-02-20T00:00:00Z");
        let p = observation(
            &m,
            ROSTER,
            &m,
            "2027-03-01T00:00:00Z",
            "2027-03-01T00:00:01Z",
        )
        .unwrap();
        assert!(!p.accepted_target_year());
        let r = review(&p, "2027-03-01T00:00:02Z");
        let result = archive.qualify_rollover(&p, &r, r.reviewed_at).unwrap();
        assert_eq!(result.prior().organizations()[0].slug, "old-org");
        assert_eq!(
            result.current().observation().organizations()[0].slug,
            "new-org"
        );
        assert!(result.current().accepted_target_year_at(r.reviewed_at));
        assert!(!result
            .current()
            .accepted_target_year_at(t("2027-11-01T00:00:00Z")));
        assert!(!result.current().accepted_target_year_at(r.expires_at));
        assert!(!archive.accepted_target_year());
        let wrong = ReviewedCurrentPublication {
            roster_sha256: sha256(b"other"),
            ..r.clone()
        };
        assert_eq!(
            archive
                .qualify_rollover(&p, &wrong, r.reviewed_at)
                .unwrap_err(),
            ProgramError::PublicationReviewMismatch
        );
    }
    #[test]
    fn real_shape_count_mismatch_and_before_or_after_window_hold() {
        for (phase, count, rev, start, end, expected) in [
            (
                "project_work",
                Some(2),
                "2027-02-20T00:00:00Z",
                "2027-03-01T00:00:00Z",
                "2027-03-01T00:00:01Z",
                ProgramError::CountMismatch,
            ),
            (
                "project_work",
                Some(1),
                "2027-01-20T00:00:00Z",
                "2027-02-01T00:00:00Z",
                "2027-02-01T00:00:01Z",
                ProgramError::PublicationUnavailable,
            ),
            (
                "program_archived",
                Some(1),
                "2027-11-02T00:00:00Z",
                "2027-11-03T00:00:00Z",
                "2027-11-03T00:00:01Z",
                ProgramError::PublicationUnavailable,
            ),
        ] {
            let m = meta(phase, count, rev);
            let p = observation(&m, ROSTER, &m, start, end).unwrap();
            let r = review(&p, end);
            assert_eq!(p.qualify_current(&r, r.reviewed_at).unwrap_err(), expected);
            assert!(!p.accepted_target_year());
        }
    }
    #[test]
    fn revision_sandwich_prevents_cross_revision_roster() {
        let a = meta("project_work", Some(1), "2027-02-20T00:00:00Z");
        let b = meta("project_work", Some(2), "2027-02-21T00:00:00Z");
        assert_eq!(
            observation(
                &a,
                ROSTER,
                &b,
                "2027-03-01T00:00:00Z",
                "2027-03-01T00:00:01Z"
            )
            .unwrap_err(),
            ProgramError::RevisionChangedDuringRead
        );
        let bad = br#"[{"slug":"a","name":"A","program_slug":"2026"}]"#;
        assert_eq!(
            observation(&a, bad, &a, "2027-03-01T00:00:00Z", "2027-03-01T00:00:01Z").unwrap_err(),
            ProgramError::InvalidOrganization
        );
        let dup = br#"[{"slug":"a","name":"A"},{"slug":"a","name":"B"}]"#;
        assert_eq!(
            observation(&a, dup, &a, "2027-03-01T00:00:00Z", "2027-03-01T00:00:01Z").unwrap_err(),
            ProgramError::DuplicateOrganization
        );
    }
    #[test]
    fn same_revision_conflict_and_stale_current_refresh_are_refused() {
        let a = meta("project_work", Some(1), "2027-02-20T00:00:00Z");
        let b = meta("project_work", Some(1), "2027-02-21T00:00:00Z");
        let p = observation(
            &a,
            ROSTER,
            &a,
            "2027-03-01T00:00:00Z",
            "2027-03-01T00:00:01Z",
        )
        .unwrap();
        let same = observation(
            &a,
            ROSTER,
            &a,
            "2027-03-02T00:00:00Z",
            "2027-03-02T00:00:01Z",
        )
        .unwrap();
        let changed = br#"[{"slug":"other","name":"Other"}]"#;
        let conflict = observation(
            &a,
            changed,
            &a,
            "2027-03-02T00:00:00Z",
            "2027-03-02T00:00:01Z",
        )
        .unwrap();
        let updated = observation(
            &b,
            changed,
            &b,
            "2027-03-02T00:00:00Z",
            "2027-03-02T00:00:01Z",
        )
        .unwrap();
        let rp = review(&p, "2027-03-01T00:00:01Z");
        let rs = review(&same, "2027-03-02T00:00:01Z");
        let rc = review(&conflict, "2027-03-02T00:00:01Z");
        let ru = review(&updated, "2027-03-02T00:00:01Z");
        let qp = p.qualify_current(&rp, rp.reviewed_at).unwrap();
        let qs = same.qualify_current(&rs, rs.reviewed_at).unwrap();
        let qc = conflict.qualify_current(&rc, rc.reviewed_at).unwrap();
        let qu = updated.qualify_current(&ru, ru.reviewed_at).unwrap();
        assert_eq!(
            qp.compare_refresh(&qs),
            Ok(ProgramRefreshDecision::SameRevision)
        );
        assert_eq!(
            qp.compare_refresh(&qc),
            Err(ProgramError::ConflictingRefresh)
        );
        assert_eq!(
            qp.compare_refresh(&qu),
            Ok(ProgramRefreshDecision::ReplaceCurrent)
        );
        assert_eq!(qu.compare_refresh(&qp), Err(ProgramError::StaleRefresh));
    }
}
