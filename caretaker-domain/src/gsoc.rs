//! GSoC organization cohort evidence and annual watchlist normalization.
//! This is a bounded, pure parser of a previously retrieved Google archive
//! organization response, not an HTTP crawler, repository discovery or claim
//! tool. The caller owns authorized public-source retrieval and provenance.
//!
//! The archived program's participation is never promoted to acceptance in a
//! future year. The distinct `current` module processes an independently
//! verified public program publication and complete current roster; archive
//! refresh itself accepts only archived-source data.
//!
//! Public source: https://summerofcode.withgoogle.com/archive
//! and the archive organization JSON at
//! https://summerofcode.withgoogle.com/api/archive/programs/2026/organizations/.
//! Only the factual name, official slug and program year are retained.
//! No descriptions, contact links, project/person records or third-party
//! directory snapshots are imported or redistributed.

use crate::digest::Digest;
use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

pub mod current;

pub const MAX_ARCHIVE_BYTES: usize = 1024 * 1024;
pub const MAX_ORGANIZATIONS: usize = 512;
pub const MAX_GITHUB_ORG_BYTES: usize = 64 * 1024;
const ARCHIVE_REFERENCE: &str = "https://summerofcode.withgoogle.com/archive";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortSource {
    GoogleOfficialArchive,
    GoogleOfficialProgram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortStatus {
    /// Participation in this archived program; not a live roster.
    ArchivedParticipation,
    /// Historical signal only. Never means accepted into the target year.
    PriorYearWatchlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CountCoverage {
    /// The response count matches the separately observed official archive
    /// summary count. Equality does not prove content/source authenticity.
    CountMatchesArchiveSummary,
    /// The independent archive-summary count is unavailable.
    UnverifiedCount,
    /// Counts disagree; preserve both, do not promote as a verified refresh.
    CountMismatch,
}

/// Independent factual reference to the archive summary count, not a
/// substitute for retrieving/authenticating the JSON response. A different
/// stage (initial announcement, active list, completion) is not this source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveCountReference {
    pub year: u16,
    pub count: usize,
    pub source_url: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Organization {
    pub slug: String,
    pub name: String,
    pub official_page_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveCohort {
    source: CohortSource,
    source_year: u16,
    target_year: u16,
    status: CohortStatus,
    source_url: String,
    observed_at: DateTime<Utc>,
    payload_sha256: Digest,
    response_bytes: usize,
    count_reference: Option<ArchiveCountReference>,
    coverage: CountCoverage,
    organizations: Vec<Organization>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CohortError {
    InvalidYear,
    InvalidObservationTime,
    InvalidSource,
    InvalidCountReference,
    BodyTooLarge,
    InvalidJson,
    InvalidOrganization,
    TooManyOrganizations,
    EmptyRoster,
    DuplicateOrganization,
    IncompleteRefresh,
    StaleRefresh,
    ConflictingRefresh,
    CrossTargetRefresh,
    MappingNotInCohort,
    MappingEvidenceMismatch,
    InvalidMapping,
}

#[derive(Debug, Deserialize)]
struct ArchiveOrganization<'a> {
    #[serde(borrow)]
    slug: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    name: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    program_slug: std::borrow::Cow<'a, str>,
}

fn title(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.trim() == s && !s.chars().any(char::is_control)
}
fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}
fn sha256(bytes: &[u8]) -> Digest {
    Digest::sha256_hex(&hex::encode(Sha256::digest(bytes)))
}
fn valid_sha256(d: &Digest) -> bool {
    d.algorithm() == Some(crate::digest::DigestAlgorithm::Sha256)
        && d.hex().is_some_and(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}
pub fn archive_source_url(year: u16) -> String {
    format!("https://summerofcode.withgoogle.com/api/archive/programs/{year}/organizations/")
}
fn official_details(year: u16, slug: &str) -> String {
    format!("https://summerofcode.withgoogle.com/archive/{year}/organizations/{slug}")
}

/// Normalize bytes obtained from the exact public archive endpoint. The URL
/// is compared byte-for-byte to the canonical source, not used for network
/// requests. The digest is computed over the original bytes, not reconstructed
/// JSON. Unknown fields are skipped and never reside in the normalized output.
pub fn normalize_archive(
    source_year: u16,
    target_year: u16,
    source_url: &str,
    body: &[u8],
    observed_at: DateTime<Utc>,
    as_of: DateTime<Utc>,
    count_reference: Option<ArchiveCountReference>,
) -> Result<ArchiveCohort, CohortError> {
    use CohortError::*;
    if !(2005..=9999).contains(&source_year)
        || target_year < source_year
        || target_year > 9999
        || i32::from(source_year) > observed_at.year()
    {
        return Err(InvalidYear);
    }
    if observed_at > as_of {
        return Err(InvalidObservationTime);
    }
    if source_url != archive_source_url(source_year) {
        return Err(InvalidSource);
    }
    if let Some(r) = &count_reference {
        if r.year != source_year
            || r.source_url != ARCHIVE_REFERENCE
            || r.count == 0
            || r.count > MAX_ORGANIZATIONS
            || r.observed_at > as_of
            || r.observed_at.year() < i32::from(source_year)
        {
            return Err(InvalidCountReference);
        }
    }
    if body.len() > MAX_ARCHIVE_BYTES {
        return Err(BodyTooLarge);
    }
    let source: Vec<ArchiveOrganization<'_>> =
        serde_json::from_slice(body).map_err(|_| InvalidJson)?;
    if source.is_empty() {
        return Err(EmptyRoster);
    }
    if source.len() > MAX_ORGANIZATIONS {
        return Err(TooManyOrganizations);
    }
    let year = source_year.to_string();
    let mut normalized = BTreeMap::new();
    for org in source {
        if !slug(&org.slug) || !title(&org.name) || org.program_slug != year {
            return Err(InvalidOrganization);
        }
        let key = org.slug.into_owned();
        let organization = Organization {
            official_page_url: official_details(source_year, &key),
            slug: key.clone(),
            name: org.name.into_owned(),
        };
        if normalized.insert(key, organization).is_some() {
            return Err(DuplicateOrganization);
        }
    }
    let coverage = match &count_reference {
        Some(r) if r.count == normalized.len() => CountCoverage::CountMatchesArchiveSummary,
        Some(_) => CountCoverage::CountMismatch,
        None => CountCoverage::UnverifiedCount,
    };
    Ok(ArchiveCohort {
        source: CohortSource::GoogleOfficialArchive,
        source_year,
        target_year,
        status: if target_year == source_year {
            CohortStatus::ArchivedParticipation
        } else {
            CohortStatus::PriorYearWatchlist
        },
        source_url: source_url.to_owned(),
        observed_at,
        payload_sha256: sha256(body),
        response_bytes: body.len(),
        count_reference,
        coverage,
        organizations: normalized.into_values().collect(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshDecision {
    ReplaceArchive,
    ExactReplay,
}

impl ArchiveCohort {
    pub fn source(&self) -> CohortSource {
        self.source
    }
    pub fn source_url(&self) -> &str {
        &self.source_url
    }
    pub fn observed_at(&self) -> DateTime<Utc> {
        self.observed_at
    }
    pub fn response_bytes(&self) -> usize {
        self.response_bytes
    }
    pub fn count_reference(&self) -> Option<&ArchiveCountReference> {
        self.count_reference.as_ref()
    }

    pub fn source_year(&self) -> u16 {
        self.source_year
    }
    pub fn target_year(&self) -> u16 {
        self.target_year
    }
    pub fn status(&self) -> CohortStatus {
        self.status
    }
    pub fn coverage(&self) -> CountCoverage {
        self.coverage
    }
    pub fn payload_sha256(&self) -> &Digest {
        &self.payload_sha256
    }
    pub fn organizations(&self) -> &[Organization] {
        &self.organizations
    }
    /// The archive-derived cohort cannot assert acceptance into a target year,
    /// irrespective of name similarity, target year, or source count coverage.
    pub fn accepted_target_year(&self) -> bool {
        false
    }
    /// Pure state-replacement eligibility, no writes or network. Hold a known
    /// snapshot on a stale/conflicting/incomplete refresh; never silently merge
    /// aliases or carry IDs across target years. Caller owns durable commit.
    pub fn compare_refresh(&self, candidate: &Self) -> Result<RefreshDecision, CohortError> {
        use CohortError::*;
        if self.target_year != candidate.target_year {
            return Err(CrossTargetRefresh);
        }
        if candidate.source_year < self.source_year || candidate.observed_at < self.observed_at {
            return Err(StaleRefresh);
        }
        if self == candidate {
            return Ok(RefreshDecision::ExactReplay);
        }
        if candidate.observed_at == self.observed_at {
            return Err(ConflictingRefresh);
        }
        if candidate.coverage != CountCoverage::CountMatchesArchiveSummary {
            return Err(IncompleteRefresh);
        }
        Ok(RefreshDecision::ReplaceArchive)
    }
}

/// Proof of an independently retrieved public GitHub organization record.
/// This shape is not a network call or authenticated-session result; caller
/// verifies source authenticity/bytes and exact org type. Repository owners,
/// users and unverified handles are not accepted as verified organizations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubOrganizationEvidence {
    login: String,
    native_org_id: u64,
    source_url: String,
    observed_at: DateTime<Utc>,
    payload_sha256: Digest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingConfidence {
    /// No independently verified public forge identity; human review only.
    OfficialDeclaredLink,
    /// Exact declared organization plus separately verified GitHub org metadata.
    VerifiedGithubOrganization,
}

/// Source-bound observation from an official Google organization detail page.
/// An explicit organization path is required, never guessed from a display
/// name or arbitrary website URL. Multiple independent observations can
/// represent an umbrella org's multiple declared namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubMappingObservation {
    pub source_year: u16,
    pub slug: String,
    pub cohort_sha256: Digest,
    pub official_page_url: String,
    pub declared_org_url: String,
    pub observed_at: DateTime<Utc>,
    pub provider: Option<GithubOrganizationEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubMapping {
    observation: GithubMappingObservation,
    canonical_login: String,
    confidence: MappingConfidence,
}
impl GithubMapping {
    pub fn observation(&self) -> &GithubMappingObservation {
        &self.observation
    }
    pub fn canonical_login(&self) -> &str {
        &self.canonical_login
    }
    pub fn confidence(&self) -> MappingConfidence {
        self.confidence
    }
}

fn github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && !login.contains("--")
        && login
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && login
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Normalize a bounded public GitHub /orgs/ response from an externally
/// authenticated exact origin. This retains only organization identity and its
/// byte digest. It refuses a non-organization record or name/URL mismatch.
pub fn normalize_github_org(
    declared_org_url: &str,
    source_url: &str,
    body: &[u8],
    observed_at: DateTime<Utc>,
) -> Result<GithubOrganizationEvidence, CohortError> {
    use CohortError::*;
    let login = declared_org_url
        .strip_prefix("https://github.com/orgs/")
        .ok_or(InvalidMapping)?;
    if !github_login(login) || source_url != format!("https://api.github.com/orgs/{login}") {
        return Err(InvalidMapping);
    }
    if body.len() > MAX_GITHUB_ORG_BYTES {
        return Err(BodyTooLarge);
    }
    #[derive(Deserialize)]
    struct PublicOrg<'a> {
        #[serde(borrow)]
        login: std::borrow::Cow<'a, str>,
        id: u64,
        #[serde(rename = "type", borrow)]
        account_type: std::borrow::Cow<'a, str>,
        #[serde(borrow)]
        url: std::borrow::Cow<'a, str>,
    }
    let record: PublicOrg<'_> = serde_json::from_slice(body).map_err(|_| InvalidJson)?;
    if !github_login(&record.login)
        || !record.login.eq_ignore_ascii_case(login)
        || record.id == 0
        || record.account_type != "Organization"
        || record.url != format!("https://api.github.com/orgs/{}", record.login)
    {
        return Err(MappingEvidenceMismatch);
    }
    Ok(GithubOrganizationEvidence {
        login: record.login.into_owned(),
        native_org_id: record.id,
        source_url: source_url.into(),
        observed_at,
        payload_sha256: sha256(body),
    })
}

impl ArchiveCohort {
    /// Validate an explicit declared organization link and optional provider
    /// evidence against this exact archive incarnation. The output is
    /// descriptive only: not an issue claim, repository authorization, or
    /// assurance the organization is accepting GSoC 2027 contributors.
    pub fn qualify_github_mapping(
        &self,
        observation: GithubMappingObservation,
        as_of: DateTime<Utc>,
    ) -> Result<GithubMapping, CohortError> {
        use CohortError::*;
        if observation.source_year != self.source_year
            || observation.cohort_sha256 != self.payload_sha256
            || as_of < self.observed_at
            || observation.observed_at > as_of
            || observation.observed_at.year() < i32::from(self.source_year)
        {
            return Err(MappingEvidenceMismatch);
        }
        let org = self
            .organizations
            .binary_search_by(|o| o.slug.cmp(&observation.slug))
            .ok()
            .map(|i| &self.organizations[i])
            .ok_or(MappingNotInCohort)?;
        let alternate = format!(
            "https://summerofcode.withgoogle.com/programs/{}/organizations/{}",
            self.source_year, org.slug
        );
        if observation.official_page_url != org.official_page_url
            && observation.official_page_url != alternate
        {
            return Err(MappingEvidenceMismatch);
        }
        let login = observation
            .declared_org_url
            .strip_prefix("https://github.com/orgs/")
            .ok_or(InvalidMapping)?;
        if !github_login(login) {
            return Err(InvalidMapping);
        }
        let canonical_login = login.to_ascii_lowercase();
        let confidence = if let Some(provider) = &observation.provider {
            if !github_login(&provider.login)
                || provider.native_org_id == 0
                || !provider.login.eq_ignore_ascii_case(login)
                || provider.source_url != format!("https://api.github.com/orgs/{login}")
                || provider.observed_at > as_of
                || provider.observed_at.year() < i32::from(self.source_year)
                || !valid_sha256(&provider.payload_sha256)
            {
                return Err(MappingEvidenceMismatch);
            }
            MappingConfidence::VerifiedGithubOrganization
        } else {
            MappingConfidence::OfficialDeclaredLink
        };
        Ok(GithubMapping {
            observation,
            canonical_login,
            confidence,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(day: u8) -> DateTime<Utc> {
        format!("2026-12-{day:02}T12:00:00Z").parse().unwrap()
    }
    fn reference(count: usize) -> ArchiveCountReference {
        ArchiveCountReference {
            year: 2026,
            count,
            source_url: ARCHIVE_REFERENCE.into(),
            observed_at: at(20),
        }
    }
    const FIXTURE: &[u8] = br#"[{"slug":"test-z","name":"Test Z","program_slug":"2026","description_html":"ignored"},{"slug":"test-a","name":"Test A","program_slug":"2026"}]"#;
    fn normalize(
        body: &[u8],
        count: Option<ArchiveCountReference>,
        day: u8,
    ) -> Result<ArchiveCohort, CohortError> {
        normalize_archive(
            2026,
            2027,
            &archive_source_url(2026),
            body,
            at(day),
            at(28),
            count,
        )
    }
    #[test]
    fn archive_never_promotes_historical_orgs_to_future_acceptance() {
        let c = normalize(FIXTURE, Some(reference(2)), 21).unwrap();
        assert_eq!(
            (c.source_year(), c.target_year(), c.status(), c.coverage()),
            (
                2026,
                2027,
                CohortStatus::PriorYearWatchlist,
                CountCoverage::CountMatchesArchiveSummary
            )
        );
        assert!(!c.accepted_target_year());
        assert_eq!(c.organizations()[0].slug, "test-a");
        assert_eq!(c.payload_sha256(), &sha256(FIXTURE));
        let text = serde_json::to_string(&c).unwrap();
        assert!(!text.contains("description_html") && !text.contains("ignored"));
        let old = normalize_archive(
            2026,
            2026,
            &archive_source_url(2026),
            FIXTURE,
            at(21),
            at(28),
            None,
        )
        .unwrap();
        assert_eq!(old.status(), CohortStatus::ArchivedParticipation);
        assert!(!old.accepted_target_year());
    }
    #[test]
    fn preserves_distinct_counts_and_holds_incomplete_stale_refresh() {
        let c = normalize(FIXTURE, Some(reference(2)), 21).unwrap();
        let mismatch = normalize(FIXTURE, Some(reference(3)), 22).unwrap();
        assert_eq!(mismatch.coverage(), CountCoverage::CountMismatch);
        assert_eq!(
            c.compare_refresh(&mismatch),
            Err(CohortError::IncompleteRefresh)
        );
        let unverified = normalize(FIXTURE, None, 22).unwrap();
        assert_eq!(
            c.compare_refresh(&unverified),
            Err(CohortError::IncompleteRefresh)
        );
        assert_eq!(c.compare_refresh(&c), Ok(RefreshDecision::ExactReplay));
        let newer = normalize(FIXTURE, Some(reference(2)), 23).unwrap();
        assert_eq!(
            c.compare_refresh(&newer),
            Ok(RefreshDecision::ReplaceArchive)
        );
        assert_eq!(newer.compare_refresh(&c), Err(CohortError::StaleRefresh));
        let changed = normalize(
            br#"[{"slug":"test-x","name":"Test X","program_slug":"2026"}]"#,
            Some(reference(1)),
            21,
        )
        .unwrap();
        assert_eq!(
            c.compare_refresh(&changed),
            Err(CohortError::ConflictingRefresh)
        );
    }
    #[test]
    fn rejects_cross_year_duplicate_path_and_oversized_inputs() {
        for body in [
            &br#"[{"slug":"a","name":"A","program_slug":"2027"}]"#[..],
            &br#"[{"slug":"../a","name":"A","program_slug":"2026"}]"#[..],
        ] {
            assert_eq!(
                normalize(body, None, 21),
                Err(CohortError::InvalidOrganization)
            );
        }
        assert_eq!(normalize(br#"[{"slug":"a","name":"A","program_slug":"2026"},{"slug":"a","name":"B","program_slug":"2026"}]"#,None,21),Err(CohortError::DuplicateOrganization));
        assert_eq!(normalize(b"[]", None, 21), Err(CohortError::EmptyRoster));
        assert_eq!(
            normalize(&vec![0; MAX_ARCHIVE_BYTES + 1], None, 21),
            Err(CohortError::BodyTooLarge)
        );
        assert_eq!(
            normalize_archive(
                2026,
                2027,
                "https://not-google.example/",
                FIXTURE,
                at(21),
                at(28),
                None
            ),
            Err(CohortError::InvalidSource)
        );
        assert_eq!(
            normalize_archive(
                2027,
                2027,
                &archive_source_url(2027),
                FIXTURE,
                at(21),
                at(28),
                None
            ),
            Err(CohortError::InvalidYear)
        );
    }
    #[test]
    fn row_limits_and_future_receipts_fail_closed() {
        let rows: Vec<_> = (0..=MAX_ORGANIZATIONS)
            .map(|i| {
                serde_json::json!({
                    "slug": format!("synthetic-{i}"), "name": format!("Synthetic {i}"),
                    "program_slug":"2026"
                })
            })
            .collect();
        let bytes = serde_json::to_vec(&rows).unwrap();
        assert_eq!(
            normalize(&bytes, None, 21),
            Err(CohortError::TooManyOrganizations)
        );
        let future_reference = ArchiveCountReference {
            observed_at: at(29),
            ..reference(2)
        };
        assert_eq!(
            normalize(FIXTURE, Some(future_reference), 21),
            Err(CohortError::InvalidCountReference)
        );
        let a = normalize(FIXTURE, Some(reference(2)), 21).unwrap();
        let b = normalize_archive(
            2026,
            2028,
            &archive_source_url(2026),
            FIXTURE,
            at(22),
            at(28),
            Some(reference(2)),
        )
        .unwrap();
        assert_eq!(a.compare_refresh(&b), Err(CohortError::CrossTargetRefresh));
    }

    #[test]
    fn declared_mapping_and_provider_identity_have_distinct_confidence() {
        let c = normalize(FIXTURE, Some(reference(2)), 21).unwrap();
        let mapping = GithubMappingObservation {
            source_year: 2026,
            slug: "test-a".into(),
            cohort_sha256: c.payload_sha256().clone(),
            official_page_url: official_details(2026, "test-a"),
            declared_org_url: "https://github.com/orgs/Test-Org".into(),
            observed_at: at(22),
            provider: None,
        };
        let declared = c.qualify_github_mapping(mapping.clone(), at(23)).unwrap();
        assert_eq!(
            (declared.canonical_login.as_str(), declared.confidence),
            ("test-org", MappingConfidence::OfficialDeclaredLink)
        );
        let provider = normalize_github_org(
            "https://github.com/orgs/Test-Org", "https://api.github.com/orgs/Test-Org",
            br#"{"login":"Test-Org","id":123,"type":"Organization","url":"https://api.github.com/orgs/Test-Org","email":"ignored"}"#, at(22)).unwrap();
        assert!(normalize_github_org("https://github.com/orgs/Test-Org","https://api.github.com/orgs/Test-Org",
            br#"{"login":"Test-Org","id":123,"type":"User","url":"https://api.github.com/orgs/Test-Org"}"#,at(22)).is_err());
        let verified = c
            .qualify_github_mapping(
                GithubMappingObservation {
                    provider: Some(provider.clone()),
                    ..mapping.clone()
                },
                at(23),
            )
            .unwrap();
        assert_eq!(
            verified.confidence,
            MappingConfidence::VerifiedGithubOrganization
        );
        assert_eq!(
            c.qualify_github_mapping(
                GithubMappingObservation {
                    provider: Some(GithubOrganizationEvidence {
                        login: "other".into(),
                        ..provider
                    }),
                    ..mapping.clone()
                },
                at(23)
            ),
            Err(CohortError::MappingEvidenceMismatch)
        );
        assert_eq!(
            c.qualify_github_mapping(
                GithubMappingObservation {
                    slug: "test-z".into(),
                    ..mapping.clone()
                },
                at(23)
            ),
            Err(CohortError::MappingEvidenceMismatch)
        );
        assert_eq!(
            c.qualify_github_mapping(
                GithubMappingObservation {
                    declared_org_url: "https://github.com/orgs/Test-Org/issues".into(),
                    ..mapping
                },
                at(23)
            ),
            Err(CohortError::InvalidMapping)
        );
    }
}
