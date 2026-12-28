//! Anonymous public contribution discovery. Independent of the privileged
//! GitHubAdapter; never uses an installation token or user-supplied URL.
//! Only operator-curated repositories with explicit ordinary contribution labels.
//! No caching of raw comments, no writes. The caller owns scheduling/rate budget.
//!
//! REST contract:
//! https://docs.github.com/en/rest/issues/issues#list-repository-issues
//! https://docs.github.com/en/rest/issues/comments#list-issue-comments
//! https://docs.github.com/en/rest/issues/timeline#list-timeline-events-for-an-issue
//! https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api
use async_trait::async_trait;
use caretaker_forge::issue_scout::{
    classify, normalize_comment, ActorKind, BeginnerReadiness, Binding, ClaimAction, ClaimEvent,
    ClaimSource, Coverage, IssueEvidence, IssueState, LinkRelation, LinkState, LinkedChange,
    PolicyState, ScoutResult, ScoutStatus, Snapshot,
};
use serde_json::Value;
use std::{collections::BTreeSet, time::Duration};

const MAX_BODY: usize = 1024 * 1024;
const PAGE_SIZE: usize = 20;
const MAX_PAGES: u16 = 2;
const MAX_CANDIDATES: usize = 4;
const MAX_REQUESTS: usize = 32;
const FRESH_SECONDS: u64 = 900;

/// This configuration must come from a reviewed server-owned catalog, never
/// from an untrusted request. The label must specifically identify ordinary
/// contribution work (not a generic bug, security or incident label).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CuratedRepo {
    pub catalog_scope: String,
    pub owner: String,
    pub name: String,
    pub repository_id: u64,
    pub ordinary_labels: Vec<String>,
    pub policy_observed_at: u64,
}

#[derive(Debug, Clone)]
pub struct Contribution {
    pub number: u64,
    pub url: String,
    pub title: String,
    pub result: ScoutResult,
}

/// The report covers only the bounded discovery window, not every issue or
/// every possible claim in a repository. Unknown is not an opportunity.
#[derive(Debug, Clone)]
pub struct Report {
    pub discovery: Coverage,
    pub contributions: Vec<Contribution>,
    catalog: CuratedRepo,
    observed_at: u64,
}

impl Report {
    /// Project a previously retrieved snapshot against the current reviewed
    /// catalog entry. This performs no upstream request. Only the host's
    /// operator scheduler can hold and replace a Report. Never deserialize
    /// an untrusted report or accept the current catalog from a public caller.
    pub fn readout(&self, current: &CuratedRepo, now: u64) -> Result<Value, ReadError> {
        if current != &self.catalog {
            return Err(ReadError::ScopeChanged);
        }
        if !catalog_valid(current, now)
            || now < self.observed_at
            || now - self.observed_at > FRESH_SECONDS
        {
            return Err(ReadError::Unavailable);
        }
        if self.discovery == Coverage::RateLimited {
            return Err(ReadError::RateLimited);
        }
        if self.discovery == Coverage::Unavailable {
            return Err(ReadError::Unavailable);
        }
        Ok(self.to_json())
    }
    /// Byte-integrity envelope for a server-owned published static snapshot.
    /// Hash the exact UTF-8 payload string. This is not a signature or a
    /// substitute for authenticated operator publication at the site origin.
    pub fn export(&self, current: &CuratedRepo, now: u64) -> Result<Value, ReadError> {
        use sha2::{Digest, Sha256};
        let payload = serde_json::to_string(&self.readout(current, now)?)
            .map_err(|_| ReadError::Unavailable)?;
        let sha256 = hex::encode(Sha256::digest(payload.as_bytes()));
        Ok(
            serde_json::json!({"schema":"caretaker.issue-scout-envelope.v1","payload":payload,"sha256":sha256}),
        )
    }
    /// Stable local readout. No raw provider messages or actor IDs are exposed.
    pub fn to_json(&self) -> Value {
        let discovery = match self.discovery {
            Coverage::Complete => "complete_bounded_window",
            Coverage::Partial => "partial",
            Coverage::RateLimited => "rate_limited",
            Coverage::Unavailable => "unavailable",
        };
        let contributions: Vec<Value> = self
            .contributions
            .iter()
            .map(|c| {
                let status = match c.result.status {
                    ScoutStatus::LikelyUnclaimed => "likely_unclaimed",
                    ScoutStatus::Unavailable => "unavailable",
                    ScoutStatus::Unknown => "unknown",
                    ScoutStatus::Excluded => "excluded",
                };
                let beginner = match c.result.beginner_readiness {
                    BeginnerReadiness::BeginnerEstimate => "beginner_estimate",
                    BeginnerReadiness::NotEstablished => "not_established",
                };
                serde_json::json!({"number":c.number,"url":c.url,"title":c.title,
                "status":status,"reason":c.result.reason.as_str(),
                "source_observed_at":c.result.source_observed_at,"beginner_readiness":beginner})
            })
            .collect();
        serde_json::json!({"schema":"caretaker.issue-scout.v1",
            "scope":"bounded_public_evidence_not_a_guarantee","discovery":discovery,
            "source":"github_public_rest","cohort":"ordinary_public_contribution",
            "policy_observed_at":self.catalog.policy_observed_at,
            "repository":format!("{}/{}",self.catalog.owner,self.catalog.name),
            "repository_id":self.catalog.repository_id,"observed_at":self.observed_at,
            "expires_at":self.observed_at.min(self.catalog.policy_observed_at).saturating_add(FRESH_SECONDS),
            "contributions":contributions})
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    InvalidCatalog,
    Unavailable,
    RateLimited,
    ScopeChanged,
}

pub struct PublicGitHubSource {
    client: reqwest::Client,
}

impl PublicGitHubSource {
    pub fn new() -> Result<Self, ReadError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("caretaker-scout/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| ReadError::Unavailable)?;
        Ok(Self { client })
    }

    /// Explicit bounded call. Service owner must apply its own shared quotas
    /// and select the catalog entry; do not mount directly as an open proxy.
    pub async fn read(&self, repo: &CuratedRepo) -> Result<Report, ReadError> {
        let now = chrono::Utc::now()
            .timestamp()
            .try_into()
            .map_err(|_| ReadError::Unavailable)?;
        let report = tokio::time::timeout(Duration::from_secs(30), collect(self, repo, now))
            .await
            .map_err(|_| ReadError::Unavailable)??;
        // Avoid returning old evidence from a stalled collection.
        let finished =
            u64::try_from(chrono::Utc::now().timestamp()).map_err(|_| ReadError::Unavailable)?;
        if finished < now || finished - now > FRESH_SECONDS {
            return Err(ReadError::Unavailable);
        }
        Ok(report)
    }
}

#[derive(Debug)]
struct Page {
    value: Value,
    next: bool,
}

#[async_trait]
trait Transport: Sync {
    async fn get(&self, path: &str) -> Result<Page, ReadError>;
}

#[async_trait]
impl Transport for PublicGitHubSource {
    async fn get(&self, path: &str) -> Result<Page, ReadError> {
        self.get_url(&format!("https://api.github.com{path}")).await
    }
}

impl PublicGitHubSource {
    // Private so only the fixed production origin or cfg(test) loopback can use it.
    async fn get_url(&self, url: &str) -> Result<Page, ReadError> {
        let mut res = self
            .client
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|_| ReadError::Unavailable)?;
        if res.status().as_u16() == 429
            || (res.status().as_u16() == 403
                && (res
                    .headers()
                    .get("x-ratelimit-remaining")
                    .and_then(|v| v.to_str().ok())
                    == Some("0")
                    || res.headers().contains_key("retry-after")))
        {
            return Err(ReadError::RateLimited);
        }
        if !res.status().is_success() || res.content_length().is_some_and(|n| n > MAX_BODY as u64) {
            return Err(ReadError::Unavailable);
        }
        // Use provider pagination as evidence, never follow provider URLs.
        let mut next = false;
        for value in res.headers().get_all("link") {
            let s = value.to_str().map_err(|_| ReadError::Unavailable)?;
            for link in s.split(',') {
                let (_, suffix) = link.trim().split_once('>').ok_or(ReadError::Unavailable)?;
                if !link.trim().starts_with('<') || !suffix.trim().starts_with(';') {
                    return Err(ReadError::Unavailable);
                }
                let rel = suffix
                    .split(';')
                    .map(str::trim)
                    .find_map(|part| {
                        part.strip_prefix("rel=\"")
                            .and_then(|r| r.strip_suffix('"'))
                    })
                    .ok_or(ReadError::Unavailable)?;
                if rel == "next" {
                    next = true;
                } else if !matches!(rel, "prev" | "first" | "last") {
                    return Err(ReadError::Unavailable);
                }
            }
        }
        let mut data = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|_| ReadError::Unavailable)? {
            if chunk.len() > MAX_BODY.saturating_sub(data.len()) {
                return Err(ReadError::Unavailable);
            }
            data.extend_from_slice(&chunk);
        }
        Ok(Page {
            value: serde_json::from_slice(&data).map_err(|_| ReadError::Unavailable)?,
            next,
        })
    }
}

fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn excluded(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    [
        "security",
        "vulnerab",
        "exploit",
        "cve-",
        "credential",
        "password",
        "private",
        "embargo",
        "reserved",
        "protected",
        "incident",
        "secret",
    ]
    .iter()
    .any(|w| s.contains(w))
}

fn catalog_valid(repo: &CuratedRepo, now: u64) -> bool {
    slug(&repo.owner)
        && slug(&repo.name)
        && repo.repository_id > 0
        && !repo.catalog_scope.is_empty()
        && repo.catalog_scope.len() <= 128
        && !repo.catalog_scope.chars().any(char::is_control)
        && !repo.ordinary_labels.is_empty()
        && repo.ordinary_labels.len() <= 16
        && repo.ordinary_labels.iter().all(|s| {
            !s.is_empty() && s.len() <= 100 && !s.chars().any(char::is_control) && !excluded(s)
        })
        && repo.policy_observed_at > 0
        && repo.policy_observed_at <= now
        && now - repo.policy_observed_at <= FRESH_SECONDS
}

fn verified_repo(value: &Value, repo: &CuratedRepo) -> bool {
    value["id"].as_u64() == Some(repo.repository_id)
        && value["private"].as_bool() == Some(false)
        && value["visibility"].as_str() == Some("public")
        && value["full_name"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(&format!("{}/{}", repo.owner, repo.name)))
}

struct Budget<'a, T> {
    source: &'a T,
    requests: usize,
    rate_limited: bool,
}
impl<T: Transport> Budget<'_, T> {
    async fn get(&mut self, path: &str) -> Result<Page, ReadError> {
        if self.rate_limited {
            return Err(ReadError::RateLimited);
        }
        if self.requests >= MAX_REQUESTS {
            return Err(ReadError::Unavailable);
        }
        self.requests += 1;
        let result = self.source.get(path).await;
        if matches!(result, Err(ReadError::RateLimited)) {
            self.rate_limited = true;
        }
        result
    }

    async fn pages(&mut self, path: &str) -> (Vec<Value>, u16, Coverage) {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut result = Vec::new();
        let mut pages = 0;
        for i in 1..=MAX_PAGES {
            let p = match self
                .get(&format!("{path}{sep}per_page={PAGE_SIZE}&page={i}"))
                .await
            {
                Ok(p) => p,
                Err(ReadError::RateLimited) => return (result, pages, Coverage::RateLimited),
                Err(_) => {
                    return (
                        result,
                        pages,
                        if pages == 0 {
                            Coverage::Unavailable
                        } else {
                            Coverage::Partial
                        },
                    )
                }
            };
            let Some(items) = p.value.as_array() else {
                return (result, pages, Coverage::Partial);
            };
            if items.len() > PAGE_SIZE {
                return (result, pages, Coverage::Partial);
            }
            pages += 1;
            result.extend(items.iter().cloned());
            if !p.next {
                // Missing pagination metadata on a full page is inconclusive.
                let coverage = if items.len() == PAGE_SIZE {
                    Coverage::Partial
                } else {
                    Coverage::Complete
                };
                return (result, pages, coverage);
            }
        }
        (result, pages, Coverage::Partial)
    }
}

fn epoch(v: &Value) -> Option<u64> {
    let t = chrono::DateTime::parse_from_rfc3339(v.as_str()?)
        .ok()?
        .timestamp();
    u64::try_from(t).ok().filter(|n| *n > 0)
}

#[derive(Debug, PartialEq, Eq)]
struct Issue {
    number: u64,
    id: u64,
    title: String,
    labels: BTreeSet<String>,
    created: u64,
    updated: u64,
    comments: u64,
    assigned: Vec<String>,
}

fn issue(v: &Value, repo: &CuratedRepo, base: &str, now: u64) -> Option<Issue> {
    if v.get("pull_request").is_some()
        || v["state"].as_str()? != "open"
        || v["locked"].as_bool()?
        || v["repository_url"].as_str()? != format!("https://api.github.com{base}")
    {
        return None;
    }
    let title = v["title"].as_str()?;
    let labels: BTreeSet<String> = v["labels"]
        .as_array()?
        .iter()
        .map(|v| v["name"].as_str().map(str::to_ascii_lowercase))
        .collect::<Option<_>>()?;
    // Positive curated label plus conservative exclusions. Never emit excluded
    // issue text or request its comments/timeline.
    if title.is_empty()
        || title.len() > 256
        || title.chars().any(char::is_control)
        || excluded(title)
        || labels.iter().any(|s| excluded(s))
        || !repo
            .ordinary_labels
            .iter()
            .any(|s| labels.contains(&s.to_ascii_lowercase()))
    {
        return None;
    }
    let created = epoch(&v["created_at"])?;
    let updated = epoch(&v["updated_at"])?;
    let number = v["number"].as_u64()?;
    let id = v["id"].as_u64()?;
    if created > updated || updated > now || number == 0 || id == 0 {
        return None;
    }
    let assigned = v["assignees"]
        .as_array()?
        .iter()
        .map(|a| a["id"].as_u64().filter(|n| *n > 0).map(|n| n.to_string()))
        .collect::<Option<Vec<_>>>()?;
    Some(Issue {
        number,
        id,
        title: title.into(),
        labels,
        created,
        updated,
        comments: v["comments"].as_u64()?,
        assigned,
    })
}

fn snapshot(
    binding: &Binding,
    channel: &str,
    observed_at: u64,
    pages: u16,
    coverage: Coverage,
) -> Snapshot {
    Snapshot {
        binding: binding.clone(),
        source_id: format!(
            "gh:{}:{}:{channel}:{observed_at}",
            binding.repository, binding.issue
        ),
        observed_at,
        pages,
        coverage,
    }
}

fn comments(
    rows: Vec<Value>,
    binding: &Binding,
    expected_count: u64,
    now: u64,
    created: u64,
    base: &str,
    number: u64,
    coverage: &mut Coverage,
) -> Vec<ClaimEvent> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let expected_url = format!("https://api.github.com{base}/issues/{number}");
    if rows.len() as u64 != expected_count && *coverage == Coverage::Complete {
        *coverage = Coverage::Partial;
    }
    for row in rows {
        let record = (|| {
            let id = row["id"].as_u64().filter(|n| *n > 0)?;
            let actor = row["user"]["id"].as_u64().filter(|n| *n > 0)?;
            let observed_at = epoch(&row["created_at"])?;
            let updated = epoch(&row["updated_at"])?;
            if row["issue_url"].as_str()? != expected_url
                || observed_at < created
                || observed_at > now
                || updated != observed_at
                || !seen.insert(id)
            {
                return None;
            }
            let actor_kind = match row["user"]["type"].as_str()? {
                "Bot" => ActorKind::Bot,
                "User" => {
                    if matches!(
                        row["author_association"].as_str(),
                        Some("OWNER" | "MEMBER" | "COLLABORATOR")
                    ) {
                        ActorKind::Maintainer
                    } else {
                        ActorKind::Human
                    }
                }
                _ => ActorKind::Unknown,
            };
            let body = row["body"].as_str()?;
            let action = normalize_comment(actor_kind, body);
            Some(ClaimEvent {
                binding: binding.clone(),
                source_id: format!("comment:{id}"),
                actor_id: actor.to_string(),
                actor_kind,
                source: ClaimSource::Comment,
                observed_at,
                action,
            })
        })();
        if let Some(record) = record {
            if record.action != ClaimAction::NonClaim {
                out.push(record);
            }
        } else if *coverage == Coverage::Complete {
            *coverage = Coverage::Partial;
        }
    }
    out
}

fn timeline(rows: Vec<Value>, binding: &Binding, coverage: &mut Coverage) -> Vec<LinkedChange> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for row in rows {
        let event = row["event"].as_str();
        match event {
            Some("cross-referenced" | "connected" | "disconnected" | "referenced" | "merged") => {
                // Public REST cannot establish every closing relationship,
                // nor private linked-change visibility. Never infer resolution.
                let id = row["node_id"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 100);
                if let Some(id) = id.filter(|s| seen.insert(s.to_string())) {
                    out.push(LinkedChange {
                        binding: binding.clone(),
                        source_id: format!("timeline:{id}"),
                        state: LinkState::Unknown,
                        relation: LinkRelation::Unknown,
                    });
                } else if *coverage == Coverage::Complete {
                    *coverage = Coverage::Partial;
                }
            }
            Some(
                "labeled" | "unlabeled" | "assigned" | "unassigned" | "commented" | "subscribed"
                | "unsubscribed" | "renamed" | "milestoned" | "demilestoned",
            ) => {}
            _ => {
                if *coverage == Coverage::Complete {
                    *coverage = Coverage::Partial;
                }
            }
        }
    }
    out
}

async fn collect<T: Transport>(
    source: &T,
    repo: &CuratedRepo,
    now: u64,
) -> Result<Report, ReadError> {
    if !catalog_valid(repo, now) {
        return Err(ReadError::InvalidCatalog);
    }
    let base = format!("/repos/{}/{}", repo.owner, repo.name);
    let mut http = Budget {
        source,
        requests: 0,
        rate_limited: false,
    };
    if !verified_repo(&http.get(&base).await?.value, repo) {
        return Err(ReadError::ScopeChanged);
    }
    let (rows, _, mut discovery) = http.pages(&format!("{base}/issues?state=open")).await;
    let mut contributions = Vec::new();
    let mut seen = BTreeSet::new();
    let mut candidates = 0;
    for row in rows {
        let Some(i) = issue(&row, repo, &base, now) else {
            continue;
        };
        if !seen.insert(i.number) {
            if discovery == Coverage::Complete {
                discovery = Coverage::Partial;
            }
            continue;
        }
        if candidates == MAX_CANDIDATES {
            if discovery == Coverage::Complete {
                discovery = Coverage::Partial;
            }
            break;
        }
        candidates += 1;
        let path = format!("{base}/issues/{}", i.number);
        let binding = Binding {
            tenant: repo.catalog_scope.clone(),
            provider: "github".into(),
            instance: "github.com".into(),
            repository: repo.repository_id.to_string(),
            issue: i.id.to_string(),
        };
        let (comment_rows, cp, mut cc) = http.pages(&format!("{path}/comments")).await;
        let (timeline_rows, tp, mut tc) = http.pages(&format!("{path}/timeline")).await;
        let claims = comments(
            comment_rows,
            &binding,
            i.comments,
            now,
            i.created,
            &base,
            i.number,
            &mut cc,
        );
        let links = timeline(timeline_rows, &binding, &mut tc);
        // Recheck public-visible issue after pagination; no output on changed
        // labels, identity, lock, content timestamp, counts or assignment.
        let recheck = match http.get(&path).await {
            Ok(p) => p.value,
            Err(e) => {
                discovery = if e == ReadError::RateLimited {
                    Coverage::RateLimited
                } else {
                    Coverage::Partial
                };
                continue;
            }
        };
        if issue(&recheck, repo, &base, now).as_ref() != Some(&i) {
            if discovery == Coverage::Complete {
                discovery = Coverage::Partial;
            }
            continue;
        }
        let evidence = IssueEvidence {
            binding: binding.clone(),
            issue: snapshot(&binding, "issue", now, 1, Coverage::Complete),
            comments: snapshot(&binding, "comments", now, cp, cc),
            timeline: snapshot(&binding, "timeline", now, tp, tc),
            policy: snapshot(
                &binding,
                "policy",
                repo.policy_observed_at,
                1,
                Coverage::Complete,
            ),
            state: IssueState::Open,
            created_at: i.created,
            policy_state: PolicyState::OrdinaryPublicContribution,
            assigned_actor_ids: i.assigned,
            beginner_hint: i.labels.contains("good first issue")
                || i.labels.contains("help wanted"),
            claims,
            links,
        };
        let result = classify(&evidence, now, FRESH_SECONDS);
        if result.status != ScoutStatus::Excluded {
            contributions.push(Contribution {
                number: i.number,
                url: format!(
                    "https://github.com/{}/{}/issues/{}",
                    repo.owner, repo.name, i.number
                ),
                title: i.title,
                result,
            });
        }
    }
    // A repository may be renamed or made private during enumeration. Drop
    // the entire report unless it is still the exact reviewed public repo.
    if !verified_repo(&http.get(&base).await?.value, repo) {
        return Err(ReadError::ScopeChanged);
    }
    Ok(Report {
        discovery,
        contributions,
        catalog: repo.clone(),
        observed_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{collections::VecDeque, sync::Mutex};
    struct Mock(Mutex<VecDeque<(String, Result<Page, ReadError>)>>);
    #[async_trait]
    impl Transport for Mock {
        async fn get(&self, path: &str) -> Result<Page, ReadError> {
            let (expected, response) = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected request");
            assert_eq!(path, expected);
            response
        }
    }
    fn page(value: Value) -> Result<Page, ReadError> {
        Ok(Page { value, next: false })
    }
    fn next(value: Value) -> Result<Page, ReadError> {
        Ok(Page { value, next: true })
    }
    const NOW: u64 = 1_800_000_000;
    const BASE: &str = "/repos/example/project";
    const LIST: &str = "/repos/example/project/issues?state=open&per_page=20&page=1";
    const COMMENTS: &str = "/repos/example/project/issues/3/comments?per_page=20&page=1";
    const TIMELINE: &str = "/repos/example/project/issues/3/timeline?per_page=20&page=1";
    const DETAIL: &str = "/repos/example/project/issues/3";
    // Real reqwest request/response parsing, on one loopback-only mock server.
    // The production Transport impl still fixes the origin to api.github.com.
    async fn real_http(response: String) -> Result<Page, ReadError> {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/fixture", server.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut req = Vec::new();
            let mut byte = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                assert!(req.len() < 8192);
                stream.read_exact(&mut byte).unwrap();
                req.push(byte[0]);
            }
            let req = String::from_utf8(req).unwrap().to_ascii_lowercase();
            assert!(req.starts_with("get /fixture http/1.1"));
            assert!(!req.contains("\r\nauthorization:"));
            assert!(req.contains("x-github-api-version: 2022-11-28"));
            stream.write_all(response.as_bytes()).unwrap();
        });
        let result = PublicGitHubSource::new().unwrap().get_url(&url).await;
        handle.join().unwrap();
        result
    }
    #[tokio::test]
    async fn wire_redirect_is_not_followed() {
        let res=real_http("HTTP/1.1 302 Found\r\nLocation: /unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()).await;
        assert_eq!(res.unwrap_err(), ReadError::Unavailable);
    }
    #[tokio::test]
    async fn wire_rate_limit_refused() {
        let res=real_http("HTTP/1.1 403 Forbidden\r\nX-RateLimit-Remaining: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()).await;
        assert_eq!(res.unwrap_err(), ReadError::RateLimited);
    }
    #[tokio::test]
    async fn wire_page_header_and_json() {
        let res=real_http("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nLink: <https://api.github.com/example?page=2>; rel=\"next\", <https://api.github.com/example?page=5>; rel=\"last\"\r\nConnection: close\r\n\r\n[]".into()).await.unwrap();
        assert!(res.next);
        assert_eq!(res.value, json!([]));
    }
    #[tokio::test]
    async fn wire_nonpublic_response_and_oversize_refused() {
        for s in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_BODY + 1
            ),
        ] {
            assert_eq!(real_http(s).await.unwrap_err(), ReadError::Unavailable);
        }
    }
    fn config() -> CuratedRepo {
        CuratedRepo {
            catalog_scope: "public-catalog".into(),
            owner: "example".into(),
            name: "project".into(),
            repository_id: 41,
            ordinary_labels: vec!["good first issue".into()],
            policy_observed_at: NOW - 1,
        }
    }
    fn repo() -> Value {
        json!({"id":41,"private":false,"visibility":"public","full_name":"example/project"})
    }
    fn issue_row(count: u64) -> Value {
        json!({
            "number":3,"id":300,"title":"Improve the guide","state":"open","locked":false,
            "repository_url":"https://api.github.com/repos/example/project",
            "labels":[{"name":"good first issue"}],"created_at":"2026-01-01T00:00:00Z",
            "updated_at":"2026-01-02T00:00:00Z","comments":count,"assignees":[]
        })
    }
    fn comment(body: &str) -> Value {
        json!({"id":25,"user":{"id":42,"type":"User"},
        "author_association":"CONTRIBUTOR","created_at":"2026-01-02T00:00:00Z",
        "updated_at":"2026-01-02T00:00:00Z","body":body,
        "issue_url":"https://api.github.com/repos/example/project/issues/3"})
    }
    async fn replay(
        rows: Vec<(&str, Result<Page, ReadError>)>,
        cfg: CuratedRepo,
    ) -> Result<Report, ReadError> {
        let m = Mock(Mutex::new(
            rows.into_iter().map(|(s, v)| (s.to_owned(), v)).collect(),
        ));
        let result = collect(&m, &cfg, NOW).await;
        assert!(
            m.0.lock().unwrap().is_empty(),
            "unconsumed expected source calls"
        );
        result
    }
    fn normal(
        i: Value,
        comments: Result<Page, ReadError>,
        timeline: Result<Page, ReadError>,
    ) -> Vec<(&'static str, Result<Page, ReadError>)> {
        vec![
            (BASE, page(repo())),
            (LIST, page(json!([i.clone()]))),
            (COMMENTS, comments),
            (TIMELINE, timeline),
            (DETAIL, page(i)),
            (BASE, page(repo())),
        ]
    }
    #[tokio::test]
    async fn fresh_ordinary_issue_without_known_claim() {
        let r = replay(
            normal(issue_row(0), page(json!([])), page(json!([]))),
            config(),
        )
        .await
        .unwrap();
        assert_eq!(r.discovery, Coverage::Complete);
        assert_eq!(r.contributions.len(), 1);
        assert_eq!(
            r.contributions[0].result.status,
            ScoutStatus::LikelyUnclaimed
        );
        assert_eq!(r.contributions[0].result.source_observed_at, Some(NOW - 1));
        assert_eq!(
            r.to_json()["contributions"][0]["status"],
            "likely_unclaimed"
        );
        assert_eq!(
            r.to_json()["contributions"][0]["source_observed_at"],
            NOW - 1
        );
    }
    #[tokio::test]
    async fn cached_projection_requires_current_exact_catalog_and_time() {
        let cfg = config();
        let r = replay(
            normal(issue_row(0), page(json!([])), page(json!([]))),
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(r.readout(&cfg, NOW).unwrap()["repository_id"], 41);
        assert_eq!(r.readout(&cfg, NOW).unwrap()["expires_at"], NOW + 899);
        let envelope = r.export(&cfg, NOW).unwrap();
        println!("ISSUE_SCOUT_TEST_ENVELOPE={envelope}");
        let payload = envelope["payload"].as_str().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(payload).unwrap(),
            r.readout(&cfg, NOW).unwrap()
        );
        use sha2::{Digest, Sha256};
        assert_eq!(
            envelope["sha256"],
            hex::encode(Sha256::digest(payload.as_bytes()))
        );
        assert_eq!(
            r.readout(&cfg, NOW + 900).unwrap_err(),
            ReadError::Unavailable
        );
        assert_eq!(
            r.readout(&cfg, NOW - 1).unwrap_err(),
            ReadError::Unavailable
        );
        let mut revised = cfg;
        revised.ordinary_labels = vec!["documentation".into()];
        assert_eq!(
            r.readout(&revised, NOW).unwrap_err(),
            ReadError::ScopeChanged
        );
    }
    #[tokio::test]
    async fn empty_observed_is_distinct_from_unavailable() {
        let cfg = config();
        let empty = replay(
            vec![
                (BASE, page(repo())),
                (LIST, page(json!([]))),
                (BASE, page(repo())),
            ],
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            empty.readout(&cfg, NOW).unwrap()["discovery"],
            "complete_bounded_window"
        );
        assert_eq!(
            empty.readout(&cfg, NOW).unwrap()["contributions"],
            json!([])
        );
        let unobserved = replay(
            vec![
                (BASE, page(repo())),
                (LIST, Err(ReadError::Unavailable)),
                (BASE, page(repo())),
            ],
            cfg.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            unobserved.readout(&cfg, NOW).unwrap_err(),
            ReadError::Unavailable
        );
    }
    #[tokio::test]
    async fn known_claim_not_opportunity() {
        let r = replay(
            normal(
                issue_row(1),
                page(json!([comment("I am working on this")])),
                page(json!([])),
            ),
            config(),
        )
        .await
        .unwrap();
        assert_eq!(r.contributions[0].result.status, ScoutStatus::Unavailable);
    }
    #[tokio::test]
    async fn rate_limit_never_free() {
        let r = replay(
            vec![
                (BASE, page(repo())),
                (LIST, page(json!([issue_row(0)]))),
                (COMMENTS, Err(ReadError::RateLimited)),
            ],
            config(),
        )
        .await;
        assert_eq!(r.unwrap_err(), ReadError::RateLimited);
    }
    #[tokio::test]
    async fn edited_or_missing_comment_unknown() {
        let mut changed = comment("I am working on this");
        changed["updated_at"] = json!("2026-01-03T00:00:00Z");
        for rows in [json!([changed]), json!([])] {
            let r = replay(normal(issue_row(1), page(rows), page(json!([]))), config())
                .await
                .unwrap();
            assert_eq!(r.contributions[0].result.status, ScoutStatus::Unknown);
        }
    }
    #[tokio::test]
    async fn unresolved_link_unknown() {
        let r = replay(
            normal(
                issue_row(0),
                page(json!([])),
                page(json!([{"event":"cross-referenced","node_id":"event_1"}])),
            ),
            config(),
        )
        .await
        .unwrap();
        assert_eq!(r.contributions[0].result.reason.as_str(), "ambiguous_link");
    }
    #[tokio::test]
    async fn page_bound_never_free() {
        let r = replay(
            vec![
                (BASE, page(repo())),
                (LIST, page(json!([issue_row(0)]))),
                (COMMENTS, next(json!([]))),
                (
                    "/repos/example/project/issues/3/comments?per_page=20&page=2",
                    next(json!([])),
                ),
                (TIMELINE, page(json!([]))),
                (DETAIL, page(issue_row(0))),
                (BASE, page(repo())),
            ],
            config(),
        )
        .await
        .unwrap();
        assert_eq!(r.contributions[0].result.status, ScoutStatus::Unknown);
    }
    #[tokio::test]
    async fn missing_link_on_full_page_inconclusive() {
        let m = Mock(Mutex::new(VecDeque::from([(
            COMMENTS.into(),
            page(json!(vec![Value::Null; 20])),
        )])));
        let mut b = Budget {
            source: &m,
            requests: 0,
            rate_limited: false,
        };
        let (rows, pages, coverage) = b.pages("/repos/example/project/issues/3/comments").await;
        assert_eq!((rows.len(), pages, coverage), (20, 1, Coverage::Partial));
    }
    #[tokio::test]
    async fn explicit_label_and_sensitive_exclusions() {
        let mut sensitive = issue_row(0);
        sensitive["title"] = json!("Security incident");
        let mut unlabeled = issue_row(0);
        unlabeled["labels"] = json!([]);
        let mut locked = issue_row(0);
        locked["locked"] = json!(true);
        let mut pr = issue_row(0);
        pr["pull_request"] = json!({});
        let r = replay(
            vec![
                (BASE, page(repo())),
                (LIST, page(json!([sensitive, unlabeled, locked, pr]))),
                (BASE, page(repo())),
            ],
            config(),
        )
        .await
        .unwrap();
        assert!(r.contributions.is_empty());
    }
    #[tokio::test]
    async fn private_or_wrong_repo_refused_before_discovery() {
        for (key, value) in [
            ("private", json!(true)),
            ("id", json!(999)),
            ("visibility", json!("internal")),
        ] {
            let mut other = repo();
            other[key] = value;
            assert_eq!(
                replay(vec![(BASE, page(other))], config())
                    .await
                    .unwrap_err(),
                ReadError::ScopeChanged
            );
        }
    }
    #[tokio::test]
    async fn changed_repo_drops_everything() {
        let mut rows = normal(issue_row(0), page(json!([])), page(json!([])));
        let mut changed = repo();
        changed["private"] = json!(true);
        rows.last_mut().unwrap().1 = page(changed);
        assert_eq!(
            replay(rows, config()).await.unwrap_err(),
            ReadError::ScopeChanged
        );
    }
    #[tokio::test]
    async fn changed_issue_scope_drops_row() {
        let mut rows = normal(issue_row(0), page(json!([])), page(json!([])));
        let mut changed = issue_row(0);
        changed["locked"] = json!(true);
        rows[4].1 = page(changed);
        let r = replay(rows, config()).await.unwrap();
        assert!(r.contributions.is_empty());
        assert_eq!(r.discovery, Coverage::Partial);
    }
    #[tokio::test]
    async fn stale_or_invalid_catalog_no_source_calls() {
        let mut c = config();
        c.policy_observed_at = NOW - 901;
        assert_eq!(
            replay(vec![], c).await.unwrap_err(),
            ReadError::InvalidCatalog
        );
        let mut c = config();
        c.owner = "../example".into();
        assert_eq!(
            replay(vec![], c).await.unwrap_err(),
            ReadError::InvalidCatalog
        );
    }
}

pub mod refresh;
