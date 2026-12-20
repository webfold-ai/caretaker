//! Posture module oracle: a stubbed SCM read for each check, red on the bad
//! state and green on the good, plus the honesty (unknown) and read-path tests.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use caretaker_ossf::posture::{
    evaluate, parse_next_link, parse_scopes, read_snapshot, valid_repository, PostureError, PostureHttp,
    PostureReply, PostureRow, PostureSnapshot, PostureStatus, CHECK_IDS, MAX_BODY_BYTES, MAX_MEMBER_PAGES,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Fixture {
    bad: PostureSnapshot,
    good: PostureSnapshot,
}

fn fixture(id: &str) -> Fixture {
    let path = format!("{}/tests/fixtures/posture/{id}.json", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn row<'a>(rows: &'a [PostureRow], id: &str) -> &'a PostureRow {
    rows.iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("no row {id}"))
}

#[test]
fn red_on_the_bad_state_green_on_the_good_state() {
    for id in CHECK_IDS {
        let f = fixture(id);
        let red_rows = evaluate(&f.bad);
        let red = row(&red_rows, id);
        assert_eq!(red.status, PostureStatus::Failed, "{id}: {}", red.proves);
        assert!(
            !red.proves.trim().is_empty(),
            "{id}: a failure names what it observed"
        );
        assert!(!red.evidence.is_null(), "{id}: a failure carries evidence");
        let green_rows = evaluate(&f.good);
        let green = row(&green_rows, id);
        assert_eq!(green.status, PostureStatus::Passed, "{id}: {}", green.proves);
    }
}

#[test]
fn every_row_is_read_only_and_self_describing() {
    for id in CHECK_IDS {
        for snapshot in [fixture(id).bad, fixture(id).good] {
            for row in evaluate(&snapshot) {
                row.validate().unwrap();
                assert!(!row.does_not_prove.trim().is_empty());
                assert!(!row.next_safe_step.trim().is_empty());
                assert!(!row.compliance.is_empty());
                assert_eq!(row.source.integration, "github");
                assert!(!row.source.endpoint.is_empty());
                assert!(row.source.time_window.is_some());
                assert!(!row.source.retrieved_at.is_empty());
            }
        }
    }
}

#[test]
fn missing_evidence_is_unknown_never_passed() {
    let snapshot = PostureSnapshot {
        org: "acme".to_string(),
        retrieved_at: "2026-12-20T00:00:00Z".to_string(),
        mfa_required: None,
        token_scopes: None,
        members: vec![caretaker_ossf::posture::MemberActivity {
            login: "alice".to_string(),
            last_active: None,
        }],
        members_truncated: false,
        repositories: vec![caretaker_ossf::posture::RepoSecurity {
            repository: "acme/svc".to_string(),
            secret_scanning: None,
            push_protection: None,
        }],
    };
    for row in evaluate(&snapshot) {
        assert_eq!(
            row.status,
            PostureStatus::Unknown,
            "{} must not pass on missing evidence",
            row.id
        );
    }
}

#[test]
fn no_repositories_or_members_is_unknown() {
    let snapshot = PostureSnapshot {
        org: "acme".to_string(),
        retrieved_at: "2026-12-20T00:00:00Z".to_string(),
        mfa_required: Some(true),
        token_scopes: Some(vec!["read:org".to_string()]),
        members: Vec::new(),
        members_truncated: false,
        repositories: Vec::new(),
    };
    let rows = evaluate(&snapshot);
    assert_eq!(row(&rows, "scm-inactive-members").status, PostureStatus::Unknown);
    assert_eq!(row(&rows, "scm-secret-scanning").status, PostureStatus::Unknown);
    assert_eq!(row(&rows, "scm-mfa-required").status, PostureStatus::Passed);
}

struct Fake {
    replies: BTreeMap<String, PostureReply>,
    seen: Mutex<Vec<String>>,
}

#[async_trait]
impl PostureHttp for Fake {
    async fn get(&self, path: &str) -> Result<PostureReply, PostureError> {
        self.seen.lock().unwrap().push(path.to_string());
        self.replies
            .get(path)
            .cloned()
            .ok_or_else(|| PostureError::Invalid(format!("no stub for {path}")))
    }
}

fn reply(body: Value) -> PostureReply {
    PostureReply {
        body,
        scopes: None,
        next: None,
    }
}

#[tokio::test]
async fn read_snapshot_reads_only_gets_and_builds_the_facts() {
    let mut replies = BTreeMap::new();
    replies.insert(
        "/orgs/acme".to_string(),
        PostureReply {
            body: json!({"login": "acme", "two_factor_requirement_enabled": true}),
            scopes: Some(vec!["read:org".to_string()]),
            next: None,
        },
    );
    replies.insert(
        "/orgs/acme/members?per_page=100".to_string(),
        reply(json!([{"login": "alice"}, {"login": "bob"}])),
    );
    replies.insert(
        "/users/alice/events/public?per_page=1".to_string(),
        reply(json!([{"type": "PushEvent", "created_at": "2026-12-19T00:00:00Z"}])),
    );
    replies.insert(
        "/users/bob/events/public?per_page=1".to_string(),
        reply(json!([])),
    );
    replies.insert(
        "/repos/acme/svc".to_string(),
        reply(json!({"security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "disabled"}
        }})),
    );
    let fake = Fake {
        replies,
        seen: Mutex::new(Vec::new()),
    };
    let repos = vec!["acme/svc".to_string()];
    let snapshot = read_snapshot(&fake, "acme", &repos, "2026-12-20T00:00:00Z")
        .await
        .unwrap();

    assert_eq!(snapshot.mfa_required, Some(true));
    assert_eq!(snapshot.token_scopes, Some(vec!["read:org".to_string()]));
    assert_eq!(snapshot.members.len(), 2);
    assert_eq!(
        snapshot.members[0].last_active.as_deref(),
        Some("2026-12-19T00:00:00Z")
    );
    assert_eq!(snapshot.members[1].last_active, None);
    assert_eq!(snapshot.repositories[0].secret_scanning, Some(true));
    assert_eq!(snapshot.repositories[0].push_protection, Some(false));

    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 5);
    assert!(seen.iter().all(|p| p.starts_with('/')));
    assert!(seen
        .iter()
        .all(|p| !p.contains("token") && !p.contains("secret=")));

    // The disabled push protection turns the secret-scanning check red.
    let rows = evaluate(&snapshot);
    assert_eq!(row(&rows, "scm-secret-scanning").status, PostureStatus::Failed);
    // bob has no public event: unknown, not "active" and not "inactive".
    assert_eq!(row(&rows, "scm-inactive-members").status, PostureStatus::Unknown);
}

#[test]
fn a_bad_repository_or_org_is_refused_before_any_read() {
    let fake = Fake {
        replies: BTreeMap::new(),
        seen: Mutex::new(Vec::new()),
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let err = rt
        .block_on(read_snapshot(&fake, "acme/evil", &[], "2026-12-20T00:00:00Z"))
        .unwrap_err();
    assert!(err.to_string().contains("GitHub login"), "{err}");
    assert!(fake.seen.lock().unwrap().is_empty());
    assert!(!valid_repository("acme"));
    assert!(valid_repository("acme/svc-name"));
}

#[tokio::test]
async fn member_pages_are_followed() {
    let mut replies = BTreeMap::new();
    replies.insert(
        "/orgs/acme".to_string(),
        reply(json!({"two_factor_requirement_enabled": true})),
    );
    replies.insert(
        "/orgs/acme/members?per_page=100".to_string(),
        PostureReply {
            body: json!([{"login": "alice"}]),
            scopes: None,
            next: Some("/orgs/acme/members?per_page=100&page=2".to_string()),
        },
    );
    replies.insert(
        "/orgs/acme/members?per_page=100&page=2".to_string(),
        PostureReply {
            body: json!([{"login": "bob"}]),
            scopes: None,
            next: None,
        },
    );
    replies.insert(
        "/users/alice/events/public?per_page=1".to_string(),
        reply(json!([{"created_at": "2026-12-19T00:00:00Z"}])),
    );
    replies.insert(
        "/users/bob/events/public?per_page=1".to_string(),
        reply(json!([{"created_at": "2026-12-18T00:00:00Z"}])),
    );
    let fake = Fake {
        replies,
        seen: Mutex::new(Vec::new()),
    };
    let snapshot = read_snapshot(&fake, "acme", &[], "2026-12-20T00:00:00Z")
        .await
        .unwrap();
    let logins: Vec<&str> = snapshot.members.iter().map(|m| m.login.as_str()).collect();
    assert_eq!(logins, vec!["alice", "bob"], "the second page is read");
    assert!(!snapshot.members_truncated);
    let seen = fake.seen.lock().unwrap().clone();
    assert!(seen.iter().any(|p| p.contains("page=2")), "{seen:?}");
}

#[tokio::test]
async fn a_more_than_cap_member_read_is_truncated_and_never_passes() {
    // Every page says there is another: the page cap is hit.
    let mut replies = BTreeMap::new();
    replies.insert(
        "/orgs/acme".to_string(),
        reply(json!({"two_factor_requirement_enabled": true})),
    );
    for page in 1..=MAX_MEMBER_PAGES + 1 {
        let path = if page == 1 {
            "/orgs/acme/members?per_page=100".to_string()
        } else {
            format!("/orgs/acme/members?per_page=100&page={page}")
        };
        replies.insert(
            path,
            PostureReply {
                body: json!([{"login": format!("user{page}")}]),
                scopes: None,
                next: Some(format!("/orgs/acme/members?per_page=100&page={}", page + 1)),
            },
        );
    }
    for page in 1..=MAX_MEMBER_PAGES {
        replies.insert(
            format!("/users/user{page}/events/public?per_page=1"),
            reply(json!([{"created_at": "2026-12-19T00:00:00Z"}])),
        );
    }
    let fake = Fake {
        replies,
        seen: Mutex::new(Vec::new()),
    };
    let snapshot = read_snapshot(&fake, "acme", &[], "2026-12-20T00:00:00Z")
        .await
        .unwrap();
    assert!(
        snapshot.members_truncated,
        "a remaining page is recorded, not dropped"
    );
    let rows = evaluate(&snapshot);
    assert_eq!(
        row(&rows, "scm-inactive-members").status,
        PostureStatus::Unknown,
        "an incomplete member read must never pass"
    );
}

#[test]
fn next_links_are_parsed_to_paths_only() {
    let header = "<https://api.github.com/orgs/acme/members?per_page=100&page=2>; rel=\"next\", <https://api.github.com/orgs/acme/members?per_page=100&page=9>; rel=\"last\"";
    assert_eq!(
        parse_next_link(header).as_deref(),
        Some("/orgs/acme/members?per_page=100&page=2")
    );
    assert_eq!(parse_next_link("<https://api.github.com/x>; rel=\"prev\""), None);
    assert_eq!(parse_next_link(""), None);
}

#[test]
fn scopes_are_split_and_bounded() {
    assert_eq!(
        parse_scopes("repo, read:org ,workflow"),
        vec!["repo", "read:org", "workflow"]
    );
    assert!(parse_scopes("").is_empty());
    assert!(parse_scopes(&"x".repeat(200)).is_empty());
    assert_eq!(MAX_BODY_BYTES, 1024 * 1024);
}
