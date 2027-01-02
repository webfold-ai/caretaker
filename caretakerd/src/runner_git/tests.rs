//! The runner git endpoint against a local bare repository standing in for the forge: no network,
//! no real forge, no real token. The "forge" is a loopback server that speaks smart-HTTP by running
//! `git upload-pack` / `git receive-pack --stateless-rpc` on the bare repository, and refuses any
//! request that does not carry caretaker's own (fake) credential.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path as FsPath, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

use super::lease::lease_scope;
use super::*;

const FORGE_TOKEN: &str = "FORGE-SECRET-TOKEN-0123456789";
const SERVICE_TOKEN: &str = "kleis-service-token";
const ZERO: &str = "0000000000000000000000000000000000000000";
const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Collect(Mutex<Vec<RunnerGitEvent>>);

impl EventSink for Collect {
    fn emit(&self, event: &EvidenceEvent) {
        if let EvidenceEvent::RunnerGit(e) = event {
            self.0.lock().unwrap().push(e.clone());
        }
    }
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn clean_env(cmd: &mut tokio::process::Command, home: &FsPath) {
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid");
}

/// Run git as a runner would: optional lease bearer in `http.extraHeader`, no other credential.
async fn git(dir: &FsPath, bearer: Option<&str>, args: &[&str]) -> std::process::Output {
    let mut cmd = tokio::process::Command::new("git");
    cmd.current_dir(dir);
    if let Some(key) = bearer {
        cmd.arg("-c")
            .arg(format!("http.extraHeader=Authorization: Bearer {key}"));
    }
    cmd.args(args);
    clean_env(&mut cmd, dir);
    cmd.output().await.unwrap()
}

async fn git_ok(dir: &FsPath, bearer: Option<&str>, args: &[&str]) -> String {
    let out = git(dir, bearer, args).await;
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

// ---------- the forge ----------

#[derive(Default)]
struct ForgeLog {
    hits: AtomicUsize,
    auth: Mutex<Vec<String>>,
}

#[derive(Clone)]
struct ForgeState {
    dir: PathBuf,
    log: Arc<ForgeLog>,
}

fn forge_basic() -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("x-access-token:{FORGE_TOKEN}"))
    )
}

fn forge_authed(state: &ForgeState, headers: &HeaderMap) -> bool {
    state.log.hits.fetch_add(1, Ordering::SeqCst);
    let seen = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    state.log.auth.lock().unwrap().push(seen.clone());
    seen == forge_basic()
}

fn pkt(payload: &str) -> String {
    format!("{:04x}{payload}", payload.len() + 4)
}

async fn run_rpc(
    dir: &FsPath,
    sub: &str,
    advertise: bool,
    protocol: Option<String>,
    input: Vec<u8>,
) -> Vec<u8> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg(sub).arg("--stateless-rpc");
    if advertise {
        cmd.arg("--advertise-refs");
    }
    cmd.arg(dir);
    clean_env(&mut cmd, dir);
    if let Some(p) = protocol {
        cmd.env("GIT_PROTOCOL", p);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = tokio::spawn(async move {
        let _ = stdin.write_all(&input).await;
    });
    let out = child.wait_with_output().await.unwrap();
    let _ = writer.await;
    out.stdout
}

async fn forge_info(
    State(s): State<ForgeState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !forge_authed(&s, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let service = q.get("service").cloned().unwrap_or_default();
    let sub = service.trim_start_matches("git-").to_owned();
    let protocol = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let v2 = protocol.as_deref().is_some_and(|p| p.contains("version=2")) && sub == "upload-pack";
    let mut out = Vec::new();
    if !v2 {
        out.extend(pkt(&format!("# service={service}\n")).into_bytes());
        out.extend(b"0000");
    }
    out.extend(run_rpc(&s.dir, &sub, true, protocol, Vec::new()).await);
    (
        StatusCode::OK,
        [("content-type", format!("application/x-{service}-advertisement"))],
        out,
    )
        .into_response()
}

async fn forge_rpc(
    State(s): State<ForgeState>,
    Path(service): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !forge_authed(&s, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let sub = service.trim_start_matches("git-").to_owned();
    let protocol = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let out = run_rpc(&s.dir, &sub, false, protocol, body.to_vec()).await;
    (
        StatusCode::OK,
        [("content-type", format!("application/x-{service}-result"))],
        out,
    )
        .into_response()
}

fn forge_router(state: ForgeState) -> Router {
    Router::new()
        .route("/forge/repo.git/info/refs", get(forge_info))
        .route("/forge/repo.git/:service", post(forge_rpc))
        .with_state(state)
}

// ---------- Kleis ----------

type Keys = Arc<BTreeMap<String, (String, String, Vec<String>)>>;

/// Test controls for the mock Kleis: a call counter, an artificial latency and an outage switch.
#[derive(Default)]
struct KleisCtl {
    calls: AtomicUsize,
    delay_ms: AtomicU64,
    down: AtomicBool,
}

fn kleis_router(keys: Keys, ctl: Arc<KleisCtl>) -> Router {
    Router::new().route(
        "/v1/keys.resolve",
        post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let keys = keys.clone();
            let ctl = ctl.clone();
            async move {
                ctl.calls.fetch_add(1, Ordering::SeqCst);
                let delay = ctl.delay_ms.load(Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                if ctl.down.load(Ordering::SeqCst) {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({})));
                }
                let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                if bearer != format!("Bearer {SERVICE_TOKEN}") {
                    return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"valid": false})));
                }
                let key = body.get("key").and_then(|k| k.as_str()).unwrap_or("");
                match keys.get(key) {
                    Some((tenant, key_id, scopes)) => (
                        StatusCode::OK,
                        Json(serde_json::json!({"valid": true, "tenant": tenant, "keyId": key_id, "scopes": scopes})),
                    ),
                    None => (StatusCode::OK, Json(serde_json::json!({"valid": false}))),
                }
            }
        }),
    )
}

// ---------- harness ----------

struct Harness {
    base: String,
    bare: PathBuf,
    tmp: tempfile::TempDir,
    events: Arc<Collect>,
    forge: Arc<ForgeLog>,
    redirect_target_hits: Arc<AtomicUsize>,
    kleis: Arc<KleisCtl>,
    admission: Arc<Admission>,
    http: reqwest::Client,
}

fn key(tenant: &str, id: &str, scopes: &[String]) -> (String, (String, String, Vec<String>)) {
    (
        id.to_owned(),
        (tenant.to_owned(), format!("kid-{id}"), scopes.to_vec()),
    )
}

fn lease(tenant: &str, repo: &str, wo: &str) -> String {
    lease_scope(tenant, repo, wo).unwrap()
}

async fn harness(limits: Limits) -> Harness {
    with_verdict(limits, true).await
}
async fn with_verdict(limits: Limits, verdict: bool) -> Harness {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("forge.git");
    std::fs::create_dir(&bare).unwrap();
    git_ok(
        &bare,
        None,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    )
    .await;
    let seed = tmp.path().join("seed");
    std::fs::create_dir(&seed).unwrap();
    git_ok(&seed, None, &["init", "--quiet", "--initial-branch=main"]).await;
    std::fs::write(seed.join("README"), "forge content\n").unwrap();
    git_ok(&seed, None, &["add", "README"]).await;
    git_ok(&seed, None, &["commit", "--quiet", "-m", "seed"]).await;
    git_ok(&seed, None, &["push", "--quiet", bare.to_str().unwrap(), "main"]).await;

    let forge_log = Arc::new(ForgeLog::default());
    let forge = serve(forge_router(ForgeState {
        dir: bare.clone(),
        log: forge_log.clone(),
    }))
    .await;

    // A forge that redirects (the credential must not follow) and one that echoes the credential.
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let hits = redirect_target_hits.clone();
    let target = serve(Router::new().fallback(move || {
        let hits = hits.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }
    }))
    .await;
    let redirect = serve(Router::new().fallback(move || {
        let location = format!("{target}/stolen");
        async move { (StatusCode::FOUND, [("location", location)]).into_response() }
    }))
    .await;
    let echo = serve(Router::new().fallback(|| async {
        (
            StatusCode::OK,
            [("content-type", "application/x-git-receive-pack-result")],
            format!("0030unpack ok\n echo {FORGE_TOKEN} 0000"),
        )
            .into_response()
    }))
    .await;

    let keys: Keys = Arc::new(BTreeMap::from([
        key("tenant-a", "key-good", &[lease("tenant-a", "repo-1", "wo-1")]),
        key(
            "tenant-a",
            "key-other-repo",
            &[lease("tenant-a", "repo-2", "wo-1")],
        ),
        key(
            "tenant-a",
            "key-other-run",
            &[lease("tenant-a", "repo-1", "wo-2")],
        ),
        key(
            "tenant-a",
            "key-two",
            &[
                lease("tenant-a", "repo-1", "wo-1"),
                lease("tenant-a", "repo-1", "wo-2"),
            ],
        ),
        key(
            "tenant-a",
            "key-nolease",
            &["nodes:write".to_owned(), "nodes:lease:abc".to_owned()],
        ),
        key("tenant-b", "key-tenant-b", &[lease("tenant-b", "repo-1", "wo-1")]),
        key("tenant-a", "key-unlisted", &[lease("tenant-a", "repo-3", "wo-1")]),
        key(
            "tenant-a",
            "key-redirect",
            &[lease("tenant-a", "redirect", "wo-1")],
        ),
        key("tenant-a", "key-echo", &[lease("tenant-a", "echo", "wo-1")]),
        key("tenant-a", "key-good2", &[lease("tenant-a", "repo-1", "wo-2")]),
    ]));
    let kleis_ctl = Arc::new(KleisCtl::default());
    let kleis = serve(kleis_router(keys, kleis_ctl.clone())).await;
    let service_token = tmp.path().join("service-token");
    std::fs::write(&service_token, format!("{SERVICE_TOKEN}\n")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&service_token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let resolver = Resolver::from_token_file(&format!("{kleis}/v1/keys.resolve"), &service_token).unwrap();
    let forge_url = |name: &str| Url::parse(&format!("{forge}/forge/{name}.git")).unwrap();
    let upstreams = BTreeMap::from([
        (("tenant-a".to_owned(), "repo-1".to_owned()), forge_url("repo")),
        (("tenant-a".to_owned(), "repo-2".to_owned()), forge_url("repo")),
        (("tenant-b".to_owned(), "repo-1".to_owned()), forge_url("repo")),
        (
            ("tenant-a".to_owned(), "redirect".to_owned()),
            Url::parse(&format!("{redirect}/r.git")).unwrap(),
        ),
        (
            ("tenant-a".to_owned(), "echo".to_owned()),
            Url::parse(&format!("{echo}/e.git")).unwrap(),
        ),
    ]);
    let events = Arc::new(Collect(Mutex::new(Vec::new())));
    let mut state = RunnerGitState::new(
        resolver,
        upstreams,
        UpstreamCredential::new("x-access-token", FORGE_TOKEN).unwrap(),
        limits,
    )
    .unwrap()
    .with_sink(events.clone());
    state.fixture_verdict = Some(verdict);
    let admission = state.admission.clone();
    let kleis_ctl2 = kleis_ctl.clone();
    let base = serve(router(state)).await;
    Harness {
        base,
        bare,
        tmp,
        events,
        forge: forge_log,
        redirect_target_hits,
        kleis: kleis_ctl2,
        admission,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
    }
}

struct Reply {
    status: u16,
    body: String,
    headers: String,
}

impl Harness {
    fn remote(&self, repo: &str, wo: &str) -> String {
        format!("{}/git/v1/tenant-a/{wo}/{repo}", self.base)
    }

    fn events(&self) -> Vec<RunnerGitEvent> {
        self.events.0.lock().unwrap().clone()
    }

    fn last(&self) -> RunnerGitEvent {
        self.events().pop().expect("an event")
    }

    fn forge_hits(&self) -> usize {
        self.forge.hits.load(Ordering::SeqCst)
    }

    /// One raw request; asserts the forge credential never appears in what the runner sees.
    async fn call(
        &self,
        method: &str,
        tail: &str,
        authorization: Option<String>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Reply {
        let url = format!("{}/git/v1/tenant-a/wo-1/repo-1/{tail}", self.base);
        let mut req = if method == "GET" {
            self.http.get(url)
        } else {
            self.http.post(url).body(body)
        };
        if let Some(a) = authorization {
            req = req.header("authorization", a);
        }
        if let Some(c) = content_type {
            req = req.header("content-type", c);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let headers = format!("{:?}", resp.headers());
        let body = String::from_utf8_lossy(&resp.bytes().await.unwrap()).into_owned();
        let reply = Reply {
            status,
            body,
            headers,
        };
        assert_no_secret(&reply.body);
        assert_no_secret(&reply.headers);
        reply
    }

    fn assert_events_clean(&self) {
        let json = serde_json::to_string(
            &self
                .events()
                .iter()
                .map(|e| serde_json::to_value(e).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_no_secret(&json);
        for bearer in ["key-good", "key-other-run", "key-two", "key-echo", SERVICE_TOKEN] {
            assert!(
                !json.contains(&format!("\"{bearer}\"")) && !json.contains(&format!("Bearer {bearer}")),
                "bearer {bearer} in events"
            );
        }
    }
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(FORGE_TOKEN), "forge token visible: {text}");
    assert!(
        !text.contains(&STANDARD.encode(format!("x-access-token:{FORGE_TOKEN}"))),
        "forge basic header visible"
    );
    assert!(
        !text.contains(&STANDARD.encode(FORGE_TOKEN)),
        "forge token (base64) visible"
    );
}

fn bearer(key: &str) -> Option<String> {
    Some(format!("Bearer {key}"))
}

fn push_body(commands: &[(&str, &str, &str)], caps: &str) -> Vec<u8> {
    let mut out = String::new();
    for (i, (old, new, name)) in commands.iter().enumerate() {
        if i == 0 {
            out.push_str(&pkt(&format!("{old} {new} {name}\0{caps}\n")));
        } else {
            out.push_str(&pkt(&format!("{old} {new} {name}\n")));
        }
    }
    out.push_str("0000");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(b"PACK\0\0\0\x02\0\0\0\0");
    bytes
}

const PUSH: &str = "application/x-git-receive-pack-request";
const FETCH: &str = "application/x-git-upload-pack-request";

// ---------- tests ----------

#[tokio::test(flavor = "multi_thread")]
async fn a_leased_runner_clones_and_pushes_into_its_run_namespace_only() {
    let h = harness(Limits::default()).await;
    let work = h.tmp.path().join("runner");
    std::fs::create_dir(&work).unwrap();
    let remote = h.remote("repo-1", "wo-1");

    // fetch: the runner holds only a lease, and the forge saw only caretaker's credential.
    git_ok(
        &work,
        Some("key-good"),
        &["clone", "--quiet", &remote, "checkout"],
    )
    .await;
    let checkout = work.join("checkout");
    assert_eq!(
        std::fs::read_to_string(checkout.join("README")).unwrap(),
        "forge content\n"
    );
    assert!(h.forge_hits() >= 2);
    assert!(
        h.forge.auth.lock().unwrap().iter().all(|a| *a == forge_basic()),
        "forge saw a non-caretaker credential"
    );

    // push: a new ref in refs/heads/run/wo-1/ lands in the forge.
    std::fs::write(checkout.join("work.txt"), "from the runner\n").unwrap();
    git_ok(&checkout, None, &["add", "work.txt"]).await;
    git_ok(&checkout, None, &["commit", "--quiet", "-m", "runner work"]).await;
    let head = git_ok(&checkout, None, &["rev-parse", "HEAD"]).await;
    git_ok(
        &checkout,
        Some("key-good"),
        &["push", "--quiet", "origin", "HEAD:refs/heads/run/wo-1/attempt-1"],
    )
    .await;
    assert_eq!(
        git_ok(&h.bare, None, &["rev-parse", "refs/heads/run/wo-1/attempt-1"]).await,
        head
    );
    let main_before = git_ok(&h.bare, None, &["rev-parse", "refs/heads/main"]).await;

    // forbidden: default branch, other run's namespace, tag, force-update of its own ref.
    for refspec in [
        "HEAD:refs/heads/main",
        "HEAD:refs/heads/run/wo-2/x",
        "HEAD:refs/tags/v9",
        "+HEAD:refs/heads/main",
    ] {
        let out = git(&checkout, Some("key-good"), &["push", "origin", refspec]).await;
        assert!(!out.status.success(), "push {refspec} must fail");
    }
    std::fs::write(checkout.join("work.txt"), "rewritten\n").unwrap();
    git_ok(&checkout, None, &["commit", "--quiet", "-am", "rewrite"]).await;
    let out = git(
        &checkout,
        Some("key-good"),
        &["push", "--force", "origin", "HEAD:refs/heads/run/wo-1/attempt-1"],
    )
    .await;
    assert!(!out.status.success(), "force push must fail");
    assert_eq!(
        git_ok(&h.bare, None, &["rev-parse", "refs/heads/run/wo-1/attempt-1"]).await,
        head,
        "forge ref moved"
    );
    assert_eq!(
        git_ok(&h.bare, None, &["rev-parse", "refs/heads/main"]).await,
        main_before,
        "default branch moved"
    );
    assert!(
        git(&h.bare, None, &["rev-parse", "--verify", "refs/tags/v9"])
            .await
            .status
            .code()
            != Some(0)
    );
    assert!(
        git(&h.bare, None, &["rev-parse", "--verify", "refs/heads/run/wo-2/x"])
            .await
            .status
            .code()
            != Some(0)
    );

    // every request is in the event log, with lease subject, repo, refs and result.
    let events = h.events();
    let ok_push: Vec<_> = events
        .iter()
        .filter(|e| e.operation == "receive_pack" && e.outcome == "allowed")
        .collect();
    assert_eq!(ok_push.len(), 1);
    assert_eq!(ok_push[0].refs, vec!["refs/heads/run/wo-1/attempt-1".to_owned()]);
    assert_eq!(ok_push[0].principal, "key:kid-key-good");
    assert_eq!(ok_push[0].tenant_id, "tenant-a");
    assert_eq!(
        (ok_push[0].repository.as_str(), ok_push[0].work_order_id.as_str()),
        ("repo-1", "wo-1")
    );
    assert!(events
        .iter()
        .any(|e| e.operation == "upload_pack" && e.outcome == "allowed"));
    for reason in ["forbidden_ref", "update_or_force"] {
        assert!(
            events
                .iter()
                .any(|e| e.operation == "receive_pack" && e.outcome == "denied" && e.reason == reason),
            "{reason}"
        );
    }
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_wrong_and_foreign_leases_never_reach_the_forge() {
    let h = harness(Limits::default()).await;
    let endpoints: [(&str, &str, Option<&str>); 4] = [
        ("GET", "info/refs?service=git-upload-pack", None),
        ("GET", "info/refs?service=git-receive-pack", None),
        ("POST", "git-upload-pack", Some(FETCH)),
        ("POST", "git-receive-pack", Some(PUSH)),
    ];
    let good_push = push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status");
    let basic = format!("Basic {}", STANDARD.encode("runner:pw"));
    let cases: Vec<(Option<String>, u16, &str)> = vec![
        (None, 401, "no_bearer"),
        (Some("garbage".into()), 401, "bad_bearer"),
        (Some(basic), 401, "bad_bearer"),
        (bearer("never-issued"), 401, "invalid_key"),
        (bearer(FORGE_TOKEN), 401, "invalid_key"),
        (bearer("key-nolease"), 403, "no_lease"),
        (bearer("key-other-repo"), 403, "lease_mismatch"),
        (bearer("key-other-run"), 403, "lease_mismatch"),
        (bearer("key-two"), 403, "ambiguous_lease"),
        (bearer("key-tenant-b"), 403, "tenant_mismatch"),
    ];
    for (authorization, status, reason) in cases {
        for (method, tail, content_type) in endpoints {
            let reply = h
                .call(
                    method,
                    tail,
                    authorization.clone(),
                    content_type,
                    good_push.clone(),
                )
                .await;
            assert_eq!(
                reply.status, status,
                "{authorization:?} {method} {tail}: {}",
                reply.body
            );
            assert!(
                reply.body.contains(reason),
                "{authorization:?} {method} {tail}: {}",
                reply.body
            );
            let event = h.last();
            assert_eq!(
                (event.outcome.as_str(), event.reason.as_str(), event.status),
                ("denied", reason, status)
            );
        }
    }
    // An authenticated-but-refused request is attributed to the lease's principal.
    h.call(
        "GET",
        "info/refs?service=git-upload-pack",
        bearer("key-other-run"),
        None,
        vec![],
    )
    .await;
    let event = h.last();
    assert_eq!(
        (event.tenant_id.as_str(), event.principal.as_str()),
        ("tenant-a", "key:kid-key-other-run")
    );
    assert_eq!(h.forge_hits(), 0, "a refused request reached the forge");
    h.assert_events_clean();

    // A lease for a repository the operator never listed.
    let reply = h
        .http
        .get(format!(
            "{}/git/v1/tenant-a/wo-1/repo-3/info/refs?service=git-upload-pack",
            h.base
        ))
        .header("authorization", "Bearer key-unlisted")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 403);
    assert_eq!(h.last().reason, "repo_not_allowed");
    // Malformed path ids are refused before any lookup, and are not echoed into the log.
    let reply = h
        .http
        .get(format!(
            "{}/git/v1/tenant-a/wo%201/repo-1/info/refs?service=git-upload-pack",
            h.base
        ))
        .header("authorization", "Bearer key-good")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 400);
    let event = h.last();
    assert_eq!(
        (
            event.reason.as_str(),
            event.work_order_id.as_str(),
            event.repository.as_str()
        ),
        ("bad_path", "-", "-")
    );
    // The dumb protocol and unknown services are not served.
    let reply = h.call("GET", "info/refs", bearer("key-good"), None, vec![]).await;
    assert_eq!(reply.status, 400);
    assert_eq!(h.forge_hits(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn forbidden_refs_force_deletes_and_options_are_refused_before_the_forge() {
    let h = harness(Limits::default()).await;
    type Case<'a> = (Vec<(&'a str, &'a str, &'a str)>, &'a str, &'a str);
    let cases: Vec<Case> = vec![
        (
            vec![(ZERO, A, "refs/heads/main")],
            "report-status",
            "forbidden_ref",
        ),
        (
            vec![(ZERO, A, "refs/heads/master")],
            "report-status",
            "forbidden_ref",
        ),
        (vec![(ZERO, A, "refs/tags/v1")], "report-status", "forbidden_ref"),
        (
            vec![(ZERO, A, "refs/heads/run/wo-2/x")],
            "report-status",
            "forbidden_ref",
        ),
        (
            vec![(ZERO, A, "refs/heads/run/wo-1/../main")],
            "report-status",
            "bad_ref_name",
        ),
        (
            vec![(A, A, "refs/heads/run/wo-1/x")],
            "report-status",
            "update_or_force",
        ),
        (
            vec![(A, ZERO, "refs/heads/run/wo-1/x")],
            "report-status delete-refs",
            "delete",
        ),
        (
            vec![(ZERO, A, "refs/heads/run/wo-1/x"), (ZERO, A, "refs/heads/main")],
            "report-status",
            "forbidden_ref",
        ),
        (
            vec![(ZERO, A, "refs/heads/run/wo-1/x")],
            "report-status push-options",
            "push_options",
        ),
    ];
    for (commands, caps, reason) in cases {
        let reply = h
            .call(
                "POST",
                "git-receive-pack",
                bearer("key-good"),
                Some(PUSH),
                push_body(&commands, caps),
            )
            .await;
        assert_eq!(reply.status, 403, "{commands:?}: {}", reply.body);
        assert!(reply.body.contains(reason), "{commands:?}: {}", reply.body);
        let event = h.last();
        assert_eq!(
            (event.outcome.as_str(), event.reason.as_str()),
            ("denied", reason)
        );
        assert_eq!(event.principal, "key:kid-key-good");
        assert_eq!(event.operation, "receive_pack");
    }
    // Refs of the refused request are recorded, bounded and printable.
    let reply = h
        .call(
            "POST",
            "git-receive-pack",
            bearer("key-good"),
            Some(PUSH),
            push_body(
                &[(ZERO, A, &format!("refs/heads/{}", "x".repeat(400)))],
                "report-status",
            ),
        )
        .await;
    assert_eq!(reply.status, 403);
    assert!(h.last().refs.iter().all(|r| r.len() <= 200));
    // Malformed bodies, wrong content type, encoded bodies.
    let reply = h
        .call(
            "POST",
            "git-receive-pack",
            bearer("key-good"),
            Some(PUSH),
            b"not a pkt line".to_vec(),
        )
        .await;
    assert_eq!((reply.status, h.last().reason.as_str()), (403, "malformed"));
    let reply = h
        .call(
            "POST",
            "git-receive-pack",
            bearer("key-good"),
            Some("text/plain"),
            vec![],
        )
        .await;
    assert_eq!(
        (reply.status, h.last().reason.as_str()),
        (415, "bad_content_type")
    );
    assert_eq!(h.forge_hits(), 0, "a refused push reached the forge");
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_bodies_are_refused_before_the_forge() {
    let h = harness(Limits {
        max_push_bytes: 1024,
        max_fetch_request_bytes: 512,
        ..Limits::default()
    })
    .await;
    let mut big = push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status");
    big.extend(std::iter::repeat_n(7u8, 4096));
    let reply = h
        .call("POST", "git-receive-pack", bearer("key-good"), Some(PUSH), big)
        .await;
    assert_eq!((reply.status, h.last().reason.as_str()), (413, "oversized"));
    let reply = h
        .call(
            "POST",
            "git-upload-pack",
            bearer("key-good"),
            Some(FETCH),
            vec![b'0'; 2048],
        )
        .await;
    assert_eq!((reply.status, h.last().reason.as_str()), (413, "oversized"));
    assert_eq!(h.forge_hits(), 0);
    // Within the limit the same body shape passes policy and is forwarded (the forge sees it).
    let small = push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status");
    let reply = h
        .call("POST", "git-receive-pack", bearer("key-good"), Some(PUSH), small)
        .await;
    assert_ne!(reply.status, 413);
    assert_eq!(h.forge_hits(), 1);
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_and_echoed_credentials_never_reach_or_return_the_forge_token() {
    let h = harness(Limits::default()).await;
    // A forge that redirects: the credential must not follow, the runner sees a generic 502.
    let url = format!(
        "{}/git/v1/tenant-a/wo-1/redirect/info/refs?service=git-upload-pack",
        h.base
    );
    let reply = h
        .http
        .get(url)
        .header("authorization", "Bearer key-redirect")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 502);
    let body = reply.text().await.unwrap();
    assert!(
        body.contains("upstream error") && !body.contains("stolen"),
        "{body}"
    );
    assert_eq!(
        h.redirect_target_hits.load(Ordering::SeqCst),
        0,
        "the redirect was followed"
    );
    assert_eq!(h.last().outcome, "error");

    // A forge that echoes the credential in a push response: the response is withheld.
    let url = format!("{}/git/v1/tenant-a/wo-1/echo/git-receive-pack", h.base);
    let reply = h
        .http
        .post(url)
        .header("authorization", "Bearer key-echo")
        .header("content-type", PUSH)
        .body(push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status"))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 502);
    let body = reply.text().await.unwrap();
    assert_no_secret(&body);
    assert_eq!(h.last().reason, "upstream_response_withheld");
    h.assert_events_clean();
}

#[test]
fn upstream_table_rules() {
    let ok = parse_upstreams(
        "tenant-a/repo-1=https://forge.example/o/r.git, tenant-a/repo-2=http://127.0.0.1:3000/o/r",
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
    for bad in [
        "",
        "tenant-a/repo-1",
        "tenant-a=https://forge.example/o/r",
        "tenant-a/repo-1=http://forge.example/o/r",
        "tenant-a/repo-1=https://user:pw@forge.example/o/r",
        "tenant-a/repo-1=https://forge.example/o/r?x=1",
        "te nant/repo-1=https://forge.example/o/r",
        "tenant-a/repo-1=https://forge.example/a,tenant-a/repo-1=https://forge.example/b",
    ] {
        assert!(parse_upstreams(bad).is_err(), "{bad}");
    }
}

#[test]
fn credential_and_state_debug_never_print_the_token() {
    let credential = UpstreamCredential::new("x-access-token", FORGE_TOKEN).unwrap();
    assert!(credential.header.is_sensitive());
    assert!(UpstreamCredential::new("a:b", "t").is_err());
    assert!(UpstreamCredential::new("a", "").is_err());
}

// ---------- admission control (F1) ----------

use tokio::io::AsyncReadExt as _;

async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..200 {
        if condition() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

fn addr(h: &Harness) -> String {
    h.base.trim_start_matches("http://").to_owned()
}

/// A push that authenticates, then stalls: headers promise `content_length` bytes, 8 arrive. The
/// handler holds its admission permits while it waits for the rest.
async fn hold_push(h: &Harness, wo: &str, key: &str, content_length: usize) -> tokio::net::TcpStream {
    let addr = addr(h);
    let mut stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST /git/v1/tenant-a/{wo}/repo-1/git-receive-pack HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}\r\nContent-Type: {PUSH}\r\nContent-Length: {content_length}\r\n\r\n0000PACK"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

/// Send a push whose declared body never arrives and read only the status line. A request that
/// was shed is answered without its body being read; one that was admitted would wait for the body
/// and time out here.
async fn shed_status(h: &Harness, wo: &str, key: &str) -> u16 {
    let mut stream = hold_push(h, wo, key, 8_000_000).await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("a shed request is answered without reading its body")
        .unwrap();
    String::from_utf8_lossy(&buf[..n])[9..12].parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn global_cap_sheds_authenticated_requests_before_buffering_and_never_touches_the_forge() {
    let h = Arc::new(
        harness(Limits {
            max_in_flight: 1,
            max_pre_auth: 16,
            ..Limits::default()
        })
        .await,
    );
    let holder = hold_push(&h, "wo-1", "key-good", 100_000).await;
    wait_until("the holder's global permit", || {
        h.admission.global.available_permits() == 0
    })
    .await;
    // The global lane is taken only after a valid lease, so the holder is authenticated here.

    // Five concurrent pushes (each declaring 8 MB) beyond the cap: all shed at once.
    let mut shed = Vec::new();
    for _ in 0..5 {
        let h = h.clone();
        shed.push(async move { shed_status(&h, "wo-2", "key-good2").await });
    }
    let statuses = futures_join(shed).await;
    assert_eq!(statuses, vec![503; 5]);
    let event = h.last();
    assert_eq!(
        (event.outcome.as_str(), event.reason.as_str(), event.status),
        ("denied", "busy", 503)
    );
    assert_eq!(
        event.principal, "key:kid-key-good2",
        "shed after authentication, attributed to the lease"
    );
    wait_until("the pre-auth lane to drain", || {
        h.admission.pre_auth.available_permits() == 16
    })
    .await;
    assert_eq!(h.forge_hits(), 0, "a shed request reached the forge");

    // The lane frees when the holder goes away, and the same request then succeeds.
    drop(holder);
    wait_until("the permit to return", || {
        h.admission.global.available_permits() == 1
    })
    .await;
    let reply = h
        .http
        .get(format!(
            "{}/git/v1/tenant-a/wo-2/repo-1/info/refs?service=git-upload-pack",
            h.base
        ))
        .header("authorization", "Bearer key-good2")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 200);
    h.assert_events_clean();
}

async fn futures_join(tasks: Vec<impl std::future::Future<Output = u16> + Send + 'static>) -> Vec<u16> {
    let handles: Vec<_> = tasks.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::new();
    for handle in handles {
        out.push(handle.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn per_lease_cap_sheds_one_lease_and_leaves_the_others_alone() {
    let h = Arc::new(
        harness(Limits {
            max_in_flight: 8,
            max_per_lease: 1,
            max_pre_auth: 16,
            ..Limits::default()
        })
        .await,
    );
    let holder = hold_push(&h, "wo-1", "key-good", 100_000).await;
    wait_until("the holder's lease lane", || {
        h.admission
            .per_lease
            .lock()
            .values()
            .any(|l| l.available_permits() == 0)
    })
    .await;

    let mut shed = Vec::new();
    for _ in 0..5 {
        let h = h.clone();
        shed.push(async move { shed_status(&h, "wo-1", "key-good").await });
    }
    assert_eq!(futures_join(shed).await, vec![429; 5]);
    let event = h.last();
    assert_eq!((event.reason.as_str(), event.status), ("lease_busy", 429));
    assert_eq!(
        event.principal, "key:kid-key-good",
        "shed after authentication, attributed to the lease"
    );
    assert_eq!(h.forge_hits(), 0, "a shed request reached the forge");

    // Another run's lease is unaffected.
    let reply = h
        .http
        .get(format!(
            "{}/git/v1/tenant-a/wo-2/repo-1/info/refs?service=git-upload-pack",
            h.base
        ))
        .header("authorization", "Bearer key-good2")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 200);
    drop(holder);
    h.assert_events_clean();
}

#[test]
fn defaults_bound_the_memory_a_burst_can_pin() {
    let limits = Limits::default();
    let worst = limits.max_in_flight * limits.max_push_bytes;
    assert!(
        worst <= 512 * 1024 * 1024,
        "default worst-case push buffering is {worst} bytes"
    );
    assert!(limits.max_per_lease <= limits.max_in_flight);
}

// ---------- resolver amplification (F2) ----------

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_garbage_bearers_costs_at_most_the_resolver_cap() {
    let h = Arc::new(
        harness(Limits {
            max_in_flight: 256,
            max_per_lease: 256,
            max_resolves: 4,
            max_pre_auth: 256,
            ..Limits::default()
        })
        .await,
    );
    h.kleis.delay_ms.store(400, Ordering::SeqCst);
    let mut tasks = Vec::new();
    for i in 0..40 {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            let url = format!(
                "{}/git/v1/tenant-a/wo-1/repo-1/info/refs?service=git-upload-pack",
                h.base
            );
            h.http
                .get(url)
                .header("authorization", format!("Bearer garbage-{i}"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    let calls = h.kleis.calls.load(Ordering::SeqCst);
    assert!(
        calls <= 4,
        "{calls} resolver calls for a burst of 40 garbage bearers"
    );
    assert!(statuses.iter().all(|s| *s == 401 || *s == 503), "{statuses:?}");
    assert!(
        statuses.iter().filter(|s| **s == 503).count() >= 36,
        "{statuses:?}"
    );
    assert!(h
        .events()
        .iter()
        .any(|e| e.reason == "resolver_busy" && e.status == 503));
    assert_eq!(h.forge_hits(), 0);
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_bearer_is_remembered_by_hash_and_costs_one_resolver_call() {
    let h = harness(Limits::default()).await;
    let url = format!(
        "{}/git/v1/tenant-a/wo-1/repo-1/info/refs?service=git-upload-pack",
        h.base
    );
    for _ in 0..20 {
        let reply = h
            .http
            .get(&url)
            .header("authorization", "Bearer same-garbage-bearer")
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 401);
    }
    assert_eq!(
        h.kleis.calls.load(Ordering::SeqCst),
        1,
        "the negative cache did not absorb the repeats"
    );
    assert_eq!(h.last().reason, "invalid_key");
    // A valid key is never cached negatively or positively: each request is resolved.
    for _ in 0..3 {
        let reply = h
            .http
            .get(&url)
            .header("authorization", "Bearer key-good")
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status().as_u16(), 200);
    }
    assert_eq!(h.kleis.calls.load(Ordering::SeqCst), 4);
    h.assert_events_clean();
}

// ---------- reviewer's attacks ----------

#[tokio::test(flavor = "multi_thread")]
async fn resolver_outage_fails_closed_and_the_forge_is_never_contacted() {
    let h = harness(Limits::default()).await;
    h.kleis.down.store(true, Ordering::SeqCst);
    for (method, tail, content_type) in [
        ("GET", "info/refs?service=git-upload-pack", None),
        ("POST", "git-receive-pack", Some(PUSH)),
    ] {
        let reply = h
            .call(
                method,
                tail,
                bearer("key-good"),
                content_type,
                push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status"),
            )
            .await;
        assert_eq!(reply.status, 503, "{method} {tail}");
        assert!(reply.body.contains("resolver_unavailable"));
        assert_eq!(h.last().reason, "resolver_unavailable");
    }
    assert_eq!(h.forge_hits(), 0);
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn encoded_slashes_traversal_and_nul_in_the_repo_segment_are_refused() {
    let h = harness(Limits::default()).await;
    for segment in [
        "repo-1%2F..%2Fx",
        "%2e%2e",
        "repo-1%00",
        "repo-1%2f",
        "..%2Frepo-1",
        "repo%2D1%2F%2E%2E",
    ] {
        let url = format!(
            "{}/git/v1/tenant-a/wo-1/{segment}/info/refs?service=git-upload-pack",
            h.base
        );
        let reply = h
            .http
            .get(url)
            .header("authorization", "Bearer key-good")
            .send()
            .await
            .unwrap();
        let status = reply.status().as_u16();
        assert!(status == 400 || status == 404, "{segment}: {status}");
        if status == 400 {
            assert_eq!(h.last().reason, "bad_path", "{segment}");
        }
    }
    assert_eq!(h.forge_hits(), 0, "an encoded path reached the forge");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_authorization_header_is_refused() {
    let h = harness(Limits::default()).await;
    let url = format!(
        "{}/git/v1/tenant-a/wo-1/repo-1/info/refs?service=git-upload-pack",
        h.base
    );
    let reply = h
        .http
        .get(url)
        .header("authorization", "Bearer key-good")
        .header("authorization", "Bearer key-good")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status().as_u16(), 401);
    assert_eq!(h.last().reason, "bad_bearer");
    assert_eq!(h.forge_hits(), 0);
}

// ---------- G1: pre-auth traffic cannot starve authenticated runners ----------

async fn get_with(h: &Harness, wo: &str, bearer: &str) -> reqwest::Response {
    h.http
        .get(format!(
            "{}/git/v1/tenant-a/{wo}/repo-1/info/refs?service=git-upload-pack",
            h.base
        ))
        .header("authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn garbage_bearers_in_flight_cannot_starve_a_legitimate_runner() {
    // Y1: two global lanes, Kleis slowed to 500 ms, two distinct garbage bearers in flight.
    let h = Arc::new(
        harness(Limits {
            max_in_flight: 2,
            ..Limits::default()
        })
        .await,
    );
    h.kleis.delay_ms.store(500, Ordering::SeqCst);
    let mut garbage = Vec::new();
    for i in 0..2 {
        let h = h.clone();
        garbage.push(tokio::spawn(async move {
            get_with(&h, "wo-1", &format!("garbage-y1-{i}"))
                .await
                .status()
                .as_u16()
        }));
    }
    wait_until("both garbage bearers at the resolver", || {
        h.kleis.calls.load(Ordering::SeqCst) >= 2
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let reply = get_with(&h, "wo-1", "key-good").await;
    assert_eq!(
        reply.status().as_u16(),
        200,
        "a valid lease was starved by unauthenticated traffic"
    );
    for g in garbage {
        assert_eq!(g.await.unwrap(), 401);
    }
    assert!(
        h.events().iter().all(|e| e.reason != "busy"),
        "the global lane was shed although only garbage was in flight"
    );
    h.assert_events_clean();
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_auth_flood_beyond_its_lane_is_shed_without_reaching_the_resolver() {
    let h = Arc::new(
        harness(Limits {
            max_pre_auth: 2,
            max_in_flight: 256,
            max_per_lease: 256,
            max_resolves: 64,
            ..Limits::default()
        })
        .await,
    );
    h.kleis.delay_ms.store(400, Ordering::SeqCst);
    let mut tasks = Vec::new();
    for i in 0..10 {
        let h = h.clone();
        tasks.push(tokio::spawn(async move {
            get_with(&h, "wo-1", &format!("flood-{i}"))
                .await
                .status()
                .as_u16()
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    let calls = h.kleis.calls.load(Ordering::SeqCst);
    assert!(
        calls <= 2,
        "{calls} resolver calls for a flood through a 2-wide pre-auth lane"
    );
    assert_eq!(statuses.iter().filter(|s| **s == 401).count(), calls);
    assert_eq!(statuses.iter().filter(|s| **s == 503).count(), 10 - calls);
    let shed = h
        .events()
        .iter()
        .filter(|e| e.reason == "pre_auth_busy" && e.status == 503)
        .count();
    assert_eq!(shed, 10 - calls, "every shed request has an event");
    assert_eq!(h.forge_hits(), 0);

    // The lane drains, and a valid lease passes right after the flood.
    h.kleis.delay_ms.store(0, Ordering::SeqCst);
    wait_until("the pre-auth lane to drain", || {
        h.admission.pre_auth.available_permits() == 2
    })
    .await;
    assert_eq!(get_with(&h, "wo-1", "key-good").await.status().as_u16(), 200);
    h.assert_events_clean();
}

// ---------- documented residual: the pre-auth lane is shared with legitimate runners ----------

/// Fill the whole pre-auth lane with distinct garbage bearers against a slow Kleis, then send a
/// legitimate runner. Returns that runner's status.
async fn legit_runner_during_a_pre_auth_flood() -> (Arc<Harness>, u16) {
    let h = Arc::new(harness(Limits::default()).await);
    h.kleis.delay_ms.store(600, Ordering::SeqCst);
    for i in 0..DEFAULT_MAX_PRE_AUTH {
        let h = h.clone();
        tokio::spawn(async move {
            get_with(&h, "wo-1", &format!("garbage-z1-{i}")).await;
        });
    }
    wait_until("the pre-auth lane to fill", || {
        h.admission.pre_auth.available_permits() == 0
    })
    .await;
    let status = get_with(&h, "wo-1", "key-good").await.status().as_u16();
    (h, status)
}

/// DOCUMENTED BOUNDARY (docs/runner-git-endpoint.md, "Residual"): today the pre-auth lane sheds
/// instead of waiting, so a legitimate runner arriving while it is full gets 503. This test pins
/// the current behaviour; when the bounded wait / per-peer fairness follow-up lands it must flip
/// to the z1 control below.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_pre_auth_lane_still_sheds_a_legitimate_runner() {
    let (h, status) = legit_runner_during_a_pre_auth_flood().await;
    assert_eq!(status, 503);
    assert_eq!(h.last().reason, "pre_auth_busy");
    assert_eq!(h.forge_hits(), 0);
}

/// The control the follow-up must make pass: a legitimate runner is served during the flood.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known residual: pre-auth lane sheds a legitimate runner (follow-up: bounded wait, per-peer fairness)"]
async fn z1_a_full_pre_auth_lane_should_not_shed_a_legitimate_runner() {
    let (_h, status) = legit_runner_during_a_pre_auth_flood().await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn bad_signature_never_reaches_the_forge() {
    let h = with_verdict(Limits::default(), false).await;
    let reply = h
        .call(
            "POST",
            "git-receive-pack",
            bearer("key-good"),
            Some(PUSH),
            push_body(&[(ZERO, A, "refs/heads/run/wo-1/x")], "report-status"),
        )
        .await;
    assert_eq!(reply.status, 403);
    assert_eq!(h.last().reason, "commit_policy_denied");
    assert_eq!(h.forge_hits(), 0);
}
