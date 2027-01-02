//! Trusted fleet publication gate. Run outside the agent sandbox, with a read-only
//! policy and trust store. No signing material or transport tokens are consumed.
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/etc/fleetsec";
const MAX: usize = 2048;
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    aim: Option<caretaker_evidence::publication::AimBinding>,
    revision: String,
    tenant: String,
    work_order: String,
    remote: String,
    repo: String,
    reference: String,
    base: String,
    old: String,
    expires: u64,
    release: Option<String>,
    selector: Option<String>,
    actor: String,
    identity: String,
    signer_id: String,
    fingerprint: String,
    hardware: bool,
    revoked: bool,
    dco: bool,
    assisted: bool,
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn oid(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && !s.bytes().all(|b| b == b'0')
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 150
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn ensure_live(g: &Grant) -> Result<()> {
    ensure!(g.expires > now()? && !g.revoked, "stale_authority");
    ensure!(
        label(&g.revision) && label(&g.tenant) && label(&g.work_order) && label(&g.signer_id),
        "invalid_scope"
    );
    ensure!(
        g.repo.split('/').count() == 2 && g.repo.split('/').all(label),
        "invalid_repository"
    );
    if g.actor == "agent" {
        let aim = g.aim.as_ref().context("missing_aim_binding")?;
        aim.check(&aim.principal, &aim.workspace, g.expires)
            .map_err(anyhow::Error::msg)?;
    }
    let url = format!("https://github.com/{}", g.repo);
    ensure!(
        g.remote == url
            || g.remote == format!("{url}.git")
            || g.remote == format!("git@github.com:{}.git", g.repo),
        "invalid_destination"
    );
    ensure!(
        oid(&g.base) && (g.old == "0".repeat(40) || oid(&g.old)),
        "invalid_anchor"
    );
    ensure!(
        g.identity.contains(" <")
            && g.identity.ends_with('>')
            && !g.identity.contains(['\n', '\r'])
            && g.fingerprint.len() >= 40,
        "invalid_identity"
    );
    ensure!(matches!(g.actor.as_str(), "agent" | "human"), "invalid_actor");
    ensure!(
        !g.reference.contains(['?', '#', '%'])
            && g.reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-/".contains(&b)),
        "invalid_ref"
    );
    if g.repo.eq_ignore_ascii_case("webfold-ai/apeiron") {
        ensure!(
            g.actor == "human" && g.hardware && g.dco && g.assisted,
            "human_hardware_required"
        );
    }
    ensure!(!g.dco || g.actor == "human", "personal_certification_required");
    ensure!(
        g.reference.starts_with("refs/heads/")
            && !matches!(g.reference.as_str(), "refs/heads/main" | "refs/heads/master"),
        "protected_ref"
    );
    Ok(())
}
fn git(dir: &Path) -> Command {
    let mut c = Command::new("/usr/bin/git");
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", "/nonexistent")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .current_dir(dir)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.allow=never",
        ]);
    c
}
fn read(c: &mut Command) -> Result<String> {
    let o = c.stdin(Stdio::null()).output()?;
    ensure!(o.status.success(), "git_or_forge_failure");
    Ok(String::from_utf8(o.stdout)?.trim_end_matches('\n').to_owned())
}
struct View(PathBuf);
impl Drop for View {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl View {
    fn new(objects: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = PathBuf::from(format!(
            "/tmp/fleet-verify-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let v = Self(dir);
        read(git(&v.0).args(["init", "-q", "--bare", "--template="]))?;
        let path = objects.canonicalize()?;
        let path = path.to_str().context("object_path")?;
        ensure!(
            !path.contains(['\n', '\r']) && !path.starts_with('"'),
            "invalid_alternate"
        );
        fs::write(v.0.join("objects/info/alternates"), format!("{path}\n"))?;
        Ok(v)
    }
    fn cmd(&self, root: &Path) -> Command {
        let mut c = git(&self.0);
        c.env("GNUPGHOME", root.join("openpgp"))
            .args([
                "-c",
                "gpg.ssh.program=/usr/bin/ssh-keygen",
                "-c",
                "gpg.program=/usr/bin/gpg",
                "-c",
            ])
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                root.join("allowed_signers").display()
            ))
            .arg("-c")
            .arg(format!(
                "gpg.ssh.revocationFile={}",
                root.join("revoked").display()
            ));
        c
    }
    fn query(&self, args: &[&str]) -> Result<String> {
        read(git(&self.0).args(args))
    }
    fn import(&self, data: impl Read) -> Result<()> {
        let mut child = git(&self.0)
            .args([
                "index-pack",
                "--strict",
                "--stdin",
                "--fix-thin",
                "--max-input-size=67108864",
                "--threads=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let copied = io::copy(
            &mut data.take(67108865),
            &mut child.stdin.take().context("pack_pipe")?,
        );
        let status = child.wait()?;
        ensure!(copied? <= 67108864 && status.success(), "pack_refused");
        Ok(())
    }
    fn verify(&self, root: &Path, g: &Grant, id: &str) -> Result<()> {
        ensure!(
            oid(id) && self.query(&["cat-file", "-t", id])? == "commit",
            "not_commit"
        );
        let size: usize = self.query(&["cat-file", "-s", id])?.parse()?;
        ensure!(size <= 1048576, "oversized_commit");
        read(self.cmd(root).args(["verify-commit", id]))?;
        let row=read(self.cmd(root).args(["show","-s","--no-notes","--format=%G?%x00%GF%x00%an <%ae>%x00%cn <%ce>%x00%(trailers:key=Signed-off-by,valueonly)%x00%(trailers:key=Assisted-by,valueonly)",id]))?;
        let f: Vec<_> = row.split('\0').collect();
        ensure!(
            f.len() == 6 && f[0] == "G" && f[1] == g.fingerprint,
            "unapproved_signer"
        );
        ensure!(f[2] == g.identity && f[3] == g.identity, "identity_mismatch");
        let dco = f[4].lines().any(|s| s == g.identity);
        let assisted = f[5].lines().any(|s| s.split_whitespace().count() >= 2);
        ensure!(!g.dco || dco, "missing_dco");
        ensure!(g.actor != "agent" || f[4].trim().is_empty(), "agent_signoff");
        ensure!(!g.assisted || assisted, "missing_assistance");
        eprintln!(
            "{}",
            json!({"op":"verified_object","oid":id,"signer":g.signer_id,"dco_line_matches":dco,"assisted":assisted})
        );
        Ok(())
    }
    fn range(&self, root: &Path, g: &Grant, new: &str, old: &str) -> Result<Vec<String>> {
        ensure_live(g)?;
        ensure!(old == g.old && oid(new) && new != g.base, "unexpected_ref_state");
        self.query(&["check-ref-format", &g.reference])?;
        for base in [&g.base, &g.old] {
            if oid(base) {
                ensure!(self.query(&["cat-file", "-t", base])? == "commit", "invalid_base");
                self.query(&["merge-base", "--is-ancestor", base, new])?;
            }
        }
        let mut objects = std::collections::BTreeSet::new();
        for base in [&g.base, &g.old] {
            if oid(base) {
                let ids = self.query(&["rev-list", "--max-count=2049", &format!("{base}..{new}")])?;
                objects.extend(ids.lines().map(String::from));
            }
        }
        ensure!(!objects.is_empty() && objects.len() <= MAX, "range_limit");
        for id in &objects {
            self.verify(root, g, id)?;
        }
        ensure_live(g)?;
        Ok(objects.into_iter().collect())
    }
}
use caretaker_evidence::{
    publication::{Action, Authority, Decision},
    SignedEvidence,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    decision: Decision,
    proof: SignedEvidence,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    authority: Authority,
    public_key: Vec<u8>,
}

/// Commit to the raw objects introduced relative to a separately trusted base.
/// Sorted batch framing includes object id, type and byte length, independent of pack layout.
fn subject(view: &View, g: &Grant, action: &Action, head: &str) -> Result<String> {
    use std::io::Write;
    let mut hash = blake3::Hasher::new();
    hash.update(&serde_json::to_vec(&("webfold:git:subject:v1", action, g, head))?);
    if action != &Action::Prepare {
        ensure!(oid(head), "invalid_head");
        let mut walk = git(&view.0)
            .args([
                "rev-list",
                "--objects",
                "--no-object-names",
                head,
                &format!("^{}", g.base),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut ids = String::new();
        let n = walk
            .stdout
            .take()
            .context("walk_output")?
            .take(65536 * 41 + 1)
            .read_to_string(&mut ids);
        let status = walk.wait()?;
        ensure!(n? <= 65536 * 41 && status.success(), "object_walk_failed");
        let ids = ids.lines().collect::<std::collections::BTreeSet<_>>();
        ensure!(
            ids.contains(head) && ids.len() <= 65536 && ids.iter().all(|x| oid(x)),
            "invalid_object_set"
        );
        let mut request = Vec::new();
        for id in ids {
            writeln!(request, "{id}")?;
        }
        let mut child = git(&view.0)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().context("batch_input")?;
        let sender = std::thread::spawn(move || input.write_all(&request));
        let output = child.stdout.take().context("batch_output")?;
        let size = io::copy(&mut output.take(268435457), &mut hash);
        let status = child.wait()?;
        sender.join().map_err(|_| anyhow::anyhow!("batch_input"))??;
        ensure!(size? <= 268435456 && status.success(), "object_limit");
    } else {
        ensure!(head.is_empty(), "unexpected_head");
    }
    Ok(hash.finalize().to_hex().to_string())
}
// The host service owns this durable directory. All writers for a given authority
// must share the same atomic-create namespace. Burn on failure; never retry a write.
fn consume(dir: &Path, challenge: &str) -> Result<()> {
    let path = dir.join(challenge);
    let marker = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .context("replay_or_store_unavailable")?;
    marker.sync_all()?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
fn attest(view: &View, root: &Path, g: &Grant, action: Action, head: &str) -> Result<String> {
    ensure_live(g)?;
    let digest = subject(view, g, &action, head)?;
    let approval: Approval = serde_json::from_slice(
        &fs::read(root.join("decisions").join(format!("{digest}.json"))).context("approval_required")?,
    )?;
    let anchors: Vec<Anchor> = serde_json::from_slice(&fs::read(root.join("authority.json"))?)?;
    let d = &approval.decision;
    ensure!(
        d.subject == digest && d.action == action && d.expires <= g.expires,
        "wrong_decision"
    );
    let mut matches = anchors.iter().filter(|a| {
        let s = &a.authority.scope;
        s.aim == g.aim
            && s.tenant == g.tenant
            && s.work_order == g.work_order
            && s.repository == g.repo
            && s.policy_revision == g.revision
    });
    let anchor = matches.next().context("no_trust_anchor")?;
    ensure!(matches.next().is_none(), "ambiguous_trust_anchor");
    d.verify(&anchor.authority, now()?, &anchor.public_key, &approval.proof)
        .map_err(anyhow::Error::msg)?;
    eprintln!(
        "{}",
        json!({"event":"publication_v1","subject":digest,"action":action,"receipt":d.receipt_hash,"challenge":d.challenge,"key_id":anchor.authority.key_id})
    );
    Ok(approval.decision.challenge)
}

fn matching<'a>(
    grants: &'a [Grant],
    remote: &str,
    reference: &str,
    scope: Option<(&str, &str)>,
) -> Result<&'a Grant> {
    let mut gs = grants.iter().filter(|g| {
        g.remote == remote
            && g.reference == reference
            && scope.is_none_or(|(tenant, work)| g.tenant == tenant && g.work_order == work)
    });
    let g = gs.next().context("no_grant")?;
    ensure!(gs.next().is_none(), "ambiguous_grant");
    ensure_live(g)?;
    Ok(g)
}
fn api(path: &str) -> Result<Value> {
    // Never invoke gh inside the untrusted checkout. Only use the host reader's config.
    let body = read(
        Command::new("/usr/bin/gh")
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GH_CONFIG_DIR", "/etc/fleetsec/github")
            .env("GH_PROMPT_DISABLED", "1")
            .args(["api", "--hostname", "github.com", path]),
    )?;
    Ok(serde_json::from_str(&body)?)
}
fn confirmed(v: &Value, id: &str) -> bool {
    v["sha"] == id && v["verification"]["verified"] == true && v["verification"]["reason"] == "valid"
}
fn receipt(g: &Grant, head: &str, ids: &[String], post: bool) -> Result<()> {
    if post {
        for id in ids {
            let v = api(&format!("repos/{}/git/commits/{id}", g.repo))?;
            ensure!(confirmed(&v, id), "github_unverified");
            eprintln!(
                "{}",
                json!({"oid":id,"github_verified":true,"reason":"valid","verified_at":v["verification"]["verified_at"]})
            );
        }
        let r = api(&format!("repos/{}/git/ref/{}", g.repo, &g.reference[5..]))?;
        ensure!(
            r["object"]["sha"] == head && r["ref"] == g.reference,
            "remote_drift"
        );
    }
    ensure_live(g)?;
    eprintln!(
        "{}",
        json!({"repo":g.repo,"tenant":g.tenant,"work_order":g.work_order,"ref":g.reference,
      "policy":g.revision,"base":g.base,"old":g.old,"head":head,"signer":g.signer_id,"count":ids.len(),
      "timestamp":now()?,"status":if post{"github_confirmed"}else{"local_verified"}})
    );
    Ok(())
}
fn checkout(args: &[&str]) -> Result<String> {
    read(git(Path::new(".")).args(args))
}
fn local_view() -> Result<View> {
    ensure!(
        checkout(&["rev-parse", "--is-shallow-repository"])? == "false",
        "shallow"
    );
    let path = checkout(&["rev-parse", "--path-format=absolute", "--git-path", "objects"])?;
    View::new(Path::new(&path))
}
fn preflight(g: &Grant) -> Result<()> {
    ensure_live(g)?;
    ensure!(g.actor == "agent" && !g.hardware, "prepare_only");
    for key in ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"] {
        let identity = read(Command::new("/usr/bin/git").args(["var", key]))?;
        ensure!(
            identity.rsplitn(3, ' ').nth(2) == Some(&g.identity),
            "identity_override"
        );
    }
    let signing = read(Command::new("/usr/bin/git").args(["config", "--get", "user.signingkey"]))?;
    ensure!(
        !signing.is_empty() && g.selector.as_deref() == Some(signing.as_str()),
        "no_authorized_signer"
    );
    Ok(())
}
fn tag(view: &View, root: &Path, g: &Grant, tag: &str, object: &str) -> Result<()> {
    ensure!(
        g.release.as_deref() == Some(tag)
            && g.hardware
            && g.actor == "human"
            && oid(object)
            && label(tag)
            && tag.starts_with('v'),
        "tag_authority"
    );
    ensure!(
        view.query(&["cat-file", "-t", object])? == "tag",
        "annotated_required"
    );
    let size: usize = view.query(&["cat-file", "-s", object])?.parse()?;
    ensure!(size <= 1048576, "oversized_tag");
    let raw = view.query(&["cat-file", "tag", object])?;
    let expected = format!(
        "object {}\ntype commit\ntag {tag}\ntagger {} ",
        g.base, g.identity
    );
    ensure!(raw.starts_with(&expected), "tag_target_or_identity");
    let o = view.cmd(root).args(["verify-tag", "--raw", object]).output()?;
    let status = String::from_utf8(o.stderr)?;
    ensure!(
        o.status.success()
            && status.lines().any(|l| {
                let fields: Vec<_> = l.split_whitespace().collect();
                (l.starts_with("[GNUPG:] VALIDSIG ") && fields.get(2) == Some(&g.fingerprint.as_str()))
                    || (l.starts_with("Good \"git\" signature for ")
                        && fields.last() == Some(&g.fingerprint.as_str()))
            }),
        "tag_signature"
    );
    ensure!(
        !status
            .lines()
            .any(|l| ["REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYREVOKED"]
                .iter()
                .any(|bad| l.contains(bad))),
        "tag_revoked"
    );
    ensure_live(g)
}
fn kill_switch() -> Result<()> {
    ensure!(
        Command::new("/usr/local/bin/fleetsec")
            .args(["gate", "git-push", "--on-error", "deny"])
            .stdin(Stdio::null())
            .status()?
            .success(),
        "kill_switch"
    );
    Ok(())
}
fn publish(view: &View, root: &Path, g: &Grant, policy: &[u8]) -> Result<()> {
    ensure!(g.actor == "agent" && !g.hardware, "prepare_only");
    let head = checkout(&["rev-parse", "--verify", &g.reference])?;
    let ids = view.range(root, g, &head, &g.old)?;
    attest(view, root, g, Action::Publish, &head)?;
    receipt(g, &head, &ids, false)?;
    // Only use this mode on trusted local checkouts. Credentialed proxies use range/github.
    // Resolve exactly one destination and only allow a normal, non-forced update.
    let remote_state =
        read(Command::new("/usr/bin/git").args(["ls-remote", "--refs", &g.remote, &g.reference]))?;
    let expected = if g.old == "0".repeat(40) {
        String::new()
    } else {
        format!("{}\t{}", g.old, g.reference)
    };
    ensure!(remote_state == expected, "stale_remote");
    ensure!(fs::read(root.join("commits.json"))? == policy, "policy_changed");
    ensure_live(g)?;
    kill_switch()?;
    let nonce = attest(view, root, g, Action::Publish, &head)?;
    consume(&root.join("spent"), &nonce)?;
    let status = Command::new("/usr/bin/git")
        .args([
            "push",
            "--no-follow-tags",
            "--no-recurse-submodules",
            "--",
            &g.remote,
            &format!("{head}:{}", g.reference),
        ])
        .status()?;
    ensure!(status.success(), "push_failed");
    receipt(g, &head, &ids, true)
}
// A lease-bound approval may only leave through the authorised runner gateway.
fn require_direct(g: &Grant) -> Result<()> {
    ensure!(
        g.aim.as_ref().is_none_or(|a| a.runner_digest.is_none()),
        "runner_gateway_required"
    );
    Ok(())
}
fn require_runner(g: &Grant, actual: &str) -> Result<()> {
    let expected = g
        .aim
        .as_ref()
        .and_then(|a| a.runner_digest.as_deref())
        .context("missing_runner_binding")?;
    ensure!(expected == actual, "runner_identity_mismatch");
    Ok(())
}
fn run(root: &Path, args: &[String]) -> Result<()> {
    let policy = fs::read(root.join("commits.json"))?;
    let grants: Vec<Grant> = serde_json::from_slice(&policy)?;
    let mode = args.first().context("mode")?.as_str();
    if matches!(mode, "receive" | "received") {
        ensure!((8..=53).contains(&args.len()), "arguments");
        let (updates, remainder) = args[5..].as_chunks::<3>();
        ensure!(remainder.is_empty(), "arguments");
        let (tenant, work, remote) = (&args[1], &args[2], &args[3]);
        let mut list = vec![];
        let mut names = std::collections::HashSet::new();
        for item in updates {
            ensure!(names.insert(item[0].clone()), "duplicate_ref");
            let g = matching(&grants, remote, &item[0], Some((tenant, work)))?;
            ensure!(
                g.actor == "agent"
                    && g.reference.starts_with(&format!("refs/heads/run/{work}/"))
                    && g.old == "0".repeat(40),
                "runner_scope"
            );
            require_runner(g, &args[4])?;
            list.push((g, &item[1], &item[2]));
        }
        let view = View::new(
            &root
                .join("mirrors")
                .join(tenant)
                .join(&list[0].0.repo)
                .join("objects"),
        )?;
        view.import(io::stdin().lock())?;
        for (g, old, new) in list {
            let ids = view.range(root, g, new, old)?;
            let nonce = attest(&view, root, g, Action::Publish, new)?;
            if mode == "receive" {
                kill_switch()?;
                consume(&root.join("spent"), &nonce)?;
            }
            receipt(g, new, &ids, mode == "received")?;
        }
    } else {
        let remote = checkout(&["remote", "get-url", "--push", "--all", "origin"])?;
        if mode == "pre-push" {
            ensure!(
                args.len() == 3 && (args[1] == "origin" || args[1] == remote) && args[2] == remote,
                "wrong_destination"
            );
            let view = local_view()?;
            let mut data = String::new();
            io::stdin().take(65537).read_to_string(&mut data)?;
            ensure!(data.len() <= 65536 && data.lines().count() <= 16, "tuples_limit");
            for line in data.lines() {
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                ensure!(fields.len() == 4, "tuple");
                if let Some(name) = fields[2].strip_prefix("refs/tags/") {
                    ensure!(fields[3] == "0".repeat(40), "tag_replacement");
                    let mut approved = grants
                        .iter()
                        .filter(|g| g.remote == remote && g.release.as_deref() == Some(name));
                    let g = approved.next().context("no_release_grant")?;
                    ensure!(approved.next().is_none(), "ambiguous_release");
                    tag(&view, root, g, name, fields[1])?;
                    attest(&view, root, g, Action::Release, fields[1])?;
                    continue;
                }
                let g = matching(&grants, &remote, fields[2], None)?;
                require_direct(g)?;
                let ids = view.range(root, g, fields[1], fields[3])?;
                attest(&view, root, g, Action::Publish, fields[1])?;
                receipt(g, fields[1], &ids, false)?;
            }
        } else {
            let reference = if mode == "publish" && args.len() == 2 && args[1] != "HEAD" {
                format!(
                    "refs/heads/{}",
                    args[1].strip_prefix("refs/heads/").unwrap_or(&args[1])
                )
            } else if matches!(mode, "range" | "github" | "tag") {
                args.get(1).context("ref")?.clone()
            } else {
                checkout(&["symbolic-ref", "HEAD"])?
            };
            let g = matching(&grants, &remote, &reference, None)?;
            let view = local_view()?;
            if mode == "preflight" {
                attest(&view, root, g, Action::Prepare, "")?;
                return preflight(g);
            }
            if mode == "subject" && args.len() == 2 {
                let (action, head) = match args[1].as_str() {
                    "prepare" => (Action::Prepare, String::new()),
                    "publish" => {
                        let head = checkout(&["rev-parse", "--verify", &g.reference])?;
                        view.range(root, g, &head, &g.old)?;
                        (Action::Publish, head)
                    }
                    "release" => {
                        let name = g.release.as_deref().context("no_tag")?;
                        ensure!(label(name), "invalid_tag");
                        let head = checkout(&["rev-parse", "--verify", &format!("refs/tags/{name}")])?;
                        tag(&view, root, g, name, &head)?;
                        (Action::Release, head)
                    }
                    _ => bail!("action"),
                };
                println!("{}", subject(&view, g, &action, &head)?);
                return Ok(());
            }
            if matches!(mode, "publish" | "range" | "github") {
                require_direct(g)?;
            }
            if mode == "publish" && args.len() == 2 {
                return publish(&view, root, g, &policy);
            }
            if mode == "tag" && args.len() == 4 {
                tag(&view, root, g, &args[2], &args[3])?;
                return attest(&view, root, g, Action::Release, &args[3]).map(|_| ());
            }
            let (new, old) = match mode {
                "check" if args.len() == 2 => (
                    if args[1] == "HEAD" {
                        checkout(&["rev-parse", "HEAD"])?
                    } else {
                        args[1].clone()
                    },
                    g.old.clone(),
                ),
                "range" | "github" if args.len() == 5 => {
                    ensure!(args[4] == remote && g.actor == "agent", "destination_mismatch");
                    (args[3].clone(), args[2].clone())
                }
                _ => bail!("arguments"),
            };
            let ids = view.range(root, g, &new, &old)?;
            if mode == "check" {
                attest(&view, root, g, Action::Prepare, "")?;
            } else {
                let nonce = attest(&view, root, g, Action::Publish, &new)?;
                if mode == "range" {
                    kill_switch()?;
                    consume(&root.join("spent"), &nonce)?;
                }
            }
            receipt(g, &new, &ids, mode == "github")?;
        }
    }
    ensure!(fs::read(root.join("commits.json"))? == policy, "policy_changed");
    Ok(())
}
fn main() {
    if let Err(e) = run(Path::new(ROOT), &env::args().skip(1).collect::<Vec<_>>()) {
        let why = e
            .downcast_ref::<&'static str>()
            .copied()
            .unwrap_or("verification_unavailable");
        eprintln!("{}", json!({"status":"denied","reason":why}));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        path: View,
        view: View,
        grant: Grant,
        tip: String,
    }
    fn generate(repo: &Path, parent: &str, signed: bool, msg: &str) -> String {
        let tree = read(git(repo).args(["mktree"])).unwrap();
        let mut c = git(repo);
        c.args(["commit-tree", &tree, "-m", msg]);
        if signed {
            c.arg("-S");
        }
        if !parent.is_empty() {
            c.args(["-p", parent]);
        }
        read(&mut c).unwrap()
    }
    fn setup() -> Fixture {
        let tmp = env::temp_dir().join(format!("test-guard-{}-{}", std::process::id(), now_nanos()));
        fs::create_dir(&tmp).unwrap();
        let path = View(tmp);
        let p = &path.0;
        read(git(p).args(["init", "--bare", "-q"])).unwrap();
        read(
            Command::new("/usr/bin/ssh-keygen")
                .current_dir(p)
                .args(["-q", "-t", "ed25519", "-N", "", "-f", "fixture"]),
        )
        .unwrap();
        for (name, value) in [
            ("user.name", "Example Bot"),
            ("user.email", "bot@example.invalid"),
            ("gpg.format", "ssh"),
            ("user.signingkey", "fixture"),
        ] {
            read(git(p).args(["config", name, value])).unwrap();
        }
        let fp = read(
            Command::new("/usr/bin/ssh-keygen")
                .current_dir(p)
                .args(["-lf", "fixture.pub"]),
        )
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_string();
        fs::write(
            p.join("allowed_signers"),
            format!("fixture {}", fs::read_to_string(p.join("fixture.pub")).unwrap()),
        )
        .unwrap();
        fs::write(p.join("revoked"), "").unwrap();
        let base = generate(p, "", false, "existing base");
        let tip = generate(p, &base, true, "sample\n\nAssisted-by: Fixture test");
        let view = View::new(&p.join("objects")).unwrap();
        let grant = Grant {
            aim: Some(caretaker_evidence::publication::AimBinding {
                identity_digest: caretaker_evidence::publication::aim_identity("issuer", "upstream", "actor")
                    .unwrap(),
                audience: "nexus".into(),
                identity_link: "il".into(),
                workspace_link: "wl".into(),
                principal: "actor".into(),
                workspace: "ws".into(),
                delegated: false,
                token_expiry: u64::MAX,
                runner_digest: None,
            }),
            release: None,
            selector: None,
            revision: "v1".into(),
            tenant: "tenant".into(),
            work_order: "r1".into(),
            repo: "example/example".into(),
            remote: "https://github.com/example/example".into(),
            reference: "refs/heads/run/r1/proposal".into(),
            base,
            old: "0".repeat(40),
            expires: now().unwrap() + 120,
            actor: "agent".into(),
            identity: "Example Bot <bot@example.invalid>".into(),
            signer_id: "test".into(),
            fingerprint: fp,
            hardware: false,
            revoked: false,
            dco: false,
            assisted: true,
        };
        Fixture {
            path,
            view,
            grant,
            tip,
        }
    }
    fn now_nanos() -> u128 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    }
    #[test]
    fn signed_range_and_revocation() {
        let f = setup();
        let g = &f.grant;
        let p = &f.path.0;
        assert_eq!(f.view.range(p, g, &f.tip, &g.old).unwrap().len(), 1);
        fs::copy(p.join("fixture.pub"), p.join("revoked")).unwrap();
        assert!(f.view.range(p, g, &f.tip, &g.old).is_err());
    }
    #[test]
    fn unsigned_ancestor_and_merge_parent() {
        let mut f = setup();
        f.grant.assisted = false;
        let g = &f.grant;
        let p = &f.path.0;
        let bad = generate(p, &g.base, false, "no signature");
        let tip = generate(p, &bad, true, "signed tip");
        assert!(f.view.range(p, g, &tip, &g.old).is_err());
        let tree = read(git(p).args(["mktree"])).unwrap();
        let merge = read(git(p).args([
            "commit-tree",
            "-S",
            &tree,
            "-p",
            &f.tip,
            "-p",
            &bad,
            "-m",
            "merge",
        ]))
        .unwrap();
        assert!(f.view.range(p, g, &merge, &g.old).is_err());
    }
    #[test]
    fn unauthorized_identities_and_old_ref() {
        let mut f = setup();
        let g = &mut f.grant;
        let p = &f.path.0;
        assert!(f.view.range(p, g, &f.tip, &f.tip).is_err());
        g.old = generate(p, &g.base, false, "other");
        assert!(f.view.range(p, g, &f.tip, &g.old).is_err());
        g.old = "0".repeat(40);
        g.identity = "Someone Else <user@example.invalid>".into();
        assert!(f.view.range(p, g, &f.tip, &g.old).is_err());
        g.identity = "Example Bot <bot@example.invalid>".into();
        g.fingerprint.push('x');
        assert!(f.view.range(p, g, &f.tip, &g.old).is_err());
    }
    #[test]
    fn no_automation_on_apeiron() {
        let mut f = setup();
        let g = &mut f.grant;
        g.repo = "webfold-ai/apeiron".into();
        g.remote = format!("https://github.com/{}", g.repo);
        assert!(ensure_live(g).is_err());
        g.actor = "human".into();
        g.dco = true;
        assert!(ensure_live(g).is_err());
        g.hardware = true;
        assert!(preflight(g).is_err());
        assert!(f.view.range(&f.path.0, g, &f.tip, &g.old).is_err());
    }
    #[test]
    fn expiry_scope_and_protected_refs() {
        let mut f = setup();
        let g = &mut f.grant;
        assert!(matching(
            std::slice::from_ref(g),
            &g.remote,
            &g.reference,
            Some(("other", "r1"))
        )
        .is_err());
        assert!(matching(
            std::slice::from_ref(g),
            &g.remote,
            &g.reference,
            Some(("tenant", "wrong"))
        )
        .is_err());
        g.revoked = true;
        assert!(ensure_live(g).is_err());
        g.revoked = false;
        g.expires = 1;
        assert!(ensure_live(g).is_err());
        g.expires = u64::MAX;
        for r in ["refs/heads/main", "refs/heads/master", "refs/tags/v1"] {
            g.reference = r.into();
            assert!(ensure_live(g).is_err());
        }
    }
    #[test]
    fn malformed_pack_and_github_failure() {
        let f = setup();
        assert!(f.view.import(&b"bad pack"[..]).is_err());
        let mut data = json!({"sha":f.tip,"verification":{"verified":true,"reason":"valid"}});
        assert!(confirmed(&data, &f.tip));
        assert!(!confirmed(&data, &f.grant.base));
        data["verification"]["reason"] = json!("unsigned");
        assert!(!confirmed(&data, &f.tip));
        assert!(!confirmed(&Value::Null, &f.tip));
    }

    #[test]
    fn valid_quarantine_and_corruption() {
        let f = setup();
        let p = &f.path.0;
        let mut child = git(p)
            .args(["pack-objects", "--revs", "--stdout"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        writeln!(child.stdin.take().unwrap(), "{}", f.tip).unwrap();
        let packed = child.wait_with_output().unwrap();
        assert!(packed.status.success());
        let mut pack = packed.stdout;
        let empty = p.join("empty");
        fs::create_dir(&empty).unwrap();
        let incoming = View::new(&empty).unwrap();
        incoming.import(pack.as_slice()).unwrap();
        assert_eq!(
            incoming.range(p, &f.grant, &f.tip, &f.grant.old).unwrap(),
            [f.tip]
        );
        *pack.last_mut().unwrap() ^= 1;
        assert!(View::new(&empty).unwrap().import(pack.as_slice()).is_err());
    }
    #[test]
    fn tag_requires_independent_target_and_enrolment() {
        let mut f = setup();
        let g = &mut f.grant;
        let p = &f.path.0;
        g.actor = "human".into();
        g.release = Some("v1".into());
        read(git(p).args(["tag", "-s", "-m", "fixture", "v1", &g.base])).unwrap();
        let id = read(git(p).args(["rev-parse", "refs/tags/v1"])).unwrap();
        assert!(tag(&f.view, p, g, "v1", &id).is_err());
        // Simulated enrolment only. No physical device attestation in this test.
        g.hardware = true;
        tag(&f.view, p, g, "v1", &id).unwrap();
        assert!(tag(&f.view, p, g, "v1", &g.base).is_err());
        g.base = f.tip;
        assert!(tag(&f.view, p, g, "v1", &id).is_err());
    }
    #[test]
    fn missing_assistance_does_not_pass() {
        let f = setup();
        let g = &f.grant;
        let p = &f.path.0;
        let no_credit = generate(p, &g.base, true, "sample");
        assert!(f.view.range(p, g, &no_credit, &g.old).is_err());
        assert!(f.view.range(p, g, &"0".repeat(40), &g.old).is_err());
    }
    #[test]
    fn publication_requires_an_independent_pq_decision_for_the_exact_object() {
        use caretaker_evidence::{publication::Scope, Signer};
        let mut f = setup();
        let root = &f.path.0;
        let g = &mut f.grant;
        let signer = Signer::generate().unwrap();
        let issuer = "did:web:example.invalid";
        let method = format!("{issuer}#publication");
        let mut a = Authority {
            scope: Scope {
                aim: g.aim.clone(),
                tenant: g.tenant.clone(),
                workspace: "ws".into(),
                principal: "actor".into(),
                binding_generation: 3,
                grant_ref: "grant".into(),
                repository: g.repo.clone(),
                work_order: g.work_order.clone(),
                policy_revision: g.revision.clone(),
            },
            issuer: issuer.into(),
            controller: issuer.into(),
            method: method.clone(),
            assertion_method: vec![method.clone()],
            key_id: signer.signing_key_id().into(),
            reviewers: vec!["reviewer".into()],
            valid_from: 1,
            valid_until: g.expires,
            revoked: false,
        };
        let t = now().unwrap();
        let d = Decision {
            action: Action::Publish,
            scope: a.scope.clone(),
            issuer: issuer.into(),
            method,
            subject: subject(&f.view, g, &Action::Publish, &f.tip).unwrap(),
            challenge: "a".repeat(64),
            reviewer: "reviewer".into(),
            receipt_hash: format!("0x{}", "b".repeat(64)),
            issued: t,
            expires: g.expires,
        };
        let key = signer.public_key();
        let mut proof = signer.sign(&d.event(&a, t).unwrap());
        d.verify(&a, t, &key, &proof).unwrap();
        let check = |g: &Grant| attest(&f.view, root, g, Action::Publish, &f.tip);
        assert!(check(g).is_err());
        fs::create_dir(root.join("decisions")).unwrap();
        fs::write(
            root.join("decisions").join(format!("{}.json", d.subject)),
            json!({"proof":proof,"decision":d}).to_string(),
        )
        .unwrap();
        fs::write(
            root.join("authority.json"),
            json!([{"authority":a,"public_key":key}]).to_string(),
        )
        .unwrap();
        let nonce = check(g).unwrap();
        let dir = root.join("spent");
        assert!(consume(&dir, &nonce).is_err());
        fs::create_dir(&dir).unwrap();
        consume(&dir, &nonce).unwrap();
        assert!(consume(&dir, &nonce).is_err());
        assert!(attest(&f.view, root, g, Action::Prepare, "").is_err());
        let other = generate(root, &g.base, true, "different");
        assert!(attest(&f.view, root, g, Action::Publish, &other).is_err());
        g.reference.push_str("-other");
        assert!(check(g).is_err());
        assert!(d.verify(&a, g.expires, &key, &proof).is_err());
        assert!(d.verify(&a, t - 1, &key, &proof).is_err());
        let mut copy = d.clone();
        copy.reviewer = "actor".into();
        assert!(copy.event(&a, t).is_err());
        copy = d.clone();
        copy.scope.tenant = "other".into();
        assert!(copy.verify(&a, t, &key, &proof).is_err());
        copy = d.clone();
        copy.action = Action::Release;
        assert!(copy.verify(&a, t, &key, &proof).is_err());
        copy = d.clone();
        copy.challenge = "c".repeat(64);
        assert!(copy.verify(&a, t, &key, &proof).is_err());
        copy = d.clone();
        copy.receipt_hash = format!("0x{}", "c".repeat(64));
        assert!(copy.verify(&a, t, &key, &proof).is_err());
        a.revoked = true;
        assert!(d.verify(&a, t, &key, &proof).is_err());
        a.revoked = false;
        a.scope.binding_generation += 1;
        assert!(d.verify(&a, t, &key, &proof).is_err());
        a.scope.binding_generation -= 1;
        a.assertion_method.clear();
        assert!(d.verify(&a, t, &key, &proof).is_err());
        a.assertion_method.push(d.method.clone());
        assert!(d
            .verify(&a, t, &Signer::generate().unwrap().public_key(), &proof)
            .is_err());
        proof.signature.pop();
        assert!(d.verify(&a, t, &key, &proof).is_err());
    }
    #[test]
    fn a_declaration_and_a_signature_are_independent() {
        let mut f = setup();
        let g = &mut f.grant;
        let p = &f.path.0;
        // Only an isolated fixture. Never attach a declaration to project history.
        let message = format!(
            "fixture\n\nAssisted-by: Fixture test\nSigned-off-by: {}",
            g.identity
        );
        let signed = generate(p, &g.base, true, &message);
        assert!(f.view.range(p, g, &signed, &g.old).is_err());
        g.actor = "human".into();
        g.dco = true;
        assert!(f.view.range(p, g, &f.tip, &g.old).is_err());
        let unsigned = generate(p, &g.base, false, &message);
        assert!(f.view.range(p, g, &unsigned, &g.old).is_err());
        f.view.range(p, g, &signed, &g.old).unwrap();
    }

    #[test]
    fn runner_must_match_the_aim_admission_and_the_verified_kleis_lease() {
        use caretaker_evidence::publication::runner_binding;
        let mut g = setup().grant;
        let lease = format!("git:lease:{}", "1".repeat(64));
        let runner = runner_binding("subject:actor", &lease).unwrap();
        assert!(require_runner(&g, &runner).is_err());
        g.aim.as_mut().unwrap().runner_digest = Some(runner.clone());
        require_runner(&g, &runner).unwrap();
        assert!(require_direct(&g).is_err());
        assert!(require_runner(&g, &runner_binding("subject:other", &lease).unwrap()).is_err());
        assert!(require_runner(
            &g,
            &runner_binding("subject:actor", &format!("git:lease:{}", "2".repeat(64))).unwrap()
        )
        .is_err());
        g.aim.as_mut().unwrap().delegated = true;
        assert!(ensure_live(&g).is_err());
        g.aim = None;
        assert!(ensure_live(&g).is_err());
    }
}
