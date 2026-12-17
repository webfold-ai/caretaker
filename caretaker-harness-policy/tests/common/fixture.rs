//! A fixture repository for the policy change path: a git repository that carries the committed artefact,
//! a stable signing key, a second key nobody trusts, and the merges that stand in for a forge's.
//!
//! Shared by the crate's unit tests (CI's `--lib` run) and its integration test, the way
//! `caretaker-bump/tests/common/` is: one body, called from both places.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use caretaker_domain::harness_policy::PolicyActor;
use caretaker_domain::identifier::GitSha;
use caretaker_evidence::verify::{PublicKey, Verifier};
use caretaker_evidence::Signer;
use caretaker_harness_policy::forge::{FileRef, ForgeError, PullRequestRef, PullRequests, ReviewRef};
use caretaker_harness_policy::PolicyPaths;

/// The committed artefact.
pub const ARTEFACT: &str = include_str!("../../../policy/harness-policy.toml");

pub const POLICY: &str = "policy/harness-policy.toml";

/// A documentation-vocabulary origin the forge accepts as a GitHub repository.
pub const GITHUB_ORIGIN: &str = "https://github.com/example-org/example-repo.git";

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub paths: PolicyPaths,
    pub signer: Signer,
    /// A second key no record is signed with and no verifier trusts.
    pub other: Signer,
    pub trusted: Verifier,
    pub actor: PolicyActor,
    changes: u32,
}

impl Fixture {
    /// A repository on `main` whose first commit added the artefact (a direct commit: unreviewed).
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = PolicyPaths::new(dir.path());
        std::fs::create_dir_all(dir.path().join("policy")).unwrap();
        std::fs::write(paths.policy_file(), ARTEFACT).unwrap();
        let signer = Signer::from_seed_hex(&format!("{}01", "ab".repeat(31))).unwrap();
        let other = Signer::from_seed_hex(&format!("{}02", "ab".repeat(31))).unwrap();
        let trusted = Verifier::new(vec![PublicKey {
            key_id: signer.signing_key_id().to_owned(),
            raw: *signer.public_key(),
        }]);
        let fx = Self {
            dir,
            paths,
            signer,
            other,
            trusted,
            actor: "service:policy-evaluator".parse().unwrap(),
            changes: 0,
        };
        fx.git(&["init", "-q", "-b", "main"]);
        fx.git(&["add", "."]);
        fx.git(&[
            "commit",
            "-q",
            "-m",
            "chore(policy): add the harness policy artefact",
        ]);
        fx
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn git(&self, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn head(&self) -> GitSha {
        GitSha::new(self.git(&["rev-parse", "HEAD"]).trim())
    }

    pub fn artefact(&self) -> String {
        std::fs::read_to_string(self.paths.policy_file()).unwrap()
    }

    pub fn write_artefact(&self, text: &str) {
        std::fs::write(self.paths.policy_file(), text).unwrap();
    }

    /// The artefact with its `measured` date moved: a change that keeps the document valid.
    pub fn changed(&self, bump: u32) -> String {
        let day = 17 + bump;
        ARTEFACT.replacen(
            "measured = \"2026-12-17\"",
            &format!("measured = \"2026-12-{day:02}\""),
            1,
        )
    }

    fn next_change(&mut self) -> String {
        self.changes += 1;
        let text = self.changed(self.changes);
        self.write_artefact(&text);
        text
    }

    /// A commit straight on the current branch: a direct push, reviewed by nobody.
    pub fn direct_push(&mut self, subject: &str) -> GitSha {
        self.next_change();
        self.git(&["commit", "-q", "-am", subject]);
        self.head()
    }

    /// A pull request merged with a merge commit: a branch, a commit, `git merge --no-ff`.
    pub fn pr_merge(&mut self, number: u32) -> GitSha {
        let branch = format!("change-{number}");
        self.git(&["checkout", "-q", "-b", &branch]);
        self.next_change();
        self.git(&["add", POLICY]);
        self.git(&["commit", "-q", "-m", "feat(policy): move the measured date"]);
        self.git(&["checkout", "-q", "main"]);
        self.git(&[
            "merge",
            "--no-ff",
            "-q",
            "-m",
            &format!("Merge pull request #{number} from someone/{branch}"),
            &branch,
        ]);
        self.head()
    }

    /// A pull request merged by squash: one commit whose subject ends in the number.
    pub fn squash_merge(&mut self, number: u32) -> GitSha {
        self.direct_push(&format!("feat(policy): move the measured date (#{number})"))
    }

    pub fn evidence_file(&self) -> PathBuf {
        self.paths.evidence_file()
    }

    pub fn applied_copies(&self) -> Vec<String> {
        list(&self.paths.applied_dir())
    }

    pub fn signed_copies(&self) -> Vec<String> {
        list(&self.paths.signed_dir())
    }

    pub fn receipts(&self) -> Vec<String> {
        list(&self.paths.receipts_dir())
    }

    /// Give the repository a GitHub origin, so the forge can be asked about it.
    pub fn add_github_origin(&self) {
        let has = std::process::Command::new("git")
            .args(["remote", "get-url", "origin"])
            .current_dir(self.dir.path())
            .output()
            .is_ok_and(|o| o.status.success());
        if !has {
            self.git(&["remote", "add", "origin", GITHUB_ORIGIN]);
        }
    }

    fn head_blob(&self) -> String {
        self.git(&["rev-parse", &format!("HEAD:{POLICY}")])
            .trim()
            .to_owned()
    }

    /// The forge's answer for a pull request `n` whose merge commit is the fixture's HEAD: merged, its head
    /// holding the artefact's blob, approved by `reviewer-one` (review 11) when `approved`.
    pub fn forge_merged(&self, n: u32, approved: bool) -> FakeForge {
        let head = self.git(&["rev-parse", "HEAD"]).trim().to_owned();
        FakeForge {
            pulls: vec![PullRequestRef {
                number: u64::from(n),
                author: Some("someone".to_owned()),
                head_sha: Some(head.clone()),
                merge_commit: Some(head),
                merged_at: Some("2026-12-17T15:00:00Z".to_owned()),
            }],
            reviews: if approved {
                vec![ReviewRef {
                    id: 11,
                    state: "APPROVED".to_owned(),
                    user: Some("reviewer-one".to_owned()),
                }]
            } else {
                Vec::new()
            },
            files: vec![FileRef {
                filename: POLICY.to_owned(),
                sha: Some(self.head_blob()),
            }],
            error: None,
        }
    }

    /// A merged, approved pull request #1: the answer a reviewed change gets.
    pub fn forge_head(&self) -> FakeForge {
        self.forge_merged(1, true)
    }

    /// A forge that lists no pull request for the commit: a direct push, a local merge.
    pub fn forge_silent(&self) -> FakeForge {
        FakeForge::default()
    }

    /// A merged pull request `n` nobody but its author approved.
    pub fn forge_unreviewed(&self, n: u32) -> FakeForge {
        self.forge_merged(n, false)
    }

    /// A forge that cannot be asked: the token lacks the scope.
    pub fn forge_down(&self) -> FakeForge {
        FakeForge {
            error: Some(ForgeError::Unreachable(
                "gh api: HTTP 401: Bad credentials".to_owned(),
            )),
            ..Default::default()
        }
    }
}

/// The forge's stand-in for the library tests: it knows a pull request by its merge commit, as the
/// association the forge answers for a commit does.
#[derive(Debug, Clone, Default)]
pub struct FakeForge {
    pub pulls: Vec<PullRequestRef>,
    pub reviews: Vec<ReviewRef>,
    pub files: Vec<FileRef>,
    pub error: Option<ForgeError>,
}

impl PullRequests for FakeForge {
    fn pulls_for_commit(&self, sha: &str) -> Result<Vec<PullRequestRef>, ForgeError> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(self
                .pulls
                .iter()
                .filter(|p| p.merge_commit.as_deref() == Some(sha))
                .cloned()
                .collect()),
        }
    }

    fn reviews(&self, _number: u64) -> Result<Vec<ReviewRef>, ForgeError> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(self.reviews.clone()),
        }
    }

    fn files(&self, _number: u64) -> Result<Vec<FileRef>, ForgeError> {
        match &self.error {
            Some(e) => Err(e.clone()),
            None => Ok(self.files.clone()),
        }
    }
}

/// A stand-in `gh` in front of the real binary: `bin/gh` answers `gh api [--paginate] <endpoint>` for the
/// three lists the proof asks (`pulls`, `reviews`, `files`) from `<list>.json` under `answers`, or in pages
/// from `<list>.page1.json`, `page2`, ... as GitHub pages a long list: a call without `--paginate` gets the
/// first page and success (GitHub's default page is 30 items), a call with it gets every page. A
/// `<list>.next-unreachable` marker makes the call print the first page and fail, the worst a streaming `gh`
/// can show the proof. `down` fails every call like an API whose token lacks the scope. Every call is
/// appended to `calls.log`. The binary finds the stand-in on `PATH` as it would find the real one; nothing in
/// the product knows.
pub struct StandInGh {
    pub bin: PathBuf,
    pub answers: PathBuf,
}

impl StandInGh {
    pub fn install(root: &Path) -> Self {
        let bin = root.join("fake-bin");
        let answers = root.join("fake-gh");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&answers).unwrap();
        std::fs::write(
            bin.join("gh"),
            concat!(
                "#!/bin/sh\n",
                "if [ -f \"$FAKE_GH_DIR/down\" ]; then echo \"gh: HTTP 401: Bad credentials (https://docs.github.com/rest)\" >&2; exit 1; fi\n",
                "echo \"$*\" >> \"$FAKE_GH_DIR/calls.log\"\n",
                "paginate=0\n",
                "endpoint=\n",
                "for arg in \"$@\"; do\n",
                "  case \"$arg\" in\n",
                "    --paginate) paginate=1 ;;\n",
                "    api) ;;\n",
                "    *) endpoint=\"$arg\" ;;\n",
                "  esac\n",
                "done\n",
                "case \"$endpoint\" in\n",
                "  */commits/*/pulls*) name=pulls ;;\n",
                "  */pulls/*/reviews*) name=reviews ;;\n",
                "  */pulls/*/files*) name=files ;;\n",
                "  *) echo \"fake gh: unexpected endpoint $endpoint\" >&2; exit 1 ;;\n",
                "esac\n",
                "d=\"$FAKE_GH_DIR\"\n",
                "if [ ! -f \"$d/$name.page1.json\" ]; then exec cat \"$d/$name.json\"; fi\n",
                "if [ \"$paginate\" = 0 ]; then exec cat \"$d/$name.page1.json\"; fi\n",
                "cat \"$d/$name.page1.json\"\n",
                "p=2\n",
                "while [ -f \"$d/$name.page$p.json\" ]; do\n",
                "  if [ -f \"$d/$name.next-unreachable\" ]; then echo \"gh: HTTP 502: Bad Gateway (https://docs.github.com/rest)\" >&2; exit 1; fi\n",
                "  cat \"$d/$name.page$p.json\"\n",
                "  p=$((p+1))\n",
                "done\n",
                "exit 0\n",
            ),
        )
        .unwrap();
        set_mode(&bin.join("gh"), 0o755);
        let gh = Self { bin, answers };
        gh.reset();
        gh
    }

    /// The three lists the proof asks, as the stand-in names their answer files.
    const LISTS: [&'static str; 3] = ["pulls", "reviews", "files"];

    /// Forgets the paged answer of `list` (its marker too).
    fn clear_pages(&self, list: &str) {
        for i in 1..=8 {
            let page = self.answers.join(format!("{list}.page{i}.json"));
            if page.exists() {
                std::fs::remove_file(page).unwrap();
            }
        }
        let _ = std::fs::remove_file(self.answers.join(format!("{list}.next-unreachable")));
    }

    /// A list answered in pages, as GitHub pages a long one: `pages[0]` is the first page. A call without
    /// `--paginate` gets that page and success; with it, every page.
    pub fn pages(&self, list: &str, pages: &[&str]) {
        assert!(Self::LISTS.contains(&list), "{list}");
        assert!(!pages.is_empty(), "at least one page");
        self.clear_pages(list);
        for (i, page) in pages.iter().enumerate() {
            std::fs::write(self.answers.join(format!("{list}.page{}.json", i + 1)), page).unwrap();
        }
    }

    /// The page after the first of `list` cannot be read: `gh` prints the first page and fails.
    pub fn next_unreachable(&self, list: &str) {
        assert!(Self::LISTS.contains(&list), "{list}");
        std::fs::write(self.answers.join(format!("{list}.next-unreachable")), "").unwrap();
    }

    /// Every command line the stand-in was given, in order.
    pub fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.answers.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// No pull request, no review, no file, the API up.
    pub fn reset(&self) {
        for list in Self::LISTS {
            std::fs::write(self.answers.join(format!("{list}.json")), "[]").unwrap();
            self.clear_pages(list);
        }
        let _ = std::fs::remove_file(self.answers.join("down"));
        let _ = std::fs::remove_file(self.answers.join("calls.log"));
    }

    /// The environment a child needs to find the stand-in: `PATH` in front, the answers directory.
    pub fn env(&self) -> Vec<(String, String)> {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        vec![
            ("PATH".to_owned(), path),
            ("FAKE_GH_DIR".to_owned(), self.answers.display().to_string()),
        ]
    }

    /// One open (unmerged) pull request `n` by `author`: never a review.
    pub fn open_pull(&self, n: u32, author: &str) {
        self.clear_pages("pulls");
        let head = "0".repeat(40);
        std::fs::write(
            self.answers.join("pulls.json"),
            format!(
                "[{{\"number\":{n},\"state\":\"open\",\"merged\":false,\"merged_at\":null,\"merge_commit_sha\":null,\"head\":{{\"sha\":\"{head}\"}},\"user\":{{\"login\":\"{author}\"}}}}]"
            ),
        )
        .unwrap();
    }

    /// A merged pull request `n` by `author` whose merge commit is the fixture repository's HEAD.
    pub fn merged_pull(&self, repo: &Path, n: u32, author: &str) {
        self.clear_pages("pulls");
        let head = git(repo, &["rev-parse", "HEAD"]).trim().to_owned();
        std::fs::write(
            self.answers.join("pulls.json"),
            format!(
                "[{{\"number\":{n},\"state\":\"closed\",\"merged\":true,\"merged_at\":\"2026-12-17T15:00:00Z\",\"merge_commit_sha\":\"{head}\",\"head\":{{\"sha\":\"{head}\"}},\"user\":{{\"login\":\"{author}\"}}}}]"
            ),
        )
        .unwrap();
    }

    /// The artefact's blob at the fixture repository's HEAD, as the pull request's head holds it; another
    /// `blob` is a merge whose tree is not the head.
    pub fn artefact_file(&self, repo: &Path, blob: Option<&str>) {
        self.clear_pages("files");
        let blob = match blob {
            Some(b) => b.to_owned(),
            None => git(repo, &["rev-parse", &format!("HEAD:{POLICY}")])
                .trim()
                .to_owned(),
        };
        std::fs::write(
            self.answers.join("files.json"),
            format!("[{{\"filename\":\"{POLICY}\",\"sha\":\"{blob}\"}}]"),
        )
        .unwrap();
    }

    pub fn reviews(&self, json: &str) {
        self.clear_pages("reviews");
        std::fs::write(self.answers.join("reviews.json"), json).unwrap();
    }

    pub fn down(&self) {
        std::fs::write(self.answers.join("down"), "").unwrap();
    }
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn list(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort_unstable();
    names
}
