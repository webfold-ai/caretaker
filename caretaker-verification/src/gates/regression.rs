//! `NoRegression`: no test that passed at the base commit fails at `HEAD`.
//!
//! A dependency bump that breaks tests is fixed, not shipped and not handed back as a question.
//! This runs the repository's test command at the base commit (a `git worktree` under
//! `<workdir>/.caretaker/base-worktree`, never `/tmp`) and at `HEAD`, reads the libtest lines of
//! both runs, and fails when
//!
//! * a test that passed at the base does not pass at `HEAD` (failed, is now `#[ignore]`d, or was
//!   removed), or
//! * a test that did not exist (or was ignored) at the base fails at `HEAD`, or
//! * `HEAD` did not compile, or the output cannot be reconciled with libtest's own totals.
//!
//! There is no waiver flag, no allow-list and no `--skip` option.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use tracing::instrument;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::base_fresh::{resolve_base, short_ref};
use super::{failed, gate_evidence, git, git_ok, run_merged, scratch_dir};
use crate::{Driver, VerificationResult};

/// The test command when none is given. `--no-fail-fast` matters: without it cargo stops at the
/// first failing test binary and every later binary's tests would read as removed.
pub const DEFAULT_TEST_COMMAND: &str = "cargo test --workspace --all-features --no-fail-fast";

/// What one test did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestOutcome {
    Passed,
    Failed,
    Ignored,
}

impl TestOutcome {
    /// Failed beats ignored beats passed, so a duplicate key can only hide a pass, never a failure.
    fn severity(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Ignored => 1,
            Self::Failed => 2,
        }
    }
}

/// The counts libtest prints in its `test result:` lines, summed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub measured: usize,
}

impl Totals {
    fn add(&mut self, other: Totals) {
        self.passed += other.passed;
        self.failed += other.failed;
        self.ignored += other.ignored;
        self.measured += other.measured;
    }
}

/// A parsed `cargo test` run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LibtestRun {
    /// `binary (descr) :: test name` to what it did.
    pub tests: BTreeMap<String, TestOutcome>,
    /// What the `test … ... ok|FAILED|ignored|bench` lines add up to.
    pub parsed: Totals,
    /// What the `test result:` lines say. Equal to `parsed` unless the output was not libtest's
    /// pretty format (`--quiet` prints dots), in which case the gate refuses to guess.
    pub reported: Totals,
    /// How many `test result:` lines there were (one per test binary and doc-test run).
    pub result_lines: usize,
}

fn binary_stem(path: &str) -> &str {
    let file = path.rsplit('/').next().unwrap_or(path);
    match file.rsplit_once('-') {
        Some((stem, hash)) if hash.len() >= 8 && hash.chars().all(|c| c.is_ascii_hexdigit()) => stem,
        _ => file,
    }
}

/// `Running unittests src/lib.rs (target/debug/deps/foo-0a1b2c3d4e5f6a7b)` as `foo (unittests src/lib.rs)`;
/// `Doc-tests foo` as `foo (doc-tests)`. Same-named tests in different binaries must not collide.
fn context_of(line: &str) -> Option<String> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix("Running ") {
        return Some(match rest.rsplit_once(" (") {
            Some((descr, path)) => format!("{} ({descr})", binary_stem(path.trim_end_matches(')'))),
            None => format!("{} ({rest})", binary_stem(rest)),
        });
    }
    line.strip_prefix("Doc-tests ")
        .map(|krate| format!("{} (doc-tests)", krate.trim()))
}

fn parse_totals(line: &str) -> Option<Totals> {
    // `test result::...` is an ordinary test, even if its name contains ". ".
    let rest = line.trim().strip_prefix("test result: ")?;
    let counts = rest
        .strip_prefix("ok. ")
        .or_else(|| rest.strip_prefix("FAILED. "))?;
    let mut parts = counts.split(';');
    let mut count = |label: &str| parts.next()?.trim().strip_suffix(label)?.parse().ok();
    Some(Totals {
        passed: count(" passed")?,
        failed: count(" failed")?,
        ignored: count(" ignored")?,
        measured: count(" measured")?,
    })
}

fn test_body(line: &str) -> Option<&str> {
    // A child process can finish writing a JSON object without a newline. Only
    // accept a record immediately after a complete object, never inside a string.
    let line = if line.starts_with('{') {
        let mut objects = serde_json::Deserializer::from_str(line).into_iter::<serde_json::Value>();
        objects.next()?.ok()?;
        &line[objects.byte_offset()..]
    } else {
        line
    };
    line.strip_prefix("test ")
}

/// Parse `cargo test` output (stdout and stderr in one stream, in order). Pure.
///
/// Reads libtest's pretty lines: `test <name> ... ok|FAILED|ignored[, reason]|bench: …`, and tracks
/// the `Running …` / `Doc-tests …` line before them so the same test name in two binaries stays
/// two tests. Nothing is dropped: an `ignored` test is recorded as ignored.
#[must_use]
pub fn parse_libtest(output: &str) -> LibtestRun {
    let mut run = LibtestRun::default();
    let mut context = String::from("?");
    for raw in output.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(c) = context_of(line) {
            context = c;
            continue;
        }
        if let Some(t) = parse_totals(line) {
            run.reported.add(t);
            run.result_lines += 1;
            continue;
        }
        let Some(body) = test_body(line) else {
            continue;
        };
        let Some((name, result)) = body.rsplit_once(" ... ") else {
            continue;
        };
        let result = result.trim();
        let outcome = if result == "ok" {
            run.parsed.passed += 1;
            TestOutcome::Passed
        } else if result.starts_with("FAILED") {
            run.parsed.failed += 1;
            TestOutcome::Failed
        } else if result == "ignored" || result.starts_with("ignored,") {
            run.parsed.ignored += 1;
            TestOutcome::Ignored
        } else if result.starts_with("bench:") {
            run.parsed.measured += 1;
            TestOutcome::Passed
        } else {
            continue;
        };
        let key = format!("{context} :: {}", name.trim());
        let entry = run.tests.entry(key).or_insert(outcome);
        if outcome.severity() > entry.severity() {
            *entry = outcome;
        }
    }
    run
}

/// Why a parsed run cannot be trusted, if it cannot.
///
/// # Errors
/// A reason when the test lines do not add up to libtest's own `test result:` totals (for example
/// `--quiet`, which prints dots, or interleaved output).
pub fn check_consistent(run: &LibtestRun) -> Result<(), String> {
    if run.result_lines == 0 {
        return Err("no complete libtest summary found".to_owned());
    }
    if run.parsed == run.reported {
        Ok(())
    } else {
        Err(format!(
            "the `test … ok` lines ({} passed, {} failed, {} ignored, {} measured) do not add up to libtest's totals \
             ({} passed, {} failed, {} ignored, {} measured); the output is not in libtest's pretty format \
             (do not pass --quiet), so the run cannot be compared",
            run.parsed.passed,
            run.parsed.failed,
            run.parsed.ignored,
            run.parsed.measured,
            run.reported.passed,
            run.reported.failed,
            run.reported.ignored,
            run.reported.measured
        ))
    }
}

/// Whether a cargo run failed to build rather than failed its tests: it exited non-zero and either
/// says so or never reached a single `test result:` line.
#[must_use]
pub fn build_failed(exit_code: Option<i32>, output: &str, run: &LibtestRun) -> bool {
    exit_code != Some(0) && (output.contains("could not compile") || run.result_lines == 0)
}

/// What became of a test that passed at the base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Now {
    Failed,
    Ignored,
    Removed,
}

/// A test that passed at the base and does not pass at `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Regression {
    pub test: String,
    pub now: Now,
}

/// The comparison of two runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegressionReport {
    /// Passed at the base, does not pass at `HEAD`.
    pub regressed: Vec<Regression>,
    /// Failing at `HEAD`, and not failing at the base (new, or it was ignored there).
    pub new_failures: Vec<String>,
    /// Failing at both: not caused by this change, listed so they are not invisible.
    pub preexisting_failures: Vec<String>,
    pub base_passed: usize,
    pub head_passed: usize,
    /// Passing at `HEAD`, absent at the base.
    pub new_passing: usize,
}

impl RegressionReport {
    #[must_use]
    pub fn is_regression(&self) -> bool {
        !self.regressed.is_empty() || !self.new_failures.is_empty()
    }
}

/// Compare the base run with the `HEAD` run. Pure.
#[must_use]
pub fn diff_tests(
    base: &BTreeMap<String, TestOutcome>,
    head: &BTreeMap<String, TestOutcome>,
) -> RegressionReport {
    let mut report = RegressionReport {
        base_passed: base.values().filter(|o| **o == TestOutcome::Passed).count(),
        head_passed: head.values().filter(|o| **o == TestOutcome::Passed).count(),
        ..RegressionReport::default()
    };
    for (name, outcome) in base {
        if *outcome != TestOutcome::Passed {
            continue;
        }
        match head.get(name) {
            Some(TestOutcome::Passed) => {}
            Some(TestOutcome::Failed) => report.regressed.push(Regression {
                test: name.clone(),
                now: Now::Failed,
            }),
            Some(TestOutcome::Ignored) => report.regressed.push(Regression {
                test: name.clone(),
                now: Now::Ignored,
            }),
            None => report.regressed.push(Regression {
                test: name.clone(),
                now: Now::Removed,
            }),
        }
    }
    for (name, outcome) in head {
        match (outcome, base.get(name)) {
            (TestOutcome::Failed, Some(TestOutcome::Failed)) => {
                report.preexisting_failures.push(name.clone())
            }
            (TestOutcome::Failed, Some(TestOutcome::Passed)) => {} // already a regression
            (TestOutcome::Failed, _) => report.new_failures.push(name.clone()),
            (TestOutcome::Passed, None) => report.new_passing += 1,
            _ => {}
        }
    }
    report
}

fn list(items: impl Iterator<Item = String>) -> String {
    items.map(|i| format!("\n  - {i}")).collect()
}

/// The failure text for a regression report. Pure.
#[must_use]
pub fn regression_summary(base_label: &str, report: &RegressionReport) -> String {
    let mut text = format!(
        "{} regression(s) against {base_label} ({} tests passed there, {} pass now)",
        report.regressed.len() + report.new_failures.len(),
        report.base_passed,
        report.head_passed
    );
    if !report.regressed.is_empty() {
        text.push_str("\npassed at the base, not at HEAD:");
        text.push_str(&list(report.regressed.iter().map(|r| {
            format!(
                "{} ({})",
                r.test,
                match r.now {
                    Now::Failed => "now FAILED",
                    Now::Ignored => "now ignored",
                    Now::Removed => "REMOVED",
                }
            )
        })));
    }
    if !report.new_failures.is_empty() {
        text.push_str("\nnew tests failing at HEAD:");
        text.push_str(&list(report.new_failures.iter().cloned()));
    }
    text.push_str(
        "\nfix the code (or the dependency bump) so these pass again; there is no waiver, allow-list or --skip",
    );
    text
}

/// A removal of a worktree that happens on every exit path.
struct BaseWorktree {
    repo: PathBuf,
    path: PathBuf,
}

impl BaseWorktree {
    fn cleanup(&self) {
        let run = |args: &[&str]| {
            let _ = std::process::Command::new("git")
                .args(args)
                .current_dir(&self.repo)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        };
        if let Some(path) = self.path.to_str() {
            run(&["worktree", "remove", "--force", path]);
        }
        let _ = std::fs::remove_dir_all(&self.path);
        run(&["worktree", "prune"]);
    }

    /// Create a detached worktree of `sha`, replacing a stale one left by an interrupted run.
    async fn create(repo: &Path, sha: &str) -> Result<Self, String> {
        let path = scratch_dir(repo).join("base-worktree");
        let guard = Self {
            repo: repo.to_path_buf(),
            path,
        };
        guard.cleanup();
        if let Some(parent) = guard.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let path_text = guard.path.display().to_string();
        git_ok(repo, &["worktree", "add", "--detach", "--force", &path_text, sha]).await?;
        Ok(guard)
    }
}

impl Drop for BaseWorktree {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Split a test command into cargo arguments. A leading `cargo` is dropped: the runner supplies
/// the cargo executable (and its environment).
///
/// # Errors
/// A reason when the command is empty, is not a cargo command, or is not a `test` invocation.
pub fn cargo_args(command: &str) -> Result<Vec<String>, String> {
    let mut words: Vec<&str> = command.split_whitespace().collect();
    if words.first() == Some(&"cargo") {
        words.remove(0);
    }
    let subcommand = words.iter().find(|w| !w.starts_with('+'));
    match subcommand {
        None => Err("the test command is empty".to_owned()),
        Some(&"test") => Ok(words.iter().map(|s| (*s).to_owned()).collect()),
        Some(other) => Err(format!(
            "the test command must be a `cargo test …` invocation, got `{other}` (libtest output is what is compared)"
        )),
    }
}

struct SuiteRun {
    exit: Option<i32>,
    output: String,
    parsed: LibtestRun,
    build_failed: bool,
}

async fn run_suite(
    runner: &CargoRunner,
    dir: &Path,
    args: &[String],
    log: &Path,
) -> Result<SuiteRun, String> {
    let opts = runner.options();
    let timeout: Duration = opts.timeout;
    let (exit, output) = run_merged(&opts.cargo_path, args, dir, &opts.env, timeout, log).await?;
    let parsed = parse_libtest(&output);
    let build_failed = build_failed(exit, &output, &parsed);
    Ok(SuiteRun {
        exit,
        output,
        parsed,
        build_failed,
    })
}

fn tail(output: &str, lines: usize) -> String {
    let all: Vec<&str> = output.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Did `HEAD`'s working tree differ from `HEAD`'s commit (uncommitted or untracked work)? The
/// gate's own scratch directory does not count.
async fn worktree_dirty(workdir: &Path) -> Result<bool, String> {
    // Not `git_ok`: its trim would eat the leading space of the first status line.
    let out = git(workdir, &["status", "--porcelain"]).await?;
    if !out.success() {
        return Err(format!("`git status` failed: {}", out.message()));
    }
    Ok(out
        .stdout
        .lines()
        .any(|l| !l.get(3..).unwrap_or("").starts_with(".caretaker")))
}

/// Fails when a test that passed at the base does not pass at `HEAD`.
#[derive(Debug, Clone)]
pub struct NoRegressionDriver {
    command: String,
    explicit_base: Option<String>,
}

impl Default for NoRegressionDriver {
    fn default() -> Self {
        Self::new(None)
    }
}

impl NoRegressionDriver {
    /// `command` is the test command ([`DEFAULT_TEST_COMMAND`] when `None`). The base comes from
    /// `CARETAKER_BASE` / `origin/HEAD` / `origin/main` / `origin/master`, as for `BaseFresh`.
    #[must_use]
    pub fn new(command: Option<String>) -> Self {
        Self {
            command: command
                .filter(|c| !c.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TEST_COMMAND.to_owned()),
            explicit_base: std::env::var(super::base_fresh::BASE_ENV)
                .ok()
                .filter(|v| !v.trim().is_empty()),
        }
    }

    /// Compare against `base` instead of the environment (tests, callers that know the target).
    #[must_use]
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.explicit_base = Some(base.into());
        self
    }

    /// Everything the gate does, as a pass summary or a failure reason.
    ///
    /// # Errors
    /// `Err(reason)` is a failing gate: the comparison found a regression, or could not be made.
    #[instrument(err, skip_all, fields(workdir = %workdir.display()))]
    pub async fn evaluate(&self, runner: &CargoRunner, workdir: &Path) -> Result<String, String> {
        let args = cargo_args(&self.command)?;
        let head_sha = git_ok(workdir, &["rev-parse", "HEAD"]).await.map_err(|e| {
            format!(
                "cannot read HEAD (is {} a git repository with a commit?): {e}",
                workdir.display()
            )
        })?;
        let base = resolve_base(workdir, self.explicit_base.as_deref())
            .await
            .map_err(|e| format!("no base commit to compare against: {e}"))?;
        let merge_base = git_ok(workdir, &["merge-base", &base.sha, "HEAD"])
            .await
            .map_err(|e| format!("{} shares no history with HEAD: {e}", short_ref(&base.name)))?;
        let label = format!(
            "{} ({})",
            short_ref(&base.name),
            merge_base.get(..7).unwrap_or(&merge_base)
        );
        if merge_base == head_sha && !worktree_dirty(workdir).await? {
            return Ok(format!(
                "VACUOUS: HEAD is the base ({label}); nothing to compare, so no regression is possible"
            ));
        }

        let logs = scratch_dir(workdir);
        let head = run_suite(runner, workdir, &args, &logs.join("head-test.log")).await?;
        if head.build_failed {
            return Err(format!(
                "HEAD did not compile (or run any tests); `{}` exited {:?}. Last output:\n{}",
                self.command,
                head.exit,
                tail(&head.output, 25)
            ));
        }
        check_consistent(&head.parsed).map_err(|e| format!("HEAD run: {e}"))?;

        let worktree = BaseWorktree::create(workdir, &merge_base).await?;
        let base_run = run_suite(runner, &worktree.path, &args, &logs.join("base-test.log")).await;
        drop(worktree);
        let base_run = base_run.map_err(|e| format!("base run ({label}): {e}"))?;
        if base_run.build_failed {
            return Ok(format!(
                "base {label} does not build, so no test passed there and none can regress; \
                 HEAD builds and runs {} test(s)",
                head.parsed.tests.len()
            ));
        }
        check_consistent(&base_run.parsed).map_err(|e| format!("base run ({label}): {e}"))?;

        let report = diff_tests(&base_run.parsed.tests, &head.parsed.tests);
        if report.is_regression() {
            return Err(regression_summary(&label, &report));
        }
        let mut text = format!(
            "no regression against {label}: {} test(s) passed there, {} pass at HEAD ({} new)",
            report.base_passed, report.head_passed, report.new_passing
        );
        if !report.preexisting_failures.is_empty() {
            text.push_str(&format!(
                "; {} test(s) already failed at the base and still do (not caused by this change)",
                report.preexisting_failures.len()
            ));
        }
        Ok(text)
    }
}

#[async_trait]
impl Driver for NoRegressionDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::RegressionCheck
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-no-regression";
        Ok(match self.evaluate(runner, workdir).await {
            Ok(summary) => gate_evidence(
                subject,
                self.kind(),
                producer,
                EvidenceStatus::Passed,
                summary,
                started,
            ),
            Err(reason) => failed(subject, self.kind(), producer, reason, started),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::gates::testkit::{commit_file, git as tgit, origin_and_work, scratch, write};
    use caretaker_cargo::runner::RunnerOptions;
    use caretaker_domain::{
        digest::Digest,
        identifier::{GitSha, PatchId, RepositoryId},
    };

    const TWO_BINARIES: &str = "\
   Compiling fixture v0.1.0 (/x)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.52s
     Running unittests src/lib.rs (target/debug/deps/fixture-0123456789abcdef)
running 4 tests
test tests::adds ... ok
test tests::slow ... ignored
test tests::slow_with_reason ... ignored, takes a minute
test tests::breaks ... FAILED

failures:

failures:
    tests::breaks

test result: FAILED. 1 passed; 1 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running tests/it.rs (target/debug/deps/it-fedcba9876543210)
running 1 test
test tests::adds ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests fixture
running 2 tests
test src/lib.rs - add (line 3) ... ok
test src/lib.rs - sub (line 9) ... bench:       12 ns/iter (+/- 1)

test result: ok. 1 passed; 0 failed; 0 ignored; 1 measured; 0 filtered out; finished in 0.01s
";

    fn map(items: &[(&str, TestOutcome)]) -> BTreeMap<String, TestOutcome> {
        items.iter().map(|(n, o)| ((*n).to_owned(), *o)).collect()
    }

    #[test]
    fn parses_every_libtest_result_and_keeps_binaries_apart() {
        let run = parse_libtest(TWO_BINARIES);
        assert_eq!(run.result_lines, 3);
        // Same name in two binaries is two tests.
        assert_eq!(
            run.tests["fixture (unittests src/lib.rs) :: tests::adds"],
            TestOutcome::Passed
        );
        assert_eq!(run.tests["it (tests/it.rs) :: tests::adds"], TestOutcome::Passed);
        assert_eq!(
            run.tests["fixture (unittests src/lib.rs) :: tests::breaks"],
            TestOutcome::Failed
        );
        // Ignored is recorded, not dropped: with and without a reason.
        assert_eq!(
            run.tests["fixture (unittests src/lib.rs) :: tests::slow"],
            TestOutcome::Ignored
        );
        assert_eq!(
            run.tests["fixture (unittests src/lib.rs) :: tests::slow_with_reason"],
            TestOutcome::Ignored
        );
        // Doc tests keep their `file - item (line n)` names.
        assert_eq!(
            run.tests["fixture (doc-tests) :: src/lib.rs - add (line 3)"],
            TestOutcome::Passed
        );
        assert_eq!(run.tests.len(), 7);
        assert_eq!(
            run.parsed,
            Totals {
                passed: 3,
                failed: 1,
                ignored: 2,
                measured: 1
            }
        );
        assert_eq!(run.parsed, run.reported);
        assert!(check_consistent(&run).is_ok());
    }

    #[test]
    fn joined_json_and_result_module_keep_exact_names_and_outcomes() {
        let output = r#"running 2 tests
{"note":"}test fake ... ok"}test proxy ... ok
test result::tests::round_trip ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
"#;
        let base = parse_libtest(output);
        check_consistent(&base).unwrap();
        assert_eq!(base.result_lines, 1);
        assert_eq!(base.tests["? :: proxy"], TestOutcome::Passed);
        assert_eq!(base.tests["? :: result::tests::round_trip"], TestOutcome::Passed);

        let head = parse_libtest(
            r#"running 1 test
{"status":"error"}test proxy ... FAILED
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
"#,
        );
        check_consistent(&head).unwrap();
        let report = diff_tests(&base.tests, &head.tests);
        assert!(report.is_regression());
        assert_eq!(report.regressed[0].now, Now::Failed);
        assert_eq!(report.regressed[1].now, Now::Removed);
    }

    #[test]
    fn malformed_or_truncated_output_cannot_supply_a_pass() {
        let summary =
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s";
        for line in [
            "{broken}test t ... ok",
            "{}noise test t ... ok",
            "test t ... FAILED",
        ] {
            assert!(check_consistent(&parse_libtest(&format!("{line}\n{summary}"))).is_err());
        }
        for output in [
            "running 1 test",
            "test result::t ... ok",
            "test t ... ok\ntest result: ok. 1 passed;",
        ] {
            assert!(check_consistent(&parse_libtest(output)).is_err());
        }
    }

    #[test]
    fn quiet_output_is_refused_rather_than_read_as_no_tests() {
        let quiet = "     Running unittests src/lib.rs (target/debug/deps/fixture-0123456789abcdef)\n\nrunning 2 tests\n..\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let run = parse_libtest(quiet);
        assert!(run.tests.is_empty());
        let err = check_consistent(&run).unwrap_err();
        assert!(err.contains("--quiet"), "{err}");
    }

    #[test]
    fn a_duplicate_key_can_hide_a_pass_but_never_a_failure() {
        let out =
            "Running tests/a.rs (target/debug/deps/a-0123456789abcdef)\ntest t ... FAILED\ntest t ... ok\n";
        assert_eq!(
            parse_libtest(out).tests.values().next(),
            Some(&TestOutcome::Failed)
        );
    }

    #[test]
    fn build_failure_is_told_apart_from_failing_tests() {
        let failing = parse_libtest(TWO_BINARIES);
        assert!(!build_failed(Some(101), TWO_BINARIES, &failing));
        let out = "error[E0425]: cannot find value `x`\nerror: could not compile `fixture` (lib test) due to 1 previous error\n";
        assert!(build_failed(Some(101), out, &parse_libtest(out)));
        // No test result line at all and a non-zero exit is also not a test run.
        assert!(build_failed(
            Some(101),
            "error: no such command",
            &LibtestRun::default()
        ));
        assert!(!build_failed(Some(0), "", &LibtestRun::default()));
    }

    #[test]
    fn diff_reports_failed_ignored_and_removed_and_new_failures() {
        use TestOutcome::{Failed, Ignored, Passed};
        let base = map(&[
            ("a", Passed),
            ("b", Passed),
            ("c", Passed),
            ("d", Passed),
            ("e", Failed),
            ("f", Ignored),
        ]);
        let head = map(&[
            ("a", Failed),
            ("b", Ignored),
            // c removed
            ("d", Passed),
            ("e", Failed),
            ("f", Failed),
            ("g", Failed),
            ("h", Passed),
        ]);
        let r = diff_tests(&base, &head);
        assert_eq!(
            r.regressed,
            vec![
                Regression {
                    test: "a".into(),
                    now: Now::Failed
                },
                Regression {
                    test: "b".into(),
                    now: Now::Ignored
                },
                Regression {
                    test: "c".into(),
                    now: Now::Removed
                },
            ]
        );
        assert_eq!(r.new_failures, vec!["f".to_owned(), "g".to_owned()]);
        assert_eq!(r.preexisting_failures, vec!["e".to_owned()]);
        assert_eq!((r.base_passed, r.head_passed, r.new_passing), (4, 2, 1));
        assert!(r.is_regression());
        let text = regression_summary("origin/main (abc1234)", &r);
        for needle in [
            "a (now FAILED)",
            "b (now ignored)",
            "c (REMOVED)",
            "- g",
            "no waiver",
        ] {
            assert!(text.contains(needle), "{needle} missing from {text}");
        }
    }

    #[test]
    fn a_new_passing_test_and_pre_existing_failures_are_not_regressions() {
        use TestOutcome::{Failed, Passed};
        let base = map(&[("a", Passed), ("e", Failed)]);
        let head = map(&[("a", Passed), ("e", Failed), ("new", Passed)]);
        let r = diff_tests(&base, &head);
        assert!(!r.is_regression(), "{r:?}");
        assert_eq!(r.new_passing, 1);
        assert_eq!(r.preexisting_failures, vec!["e".to_owned()]);
    }

    #[test]
    fn test_command_must_be_cargo_test() {
        assert_eq!(
            cargo_args("cargo test --workspace --no-fail-fast").unwrap(),
            vec!["test", "--workspace", "--no-fail-fast"]
        );
        assert_eq!(cargo_args("+nightly test -p x").unwrap()[0], "+nightly");
        assert!(cargo_args("   ").is_err());
        assert!(cargo_args("make test").is_err());
        assert!(cargo_args("cargo build").is_err());
        assert!(DEFAULT_TEST_COMMAND.contains("--no-fail-fast"));
    }

    // ---- the gate against real git repositories and real cargo runs -------------------------

    const MANIFEST: &str =
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n";
    const LIB_BASE: &str = "\
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds() {
        assert_eq!(add(1, 2), 3);
    }

    #[test]
    fn also_adds() {
        assert_eq!(add(2, 2), 4);
    }
}
";

    fn subject() -> EvaluationSubject {
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("a"),
            base_sha: GitSha::new("b"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("p"),
            profile_digest: Digest::sha256_hex("q"),
            environment: None,
        }
    }

    /// A fixture repository whose base commit (pushed to origin) has two passing tests.
    fn fixture(root: &Path) -> (PathBuf, CargoRunner) {
        let (_origin, work) = origin_and_work(root);
        write(&work, "Cargo.toml", MANIFEST);
        commit_file(&work, "src/lib.rs", LIB_BASE, "base: two tests");
        tgit(&work, &["push", "-q", "origin", "main"]);
        let runner = CargoRunner::new(RunnerOptions {
            env: vec![
                ("CARGO_TERM_COLOR".into(), "never".into()),
                (
                    "CARGO_TARGET_DIR".into(),
                    root.join("target").display().to_string(),
                ),
                ("CARGO_INCREMENTAL".into(), "0".into()),
                ("CARGO_BUILD_JOBS".into(), "2".into()),
            ],
            timeout: std::time::Duration::from_secs(600),
            ..RunnerOptions::default()
        });
        (work, runner)
    }

    async fn gate(runner: &CargoRunner, work: &Path) -> Evidence {
        NoRegressionDriver::new(None)
            .with_base("origin/main")
            .execute(&subject(), runner, work)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn control_a_head_that_keeps_every_test_passing_passes() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        // A new passing test is not a regression.
        let lib =
            format!("{LIB_BASE}\n#[cfg(test)]\nmod more {{\n    #[test]\n    fn brand_new() {{}}\n}}\n");
        commit_file(&work, "src/lib.rs", &lib, "head: adds a test");
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
        assert!(
            ev.summary.contains("no regression") && ev.summary.contains("1 new"),
            "{}",
            ev.summary
        );
        assert_eq!(ev.kind, EvidenceKind::RegressionCheck);
    }

    #[tokio::test]
    async fn fails_when_a_test_that_passed_at_base_fails_at_head() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        commit_file(
            &work,
            "src/lib.rs",
            &LIB_BASE.replace("a + b", "a - b"),
            "head: breaks add",
        );
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("tests::adds (now FAILED)"), "{}", ev.summary);
        assert!(ev.summary.contains("no waiver"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn fails_when_a_test_that_passed_at_base_is_ignored_at_head() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        commit_file(
            &work,
            "src/lib.rs",
            &LIB_BASE.replace(
                "    #[test]\n    fn adds()",
                "    #[test]\n    #[ignore]\n    fn adds()",
            ),
            "head: ignores a test",
        );
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("tests::adds (now ignored)"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn fails_when_a_test_that_passed_at_base_is_removed_at_head() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        let removed = LIB_BASE.replace(
            "    #[test]\n    fn also_adds() {\n        assert_eq!(add(2, 2), 4);\n    }\n",
            "",
        );
        assert_ne!(removed, LIB_BASE);
        commit_file(&work, "src/lib.rs", &removed, "head: deletes a test");
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(
            ev.summary.contains("tests::also_adds (REMOVED)"),
            "{}",
            ev.summary
        );
    }

    #[tokio::test]
    async fn fails_when_head_does_not_compile() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        commit_file(
            &work,
            "src/lib.rs",
            &LIB_BASE.replace("a + b", "a + undefined_name"),
            "head: broken",
        );
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("did not compile"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn fails_when_a_new_test_fails_at_head() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        let lib = format!("{LIB_BASE}\n#[cfg(test)]\nmod more {{\n    #[test]\n    fn brand_new() {{\n        panic!(\"no\");\n    }}\n}}\n");
        commit_file(&work, "src/lib.rs", &lib, "head: adds a failing test");
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(
            ev.summary.contains("new tests failing at HEAD") && ev.summary.contains("brand_new"),
            "{}",
            ev.summary
        );
    }

    #[tokio::test]
    async fn uncommitted_breakage_is_a_regression_too() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        // HEAD is the base commit, but the working tree is not: not vacuous.
        write(&work, "src/lib.rs", &LIB_BASE.replace("a + b", "a - b"));
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("tests::adds (now FAILED)"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn head_equal_to_base_passes_vacuously_and_says_so() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Passed, "{}", ev.summary);
        assert!(ev.summary.starts_with("VACUOUS"), "{}", ev.summary);
        // The base worktree is never left behind, and the head was never built for a vacuous pass.
        assert!(!work.join(".caretaker/base-worktree").exists());
    }

    #[tokio::test]
    async fn the_base_worktree_is_removed_after_a_run_and_a_stale_one_is_replaced() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        // Leftover from an interrupted run.
        write(&work, ".caretaker/base-worktree/junk", "stale");
        commit_file(
            &work,
            "src/lib.rs",
            &LIB_BASE.replace("a + b", "a - b"),
            "head: breaks add",
        );
        let ev = gate(&runner, &work).await;
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(!work.join(".caretaker/base-worktree").exists());
        assert!(!tgit(&work, &["worktree", "list"]).contains("base-worktree"));
    }

    #[tokio::test]
    async fn no_base_to_compare_with_is_a_failure() {
        let dir = scratch();
        tgit(dir.path(), &["init", "-q", "-b", "main"]);
        commit_file(dir.path(), "Cargo.toml", MANIFEST, "only commit");
        let ev = NoRegressionDriver::new(None)
            .with_base("origin/main")
            .execute(&subject(), &CargoRunner::default(), dir.path())
            .await
            .unwrap();
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("no base commit"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn a_non_test_command_is_a_failure() {
        let dir = scratch();
        let (work, runner) = fixture(dir.path());
        let ev = NoRegressionDriver::new(Some("make test".into()))
            .with_base("origin/main")
            .execute(&subject(), &runner, &work)
            .await
            .unwrap();
        assert_eq!(ev.status, EvidenceStatus::Failed);
        assert!(ev.summary.contains("cargo test"), "{}", ev.summary);
    }
}
