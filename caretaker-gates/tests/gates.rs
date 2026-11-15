//! Every gate here is shown failing on a seeded-bad input and passing on a clean one, through the
//! `caretaker-gate` binary where the exit code is the contract, and through the library where the
//! individual rule is the contract.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use caretaker_gates::build_box::{evaluate, hits_and_misses, parse_size, BuildBoxOptions, BuildBoxProbe};
use caretaker_gates::profile;
use caretaker_gates::review_loop::validate_record;
use serde_json::{json, Value};

type DefectCase = (&'static str, Box<dyn Fn(&mut BuildBoxProbe)>);

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn gate(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_caretaker-gate"))
        .args(args)
        .env_clear()
        .output()
        .expect("binary runs")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn has(errors: &[String], needle: &str) -> bool {
    errors.iter().any(|e| e.contains(needle))
}

// ---------------------------------------------------------------------------------------------
// CLI: seeded-bad fails (exit 1), clean passes (exit 0)
// ---------------------------------------------------------------------------------------------

#[test]
fn findings_gate_fails_seeded_bad_and_passes_clean() {
    let bad = gate(&["findings", fixture("findings-bad.json").to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(1));
    let e = stderr(&bad);
    assert!(
        e.contains("must be a safe repository-relative source path"),
        "{e}"
    );
    assert!(
        e.contains("line: must be a positive integer") || e.contains("must be at least 1"),
        "{e}"
    );
    let ok = gate(&["findings", fixture("findings-clean.json").to_str().unwrap()]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("PASS [security-findings]: 1 findings valid"));
}

#[test]
fn ledger_gate_fails_seeded_bad_and_passes_clean() {
    let bad = gate(&["ledger", fixture("ledger-bad.json").to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(1));
    let e = stderr(&bad);
    assert!(e.contains("expected canonical ID"), "{e}");
    assert!(e.contains("repository-relative path"), "{e}");
    assert!(e.contains("requires a canonical lowercase agent ID"), "{e}");
    let ok = gate(&["ledger", fixture("ledger-clean.json").to_str().unwrap()]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
}

#[test]
fn review_loop_gate_fails_seeded_bad_and_passes_clean() {
    let transcript = gate(&[
        "review-loop",
        fixture("review-loop-bad-transcript.json").to_str().unwrap(),
    ]);
    assert_eq!(transcript.status.code(), Some(1));
    let e = stderr(&transcript);
    for needle in [
        "unexpected field \"transcript\"",
        "conversation_history: must be false",
        "is not a read-only tool",
        "\"conversation\" is a forbidden input",
        "is not referenced by the draft",
    ] {
        assert!(e.contains(needle), "missing {needle:?} in {e}");
    }
    let not_run = gate(&[
        "review-loop",
        fixture("review-loop-bad-not-run-counted-clean.json")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(not_run.status.code(), Some(1));
    let e = stderr(&not_run);
    assert!(e.contains("not_run, which never counts as a clean pass"), "{e}");
    assert!(
        e.contains("converged requires two consecutive clean final rounds"),
        "{e}"
    );
    let ok = gate(&["review-loop", fixture("review-loop-clean.json").to_str().unwrap()]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
}

#[test]
fn usage_errors_exit_two_and_missing_profile_input_is_a_failure_not_a_skip() {
    assert_eq!(gate(&[]).status.code(), Some(2));
    assert_eq!(gate(&["findings"]).status.code(), Some(2));
    assert_eq!(gate(&["build-box", "--min-hit-rate", "7"]).status.code(), Some(2));
    let o = gate(&[
        "profile",
        "security-audit",
        "--findings",
        fixture("findings-clean.json").to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1), "ledger input missing must fail");
    assert!(stderr(&o).contains("not run: profile security-audit needs an input for gate coverage-ledger"));
    let o = gate(&[
        "profile",
        "security-audit",
        "--findings",
        fixture("findings-clean.json").to_str().unwrap(),
        "--ledger",
        fixture("ledger-clean.json").to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(profile::PROFILES.len(), 3);
}

// ---------------------------------------------------------------------------------------------
// review-loop: one rule per test
// ---------------------------------------------------------------------------------------------

fn clean_record() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture("review-loop-clean.json")).unwrap()).unwrap()
}

#[test]
fn clean_review_record_has_no_violations() {
    assert_eq!(validate_record(&clean_record()), Vec::<String>::new());
}

#[test]
fn no_fresh_context_spawn_means_stop() {
    let mut r = clean_record();
    r["harness"]["fresh_context_spawn"] = json!(false);
    assert!(has(&validate_record(&r), "not a goldfish review"));
}

#[test]
fn a_reviewer_instance_is_never_reused_across_rounds() {
    let mut r = clean_record();
    r["rounds"][1]["reviewers"][0]["instance"] = json!("design_critic-r1-a");
    assert!(has(
        &validate_record(&r),
        "each review round needs fresh reviewers"
    ));
}

#[test]
fn a_not_run_reviewer_needs_the_one_retry_and_has_no_findings() {
    let mut r = clean_record();
    r["rounds"][0]["reviewers"][0]["status"] = json!("not_run");
    r["rounds"][0]["reviewers"][0]["attempts"] = json!(1);
    let e = validate_record(&r);
    assert!(has(&e, "retried once before it is recorded not_run"), "{e:?}");
    assert!(has(&e, "a not_run reviewer has no findings"), "{e:?}");
    let mut failed = clean_record();
    failed["rounds"][0]["reviewers"][0]["status"] = json!("failed");
    assert!(has(
        &validate_record(&failed),
        "a failed reviewer is retried once, then not_run"
    ));
}

#[test]
fn round_cleanliness_is_recomputed_not_trusted() {
    let mut r = clean_record();
    r["rounds"][0]["clean"] = json!(true);
    assert!(has(
        &validate_record(&r),
        "an unsettled blocker or major finding remains"
    ));
    // settling the major makes the round clean, and then claiming "not clean" is the error
    let mut s = clean_record();
    s["rounds"][0]["reviewers"][0]["findings"][0]["settled"] = json!(true);
    assert!(has(&validate_record(&s), "recorded false but the round is true"));
    s["rounds"][0]["clean"] = json!(true);
    assert_eq!(validate_record(&s), Vec::<String>::new());
}

#[test]
fn converged_needs_two_consecutive_clean_rounds_and_cap_is_five() {
    let mut one = clean_record();
    one["rounds"].as_array_mut().unwrap().remove(2);
    assert!(has(
        &validate_record(&one),
        "converged requires two consecutive clean final rounds"
    ));

    let mut six = clean_record();
    let round = six["rounds"][1].clone();
    for n in 4..=6 {
        let mut x = round.clone();
        x["round"] = json!(n);
        x["reviewers"][0]["instance"] = json!(format!("design_critic-r{n}-a"));
        x["reviewers"][0]["findings"][0]["id"] = json!(format!("design_critic-{n}-1"));
        six["rounds"].as_array_mut().unwrap().push(x);
    }
    assert!(has(&validate_record(&six), "exceeds the 5 round cap"));

    let mut cap = clean_record();
    cap["outcome"] = json!("cap");
    assert!(has(
        &validate_record(&cap),
        "cap requires exactly 5 rounds without convergence"
    ));
}

#[test]
fn finding_ids_follow_reviewer_round_n() {
    let mut r = clean_record();
    r["rounds"][0]["reviewers"][0]["findings"][1]["id"] = json!("design_critic-1-7");
    assert!(has(&validate_record(&r), "expected \"design_critic-1-2\""));
}

// ---------------------------------------------------------------------------------------------
// build-box gate
// ---------------------------------------------------------------------------------------------

fn good_probe() -> BuildBoxProbe {
    let mut p = BuildBoxProbe::default();
    p.env.insert("CARGO_INCREMENTAL".into(), "0".into());
    p.cargo_configs.push((
        "/box/.cargo-home/config.toml".into(),
        "[build]\nrustc-wrapper = \"/box/.tools/bin/sccache\"\n".into(),
    ));
    p.sccache_config = Some((
        "/box/.config/sccache/config".into(),
        "[cache.disk]\ndir = \"/box/.sccache\"\nsize = 10737418240\n".into(),
    ));
    p.wrapper_runs = Some(true);
    p.stats_json = Some(
        json!({"stats": {"cache_hits": {"counts": {"Rust": 90, "C/C++": 10}},
                          "cache_misses": {"counts": {"Rust": 100}}}})
        .to_string(),
    );
    p
}

#[test]
fn build_box_passes_when_sccache_is_wired_with_disk_cache_and_cap_and_reports_hit_rate() {
    let out = evaluate(&good_probe(), &BuildBoxOptions::default());
    assert!(out.passed, "{}", out.render());
    assert!(
        out.details
            .iter()
            .any(|d| d.contains("hit rate: 50.0% (100 hits, 100 misses)")),
        "{:?}",
        out.details
    );
    assert!(out.details.iter().any(|d| d.contains("size cap: 10240 MiB")));
}

#[test]
fn build_box_fails_without_a_wrapper() {
    let out = evaluate(&BuildBoxProbe::default(), &BuildBoxOptions::default());
    assert!(!out.passed);
    assert!(out.render().contains("no rustc wrapper"));
    assert!(out.render().contains("no local disk cache"));
    assert!(out.render().contains("no explicit size cap"));
}

#[test]
fn build_box_fails_for_each_single_defect() {
    let cases: Vec<DefectCase> = vec![
        (
            "explicitly empty",
            Box::new(|p| {
                p.env.insert("RUSTC_WRAPPER".into(), String::new());
            }),
        ),
        (
            "not sccache",
            Box::new(|p| {
                p.env.insert("RUSTC_WRAPPER".into(), "/usr/bin/ccache".into());
            }),
        ),
        ("does not run", Box::new(|p| p.wrapper_runs = Some(false))),
        ("unproven", Box::new(|p| p.wrapper_runs = None)),
        (
            "no local disk cache",
            Box::new(|p| p.sccache_config = Some(("c".into(), "[cache.disk]\nsize = 1073741824\n".into()))),
        ),
        (
            "no explicit size cap",
            Box::new(|p| p.sccache_config = Some(("c".into(), "[cache.disk]\ndir = \"/x\"\n".into()))),
        ),
    ];
    for (needle, mutate) in cases {
        let mut p = good_probe();
        mutate(&mut p);
        let out = evaluate(&p, &BuildBoxOptions::default());
        assert!(!out.passed, "{needle}");
        assert!(out.render().contains(needle), "{needle}: {}", out.render());
    }
}

#[test]
fn build_box_env_wins_over_config_and_size_can_come_from_env() {
    let mut p = good_probe();
    p.sccache_config = None;
    p.env.insert("SCCACHE_DIR".into(), "/box/.sccache".into());
    p.env.insert("SCCACHE_CACHE_SIZE".into(), "10G".into());
    assert!(evaluate(&p, &BuildBoxOptions::default()).passed);
    p.env.insert("RUSTC_WRAPPER".into(), "/other/sccache".into());
    let out = evaluate(&p, &BuildBoxOptions::default());
    assert!(out.details.iter().any(|d| d.contains("wrapper: /other/sccache")));
}

#[test]
fn build_box_min_hit_rate_is_enforced_only_when_asked_for() {
    let strict = BuildBoxOptions {
        min_hit_rate: Some(0.9),
    };
    let out = evaluate(&good_probe(), &strict);
    assert!(!out.passed);
    assert!(out
        .render()
        .contains("hit rate 50.0% is below the required 90.0%"));
    assert!(
        evaluate(
            &good_probe(),
            &BuildBoxOptions {
                min_hit_rate: Some(0.4)
            }
        )
        .passed
    );
    let mut no_stats = good_probe();
    no_stats.stats_json = None;
    assert!(evaluate(&no_stats, &BuildBoxOptions::default()).passed);
    assert!(!evaluate(&no_stats, &strict).passed);
}

#[test]
fn build_box_warns_when_incremental_defeats_the_cache() {
    let mut p = good_probe();
    p.env.remove("CARGO_INCREMENTAL");
    let out = evaluate(&p, &BuildBoxOptions::default());
    assert!(out.passed);
    assert!(out
        .details
        .iter()
        .any(|d| d.starts_with("warning: CARGO_INCREMENTAL")));
}

#[test]
fn sizes_and_stats_parse() {
    assert_eq!(parse_size("10G"), Some(10 << 30));
    assert_eq!(parse_size("512MB"), Some(512 << 20));
    assert_eq!(parse_size("1024"), Some(1024));
    assert_eq!(parse_size("0"), None);
    assert_eq!(parse_size("lots"), None);
    assert_eq!(hits_and_misses("{\"stats\":{\"cache_hits\":{\"counts\":{\"Rust\":3}},\"cache_misses\":{\"counts\":{\"Rust\":1}}}}"), Some((3, 1)));
    assert_eq!(hits_and_misses("not json"), None);
}

/// End to end through the binary on a fake box: a cargo home, an sccache config, and an executable
/// stand-in for sccache that answers `--version` and `--show-stats`.
#[test]
fn build_box_cli_fails_on_an_unwired_box_and_passes_on_a_wired_one() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let cargo_home = dir.path().join("cargo-home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&cargo_home).unwrap();
    let run = |extra: &[(&str, &str)]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_caretaker-gate"));
        c.arg("build-box")
            .env_clear()
            .env("HOME", &home)
            .env("CARGO_HOME", &cargo_home)
            .current_dir(dir.path());
        for (k, v) in extra {
            c.env(k, v);
        }
        c.output().unwrap()
    };

    // seeded bad: nothing configured
    let bad = run(&[]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(stderr(&bad).contains("no rustc wrapper"), "{}", stderr(&bad));

    // wire it: fake sccache + cargo config + sccache config
    let fake = dir.path().join("sccache");
    std::fs::write(
        &fake,
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo 'sccache 0.19.0';;\n  --show-stats) echo '{\"stats\":{\"cache_hits\":{\"counts\":{\"Rust\":8}},\"cache_misses\":{\"counts\":{\"Rust\":2}}}}';;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        cargo_home.join("config.toml"),
        format!("[build]\nrustc-wrapper = \"{}\"\n", fake.display()),
    )
    .unwrap();
    let conf_dir = home.join(".config").join("sccache");
    std::fs::create_dir_all(&conf_dir).unwrap();
    std::fs::write(
        conf_dir.join("config"),
        "[cache.disk]\ndir = \"/var/cache/sccache\"\nsize = \"10G\"\n",
    )
    .unwrap();
    let ok = run(&[("CARGO_INCREMENTAL", "0")]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    let out = String::from_utf8_lossy(&ok.stdout).into_owned();
    assert!(out.contains("hit rate: 80.0% (8 hits, 2 misses)"), "{out}");

    // a wrapper that is a different tool is a failure again
    std::fs::write(
        cargo_home.join("config.toml"),
        "[build]\nrustc-wrapper = \"/usr/bin/ccache\"\n",
    )
    .unwrap();
    assert_eq!(run(&[]).status.code(), Some(1));
}
