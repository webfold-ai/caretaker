//! `caretaker-gate`: run one verify gate or one named profile. Exit 0 = pass, 1 = fail, 2 = usage.
//!
//! ```text
//! caretaker-gate findings <findings.json>
//! caretaker-gate ledger <coverage-ledger.json>
//! caretaker-gate review-loop <review-loop.json>
//! caretaker-gate build-box [--min-hit-rate 0.5]
//! caretaker-gate profile <review-loop|security-audit|build-box> [--findings F] [--ledger L]
//!                        [--review-loop R] [--min-hit-rate X]
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use caretaker_gates::build_box::{collect_local, evaluate, BuildBoxOptions};
use caretaker_gates::{findings, ledger, profile, review_loop, GateOutcome};

const USAGE: &str = "usage: caretaker-gate <findings|ledger|review-loop> <file>\n       caretaker-gate build-box [--min-hit-rate F]\n       caretaker-gate profile <review-loop|security-audit|build-box> [--findings F] [--ledger L] [--review-loop R] [--min-hit-rate X]";

fn finish(outcomes: &[GateOutcome]) -> ExitCode {
    let mut ok = true;
    for o in outcomes {
        let text = o.render();
        if o.passed {
            print!("{text}");
        } else {
            eprint!("{text}");
            ok = false;
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn build_box_options(args: &[String]) -> Result<BuildBoxOptions, String> {
    match flag(args, "--min-hit-rate") {
        None => Ok(BuildBoxOptions::default()),
        Some(s) => s
            .parse::<f64>()
            .ok()
            .filter(|r| (0.0..=1.0).contains(r))
            .map(|r| BuildBoxOptions {
                min_hit_rate: Some(r),
            })
            .ok_or_else(|| "--min-hit-rate takes a number from 0 to 1".to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match cmd {
        "findings" | "ledger" | "review-loop" => {
            let Some(file) = args.get(1) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let path = PathBuf::from(file);
            let outcome = match cmd {
                "findings" => findings::run_gate(&path),
                "ledger" => ledger::run_gate(&path),
                _ => review_loop::run_gate(&path),
            };
            finish(&[outcome])
        }
        "build-box" => match build_box_options(&args) {
            Ok(opts) => finish(&[evaluate(&collect_local(&cwd), &opts)]),
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        },
        "profile" => {
            let Some(p) = args.get(1).and_then(|n| profile::find(n)) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            let opts = match build_box_options(&args) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let mut inputs: BTreeMap<String, PathBuf> = BTreeMap::new();
            for (flag_name, gate) in [
                ("--findings", "security-findings"),
                ("--ledger", "coverage-ledger"),
                ("--review-loop", "review-loop"),
            ] {
                if let Some(v) = flag(&args, flag_name) {
                    inputs.insert(gate.to_owned(), PathBuf::from(v));
                }
            }
            finish(&profile::run(p, &inputs, &cwd, &opts))
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
