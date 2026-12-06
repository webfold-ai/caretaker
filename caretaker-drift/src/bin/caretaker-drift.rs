//! `caretaker-drift audit --root . --repo statfold --org webfold-ai`
//!
//! Exit codes: 0 clean or warnings only, 1 at least one error-severity finding,
//! 2 the audit could not run.
//!
//! The ratchet and the output lines live in `caretaker_drift::baseline`, shared with
//! `caretakerctl drift`.

use caretaker_drift::baseline::{ratchet, read_baseline, render_line, write_baseline};
use caretaker_drift::{audit, load_allow, DriftConfig};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut repo = None::<String>;
    let mut org = None::<String>;
    let mut json = false;
    let mut baseline = None::<std::path::PathBuf>;
    let mut write = false;

    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("audit") {
        eprintln!("usage: caretaker-drift audit --root <dir> --repo <name> --org <org> [--json]");
        return ExitCode::from(2);
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().map(PathBuf::from).unwrap_or(root),
            "--repo" => repo = args.next(),
            "--org" => org = args.next(),
            "--json" => json = true,
            "--baseline" => baseline = args.next().map(std::path::PathBuf::from),
            "--write-baseline" => write = true,
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(repo), Some(org)) = (repo, org) else {
        eprintln!("--repo and --org are required: the audit cannot check identity without them");
        return ExitCode::from(2);
    };

    let mut cfg = DriftConfig::new(repo, org);
    match load_allow(&root) {
        Ok(allow) => cfg.allow = allow,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    }

    let findings = match audit(&root, &cfg) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    if write {
        let Some(path) = &baseline else {
            eprintln!("--write-baseline needs --baseline <file>");
            return ExitCode::from(2);
        };
        if let Err(e) = write_baseline(path, &findings) {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
        eprintln!("wrote {} finding(s) to {}", findings.len(), path.display());
        return ExitCode::SUCCESS;
    }

    // The ratchet: existing debt is known, any NEW finding fails.
    let prior = match &baseline {
        Some(path) => match read_baseline(path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    let split = ratchet(&findings, &prior);

    if json {
        match serde_json::to_string_pretty(&split.new) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    } else if split.new.is_empty() {
        if split.known > 0 {
            println!("caretaker-drift: no new drift ({} known)", split.known);
        } else {
            println!("caretaker-drift: clean");
        }
    } else {
        for f in &split.new {
            println!("{}", render_line(f));
        }
    }
    eprintln!(
        "{} new error(s), {} new warning(s), {} known",
        split.new_errors(),
        split.new_warnings(),
        split.known
    );
    if split.new_errors() > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
