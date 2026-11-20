//! `caretaker-drift audit --root . --repo statfold --org webfold-ai`
//!
//! Exit codes: 0 clean or warnings only, 1 at least one error-severity finding,
//! 2 the audit could not run.

use caretaker_drift::{audit, load_allow, BaselineEntry, DriftConfig, Finding, Severity};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut repo = None::<String>;
    let mut org = None::<String>;
    let mut json = false;
    let mut baseline = None::<std::path::PathBuf>;
    let mut write_baseline = false;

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
            "--write-baseline" => write_baseline = true,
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

    // The ratchet: a checked-in baseline makes existing debt visible and
    // countable, while any NEW finding fails. Removing an entry is the work.
    let mut known = 0usize;
    let mut new_findings: Vec<&Finding> = findings.iter().collect();
    if let Some(path) = &baseline {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let prior: Vec<BaselineEntry> = serde_json::from_str(&text).unwrap_or_default();
                let keys: std::collections::BTreeSet<String> = prior.iter().map(BaselineEntry::key).collect();
                new_findings.retain(|f| !keys.contains(&BaselineEntry::from(*f).key()));
                known = findings.len() - new_findings.len();
            }
            Err(_) if write_baseline => {}
            Err(e) => {
                eprintln!("reading baseline {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
    }
    if write_baseline {
        let Some(path) = &baseline else {
            eprintln!("--write-baseline needs --baseline <file>");
            return ExitCode::from(2);
        };
        let entries: Vec<BaselineEntry> = findings.iter().map(BaselineEntry::from).collect();
        let text = serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into());
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("writing baseline {}: {e}", path.display());
            return ExitCode::from(2);
        }
        eprintln!("wrote {} finding(s) to {}", findings.len(), path.display());
        return ExitCode::SUCCESS;
    }

    if json {
        match serde_json::to_string_pretty(&new_findings) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    } else if new_findings.is_empty() {
        if known > 0 {
            println!("caretaker-drift: no new drift ({known} known)");
        } else {
            println!("caretaker-drift: clean");
        }
    } else {
        for f in &new_findings {
            let loc = match f.line {
                Some(n) => format!("{}:{}", f.path, n),
                None => f.path.clone(),
            };
            let level = match f.severity {
                Severity::Error => "error",
                Severity::Warn => "warn ",
            };
            println!("{level} {} {loc}: {}", f.code, f.detail);
        }
    }

    let errors = new_findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    let warns = new_findings.len() - errors;
    eprintln!("{errors} new error(s), {warns} new warning(s), {known} known");
    if errors > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
