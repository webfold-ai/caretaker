//! The baseline ratchet: a checked-in list of known findings makes existing debt visible and
//! countable, while any NEW finding fails. Removing an entry is the work.
//!
//! This lived in the `caretaker-drift` binary. It is here so the binary and `caretakerctl drift`
//! share one copy.

use std::collections::BTreeSet;
use std::path::Path;

use crate::{BaselineEntry, Finding, Severity};

#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("reading baseline {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("baseline {path} is not a JSON list of findings: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("writing baseline {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Findings split by whether the baseline already knows them.
#[derive(Debug)]
pub struct Ratchet<'a> {
    pub new: Vec<&'a Finding>,
    pub known: usize,
}

impl Ratchet<'_> {
    pub fn new_errors(&self) -> usize {
        self.new.iter().filter(|f| f.severity == Severity::Error).count()
    }

    pub fn new_warnings(&self) -> usize {
        self.new.len() - self.new_errors()
    }
}

/// Read a baseline file. A file that is unreadable or not a JSON list is an error: treating it as
/// empty would make every finding look new and hide the real cause.
pub fn read_baseline(path: &Path) -> Result<Vec<BaselineEntry>, BaselineError> {
    let shown = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| BaselineError::Read {
        path: shown.clone(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|source| BaselineError::Parse { path: shown, source })
}

/// Split `findings` into new and known against `prior`.
pub fn ratchet<'a>(findings: &'a [Finding], prior: &[BaselineEntry]) -> Ratchet<'a> {
    let keys: BTreeSet<String> = prior.iter().map(BaselineEntry::key).collect();
    let new: Vec<&Finding> = findings
        .iter()
        .filter(|f| !keys.contains(&BaselineEntry::from(*f).key()))
        .collect();
    let known = findings.len() - new.len();
    Ratchet { new, known }
}

/// Write `findings` as the new baseline.
pub fn write_baseline(path: &Path, findings: &[Finding]) -> Result<(), BaselineError> {
    let entries: Vec<BaselineEntry> = findings.iter().map(BaselineEntry::from).collect();
    let text = serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into());
    std::fs::write(path, text).map_err(|source| BaselineError::Write {
        path: path.display().to_string(),
        source,
    })
}

/// One human-readable line for a finding: `error DRIFT001 path:line: detail`.
pub fn render_line(f: &Finding) -> String {
    let loc = match f.line {
        Some(n) => format!("{}:{}", f.path, n),
        None => f.path.clone(),
    };
    let level = match f.severity {
        Severity::Error => "error",
        Severity::Warn => "warn ",
    };
    format!("{level} {} {loc}: {}", f.code, f.detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(code: &'static str, detail: &str, sev: Severity) -> Finding {
        Finding {
            code,
            severity: sev,
            path: "a.md".into(),
            line: Some(3),
            detail: detail.into(),
        }
    }

    #[test]
    fn a_baselined_finding_is_known_and_an_edited_one_is_new() {
        let old = finding("DRIFT001", "uses retired name", Severity::Error);
        let edited = finding("DRIFT001", "uses retired name differently", Severity::Error);
        let prior = vec![BaselineEntry::from(&old)];
        let all = vec![old, edited];
        let r = ratchet(&all, &prior);
        assert_eq!(r.known, 1);
        assert_eq!(r.new.len(), 1);
        assert_eq!(r.new_errors(), 1);
        assert_eq!(r.new_warnings(), 0);
    }

    #[test]
    fn a_corrupt_baseline_is_an_error_not_an_empty_one() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.json");
        std::fs::write(&p, "not json").unwrap();
        assert!(matches!(read_baseline(&p), Err(BaselineError::Parse { .. })));
        assert!(matches!(
            read_baseline(&dir.path().join("none.json")),
            Err(BaselineError::Read { .. })
        ));
    }

    #[test]
    fn write_then_read_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.json");
        let f = vec![finding("DRIFT002", "x", Severity::Warn)];
        write_baseline(&p, &f).unwrap();
        let prior = read_baseline(&p).unwrap();
        assert_eq!(ratchet(&f, &prior).known, 1);
    }

    #[test]
    fn render_line_has_level_code_location_and_detail() {
        let f = finding("DRIFT001", "d", Severity::Error);
        assert_eq!(render_line(&f), "error DRIFT001 a.md:3: d");
    }
}
