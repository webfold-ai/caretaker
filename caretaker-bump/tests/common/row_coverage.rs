//! Every shared row body must have a wrapper in BOTH places that run it.
//!
//! The row bodies live in `tests/common/*.rs` (`pub fn row_…`). Two files call them as tests: the
//! integration test `tests/evidence_receipt.rs`, and the `#[cfg(test)]` wrappers in `src/apply.rs`,
//! which is what CI's `cargo test --workspace --lib` runs. The wrappers are written by hand, so
//! nothing stops the next `row_…` body from being added without one, and a row with no `--lib`
//! wrapper is absent from CI again, green-by-absence. This row reads the files and fails the day that
//! happens, naming the row and the file that lacks it.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::Path;

/// Identifiers `row_…` that are DEFINED as `pub fn row_…(` in a file's text.
fn defined_rows(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("pub fn "))
        .filter(|rest| rest.starts_with("row_"))
        .map(|rest| rest.split('(').next().unwrap().to_owned())
        .collect()
}

/// Identifiers `row_…` that are CALLED as `module::row_…(` in a file's text.
fn called_rows(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find("::row_") {
        let after = &rest[i + 2..];
        let ident: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if after[ident.len()..].starts_with('(') {
            out.insert(ident);
        }
        rest = &rest[i + 2..];
    }
    out
}

pub fn row_every_shared_row_has_a_wrapper_in_both_places() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut rows = BTreeSet::new();
    for entry in std::fs::read_dir(root.join("tests/common")).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "rs") {
            rows.extend(defined_rows(&std::fs::read_to_string(&path).unwrap()));
        }
    }
    assert!(
        rows.len() >= 6,
        "found only {} row bodies; has tests/common moved? {rows:?}",
        rows.len()
    );

    // Check both wrapper files and report every problem at once, not just the first file's.
    let mut problems = Vec::new();
    for wrapper in ["tests/evidence_receipt.rs", "src/apply.rs"] {
        let text = std::fs::read_to_string(root.join(wrapper)).unwrap();
        let called = called_rows(&text);
        let missing: Vec<&String> = rows.difference(&called).collect();
        if !missing.is_empty() {
            problems.push(format!("{wrapper} has no #[test] wrapper for: {missing:?}"));
        }
        let orphans: Vec<&String> = called.difference(&rows).collect();
        if !orphans.is_empty() {
            problems.push(format!(
                "{wrapper} calls row bodies that do not exist: {orphans:?}"
            ));
        }
        if called.len() != rows.len() {
            problems.push(format!(
                "{wrapper}: {} wrappers for {} row bodies",
                called.len(),
                rows.len()
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "shared rows and wrappers disagree:\n  {}\nA row with no wrapper in src/apply.rs is not run by CI's \
         `cargo test --workspace --lib`; add a #[test] wrapper to BOTH files.",
        problems.join("\n  ")
    );
}

/// The scanner itself, on text, so a broken scanner cannot make the row above vacuous.
pub fn row_the_row_scanner_finds_definitions_and_calls() {
    let defs =
        defined_rows("pub fn row_a() {}\nfn row_private() {}\npub fn other() {}\npub fn row_b(x: &str) {}\n");
    assert_eq!(
        defs.into_iter().collect::<Vec<_>>(),
        vec!["row_a".to_owned(), "row_b".to_owned()]
    );
    let calls =
        called_rows("m::row_a();\n  n::row_b(\"x\");\n// see m::row_c in the docs\nlet f = m::row_d;\n");
    assert_eq!(
        calls.into_iter().collect::<Vec<_>>(),
        vec!["row_a".to_owned(), "row_b".to_owned()]
    );
}
