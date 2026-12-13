// SPDX-License-Identifier: MIT
//! The formal-verification gate for the job state machine (wirefold's `proofs_gate.rs` pattern):
//!
//! - `generated_block_is_the_rust_machine`: the GENERATED block of `proofs/JobMachine.lean` is
//!   byte-equal to `machine::lean_table()` (set `CARGO_REMOTE_BLESS=1` to rewrite it).
//! - `hand_written_lean_has_no_escape_hatch`: no `sorry`, `native_decide`, `bv_decide`,
//!   `ofReduceBool`, `implemented_by` or `axiom` declaration.
//! - `receipt_binds_current_files`: `proofs/RECEIPT` records the sha256 of `src/machine.rs` and
//!   `proofs/JobMachine.lean` as they are now. Editing either fails `cargo test` until the Lean
//!   check is re-run and the receipt rewritten, so the kernel check is a precondition of green.
//! - `lean_kernel_check` (ignored; needs `LEAN=<path to lean>`): runs Lean on the file, requires
//!   every audited theorem to depend only on `propext`, `Classical.choice`, `Quot.sound`, and with
//!   `CARGO_REMOTE_WRITE_RECEIPT=1` writes `proofs/RECEIPT`. The receipt is evidence of a run; the
//!   proof is the Lean check it records.

use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const BEGIN: &str = "-- BEGIN GENERATED (machine::lean_table; regenerate with CARGO_REMOTE_BLESS=1, never edit by hand)\n";
const END: &str = "-- END GENERATED\n";
const BOUND: &[&str] = &["src/machine.rs", "proofs/JobMachine.lean"];
const ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

/// The crate directory. `CARGO_REMOTE_CRATE_DIR` overrides the compile-time path so the compiled
/// gate binary can run on the host that has Lean (the build container has none).
fn dir() -> PathBuf {
    std::env::var_os("CARGO_REMOTE_CRATE_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)
}

fn lean_path() -> PathBuf {
    dir().join("proofs/JobMachine.lean")
}

fn split(text: &str) -> (&str, &str, &str) {
    let b = text.find(BEGIN).expect("BEGIN GENERATED marker") + BEGIN.len();
    let e = text[b..].find(END).expect("END GENERATED marker") + b;
    (&text[..b], &text[b..e], &text[e..])
}

#[test]
fn generated_block_is_the_rust_machine() {
    let text = std::fs::read_to_string(lean_path()).unwrap();
    let (head, block, tail) = split(&text);
    let want = format!("\n{}\n", cargo_remote::machine::lean_table());
    if std::env::var_os("CARGO_REMOTE_BLESS").is_some() {
        std::fs::write(lean_path(), format!("{head}{want}{tail}")).unwrap();
        return;
    }
    assert!(block == want, "proofs/JobMachine.lean GENERATED block differs from machine::lean_table(); run with CARGO_REMOTE_BLESS=1 and re-run the Lean check");
}

#[test]
fn hand_written_lean_has_no_escape_hatch() {
    let text = std::fs::read_to_string(lean_path()).unwrap();
    let (head, _, tail) = split(&text);
    for part in [head, tail] {
        // Drop `/- ... -/` block comments (docs may name the forbidden words), keep the code.
        let mut code_only = String::new();
        let mut rest = part;
        while let Some(i) = rest.find("/-") {
            code_only.push_str(&rest[..i]);
            rest = rest[i..].find("-/").map_or("", |j| &rest[i + j + 2..]);
        }
        code_only.push_str(rest);
        for line in code_only.lines() {
            let code = line.split("--").next().unwrap_or("");
            for bad in [
                "sorry",
                "native_decide",
                "bv_decide",
                "ofReduceBool",
                "implemented_by",
                "admit",
            ] {
                assert!(!code.contains(bad), "forbidden `{bad}` in: {line}");
            }
            assert!(
                !code.trim_start().starts_with("axiom "),
                "axiom declaration: {line}"
            );
        }
    }
}

fn sha256_of(rel: &str) -> String {
    hex::encode(Sha256::digest(std::fs::read(dir().join(rel)).unwrap()))
}

#[test]
fn receipt_binds_current_files() {
    let receipt = std::fs::read_to_string(dir().join("proofs/RECEIPT"))
        .expect("proofs/RECEIPT missing: run the Lean check (lean_kernel_check) with CARGO_REMOTE_WRITE_RECEIPT=1");
    for rel in BOUND {
        let want = format!("sha256 {} {rel}", sha256_of(rel));
        assert!(
            receipt.lines().any(|l| l == want),
            "{rel} changed since the Lean check recorded in proofs/RECEIPT (expected line `{want}`); re-run lean_kernel_check with CARGO_REMOTE_WRITE_RECEIPT=1"
        );
    }
    assert!(
        receipt.lines().any(|l| l == "result green"),
        "receipt does not record a green check"
    );
}

/// `(theorem, axioms)` from Lean's `#print axioms` output.
fn parse_axioms(out: &str) -> Vec<(String, Vec<String>)> {
    let mut v = Vec::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix('\'') else {
            continue;
        };
        let Some((name, tail)) = rest.split_once('\'') else {
            continue;
        };
        if tail.contains("does not depend on any axioms") {
            v.push((name.to_owned(), Vec::new()));
        } else if let Some(list) = tail
            .split_once('[')
            .and_then(|(_, l)| l.split_once(']'))
            .map(|(l, _)| l)
        {
            v.push((
                name.to_owned(),
                list.split(',')
                    .map(|a| a.trim().to_owned())
                    .filter(|a| !a.is_empty())
                    .collect(),
            ));
        }
    }
    v
}

#[test]
#[ignore = "needs a Lean 4 toolchain: LEAN=<path> cargo test -p cargo-remote --test proofs_gate -- --ignored"]
fn lean_kernel_check() {
    let lean = std::env::var("LEAN").expect("LEAN=<path to the lean binary>");
    let version = Command::new(&lean)
        .arg("--version")
        .output()
        .expect("lean --version");
    let version = String::from_utf8_lossy(&version.stdout).trim().to_owned();
    let out = Command::new(&lean)
        .arg(lean_path())
        .current_dir(dir())
        .output()
        .expect("run lean");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "lean failed ({}):\n{stdout}\n{stderr}",
        out.status
    );
    assert!(
        !stdout.contains("error") && !stdout.contains("sorry"),
        "lean reported:\n{stdout}"
    );
    let text = std::fs::read_to_string(lean_path()).unwrap();
    let required: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("#print axioms "))
        .map(str::trim)
        .collect();
    let found = parse_axioms(&stdout);
    assert_eq!(found.len(), required.len(), "axiom audit lines:\n{stdout}");
    for name in &required {
        let (_, axioms) = found
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("{name} not audited:\n{stdout}"));
        for a in axioms {
            assert!(
                ALLOWED_AXIOMS.contains(&a.as_str()),
                "{name} depends on {a}"
            );
        }
    }
    if std::env::var_os("CARGO_REMOTE_WRITE_RECEIPT").is_some() {
        let mut r = String::from("# cargo-remote job state machine: Lean kernel check receipt.\n# Written only by a green `CARGO_REMOTE_WRITE_RECEIPT=1 LEAN=<lean> cargo test -p cargo-remote --test proofs_gate -- --ignored lean_kernel_check`.\n");
        r.push_str(&format!("lean {version}\n"));
        r.push_str(&format!(
            "checked_at {}\n",
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
        ));
        for rel in BOUND {
            r.push_str(&format!("sha256 {} {rel}\n", sha256_of(rel)));
        }
        for (name, axioms) in &found {
            r.push_str(&format!("axioms {name}: [{}]\n", axioms.join(", ")));
        }
        r.push_str("result green\n");
        std::fs::write(dir().join("proofs/RECEIPT"), r).unwrap();
    }
}

#[test]
fn axiom_parser_reads_both_forms() {
    let p = parse_axioms(
        "'A.b' depends on axioms: [propext, Quot.sound]\n'A.c' does not depend on any axioms\n",
    );
    assert_eq!(
        p,
        vec![
            ("A.b".into(), vec!["propext".into(), "Quot.sound".into()]),
            ("A.c".into(), vec![])
        ]
    );
    let _ = Path::new("");
}
