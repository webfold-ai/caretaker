//! Regression: unrendered `{{CRATE_NAME}}` / `{{REPO_PATH}}` placeholders leaked into consumers.
//!
//! Orca item 198. `webfold-ai/webfold-saas-api` shipped `.github/workflows/release.yml` with
//! `cargo build --bin {{CRATE_NAME}}` and a cosign identity naming `{{REPO_PATH}}`: the template was
//! copied raw instead of rendered. The renderer refused leftovers of the four names it knew, but
//! (1) accepted an identity whose own values carried a placeholder or were empty, and (2) left the
//! raw placeholder-bearing files lying in `templates/` under live names (`release.yml`, `*.rs`,
//! `CODEOWNERS`), one `cp` from a consumer. These tests fail on that behaviour.

use std::path::{Path, PathBuf};

use caretaker_ossf::assets::{rust_service_files, RepoIdentity};

fn identity() -> RepoIdentity {
    RepoIdentity::new(
        "example-org/example-service",
        "example-service",
        "example_service::fig::import",
        "@example-org/caretakers @example-org/owners",
    )
}

/// Any `{{…}}` that is not a GitHub `${{ … }}` expression.
fn leaked(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = text[i..].find("{{") {
        let at = i + off;
        let dollar = at > 0 && bytes[at - 1] == b'$';
        if let Some(end) = text[at..].find("}}") {
            if !dollar {
                out.push(text[at..at + end + 2].to_owned());
            }
            i = at + 2;
        } else {
            break;
        }
    }
    out
}

#[test]
fn rendered_output_has_no_unrendered_placeholder_of_any_name() {
    let files = rust_service_files(&identity()).unwrap();
    for f in &files {
        let l = leaked(&f.content);
        assert!(l.is_empty(), "{} leaks {l:?}", f.path);
    }
}

#[test]
fn control_the_detector_sees_the_original_leak() {
    // The bytes that reached saas-api: the raw template.
    let raw = "run: cargo build --release --locked --bin {{CRATE_NAME}}\n  \"^https://github.com/{{REPO_PATH}}/x\"\n  TAG: ${{ github.ref_name }}\n";
    assert_eq!(leaked(raw), ["{{CRATE_NAME}}", "{{REPO_PATH}}"]);
}

#[test]
fn an_identity_value_that_carries_a_placeholder_is_refused() {
    // Old behaviour: only the four known names were looked for after substitution, so any other
    // `{{NAME}}` supplied through an identity value was written into the consumer's repo.
    let mut id = identity();
    id.import_entry = "example_service::{{SURPRISE}}::import".to_owned();
    let r = rust_service_files(&id);
    assert!(r.is_err(), "a value carrying a placeholder was rendered into the output");
}

#[test]
fn a_value_cannot_smuggle_a_known_placeholder_past_the_renderer() {
    for field in ["repo_path", "crate_name", "import_entry"] {
        let mut id = identity();
        match field {
            "repo_path" => id.repo_path = "{{CODE_OWNERS}}".to_owned(),
            "crate_name" => id.crate_name = "{{REPO_PATH}}".to_owned(),
            _ => id.import_entry = "{{CRATE_NAME}}".to_owned(),
        }
        assert!(rust_service_files(&id).is_err(), "{field} carrying a placeholder was accepted");
    }
}

#[test]
fn an_empty_crate_name_or_repo_path_is_refused() {
    // Old behaviour rendered `--bin ` and `-fuzz`: no placeholder left, still a broken consumer.
    let mut id = identity();
    id.crate_name = String::new();
    assert!(rust_service_files(&id).is_err(), "empty crate_name was rendered");
    let mut id = identity();
    id.repo_path = "  ".to_owned();
    assert!(rust_service_files(&id).is_err(), "blank repo_path was rendered");
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[test]
fn a_template_with_a_placeholder_cannot_be_copied_raw_under_a_live_name() {
    // Old behaviour: `templates/workflows/release.yml` carried `{{CRATE_NAME}}` and was a valid
    // workflow path, so a raw copy "worked" until the workflow ran. A placeholder-bearing template
    // must end in `.tmpl`, which no tool (GitHub Actions, cargo, rustc, CODEOWNERS) treats as live.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut files = Vec::new();
    walk(&root, &mut files);
    assert!(!files.is_empty());
    let mut live = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        if !leaked(&text).is_empty() && f.extension().and_then(|e| e.to_str()) != Some("tmpl") {
            live.push(f.strip_prefix(&root).unwrap().display().to_string());
        }
    }
    assert!(live.is_empty(), "placeholder-bearing templates under live names: {live:?}");
}
