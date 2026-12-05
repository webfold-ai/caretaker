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

use caretaker_ossf::unrendered_placeholders as leaked;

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
    // GitHub expressions are not placeholders; a spaced `{{ x }}` outside `$` is.
    assert!(leaked("${{ secrets.X }} ${{github.ref_name}}").is_empty());
    assert_eq!(leaked("a {{ x }} b"), ["{{ x }}"]);
}

#[test]
fn an_identity_value_that_carries_a_placeholder_is_refused() {
    // Old behaviour: only the four known names were looked for after substitution, so any other
    // `{{NAME}}` supplied through an identity value was written into the consumer's repo.
    let mut id = identity();
    id.import_entry = "example_service::{{SURPRISE}}::import".to_owned();
    let r = rust_service_files(&id);
    assert!(
        r.is_err(),
        "a value carrying a placeholder was rendered into the output"
    );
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
        assert!(
            rust_service_files(&id).is_err(),
            "{field} carrying a placeholder was accepted"
        );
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
    assert!(
        live.is_empty(),
        "placeholder-bearing templates under live names: {live:?}"
    );
}

// ---- validate(): one test per rule, each killed by switching that rule off ----------------------

fn with(f: impl FnOnce(&mut RepoIdentity)) -> RepoIdentity {
    let mut id = identity();
    f(&mut id);
    id
}

#[test]
fn every_identity_field_refuses_an_opening_or_closing_brace_pair() {
    for (field, bad) in [
        ("repo_path", with(|i| i.repo_path = "o/{{X}}".to_owned())),
        ("crate_name", with(|i| i.crate_name = "a{{X}}".to_owned())),
        ("import_entry", with(|i| i.import_entry = "a::{{X}}".to_owned())),
        (
            "code_owners",
            with(|i| i.code_owners = "@a/b @c/d {{X}}".to_owned()),
        ),
        ("repo_path", with(|i| i.repo_path = "o/x}}".to_owned())),
        ("import_entry", with(|i| i.import_entry = "a::b}}".to_owned())),
    ] {
        assert!(rust_service_files(&bad).is_err(), "{field}: {bad:?} was accepted");
    }
}

#[test]
fn repo_path_must_be_owner_slash_repo() {
    for p in ["widget", "a/b/c", "/b", "a/", "a b/c", "a/b c", ""] {
        let id = with(|i| i.repo_path = p.to_owned());
        assert!(rust_service_files(&id).is_err(), "repo_path {p:?} was accepted");
    }
}

#[test]
fn crate_name_is_non_empty_and_limited_to_cargo_safe_characters() {
    for n in ["", "a b", "a/b", "wïdget", "a.b", "a;rm"] {
        let id = with(|i| i.crate_name = n.to_owned());
        assert!(rust_service_files(&id).is_err(), "crate_name {n:?} was accepted");
    }
    for n in ["a", "a-b", "a_b", "A9-z_0"] {
        let id = with(|i| i.crate_name = n.to_owned());
        assert!(rust_service_files(&id).is_ok(), "crate_name {n:?} was refused");
    }
}

#[test]
fn validate_itself_names_the_field_and_the_placeholder_rule() {
    // Not via rust_service_files(): the renderer's own leftover scan and the character-set rule
    // would catch some of these later, which hides a validate() that stopped checking.
    for (field, id) in [
        ("repo_path", with(|i| i.repo_path = "o/{{X}}".to_owned())),
        ("crate_name", with(|i| i.crate_name = "a{{X}}".to_owned())),
        ("import_entry", with(|i| i.import_entry = "a::{{X}}".to_owned())),
        (
            "code_owners",
            with(|i| i.code_owners = "@a/b @c/d {{X}}".to_owned()),
        ),
        // Only an opening or only a closing pair, no complete placeholder.
        ("import_entry", with(|i| i.import_entry = "a::{{open".to_owned())),
        ("import_entry", with(|i| i.import_entry = "close}}::a".to_owned())),
    ] {
        match id.validate() {
            Err(caretaker_ossf::OssfError::InvalidIdentity { field: f, reason }) => {
                assert_eq!(f, field);
                assert!(reason.contains("placeholder"), "{field}: {reason}");
            }
            other => panic!("{field}: expected InvalidIdentity about a placeholder, got {other:?}"),
        }
    }
    assert!(identity().validate().is_ok());
}

// ---- injection through identity values (second reviewer finding on #75) -------------------------

#[test]
fn a_newline_in_code_owners_cannot_add_a_codeowners_rule() {
    // "@a/b @c/d" then a second rule on the next line: `* @attacker/team` would own every file.
    for tail in ["\n* @attacker/team", "\r\n* @attacker/team", "\0", "\t@c/e"] {
        let id = with(|i| i.code_owners = format!("@example-org/a @example-org/b{tail}"));
        assert!(
            rust_service_files(&id).is_err(),
            "code_owners with {tail:?} was rendered into .github/CODEOWNERS"
        );
    }
    // The same-line variant: a token that is not an owner handle.
    let id = with(|i| i.code_owners = "@example-org/a @example-org/b * @attacker/team".to_owned());
    assert!(
        rust_service_files(&id).is_err(),
        "a `*` pattern token was accepted"
    );
}

#[test]
fn import_entry_must_be_a_rust_path_not_code() {
    for bad in [
        "r::x); std::process::exit(1); //",
        "a::b;",
        "a::b)",
        "a::b(",
        "a b",
        "a::b\n",
        "",
        "a::",
        "::a",
        "a::::b",
        "1a::b",
        "a-b::c",
        "a::b//c",
    ] {
        let id = with(|i| i.import_entry = bad.to_owned());
        assert!(
            rust_service_files(&id).is_err(),
            "import_entry {bad:?} was accepted"
        );
    }
}

#[test]
fn no_identity_field_accepts_a_control_character() {
    for c in ['\n', '\r', '\0', '\u{7f}', '\u{1b}'] {
        for (field, id) in [
            ("repo_path", with(|i| i.repo_path = format!("o/r{c}x"))),
            ("crate_name", with(|i| i.crate_name = format!("a{c}b"))),
            ("import_entry", with(|i| i.import_entry = format!("a::b{c}"))),
            (
                "code_owners",
                with(|i| i.code_owners = format!("@example-org/a @example-org/b{c}")),
            ),
        ] {
            assert!(rust_service_files(&id).is_err(), "{field} accepted {c:?}");
        }
    }
}

#[test]
fn the_values_the_fleet_uses_still_pass_and_render_exactly_one_rule_and_one_call() {
    for entry in [
        "example_service::fig::import",
        "crate::unknown::entry",
        "a",
        "_x::Y9",
    ] {
        for owners in ["@example-org/a @example-org/b", "@user-b @org/team.x_y"] {
            let id = with(|i| {
                i.import_entry = entry.to_owned();
                i.code_owners = owners.to_owned();
            });
            let files = rust_service_files(&id).unwrap();
            let co = files.iter().find(|f| f.path == ".github/CODEOWNERS").unwrap();
            let rules: Vec<&str> = co
                .content
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .collect();
            assert_eq!(rules.len(), 1, "{owners:?}: {rules:?}");
            let fz = files
                .iter()
                .find(|f| f.path == "fuzz/fuzz_targets/fuzz_import.rs")
                .unwrap();
            assert!(fz.content.contains(&format!("{entry}(data")), "{entry}");
        }
    }
}

#[test]
fn every_code_owner_token_is_an_at_handle() {
    for extra in [
        "foo", "@", "a@b.c", "@a/b;", "@a/b#x", "!@a/b", "@*", "@a/*", "@a@b", "@a/b@c",
    ] {
        let id = with(|i| i.code_owners = format!("@example-org/a @example-org/b {extra}"));
        assert!(
            rust_service_files(&id).is_err(),
            "code_owners token {extra:?} was accepted"
        );
    }
}

// ---- repo_path reaches a bash argument that is also a regular expression (review of #78) --------

fn release_yml(files: &[caretaker_ossf::assets::FileWrite]) -> &str {
    &files
        .iter()
        .find(|f| f.path == ".github/workflows/release.yml")
        .unwrap()
        .content
}

#[test]
fn repo_path_segments_are_limited_to_the_github_charset() {
    for bad in [
        "o/r$(id)",
        "o/r`id`",
        "o/r|evil",
        "o/r\"x",
        "o/r'x",
        "o/r;x",
        "o/r\\x",
        "o/r$x",
        "o/r\u{202e}x",
        "o/r\u{200b}x",
        "o/r\u{2066}x",
        "o/r*",
        "o/r(x)",
        "o/r+x",
        "o/r?x",
        "o/r[x]",
        "o/r^x",
        "o/r{x}",
        "o\u{200b}/r",
        "o//r",
        "/r",
        "o/",
        "o/.",
        "o/..",
        "./r",
        "o/r\u{a0}x",
        "o/r\u{e9}",
        "o/\u{ff52}",
    ] {
        let id = with(|i| i.repo_path = bad.to_owned());
        assert!(
            rust_service_files(&id).is_err(),
            "repo_path {bad:?} was rendered into the release workflow"
        );
    }
}

#[test]
fn a_dotted_repo_name_renders_with_the_dot_escaped_in_the_identity_regex() {
    let id = with(|i| i.repo_path = "example-org/my.repo".to_owned());
    let files = rust_service_files(&id).unwrap();
    let y = release_yml(&files);
    assert!(
        y.contains(r#""^https://github.com/example-org/my\.repo/\.github/workflows/release\.yml@"#),
        "regex line not escaped: {}",
        y.lines().find(|l| l.contains("github.com/")).unwrap_or("")
    );
    assert!(
        !y.contains("example-org/my.repo/"),
        "an unescaped dotted path is still in the file"
    );
}

#[test]
fn legitimate_repo_paths_still_render() {
    for p in ["o/r", "my-org/my_repo", "Org9/a.b-c_d", "o/.github"] {
        let id = with(|i| i.repo_path = p.to_owned());
        assert!(rust_service_files(&id).is_ok(), "{p} was refused");
    }
}

#[test]
fn code_owner_separator_must_be_an_ascii_space() {
    for sep in ['\u{a0}', '\u{2003}', '\u{3000}', '\u{2028}'] {
        let id = with(|i| i.code_owners = format!("@example-org/a{sep}@example-org/b"));
        assert!(rust_service_files(&id).is_err(), "separator {sep:?} was accepted");
    }
}
