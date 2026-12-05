//! Desired-state assets for OpenSSF Scorecard compliance.

use serde::{Deserialize, Serialize};

use crate::error::OssfError;
use crate::template_table::{template_source, TEMPLATE_FILES};

/// The four check families this profile closes, for reporting.
pub const PROFILE_TARGET_CHECKS: &[&str] = &[
    "Pinned-Dependencies",
    "SAST",
    "Fuzzing",
    "Packaging",
    "Signed-Releases",
    "Branch-Protection",
    "Token-Permissions",
    "Dependency-Update-Tool",
];

/// A file the profile wants at a repo path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileWrite {
    pub path: String,
    pub content: String,
}

/// Identity inputs that parameterise the templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIdentity {
    /// `owner/repo` as used by the forge (GitHub: lowercase path).
    pub repo_path: String,
    /// Crate/binary name (manifest `[package].name`).
    pub crate_name: String,
    /// Fully-qualified lib entry the parser fuzzer drives, e.g.
    /// `figma_import::fig::import`. Service crates without a parser
    /// entry point may drop the parser target via `parser_entry`.
    pub import_entry: String,
    /// CODEOWNERS owners line, e.g. `@org/team-a @user-b`.
    pub code_owners: String,
}

impl RepoIdentity {
    pub fn new(
        repo_path: impl Into<String>,
        crate_name: impl Into<String>,
        import_entry: impl Into<String>,
        code_owners: impl Into<String>,
    ) -> Self {
        Self {
            repo_path: repo_path.into(),
            crate_name: crate_name.into(),
            import_entry: import_entry.into(),
            code_owners: code_owners.into(),
        }
    }

    /// The ONE place the substitution set is built. `rust_service_files` renders with exactly this,
    /// and `KNOWN_PLACEHOLDERS` must name exactly these (a test compares them), so a new
    /// substitution cannot be added without the detector learning its name.
    fn substitutions(&self) -> Vec<(&'static str, String)> {
        vec![
            ("REPO_PATH", self.repo_path.clone()),
            // The repo path for a regular expression: the dot is a wildcard there.
            ("REPO_PATH_RE", self.repo_path.replace('.', "\\.")),
            ("CRATE_NAME", self.crate_name.clone()),
            ("IMPORT_ENTRY", self.import_entry.clone()),
            ("CODE_OWNERS", self.code_owners.clone()),
        ]
    }

    /// Refuse an identity that would render a broken consumer: an empty or malformed `repo_path` or
    /// `crate_name`, or any value that itself carries a `{{...}}` placeholder (it would be written
    /// into the output unrendered).
    ///
    /// # Errors
    /// [`OssfError::InvalidIdentity`] naming the field.
    pub fn validate(&self) -> Result<(), OssfError> {
        let bad = |field: &'static str, reason: &str| OssfError::InvalidIdentity {
            field,
            reason: reason.to_owned(),
        };
        for (field, value) in [
            ("repo_path", &self.repo_path),
            ("crate_name", &self.crate_name),
            ("import_entry", &self.import_entry),
            ("code_owners", &self.code_owners),
        ] {
            if value.contains("{{") || value.contains("}}") {
                return Err(bad(field, "carries a `{{...}}` placeholder"));
            }
            // A newline starts a new CODEOWNERS rule; any control character can break out of the
            // line the value is rendered into.
            if value.chars().any(char::is_control) {
                return Err(bad(field, "carries a newline or control character"));
            }
        }
        let mut parts = self.repo_path.split('/');
        let (owner, name, rest) = (parts.next(), parts.next(), parts.next());
        // GitHub owner and repository names: [A-Za-z0-9_.-], never empty, never `.` or `..`. The
        // value is spliced into a double-quoted bash argument that is also a regular expression, so
        // nothing outside this set (dollar, backtick, pipe, quotes, `;`, backslash, bidi or
        // zero-width characters) may reach it.
        let segment_ok = |s: Option<&str>| {
            s.is_some_and(|s| {
                s != "."
                    && s != ".."
                    && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
                    && !s.is_empty()
            })
        };
        if !(segment_ok(owner) && segment_ok(name) && rest.is_none()) {
            return Err(bad("repo_path", "must be `owner/repo`"));
        }
        if self.crate_name.is_empty()
            || !self
                .crate_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(bad("crate_name", "must be non-empty and use only [A-Za-z0-9_-]"));
        }
        // import_entry is spliced into Rust source: a path of identifiers and `::`, nothing else.
        let ident_ok = |s: &str| {
            let mut c = s.chars();
            c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
                && c.all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        if !self.import_entry.split("::").all(ident_ok) {
            return Err(bad(
                "import_entry",
                "must be a Rust path: identifiers separated by `::`",
            ));
        }
        // code_owners becomes the owner list of a CODEOWNERS rule: only `@handle` tokens.
        let owner_ok = |t: &str| {
            t.len() > 1
                && t.starts_with('@')
                && t[1..]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-./".contains(c))
        };
        // Owners are separated by plain ASCII spaces: another Unicode space would join two handles
        // into one token for GitHub.
        if self.code_owners.chars().any(|c| c.is_whitespace() && c != ' ') {
            return Err(bad("code_owners", "must be separated by ASCII spaces only"));
        }
        if !self.code_owners.split_whitespace().all(owner_ok) {
            return Err(bad(
                "code_owners",
                "must be space-separated `@owner` or `@org/team` handles",
            ));
        }
        Ok(())
    }
}

/// The placeholder names this renderer substitutes. Anything spelled like one of these is ours, so it
/// is never excused as a GitHub expression whatever precedes it, and never accepted half-written.
pub const KNOWN_PLACEHOLDERS: [&str; 5] = [
    "REPO_PATH",
    "REPO_PATH_RE",
    "CRATE_NAME",
    "IMPORT_ENTRY",
    "CODE_OWNERS",
];

/// Every template placeholder in `text` that was never rendered:
/// - any complete `{{...}}` not preceded by `$` (a GitHub `${{ ... }}` expression is not one);
/// - a known name (`{{CRATE_NAME` ...) in any form: after one or more `$`, or with one closing brace
///   or none. `${{CRATE_NAME}}` names no GitHub context, so it is ours and unrendered.
///
/// Used on the literal template text (it must be empty after rendering) and on raw templates.
#[must_use]
pub fn unrendered_placeholders(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(off) = text[from..].find("{{") {
        let at = from + off;
        let after = &text[at + 2..];
        // Whitespace after the braces is the usual GitHub spelling (`${{ CRATE_NAME }}`): skip it.
        let lead = after.len() - after.trim_start().len();
        let named = &after[lead..];
        let known = KNOWN_PLACEHOLDERS.iter().find(|n| {
            named.starts_with(**n)
                && !named[n.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        });
        if let Some(name) = known {
            let mut end = at + 2 + lead + name.len();
            // Whitespace before the closing braces belongs to it only when braces follow.
            let tail = &text[end..];
            let gap = tail.len() - tail.trim_start().len();
            if tail[gap..].starts_with('}') {
                end += gap;
            }
            for _ in 0..2 {
                if text[end..].starts_with('}') {
                    end += 1;
                }
            }
            let mut start = at;
            while start > 0 && bytes[start - 1] == b'$' {
                start -= 1;
            }
            out.push(text[start..end].to_owned());
            from = end;
            continue;
        }
        if let Some(len) = after.find("}}") {
            if at == 0 || bytes[at - 1] != b'$' {
                out.push(text[at..at + 2 + len + 2].to_owned());
            }
        }
        from = at + 2;
    }
    out
}

/// Substitute every known `{{NAME}}` in one pass (a value is never re-scanned), then refuse any
/// placeholder left in the LITERAL template text, whatever its name. The scan runs on the literal
/// pieces only (values cut out), so a value ending in `$` cannot make a following `{{X}}` look like a
/// GitHub expression, and a value is never mistaken for template text.
fn render(template: &str, subs: &[(&str, &str)], path: &str) -> Result<String, OssfError> {
    let mut out = String::with_capacity(template.len());
    let mut literal = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find("{{") {
        let after = &rest[at + 2..];
        let known = after.find("}}").and_then(|end| {
            let name = &after[..end];
            subs.iter().find(|(n, _)| *n == name).map(|(_, v)| (end, *v))
        });
        let dollar = at > 0 && rest.as_bytes()[at - 1] == b'$';
        match known {
            Some((end, value)) if !dollar => {
                // The scan below sees literal text only, so a value that spells a placeholder is
                // refused here (validate() refuses it earlier; this is the second line).
                if value.contains("{{") || value.contains("}}") {
                    return Err(OssfError::UnresolvedPlaceholder {
                        placeholder: format!("{{{{{}}}}}", &after[..end]),
                        path: path.to_owned(),
                    });
                }
                out.push_str(&rest[..at]);
                literal.push_str(&rest[..at]);
                // A separator no template contains: the literal pieces never touch each other.
                literal.push('\u{1f}');
                out.push_str(value);
                rest = &after[end + 2..];
            }
            _ => {
                out.push_str(&rest[..at + 2]);
                literal.push_str(&rest[..at + 2]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    literal.push_str(rest);
    if let Some(left) = unrendered_placeholders(&literal).into_iter().next() {
        return Err(OssfError::UnresolvedPlaceholder {
            placeholder: left,
            path: path.to_owned(),
        });
    }
    Ok(out)
}

/// Name of the default-branch ruleset the profile upserts.
pub const RULESET_NAME: &str = "default branch protection (OpenSSF)";

/// The canonical GitHub ruleset payload mirroring the full OpenSSF
/// Branch-Protection tier ladder: block force push and deletion (tier 1),
/// require two approving reviews + PR + last-push approval + up-to-date
/// branches (tier 2), require status checks (tier 3), code-owner review
/// (tier 4), dismiss stale reviews with no admin bypass (tier 5).
pub fn default_branch_ruleset_payload() -> serde_json::Value {
    serde_json::json!({
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": []
            }
        },
        "bypass_actors": [],
        "rules": [
            { "type": "deletion" },
            { "type": "non_fast_forward" },
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 2,
                    "dismiss_stale_reviews_on_push": true,
                    "require_code_owner_review": true,
                    "require_last_push_approval": true,
                    "required_review_thread_resolution": true,
                    "allowed_merge_methods": ["squash", "rebase", "merge"]
                }
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": true,
                    "required_status_checks": [
                        { "context": "Rust checks", "integration_id": 15368 }
                    ]
                }
            }
        ]
    })
}

/// Render the full desired file set for a Rust service repo.
///
/// Assets (paths are repo-relative):
///
/// | path | closes |
/// |---|---|
/// | `.github/workflows/ci.yml` | CI-Tests, status check context |
/// | `.github/workflows/codeql.yml` | SAST (CodeQL, security-extended) |
/// | `.github/workflows/supply-chain.yml` | Dependency-Update-Tool, SBOM |
/// | `.github/workflows/fuzz.yml` | Fuzzing (cargo-fuzz, PR + schedule) |
/// | `.github/workflows/release.yml` | Signed-Releases, Packaging |
/// | `.github/dependabot.yml` | Dependency-Update-Tool |
/// | `.github/CODEOWNERS` | Branch-Protection (code-owner review) |
/// | `fuzz/*` | Fuzzing (libfuzzer targets the CI job drives) |
pub fn rust_service_files(identity: &RepoIdentity) -> Result<Vec<FileWrite>, OssfError> {
    if identity.code_owners.trim().is_empty() {
        return Err(OssfError::EmptyCodeOwners);
    }
    // At least two owners so an authoring owner is never locked out of
    // merging. Bot accounts must not be listed here at all — the caller
    // passes a human list; this guard catches the single-owner mistake.
    let owner_count = identity
        .code_owners
        .split_whitespace()
        .filter(|o| o.starts_with('@'))
        .count();
    if owner_count < 2 {
        return Err(OssfError::TooFewCodeOwners(owner_count as u32));
    }
    identity.validate()?;
    let owned = identity.substitutions();
    let subs: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let mut files = Vec::new();
    for (template_path, repo_path) in TEMPLATE_FILES.iter().copied() {
        let content = render(template_source(template_path), &subs, repo_path)?;
        files.push(FileWrite {
            path: repo_path.to_owned(),
            content,
        });
    }
    Ok(files)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const SUBS: [(&str, &str); 2] = [("CRATE_NAME", "widget"), ("REPO_PATH", "org/widget")];

    #[test]
    fn render_substitutes_known_names_including_adjacent_ones() {
        let out = render("a {{CRATE_NAME}}{{REPO_PATH}} b {{CRATE_NAME}}", &SUBS, "p").unwrap();
        assert_eq!(out, "a widgetorg/widget b widget");
    }

    #[test]
    fn render_refuses_an_unknown_name_and_names_it() {
        let err = render("x {{NOPE}} y", &SUBS, "f.yml").unwrap_err();
        assert!(
            matches!(&err, OssfError::UnresolvedPlaceholder { placeholder, path }
                if placeholder == "{{NOPE}}" && path == "f.yml"),
            "{err:?}"
        );
    }

    #[test]
    fn render_leaves_github_expressions_alone() {
        let t = "run: echo ${{ github.ref_name }} ${{github.sha}} $${{ x }}";
        assert_eq!(render(t, &SUBS, "p").unwrap(), t);
    }

    #[test]
    fn a_dollar_before_a_known_name_is_still_our_unrendered_placeholder() {
        // Decision: `${{CRATE_NAME}}` is not a GitHub context (it names no context); leaving it would
        // ship it unrendered and unseen, so the renderer refuses it.
        for t in ["a ${{CRATE_NAME}} b", "a $${{CRATE_NAME}} b", "${{REPO_PATH}}"] {
            let err = render(t, &SUBS, "f.yml").unwrap_err();
            assert!(
                matches!(err, OssfError::UnresolvedPlaceholder { .. }),
                "{t}: {err:?}"
            );
        }
    }

    #[test]
    fn second_order_a_value_ending_in_a_dollar_cannot_hide_a_following_placeholder() {
        // The value is substituted first; the scan must not see its `$` as a GitHub-expression prefix.
        let subs = [("CRATE_NAME", "a$")];
        let err = render("{{CRATE_NAME}}{{X}}", &subs, "p").unwrap_err();
        assert!(
            matches!(&err, OssfError::UnresolvedPlaceholder { placeholder, .. } if placeholder == "{{X}}"),
            "{err:?}"
        );
    }

    #[test]
    fn render_never_rescans_a_substituted_value() {
        // A value that spells another placeholder is not expanded a second time; it is left over
        // and refused (validate() refuses it earlier, this is the second line of defence).
        let subs = [("CRATE_NAME", "{{REPO_PATH}}"), ("REPO_PATH", "org/widget")];
        let err = render("{{CRATE_NAME}}", &subs, "p").unwrap_err();
        assert!(matches!(err, OssfError::UnresolvedPlaceholder { .. }), "{err:?}");
    }

    #[test]
    fn detector_finds_every_placeholder_in_order_and_skips_dollar_expressions() {
        assert_eq!(unrendered_placeholders("{{A}}"), ["{{A}}"]);
        assert_eq!(
            unrendered_placeholders("x{{A}}{{B}} {{ c }}"),
            ["{{A}}", "{{B}}", "{{ c }}"]
        );
        assert_eq!(unrendered_placeholders("${{ x }} a${{B}} {{C}}"), ["{{C}}"]);
        assert!(unrendered_placeholders("nothing here").is_empty());
        // An unterminated `{{` is not a placeholder and must not panic or loop.
        assert!(unrendered_placeholders("a {{ never closed").is_empty());
    }

    #[test]
    fn spaced_known_names_after_a_dollar_are_ours_and_unrendered() {
        // The spaced spelling is the usual GitHub style the templates themselves use, so a known
        // name inside it must not be a way past the detector. Whitespace after the braces and
        // before the closing braces is skipped; one or two dollars do not excuse it.
        for t in [
            "${{ CRATE_NAME }}",
            "$${{ CRATE_NAME }}",
            "${{  REPO_PATH  }}",
            "${{\tCRATE_NAME}}",
            "${{\nCRATE_NAME}}",
        ] {
            let found = unrendered_placeholders(&format!("a {t} b"));
            assert_eq!(found, [t], "detector on {t:?}");
            let err = render(&format!("a {t} b"), &SUBS, "f.yml").unwrap_err();
            assert!(
                matches!(err, OssfError::UnresolvedPlaceholder { .. }),
                "{t:?}: {err:?}"
            );
        }
    }

    #[test]
    fn github_contexts_that_merely_mention_a_known_name_stay_alone() {
        for t in [
            "${{ github.ref }}",
            "${{ matrix.CRATE_NAME }}",
            "${{ env.CRATE_NAME }}",
            "${{ secrets.CODE_OWNERS }}",
            "${{CRATE_NAME_X}}",
            "${{ CRATE_NAME_X }}",
        ] {
            assert!(unrendered_placeholders(t).is_empty(), "{t} was flagged");
            assert_eq!(render(t, &SUBS, "p").unwrap(), t, "{t} was changed");
        }
    }

    #[test]
    fn identifier_boundary_includes_the_underscore() {
        // `CRATE_NAME_X` is not `CRATE_NAME`: unknown, so flagged as an unknown complete placeholder
        // (no dollar), left alone after a dollar. Not the known name followed by `_X}}`.
        assert_eq!(unrendered_placeholders("{{CRATE_NAME_X}}"), ["{{CRATE_NAME_X}}"]);
        let err = render("{{CRATE_NAME_X}}", &SUBS, "p").unwrap_err();
        assert!(
            matches!(&err, OssfError::UnresolvedPlaceholder { placeholder, .. } if placeholder == "{{CRATE_NAME_X}}"),
            "{err:?}"
        );
    }

    #[test]
    fn render_refuses_a_value_that_carries_only_one_half_of_a_brace_pair() {
        for v in ["a{{b", "a}}b", "{{", "}}"] {
            let subs = [("CRATE_NAME", v)];
            let err = render("x {{CRATE_NAME}} y", &subs, "p").unwrap_err();
            assert!(
                matches!(err, OssfError::UnresolvedPlaceholder { .. }),
                "{v:?}: {err:?}"
            );
        }
    }

    #[test]
    fn a_known_name_without_closing_braces_does_not_swallow_following_text() {
        assert_eq!(
            unrendered_placeholders("x {{ CRATE_NAME and more"),
            ["{{ CRATE_NAME"]
        );
        assert_eq!(
            unrendered_placeholders("x ${{ CRATE_NAME }} y"),
            ["${{ CRATE_NAME }}"]
        );
    }

    #[test]
    fn repo_path_re_is_a_known_name_in_every_form_and_repo_path_is_not_a_prefix_of_it() {
        // The plain form is an unknown-complete placeholder either way; the dollar-prefixed and
        // spaced forms are only caught when REPO_PATH_RE is itself a known name.
        for t in [
            "{{REPO_PATH_RE}}",
            "${{REPO_PATH_RE}}",
            "$${{REPO_PATH_RE}}",
            "${{ REPO_PATH_RE }}",
            "${{  REPO_PATH_RE  }}",
            "${{\tREPO_PATH_RE}}",
            "${{\nREPO_PATH_RE}}",
        ] {
            assert_eq!(unrendered_placeholders(&format!("a {t} b")), [t], "{t:?}");
        }
        // Boundary: `REPO_PATH` is not a prefix match of `REPO_PATH_RE` or `REPO_PATH_X`.
        assert_eq!(
            unrendered_placeholders("${{REPO_PATH_RE}}"),
            ["${{REPO_PATH_RE}}"]
        );
        assert!(unrendered_placeholders("${{REPO_PATH_X}} ${{ REPO_PATH_X }}").is_empty());
        assert_eq!(unrendered_placeholders("{{REPO_PATH_X}}"), ["{{REPO_PATH_X}}"]);
        // And the plain known name still means itself, not the longer one.
        assert_eq!(unrendered_placeholders("${{REPO_PATH}}"), ["${{REPO_PATH}}"]);
    }

    #[test]
    fn a_doubled_ascii_space_between_code_owners_is_fine() {
        // `split_whitespace` ignores runs; a mutant that splits on one space gets an empty token.
        let id = RepoIdentity::new("o/r", "c", "a::b", "@a/b  @c/d   @e/f");
        assert!(id.validate().is_ok());
        let files = rust_service_files(&id).unwrap();
        let co = files.iter().find(|f| f.path == ".github/CODEOWNERS").unwrap();
        assert!(co.content.contains("@a/b  @c/d   @e/f"));
    }

    #[test]
    fn known_placeholder_list_matches_what_is_substituted() {
        let id = RepoIdentity::new("o/r", "c", "a::b", "@a/b @c/d");
        let mut subs: Vec<&str> = id.substitutions().iter().map(|(n, _)| *n).collect();
        let mut known = KNOWN_PLACEHOLDERS.to_vec();
        known.sort_unstable();
        subs.sort_unstable();
        assert_eq!(known, subs);
    }

    #[test]
    fn detector_decides_dollar_prefixed_known_names_and_broken_braces() {
        // A known name is ours whatever precedes it: one dollar, two dollars.
        assert_eq!(
            unrendered_placeholders("x ${{CRATE_NAME}} y"),
            ["${{CRATE_NAME}}"]
        );
        assert_eq!(unrendered_placeholders("$${{REPO_PATH}}"), ["$${{REPO_PATH}}"]);
        // A single closing brace, or none, after a known name is a malformed placeholder, flagged.
        assert_eq!(unrendered_placeholders("a {{CRATE_NAME} b"), ["{{CRATE_NAME}"]);
        assert_eq!(unrendered_placeholders("a {{CODE_OWNERS"), ["{{CODE_OWNERS"]);
        // At most two closing braces belong to the placeholder; a third is ordinary text.
        assert_eq!(unrendered_placeholders("{{CRATE_NAME}}}"), ["{{CRATE_NAME}}"]);
        // GitHub expressions and longer identifiers stay alone.
        assert!(unrendered_placeholders("${{ github.ref }} ${{github.sha}} $${{ x }}").is_empty());
        assert!(unrendered_placeholders("${{CRATE_NAMES}}").is_empty());
        // Without a dollar an unknown complete placeholder is still flagged.
        assert_eq!(unrendered_placeholders("{{CRATE_NAMES}}"), ["{{CRATE_NAMES}}"]);
    }
}
