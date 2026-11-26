//! Research-claim gate: a published claim carries what WF-RD-001 requires.
//!
//! WF-RD-001 (webfold-ai/monoid-train-benchmarks, `docs/PROCESS-WF-RD-001.md`) asks that a claim published
//! in a paper or a public document state how sure the authors are, what would make the claim worth
//! re-checking, and the exact wording each audience may be given. This gate reads `paper/CLAIMS.yaml` and
//! fails when a published row does not.
//!
//! | Command | Fails when |
//! |---|---|
//! | [`ProfileCommand::ResearchClaims`](crate::ProfileCommand::ResearchClaims) | a row that carries any of `confidence`, `likelihood`, `recheck_triggers` or `approved_wording` lacks a valid `confidence` (LOW, MODERATE, HIGH), a non-empty `recheck_triggers` list, or `approved_wording.technical` and `.public`; a `likelihood` is not exactly one ICD 203 term; terms from both rows of that scale appear in one row; a wording sentence states a confidence level and a likelihood together; the file cannot be read or parsed |
//!
//! A repository with no `paper/CLAIMS.yaml` passes and says `VACUOUS`. A file that cannot be read or
//! parsed fails: a gate that cannot establish its answer is a failure, never a skip. There is no waiver.
//!
//! The rules mirror `iotadb::memory::claims_published` (webfold-ai/iotadb), which applies the same checks to
//! claims in the durable store. A change to one needs the same change in the other; the test vectors below are
//! the same as that module's.
//!
//! What it does not do: it does not judge whether a claim is true, whether its wording is supported by its
//! receipt, or whether a row ought to be published. A row that carries none of the four fields is not
//! published, and passes.

use std::path::Path;

use async_trait::async_trait;
use chrono::Utc;
use serde_norway::Value;

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence};
use crate::{Driver, VerificationResult};

/// Where the claim register lives, relative to the checkout.
pub const CLAIMS_PATH: &str = "paper/CLAIMS.yaml";

/// The fields whose presence makes a row published.
const PUBLISHED_FIELDS: [&str; 4] = ["confidence", "likelihood", "recheck_triggers", "approved_wording"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Plain,
    Probability,
}

/// The ICD 203 terms, longest first, as matched in text. The two rows give the same seven degrees.
const TERMS: &[(&str, Row)] = &[
    ("almost no chance", Row::Plain),
    ("very unlikely", Row::Plain),
    ("roughly even chance", Row::Plain),
    ("very likely", Row::Plain),
    ("almost certainly", Row::Plain),
    ("almost certain", Row::Plain),
    ("highly improbable", Row::Probability),
    ("highly probable", Row::Probability),
    ("roughly even odds", Row::Probability),
    ("nearly certain", Row::Probability),
    ("improbably", Row::Probability),
    ("improbable", Row::Probability),
    ("probably", Row::Probability),
    ("probable", Row::Probability),
    ("unlikely", Row::Plain),
    ("remote", Row::Probability),
    ("likely", Row::Plain),
];

/// Lower-case text with each non-alphanumeric run turned into one space, so a term can be matched on word
/// boundaries without a regular expression.
fn normalise(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut gap = true;
    for c in s.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            gap = false;
        } else if !gap {
            out.push(' ');
            gap = true;
        }
    }
    out
}

/// The scale terms in `text`. A matched term's words are blanked so "very unlikely" never also counts as
/// "unlikely".
fn terms_in(text: &str) -> Vec<Row> {
    let mut masked = format!(" {} ", normalise(text));
    let mut found = Vec::new();
    for (term, row) in TERMS {
        let needle = format!(" {term} ");
        while let Some(at) = masked.find(&needle) {
            found.push(*row);
            let blank = " ".repeat(term.len());
            masked.replace_range(at + 1..at + 1 + term.len(), &blank);
        }
    }
    found
}

/// The row of `s` when it is exactly one scale term.
fn single_term(s: &str) -> Option<Row> {
    let want = normalise(s);
    let want = want.trim();
    TERMS.iter().find(|(t, _)| *t == want).map(|(_, r)| *r)
}

fn states_confidence(sentence: &str) -> bool {
    let hay = format!(" {} ", normalise(sentence));
    ["low confidence", "moderate confidence", "high confidence"]
        .iter()
        .any(|p| hay.contains(&format!(" {p} ")))
}

fn sentences(text: &str) -> impl Iterator<Item = &str> {
    text.split(['.', '!', '?', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn text<'a>(row: &'a Value, key: &str) -> Option<&'a str> {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// What the register held and what was wrong with it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimsReport {
    /// `false` when there is no `paper/CLAIMS.yaml`.
    pub file_present: bool,
    pub rows: usize,
    pub published: usize,
    pub findings: Vec<String>,
}

/// Checks one row. `label` names it in findings.
fn check_row(label: &str, row: &Value, findings: &mut Vec<String>) -> bool {
    let published = PUBLISHED_FIELDS.iter().any(|k| row.get(*k).is_some());
    if !published {
        return false;
    }
    let mut rows_seen: Vec<Row> = Vec::new();

    match text(row, "confidence") {
        None => findings.push(format!("{label}: published but `confidence` is missing")),
        Some(c) if !matches!(c.to_ascii_uppercase().as_str(), "LOW" | "MODERATE" | "HIGH") => {
            findings.push(format!(
                "{label}: `confidence` is {c:?}, expected LOW, MODERATE or HIGH"
            ));
        }
        Some(_) => {}
    }

    if let Some(l) = row.get("likelihood") {
        match l.as_str().and_then(single_term) {
            Some(r) => rows_seen.push(r),
            None => findings.push(format!("{label}: `likelihood` is not exactly one ICD 203 term")),
        }
    }

    let triggers_ok = row
        .get("recheck_triggers")
        .and_then(Value::as_sequence)
        .is_some_and(|s| s.iter().any(|t| t.as_str().is_some_and(|t| !t.trim().is_empty())));
    if !triggers_ok {
        findings.push(format!(
            "{label}: published but `recheck_triggers` is missing or empty"
        ));
    }

    let wording = row.get("approved_wording");
    for audience in ["technical", "public"] {
        match wording.and_then(|w| text(w, audience)) {
            None => findings.push(format!(
                "{label}: published but `approved_wording.{audience}` is missing"
            )),
            Some(w) => {
                for s in sentences(w) {
                    let found = terms_in(s);
                    if states_confidence(s) && !found.is_empty() {
                        findings.push(format!(
                            "{label}: `approved_wording.{audience}` states a confidence level and a likelihood in one sentence ({s:?})"
                        ));
                    }
                    rows_seen.extend(found);
                }
            }
        }
    }

    if rows_seen.contains(&Row::Plain) && rows_seen.contains(&Row::Probability) {
        findings.push(format!(
            "{label}: terms from both rows of the ICD 203 likelihood scale are mixed"
        ));
    }
    true
}

/// Reads and checks `paper/CLAIMS.yaml` under `workdir`.
///
/// # Errors
/// A reason when the file exists but cannot be read, is not YAML, or is not a mapping.
pub fn check_claims(workdir: &Path) -> Result<ClaimsReport, String> {
    let path = workdir.join(CLAIMS_PATH);
    if !path.exists() {
        return Ok(ClaimsReport::default());
    }
    let src = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let doc: Value =
        serde_norway::from_str(&src).map_err(|e| format!("{CLAIMS_PATH} is not valid YAML: {e}"))?;
    let top = doc
        .as_mapping()
        .ok_or_else(|| format!("{CLAIMS_PATH} is not a mapping"))?;

    let mut report = ClaimsReport {
        file_present: true,
        ..ClaimsReport::default()
    };
    for (section, value) in top {
        let Some(items) = value.as_sequence() else {
            continue;
        };
        let section = section.as_str().unwrap_or("?");
        for (n, item) in items.iter().enumerate() {
            if !item.is_mapping() {
                continue;
            }
            let Some(id) = item.get("id").and_then(Value::as_str) else {
                continue;
            };
            report.rows += 1;
            let label = format!("{CLAIMS_PATH} {section}[{n}] {id}");
            if check_row(&label, item, &mut report.findings) {
                report.published += 1;
            }
        }
    }
    Ok(report)
}

/// Fails when a published claim row lacks the fields WF-RD-001 requires.
#[derive(Debug, Default, Clone)]
pub struct ResearchClaimsDriver;

#[async_trait]
impl Driver for ResearchClaimsDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::ResearchClaims
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let producer = "caretaker-research-claims";
        Ok(match check_claims(workdir) {
            Err(reason) => failed(
                subject,
                self.kind(),
                producer,
                format!("research claims could not be checked: {reason}"),
                started,
            ),
            Ok(report) if !report.file_present => gate_evidence(
                subject,
                self.kind(),
                producer,
                EvidenceStatus::Passed,
                format!("VACUOUS: {CLAIMS_PATH} not present"),
                started,
            ),
            Ok(report) if report.findings.is_empty() => gate_evidence(
                subject,
                self.kind(),
                producer,
                EvidenceStatus::Passed,
                format!(
                    "{} claim row(s), {} published, each published row carries confidence, recheck triggers and approved wording",
                    report.rows, report.published
                ),
                started,
            ),
            Ok(report) => failed(
                subject,
                self.kind(),
                producer,
                report.findings.join("; "),
                started,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gates::testkit::{scratch, write};

    fn subject() -> EvaluationSubject {
        use caretaker_domain::{
            digest::Digest,
            identifier::{GitSha, PatchId, RepositoryId},
        };
        EvaluationSubject {
            repository_id: RepositoryId::generate(),
            head_sha: GitSha::new("a"),
            base_sha: GitSha::new("b"),
            patch_id: PatchId::generate(),
            policy_digest: Digest::sha256_hex("p"),
            profile_digest: Digest::sha256_hex("q"),
            environment: None,
        }
    }

    /// A register with one published row that breaks no rule and one that is not published.
    const CLEAN: &str = r#"
meta:
  package: demo
fold_native:
  - id: A1
    status: measured
    confidence: MODERATE
    likelihood: likely
    recheck_triggers:
      - harness revision changes
      - dataset replaced
    approved_wording:
      technical: "On the held-out split the fold scored 6.16 nats per token. We have moderate confidence in the method."
      public: "The method scored better than the baseline on one held-out test."
  - id: A2
    status: cited
    quantity: a number reported by someone else
"#;

    fn with(edit: impl Fn(&str) -> String) -> String {
        edit(CLEAN)
    }

    fn run(yaml: &str) -> ClaimsReport {
        let s = scratch();
        write(s.path(), CLAIMS_PATH, yaml);
        check_claims(s.path()).unwrap()
    }

    #[test]
    fn a_clean_register_passes_and_counts_published_rows() {
        let r = run(CLEAN);
        assert_eq!((r.rows, r.published), (2, 1));
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    #[test]
    fn an_unpublished_row_needs_none_of_the_fields() {
        let r = run("a:\n  - id: X\n    status: measured\n");
        assert_eq!((r.rows, r.published), (1, 0));
        assert!(r.findings.is_empty());
    }

    #[test]
    fn a_published_row_missing_confidence_fails() {
        let r = run(&with(|c| c.replace("    confidence: MODERATE\n", "")));
        assert!(
            r.findings.iter().any(|f| f.contains("`confidence` is missing")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn empty_or_missing_recheck_triggers_fail() {
        let r = run(&with(|c| {
            c.replace("      - harness revision changes\n      - dataset replaced\n", "")
                .replace("recheck_triggers:\n", "recheck_triggers: []\n")
        }));
        assert!(
            r.findings.iter().any(|f| f.contains("recheck_triggers")),
            "{:?}",
            r.findings
        );
        let r = run(&with(|c| {
            c.replace(
                "    recheck_triggers:\n      - harness revision changes\n      - dataset replaced\n",
                "",
            )
        }));
        assert!(
            r.findings.iter().any(|f| f.contains("recheck_triggers")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn a_confidence_outside_the_three_words_fails() {
        let r = run(&with(|c| c.replace("MODERATE", "VERY_HIGH")));
        assert!(
            r.findings.iter().any(|f| f.contains("VERY_HIGH")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn a_likelihood_that_is_not_one_scale_term_fails_and_the_synonym_row_passes() {
        let r = run(&with(|c| {
            c.replace("likelihood: likely", "likelihood: sort of likely")
        }));
        assert!(
            r.findings.iter().any(|f| f.contains("likelihood")),
            "{:?}",
            r.findings
        );
        let r = run(&with(|c| c.replace("likelihood: likely", "likelihood: probably")));
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    #[test]
    fn a_missing_wording_fails_for_each_audience() {
        let r = run(&with(|c| {
            c.replace(
                "      public: \"The method scored better than the baseline on one held-out test.\"\n",
                "",
            )
        }));
        assert!(
            r.findings.iter().any(|f| f.contains("approved_wording.public")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn a_sentence_that_states_confidence_and_likelihood_together_fails() {
        let r = run(&with(|c| {
            c.replace(
                "We have moderate confidence in the method.",
                "We have high confidence that the method is very likely to transfer.",
            )
        }));
        assert!(
            r.findings
                .iter()
                .any(|f| f.contains("confidence level and a likelihood")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn confidence_and_likelihood_in_separate_sentences_pass() {
        let r = run(&with(|c| {
            c.replace(
                "We have moderate confidence in the method.",
                "The method is likely to transfer. We have moderate confidence in that judgment.",
            )
        }));
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    #[test]
    fn terms_from_both_rows_in_one_row_fail() {
        let r = run(&with(|c| {
            c.replace(
                "The method scored better than the baseline on one held-out test.",
                "A result this good is highly improbable on a random split.",
            )
        }));
        assert!(
            r.findings.iter().any(|f| f.contains("both rows")),
            "{:?}",
            r.findings
        );
    }

    #[test]
    fn a_longer_term_is_read_whole() {
        assert_eq!(terms_in("It is very unlikely to fail."), vec![Row::Plain]);
        assert_eq!(terms_in("It is very unlikely to fail.").len(), 1);
        assert!(terms_in("The unlikelihood is irrelevant. Remoteness matters.").is_empty());
    }

    #[tokio::test]
    async fn no_register_is_vacuous_and_passes() {
        let s = scratch();
        let ev = ResearchClaimsDriver
            .execute(&subject(), &CargoRunner::default(), s.path())
            .await
            .unwrap();
        assert_eq!(ev.status, EvidenceStatus::Passed);
        assert!(ev.summary.contains("VACUOUS"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn an_unparseable_register_fails_and_is_never_skipped() {
        let s = scratch();
        write(s.path(), CLAIMS_PATH, "a: [unclosed\n  - : :\n");
        let ev = ResearchClaimsDriver
            .execute(&subject(), &CargoRunner::default(), s.path())
            .await
            .unwrap();
        assert_eq!(ev.status, EvidenceStatus::Failed, "{}", ev.summary);
        assert!(ev.summary.contains("could not be checked"), "{}", ev.summary);
    }

    #[tokio::test]
    async fn the_driver_fails_a_broken_row_and_passes_the_clean_register() {
        let s = scratch();
        write(s.path(), CLAIMS_PATH, CLEAN);
        let ok = ResearchClaimsDriver
            .execute(&subject(), &CargoRunner::default(), s.path())
            .await
            .unwrap();
        assert_eq!(ok.status, EvidenceStatus::Passed, "{}", ok.summary);
        write(s.path(), CLAIMS_PATH, &CLEAN.replace("MODERATE", "CERTAIN"));
        let bad = ResearchClaimsDriver
            .execute(&subject(), &CargoRunner::default(), s.path())
            .await
            .unwrap();
        assert_eq!(bad.status, EvidenceStatus::Failed, "{}", bad.summary);
    }

    #[test]
    fn the_real_register_of_this_project_passes_when_present() {
        // The register in monoid-train-benchmarks has no published rows yet; it must not fail the gate.
        let r =
            run("meta:\n  x: y\nfold_native:\n  - id: A1\n    status: measured\n    receipt: evidence/x/\n");
        assert!(r.findings.is_empty());
    }
}
