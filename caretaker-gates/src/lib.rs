//! caretaker-gates: mechanical verify gates that fail closed and say why.
//!
//! * [`findings`] and [`ledger`]: Rust ports of the two JavaScript validators in
//!   cloudflare/security-audit-skill (MIT). No Node, no Python.
//! * [`review_loop`]: validates the record of a goldfish review loop (fresh-context reviewers that
//!   saw only the draft and the source it references), after google/elephant-goldfish-model (Apache-2.0).
//! * [`build_box`]: fails when a build box has no sccache `RUSTC_WRAPPER`, no local disk cache or no
//!   size cap, and reports the cache hit rate, after mozilla/sccache (Apache-2.0).
//! * [`build_slot`]: the resource gate of the `cargo-slot` build lane (disk, memory, swap churn, swap headroom).
//! * [`profile`]: named gate sequences (`review-loop`, `security-audit`, `build-box`).
//!
//! Every gate returns a [`GateOutcome`]; the `caretaker-gate` binary turns that into an exit code.
//! `caretaker-verification` maps each outcome to one `Evidence` row (`gates::gate_set`), so
//! `caretakerctl verify --profile review-loop|security-audit|build-box` runs them.

#![forbid(unsafe_code)]

pub mod build_box;
pub mod build_slot;
pub mod findings;
pub mod ledger;
pub mod preflight;
pub mod profile;
pub mod review_loop;
pub mod text;

use serde::Serialize;

/// The result of one gate run. `details` holds one line per violation (or per fact when passing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateOutcome {
    pub gate: String,
    pub passed: bool,
    pub summary: String,
    pub details: Vec<String>,
}

impl GateOutcome {
    pub fn pass(gate: &str, summary: impl Into<String>) -> Self {
        Self {
            gate: gate.to_owned(),
            passed: true,
            summary: summary.into(),
            details: Vec::new(),
        }
    }

    pub fn pass_with(gate: &str, summary: impl Into<String>, details: Vec<String>) -> Self {
        Self {
            gate: gate.to_owned(),
            passed: true,
            summary: summary.into(),
            details,
        }
    }

    pub fn fail(gate: &str, details: Vec<String>) -> Self {
        let summary = details.last().cloned().unwrap_or_else(|| "failed".to_owned());
        Self {
            gate: gate.to_owned(),
            passed: false,
            summary,
            details,
        }
    }

    /// Text for a terminal or a log. Every line was escaped when it was produced.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for d in &self.details {
            out.push_str(d);
            out.push('\n');
        }
        if self.passed {
            out.push_str(&format!("PASS [{}]: {}\n", self.gate, self.summary));
        } else {
            out.push_str(&format!("FAIL [{}]: {}\n", self.gate, self.summary));
        }
        out
    }
}
