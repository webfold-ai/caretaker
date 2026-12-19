//! The change path of the harness policy artefact (Operately task
//! `t3-the-floors-as-a-signed-CXSgyBzUNtqOEHKaImCk7F`, project "Harness policy by deployment", M1).
//!
//! The artefact is `policy/harness-policy.toml`; its schema is [`caretaker_domain::harness_policy`]. This crate
//! is everything around it:
//!
//! | stage | function | what it leaves behind |
//! |---|---|---|
//! | check | [`check::check`] | a report: the strict parse, the R-X marker, the referential checks, the pattern compiles |
//! | review | [`review::review_proof`] over [`forge::PullRequests`] | the proof: git names the commit, the forge says whether it is a merged, approved pull request |
//! | sign | [`sign`] | a signed `policy_apply` record in the evidence stream (its basis inside), a content-addressed signed copy, a receipt |
//! | apply | [`apply`] | a second signed record, a content-addressed applied copy (what T4 reads), a receipt |
//! | read back | [`show`], [`load`] | the verified digest chain, and the parsed document for a digest |
//!
//! A refusal is a recorded outcome, not an error: [`sign`] and [`apply`] return a [`PolicyReceipt`] whose
//! `outcome` is `Refused`, carry the reason code, and have already appended a signed `refused` record to the
//! stream. An error means the path could not run (no artefact, no git, no key, an unreadable stream).
//!
//! Where this crate sits and why: it depends on `caretaker-domain` (the shapes) and `caretaker-evidence` (the
//! signer and the stream verifier) and on nothing else in the workspace. `caretaker-evidence` is below the
//! domain and cannot see the shapes; `caretaker-domain` declares shapes and runs no process; `caretaker-policy`
//! is four layers up and is the merge policy. Nothing lower can hold an engine that signs.
//!
//! **What the review proof is, and is not.** It is the forge's answer (GitHub, through `gh api`): the commit
//! that last touched the artefact on the base branch is the merge commit of a MERGED pull request whose head
//! holds the artefact's blob, and that pull request carries an approving review by a login other than its
//! author's. It is never the commit's text: a subject ending in `(#N)` and a local `--no-ff` merge are refused
//! like any direct push. A forge that cannot be asked refuses too (`review-unverifiable`): no origin, a
//! repository that is not on GitHub, `gh` failing or a token without the scope. The repository's ruleset does
//! not carry a pull-request rule (measured by the review of `5b7033a`), so this proof is where the rule is
//! enforced until the owner adds it; docs/policy.md states that as the precondition.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

// The shared test fixture names this crate from outside, the way the integration test does.
#[cfg(test)]
extern crate self as caretaker_harness_policy;

pub mod apply;
pub mod check;
pub mod forge;
pub mod git;
pub mod openbao;
pub mod record;
pub mod review;
pub mod signing;
pub mod store;
pub mod verify;

pub use apply::{apply, load, show, sign, LoadedPolicy, ShowReport};
pub use check::{CheckReport, Finding};
pub use forge::{forge_for, GhApi, PullRequestRef, PullRequests, ReviewRef};
pub use openbao::{OpenBaoTransit, TransitEndpoint, TransitKey};
pub use signing::{RecordSigner, SignError};
pub use store::PolicyPaths;
pub use verify::{ChainLink, ChainReport, RecordVerdict, Tamper};

/// The trusted signing keys: the evidence crate's verifier over a directory of PEM files whose stem is the
/// key id (what `caretakerctl evidence pubkey --keys-dir` writes and `evidence verify` trusts).
pub type TrustedKeys = caretaker_evidence::verify::Verifier;

/// Why a policy command could not run. A refusal is not this: see the module doc.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("io on {path}: {error}")]
    Io { path: String, error: std::io::Error },

    #[error("git {args} in {repo}: {message}")]
    Git {
        repo: String,
        args: String,
        message: String,
    },

    #[error("not a git repository: {0}")]
    NotARepository(String),

    #[error(transparent)]
    Policy(#[from] caretaker_domain::harness_policy::HarnessPolicyError),

    #[error("evidence: {0}")]
    Evidence(#[from] caretaker_evidence::EvidenceError),

    #[error("signing: {0}")]
    Signing(#[from] signing::SignError),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("policy receipt {id} was not found under {dir}")]
    ReceiptNotFound { id: String, dir: String },

    /// `policy load` refused: nothing applied, an unsigned or untrusted record, or a tampered copy. The
    /// detail names the record line, the key or the byte.
    #[error("REFUSED: {reason}: {detail}")]
    Refused { reason: String, detail: String },
}

/// The conventional exit code of a recorded refusal.
pub const REFUSED_EXIT: i32 = 2;
