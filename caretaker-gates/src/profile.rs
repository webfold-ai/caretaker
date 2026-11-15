//! Named verify profiles over the gates in this crate.
//!
//! A profile is a fixed list of gates. Every gate in the list runs; a gate with no input is a
//! failure ("not run"), never a silent skip, matching how `caretaker-verification` treats a
//! required check it cannot run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::build_box::{collect_local, evaluate, BuildBoxOptions};
use crate::{findings, ledger, review_loop, GateOutcome};

/// One profile: its name, what it is for, and the gates it runs in order.
#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub name: &'static str,
    pub description: &'static str,
    pub gates: &'static [&'static str],
}

pub const REVIEW_LOOP: Profile = Profile {
    name: "review-loop",
    description: "a goldfish review loop: fresh read-only reviewers that saw only the draft and the source it references",
    gates: &["review-loop"],
};
pub const SECURITY_AUDIT: Profile = Profile {
    name: "security-audit",
    description: "a source-first security audit: findings.json and coverage-ledger.json both validate",
    gates: &["security-findings", "coverage-ledger"],
};
pub const BUILD_BOX: Profile = Profile {
    name: "build-box",
    description: "a build box compiles through sccache with a capped local disk cache",
    gates: &["build-box-wrapper"],
};

pub const PROFILES: [Profile; 3] = [REVIEW_LOOP, SECURITY_AUDIT, BUILD_BOX];

pub fn find(name: &str) -> Option<Profile> {
    PROFILES.iter().copied().find(|p| p.name == name)
}

/// Run every gate of `profile`. `inputs` maps a gate name to its input file; the build-box gate
/// needs none (it probes the machine it runs on, from `cwd`).
pub fn run(
    profile: Profile,
    inputs: &BTreeMap<String, PathBuf>,
    cwd: &Path,
    build_box: &BuildBoxOptions,
) -> Vec<GateOutcome> {
    profile
        .gates
        .iter()
        .map(|gate| match *gate {
            "build-box-wrapper" => evaluate(&collect_local(cwd), build_box),
            other => match inputs.get(other) {
                None => GateOutcome::fail(
                    other,
                    vec![format!(
                        "not run: profile {} needs an input for gate {other}",
                        profile.name
                    )],
                ),
                Some(path) => match other {
                    "review-loop" => review_loop::run_gate(path),
                    "security-findings" => findings::run_gate(path),
                    "coverage-ledger" => ledger::run_gate(path),
                    unknown => GateOutcome::fail(unknown, vec![format!("unknown gate {unknown}")]),
                },
            },
        })
        .collect()
}
