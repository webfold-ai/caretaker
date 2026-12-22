//! Item 785 slice 1's flag-off contract: a default build of `caretakerctl` offers no
//! `self-update` verb and behaves exactly as before the lift. The design record is
//! `.item-785/design-record.md`. Compiled to nothing when the `self-update` feature is on (the
//! verb then exists and these assertions would not hold).
#![cfg(not(feature = "self-update"))]

use std::process::Command;

#[test]
fn default_binary_does_not_offer_the_self_update_verb() {
    let out = Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .arg("--help")
        .output()
        .expect("run caretakerctl --help");
    assert!(out.status.success(), "--help must succeed");
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !help.contains("self-update"),
        "the default build must not offer the self-update verb; help says:\n{help}"
    );
}

#[test]
fn default_binary_refuses_the_self_update_verb() {
    let out = Command::new(env!("CARGO_BIN_EXE_caretakerctl"))
        .arg("self-update")
        .output()
        .expect("run caretakerctl self-update");
    assert!(
        !out.status.success(),
        "the default binary must not accept a self-update verb"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("unrecognized subcommand") || err.contains("invalid subcommand"),
        "expected clap's unrecognized-subcommand refusal, got:\n{err}"
    );
}
