//! The `Toolchain` profile command as a gate: a Dockerfile image tag below what the locked graph
//! needs fails it (the webfold-saas-api regression), the consistent case passes.

use std::path::Path;

use caretaker_domain::{
    digest::Digest,
    evaluation::EvaluationSubject,
    evidence::EvidenceStatus,
    identifier::{GitSha, PatchId, RepositoryId},
};
use caretaker_verification::{ProfileCommand, VerificationProfile, Verifier};

fn subject() -> EvaluationSubject {
    EvaluationSubject {
        repository_id: RepositoryId::generate(),
        head_sha: GitSha::new("4fe2b0c"),
        base_sha: GitSha::new("3c5e8ca"),
        patch_id: PatchId::generate(),
        policy_digest: Digest::sha256_hex("policy"),
        profile_digest: Digest::sha256_hex("profile"),
        environment: None,
    }
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// A repository whose locked graph needs 1.94 (path dependency with `rust-version`).
fn repo(dir: &Path, dockerfile: &str) {
    write(
        dir,
        "Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\ndep = { path = \"dep\" }\n\n[workspace]\n",
    );
    write(dir, "src/main.rs", "fn main() {}\n");
    write(
        dir,
        "dep/Cargo.toml",
        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.94\"\n",
    );
    write(dir, "dep/src/lib.rs", "");
    let st = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    write(dir, "Dockerfile", dockerfile);
}

fn run(dir: &Path) -> Vec<caretaker_domain::evidence::Evidence> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(Verifier::default().run_profile(&subject(), &VerificationProfile::rust_toolchain(), dir))
        .unwrap()
}

#[test]
fn toolchain_command_is_a_profile_command_and_round_trips() {
    let j = serde_json::to_string(&ProfileCommand::Toolchain).unwrap();
    assert_eq!(
        serde_json::from_str::<ProfileCommand>(&j).unwrap(),
        ProfileCommand::Toolchain
    );
}

#[test]
fn stale_image_tag_fails_the_gate_and_consistent_passes() {
    let d = tempfile::Builder::new()
        .prefix("gate-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    repo(d.path(), "ARG RUST_IMAGE=rust:1.88-bookworm\n");
    let ev = run(d.path());
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].status, EvidenceStatus::Failed, "{}", ev[0].summary);
    assert!(
        ev[0].summary.contains("Dockerfile:1: 1.88 -> 1.94"),
        "{}",
        ev[0].summary
    );

    repo(d.path(), "ARG RUST_IMAGE=rust:1.94-bookworm\n");
    let ev = run(d.path());
    assert_eq!(ev[0].status, EvidenceStatus::Passed, "{}", ev[0].summary);
}
