//! `caretaker-toolchain` against real files on disk: the scan/rewrite round trip, and the
//! regression that motivated the image-tag support (a Dockerfile pinned `rust:1.88-bookworm`
//! while the locked graph needed 1.94).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use caretaker_datasource::toolchain::{apply, decide, scan_tree, Rustc};

fn v(s: &str) -> Rustc {
    Rustc::parse(s).unwrap()
}

fn scratch() -> tempfile::TempDir {
    // Never the system temp dir: Cargo's per-target scratch area.
    tempfile::Builder::new()
        .prefix("tc-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn write(root: &Path, rel: &str, body: &str) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, body).unwrap();
    p
}

fn tool(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_caretaker-toolchain"))
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn scans_every_kind_of_site_and_rewrites_only_the_version_text() {
    let d = scratch();
    let dir = d.path();
    write(
        dir,
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.88.0\"\ncomponents = [\"clippy\"]\n",
    );
    write(
        dir,
        "Cargo.toml",
        "[package]\nname=\"x\"\nrust-version = \"1.70\"\n# rust-version = \"9.9\"\n",
    );
    write(
        dir,
        "Dockerfile",
        "ARG RUST_VERSION=1.85.0\nARG RUST_IMAGE=rust:1.88-bookworm\nFROM rust:${RUST_VERSION}\nFROM rust:1.88-slim # builder\n",
    );
    write(dir, "flake.nix", "  rustChannel = \"1.88.0\";\n");
    write(
        dir,
        ".github/workflows/ci.yml",
        "      - uses: dtolnay/rust-toolchain@stable\n        with:\n          toolchain: 1.88.0\n",
    );
    let sites = scan_tree(dir);
    assert_eq!(sites.len(), 7, "{sites:#?}");
    let p = decide(&sites, Some(v("1.90")), None).unwrap();
    assert_eq!(p.target, v("1.90.0"));
    assert_eq!(apply(&p).unwrap().len(), 5);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    assert_eq!(
        read("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.90.0\"\ncomponents = [\"clippy\"]\n"
    );
    assert_eq!(
        read("Cargo.toml"),
        "[package]\nname=\"x\"\nrust-version = \"1.90\"\n# rust-version = \"9.9\"\n"
    );
    assert_eq!(
        read("Dockerfile"),
        "ARG RUST_VERSION=1.90.0\nARG RUST_IMAGE=rust:1.90-bookworm\nFROM rust:${RUST_VERSION}\nFROM rust:1.90-slim # builder\n"
    );
    assert_eq!(read("flake.nix"), "  rustChannel = \"1.90.0\";\n");
    assert!(read(".github/workflows/ci.yml").contains("toolchain: 1.90.0\n"));
    // And it is idempotent.
    assert_eq!(
        decide(&scan_tree(dir), Some(v("1.90")), None).unwrap().changes(),
        0
    );
}

/// A repository whose locked graph needs 1.94 (a path dependency declaring `rust-version`), and
/// whose Dockerfile builds on an older image. No network: path dependencies only.
fn regression_repo(dir: &Path, image_line: &str) {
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
    // Let cargo write the lockfile (offline: path dependencies only), so it carries whatever the host
    // config adds and `--locked` accepts it.
    let st = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
    write(
        dir,
        "Dockerfile",
        &format!("# build stage\n{image_line}\nFROM debian:bookworm-slim\nCOPY --from=0 /app /app\n"),
    );
}

#[test]
fn regression_image_tag_below_the_locked_graph_is_caught_rewritten_and_stable() {
    let d = scratch();
    let dir = d.path();
    regression_repo(dir, "ARG RUST_IMAGE=rust:1.88-bookworm");

    let first = tool(dir, &["check"]);
    assert_eq!(
        first.status.code(),
        Some(1),
        "{}\n{}",
        stdout(&first),
        String::from_utf8_lossy(&first.stderr)
    );
    let out = stdout(&first);
    assert!(out.contains("(graph needs 1.94.0)"), "{out}");
    assert!(
        out.contains("Dockerfile:2: 1.88 -> 1.94"),
        "names the file and line: {out}"
    );

    let applied = tool(dir, &["apply"]);
    assert_eq!(
        applied.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("Dockerfile")).unwrap(),
        "# build stage\nARG RUST_IMAGE=rust:1.94-bookworm\nFROM debian:bookworm-slim\nCOPY --from=0 /app /app\n",
        "tag suffix, comments and layout preserved"
    );

    // Second apply: nothing to do, nothing written.
    let before = std::fs::read_to_string(dir.join("Dockerfile")).unwrap();
    let again = tool(dir, &["apply"]);
    assert_eq!(again.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&again.stderr).contains("rewrote"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert_eq!(std::fs::read_to_string(dir.join("Dockerfile")).unwrap(), before);
    assert_eq!(tool(dir, &["check"]).status.code(), Some(0), "converged");
}

#[test]
fn control_a_consistent_repository_passes_and_floating_tags_do_not_fail_it() {
    let d = scratch();
    let dir = d.path();
    regression_repo(dir, "FROM rust:1.94-bookworm AS build");
    write(dir, "Dockerfile.dev", "FROM rust:latest\n");
    let o = tool(dir, &["check"]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("Dockerfile.dev:1:"),
        "floating is reported: {}",
        stdout(&o)
    );
}

#[test]
fn control_a_pin_above_the_graph_is_never_lowered() {
    let d = scratch();
    let dir = d.path();
    regression_repo(dir, "FROM rust:1.100-bookworm AS build");
    let o = tool(dir, &["check"]);
    assert_eq!(o.status.code(), Some(0), "1.100 is above 1.94: {}", stdout(&o));
    assert!(stdout(&o).contains("target 1.100.0"), "{}", stdout(&o));
}

#[test]
fn control_a_digest_pinned_stale_image_keeps_check_red_and_is_not_rewritten() {
    let d = scratch();
    let dir = d.path();
    regression_repo(dir, "FROM rust:1.88-bookworm@sha256:deadbeef AS build");
    let o = tool(dir, &["check"]);
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    let a = tool(dir, &["apply"]);
    assert_eq!(
        a.status.code(),
        Some(1),
        "apply cannot fix it, so it fails loudly"
    );
    assert!(std::fs::read_to_string(dir.join("Dockerfile"))
        .unwrap()
        .contains("rust:1.88-bookworm@sha256:deadbeef"));
}

#[test]
fn vendored_sources_and_matrix_lists_are_not_scanned() {
    let d = scratch();
    let dir = d.path();
    write(dir, "Dockerfile", "FROM rust:1.94-bookworm\n");
    for vendored in ["vendor", "vendor-deps", "third_party"] {
        write(
            dir,
            &format!("{vendored}/dep/Cargo.toml"),
            "[package]\nname=\"dep\"\nrust-version = \"1.56\"\n",
        );
        write(
            dir,
            &format!("{vendored}/dep/.github/workflows/ci.yml"),
            "    toolchain: 1.31.0\n",
        );
    }
    write(
        dir,
        ".github/workflows/ci.yml",
        "        toolchain: [stable, beta]\n        toolchain: ${{ matrix.rust }}\n",
    );
    let sites = scan_tree(dir);
    assert_eq!(sites.len(), 1, "only the Dockerfile tag: {sites:#?}");
}
