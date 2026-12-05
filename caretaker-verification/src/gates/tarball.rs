//! `PublishTarball`: the pre-publish tarball/manifest gate.
//!
//! A publish uploads a tarball that nobody opens. This gate builds each publishable package's
//! `.crate` (`cargo package`), opens it WITHOUT etracting it, and refuses the publish when it does
//! not match what the manifest says. The manifest is `Cargo.toml` plus `cargo package --list` (the
//! file list cargo itself computed from `include`/`eclude`/`.gitignore`), and the checkout.
//!
//! It is the Rust port of the `check-release` + `verify-release` pair (member inspection, then
//! checksums) that `webfold-ai/webfold-saas-api` carries as `deploy/verify-bundle.{sh,py}`, lifted
//! from `Drums-Labs/drumsd` `install/check-release.py` and `install/verify-release.sh` @
//! `e7d5078e2409d91b9c6f6eebe97dc26efb1f4e6d` (Apache-2.0; see `NOTICE`). One home: this gate, run by
//! `caretakerctl verify --profile publish` and by the library-release profile.
//!
//! | Refused | Why |
//! |---|---|
//! | extra member | a file in the tarball that the manifest's file list does not name |
//! | missing member | a file the manifest's file list names that the tarball lacks |
//! | hash mismatch | a member whose SHA-256 differs from the checkout's file (the tarball was built from other bytes) |
//! | version mismatch | the top directory or the packaged `Cargo.toml` names another name or version than the manifest |
//! | missing licence file | the package declares a licence, and no `LICENSE*`/`COPYING*` (or its `license-file`) is in the tarball |
//! | unsafe member | absolute or `..` path, link, device, duplicate, `.env*`, key file, `.git/`, `target/`, private key block, GitHub token |
//!
//! Fail closed: a package whose tarball is missing, unreadable or unbuildable is a finding. The only
//! pass without a check is a workspace with no publishable package, which says `VACUOUS`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use regex::bytes::Regex as BytesRegex;
use semver::Version;
use sha2::{Digest, Sha256};

use caretaker_cargo::runner::CargoRunner;
use caretaker_domain::{
    evaluation::EvaluationSubject,
    evidence::{Evidence, EvidenceKind, EvidenceStatus},
};

use super::{failed, gate_evidence, run_captured};
use crate::{Driver, VerificationResult};

const CARGO_TIMEOUT: Duration = Duration::from_secs(900);
/// A member larger than this is refused rather than scanned for secrets.
const MAX_SCAN: u64 = 64 * 1024 * 1024;
/// Files cargo writes itself: present in the tarball, never a copy of a checkout file.
const GENERATED: &[&str] = &["Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"];
const FORBIDDEN_DIRS: &[&str] = &[".git", "target", "node_modules"];

/// What one package's tarball must contain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub name: String,
    pub version: Version,
    /// Every path the manifest's file list names (relative to the package root), with the SHA-256
    /// the tarball member must have. `None` for a file cargo generates (`Cargo.toml`, `Cargo.lock`,
    /// `.cargo_vcs_info.json`).
    pub files: BTreeMap<String, Option<String>>,
    /// The manifest declares a `license` or `license-file`: a licence file must ship.
    pub declares_license: bool,
    /// `license-file` when the manifest names one.
    pub license_file: Option<String>,
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn is_license_name(path: &str) -> bool {
    if path.contains('/') {
        return false;
    }
    let up = path.to_ascii_uppercase();
    up.starts_with("LICENSE") || up.starts_with("LICENCE") || up.starts_with("COPYING")
}

fn forbidden_name(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.starts_with(".env")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || ["id_rsa", "id_ed25519", "id_ecdsa"]
            .iter()
            .any(|k| base.starts_with(k))
}

fn secret_patterns() -> Vec<(&'static str, BytesRegex)> {
    let mut v = Vec::new();
    if let Ok(re) = BytesRegex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----") {
        v.push(("private key block", re));
    }
    if let Ok(re) =
        BytesRegex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}")
    {
        v.push(("GitHub token", re));
    }
    v
}

/// Open a `.crate` (gzip tar) without extracting it and return every reason it does not match
/// `expected`. Empty means the tarball matches its manifest.
#[must_use]
pub fn inspect_crate(tar_gz: &[u8], expected: &Expected) -> Vec<String> {
    let mut problems = Vec::new();
    let prefix = format!("{}-{}", expected.name, expected.version);
    let secrets = secret_patterns();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen = BTreeSet::new();

    let gz = flate2::read::GzDecoder::new(tar_gz);
    let mut archive = tar::Archive::new(gz);
    let entries = match archive.entries() {
        Ok(e) => e,
        Err(e) => return vec![format!("cannot read as a gzip tarball: {e}")],
    };
    for entry in entries {
        let mut entry = match entry {
            Ok(e) => e,
            Err(e) => {
                problems.push(format!("unreadable member: {e}"));
                break;
            }
        };
        let raw = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(e) => {
                problems.push(format!("member with an unreadable path: {e}"));
                continue;
            }
        };
        let parts: Vec<&str> = raw.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
        if raw.starts_with('/') || parts.contains(&"..") || raw.contains('\\') {
            problems.push(format!("{raw}: absolute, `..` or backslash path"));
            continue;
        }
        let norm = parts.join("/");
        if !seen.insert(norm.clone()) {
            problems.push(format!("{raw}: duplicate member"));
        }
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            problems.push(format!(
                "{raw}: not a regular file or directory (link, device or fifo)"
            ));
            continue;
        }
        let dir_parts = if kind.is_dir() {
            &parts[..]
        } else {
            &parts[..parts.len().saturating_sub(1)]
        };
        if dir_parts.iter().any(|p| FORBIDDEN_DIRS.contains(p)) {
            problems.push(format!(
                "{raw}: forbidden directory (.git/, target/ or node_modules/)"
            ));
        }
        if !kind.is_file() {
            continue;
        }
        if forbidden_name(&norm) {
            problems.push(format!("{raw}: forbidden file name"));
        }
        if entry.size() > MAX_SCAN {
            problems.push(format!("{raw}: larger than {MAX_SCAN} bytes, not scanned"));
            continue;
        }
        let mut data = Vec::new();
        if let Err(e) = entry.read_to_end(&mut data) {
            problems.push(format!("{raw}: cannot be read: {e}"));
            continue;
        }
        for (what, re) in &secrets {
            if re.is_match(&data) {
                problems.push(format!("{raw}: contains a {what}"));
            }
        }
        files.insert(norm, data);
    }

    // Version / name: every member lives under `<name>-<version>/`. A tarball with exactly one other
    // top directory is the wrong name or version: say so once, then compare its members anyway.
    let tops: BTreeSet<&str> = files.keys().filter_map(|p| p.split('/').next()).collect();
    let mut prefix = prefix;
    if tops.len() == 1 {
        if let Some(top) = tops.iter().next().filter(|t| **t != prefix) {
            problems.push(format!(
                "version mismatch: the tarball is `{top}`, the manifest says `{prefix}`"
            ));
            prefix = (*top).to_owned();
        }
    }
    let mut members: BTreeMap<String, &Vec<u8>> = BTreeMap::new();
    for (path, data) in &files {
        match path.strip_prefix(&format!("{prefix}/")) {
            Some(rel) => {
                members.insert(rel.to_owned(), data);
            }
            None => problems.push(format!(
                "{path}: not under `{prefix}/` (the manifest says {} {})",
                expected.name, expected.version
            )),
        }
    }

    for path in members.keys() {
        if !expected.files.contains_key(path) {
            problems.push(format!("{path}: extra member, not in the manifest's file list"));
        }
    }
    for (path, want) in &expected.files {
        match members.get(path) {
            None => problems.push(format!(
                "{path}: missing member, the manifest's file list names it"
            )),
            Some(data) => {
                if let Some(want) = want {
                    let have = sha256_hex(data);
                    if &have != want {
                        problems.push(format!("{path}: hash mismatch (tarball {have}, checkout {want})"));
                    }
                }
            }
        }
    }

    // The packaged manifest names the same package and version.
    match members.get("Cargo.toml") {
        None => problems.push("Cargo.toml: missing member, so the version cannot be checked".to_owned()),
        Some(data) => match toml::from_str::<toml::Value>(&String::from_utf8_lossy(data)) {
            Err(e) => problems.push(format!("Cargo.toml: not valid TOML: {e}")),
            Ok(doc) => {
                let pkg = doc.get("package");
                let name = pkg.and_then(|p| p.get("name")).and_then(toml::Value::as_str);
                let version = pkg.and_then(|p| p.get("version")).and_then(toml::Value::as_str);
                if name != Some(expected.name.as_str()) {
                    problems.push(format!(
                        "Cargo.toml: package name {name:?} is not {} (version mismatch)",
                        expected.name
                    ));
                }
                if version != Some(expected.version.to_string().as_str()) {
                    problems.push(format!(
                        "Cargo.toml: version {version:?} is not {} (version mismatch)",
                        expected.version
                    ));
                }
            }
        },
    }

    // Licence files.
    if expected.declares_license {
        let shipped = members
            .keys()
            .any(|p| is_license_name(p) || expected.license_file.as_deref() == Some(p.as_str()));
        if !shipped {
            problems.push("no licence file in the tarball (the manifest declares a licence)".to_owned());
        }
    }
    if let Some(lf) = &expected.license_file {
        if !members.contains_key(lf.trim_start_matches("./")) {
            problems.push(format!(
                "{lf}: the manifest's license-file is missing from the tarball"
            ));
        }
    }
    problems
}

/// One workspace package, from `cargo metadata`.
#[derive(Debug, Clone)]
struct Package {
    name: String,
    version: Version,
    manifest_path: std::path::PathBuf,
    declares_license: bool,
    license_file: Option<String>,
}

fn publishable_packages(meta: &serde_json::Value) -> Result<Vec<Package>, String> {
    let pkgs = meta
        .get("packages")
        .and_then(|p| p.as_array())
        .ok_or("`cargo metadata` has no packages array")?;
    let mut out = Vec::new();
    for p in pkgs {
        // `publish = false` is `[]`; null means any registry.
        if p.get("publish")
            .and_then(|v| v.as_array())
            .is_some_and(Vec::is_empty)
        {
            continue;
        }
        let s = |k: &str| p.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        let name = s("name").ok_or("a package without a name")?;
        let version = s("version")
            .and_then(|v| Version::parse(&v).ok())
            .ok_or_else(|| format!("{name}: no semver version"))?;
        out.push(Package {
            manifest_path: s("manifest_path")
                .ok_or_else(|| format!("{name}: no manifest_path"))?
                .into(),
            declares_license: s("license").is_some() || s("license_file").is_some(),
            license_file: s("license_file"),
            name,
            version,
        });
    }
    Ok(out)
}

fn expected_for(pkg: &Package, list: &str) -> Result<Expected, String> {
    let root = pkg
        .manifest_path
        .parent()
        .ok_or_else(|| format!("{}: manifest has no parent directory", pkg.name))?;
    let mut files = BTreeMap::new();
    for line in list.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let hash = if GENERATED.contains(&line) {
            None
        } else if line == "Cargo.toml.orig" {
            // The original manifest, byte for byte.
            Some(sha256_hex(&std::fs::read(&pkg.manifest_path).map_err(|e| {
                format!("{}: cannot read {}: {e}", pkg.name, pkg.manifest_path.display())
            })?))
        } else {
            let on_disk = root.join(line);
            // A file cargo pulls in from outside the package directory (a workspace-level LICENSE) has
            // no counterpart here: it is listed, and checked for presence only.
            std::fs::read(&on_disk).ok().map(|b| sha256_hex(&b))
        };
        files.insert(line.to_owned(), hash);
    }
    Ok(Expected {
        name: pkg.name.clone(),
        version: pkg.version.clone(),
        files,
        declares_license: pkg.declares_license,
        license_file: pkg.license_file.clone(),
    })
}

/// The `PublishTarball` gate.
#[derive(Debug, Default, Clone, Copy)]
pub struct PublishTarballDriver;

const PRODUCER: &str = "caretaker-publish-tarball";

async fn cargo(workdir: &Path, args: &[&str]) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let out = run_captured("cargo", &args, workdir, &[], CARGO_TIMEOUT).await?;
    if out.success() {
        Ok(out.stdout)
    } else {
        Err(format!("`cargo {}` failed: {}", args.join(" "), out.message()))
    }
}

#[async_trait]
impl Driver for PublishTarballDriver {
    fn kind(&self) -> EvidenceKind {
        EvidenceKind::PublishTarball
    }

    async fn execute(
        &self,
        subject: &EvaluationSubject,
        _runner: &CargoRunner,
        workdir: &Path,
    ) -> VerificationResult<Evidence> {
        let started = Utc::now();
        let fail = |why: String| failed(subject, EvidenceKind::PublishTarball, PRODUCER, why, started);
        let meta = match cargo(
            workdir,
            &["metadata", "--no-deps", "--format-version", "1", "--locked"],
        )
        .await
        {
            Ok(m) => m,
            Err(e) => return Ok(fail(format!("publish tarball could not be checked: {e}"))),
        };
        let meta: serde_json::Value = match serde_json::from_str(&meta) {
            Ok(m) => m,
            Err(e) => {
                return Ok(fail(format!(
                    "publish tarball could not be checked: cargo metadata is not JSON: {e}"
                )))
            }
        };
        let packages = match publishable_packages(&meta) {
            Ok(p) => p,
            Err(e) => return Ok(fail(format!("publish tarball could not be checked: {e}"))),
        };
        if packages.is_empty() {
            return Ok(gate_evidence(
                subject,
                EvidenceKind::PublishTarball,
                PRODUCER,
                EvidenceStatus::Passed,
                "VACUOUS: no publishable package (every workspace member is `publish = false`)".to_owned(),
                started,
            ));
        }
        let Some(target) = meta.get("target_directory").and_then(|t| t.as_str()) else {
            return Ok(fail(
                "publish tarball could not be checked: cargo metadata has no target_directory".to_owned(),
            ));
        };
        let mut findings = Vec::new();
        for pkg in &packages {
            let base = [
                "package",
                "-p",
                pkg.name.as_str(),
                "--no-verify",
                "--allow-dirty",
                "--locked",
            ];
            if let Err(e) = cargo(workdir, &base).await {
                findings.push(format!("{}: tarball not built: {e}", pkg.name));
                continue;
            }
            let mut list_args = base.to_vec();
            list_args.push("--list");
            let list = match cargo(workdir, &list_args).await {
                Ok(l) => l,
                Err(e) => {
                    findings.push(format!("{}: manifest file list unavailable: {e}", pkg.name));
                    continue;
                }
            };
            let expected = match expected_for(pkg, &list) {
                Ok(x) => x,
                Err(e) => {
                    findings.push(e);
                    continue;
                }
            };
            let crate_path = Path::new(target)
                .join("package")
                .join(format!("{}-{}.crate", pkg.name, pkg.version));
            let bytes = match std::fs::read(&crate_path) {
                Ok(b) => b,
                Err(e) => {
                    findings.push(format!(
                        "{}: tarball {} missing: {e}",
                        pkg.name,
                        crate_path.display()
                    ));
                    continue;
                }
            };
            for p in inspect_crate(&bytes, &expected) {
                findings.push(format!("{} {}: {p}", pkg.name, pkg.version));
            }
        }
        if findings.is_empty() {
            Ok(gate_evidence(
                subject,
                EvidenceKind::PublishTarball,
                PRODUCER,
                EvidenceStatus::Passed,
                format!(
                    "{} tarball(s) match their manifests: {}",
                    packages.len(),
                    packages
                        .iter()
                        .map(|p| format!("{} {}", p.name, p.version))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                started,
            ))
        } else {
            Ok(fail(format!("publish refused: {}", findings.join("; "))))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const LIC: &str = "Apache License text\n";
    const LIB: &str = "pub fn x() {}\n";

    fn manifest(version: &str) -> String {
        format!("[package]\nname = \"widget\"\nversion = \"{version}\"\nlicense = \"Apache-2.0\"\n")
    }

    /// A `.crate` with the given `(path, bytes)` members under `widget-<dir_version>/`.
    fn crate_bytes(dir_version: &str, members: &[(&str, &[u8])]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, data) in members {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, format!("widget-{dir_version}/{path}"), *data)
                .unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    fn expected() -> Expected {
        let mut files = BTreeMap::new();
        files.insert("Cargo.toml".to_owned(), None);
        files.insert("src/lib.rs".to_owned(), Some(sha256_hex(LIB.as_bytes())));
        files.insert("LICENSE".to_owned(), Some(sha256_hex(LIC.as_bytes())));
        Expected {
            name: "widget".to_owned(),
            version: Version::new(0, 2, 0),
            files,
            declares_license: true,
            license_file: None,
        }
    }

    fn good() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("Cargo.toml", manifest("0.2.0").into_bytes()),
            ("src/lib.rs", LIB.as_bytes().to_vec()),
            ("LICENSE", LIC.as_bytes().to_vec()),
        ]
    }

    fn build(dir_version: &str, members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let m: Vec<(&str, &[u8])> = members.iter().map(|(p, d)| (*p, d.as_slice())).collect();
        crate_bytes(dir_version, &m)
    }

    #[test]
    fn a_matching_tarball_passes() {
        let p = inspect_crate(&build("0.2.0", &good()), &expected());
        assert!(p.is_empty(), "{p:?}");
    }

    #[test]
    fn control_an_extra_member_is_refused() {
        let mut m = good();
        m.push(("src/extra.rs", b"fn x(){}".to_vec()));
        let p = inspect_crate(&build("0.2.0", &m), &expected());
        assert!(
            p.iter()
                .any(|x| x.contains("src/extra.rs") && x.contains("extra member")),
            "{p:?}"
        );
    }

    #[test]
    fn control_a_missing_member_is_refused() {
        let m: Vec<_> = good().into_iter().filter(|(p, _)| *p != "src/lib.rs").collect();
        let p = inspect_crate(&build("0.2.0", &m), &expected());
        assert!(
            p.iter()
                .any(|x| x.contains("src/lib.rs") && x.contains("missing member")),
            "{p:?}"
        );
    }

    #[test]
    fn control_a_hash_mismatch_is_refused() {
        let mut m = good();
        m[1].1 = b"pub fn x() { evil() }\n".to_vec();
        let p = inspect_crate(&build("0.2.0", &m), &expected());
        assert!(
            p.iter()
                .any(|x| x.contains("src/lib.rs") && x.contains("hash mismatch")),
            "{p:?}"
        );
    }

    #[test]
    fn control_a_version_mismatch_is_refused() {
        // Packaged Cargo.toml says 0.1.9 and the directory says 0.1.9; the manifest says 0.2.0.
        let mut m = good();
        m[0].1 = manifest("0.1.9").into_bytes();
        let p = inspect_crate(&build("0.1.9", &m), &expected());
        assert!(p.iter().any(|x| x.contains("version mismatch")), "{p:?}");
        assert!(
            p.iter().any(|x| x.contains("the tarball is `widget-0.1.9`")),
            "{p:?}"
        );
    }

    #[test]
    fn control_a_packaged_manifest_with_another_version_is_refused() {
        let mut m = good();
        m[0].1 = manifest("0.1.9").into_bytes();
        let p = inspect_crate(&build("0.2.0", &m), &expected());
        assert!(
            p.iter().any(|x| x.contains("version") && x.contains("0.1.9")),
            "{p:?}"
        );
    }

    #[test]
    fn control_a_missing_licence_file_is_refused() {
        let m: Vec<_> = good().into_iter().filter(|(p, _)| *p != "LICENSE").collect();
        let mut e = expected();
        e.files.remove("LICENSE");
        let p = inspect_crate(&build("0.2.0", &m), &e);
        assert!(p.iter().any(|x| x.contains("no licence file")), "{p:?}");
    }

    #[test]
    fn control_a_secret_and_an_env_file_are_refused() {
        let mut m = good();
        m.push((".env", b"X=1".to_vec()));
        m.push(("key.txt", b"-----BEGIN RSA PRIVATE KEY-----\n".to_vec()));
        let mut e = expected();
        e.files.insert(".env".to_owned(), None);
        e.files.insert("key.txt".to_owned(), None);
        let p = inspect_crate(&build("0.2.0", &m), &e);
        assert!(
            p.iter()
                .any(|x| x.contains(".env") && x.contains("forbidden file name")),
            "{p:?}"
        );
        assert!(p.iter().any(|x| x.contains("private key block")), "{p:?}");
    }

    #[test]
    fn control_garbage_is_refused() {
        let p = inspect_crate(b"not a tarball", &expected());
        assert!(!p.is_empty());
    }

    // ---- the driver, end to end on a real fixture crate (needs cargo; runs on the build box) ----

    use crate::gates::testkit::{git as tgit, scratch, write};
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

    fn fixture(license_file: bool, publish: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let s = scratch();
        let w = s.path().join("widget");
        std::fs::create_dir_all(&w).unwrap();
        tgit(&w, &["init", "-q"]);
        write(
            &w,
            "Cargo.toml",
            &format!(
                "[package]\nname = \"widget\"\nversion = \"0.2.0\"\nedition = \"2021\"\nlicense = \"Apache-2.0\"\ndescription = \"w\"\n{publish}\n[workspace]\n"
            ),
        );
        write(
            &w,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"widget\"\nversion = \"0.2.0\"\n",
        );
        write(&w, "src/lib.rs", LIB);
        if license_file {
            write(&w, "LICENSE", LIC);
        }
        tgit(&w, &["add", "-A"]);
        tgit(&w, &["commit", "-q", "-m", "fixture"]);
        (s, w)
    }

    async fn run(w: &std::path::Path) -> (EvidenceStatus, String) {
        let ev = PublishTarballDriver
            .execute(&subject(), &CargoRunner::default(), w)
            .await
            .unwrap();
        (ev.status, ev.summary)
    }

    #[tokio::test]
    async fn driver_passes_a_real_package_and_fails_one_without_a_licence_file() {
        let (_s, ok) = fixture(true, "");
        let (st, msg) = run(&ok).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        let (_s2, bad) = fixture(false, "");
        let (st, msg) = run(&bad).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
        assert!(msg.contains("no licence file"), "{msg}");
    }

    #[tokio::test]
    async fn driver_is_vacuous_when_nothing_is_publishable() {
        let (_s, w) = fixture(true, "publish = false");
        let (st, msg) = run(&w).await;
        assert_eq!(st, EvidenceStatus::Passed, "{msg}");
        assert!(msg.contains("VACUOUS"), "{msg}");
    }

    #[tokio::test]
    async fn driver_fails_closed_without_a_manifest() {
        let s = scratch();
        write(s.path(), "Cargo.toml", "this is not a manifest\n");
        let (st, msg) = run(s.path()).await;
        assert_eq!(st, EvidenceStatus::Failed, "{msg}");
    }

    // ---- one test per refusal, each killed by switching that refusal off (see the PR body) ------

    use tar::EntryType;

    /// `(full path, type, link name, bytes)`.
    type Raw<'a> = (&'a str, EntryType, &'a str, &'a [u8]);

    /// A `.crate` whose header name bytes are written directly: `Header::set_path` refuses `..` and
    /// absolute paths, and a hostile tarball does not use it.
    fn raw_crate(entries: &[Raw<'_>]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (name, ty, link, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*ty);
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            if !link.is_empty() {
                h.set_link_name(link).unwrap();
            }
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    /// The good members plus `extra`, as problems.
    fn problems_with(extra: &[Raw<'_>]) -> Vec<String> {
        let good = good();
        let names: Vec<String> = good.iter().map(|(p, _)| format!("widget-0.2.0/{p}")).collect();
        let mut raw: Vec<Raw<'_>> = Vec::new();
        for (i, (_, d)) in good.iter().enumerate() {
            raw.push((names[i].as_str(), EntryType::Regular, "", d.as_slice()));
        }
        raw.extend_from_slice(extra);
        inspect_crate(&raw_crate(&raw), &expected())
    }

    fn has(p: &[String], what: &str) -> bool {
        p.iter().any(|x| x.contains(what))
    }

    #[test]
    fn refusal_1_absolute_dotdot_and_backslash_paths() {
        for name in [
            "widget-0.2.0/../evil.rs",
            "/etc/cron.d/evil",
            "widget-0.2.0\\evil.rs",
        ] {
            let p = problems_with(&[(name, EntryType::Regular, "", b"x")]);
            assert!(has(&p, "absolute, `..` or backslash path"), "{name}: {p:?}");
        }
    }

    #[test]
    fn refusal_2_duplicate_members() {
        let p = problems_with(&[("widget-0.2.0/src/lib.rs", EntryType::Regular, "", b"second")]);
        assert!(has(&p, "duplicate member"), "{p:?}");
    }

    #[test]
    fn refusal_3_links_devices_and_fifos() {
        for (ty, link) in [
            (EntryType::Symlink, "/etc/passwd"),
            (EntryType::Link, "src/lib.rs"),
            (EntryType::Char, ""),
            (EntryType::Block, ""),
            (EntryType::Fifo, ""),
        ] {
            let p = problems_with(&[("widget-0.2.0/src/odd", ty, link, b"")]);
            assert!(has(&p, "not a regular file or directory"), "{ty:?}: {p:?}");
        }
    }

    #[test]
    fn refusal_4_forbidden_directories() {
        for name in [
            "widget-0.2.0/.git/config",
            "widget-0.2.0/target/debug/x",
            "widget-0.2.0/node_modules/x/index.js",
        ] {
            let p = problems_with(&[(name, EntryType::Regular, "", b"x")]);
            assert!(has(&p, "forbidden directory"), "{name}: {p:?}");
        }
        // The directory entry itself, not only a file below it.
        let p = problems_with(&[("widget-0.2.0/.git/", EntryType::Directory, "", b"")]);
        assert!(has(&p, "forbidden directory"), "{p:?}");
    }

    #[test]
    fn refusal_5_packaged_manifest_names_another_package() {
        let mut m = good();
        m[0].1 = manifest("0.2.0").replace("widget", "gadget").into_bytes();
        let p = inspect_crate(&build("0.2.0", &m), &expected());
        assert!(has(&p, "package name Some(\"gadget\")"), "{p:?}");
    }

    #[test]
    fn refusal_5b_the_tarball_directory_names_another_package() {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, data) in good() {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, format!("gadget-0.2.0/{path}"), data.as_slice())
                .unwrap();
        }
        let bytes = b.into_inner().unwrap().finish().unwrap();
        let p = inspect_crate(&bytes, &expected());
        assert!(has(&p, "the tarball is `gadget-0.2.0`"), "{p:?}");
    }

    #[test]
    fn refusal_6_key_and_secret_file_names() {
        for name in [
            "server.pem",
            "tls.key",
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_rsa.pub.bak",
            ".env.production",
            "deep/dir/id_ed25519",
        ] {
            let full = format!("widget-0.2.0/{name}");
            let p = problems_with(&[(full.as_str(), EntryType::Regular, "", b"x")]);
            assert!(has(&p, "forbidden file name"), "{name}: {p:?}");
        }
        // Control: a look-alike is fine.
        let p = problems_with(&[("widget-0.2.0/keyboard.rs", EntryType::Regular, "", b"x")]);
        assert!(!has(&p, "forbidden file name"), "{p:?}");
    }

    #[test]
    fn refusal_7_github_tokens() {
        // Every classic prefix, one at a time: dropping any one from the pattern must fail here.
        let mut cases: Vec<(String, String)> = ["ghp", "gho", "ghu", "ghs", "ghr"]
            .iter()
            .map(|p| (format!("{p}.txt"), format!("t = \"{p}_{}\"\n", "A".repeat(36))))
            .collect();
        cases.push((
            "pat.txt".to_owned(),
            format!("t = \"github_pat_{}\"\n", "B".repeat(45)),
        ));
        for (n, body) in cases {
            let full = format!("widget-0.2.0/{n}");
            let p = problems_with(&[(full.as_str(), EntryType::Regular, "", body.as_bytes())]);
            assert!(has(&p, "GitHub token"), "{n}: {p:?}");
        }
        // Control: a short look-alike is not a token.
        let p = problems_with(&[("widget-0.2.0/c.txt", EntryType::Regular, "", b"ghs_short")]);
        assert!(!has(&p, "GitHub token"), "{p:?}");
        // Anchors, by design: the pattern is `\b<prefix>_` + exactly 36 alphanumerics + `\b`.
        // A longer run (40) has no word boundary after 36, and a leading letter has none before.
        let longer = format!("t = \"ghp_{}\"\n", "A".repeat(40));
        let p = problems_with(&[("widget-0.2.0/e.txt", EntryType::Regular, "", longer.as_bytes())]);
        assert!(!has(&p, "GitHub token"), "ghp_ + 40 must not match: {p:?}");
        let led = format!("t = \"xghp_{}\"\n", "A".repeat(36));
        let p = problems_with(&[("widget-0.2.0/f.txt", EntryType::Regular, "", led.as_bytes())]);
        assert!(!has(&p, "GitHub token"), "a leading x must not match: {p:?}");
        // Control: right length but an unknown prefix is not a token either.
        let other = format!("t = \"ghx_{}\"\n", "A".repeat(36));
        let p = problems_with(&[("widget-0.2.0/d.txt", EntryType::Regular, "", other.as_bytes())]);
        assert!(!has(&p, "GitHub token"), "{p:?}");
    }

    #[test]
    fn packages_with_publish_false_are_skipped_and_registry_lists_are_kept() {
        let meta = serde_json::json!({"packages": [
            {"name": "a", "version": "1.0.0", "manifest_path": "/w/a/Cargo.toml", "publish": []},
            {"name": "b", "version": "1.0.0", "manifest_path": "/w/b/Cargo.toml", "publish": null, "license": "MIT"},
            {"name": "c", "version": "2.0.0", "manifest_path": "/w/c/Cargo.toml", "publish": ["crates-io"]}
        ]});
        let p = publishable_packages(&meta).unwrap();
        assert_eq!(p.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["b", "c"]);
        assert!(p[0].declares_license && !p[1].declares_license);
    }
}
