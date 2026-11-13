//! Keep every Rust toolchain pin in a repository saying the same thing, and never lower than
//! what its own dependency graph needs.
//!
//! A repository states its compiler in several places that drift apart: `rust-toolchain.toml`,
//! `rust-version` (MSRV) in `Cargo.toml`, `ARG RUST_VERSION` in a `Dockerfile`, `rustChannel` in
//! `flake.nix`, `toolchain:` in a workflow. A dependency update raises what the graph needs
//! (`rust-version` of the locked crates), and one forgotten place becomes a build that fails only
//! in CI, only in the image, or only under Nix. This module scans those places, decides one
//! target, and rewrites the ones that disagree.
//!
//! The rules ([`decide`], pure):
//! * `needed` = the highest `rust-version` over every package in the locked graph.
//! * target = the highest of: the policy (an explicit channel, or the newest pin found), every
//!   exact pin already present, and `needed`. A pin is never lowered, so this converges and never
//!   downgrades a repository someone raised on purpose.
//! * every *exact-version* pin site (toolchain file, Docker ARG, flake, workflow) becomes the
//!   target; floating channels (`stable`, `nightly-…`) are reported, never rewritten;
//! * an MSRV (`rust-version`) is a promise about the minimum, so it is only ever raised, and only
//!   to `needed` when below it. It is never set to the toolchain.

use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};

/// `major.minor.patch`; a missing patch is 0. Prerelease or channel names are not versions here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rustc(pub u32, pub u32, pub u32);

impl Rustc {
    /// Parse `1.97`, `1.97.0`. Anything else (`stable`, `nightly-2026-01-01`, `1.97.0-beta`) is `None`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.trim().split('.');
        let a = it.next()?.parse().ok()?;
        let b = it.next()?.parse().ok()?;
        let c = match it.next() {
            Some(p) => p.parse().ok()?,
            None => 0,
        };
        if it.next().is_some() {
            return None;
        }
        Some(Rustc(a, b, c))
    }
    /// `1.97` form, as Cargo writes `rust-version`.
    #[must_use]
    pub fn minor(self) -> String {
        format!("{}.{}", self.0, self.1)
    }
}

impl fmt::Display for Rustc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiteKind {
    /// `rust-toolchain.toml` `channel` — an exact pin.
    ToolchainFile,
    /// `Dockerfile` `ARG RUST_VERSION=…`.
    DockerArg,
    /// `flake.nix` `rustChannel = "…"`.
    FlakeChannel,
    /// A workflow's `toolchain: …`.
    Workflow,
    /// `rust-version` in a `Cargo.toml` — the MSRV promise.
    Msrv,
}

/// One place that names a compiler: where the version text sits, and what it says.
#[derive(Clone, Debug)]
pub struct Site {
    pub file: PathBuf,
    pub kind: SiteKind,
    /// Byte range of the version text in the file.
    pub range: (usize, usize),
    pub text: String,
}

impl Site {
    /// `Some` for an exact version; `None` for a floating channel.
    #[must_use]
    pub fn version(&self) -> Option<Rustc> {
        Rustc::parse(&self.text)
    }
}

/// Find the version token on lines for which `pick` returns the text after the key.
fn scan_lines(file: &Path, src: &str, kind: SiteKind, key: &str, sep: char, out: &mut Vec<Site>) {
    let mut offset = 0;
    for line in src.split_inclusive('\n') {
        let t = line.trim_start();
        if !t.starts_with('#') && !t.starts_with("//") {
            if let Some(kpos) = line.find(key) {
                // The key must start a token: `foo_rust-version` is another key.
                let boundary = line[..kpos]
                    .chars()
                    .last()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-'));
                let rest = &line[kpos + key.len()..];
                let after = rest.trim_start();
                if boundary && after.starts_with(sep) {
                    let val = after[sep.len_utf8()..].trim_start();
                    let (quote, body) = match val.chars().next() {
                        Some(q @ ('"' | '\'')) => (Some(q), &val[1..]),
                        _ => (None, val),
                    };
                    let end = match quote {
                        Some(q) => body.find(q),
                        None => body.find(|c: char| c.is_whitespace() || c == ';' || c == ','),
                    }
                    .unwrap_or(body.trim_end().len());
                    let text = &body[..end];
                    if !text.is_empty() {
                        let base = offset + (line.len() - val.len()) + usize::from(quote.is_some());
                        out.push(Site {
                            file: file.to_path_buf(),
                            kind,
                            range: (base, base + end),
                            text: text.to_owned(),
                        });
                    }
                }
            }
        }
        offset += line.len();
    }
}

/// Every compiler-naming site in one file, by its name.
#[must_use]
pub fn scan_file(path: &Path, src: &str) -> Vec<Site> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let mut out = Vec::new();
    let in_workflows = path.components().any(|c| c.as_os_str() == ".github")
        && path.extension().is_some_and(|e| e == "yml" || e == "yaml");
    match name {
        "rust-toolchain.toml" | "rust-toolchain" => {
            scan_lines(path, src, SiteKind::ToolchainFile, "channel", '=', &mut out);
        }
        "Cargo.toml" => scan_lines(path, src, SiteKind::Msrv, "rust-version", '=', &mut out),
        "flake.nix" => scan_lines(path, src, SiteKind::FlakeChannel, "rustChannel", '=', &mut out),
        n if n == "Dockerfile" || n.starts_with("Dockerfile.") || n.ends_with(".Dockerfile") => {
            scan_lines(path, src, SiteKind::DockerArg, "ARG RUST_VERSION", '=', &mut out);
        }
        _ if in_workflows => scan_lines(path, src, SiteKind::Workflow, "toolchain", ':', &mut out),
        _ => {}
    }
    out
}

/// Walk `root` for the files above, skipping build output, VCS data and vendored code.
#[must_use]
pub fn scan_tree(root: &Path) -> Vec<Site> {
    fn walk(dir: &Path, out: &mut Vec<Site>, depth: usize) {
        if depth > 8 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let p = e.path();
            let name = e.file_name();
            let name = name.to_string_lossy();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if matches!(
                    name.as_ref(),
                    "target" | ".git" | "node_modules" | "vendor" | "result"
                ) {
                    continue;
                }
                walk(&p, out, depth + 1);
            } else if ft.is_file() {
                if let Ok(src) = std::fs::read_to_string(&p) {
                    out.extend(scan_file(&p, &src));
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out, 0);
    out
}

/// What to do about one site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Current,
    /// Rewrite the version text to this.
    Set(String),
    /// A floating channel: reported, not rewritten.
    Floating,
}

#[derive(Clone, Debug)]
pub struct Plan {
    /// The compiler every exact pin should name.
    pub target: Rustc,
    /// The highest `rust-version` the locked graph needs, when known.
    pub needed: Option<Rustc>,
    pub actions: Vec<(Site, Action)>,
}

impl Plan {
    #[must_use]
    pub fn changes(&self) -> usize {
        self.actions
            .iter()
            .filter(|(_, a)| matches!(a, Action::Set(_)))
            .count()
    }
}

/// Decide the target and the action for every site. Pure.
///
/// `policy` is a compiler to be at least (the fleet's newest, or an explicit channel). Returns
/// `None` when the repository names no exact compiler anywhere and no policy was given: there is
/// nothing to keep consistent.
#[must_use]
pub fn decide(sites: &[Site], needed: Option<Rustc>, policy: Option<Rustc>) -> Option<Plan> {
    let pins = || {
        sites
            .iter()
            .filter(|s| s.kind != SiteKind::Msrv)
            .filter_map(Site::version)
    };
    let target = [policy, needed, pins().max()].into_iter().flatten().max()?;
    let actions = sites
        .iter()
        .map(|s| {
            let a = if s.kind == SiteKind::Msrv {
                match (s.version(), needed) {
                    // A promise about the minimum is raised only when the graph demands more.
                    (Some(v), Some(n)) if v < n => Action::Set(n.minor()),
                    _ => Action::Current,
                }
            } else {
                match s.version() {
                    None => Action::Floating,
                    Some(v) => match v.cmp(&target) {
                        Ordering::Equal => Action::Current,
                        _ => Action::Set(target.to_string()),
                    },
                }
            };
            (s.clone(), a)
        })
        .collect();
    Some(Plan {
        target,
        needed,
        actions,
    })
}

/// Rewrite the files a plan changes. Returns the files written. Edits within a file are applied
/// back to front so earlier offsets stay valid.
///
/// # Errors
/// If a file cannot be read or written, or changed since it was scanned.
pub fn apply(plan: &Plan) -> Result<Vec<PathBuf>, String> {
    use std::collections::BTreeMap;
    let mut per_file: BTreeMap<&Path, Vec<(&Site, &str)>> = BTreeMap::new();
    for (s, a) in &plan.actions {
        if let Action::Set(v) = a {
            per_file.entry(&s.file).or_default().push((s, v));
        }
    }
    let mut written = Vec::new();
    for (file, mut edits) in per_file {
        let mut src = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        edits.sort_by_key(|(s, _)| std::cmp::Reverse(s.range.0));
        for (s, v) in edits {
            if src.get(s.range.0..s.range.1) != Some(s.text.as_str()) {
                return Err(format!(
                    "{} changed since it was scanned; nothing written for it",
                    file.display()
                ));
            }
            src.replace_range(s.range.0..s.range.1, v);
        }
        std::fs::write(file, src).map_err(|e| format!("{}: {e}", file.display()))?;
        written.push(file.to_path_buf());
    }
    Ok(written)
}

/// The highest `rust-version` over the packages in `cargo metadata --format-version 1` output.
#[must_use]
pub fn needed_from_metadata(json: &str) -> Option<Rustc> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.get("packages")?
        .as_array()?
        .iter()
        .filter_map(|p| p.get("rust_version")?.as_str().and_then(Rustc::parse))
        .max()
}

/// The newest stable compiler named by `channel-rust-stable.toml` text.
#[must_use]
pub fn latest_from_channel_manifest(toml: &str) -> Option<Rustc> {
    // `[pkg.rust]` has `version = "1.97.0 (abcdef 2026-01-01)"`.
    let mut in_rust = false;
    for line in toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_rust = t == "[pkg.rust]";
        } else if in_rust && t.starts_with("version") {
            let v = t.split('"').nth(1)?;
            return Rustc::parse(v.split_whitespace().next()?);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(kind: SiteKind, text: &str) -> Site {
        Site {
            file: PathBuf::from("f"),
            kind,
            range: (0, text.len()),
            text: text.into(),
        }
    }
    fn v(s: &str) -> Rustc {
        Rustc::parse(s).unwrap()
    }

    #[test]
    fn versions_parse_and_floating_channels_do_not() {
        assert_eq!(v("1.97"), Rustc(1, 97, 0));
        assert!(v("1.9.0") < v("1.10.0"), "numeric, not lexical");
        for bad in ["stable", "nightly-2026-01-01", "1.97.0-beta", "1", "1.2.3.4"] {
            assert!(Rustc::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn disagreeing_pins_converge_on_the_highest_and_the_graphs_need() {
        let sites = [
            site(SiteKind::ToolchainFile, "1.88.0"),
            site(SiteKind::DockerArg, "1.85.0"),
            site(SiteKind::FlakeChannel, "1.97.0"),
            site(SiteKind::Workflow, "stable"),
            site(SiteKind::Msrv, "1.70"),
        ];
        let p = decide(&sites, Some(v("1.99")), None).unwrap();
        assert_eq!(p.target, v("1.99.0"), "the graph needs more than any pin");
        let acts: Vec<_> = p.actions.iter().map(|(_, a)| a.clone()).collect();
        assert_eq!(acts[0], Action::Set("1.99.0".into()));
        assert_eq!(acts[1], Action::Set("1.99.0".into()));
        assert_eq!(acts[2], Action::Set("1.99.0".into()));
        assert_eq!(
            acts[3],
            Action::Floating,
            "a floating channel is reported, not rewritten"
        );
        assert_eq!(
            acts[4],
            Action::Set("1.99".into()),
            "an MSRV below what the graph needs is raised"
        );
    }

    #[test]
    fn a_pin_is_never_lowered_and_the_msrv_is_never_set_to_the_toolchain() {
        let sites = [
            site(SiteKind::ToolchainFile, "1.97.0"),
            site(SiteKind::DockerArg, "1.97.0"),
            site(SiteKind::Msrv, "1.80"),
        ];
        let p = decide(&sites, Some(v("1.75")), Some(v("1.90"))).unwrap();
        assert_eq!(p.target, v("1.97.0"));
        assert_eq!(
            p.changes(),
            0,
            "already consistent and above the need: nothing to do"
        );
    }

    #[test]
    fn a_policy_raises_everything_to_the_fleets_newest() {
        let sites = [site(SiteKind::ToolchainFile, "1.88.0")];
        let p = decide(&sites, None, Some(v("1.97.0"))).unwrap();
        assert_eq!(p.actions[0].1, Action::Set("1.97.0".into()));
    }

    #[test]
    fn nothing_to_keep_consistent_is_none() {
        assert!(decide(&[site(SiteKind::Workflow, "stable")], None, None).is_none());
    }

    #[test]
    fn scans_every_kind_of_site_and_rewrites_only_the_version_text() {
        let dir = std::env::temp_dir().join(format!("tc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        std::fs::write(
            dir.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.88.0\"\ncomponents = [\"clippy\"]\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname=\"x\"\nrust-version = \"1.70\"\n# rust-version = \"9.9\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("Dockerfile"),
            "ARG RUST_VERSION=1.85.0\nFROM rust:${RUST_VERSION}\n",
        )
        .unwrap();
        std::fs::write(dir.join("flake.nix"), "  rustChannel = \"1.88.0\";\n").unwrap();
        std::fs::write(
            dir.join(".github/workflows/ci.yml"),
            "      - uses: dtolnay/rust-toolchain@stable\n        with:\n          toolchain: 1.88.0\n",
        )
        .unwrap();
        let sites = scan_tree(&dir);
        assert_eq!(sites.len(), 5, "{sites:#?}");
        let p = decide(&sites, Some(v("1.90")), None).unwrap();
        assert_eq!(p.target, v("1.90.0"));
        let written = apply(&p).unwrap();
        assert_eq!(written.len(), 5);
        assert_eq!(
            std::fs::read_to_string(dir.join("rust-toolchain.toml")).unwrap(),
            "[toolchain]\nchannel = \"1.90.0\"\ncomponents = [\"clippy\"]\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("Cargo.toml")).unwrap(),
            "[package]\nname=\"x\"\nrust-version = \"1.90\"\n# rust-version = \"9.9\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("Dockerfile")).unwrap(),
            "ARG RUST_VERSION=1.90.0\nFROM rust:${RUST_VERSION}\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("flake.nix")).unwrap(),
            "  rustChannel = \"1.90.0\";\n"
        );
        assert!(std::fs::read_to_string(dir.join(".github/workflows/ci.yml"))
            .unwrap()
            .contains("toolchain: 1.90.0\n"));
        // And it is idempotent.
        assert_eq!(
            decide(&scan_tree(&dir), Some(v("1.90")), None).unwrap().changes(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_the_graphs_need_and_the_newest_stable() {
        let md = r#"{"packages":[{"rust_version":"1.70"},{"rust_version":null},{"rust_version":"1.85.1"}]}"#;
        assert_eq!(needed_from_metadata(md), Some(v("1.85.1")));
        let m = "[pkg.cargo]\nversion = \"0.9.0 (x)\"\n[pkg.rust]\nversion = \"1.97.2 (abc 2026-01-01)\"\n";
        assert_eq!(latest_from_channel_manifest(m), Some(v("1.97.2")));
    }
}
