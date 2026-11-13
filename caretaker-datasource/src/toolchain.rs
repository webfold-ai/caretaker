//! Keep every Rust toolchain pin in a repository saying the same thing, and never lower than
//! what its own dependency graph needs.
//!
//! A repository states its compiler in several places that drift apart: `rust-toolchain.toml`,
//! `rust-version` (MSRV) in `Cargo.toml`, `ARG RUST_VERSION` / `rust:X.Y-bookworm` image tags in a
//! `Dockerfile` or compose/k8s file, `rustChannel` in `flake.nix`, `toolchain:` or
//! `dtolnay/rust-toolchain@X.Y` in a workflow. A dependency update raises what the graph needs
//! (`rust-version` of the locked crates), and one forgotten place becomes a build that fails only
//! in CI, only in the image, or only under Nix. This module scans those places, decides one
//! target, and rewrites the ones that disagree.
//!
//! The rules ([`decide`], pure):
//! * versions compare numerically component by component ([`Rustc`]): 1.100 > 1.94.1 > 1.88 > 1.85;
//! * `needed` = the highest `rust-version` over every package in the locked graph.
//! * target = the highest of: the policy (an explicit channel, or the newest pin found), every
//!   exact pin already present, and `needed`. A pin is never lowered, so this converges and never
//!   downgrades a repository someone raised on purpose.
//! * every *exact-version* pin site (toolchain file, Docker ARG, Docker image tag, flake,
//!   workflow) becomes the target, keeping its shape (`1.88` stays short, a `-bookworm` tag suffix
//!   and comments stay); floating channels and tags (`stable`, `rust:latest`, `rust:bookworm`)
//!   are reported, never rewritten;
//! * an image pinned by digest cannot be retagged without its digest going stale, so a digest-pinned
//!   tag below the target is reported as unresolved (it keeps `check` red) and left alone;
//! * an MSRV (`rust-version`) is a promise about the minimum, so it is only ever raised, and only
//!   to `needed` when below it. It is never set to the toolchain.

use std::cmp::Ordering;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `major.minor.patch`; a missing patch is 0. Prerelease or channel names are not versions here.
///
/// The derived ordering is numeric and component-wise (the fields are integers, never text), so
/// `1.100.0 > 1.94.1 > 1.88.0 > 1.85.0` and `1.88 == 1.88.0`.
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
    /// `RUST_VERSION` as a Docker `ARG` default or a compose/CI `build.args` / `env` entry.
    DockerArg,
    /// The tag of a `rust:` image reference (`FROM rust:1.88-bookworm`, `image: rust:1.88`,
    /// `ARG RUST_IMAGE=rust:1.88-bookworm`). Only the version part of the tag is the site.
    DockerImage,
    /// `flake.nix` `rustChannel = "…"`.
    FlakeChannel,
    /// A workflow's `toolchain: …`, `dtolnay/rust-toolchain@X.Y` or `rustup toolchain install X.Y.Z`.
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
    /// 1-based line of the version text.
    pub line: usize,
    /// The image reference is pinned by digest (`@sha256:…`): retagging would stale the digest.
    pub digest_pinned: bool,
}

impl Site {
    /// `Some` for an exact version; `None` for a floating channel.
    #[must_use]
    pub fn version(&self) -> Option<Rustc> {
        Rustc::parse(&self.text)
    }

    /// `1.88` rather than `1.88.0`.
    fn is_short(&self) -> bool {
        self.text.trim().matches('.').count() == 1
    }

    /// A short Docker version names "latest patch of that minor", so the minor matching is enough.
    fn floats_patch(&self) -> bool {
        self.is_short() && matches!(self.kind, SiteKind::DockerArg | SiteKind::DockerImage)
    }

    /// How to write `target` here: a short form stays short unless the target has a patch.
    fn render(&self, target: Rustc) -> String {
        if self.is_short() && target.2 == 0 {
            target.minor()
        } else {
            target.to_string()
        }
    }
}

/// Find the version token on lines whose `key` is followed by `sep`.
fn scan_lines(file: &Path, src: &str, kind: SiteKind, key: &str, sep: char, out: &mut Vec<Site>) {
    let mut offset = 0;
    for (idx, line) in src.split_inclusive('\n').enumerate() {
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
                    // `${VAR}` / `$VAR` / `${{ matrix.rust }}` name no version here.
                    if !text.is_empty() && !text.starts_with(['$', '[', '{']) {
                        let base = offset + (line.len() - val.len()) + usize::from(quote.is_some());
                        out.push(Site {
                            file: file.to_path_buf(),
                            kind,
                            range: (base, base + end),
                            text: text.to_owned(),
                            line: idx + 1,
                            digest_pinned: false,
                        });
                    }
                }
            }
        }
        offset += line.len();
    }
}

/// The part of `line` before a trailing ` # comment`.
fn code_part(line: &str) -> &str {
    let mut prev_ws = true;
    for (i, c) in line.char_indices() {
        if c == '#' && prev_ws {
            return &line[..i];
        }
        prev_ws = c.is_whitespace();
    }
    line
}

/// Every `rust:<tag>` image reference. An exact tag (`1.88`, `1.88.0`, optionally followed by a
/// `-suffix`) makes the site the version part only; any other tag (`latest`, `bookworm`, `slim`) is a
/// floating site. A tag that is a variable (`rust:${RUST_VERSION}`) is the ARG's business, not ours.
fn scan_images(file: &Path, src: &str, out: &mut Vec<Site>) {
    let mut offset = 0;
    for (idx, line) in src.split_inclusive('\n').enumerate() {
        if !line.trim_start().starts_with('#') {
            let code = code_part(line);
            let mut from = 0;
            while let Some(p) = code[from..].find("rust:") {
                let at = from + p;
                from = at + "rust:".len();
                // `rust:` must start the image name (after whitespace, `=`, a quote or a registry path).
                let before_ok = code[..at]
                    .chars()
                    .last()
                    .is_none_or(|c| c.is_whitespace() || matches!(c, '=' | '"' | '\'' | '/'));
                if !before_ok {
                    continue;
                }
                let tag = &code[from..];
                let tag_end = tag
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '@' | ';'))
                    .unwrap_or(tag.len());
                let token = &tag[..tag_end];
                if token.is_empty() || token.starts_with('$') {
                    continue;
                }
                let digest_pinned = tag[tag_end..].starts_with('@');
                let ver_len = token
                    .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                    .unwrap_or(token.len());
                let (ver, rest) = token.split_at(ver_len);
                let exact = Rustc::parse(ver).is_some() && (rest.is_empty() || rest.starts_with('-'));
                let text = if exact { ver } else { token };
                out.push(Site {
                    file: file.to_path_buf(),
                    kind: SiteKind::DockerImage,
                    range: (offset + from, offset + from + text.len()),
                    text: text.to_owned(),
                    line: idx + 1,
                    digest_pinned,
                });
            }
        }
        offset += line.len();
    }
}

/// `dtolnay/rust-toolchain@1.88` style action refs. Only a version ref is a site; `@stable` and
/// `@master` name an action revision, not a compiler (the `toolchain:` input does, and is scanned).
fn scan_action_refs(file: &Path, src: &str, out: &mut Vec<Site>) {
    const KEY: &str = "rust-toolchain@";
    let mut offset = 0;
    for (idx, line) in src.split_inclusive('\n').enumerate() {
        if !line.trim_start().starts_with('#') {
            let code = code_part(line);
            if let Some(p) = code.find(KEY) {
                let start = p + KEY.len();
                let tok = &code[start..];
                let end = tok
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                    .unwrap_or(tok.len());
                let text = &tok[..end];
                if Rustc::parse(text).is_some() {
                    out.push(Site {
                        file: file.to_path_buf(),
                        kind: SiteKind::Workflow,
                        range: (offset + start, offset + start + end),
                        text: text.to_owned(),
                        line: idx + 1,
                        digest_pinned: false,
                    });
                }
            }
        }
        offset += line.len();
    }
}

/// `run: rustup toolchain install 1.94.0 --profile minimal`: the version token after the command.
/// A channel name (`stable`) is a floating site; a flag or variable is not a version.
fn scan_rustup_install(file: &Path, src: &str, out: &mut Vec<Site>) {
    const KEY: &str = "rustup toolchain install ";
    let mut offset = 0;
    for (idx, line) in src.split_inclusive('\n').enumerate() {
        if !line.trim_start().starts_with('#') {
            let code = code_part(line);
            if let Some(p) = code.find(KEY) {
                let start = p + KEY.len();
                let tok = code[start..].trim_start();
                let start = start + (code[start..].len() - tok.len());
                let end = tok
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                    .unwrap_or(tok.len());
                let text = &tok[..end];
                if Rustc::parse(text).is_some() {
                    out.push(Site {
                        file: file.to_path_buf(),
                        kind: SiteKind::Workflow,
                        range: (offset + start, offset + start + end),
                        text: text.to_owned(),
                        line: idx + 1,
                        digest_pinned: false,
                    });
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
    let is_yaml = path.extension().is_some_and(|e| e == "yml" || e == "yaml");
    let is_docker = name == "Dockerfile"
        || name.starts_with("Dockerfile.")
        || name.ends_with(".Dockerfile")
        || name == "Containerfile"
        || name.starts_with("Containerfile.");
    match name {
        "rust-toolchain.toml" | "rust-toolchain" => {
            scan_lines(path, src, SiteKind::ToolchainFile, "channel", '=', &mut out);
        }
        "Cargo.toml" => scan_lines(path, src, SiteKind::Msrv, "rust-version", '=', &mut out),
        "flake.nix" => scan_lines(path, src, SiteKind::FlakeChannel, "rustChannel", '=', &mut out),
        _ => {}
    }
    if is_docker || is_yaml {
        // `ARG RUST_VERSION=…`, compose `RUST_VERSION: …`, list-form `- RUST_VERSION=…`.
        scan_lines(path, src, SiteKind::DockerArg, "RUST_VERSION", '=', &mut out);
        scan_lines(path, src, SiteKind::DockerArg, "RUST_VERSION", ':', &mut out);
        scan_images(path, src, &mut out);
    }
    if in_workflows {
        scan_lines(path, src, SiteKind::Workflow, "toolchain", ':', &mut out);
        scan_action_refs(path, src, &mut out);
        scan_rustup_install(path, src, &mut out);
    }
    out.sort_by_key(|s| s.range.0);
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
                // Build output, VCS data, and vendored third-party sources (`vendor`, `vendor-deps`,
                // `third_party`, ...): their MSRVs and CI files are not ours to rewrite.
                if matches!(
                    name.as_ref(),
                    "target" | ".git" | "node_modules" | "result" | "third_party"
                ) || name.starts_with("vendor")
                {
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
    /// A floating channel or tag: reported, not rewritten.
    Floating,
    /// Below the target but pinned by image digest: cannot be rewritten without staling the digest.
    /// Reported and counted as unresolved.
    DigestPinned,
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
    /// Sites `apply` would rewrite.
    #[must_use]
    pub fn changes(&self) -> usize {
        self.actions
            .iter()
            .filter(|(_, a)| matches!(a, Action::Set(_)))
            .count()
    }

    /// Sites below the target that `apply` cannot fix (digest-pinned images).
    #[must_use]
    pub fn unresolved(&self) -> usize {
        self.actions
            .iter()
            .filter(|(_, a)| matches!(a, Action::DigestPinned))
            .count()
    }

    /// One `file:line: old -> new` line per site that is out of step, plus floating notes; paths are
    /// shown relative to `root`.
    #[must_use]
    pub fn report(&self, root: &Path) -> Vec<String> {
        self.actions
            .iter()
            .filter_map(|(s, a)| {
                let rel = s.file.strip_prefix(root).unwrap_or(&s.file).display();
                match a {
                    Action::Current => None,
                    Action::Floating => Some(format!(
                        "{rel}:{}: {:?} is floating; not rewritten",
                        s.line, s.text
                    )),
                    Action::Set(v) => Some(format!("{rel}:{}: {} -> {v}", s.line, s.text)),
                    Action::DigestPinned => Some(format!(
                        "{rel}:{}: {} is pinned by digest and below {}; re-pin the digest by hand",
                        s.line, s.text, self.target
                    )),
                }
            })
            .collect()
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
                    Some(v) => {
                        let same = match v.cmp(&target) {
                            Ordering::Equal => true,
                            _ => s.floats_patch() && (v.0, v.1) == (target.0, target.1),
                        };
                        if same {
                            Action::Current
                        } else if s.digest_pinned {
                            Action::DigestPinned
                        } else {
                            Action::Set(s.render(target))
                        }
                    }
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

/// What the locked dependency graph of the repository at `root` needs, via
/// `cargo metadata --locked` (falling back to `--offline` for a registry cache). `None` when there
/// is no `Cargo.toml`.
///
/// # Errors
/// The first line of cargo's complaint when the graph cannot be read; the caller decides whether
/// that is fatal (the MSRV cannot be checked without it).
pub fn graph_need(root: &Path) -> Result<Option<Rustc>, String> {
    if !root.join("Cargo.toml").is_file() {
        return Ok(None);
    }
    let mut why = String::new();
    for extra in [&["--locked"][..], &["--locked", "--offline"][..]] {
        let out = Command::new("cargo")
            .current_dir(root)
            .args(["metadata", "--format-version", "1"])
            .args(extra)
            .output()
            .map_err(|e| format!("cargo: {e}"))?;
        if out.status.success() {
            return Ok(needed_from_metadata(&String::from_utf8_lossy(&out.stdout)));
        }
        why = String::from_utf8_lossy(&out.stderr)
            .lines()
            .find(|l| l.starts_with("error"))
            .unwrap_or("")
            .to_owned();
    }
    tracing::warn!(root = %root.display(), %why, "could not read the dependency graph");
    Err(why)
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
            line: 1,
            digest_pinned: false,
        }
    }
    fn v(s: &str) -> Rustc {
        Rustc::parse(s).unwrap()
    }
    fn scan(name: &str, src: &str) -> Vec<Site> {
        scan_file(Path::new(name), src)
    }
    /// Scan, decide against `needed`, and apply the edits to the text itself.
    fn rewrite(name: &str, src: &str, needed: &str) -> (String, Plan) {
        let sites = scan(name, src);
        let p = decide(&sites, Some(v(needed)), None).unwrap();
        let mut out = src.to_owned();
        let mut edits: Vec<_> = p
            .actions
            .iter()
            .filter_map(|(s, a)| match a {
                Action::Set(n) => Some((s.range, n.clone())),
                _ => None,
            })
            .collect();
        edits.sort_by_key(|(r, _)| std::cmp::Reverse(r.0));
        for ((a, b), n) in edits {
            out.replace_range(a..b, &n);
        }
        (out, p)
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
    fn versions_compare_numerically_component_wise() {
        let ordered = ["1.100.0", "1.94.1", "1.88.0", "1.85.0"];
        for w in ordered.windows(2) {
            assert!(v(w[0]) > v(w[1]), "{} > {}", w[0], w[1]);
            assert!(v(w[1]) < v(w[0]), "{} < {}", w[1], w[0]);
        }
        assert!(v("1.100") > v("1.94.1") && v("1.94.1") > v("1.88") && v("1.88") > v("1.85"));
        assert_eq!(v("1.88"), v("1.88.0"), "short form is patch 0");
        assert!(v("1.94.1") > v("1.94"), "a patch is above the bare minor");
        let mut all = ["1.88", "1.100.0", "1.85.0", "1.94.1"].map(v);
        all.sort();
        assert_eq!(
            all.map(|r| r.to_string()),
            ["1.85.0", "1.88.0", "1.94.1", "1.100.0"]
        );
        assert_eq!(
            ["1.85.0", "1.100.0", "1.88.0"]
                .into_iter()
                .filter_map(Rustc::parse)
                .max(),
            Some(v("1.100.0"))
        );
    }

    #[test]
    fn negative_control_text_comparison_gets_it_wrong() {
        // This is the bug a string compare has; the control proves the test would notice it.
        assert!("1.100.0" < "1.85.0", "lexically 1.100 sorts below 1.85");
        assert!(v("1.100.0") > v("1.85.0"), "Rustc does not");
        assert!(v("1.88.0") < v("1.94.1"));
        // Equal versions are not ordered either way, different ones always are.
        assert_ne!(v("1.88.0").cmp(&v("1.88.1")), Ordering::Equal);
        assert_eq!(v("1.88").cmp(&v("1.88.0")), Ordering::Equal);
    }

    #[test]
    fn a_higher_minor_with_more_digits_is_the_target() {
        // 1.100 must win over 1.88 and 1.85 as a pin, and as the graph's need.
        let sites = [
            site(SiteKind::ToolchainFile, "1.88.0"),
            site(SiteKind::DockerArg, "1.85.0"),
            site(SiteKind::FlakeChannel, "1.100.0"),
        ];
        let p = decide(&sites, Some(v("1.94.1")), None).unwrap();
        assert_eq!(p.target, v("1.100.0"));
        assert_eq!(p.changes(), 2);
        let q = decide(&sites[..2], Some(v("1.100")), None).unwrap();
        assert_eq!(q.target, v("1.100.0"), "need 1.100 beats pins 1.88/1.85");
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
    fn msrv_is_raised_only_to_needed_never_to_the_toolchain_and_never_lowered() {
        let sites = [
            site(SiteKind::ToolchainFile, "1.100.0"),
            site(SiteKind::Msrv, "1.85"),
        ];
        let p = decide(&sites, Some(v("1.88")), None).unwrap();
        assert_eq!(
            p.actions[1].1,
            Action::Set("1.88".into()),
            "to needed, not to 1.100"
        );
        let sites = [
            site(SiteKind::ToolchainFile, "1.100.0"),
            site(SiteKind::Msrv, "1.94"),
        ];
        let p = decide(&sites, Some(v("1.88")), None).unwrap();
        assert_eq!(p.actions[1].1, Action::Current, "a higher MSRV is a promise kept");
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
    fn docker_image_tags_keep_their_suffix_and_shape() {
        let src = "\
# FROM rust:1.50 is a comment
ARG RUST_IMAGE=rust:1.88-bookworm
FROM rust:1.88 AS plain
FROM --platform=$BUILDPLATFORM rust:1.88-slim AS slim # keep rust:1.1 here
FROM docker.io/library/rust:1.88.0-alpine3.20 AS full
ARG RUST_VERSION=1.88
FROM rust:${RUST_VERSION}-bookworm
";
        let (out, p) = rewrite("Dockerfile", src, "1.94");
        let want = "\
# FROM rust:1.50 is a comment
ARG RUST_IMAGE=rust:1.94-bookworm
FROM rust:1.94 AS plain
FROM --platform=$BUILDPLATFORM rust:1.94-slim AS slim # keep rust:1.1 here
FROM docker.io/library/rust:1.94.0-alpine3.20 AS full
ARG RUST_VERSION=1.94
FROM rust:${RUST_VERSION}-bookworm
";
        assert_eq!(out, want);
        assert_eq!(p.changes(), 5);
        // The report names file and line.
        assert!(
            p.report(Path::new(""))
                .iter()
                .any(|l| l == "Dockerfile:2: 1.88 -> 1.94"),
            "{:?}",
            p.report(Path::new(""))
        );
        // Idempotent.
        let again = decide(&scan("Dockerfile", &out), Some(v("1.94")), None).unwrap();
        assert_eq!(again.changes(), 0);
    }

    #[test]
    fn floating_image_tags_are_reported_and_left_alone() {
        let src = "FROM rust:latest\nFROM rust:bookworm\nFROM rust:slim AS s\nimage: rust:1\n";
        let sites = scan("Dockerfile", src);
        assert_eq!(sites.len(), 4, "{sites:#?}");
        assert!(sites.iter().all(|s| s.version().is_none()));
        let p = decide(&sites, Some(v("1.94")), None).unwrap();
        assert_eq!(p.changes(), 0);
        assert!(p.actions.iter().all(|(_, a)| *a == Action::Floating));
        assert_eq!(p.report(Path::new("")).len(), 4);
    }

    #[test]
    fn short_image_tags_float_their_patch_and_converge() {
        // `rust:1.94` already means the newest 1.94.x: a fleet target of 1.94.1 leaves it alone...
        let src = "FROM rust:1.94-bookworm\nFROM rust:1.88-bookworm\n";
        let sites = scan("Dockerfile", src);
        let p = decide(&sites, Some(v("1.94.1")), None).unwrap();
        assert_eq!(p.target, v("1.94.1"));
        assert_eq!(p.actions[0].1, Action::Current);
        // ...and a stale one gets the exact target rather than a tag that would never converge.
        assert_eq!(p.actions[1].1, Action::Set("1.94.1".into()));
    }

    #[test]
    fn digest_pinned_images_are_unresolved_not_silently_retagged() {
        let src = "FROM rust:1.88-bookworm@sha256:abc123 AS b\n";
        let sites = scan("Dockerfile", src);
        assert!(sites[0].digest_pinned);
        let p = decide(&sites, Some(v("1.94")), None).unwrap();
        assert_eq!(p.changes(), 0);
        assert_eq!(p.unresolved(), 1);
        let ok = decide(&sites, None, None).unwrap();
        assert_eq!((ok.changes(), ok.unresolved()), (0, 0), "at target: fine");
    }

    #[test]
    fn compose_and_k8s_forms_are_covered() {
        let compose = "\
services:
  api:
    image: rust:1.85-bookworm
    build:
      args:
        RUST_VERSION: \"1.85\"
        RUST_IMAGE: rust:1.85-bookworm
      # RUST_VERSION: 1.1
    environment:
      - RUST_VERSION=1.85.0
";
        let (out, p) = rewrite("docker-compose.yml", compose, "1.88");
        assert_eq!(p.changes(), 4, "{:#?}", p.actions);
        assert_eq!(
            out,
            "\
services:
  api:
    image: rust:1.88-bookworm
    build:
      args:
        RUST_VERSION: \"1.88\"
        RUST_IMAGE: rust:1.88-bookworm
      # RUST_VERSION: 1.1
    environment:
      - RUST_VERSION=1.88.0
"
        );
        let k8s = "      containers:\n        - name: b\n          image: \"rust:1.85.0-slim\"\n";
        let (out, _) = rewrite("deploy/job.yaml", k8s, "1.88");
        assert_eq!(
            out,
            "      containers:\n        - name: b\n          image: \"rust:1.88.0-slim\"\n"
        );
    }

    #[test]
    fn workflow_toolchain_and_action_ref_forms_are_covered() {
        let wf = "\
      - uses: dtolnay/rust-toolchain@1.85
      - uses: dtolnay/rust-toolchain@stable
        with:
          toolchain: 1.85.0
      - uses: dtolnay/rust-toolchain@master # @1.1
        with:
          toolchain: ${{ matrix.rust }}
";
        let name = ".github/workflows/ci.yml";
        let sites = scan(name, wf);
        assert_eq!(
            sites.len(),
            2,
            "@stable, @master and a matrix variable are not sites: {sites:#?}"
        );
        let (out, _) = rewrite(name, wf, "1.88");
        assert!(
            out.contains("rust-toolchain@1.88\n") && out.contains("toolchain: 1.88.0\n"),
            "{out}"
        );
        assert!(
            out.contains("@stable\n") && out.contains("@master # @1.1"),
            "{out}"
        );
    }

    #[test]
    fn rustup_toolchain_install_in_a_workflow_is_covered() {
        let wf = "        run: rustup toolchain install 1.94.0 --profile minimal --component clippy\n        run: rustup toolchain install stable\n";
        let name = ".github/workflows/ci.yml";
        assert_eq!(scan(name, wf).len(), 1, "stable is a channel, not a version");
        let (out, _) = rewrite(name, wf, "1.97");
        assert_eq!(
            out,
            "        run: rustup toolchain install 1.97.0 --profile minimal --component clippy\n        run: rustup toolchain install stable\n"
        );
    }

    #[test]
    fn flake_rust_channel_is_covered() {
        let (out, p) = rewrite("flake.nix", "  rustChannel = \"1.85.0\";\n", "1.88");
        assert_eq!(out, "  rustChannel = \"1.88.0\";\n");
        assert_eq!(p.changes(), 1);
    }

    #[test]
    fn reads_the_graphs_need_and_the_newest_stable() {
        let md = r#"{"packages":[{"rust_version":"1.70"},{"rust_version":null},{"rust_version":"1.85.1"}]}"#;
        assert_eq!(needed_from_metadata(md), Some(v("1.85.1")));
        let md =
            r#"{"packages":[{"rust_version":"1.88"},{"rust_version":"1.100"},{"rust_version":"1.94.1"}]}"#;
        assert_eq!(
            needed_from_metadata(md),
            Some(v("1.100.0")),
            "numeric max over the graph"
        );
        let m = "[pkg.cargo]\nversion = \"0.9.0 (x)\"\n[pkg.rust]\nversion = \"1.97.2 (abc 2026-01-01)\"\n";
        assert_eq!(latest_from_channel_manifest(m), Some(v("1.97.2")));
    }
}
