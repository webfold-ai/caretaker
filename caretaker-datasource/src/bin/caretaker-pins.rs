//! `caretaker-pins` — keep `git` dependency pins current.
//!
//! ```text
//! caretaker-pins check  [--root DIR|Cargo.toml]... [--prefer-tags] [--exclude NAME]... [--json]
//! caretaker-pins apply  [same options]  [--update-lock] [--commit]
//! caretaker-pins package [--root DIR|Cargo.toml]      print the root [package].name (exit 1 if none)
//! ```
//!
//! `check` exits 8 when the first-party dependency basis is not released — a first-party pin by
//! `rev`/`branch`, or a git URL on a retired organization ([`caretaker_datasource::pins::orgs`]) —
//! 1 when any pin is stale (so CI and a scheduler can act on it), 2 when nothing is stale but a
//! remote could not be read, 4 when nothing else is wrong but a git source resolves at more than
//! one commit (two copies compile), 0 otherwise. `apply` rewrites the manifests, optionally
//! refreshes `Cargo.lock` for the bumped crates (`--update-lock`, as `cargo update -p … --precise
//! <commit>`, the only resolver call `AGENTS.md` allows), and optionally commits as
//! `fix(deps): …` (`--commit`) — a conventional commit that `caretakers-bump` turns into a patch
//! release, so a dependency change is always a new version.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use caretaker_datasource::gitref::GitRefDatasource;
use caretaker_datasource::pins::{self, GitPin, Policy, RefKind, Verdict};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(name = "caretaker-pins", version, about = "Keep git dependency pins current")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Report stale pins. Changes nothing.
    Check(Common),
    /// Print a manifest's `[package].name`, read with a TOML parser. Exits 1 when it has none.
    Package {
        /// A directory (its Cargo.toml) or a Cargo.toml.
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Make `Cargo.lock` current for branch/default-tracking git dependencies, and make the
    /// `flake.nix` git inputs name the commits `Cargo.lock` builds.
    Sync {
        /// A repository directory.
        #[arg(long, default_value = ".")]
        root: PathBuf,
        /// Write the changes (default: report; exit 1 when out of sync).
        #[arg(long)]
        apply: bool,
        /// Commit as `build(deps): …` (implies --apply).
        #[arg(long)]
        commit: bool,
        /// The git executable.
        #[arg(long, env = "CARETAKER_GIT", default_value = "git")]
        git: String,
    },
    /// Rewrite stale pins in their manifests.
    Apply {
        #[command(flatten)]
        common: Common,
        /// Run `cargo update -p <crate>` next to each changed manifest.
        #[arg(long)]
        update_lock: bool,
        /// Commit the change as `fix(deps): …` in each repository touched.
        #[arg(long)]
        commit: bool,
    },
}

#[derive(Args)]
struct Common {
    /// A directory (every Cargo.toml under it) or a single Cargo.toml. Repeatable.
    #[arg(long, default_value = ".")]
    root: Vec<PathBuf>,
    /// Convert a `rev` to the newest semver tag when a release sits on the remote's tip.
    #[arg(long)]
    prefer_tags: bool,
    /// Dependency or crate names never to touch. Repeatable.
    #[arg(long)]
    exclude: Vec<String>,
    /// Print machine-readable JSON instead of text.
    #[arg(long)]
    json: bool,
    /// The git executable.
    #[arg(long, env = "CARETAKER_GIT", default_value = "git")]
    git: String,
    /// `apply` only: before keeping a bump, check that the dependency graph still resolves with it
    /// (`cargo metadata`), and hold back any pin that breaks it (a crate removed upstream, a
    /// requirement that no longer unifies). A graph that does not resolve is never committed.
    #[arg(long)]
    verify: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let (common, apply, update_lock, commit) = match cli.cmd {
        Cmd::Package { root } => return package(&root),
        Cmd::Sync {
            root,
            apply,
            commit,
            git,
        } => {
            return match sync(&root, apply || commit, commit, &git).await {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("caretaker-pins: {e}");
                    ExitCode::from(3)
                }
            };
        }
        Cmd::Check(c) => (c, false, false, false),
        Cmd::Apply {
            common,
            update_lock,
            commit,
        } => (common, true, update_lock, commit),
    };
    match run(&common, apply, update_lock, commit).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("caretaker-pins: {e}");
            ExitCode::from(3)
        }
    }
}

/// Floating git dependencies (a `branch`, or no ref at all) are not pinned by the manifest, so
/// `Cargo.lock` is the only thing that fixes what builds, and it goes stale as the branch moves. And
/// a `flake.nix` input pinned by `rev=` must name the commit `Cargo.lock` builds or the Nix build and
/// the Cargo build are different programs. This brings both in line.
async fn sync(root: &Path, apply: bool, commit: bool, git_bin: &str) -> Result<ExitCode, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("{}: {e}", root.display()))?;
    let lock = root.join("Cargo.lock");
    if !lock.is_file() {
        // A library that commits no lockfile has nothing that can be stale.
        println!("no Cargo.lock; nothing to sync");
        return Ok(ExitCode::SUCCESS);
    }
    let packages = pins::read_lock(&lock).map_err(|e| e.to_string())?;
    let mut drift = 0usize;
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();

    // 1. Floating dependencies whose locked commit is behind the branch tip.
    let ds = GitRefDatasource::with_git(git_bin.to_owned());
    let found = pins::scan_tree(&root).map_err(|e| e.to_string())?;
    let mut done = BTreeSet::new();
    for pin in found
        .iter()
        .filter(|p| matches!(p.kind, RefKind::Branch | RefKind::Floating))
    {
        if !done.insert((pin.url.clone(), pin.package.clone())) {
            continue;
        }
        let refs = match ds.ls_remote(&pin.url).await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("unreachable {}: {e}", pin.url);
                continue;
            }
        };
        let tip = match (&pin.kind, &pin.value) {
            (RefKind::Branch, Some(b)) => refs.branches.get(b).cloned(),
            _ => refs.head.clone(),
        };
        let Some(tip) = tip else { continue };
        let url = pins::normalize_url(&pin.url);
        let locked: Vec<&pins::LockPackage> = packages
            .iter()
            .filter(|p| {
                p.name == pin.package
                    && p.source
                        .as_deref()
                        .is_some_and(|s| s.starts_with("git+") && pins::normalize_url(s) == url)
            })
            .collect();
        if locked.len() != 1 {
            continue; // not locked, or a duplicate: `check` reports those
        }
        let at = locked[0]
            .source
            .as_deref()
            .and_then(|s| s.split_once('#'))
            .map_or("", |(_, c)| c);
        if at == tip {
            continue;
        }
        drift += 1;
        println!(
            "lock   {} {} -> {}",
            pin.package,
            at.chars().take(12).collect::<String>(),
            tip.chars().take(12).collect::<String>()
        );
        if apply {
            cargo_update_precise(&root, &pin.package, "", &tip)?;
            files.insert(lock.clone());
        }
    }

    // 2. flake.nix inputs against the (possibly just refreshed) lock.
    let flake = root.join("flake.nix");
    if flake.is_file() {
        let packages = pins::read_lock(&lock).map_err(|e| e.to_string())?;
        let src = std::fs::read_to_string(&flake).map_err(|e| format!("{}: {e}", flake.display()))?;
        let (new, changes) = pins::sync_flake(&src, &pins::locked_git_commits(&packages));
        for c in &changes {
            drift += 1;
            println!("flake  {} {} -> {}", c.url, &c.from[..12], &c.to[..12]);
        }
        if apply && !changes.is_empty() {
            std::fs::write(&flake, new).map_err(|e| format!("{}: {e}", flake.display()))?;
            files.insert(flake.clone());
            // `nix flake lock` re-locks exactly the inputs whose URL changed.
            if root.join("flake.lock").is_file() {
                match Command::new("nix")
                    .current_dir(&root)
                    .args(["flake", "lock"])
                    .output()
                {
                    Ok(o) if o.status.success() => {
                        files.insert(root.join("flake.lock"));
                    }
                    Ok(o) => {
                        return Err(format!(
                            "`nix flake lock` failed: {}",
                            String::from_utf8_lossy(&o.stderr).trim()
                        ))
                    }
                    Err(e) => {
                        return Err(format!(
                            "flake.nix changed but `nix` cannot run ({e}); run `nix flake lock`"
                        ))
                    }
                }
            }
        }
    }

    if drift == 0 {
        println!("in sync");
        return Ok(ExitCode::SUCCESS);
    }
    if !apply {
        return Ok(ExitCode::from(1));
    }
    if commit && !files.is_empty() {
        let mut args = vec![
            "commit",
            "-q",
            "--only",
            "-m",
            "build(deps): sync Cargo.lock and flake inputs to the dependency graph",
            "--",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        args.extend(files.iter().map(|f| f.display().to_string()));
        git(&root, &args.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    Ok(ExitCode::SUCCESS)
}

fn package(root: &Path) -> ExitCode {
    let manifest = if root.is_dir() {
        root.join("Cargo.toml")
    } else {
        root.to_path_buf()
    };
    match pins::package_name(&manifest) {
        Ok(Some(name)) => {
            println!("{name}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::from(1),
        Err(e) => {
            eprintln!("caretaker-pins: {e}");
            ExitCode::from(3)
        }
    }
}

async fn run(c: &Common, apply: bool, update_lock: bool, commit: bool) -> Result<ExitCode, String> {
    let mut all: Vec<GitPin> = Vec::new();
    for root in &c.root {
        // Absolute from here on: the git and cargo calls below run in other directories, where a
        // path relative to this one would name the wrong file (or a nested one that exists).
        let root = root
            .canonicalize()
            .map_err(|e| format!("{}: {e}", root.display()))?;
        let found = if root.is_dir() {
            pins::scan_tree(&root)
        } else {
            pins::scan_manifest(&root)
        };
        all.extend(found.map_err(|e| e.to_string())?);
    }
    let policy = Policy {
        prefer_tags: c.prefer_tags,
        exclude: c.exclude.clone(),
        ..Policy::default()
    };
    // One copy of every git source: the audit reads each lockfile once and reconciles the pins that
    // use it. `caretakerctl verify`'s pin gate runs this same function.
    let audit = pins::audit_pins(
        all,
        &GitRefDatasource::with_git(c.git.clone()),
        &policy,
        None,
        &[],
    )
    .await
    .map_err(|e| e.to_string())?;
    let stale = audit.stale().len();
    let unreachable = audit.unreachable().len();
    let held = audit.held().len();
    let unreleased = audit.unreleased().len();
    let retired = audit.retired().len();
    let duplicate_count = audit.duplicate_count();
    // The one exit code, computed before the audit is taken apart: [`PinAudit::exit_code`] is the
    // definition; this binary keeps no copy of it.
    let exit = audit.exit_code();
    let mut plan = audit.plan;
    let duplicates = audit.duplicates;
    let retired_sources = audit.retired_sources;

    if c.json {
        let rows: Vec<_> = plan
            .iter()
            .map(|(p, v)| serde_json::json!({ "pin": p, "decision": v }))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for (pin, verdict) in &plan {
            print_row(pin, verdict);
        }
        for src in &retired_sources {
            let pulled = if src.dependents.is_empty() {
                "no git crate in this lockfile names it".to_owned()
            } else {
                format!("pulled in by {}", src.dependents.join(", "))
            };
            println!(
                "RETIRED  {} resolves `{}` from {} under github.com/{} ({pulled})",
                src.lockfile.display(),
                src.package,
                src.url,
                src.org
            );
        }
        for (lock, dups) in &duplicates {
            for d in dups {
                println!(
                    "DUPLICATE  {} resolves at {} in {}",
                    d.url,
                    d.commits
                        .iter()
                        .map(|c| c.get(..7).unwrap_or(c))
                        .collect::<Vec<_>>()
                        .join(" and "),
                    lock.display()
                );
            }
        }
        println!(
            "{} pins: {unreleased} unreleased basis, {retired} retired org, {} retired lockfile sources, {stale} stale, {held} held, {unreachable} unreachable, {duplicate_count} duplicate sources",
            plan.len(),
            retired_sources.len()
        );
    }

    if !apply {
        return Ok(ExitCode::from(exit));
    }

    if commit {
        refuse_staged_work(&plan)?;
    }
    // A commit whose Cargo.toml and Cargo.lock disagree is worse than no commit: `--locked` builds
    // fail and the next run cannot tell what the graph looks like. So a commit always refreshes
    // the lockfile, and a failed refresh aborts the commit.
    let update_lock = update_lock || commit;
    if c.verify {
        hold_back_pins_that_break_the_graph(&mut plan);
    }
    let snapshot = snapshot_of(&plan);
    let changed = pins::apply(&plan).map_err(|e| e.to_string())?;
    for m in &changed {
        eprintln!("rewrote {}", m.display());
    }
    let mut lock_failed = false;
    if update_lock {
        let mut done = BTreeSet::new();
        for (pin, v) in &plan {
            let Verdict::Stale { to, .. } = v else { continue };
            if !changed.contains(&pin.manifest) || !done.insert((dir_of(&pin.manifest), pin.package.clone()))
            {
                continue;
            }
            // `cargo update -p <crate> --precise <commit>` is the sanctioned way to move a locked
            // source; without a commit to name there is nothing precise to ask for.
            let Some(commit_sha) = &to.commit else {
                eprintln!(
                    "warning: no commit known for {}; refresh Cargo.lock yourself",
                    pin.package
                );
                lock_failed = true;
                continue;
            };
            if let Err(e) = cargo_update_precise(
                &dir_of(&pin.manifest),
                &pin.package,
                pin.value.as_deref().unwrap_or(""),
                commit_sha,
            ) {
                eprintln!("error: {e}");
                lock_failed = true;
            }
        }
    }
    if lock_failed {
        return Err(
            "Cargo.lock could not be refreshed for every bumped pin; the manifests were rewritten but nothing was committed"
                .to_owned(),
        );
    }
    if c.verify {
        // The pins were each checked alone; check the set together before anything is committed.
        for dir in changed.iter().map(|m| dir_of(m)).collect::<BTreeSet<_>>() {
            if let Err(e) = resolves(&dir) {
                restore(&snapshot);
                return Err(format!(
                    "the dependency graph in {} does not resolve with these bumps ({e}); everything was restored",
                    dir.display()
                ));
            }
        }
    }
    if commit {
        commit_changes(&plan, &changed)?;
    }
    // A tree whose first-party basis is not released still fails after `apply`: what it needs (a
    // release of the dependency, or a repoint away from a retired org) is not something this tool
    // can write, so the exit code says so rather than reporting success.
    if unreleased + retired + retired_sources.len() > 0 {
        return Ok(ExitCode::from(8));
    }
    Ok(ExitCode::SUCCESS)
}

/// Every file `apply` may rewrite for this plan (manifests and their lockfiles), as they are now.
fn snapshot_of(plan: &[(GitPin, Verdict)]) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for (pin, v) in plan {
        if matches!(v, Verdict::Stale { .. }) {
            files.insert(pin.manifest.clone());
            files.insert(dir_of(&pin.manifest).join("Cargo.lock"));
            if let Some(l) = pins::lockfile_for(&pin.manifest, None) {
                files.insert(l);
            }
        }
    }
    files
        .into_iter()
        .map(|f| {
            let bytes = std::fs::read(&f).ok();
            (f, bytes)
        })
        .collect()
}

/// Put the files back as they were; a file that did not exist is removed again.
fn restore(snapshot: &[(PathBuf, Option<Vec<u8>>)]) {
    for (f, bytes) in snapshot {
        match bytes {
            Some(b) => {
                let _ = std::fs::write(f, b);
            }
            None => {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

/// Does the dependency graph at `dir` resolve? (`cargo metadata` locks it, fetching what it must.)
fn resolves(dir: &Path) -> Result<(), String> {
    let out = Command::new("cargo")
        .current_dir(dir)
        .args(["metadata", "--format-version", "1", "--quiet"])
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(err
            .lines()
            .find(|l| l.starts_with("error"))
            .unwrap_or("cargo metadata failed")
            .to_owned())
    }
}

/// Try each stale pin alone. A pin whose bump leaves the graph unresolvable (the new revision no
/// longer has a crate this one names, say) becomes `Held`; the rest proceed.
fn hold_back_pins_that_break_the_graph(plan: &mut [(GitPin, Verdict)]) {
    for item in plan.iter_mut() {
        if !matches!(item.1, Verdict::Stale { .. }) {
            continue;
        }
        let one = vec![item.clone()];
        let snap = snapshot_of(&one);
        let verdict = match pins::apply(&one) {
            Ok(_) => resolves(&dir_of(&item.0.manifest)),
            Err(e) => Err(e.to_string()),
        };
        restore(&snap);
        if let Err(why) = verdict {
            eprintln!("held back {}: {why}", item.0.package);
            item.1 = Verdict::Held {
                why: format!("the graph does not resolve with this bump: {why}"),
            };
        }
    }
}

/// `cargo update -p <crate> --precise <commit>`. When the lockfile holds two copies of the crate the
/// plain name is ambiguous; cargo then lists the unambiguous specs, and the one naming the pin's old
/// value is the copy this manifest was using.
fn cargo_update_precise(dir: &Path, package: &str, old: &str, commit: &str) -> Result<(), String> {
    let run = |spec: &str| -> Result<std::process::Output, String> {
        Command::new("cargo")
            .current_dir(dir)
            .args(["update", "-p", spec, "--precise", commit])
            .output()
            .map_err(|e| format!("cannot run cargo: {e}"))
    };
    let first = run(package)?;
    if first.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&first.stderr).into_owned();
    if stderr.contains("is ambiguous") && !old.is_empty() {
        let spec = stderr
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("git+") && l.contains(old))
            .map(str::to_owned);
        if let Some(spec) = spec {
            let second = run(&spec)?;
            if second.status.success() {
                return Ok(());
            }
            return Err(format!(
                "`cargo update -p {spec} --precise {commit}` failed in {}: {}",
                dir.display(),
                first_line(&second.stderr)
            ));
        }
    }
    Err(format!(
        "`cargo update -p {package} --precise {commit}` failed in {}: {}",
        dir.display(),
        first_line(&first.stderr)
    ))
}

fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .find(|l| l.trim_start().starts_with("error"))
        .unwrap_or("")
        .to_owned()
}

fn dir_of(manifest: &Path) -> PathBuf {
    manifest
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn print_row(pin: &GitPin, verdict: &Verdict) {
    let from = pin
        .value
        .as_deref()
        .map_or_else(|| "(floating)".to_owned(), |v| v.chars().take(12).collect());
    let at = format!("{} [{}]", pin.package, pin.manifest.display());
    match verdict {
        Verdict::Current => println!("ok         {at}  {from}"),
        Verdict::Floating => println!("floating   {at}"),
        Verdict::Stale { to, why } => {
            let new: String = to.value.chars().take(12).collect();
            println!("STALE      {at}  {from} -> {new}  ({why})");
        }
        Verdict::Held { why } => println!("held       {at}  {from}  ({why})"),
        Verdict::Unreachable { detail } => println!("UNREACHABLE {at}  {detail}"),
        Verdict::UnreleasedBasis { fix } => println!("UNRELEASED  {at}  {from}  ({fix})"),
        Verdict::RetiredOrg { org } => {
            println!("RETIRED     {at}  (github.com/{org} is retired; repoint the pin at its successor repository and pin it by tag)");
        }
        Verdict::Skipped { why } => println!("skipped    {at}  ({why})"),
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    if args.first().is_some_and(|v| *v == "commit") && caretaker_datasource::fleet_commit::fleet_managed(dir)
    {
        return caretaker_datasource::fleet_commit::signed_commit(dir, &args[1..]);
    }
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The repository root containing `manifest`.
fn toplevel(manifest: &Path) -> Result<PathBuf, String> {
    git(&dir_of(manifest), &["rev-parse", "--show-toplevel"]).map(PathBuf::from)
}

/// Refuse to commit on top of someone's staged work: a `fix(deps)` commit must contain the pin
/// update and nothing else, and this tool must not silently take what a person staged.
fn refuse_staged_work(plan: &[(GitPin, Verdict)]) -> Result<(), String> {
    let mut repos = BTreeSet::new();
    for (pin, v) in plan {
        if matches!(v, Verdict::Stale { .. }) {
            repos.insert(toplevel(&pin.manifest)?);
        }
    }
    for repo in repos {
        // `git commit --only <files>` commits the whole of each file, so anything uncommitted in
        // the manifests or the lockfile (staged or not) would ride along under a generated message.
        // Staged changes anywhere in the index are refused too.
        let staged = Command::new("git")
            .current_dir(&repo)
            .args(["diff", "--cached", "--quiet"])
            .status()
            .map_err(|e| e.to_string())?;
        if !staged.success() {
            return Err(format!(
                "{} has staged changes; commit or unstage them first (nothing was modified)",
                repo.display()
            ));
        }
        let mut files: BTreeSet<PathBuf> = BTreeSet::new();
        for (pin, v) in plan {
            if matches!(v, Verdict::Stale { .. }) && toplevel(&pin.manifest)? == repo {
                files.insert(pin.manifest.clone());
                if let Some(dir) = pin.manifest.parent() {
                    files.insert(dir.join("Cargo.lock"));
                }
            }
        }
        let mut cmd = Command::new("git");
        cmd.current_dir(&repo).args(["status", "--porcelain", "--"]);
        cmd.args(&files);
        let out = cmd.output().map_err(|e| e.to_string())?;
        if !out.stdout.is_empty() {
            return Err(format!(
                "{} has uncommitted edits in files this commit would include:\n{}(nothing was modified)",
                repo.display(),
                String::from_utf8_lossy(&out.stdout)
            ));
        }
    }
    Ok(())
}

/// One `fix(deps): …` commit per git repository that had a manifest rewritten, containing only the
/// manifests and the lockfile (`git commit --only`).
fn commit_changes(plan: &[(GitPin, Verdict)], changed: &[PathBuf]) -> Result<(), String> {
    let mut repos: std::collections::BTreeMap<PathBuf, Vec<&PathBuf>> = std::collections::BTreeMap::new();
    for m in changed {
        repos.entry(toplevel(m)?).or_default().push(m);
    }
    for (repo, manifests) in repos {
        let mut lines: Vec<String> = Vec::new();
        let mut names = BTreeSet::new();
        for (pin, v) in plan {
            if let Verdict::Stale { to, .. } = v {
                if manifests.contains(&&pin.manifest) {
                    names.insert(pin.package.clone());
                    let old = pin.value.as_deref().unwrap_or("-");
                    lines.push(format!(
                        "- {}: {} -> {}",
                        pin.package,
                        old.chars().take(12).collect::<String>(),
                        to.value.chars().take(12).collect::<String>()
                    ));
                }
            }
        }
        let names: Vec<String> = names.into_iter().collect();
        let aligned = plan.iter().all(|(pin, v)| {
            !manifests.contains(&&pin.manifest)
                || !matches!(v, Verdict::Stale { .. })
                || matches!(v, Verdict::Stale { why, .. } if why.starts_with("aligned"))
        });
        let subject = if aligned {
            format!("fix(deps): align {} with the rest of the graph", names.join(", "))
        } else if names.len() > 4 {
            format!("fix(deps): bump {} git dependencies to their latest", names.len())
        } else {
            format!("fix(deps): bump {} to latest", names.join(", "))
        };
        lines.sort();
        lines.dedup();
        let message = format!("{subject}\n\n{}\n", lines.join("\n"));

        let mut paths: BTreeSet<String> = BTreeSet::new();
        for m in &manifests {
            paths.insert(m.display().to_string());
            if let Some(lock) = pins::lockfile_for(m, Some(&repo)) {
                paths.insert(lock.display().to_string());
            }
        }
        // A lockfile the repository ignores (a library) is not committed.
        let paths: Vec<String> = paths
            .into_iter()
            .filter(|p| {
                !Command::new("git")
                    .current_dir(&repo)
                    .args(["check-ignore", "-q", "--", p])
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .collect();
        let mut add = vec!["add", "--"];
        add.extend(paths.iter().map(String::as_str));
        git(&repo, &add)?;
        let mut commit = vec!["commit", "-q", "--only", "-m", &message, "--"];
        commit.extend(paths.iter().map(String::as_str));
        git(&repo, &commit)?;
        eprintln!("committed in {}: {subject}", repo.display());
    }
    Ok(())
}
