//! `caretakerctl model-check` — the everystate model-check gate over caretaker's own state
//! machines (Orca item 129, Operately rust-native-tla-diagram-EUgaWRUIqQHFbrVNUePqpS).
//!
//! For every machine in `caretaker_verification::model_diagram` (the verify-gate evidence
//! lifecycle, the merge-candidate lifecycle and the shared remediation lifecycle) this command
//!
//! 1. emits the TLA+ module and TLC config from the same model the Mermaid/dot diagrams render —
//!    ONE source of truth — plus the diagrams themselves, into `--out` (default
//!    `.caretaker/model-check/`),
//! 2. runs everystate's checks over the emitted spec, one check per child process (everystate
//!    allows one check per process; the child is this same binary under a hidden subcommand),
//! 3. writes a receipt naming what was checked and the verdict.
//!
//! A violation or a check error is a non-zero exit, never a prose warning: the gate fails the
//! way `cargo-slot` gates a build.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use caretaker_verification::model_diagram::{self, check};

/// Arguments of `caretakerctl model-check`.
#[derive(Debug, clap::Args)]
pub struct ModelCheckArgs {
    /// Machines to check (repeatable: `verify_gate`, `merge_candidate`, `remediation`).
    /// Default: every registered machine.
    #[arg(long)]
    machine: Vec<String>,
    /// Check an external TLA+ module instead of the registered machines (mutation testing,
    /// third-party specs). The module's `<Name>.cfg` beside it is picked up automatically.
    #[arg(long)]
    spec: Option<PathBuf>,
    /// Explicit config for `--spec` when it is not beside the module.
    #[arg(long, requires = "spec")]
    cfg: Option<PathBuf>,
    /// Directory for the emitted specs, diagrams and receipts.
    #[arg(long, default_value = ".caretaker/model-check")]
    out: PathBuf,
    /// Emit the specs, configs and diagrams without checking (the CI dry-run face).
    #[arg(long)]
    emit_only: bool,
    /// Print the receipts as one JSON array on stdout (in addition to the receipt files).
    #[arg(long)]
    json: bool,
}

/// One emitted-and-checked machine, as the command reports it.
#[derive(Debug, Serialize)]
struct MachineReceipt {
    machine: String,
    /// Where the emitted module lives, relative to where the command ran.
    spec: String,
    verdict: &'static str,
    exit_code: i32,
    receipt: check::CheckReceipt,
}

/// `caretakerctl model-check` entry point.
pub fn run(args: ModelCheckArgs) -> Result<()> {
    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("creating output directory {}", args.out.display()))?;

    let jobs: Vec<(String, PathBuf, Option<PathBuf>, Vec<String>)> = if let Some(spec) = &args.spec {
        // One external module: the mutation-testing / third-party-spec face.
        let spec = absolute(spec);
        let cfg = args.cfg.as_ref().map(|c| absolute(c)).or_else(|| {
            let sibling = spec.with_extension("cfg");
            sibling.is_file().then_some(sibling)
        });
        vec![("spec".to_owned(), spec, cfg, Vec::new())]
    } else {
        let names = if args.machine.is_empty() {
            model_diagram::MACHINES
                .iter()
                .map(|m| m.name.to_owned())
                .collect()
        } else {
            args.machine.clone()
        };
        let mut jobs = Vec::with_capacity(names.len());
        for name in &names {
            let Some(machine) = model_diagram::machine(name) else {
                bail!(
                    "no machine named {name}; registered machines: {}",
                    model_diagram::MACHINES
                        .iter()
                        .map(|m| m.name)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            };
            let directory = args.out.join(machine.name);
            let spec = write_machine(machine, &directory)?;
            let cfg_path = directory.join(format!("{}.cfg", machine.module));
            jobs.push((
                machine.name.to_owned(),
                spec,
                Some(cfg_path),
                machine.invariant_names().iter().map(|s| s.to_string()).collect(),
            ));
        }
        jobs
    };

    if args.emit_only {
        for (name, spec, _, _) in &jobs {
            println!("emit-only: {} → {}", name, spec.display());
        }
        println!("emit-only: {} module(s) written, nothing checked", jobs.len());
        return Ok(());
    }

    let exe = std::env::current_exe().context("resolving the caretakerctl binary")?;
    let mut receipts = Vec::with_capacity(jobs.len());
    let mut failed = false;
    for (name, spec, cfg, invariants) in &jobs {
        let spec_digest = check::file_digest(spec).with_context(|| format!("reading {}", spec.display()))?;
        let cfg_digest = match cfg {
            Some(path) => {
                Some(check::file_digest(path).with_context(|| format!("reading {}", path.display()))?)
            }
            None => None,
        };
        let (exit_code, stdout) = spawn_child(&exe, spec, cfg.as_deref())?;
        let receipt = check::receipt_from_child(
            name,
            spec,
            spec_digest,
            cfg_digest,
            invariants.clone(),
            exit_code,
            &stdout,
        );
        let verdict_word = match receipt.verdict {
            check::Verdict::Passed => "passed",
            check::Verdict::Violated => "violated",
            check::Verdict::Error => "error",
        };
        if receipt.verdict != check::Verdict::Passed {
            failed = true;
        }
        let counts = receipt
            .states_distinct
            .map(|distinct| format!(", {distinct} distinct states"))
            .unwrap_or_default();
        println!(
            "{name}: {verdict_word} (exit {}{}), receipt at {}",
            receipt.exit_code,
            counts,
            receipt_path(&args.out, name).display()
        );
        if let Some(violated) = &receipt.violated {
            println!("{name}: invariant {violated} is violated");
        }
        receipts.push(MachineReceipt {
            machine: name.clone(),
            spec: spec.display().to_string(),
            verdict: verdict_word,
            exit_code: receipt.exit_code,
            receipt,
        });
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&receipts)?);
    }

    // The receipt file for a machine is written after its verdict is known; write them all now,
    // byte-deterministically (no timestamps: the same spec checked twice yields the same receipt).
    for entry in &receipts {
        let path = receipt_path(&args.out, &entry.machine);
        std::fs::write(&path, serde_json::to_string_pretty(&entry.receipt)? + "\n")
            .with_context(|| format!("writing receipt {}", path.display()))?;
    }

    if failed {
        bail!("model_check failed: a spec that could not be checked is a failed gate");
    }
    Ok(())
}

/// The hidden child: exactly one everystate check in this process, then exit with its code.
pub fn run_child(spec: &Path, config: Option<&Path>) -> Result<()> {
    let mut extra = vec![spec.display().to_string()];
    if let Some(config) = config {
        extra.push("-config".to_owned());
        extra.push(config.display().to_string());
    }
    let code = check::run_one_check_in_process(&extra);
    std::process::exit(code);
}

/// Emit one machine's projections into `directory`: the TLA+ module, the TLC config, and the
/// two diagrams, all rendered from the same model. Returns the module path.
fn write_machine(
    machine: &caretaker_verification::model_diagram::StateMachine,
    directory: &Path,
) -> Result<PathBuf> {
    std::fs::create_dir_all(directory).with_context(|| format!("creating {}", directory.display()))?;
    let module = directory.join(format!("{}.tla", machine.module));
    std::fs::write(&module, model_diagram::render_tla(machine))
        .with_context(|| format!("writing {}", module.display()))?;
    let cfg = directory.join(format!("{}.cfg", machine.module));
    std::fs::write(&cfg, model_diagram::render_cfg(machine))
        .with_context(|| format!("writing {}", cfg.display()))?;
    let mermaid = directory.join(format!("{}.mermaid", machine.module));
    std::fs::write(&mermaid, model_diagram::render_mermaid(machine))
        .with_context(|| format!("writing {}", mermaid.display()))?;
    let dot = directory.join(format!("{}.dot", machine.module));
    std::fs::write(&dot, model_diagram::render_dot(machine))
        .with_context(|| format!("writing {}", dot.display()))?;
    Ok(module)
}

/// Spawn the hidden child: one everystate check in one process. Returns (exit code, stdout).
fn spawn_child(exe: &Path, spec: &Path, cfg: Option<&Path>) -> Result<(i32, String)> {
    let mut command = Command::new(exe);
    command.arg(check::CHILD_SUBCOMMAND).arg(spec);
    if let Some(cfg) = cfg {
        // Only the external-spec face carries an explicit cfg path; a module's own sibling cfg
        // is found by convention, as TLC finds it.
        if spec.parent() != cfg.parent() {
            command.arg("--config").arg(cfg);
        }
    }
    let output = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("running the model-check child for {}", spec.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let exit_code = output.status.code().unwrap_or(-1);
    if exit_code != 0 && !String::from_utf8_lossy(&output.stderr).trim().is_empty() {
        eprintln!(
            "model-check child stderr ({}):\n{}",
            spec.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok((exit_code, stdout))
}

fn receipt_path(out: &Path, machine: &str) -> PathBuf {
    out.join(format!("{machine}-receipt.json"))
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    }
}
