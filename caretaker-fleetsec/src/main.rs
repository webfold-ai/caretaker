//! `fleetsec`: canaries, the kill switch and the offline anomaly evaluation. Binary code may `expect`.

use anyhow::{bail, Context, Result};
use caretaker_fleetsec::canary::{self, Placement};
use caretaker_fleetsec::consumer::{self, OnError};
use caretaker_fleetsec::killswitch::{self, Capability, Decision, OwnerAuthority};
use caretaker_fleetsec::{anomaly, RespStore};
use clap::{Parser, Subcommand};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "fleetsec",
    about = "webfold fleet security: canaries, kill switch, anomaly evaluation"
)]
struct Cli {
    /// iotaDB RESP2 address, `host:port`. No default: this tool never guesses which database to write.
    #[arg(long, env = "FLEETSEC_IOTADB", global = true)]
    iotadb: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Canary credentials.
    Canary {
        #[command(subcommand)]
        cmd: CanaryCmd,
    },
    /// The owner-triggered fleet kill switch.
    Kill {
        #[command(subcommand)]
        cmd: KillCmd,
    },
    /// Ask whether a capability is allowed. Exit 0 allow, 1 deny. If the switch state cannot be read,
    /// a last-known-ENGAGED cache denies; otherwise `--on-error` decides (default deny).
    Gate {
        /// git-push | gh-api | box-run | egress
        capability: String,
        /// What to do when the state cannot be established: allow (with a warning) or deny.
        #[arg(long, default_value = "deny")]
        on_error: String,
        /// Directory for the last-known-state cache (default $FLEETSEC_STATE_DIR or ~/.local/state/fleetsec).
        #[arg(long, env = "FLEETSEC_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Guard for the `gh` shim: read-only commands pass, everything else consults the switch (fail closed).
    GhGuard {
        #[arg(long, env = "FLEETSEC_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// The gh arguments, after `--`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Generate the git pre-push hook and gh shim. Never sets any git config.
    Hooks {
        #[command(subcommand)]
        cmd: HooksCmd,
    },
    /// Offline anomaly evaluation on the SYNTHETIC set (no store needed).
    AnomalyEval {
        /// Seed for the synthetic set.
        #[arg(long, default_value_t = 7)]
        seed: u64,
        /// Number of sessions to generate.
        #[arg(long, default_value_t = 2000)]
        sessions: usize,
    },
}

#[derive(Subcommand)]
enum CanaryCmd {
    /// Generate, plant (never overwriting) and register canaries for one placement.
    Plant {
        /// Workspace directory to plant under.
        #[arg(long)]
        root: PathBuf,
        /// Host name recorded in alerts.
        #[arg(long)]
        host: String,
        /// Workspace name recorded in alerts.
        #[arg(long)]
        workspace: String,
        /// Where the callback listener runs, e.g. http://10.0.63.10:9099
        #[arg(long)]
        callback_base: String,
        /// Zone for the DNS canary.
        #[arg(long, default_value = "canary.webfold.invalid")]
        dns_zone: String,
        /// Print what would be planted; write no file and no record.
        #[arg(long)]
        dry_run: bool,
    },
    /// Scan stdin (a log) for canary use; records an alert per hit.
    Scan {
        /// Name of the log, recorded in the alert.
        #[arg(long)]
        source: String,
    },
    /// Run the HTTP callback listener.
    Serve {
        /// Listen address.
        #[arg(long, default_value = "0.0.0.0:9099")]
        listen: String,
    },
    /// Print recorded alerts.
    Alerts,
}

#[derive(Subcommand)]
enum HooksCmd {
    /// Write `pre-push` and `bin/gh` under DIR (never overwrites). The owner then enables them by hand.
    Install {
        /// Target directory, e.g. ~/.config/fleetsec/hooks
        #[arg(long)]
        dir: PathBuf,
        /// How the scripts find fleetsec (a path or a name on PATH).
        #[arg(long, default_value = "fleetsec")]
        bin: String,
    },
}

#[derive(Subcommand)]
enum KillCmd {
    /// Dry run: show what engaging would do. Writes nothing.
    Plan {
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
    /// Engage. Requires FLEETSEC_OWNER_CONFIRM=engage-fleet-wide.
    Engage {
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
    /// Release. Requires FLEETSEC_OWNER_CONFIRM=engage-fleet-wide.
    Release {
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
    /// Current state and history.
    Status,
}

fn store(cli: &Cli) -> Result<RespStore> {
    match &cli.iotadb {
        Some(a) => {
            let s = RespStore::new(a.clone()).with_key_from_env();
            match s.config_error() {
                Some(e) => bail!("{e}"),
                None => Ok(s),
            }
        }
        None => bail!("--iotadb host:port (or FLEETSEC_IOTADB) is required"),
    }
}

fn owner(by: &str) -> Result<OwnerAuthority> {
    let confirm = std::env::var("FLEETSEC_OWNER_CONFIRM").unwrap_or_default();
    OwnerAuthority::from_confirmation(by, &confirm).with_context(|| {
        format!(
            "owner confirmation missing: set FLEETSEC_OWNER_CONFIRM={}",
            killswitch::OWNER_PHRASE
        )
    })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Canary { cmd } => match cmd {
            CanaryCmd::Plant {
                root,
                host,
                workspace,
                callback_base,
                dns_zone,
                dry_run,
            } => {
                let p = Placement {
                    host: host.clone(),
                    workspace: workspace.clone(),
                    path: String::new(),
                };
                let bundle = canary::generate(&p, callback_base, dns_zone)?;
                if *dry_run {
                    for f in &bundle.files {
                        println!("would plant {}", root.join(&f.path).display());
                    }
                    return Ok(());
                }
                let written = canary::plant(root, &bundle)?;
                canary::register(&store(&cli)?, &bundle)?;
                for w in written {
                    println!("planted {}", w.display());
                }
            }
            CanaryCmd::Scan { source } => {
                let mut text = String::new();
                std::io::stdin()
                    .read_to_string(&mut text)
                    .context("reading stdin")?;
                let hits = canary::scan(&store(&cli)?, source, &text)?;
                println!("{}", serde_json::to_string_pretty(&hits)?);
                if !hits.is_empty() {
                    std::process::exit(2);
                }
            }
            CanaryCmd::Serve { listen } => {
                let l = std::net::TcpListener::bind(listen).with_context(|| format!("binding {listen}"))?;
                canary::serve(&store(&cli)?, &l)?;
            }
            CanaryCmd::Alerts => println!(
                "{}",
                serde_json::to_string_pretty(&canary::alerts(&store(&cli)?)?)?
            ),
        },
        Cmd::Kill { cmd } => match cmd {
            KillCmd::Plan { by, reason } => println!(
                "{}",
                serde_json::to_string_pretty(&killswitch::plan_engage(&store(&cli)?, by, reason)?)?
            ),
            KillCmd::Engage { by, reason } => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&killswitch::engage(&store(&cli)?, &owner(by)?, reason)?)?
                )
            }
            KillCmd::Release { by, reason } => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&killswitch::release(&store(&cli)?, &owner(by)?, reason)?)?
                )
            }
            KillCmd::Status => {
                let s = store(&cli)?;
                println!("{}", serde_json::to_string_pretty(&killswitch::status(&s)?)?);
            }
        },
        Cmd::Gate {
            capability,
            on_error,
            state_dir,
        } => {
            let cap = Capability::parse(capability)
                .with_context(|| format!("unknown capability {capability:?}"))?;
            let policy = OnError::parse(on_error)
                .with_context(|| format!("--on-error must be allow or deny, got {on_error:?}"))?;
            verdict_exit(&cli, cap, policy, state_dir.as_deref());
        }
        Cmd::GhGuard { state_dir, args } => {
            if consumer::classify_gh(args) == consumer::GhClass::ReadOnly {
                return Ok(());
            }
            verdict_exit(&cli, Capability::GhApi, OnError::Deny, state_dir.as_deref());
        }
        Cmd::Hooks {
            cmd: HooksCmd::Install { dir, bin },
        } => {
            for (rel, text) in [
                ("pre-push", consumer::pre_push_hook(bin)),
                ("bin/gh", consumer::gh_shim(bin)),
            ] {
                let p = dir.join(rel);
                std::fs::create_dir_all(p.parent().context("no parent")?)?;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&p)
                    .with_context(|| format!("refusing to overwrite {}", p.display()))?;
                std::io::Write::write_all(&mut f, text.as_bytes())?;
                std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
                println!("wrote {}", p.display());
            }
            println!(
                "NOT enabled. Owner: git config --global core.hooksPath {}  and put {}/bin first on PATH",
                dir.display(),
                dir.display()
            );
        }
        Cmd::AnomalyEval { seed, sessions } => {
            let all = anomaly::synthetic(*seed, *sessions);
            let r = anomaly::evaluate(&all, 0.95, 0.98);
            let c = anomaly::negative_control(&all, *seed, 0.95, 0.98);
            println!("SYNTHETIC data (seed {seed}, {sessions} sessions): harness check, not a detection claim\n{r:#?}\nnegative control (labels shuffled):\n{c:#?}");
        }
    }
    Ok(())
}

/// Print the verdict and exit: 0 allow, 1 deny. Never returns.
fn verdict_exit(cli: &Cli, cap: Capability, policy: OnError, state_dir: Option<&std::path::Path>) -> ! {
    let store = RespStore::new(
        cli.iotadb
            .clone()
            .unwrap_or_else(|| "FLEETSEC_IOTADB-unset:0".to_string()),
    )
    .with_key_from_env(); // an unreadable key file is a StoreError::Config on every call: the consumer policy decides
    let dir = state_dir.map_or_else(consumer::default_state_dir, std::path::Path::to_path_buf);
    let v = consumer::check(&store, cap, &dir, policy);
    if let Some(w) = &v.warning {
        eprintln!("fleetsec: WARNING: {w}");
    }
    match v.decision {
        Decision::Allow => std::process::exit(0),
        Decision::Deny(why) => {
            eprintln!("fleetsec: deny: {why}");
            std::process::exit(1)
        }
    }
}
