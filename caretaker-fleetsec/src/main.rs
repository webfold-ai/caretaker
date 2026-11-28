//! `fleetsec`: canaries, the kill switch and the offline anomaly evaluation. Binary code may `expect`.

use anyhow::{bail, Context, Result};
use caretaker_fleetsec::canary::{self, Placement};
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
    /// Ask whether a capability is allowed (exit 0 allow, 1 deny; unknown state denies).
    Gate {
        /// git-push | gh-api | box-run | egress
        capability: String,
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
        Some(a) => Ok(RespStore::new(a.clone())),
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
        Cmd::Gate { capability } => {
            let cap = Capability::parse(capability)
                .with_context(|| format!("unknown capability {capability:?}"))?;
            match killswitch::gate(&store(&cli)?, cap) {
                Decision::Allow => println!("allow"),
                Decision::Deny(why) => {
                    eprintln!("deny: {why}");
                    std::process::exit(1);
                }
            }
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
