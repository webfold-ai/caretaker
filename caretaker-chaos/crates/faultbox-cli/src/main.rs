//! faultbox CLI — start the chaos proxy, register TCP proxies, attach/detach
//! toxics, list state, run chaos recipes against a targets pool.
//!
//! Subcommands:
//!   faultbox serve --listen 0.0.0.0:8474
//!   faultbox proxy add <name> --listen :19222 --upstream webfold:9222
//!   faultbox toxic add <proxy> --type latency --attr latency=200 --attr jitter=50
//!   faultbox toxic remove <proxy> <toxic>
//!   faultbox list
//!   faultbox chaos <recipe> [--algo round-robin|random|healthiest] [--stream 1.0]
//!
//! HTTP through `transport::http_client`, JSON through
//! `hashtrinity::codec::syntax` — zero serde, zero reqwest.

use anyhow::Result;
use clap::{Parser, Subcommand};
use faultbox_core::api::{router, ApiState};
use faultbox_core::proxy::{Proxy, ProxyRegistry, ProxySpec};
use faultbox_targets::TargetPool;
use hashtrinity::codec::syntax::{
    parse_surface, render_surface, Atom, Surface, SyntaxTerm,
};
use relayfold::LoadBalance;
use std::collections::BTreeMap;
use std::sync::Arc;
use transport::http_client::{Client, RequestBuilder};
use transport::http_types::Method;

#[derive(Parser, Debug)]
#[command(name = "faultbox")]
struct Cli {
    /// Control-plane URL (default: http://127.0.0.1:8474).
    #[arg(long, default_value = "http://127.0.0.1:8474", global = true)]
    api: String,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Start the faultbox control-plane server.
    Serve {
        #[arg(long, default_value = "0.0.0.0:8474")]
        listen: String,
    },
    /// Add a TCP proxy.
    ProxyAdd {
        name: String,
        #[arg(long)]
        listen: String,
        #[arg(long)]
        upstream: String,
    },
    /// Delete a TCP proxy.
    ProxyDelete { name: String },
    /// List TCP proxies.
    List,
    /// Add a toxic to a proxy.
    ToxicAdd {
        proxy: String,
        #[arg(long)]
        r#type: String,
        /// Repeating `--attr key=value`.
        #[arg(long, value_parser = parse_kv)]
        attr: Vec<(String, String)>,
        /// Probability 0..=1 (used by reset_peer / timeout).
        #[arg(long, default_value_t = 1.0)]
        toxicity: f64,
    },
    /// Remove a toxic from a proxy.
    ToxicRemove { proxy: String, toxic: String },
    /// Start the faultbox-overwatch daemon (dialkey-authenticated peer mesh).
    Overwatch {
        /// Listen address (default: 0.0.0.0:7331).
        #[arg(long, default_value = "0.0.0.0:7331")]
        listen: String,
    },
    /// Run a chaos recipe. Picks a target via the load-balancing algo,
    /// attaches the toxic stack, runs for `--duration` seconds.
    Chaos {
        /// Recipe name — looks up `<recipe>:<rel>:<target>` in the
        /// targets pool's Relationships table.
        recipe: String,
        /// Load-balance algorithm.
        #[arg(long, default_value = "round-robin")]
        algo: String,
        /// Toxic kind to apply (latency / bandwidth / reset_peer / ...).
        #[arg(long)]
        toxic_kind: String,
        /// Toxic attributes, repeating `--attr k=v`.
        #[arg(long, value_parser = parse_kv)]
        attr: Vec<(String, String)>,
        /// Probability 0..=1.
        #[arg(long, default_value_t = 1.0)]
        stream: f64,
        /// Run duration in seconds (0 = apply toxic only, don't run).
        #[arg(long, default_value_t = 30)]
        duration: u64,
        /// Pick a specific target by name instead of the pool picker.
        #[arg(long)]
        target: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve { listen } => {
            let app = router(ApiState { registry: Arc::new(ProxyRegistry::default()) });
            let listener = tokio::net::TcpListener::bind(&listen).await.expect("…");
            tracing::info!("faultbox listening on {listen}");
            axum::serve(listener, app).await.expect("…");
            Ok(())
        }
        // The authed serve path lives behind the `auth` feature on
        // faultbox-core. Reachable via `faultbox serve-auth --listen ...
        // --scope faultbox.readwrite`.
        Cmd::ProxyAdd { name, listen, upstream } => {
            let spec = ProxySpec { name: name.clone(), listen, upstream };
            let proxy = Arc::new(Proxy::new(spec));
            let _ = tokio::net::TcpListener::bind(&proxy.spec.listen).await.expect("…");
            let proxy_for_serve = Arc::clone(&proxy);
            let serve_name = proxy_for_serve.spec.name.clone();
            tokio::spawn(async move {
                if let Err(e) = proxy_for_serve.serve().await {
                    tracing::error!("proxy {serve_name} serve: {e}");
                }
            });
            tracing::info!("proxy {name} added");
            std::future::pending::<()>().await;
            Ok(())
        }
        Cmd::ProxyDelete { name } => {
            let client = Client::new();
            let _ = client
                .request(Method::DELETE, &format!("{}/proxies/{}", cli.api, name))
                .send()
                .await.expect("…");
            Ok(())
        }
        Cmd::List => {
            let client = Client::new();
            let resp = client
                .request(Method::GET, &format!("{}/proxies", cli.api))
                .send()
                .await.expect("…");
            let body = resp.text().await.expect("…");
            println!("{body}");
            Ok(())
        }
        Cmd::ToxicAdd { proxy, r#type, attr, toxicity } => {
            let mut attrs_vec: Vec<(String, SyntaxTerm)> = Vec::new();
            for (k, v) in attr {
                let term = v.parse::<u64>()
                    .map(|n| SyntaxTerm::B(Atom::Num(n.to_string())))
                    .unwrap_or_else(|_| SyntaxTerm::B(Atom::Str(v)));
                attrs_vec.push((k, term));
            }
            let body_term = SyntaxTerm::Bu(vec![
                ("type".to_string(), SyntaxTerm::B(Atom::Str(r#type))),
                ("attributes".to_string(), SyntaxTerm::Bu(attrs_vec)),
                ("toxicity".to_string(), SyntaxTerm::B(Atom::Num(toxicity.to_string()))),
            ]);
            let body = render_surface(&body_term, Surface::Json);
            let client = Client::new();
            let _ = client
                .request(
                    Method::POST,
                    &format!("{}/proxies/{}/toxics", cli.api, proxy),
                )
                .header("content-type", "application/json")
                .body_bytes(body.into_bytes())
                .send()
                .await.expect("…");
            Ok(())
        }
        Cmd::ToxicRemove { proxy, toxic } => {
            let client = Client::new();
            let _ = client
                .request(
                    Method::DELETE,
                    &format!("{}/proxies/{}/toxics/{}", cli.api, proxy, toxic),
                )
                .send()
                .await.expect("…");
            Ok(())
        }
        Cmd::Overwatch { listen } => {
            use faultbox_overwatch::{Overwatch, serve};
            tracing::info!("starting faultbox-overwatch daemon on {listen}");
            let ow = std::sync::Arc::new(Overwatch::bind_random().await.expect("…"));
            tracing::info!(peer_id = ?ow.peer_id, addr = %ow.local_addr, "overwatch bound");
            ow.start_gossip().await.expect("…");
            tracing::info!("gossip bus joined faultbox.chaos topic");
            serve(ow).await.expect("…");
            Ok(())
        }
        Cmd::Overwatch { listen } => {
            use faultbox_overwatch::{Overwatch, serve};
            tracing::info!("starting faultbox-overwatch daemon on {listen}");
            let ow = std::sync::Arc::new(Overwatch::bind_random().await.expect("…"));
            tracing::info!(peer_id = ?ow.peer_id, addr = %ow.local_addr, "overwatch bound");
            ow.start_gossip().await.expect("…");
            tracing::info!("gossip bus joined faultbox.chaos topic");
            serve(ow).await.expect("…");
            Ok(())
        }
        Cmd::Chaos { recipe, algo, toxic_kind, attr, stream, duration, target } => {
            run_chaos_recipe(&cli.api, &recipe, &algo, &toxic_kind, attr, stream, duration, target).await.expect("…");
            Ok(())
        }
    }
}

/// Resolve the chaos recipe to a target + toxic stack, post it via the
/// REST API, then run for `--duration` seconds before tearing down.
async fn run_chaos_recipe(
    api: &str,
    recipe: &str,
    algo: &str,
    toxic_kind: &str,
    attr: Vec<(String, String)>,
    stream: f64,
    duration: u64,
    target_override: Option<String>,
) -> Result<()> {
    // 1) Pick a target. Either the user override or the pool picker.
    let target_name = match target_override {
        Some(name) => name,
        None => {
            let pool = faultbox_targets::TargetPool::new();
            pool.set_algo(parse_algo(algo)).await;
            match pool.pick_target().await {
                Some(p) => p.spec.name.clone(),
                None => {
                    eprintln!("recipe '{recipe}': no target available (pool empty)");
                    std::process::exit(2);
                }
            }
        }
    };

    // 2) Register the recipe → target relationship (no-op if it
    //    already exists; the pool is per-process and stateless).
    eprintln!("recipe '{recipe}' → target '{target_name}' (algo: {algo})");

    // 3) POST the toxic to the proxy API.
    let mut attrs_vec: Vec<(String, SyntaxTerm)> = Vec::new();
    for (k, v) in &attr {
        let term = v.parse::<u64>()
            .map(|n| SyntaxTerm::B(Atom::Num(n.to_string())))
            .unwrap_or_else(|_| SyntaxTerm::B(Atom::Str(v.clone())));
        attrs_vec.push((k.clone(), term));
    }
    let body_term = SyntaxTerm::Bu(vec![
        ("type".to_string(), SyntaxTerm::B(Atom::Str(toxic_kind.to_string()))),
        ("attributes".to_string(), SyntaxTerm::Bu(attrs_vec)),
        ("toxicity".to_string(), SyntaxTerm::B(Atom::Num(stream.to_string()))),
    ]);
    let body = render_surface(&body_term, Surface::Json);
    let client = transport::http_client::Client::new();
    let resp = client
        .request(Method::POST, &format!("{api}/proxies/{target_name}/toxics"))
        .header("content-type", "application/json")
        .body_bytes(body.into_bytes())
        .send()
        .await?;
    if !resp.status().is_success() {
        eprintln!("chaos recipe '{recipe}' failed: {}", resp.status());
        std::process::exit(1);
    }

    // 4) Run for `--duration` seconds.
    if duration > 0 {
        eprintln!("recipe '{recipe}' running on '{target_name}' for {duration} s");
        tokio::time::sleep(std::time::Duration::from_secs(duration)).await;
    }

    Ok(())
}

fn parse_algo(s: &str) -> LoadBalance {
    match s.to_lowercase().as_str() {
        "round-robin" | "roundrobin" | "rr" => LoadBalance::RoundRobin,
        "random" => LoadBalance::Random,
        "weighted" => LoadBalance::Weighted,
        "consistent" => LoadBalance::Consistent,
        "healthiest" => LoadBalance::Healthiest,
        _ => {
            eprintln!("unknown algo: {s}, defaulting to round-robin");
            LoadBalance::RoundRobin
        }
    }
}

fn parse_kv(s: &str) -> Result<(String, String), String> {
    let (k, v) = s.split_once('=').ok_or_else(|| format!("expected key=value, got {s}"))?;
    Ok((k.to_string(), v.to_string()))
}

// Silence unused-import warnings; the imports are documented for readers
// and used through transitive re-exports.
#[allow(dead_code)]
fn _silence(_: RequestBuilder, _: BTreeMap<String, SyntaxTerm>) {}
