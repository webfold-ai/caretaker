//! `faultbox`: run the chaos control plane and drive it from the command line.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use caretaker_chaos::api::{authed_router, router, ApiState};
use caretaker_chaos::auth::RequireApiKey;
use caretaker_chaos::proxy::{Proxy, ProxyRegistry, ProxySpec};
use caretaker_chaos::targets::{Strategy, TargetPool};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

#[derive(Parser, Debug)]
#[command(name = "faultbox", version, about = "TCP chaos proxy and fault injector")]
struct Cli {
    /// Control-plane base URL.
    #[arg(long, default_value = "http://127.0.0.1:8474", global = true)]
    api: String,
    /// Bearer token for an authenticated control plane.
    #[arg(long, env = "FAULTBOX_TOKEN", global = true, hide_env_values = true)]
    token: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the control plane. Bearer auth is on when FAULTBOX_KEYS_PATH and FAULTBOX_SEED are set.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8474")]
        listen: String,
    },
    /// Register a proxy.
    ProxyAdd {
        name: String,
        #[arg(long)]
        listen: String,
        #[arg(long)]
        upstream: String,
    },
    ProxyDelete {
        name: String,
    },
    /// List proxies.
    List,
    /// Attach a toxic to a proxy.
    ToxicAdd {
        proxy: String,
        #[arg(long)]
        r#type: String,
        #[arg(long, value_parser = parse_kv)]
        attr: Vec<(String, String)>,
        #[arg(long, default_value_t = 1.0)]
        toxicity: f64,
    },
    ToxicRemove {
        proxy: String,
        toxic: String,
    },
    /// Attach a toxic to a proxy chosen from the registered ones, hold it for `--duration` seconds, remove it.
    Chaos {
        recipe: String,
        #[arg(long, default_value = "round-robin")]
        algo: Strategy,
        #[arg(long)]
        toxic_kind: String,
        #[arg(long, value_parser = parse_kv)]
        attr: Vec<(String, String)>,
        #[arg(long, default_value_t = 1.0)]
        stream: f64,
        #[arg(long, default_value_t = 30)]
        duration: u64,
        /// Attack this proxy instead of picking one.
        #[arg(long)]
        target: Option<String>,
    },
}

fn parse_kv(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected key=value, got {s}"))
}

fn attrs_json(attr: Vec<(String, String)>) -> Value {
    attr.into_iter()
        .map(|(k, v)| (k, v.parse::<u64>().map_or(Value::String(v), |n| json!(n))))
        .collect::<serde_json::Map<_, _>>()
        .into()
}

struct Api {
    base: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl Api {
    fn req(&self, m: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let r = self
            .http
            .request(m, format!("{}{path}", self.base.trim_end_matches('/')));
        match &self.token {
            Some(t) => r.bearer_auth(t),
            None => r,
        }
    }

    async fn send(&self, r: reqwest::RequestBuilder) -> Result<String> {
        let resp = r.send().await.context("control plane unreachable")?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            bail!("{status}: {body}");
        }
        Ok(body)
    }

    async fn add_toxic(&self, proxy: &str, body: Value) -> Result<Value> {
        let text = self
            .send(
                self.req(reqwest::Method::POST, &format!("/proxies/{proxy}/toxics"))
                    .json(&body),
            )
            .await?;
        Ok(serde_json::from_str(&text)?)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    let api = Api {
        base: cli.api.clone(),
        token: cli.token.clone(),
        http: reqwest::Client::new(),
    };
    match cli.cmd {
        Cmd::Serve { listen } => {
            let state = ApiState::new(
                Arc::new(ProxyRegistry::default()),
                Arc::new(|fut| {
                    tokio::spawn(fut);
                }),
            );
            let require = RequireApiKey::new("chaos".into());
            let app = if require.keys.is_empty() {
                tracing::warn!("no keys loaded (FAULTBOX_KEYS_PATH): the control plane is UNAUTHENTICATED");
                router(state)
            } else {
                authed_router(state, require)
            };
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .with_context(|| format!("bind {listen}"))?;
            tracing::info!("faultbox listening on {listen}");
            axum::serve(listener, app).await?;
        }
        Cmd::ProxyAdd {
            name,
            listen,
            upstream,
        } => {
            let body = json!({"name": name, "listen": listen, "upstream": upstream});
            println!(
                "{}",
                api.send(api.req(reqwest::Method::POST, "/proxies").json(&body))
                    .await?
            );
        }
        Cmd::ProxyDelete { name } => {
            api.send(api.req(reqwest::Method::DELETE, &format!("/proxies/{name}")))
                .await?;
        }
        Cmd::List => println!("{}", api.send(api.req(reqwest::Method::GET, "/proxies")).await?),
        Cmd::ToxicAdd {
            proxy,
            r#type,
            attr,
            toxicity,
        } => {
            let t = api
                .add_toxic(
                    &proxy,
                    json!({"type": r#type, "attributes": attrs_json(attr), "toxicity": toxicity}),
                )
                .await?;
            println!("{t}");
        }
        Cmd::ToxicRemove { proxy, toxic } => {
            api.send(api.req(
                reqwest::Method::DELETE,
                &format!("/proxies/{proxy}/toxics/{toxic}"),
            ))
            .await?;
        }
        Cmd::Chaos {
            recipe,
            algo,
            toxic_kind,
            attr,
            stream,
            duration,
            target,
        } => {
            let target = match target {
                Some(t) => t,
                None => {
                    let listing: Value =
                        serde_json::from_str(&api.send(api.req(reqwest::Method::GET, "/proxies")).await?)?;
                    let pool = TargetPool::new();
                    for p in listing["proxies"].as_array().into_iter().flatten() {
                        let field = |k: &str| p[k].as_str().unwrap_or_default().to_string();
                        pool.add(Arc::new(Proxy::new(ProxySpec {
                            name: field("name"),
                            listen: field("listen"),
                            upstream: field("upstream"),
                        })))
                        .await;
                    }
                    match pool.pick(algo).await {
                        Some(p) => p.spec.name.clone(),
                        None => bail!("recipe '{recipe}': no proxy registered, nothing to attack"),
                    }
                }
            };
            eprintln!("recipe '{recipe}' -> '{target}'");
            let t = api
                .add_toxic(
                    &target,
                    json!({"type": toxic_kind, "attributes": attrs_json(attr), "toxicity": stream}),
                )
                .await?;
            let toxic_name = t["name"]
                .as_str()
                .context("control plane returned no toxic name")?
                .to_string();
            tokio::time::sleep(Duration::from_secs(duration)).await;
            api.send(api.req(
                reqwest::Method::DELETE,
                &format!("/proxies/{target}/toxics/{toxic_name}"),
            ))
            .await?;
            eprintln!("recipe '{recipe}' finished; toxic removed");
        }
    }
    Ok(())
}
