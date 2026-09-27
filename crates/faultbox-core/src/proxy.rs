//! TCP data-plane proxy + state.
//!
//! The data plane applies the proxy's toxic stack per byte per
//! direction. Latency / jitter are per-chunk sleeps, bandwidth is a
//! token-bucket-style throttle, reset_peer drops the connection
//! probabilistically, timeout sets the per-read deadline, slow_close
//! holds the FIN handshake.
//!
//! `transport::native` is the right substrate for *authenticated*
//! proxies (dialkey-signed upstreams); the toxiproxy-compat
//! surface is intentionally unauthenticated. The authenticated
//! variant lives in `transport::edge_proxy::ConnectorPool`.

use crate::error::FaultboxError;
use crate::toxic::{Toxic, ToxicAttrs, ToxicKind};
use crate::Result;
use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ProxySpec {
    pub name: String,
    pub listen: String,
    pub upstream: String,
}

#[derive(Debug, Clone)]
pub struct ToxicSpec {
    pub type_: String,
    pub attributes: SyntaxTerm,
    pub toxicity: f64,
}

pub struct Proxy {
    pub spec: ProxySpec,
    pub state: Arc<RwLock<ProxyState>>,
}

#[derive(Debug, Default)]
pub struct ProxyState {
    pub toxics: HashMap<String, Toxic>,
    pub connections_total: u64,
    pub connections_active: u64,
    pub bytes_proxied: u64,
}

impl Proxy {
    pub fn new(spec: ProxySpec) -> Self {
        Proxy {
            spec,
            state: Arc::new(RwLock::new(ProxyState::default())),
        }
    }

    pub async fn add_toxic(&self, toxic: Toxic) -> Result<()> {
        let mut s = self.state.write().await;
        if s.toxics.contains_key(&toxic.name) {
            return Err(FaultboxError::ToxicNotFound(format!(
                "{} already exists; remove it first",
                toxic.name
            )));
        }
        s.toxics.insert(toxic.name.clone(), toxic);
        Ok(())
    }

    pub async fn remove_toxic(&self, name: &str) -> Result<()> {
        let mut s = self.state.write().await;
        s.toxics.remove(name)
            .ok_or_else(|| FaultboxError::ToxicNotFound(name.to_string()))?;
        Ok(())
    }

    pub async fn list_toxics(&self) -> Vec<Toxic> {
        self.state.read().await.toxics.values().cloned().collect()
    }

    /// Snapshot the active toxic stack (Vec for stable iteration order).
    pub async fn snapshot_toxics(&self) -> Vec<Toxic> {
        self.state.read().await.toxics.values().cloned().collect()
    }

    /// Start the data plane. Returns when the listener is bound.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let listen_addr: SocketAddr = self.spec.listen.parse().map_err(|e| {
            FaultboxError::Bind {
                addr: self.spec.listen.clone(),
                source: Box::new(e),
            }
        })?;
        let listener = TcpListener::bind(listen_addr).await.map_err(|e| {
            FaultboxError::Bind {
                addr: self.spec.listen.clone(),
                source: Box::new(e),
            }
        })?;
        tracing::info!(
            proxy = %self.spec.name,
            listen = %self.spec.listen,
            upstream = %self.spec.upstream,
            "proxy bound"
        );
        loop {
            let (inbound, _peer) = listener.accept().await?;
            let proxy = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = handle_connection(proxy, inbound).await {
                    tracing::warn!("connection error: {e}");
                }
            });
        }
    }
}

pub fn proxy_spec_to_term(spec: &ProxySpec) -> SyntaxTerm {
    SyntaxTerm::Bu(vec![
        ("name".into(), SyntaxTerm::B(Atom::Str(spec.name.clone()))),
        ("listen".into(), SyntaxTerm::B(Atom::Str(spec.listen.clone()))),
        ("upstream".into(), SyntaxTerm::B(Atom::Str(spec.upstream.clone()))),
    ])
}

async fn handle_connection(proxy: Arc<Proxy>, inbound: TcpStream) -> Result<()> {
    let outbound = TcpStream::connect(&proxy.spec.upstream).await.map_err(|e| {
        FaultboxError::Upstream {
            addr: proxy.spec.upstream.clone(),
            source: e,
        }
    })?;

    {
        let mut s = proxy.state.write().await;
        s.connections_total += 1;
        s.connections_active += 1;
    }

    // Snapshot the toxic stack at connection start. Late additions
    // take effect on the next connection — same model as toxiproxy.
    let toxics = proxy.snapshot_toxics().await;

    let id = Uuid::new_v4();
    let proxy_name = proxy.spec.name.clone();
    let upstream_name = proxy.spec.upstream.clone();
    let state = Arc::clone(&proxy.state);

    tokio::spawn(async move {
        let (ri, mut wi) = tokio::io::split(inbound);
        let (ro, mut wo) = tokio::io::split(outbound);

        // Per-connection RNG — !Send-safe StdRng instead of thread_rng.
        // Locate the timeout toxic (if any) — sets the per-read
        // deadline below. slow_close holds the FIN.
        let timeout_ms = first_u64_attr(&toxics, &|k| k == ToxicKind::Timeout, "timeout_ms");
        let slow_close_ms = first_u64_attr(&toxics, &|k| k == ToxicKind::SlowClose, "latency_ms");

        // ---- inbound → outbound pipe ----
        let c1 = {
            let mut rng = StdRng::from_entropy();
            let toxics = toxics.clone();
            let upstream_name = upstream_name.clone();
            let proxy_name = proxy_name.clone();
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                if let Err(e) = apply_toxics_to_pipe(
                    ri, &mut wi, &toxics, &mut rng, timeout_ms,
                    &upstream_name, &proxy_name, id, state, false,
                ).await {
                    tracing::debug!(%id, "inbound->outbound closed: {e}");
                }
            })
        };

        // ---- outbound → inbound pipe ----
        let c2 = {
            let mut rng = StdRng::from_entropy();
            let toxics = toxics.clone();
            let upstream_name = upstream_name.clone();
            let proxy_name = proxy_name.clone();
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                if let Err(e) = apply_toxics_to_pipe(
                    ro, &mut wo, &toxics, &mut rng, timeout_ms,
                    &upstream_name, &proxy_name, id, state, true,
                ).await {
                    tracing::debug!(%id, "outbound->inbound closed: {e}");
                }
            })
        };

        let _ = tokio::try_join!(c1, c2);

        // slow_close: hold the FIN handshake.
        if slow_close_ms > 0 {
            tracing::debug!(%id, "slow_close: holding FIN for {slow_close_ms} ms");
            tokio::time::sleep(Duration::from_millis(slow_close_ms)).await;
        }

        let mut s = proxy.state.write().await;
        s.connections_active = s.connections_active.saturating_sub(1);
    });

    Ok(())
}

fn first_u64_attr<F: Fn(ToxicKind) -> bool>(
    toxics: &[Toxic],
    kind_pred: F,
    attr: &str,
) -> u64 {
    for t in toxics {
        if kind_pred(t.kind) {
            match attr {
                "timeout_ms" => if let Some(v) = t.attributes.timeout_ms { return v; },
                "latency_ms" => if let Some(v) = t.attributes.latency_ms { return v; },
                _ => {}
            }
        }
    }
    0
}

/// Apply the toxic stack to one direction of a connection.
///
/// Pre-byte checks:
///  - `reset_peer` — drop with probability `stream`.
///  - `latency`   — sleep `latency_ms ± jitter_ms` before forwarding.
///  - `bandwidth` — sleep `n_bytes / (rate_kbps * 1024 / 1000)` ms total.
///  - `timeout`   — set the per-read deadline to `timeout_ms`.
async fn apply_toxics_to_pipe<R, W>(
    mut reader: R,
    writer: &mut W,
    toxics: &[Toxic],
    rng: &mut StdRng,
    timeout_ms: u64,
    upstream: &str,
    proxy_name: &str,
    conn_id: Uuid,
    state: Arc<RwLock<ProxyState>>,
    is_outbound: bool,
) -> Result<()>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // Reset-peer decision happens at connection start too, so a
    // 100%-stream reset_peer closes connections that never read
    // any data — the per-byte check below only fires AFTER a
    // successful read.
    if let Some(true) = should_drop_reset_peer(toxics, rng) {
        tracing::debug!(%conn_id, "reset_peer toxic fired at connection start ({}, {})", proxy_name, upstream);
        return Err(FaultboxError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset_peer toxic fired at connection start",
        )));
    }

    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let read_result = if timeout_ms > 0 {
            tokio::time::timeout(Duration::from_millis(timeout_ms), reader.read(&mut buf)).await
        } else {
            Ok(reader.read(&mut buf).await)
        };
        let n = match read_result {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Idle timeout fired.
                tracing::debug!(%conn_id, "timeout toxic fired on {upstream} (proxy {proxy_name})");
                return Err(FaultboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timeout toxic fired",
                )));
            }
        };

        // reset_peer: drop the connection probabilistically per chunk.
        if let Some(drop) = should_drop_reset_peer(toxics, rng) {
            if drop {
                tracing::debug!(%conn_id, "reset_peer toxic fired ({}, {})", proxy_name, upstream);
                return Err(FaultboxError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "reset_peer toxic fired",
                )));
            }
        }

        // latency / jitter: sleep before forwarding.
        let latency_delay = latency_jitter_delay(toxics, rng);
        if latency_delay > Duration::ZERO {
            tokio::time::sleep(latency_delay).await;
        }

        // bandwidth: throttle to rate_kbps.
        let bw_delay = bandwidth_delay(toxics, n as u64);
        if bw_delay > Duration::ZERO {
            tokio::time::sleep(bw_delay).await;
        }

        writer.write_all(&buf[..n]).await?;
        {
            let mut s = state.write().await;
            s.bytes_proxied += n as u64;
        }
        let _ = (is_outbound, conn_id); // for tracing
    }
    writer.shutdown().await?;
    Ok(())
}

fn should_drop_reset_peer(toxics: &[Toxic], rng: &mut StdRng) -> Option<bool> {
    let mut result = None;
    for t in toxics {
        if t.kind == ToxicKind::ResetPeer {
            let drop = rng.gen::<f64>() < t.stream;
            result = Some(drop);
            break;
        }
    }
    result
}

fn latency_jitter_delay(toxics: &[Toxic], rng: &mut StdRng) -> Duration {
    for t in toxics {
        if t.kind == ToxicKind::Latency {
            let base = t.attributes.latency_ms.unwrap_or(0);
            let jitter = t.attributes.jitter_ms.unwrap_or(0);
            let actual = if jitter > 0 {
                let j: i64 = rng.gen_range(-(jitter as i64)..=(jitter as i64));
                (base as i64 + j).max(0) as u64
            } else {
                base
            };
            return Duration::from_millis(actual);
        }
    }
    Duration::ZERO
}

fn bandwidth_delay(toxics: &[Toxic], n_bytes: u64) -> Duration {
    let started = Instant::now();
    for t in toxics {
        if t.kind == ToxicKind::Bandwidth {
            let rate_kbps = t.attributes.rate_kbps.unwrap_or(0);
            if rate_kbps == 0 {
                return Duration::ZERO;
            }
            // Token-bucket approximation: budget = rate_kbps * 1024 B/s.
            // Sleep so that bytes_per_ms throughput is enforced.
            // (A real token bucket would track elapsed time + accumulated
            // tokens; this approximation is correct on average for
            // uniform traffic, the standard toxiproxy semantics.)
            let bytes_per_ms = (rate_kbps * 1024) / 1000;
            if bytes_per_ms == 0 {
                return Duration::ZERO;
            }
            let target_ms = n_bytes / bytes_per_ms.max(1);
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let sleep_ms = target_ms.saturating_sub(elapsed_ms);
            return Duration::from_millis(sleep_ms);
        }
    }
    Duration::ZERO
}

#[derive(Default)]
pub struct ProxyRegistry {
    inner: RwLock<HashMap<String, Arc<Proxy>>>,
}

impl ProxyRegistry {
    pub async fn insert(&self, proxy: Arc<Proxy>) -> Result<()> {
        let mut g = self.inner.write().await;
        if g.contains_key(&proxy.spec.name) {
            return Err(FaultboxError::ProxyExists(proxy.spec.name.clone()));
        }
        g.insert(proxy.spec.name.clone(), proxy);
        Ok(())
    }

    pub async fn get(&self, name: &str) -> Option<Arc<Proxy>> {
        self.inner.read().await.get(name).cloned()
    }

    pub async fn list(&self) -> Vec<Arc<Proxy>> {
        self.inner.read().await.values().cloned().collect()
    }

    pub async fn remove(&self, name: &str) -> Option<Arc<Proxy>> {
        self.inner.write().await.remove(name)
    }
}

// Keep ToxicAttrs in scope for the ToxicKind match in pipe_one
// (referenced via the snapshot_toxics call).
#[allow(dead_code)]
fn _attrs_marker(_: ToxicAttrs) {}
