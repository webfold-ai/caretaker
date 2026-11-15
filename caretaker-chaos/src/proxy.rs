//! TCP data-plane proxy and the registry of running proxies.
//!
//! The toxic stack is snapshotted when a connection opens (late additions apply to the next connection,
//! as in toxiproxy). Per chunk and per direction: `reset_peer` drops the connection with probability
//! `stream`, `latency` sleeps `latency ± jitter`, `bandwidth` sleeps `bytes / rate`, `timeout` bounds
//! each read, and `slow_close` holds the connection open after both directions finish.
//!
//! Nothing here spawns a task: [`Proxy::serve_on`] drives every connection inside its own future.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::toxic::{Toxic, ToxicKind};
use crate::{ChaosError, Result};

/// What a proxy listens on and forwards to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub name: String,
    pub listen: String,
    pub upstream: String,
}

/// Connection and byte counters, readable while the proxy runs.
#[derive(Debug, Default)]
pub struct ProxyStats {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    pub bytes_proxied: AtomicU64,
}

/// One proxy: a spec, its toxic stack and its counters.
pub struct Proxy {
    pub spec: ProxySpec,
    pub stats: ProxyStats,
    toxics: RwLock<HashMap<String, Toxic>>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Proxy {
    pub fn new(spec: ProxySpec) -> Self {
        Proxy {
            spec,
            stats: ProxyStats::default(),
            toxics: RwLock::new(HashMap::new()),
            stop: tokio::sync::watch::channel(false).0,
        }
    }

    /// Attach a toxic. Fails if the name is taken.
    pub async fn add_toxic(&self, toxic: Toxic) -> Result<()> {
        let mut g = self.toxics.write().await;
        if g.contains_key(&toxic.name) {
            return Err(ChaosError::ToxicExists(toxic.name));
        }
        g.insert(toxic.name.clone(), toxic);
        Ok(())
    }

    /// Detach a toxic by name.
    pub async fn remove_toxic(&self, name: &str) -> Result<()> {
        self.toxics
            .write()
            .await
            .remove(name)
            .map(|_| ())
            .ok_or_else(|| ChaosError::ToxicNotFound(name.to_string()))
    }

    /// The attached toxics, ordered by name.
    pub async fn list_toxics(&self) -> Vec<Toxic> {
        let mut v: Vec<Toxic> = self.toxics.read().await.values().cloned().collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// Stop serving: the accept loop ends, the listener closes and in-flight connections are dropped.
    pub fn shutdown(&self) {
        self.stop.send_replace(true);
    }

    /// Bind the listen address. Separate from serving so a bind failure can be reported to the caller.
    pub async fn bind(&self) -> Result<TcpListener> {
        let addr: SocketAddr = self
            .spec
            .listen
            .parse()
            .map_err(|e| ChaosError::InvalidSpec(format!("listen {:?}: {e}", self.spec.listen)))?;
        TcpListener::bind(addr).await.map_err(|source| ChaosError::Bind {
            addr: self.spec.listen.clone(),
            source,
        })
    }

    /// Bind and serve until an accept error.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let listener = self.bind().await?;
        self.serve_on(listener).await
    }

    /// Serve on an already-bound listener.
    pub async fn serve_on(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        info!(proxy = %self.spec.name, listen = %self.spec.listen, upstream = %self.spec.upstream, "proxy bound");
        let mut conns = FuturesUnordered::new();
        let mut stop = self.stop.subscribe();
        loop {
            tokio::select! {
                _ = stop.wait_for(|stopped| *stopped) => return Ok(()),
                accepted = listener.accept() => {
                    let (inbound, _) = accepted?;
                    let proxy = Arc::clone(&self);
                    conns.push(async move {
                        if let Err(e) = proxy.handle_connection(inbound).await {
                            warn!("connection error: {e}");
                        }
                    });
                }
                Some(()) = conns.next() => {}
            }
        }
    }

    async fn handle_connection(&self, inbound: TcpStream) -> Result<()> {
        let outbound =
            TcpStream::connect(&self.spec.upstream)
                .await
                .map_err(|source| ChaosError::Upstream {
                    addr: self.spec.upstream.clone(),
                    source,
                })?;
        self.stats.connections_total.fetch_add(1, Ordering::Relaxed);
        self.stats.connections_active.fetch_add(1, Ordering::Relaxed);

        let toxics: Vec<Toxic> = self.list_toxics().await;
        let timeout = first_attr(&toxics, ToxicKind::Timeout, |t| t.attributes.timeout_ms);
        let slow_close = first_attr(&toxics, ToxicKind::SlowClose, |t| t.attributes.latency_ms);

        let (ri, wi) = tokio::io::split(inbound);
        let (ro, wo) = tokio::io::split(outbound);
        let forward = pipe(ri, wo, &toxics, timeout, &self.stats.bytes_proxied);
        let backward = pipe(ro, wi, &toxics, timeout, &self.stats.bytes_proxied);
        // `try_join` drops the surviving direction as soon as one fails, which closes both sockets;
        // a clean EOF on one side still lets the other drain (half close).
        let outcome = futures::future::try_join(forward, backward).await;

        if let Ok(((), ())) = &outcome {
            if slow_close > 0 {
                debug!("slow_close: holding for {slow_close} ms");
                tokio::time::sleep(Duration::from_millis(slow_close)).await;
            }
        }
        self.stats.connections_active.fetch_sub(1, Ordering::Relaxed);
        if let Err(e) = outcome {
            debug!("connection closed: {e}");
        }
        Ok(())
    }
}

fn first_attr(toxics: &[Toxic], kind: ToxicKind, f: impl Fn(&Toxic) -> Option<u64>) -> u64 {
    toxics.iter().filter(|t| t.kind == kind).find_map(f).unwrap_or(0)
}

/// Forward one direction through the toxic stack.
async fn pipe<R, W>(
    mut reader: R,
    mut writer: W,
    toxics: &[Toxic],
    timeout_ms: u64,
    bytes: &AtomicU64,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut rng = StdRng::from_os_rng();
    // A 100% reset_peer must reset connections that never send a byte.
    if reset_fires(toxics, &mut rng) {
        return Err(reset_error("reset_peer toxic fired at connection start"));
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = if timeout_ms > 0 {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), reader.read(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => {
                    return Err(ChaosError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timeout toxic fired",
                    )))
                }
            }
        } else {
            reader.read(&mut buf).await?
        };
        if n == 0 {
            break;
        }
        if reset_fires(toxics, &mut rng) {
            return Err(reset_error("reset_peer toxic fired"));
        }
        let delay = latency_delay(toxics, &mut rng) + bandwidth_delay(toxics, n as u64);
        if delay > Duration::ZERO {
            tokio::time::sleep(delay).await;
        }
        writer.write_all(&buf[..n]).await?;
        bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    writer.shutdown().await?;
    Ok(())
}

fn reset_error(msg: &'static str) -> ChaosError {
    ChaosError::Io(std::io::Error::new(std::io::ErrorKind::ConnectionReset, msg))
}

fn reset_fires(toxics: &[Toxic], rng: &mut StdRng) -> bool {
    toxics
        .iter()
        .find(|t| t.kind == ToxicKind::ResetPeer)
        .is_some_and(|t| t.fires(rng))
}

/// `latency ± jitter`, never negative.
pub(crate) fn latency_delay(toxics: &[Toxic], rng: &mut StdRng) -> Duration {
    let Some(t) = toxics.iter().find(|t| t.kind == ToxicKind::Latency) else {
        return Duration::ZERO;
    };
    let base = t.attributes.latency_ms.unwrap_or(0) as i64;
    let jitter = t.attributes.jitter_ms.unwrap_or(0) as i64;
    let j = if jitter > 0 {
        rng.random_range(-jitter..=jitter)
    } else {
        0
    };
    Duration::from_millis((base + j).max(0) as u64)
}

/// The time `n_bytes` take at `rate_kbps` KB/s; zero when no bandwidth toxic is set.
pub(crate) fn bandwidth_delay(toxics: &[Toxic], n_bytes: u64) -> Duration {
    let Some(t) = toxics.iter().find(|t| t.kind == ToxicKind::Bandwidth) else {
        return Duration::ZERO;
    };
    match t.attributes.rate_kbps {
        Some(rate) if rate > 0 => Duration::from_secs_f64(n_bytes as f64 / (rate as f64 * 1024.0)),
        _ => Duration::ZERO,
    }
}

/// Registry of running proxies, keyed by name.
#[derive(Default)]
pub struct ProxyRegistry {
    inner: RwLock<HashMap<String, Arc<Proxy>>>,
}

impl ProxyRegistry {
    pub async fn insert(&self, proxy: Arc<Proxy>) -> Result<()> {
        let mut g = self.inner.write().await;
        if g.contains_key(&proxy.spec.name) {
            return Err(ChaosError::ProxyExists(proxy.spec.name.clone()));
        }
        g.insert(proxy.spec.name.clone(), proxy);
        Ok(())
    }

    pub async fn get(&self, name: &str) -> Option<Arc<Proxy>> {
        self.inner.read().await.get(name).cloned()
    }

    /// Proxies ordered by name.
    pub async fn list(&self) -> Vec<Arc<Proxy>> {
        let mut v: Vec<_> = self.inner.read().await.values().cloned().collect();
        v.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
        v
    }

    pub async fn remove(&self, name: &str) -> Option<Arc<Proxy>> {
        self.inner.write().await.remove(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toxic::ToxicAttrs;

    fn toxic(kind: ToxicKind, attrs: ToxicAttrs) -> Toxic {
        Toxic {
            name: "t".into(),
            kind,
            attributes: attrs,
            stream: 1.0,
        }
    }

    #[test]
    fn latency_with_jitter_stays_inside_the_band() {
        let mut rng = StdRng::seed_from_u64(1);
        let t = [toxic(
            ToxicKind::Latency,
            ToxicAttrs {
                latency_ms: Some(100),
                jitter_ms: Some(20),
                ..Default::default()
            },
        )];
        for _ in 0..200 {
            let d = latency_delay(&t, &mut rng).as_millis();
            assert!((80..=120).contains(&d), "{d}");
        }
        assert_eq!(latency_delay(&[], &mut rng), Duration::ZERO);
    }

    #[test]
    fn bandwidth_delay_is_bytes_over_rate() {
        let t = [toxic(
            ToxicKind::Bandwidth,
            ToxicAttrs {
                rate_kbps: Some(10),
                ..Default::default()
            },
        )];
        // 10 KB at 10 KB/s is one second; the old integer arithmetic rounded small chunks to zero.
        assert_eq!(bandwidth_delay(&t, 10 * 1024), Duration::from_secs(1));
        assert!(bandwidth_delay(&t, 5) > Duration::ZERO);
        assert_eq!(bandwidth_delay(&[], 10), Duration::ZERO);
    }

    #[tokio::test]
    async fn duplicate_toxic_name_is_refused_and_remove_reports_missing() {
        let p = Proxy::new(ProxySpec {
            name: "p".into(),
            listen: "127.0.0.1:0".into(),
            upstream: "127.0.0.1:9".into(),
        });
        p.add_toxic(toxic(ToxicKind::ResetPeer, ToxicAttrs::default()))
            .await
            .unwrap();
        assert!(matches!(
            p.add_toxic(toxic(ToxicKind::ResetPeer, ToxicAttrs::default()))
                .await,
            Err(ChaosError::ToxicExists(_))
        ));
        p.remove_toxic("t").await.unwrap();
        assert!(matches!(
            p.remove_toxic("t").await,
            Err(ChaosError::ToxicNotFound(_))
        ));
    }
}
