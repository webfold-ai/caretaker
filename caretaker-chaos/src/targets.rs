//! Which registered proxy a chaos recipe attacks.
//!
//! The imported pool offered five strategies from `relayfold::LoadBalance`, three of which (`Weighted`,
//! `Consistent`, `Healthiest`) silently behaved as round-robin. Only the two that do what they say remain.
//! Its `Relationships` table was written but never read, so it went too.

use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rand::Rng;
use tokio::sync::RwLock;

use crate::proxy::Proxy;

/// How [`TargetPool::pick`] chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    #[default]
    RoundRobin,
    Random,
}

impl FromStr for Strategy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "round-robin" | "roundrobin" | "rr" => Ok(Strategy::RoundRobin),
            "random" => Ok(Strategy::Random),
            other => Err(format!("unknown strategy {other:?}; use round-robin or random")),
        }
    }
}

/// A pool of proxies a recipe can attack.
#[derive(Default)]
pub struct TargetPool {
    proxies: RwLock<Vec<Arc<Proxy>>>,
    cursor: AtomicUsize,
}

impl TargetPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a proxy; a name already present is ignored.
    pub async fn add(&self, proxy: Arc<Proxy>) {
        let mut g = self.proxies.write().await;
        if !g.iter().any(|p| p.spec.name == proxy.spec.name) {
            g.push(proxy);
        }
    }

    pub async fn remove(&self, name: &str) -> Option<Arc<Proxy>> {
        let mut g = self.proxies.write().await;
        let pos = g.iter().position(|p| p.spec.name == name)?;
        Some(g.remove(pos))
    }

    pub async fn len(&self) -> usize {
        self.proxies.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }

    pub async fn names(&self) -> Vec<String> {
        self.proxies
            .read()
            .await
            .iter()
            .map(|p| p.spec.name.clone())
            .collect()
    }

    /// Choose a target, or `None` when the pool is empty.
    pub async fn pick(&self, strategy: Strategy) -> Option<Arc<Proxy>> {
        let g = self.proxies.read().await;
        if g.is_empty() {
            return None;
        }
        let idx = match strategy {
            Strategy::RoundRobin => self.cursor.fetch_add(1, Ordering::Relaxed) % g.len(),
            Strategy::Random => rand::rng().random_range(0..g.len()),
        };
        g.get(idx).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::ProxySpec;

    async fn pool(n: usize) -> TargetPool {
        let pool = TargetPool::new();
        for i in 0..n {
            pool.add(Arc::new(Proxy::new(ProxySpec {
                name: format!("p{i}"),
                listen: "127.0.0.1:0".into(),
                upstream: format!("127.0.0.1:9{i}"),
            })))
            .await;
        }
        pool
    }

    #[tokio::test]
    async fn round_robin_visits_each_then_wraps() {
        let pool = pool(3).await;
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(pool.pick(Strategy::RoundRobin).await.unwrap().spec.name.clone());
        }
        assert_eq!(seen, ["p0", "p1", "p2", "p0"]);
    }

    #[tokio::test]
    async fn empty_pool_picks_nothing_and_duplicates_are_ignored() {
        assert!(TargetPool::new().pick(Strategy::Random).await.is_none());
        let pool = pool(2).await;
        pool.add(Arc::new(Proxy::new(ProxySpec {
            name: "p0".into(),
            listen: "x".into(),
            upstream: "y".into(),
        })))
        .await;
        assert_eq!(pool.len().await, 2);
        assert!(pool.remove("p0").await.is_some());
        assert_eq!(pool.names().await, ["p1"]);
    }

    #[test]
    fn strategy_parses_and_rejects_unknown_names() {
        assert_eq!("RR".parse::<Strategy>(), Ok(Strategy::RoundRobin));
        assert!("healthiest".parse::<Strategy>().is_err());
    }
}
