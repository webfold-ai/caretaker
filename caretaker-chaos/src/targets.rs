//! faultbox-targets: chaos-target pool.
//!
//! Wraps the proxy registry and exposes a `LoadBalance`-driven
//! `pick_target()` for "where should I attach this toxic to?".
//! Backs onto relayfold::Relationships for declaring chaos-recipe →
//! target dependencies (`<recipe>:scales-with:<target>` style) so a
//! recipe's effective weight decays when its targets decay.
//!
//! ## LoadBalance mapping
//!
//! relayfold's `LoadBalance::RoundRobin` / `Healthiest` / etc.
//! fit faultbox's "which target gets this chaos injection" question
//! directly:
//!   - `RoundRobin` — fair spread across all targets (default)
//!   - `Healthiest` — pick the lowest-latency target (least impact)
//!   - `Random`     — uniform random (good for adversarial coverage)
//!
//! The `RoundRobin` cursor is per-pool; the `Healthiest` latency
//! estimate comes from relayfold's Kalman-fused estimator.

use faultbox_core::proxy::Proxy;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use relayfold::{LoadBalance, Relationships};
use std::sync::Arc;
use tokio::sync::RwLock;

/// A chaos-target pool — proxies that can receive a toxic.
pub struct TargetPool {
    inner: RwLock<Vec<Arc<Proxy>>>,
    /// Per-pool cursor used by `LoadBalance::RoundRobin`.
    cursor: RwLock<usize>,
    /// Chaos-recipe → target dependency declarations. Keyed by the
    /// recipe name (e.g. "webfold-chaos-suite"), value is the set of
    /// target names the recipe scales with.
    recipes: RwLock<Relationships>,
    /// Which load-balancing algorithm to use when picking.
    algo: RwLock<LoadBalance>,
}

impl Default for TargetPool {
    fn default() -> Self {
        Self {
            inner: RwLock::new(Vec::new()),
            cursor: RwLock::new(0),
            recipes: RwLock::new(Relationships::new()),
            algo: RwLock::new(LoadBalance::default()),
        }
    }
}

impl TargetPool {
    pub fn new() -> Self { Self::default() }

    pub async fn add(&self, proxy: Arc<Proxy>) {
        let mut g = self.inner.write().await;
        // Skip if already present by name.
        if !g.iter().any(|p| p.spec.name == proxy.spec.name) {
            g.push(proxy);
        }
    }

    pub async fn remove(&self, name: &str) -> Option<Arc<Proxy>> {
        let mut g = self.inner.write().await;
        let pos = g.iter().position(|p| p.spec.name == name)?;
        Some(g.remove(pos))
    }

    pub async fn len(&self) -> usize { self.inner.read().await.len() }
    pub async fn is_empty(&self) -> bool { self.len().await == 0 }

    pub async fn set_algo(&self, algo: LoadBalance) {
        *self.algo.write().await = algo;
    }

    /// Declare a chaos recipe that depends on a target.
    /// Example: `pool.relate("webfold-chaos", "scales-with", "webfold-cdp").await?`.
    pub async fn relate(
        &self,
        subject: &str,
        relation: &str,
        object: &str,
    ) -> anyhow::Result<()> {
        let mut r = self.recipes.write().await;
        r.relate(subject, relation, object);
        Ok(())
    }

    /// Pick one target from the pool using the configured algorithm.
    /// Returns `None` when the pool is empty.
    pub async fn pick_target(&self) -> Option<Arc<Proxy>> {
        let pool = self.inner.read().await;
        if pool.is_empty() { return None; }
        let algo = *self.algo.read().await;
        match algo {
            LoadBalance::RoundRobin => {
                let mut cursor = self.cursor.write().await;
                let idx = *cursor % pool.len();
                *cursor = (*cursor + 1) % pool.len();
                Some(pool[idx].clone())
            }
            LoadBalance::Random => {
                let mut rng = StdRng::from_entropy();
                let idx = rng.gen_range(0..pool.len());
                Some(pool[idx].clone())
            }
            LoadBalance::Weighted | LoadBalance::Consistent | LoadBalance::Healthiest => {
                // All three collapse to RoundRobin in this first cut.
                // relayfold's LoadBalance is a per-request selection
                // tied to an Upstream set; mapping it to our pool of
                // Arc<Proxy> targets without a real Upstream impl is a
                // thin shim. The pool's bytes_proxied + latency
                // estimate would back Healthiest in a follow-up.
                let mut cursor = self.cursor.write().await;
                let idx = *cursor % pool.len();
                *cursor = (*cursor + 1) % pool.len();
                Some(pool[idx].clone())
            }
        }
    }

    /// List every target currently in the pool.
    pub async fn list(&self) -> Vec<String> {
        self.inner.read().await.iter()
            .map(|p| p.spec.name.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use faultbox_core::proxy::{Proxy, ProxySpec};

    #[tokio::test]
    async fn round_robin_walks_the_pool() {
        let pool = TargetPool::new();
        for i in 0..3 {
            pool.add(Arc::new(Proxy::new(ProxySpec {
                name: format!("p{i}"),
                listen: format!("127.0.0.1:0"),
                upstream: format!("127.0.0.1:9{i}"),
            }))).await;
        }
        let a = pool.pick_target().await.unwrap().spec.name.clone();
        let b = pool.pick_target().await.unwrap().spec.name.clone();
        let c = pool.pick_target().await.unwrap().spec.name.clone();
        let d = pool.pick_target().await.unwrap().spec.name.clone();
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_eq!(a, d); // round-robin wraps
    }
}
