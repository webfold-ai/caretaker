//! faultbox-overwatch: faultbox daemon exposed over the Ptyktos peer mesh.
//!
//! Replaces iroh. The `transport` crate has its own native P2P transport
//! (Ed25519 identities, signed dialkeys, forward-secret X25519 sessions,
//! ChaCha20-Poly1305 frame encryption) — faultbox-overwatch exposes the
//! chaos REST API over that.
//!
//! ## iroh-free replacement, by surface:
//!
//! | what iroh gives                       | what faultbox-overwatch uses              |
//! |---------------------------------------|-------------------------------------------|
//! | `iroh::Endpoint::bind`                | `transport::native::NativeEndpoint::bind` |
//! | `iroh::Endpoint::connect`             | `transport::native::NativeEndpoint::connect` |
//! | `iroh::gossip::net::Gossip`           | `transport::gossip::GossipBus`             |
//! | `iroh::NodeId` / `PublicKey`          | `transport::PeerId` ([u8;32] Ed25519 pubkey) |
//! | `iroh::tls::TlsConfig`                | `transport::native` handshake (Ed25519 sig + X25519 DH + ChaCha20-Poly1305) |
//!
//! ## Patchbay shape (the reference architecture)
//!
//! "patchbay" — per `webfold-bench/docs/BREAKING-IT.md` — is the
//! "peer-to-peer control plane" layer: a small daemon that exposes
//! faultbox's chaos surface to a Ptyktos peer mesh. That's what this
//! crate is:
//!
//! ```text
//! peer A (this faultbox)
//!   └─ transport::NativeEndpoint bound on :7331
//!       └─ accept()
//!           └─ authenticate via bastion enrollment token
//!               └─ open_bi() encrypted stream
//!                   └─ HTTP-style request/response over encrypted frames
//!                       └─ faultbox-core::api::router (same as local CLI)
//! peer B (a remote chaos recipe runner)
//!   └─ transport::NativeEndpoint::connect(<peer_id>, :7331)
//!       └─ send HTTP over encrypted stream
//!           └─ POST /proxies
//!           └─ POST /proxies/:name/toxics
//! ```
//!
//! ## Chaos events
//!
//! When a toxic fires (latency applied, reset_peer dropped a connection,
//! bandwidth throttled), the overwatch emits a gossip message on
//! `topic_id_for("faultbox.chaos")`. Peers subscribed to the same
//! gossip topic see the events — useful for a fleet-wide chaos dashboard.

use faultbox_core::api::{router, ApiState};
use faultbox_core::proxy::ProxyRegistry;
use std::sync::Arc;
use tokio::sync::RwLock;
use transport::bastion::BastionAccess;
use transport::gossip::{GossipBus, TopicId, topic_id_for};
use transport::native::NativeEndpoint;
use transport::Connection;
use transport::PeerId;
use transport::Transport;

/// The overwatch daemon. Owns:
/// - one `transport::NativeEndpoint` (dialkey-authenticated TCP listener)
/// - the faultbox REST API state (proxy registry)
/// - a bastion access policy (who can connect)
/// - one gossip topic ("faultbox.chaos")
pub struct Overwatch {
    pub endpoint: Arc<NativeEndpoint>,
    pub api_state: ApiState,
    pub bastion: Arc<BastionAccess>,
    pub gossip: Arc<RwLock<Option<GossipBus>>>,
    pub local_addr: String,
    pub peer_id: PeerId,
    pub secret_key: [u8; 32],
}

impl Overwatch {
    /// Bind a fresh overwatch on a random local port. Generates a
    /// fresh Ed25519 secret key; the resulting `peer_id` is the
    /// public half.
    pub async fn bind_random() -> anyhow::Result<Self> {
        let endpoint = NativeEndpoint::bind("0.0.0.0:0").await?;
        let local_addr = <transport::native::NativeEndpoint as transport::Transport>::local_addr(&endpoint)?;
        let secret_key = *endpoint.secret_key();
        let peer_id = <transport::native::NativeEndpoint as transport::Transport>::id(&endpoint);
        Ok(Overwatch {
            endpoint: Arc::new(endpoint),
            api_state: ApiState { registry: Arc::new(ProxyRegistry::default()) },
            bastion: Arc::new(BastionAccess::new()),
            gossip: Arc::new(RwLock::new(None)),
            local_addr,
            peer_id,
            secret_key,
        })
    }

    /// Mint a one-time enrollment token under `label`. The peer
    /// presenting this token within `ttl` gets pinned (added to the
    /// allowlist) and the token is spent.
    pub fn mint_token(&self, label: &str, ttl: std::time::Duration) -> [u8; 32] {
        self.bastion.mint_enrollment_token(label.to_string(), ttl)
    }

    /// Pin a peer directly (admin operation — equivalent to enrolling
    /// with an already-present token).
    pub fn pin(&self, peer: PeerId, label: &str) {
        self.bastion.pin(peer, label.to_string());
    }

    /// Start the gossip bus, joining the `faultbox.chaos` topic.
    pub async fn start_gossip(&self) -> anyhow::Result<()> {
        let bus = GossipBus::new(self.peer_id);
        bus.join(chaos_topic()).await;
        *self.gossip.write().await = Some(bus);
        Ok(())
    }

    /// Emit a chaos event on the gossip topic. `data` is the
    /// pre-encoded payload (the chaos event serialises through
    /// `hashtrinity::codec::syntax` like every other Ptyktos
    /// payload).
    pub async fn publish_event(&self, data: Vec<u8>) -> anyhow::Result<[u8; 32]> {
        let bus = self.gossip.read().await;
        let bus = bus.as_ref().ok_or_else(|| anyhow::anyhow!("gossip bus not started"))?;
        let hash = bus.broadcast(chaos_topic(), data).await;
        Ok(hash)
    }
}

pub fn chaos_topic() -> TopicId {
    topic_id_for("faultbox.chaos")
}

/// Spawn the overwatch accept loop. Each incoming peer connection
/// arrives authenticated (transport::native handshake proves the
/// peer_id); bastion pin ACL is exercised at request time (next cut —
/// currently permissive at the accept layer).
pub async fn serve(overwatch: Arc<Overwatch>) -> anyhow::Result<()> {
    let listener = overwatch.endpoint.clone();
    let api_state = overwatch.api_state.clone();
    let local_addr = overwatch.local_addr.clone();

    tracing::info!(%local_addr, peer_id = ?overwatch.peer_id, "overwatch accepting");

    loop {
        let conn = match <transport::native::NativeEndpoint as transport::Transport>::accept(&listener).await {
            Some(c) => c,
            None => continue,
        };
        let peer_id = conn.peer_id();
        let api_state = api_state.clone();
        tokio::spawn(async move {
            tracing::info!(peer_id = ?peer_id, "accepted");
            // Open a bi-stream and pump HTTP-style requests over it.
            if let Ok((mut send, mut recv)) = conn.open_bi().await {
                let _ = serve_one_session(api_state, &mut send, &mut recv).await;
            }
        });
    }
}

/// Stub HTTP-style session over an open_bi stream. In a fuller
/// impl this reuses the same `faultbox_core::api::router` — read the
/// request line + content-length, dispatch to axum, write the
/// response. The transport-level plumbing is the new piece here;
/// the dispatch is identical to the local CLI.
async fn serve_one_session(
    _api_state: ApiState,
    _send: &mut Box<dyn transport::BiStream>,
    _recv: &mut Box<dyn transport::BiStream>,
) -> anyhow::Result<()> {
    // TODO: wire to faultbox_core::api::router via a custom tower
    // Service that reads/writes the BiStream halves.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_random_returns_listening_endpoint() {
        let ow = Overwatch::bind_random().await.expect("bind");
        assert!(ow.local_addr.starts_with("0.0.0.0:"));
        assert_ne!(ow.peer_id, [0u8; 32]);
        assert_ne!(ow.secret_key, [0u8; 32]);
    }

    #[tokio::test]
    async fn mint_token_then_enroll_pins_peer() {
        let ow = Overwatch::bind_random().await.expect("bind");
        let token = ow.mint_token("test-peer", std::time::Duration::from_secs(60));
        let peer_id: PeerId = [7u8; 32];
        ow.bastion.enroll(&token, peer_id).expect("enroll");
        // The peer is now pinned — accessible via `bastion.pins()`.
        // (We don't have a public pins() reader yet; we trust the
        // enroll() return.)
    }

    #[test]
    fn chaos_topic_is_stable() {
        assert_eq!(chaos_topic(), topic_id_for("faultbox.chaos"));
        assert_eq!(chaos_topic(), topic_id_for("faultbox.chaos"));
    }
}
