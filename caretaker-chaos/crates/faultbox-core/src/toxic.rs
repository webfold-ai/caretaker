//! The `Toxic` trait — one Term at a different applicative.
//!
//! JSON serialisation goes through `hashtrinity::codec::syntax` — the
//! `Toxic` struct here is what the JSON shape collapses to, but the
//! actual bytes go through `parse_surface` / `render_surface`. No
//! serde, no serde_json. See spbench's `src/main.rs` for the
//! canonical Ptyktos convention.

use async_trait::async_trait;
use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
use rand::Rng;
use std::time::Duration;

/// The structural shape of every toxic — the "Term at a different
/// applicative" pattern from the Ptyktos subsumption convention.
///
/// `Toxic` is the Ptyktos surface; the wire format (what the REST API
/// sends/receives) is `SyntaxTerm`, rendered via
/// `hashtrinity::codec::syntax::render_surface(Surface::Json, ...)`.
#[derive(Debug, Clone)]
pub struct Toxic {
    pub name: String,
    pub kind: ToxicKind,
    pub attributes: ToxicAttrs,
    /// 0.0..=1.0; used by probabilistic toxics (`reset_peer`,
    /// `timeout`). Deterministic toxics ignore this.
    pub stream: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToxicKind {
    Latency,
    Bandwidth,
    ResetPeer,
    Timeout,
    SlowClose,
    /// Reserved for faultbox-chaosmonkey.
    ChaosmonkeyProcessKill,
    /// Reserved for faultbox-docker.
    DockerContainerKill,
    /// Reserved for faultbox-pve.
    PveVmKill,
    /// Reserved for faultbox-lxc.
    LxcContainerKill,
    /// Reserved for faultbox-k8s.
    K8sPodKill,
    /// Reserved for faultbox-spin.
    SpinInstanceKill,
    /// Reserved for faultbox-wasm.
    WasmTrapInject,
    /// Reserved for faultbox-arcbox.
    ArcboxSandboxReset,
    /// Reserved for faultbox-microsandboxes.
    MicrosandboxJail,
}

impl ToxicKind {
    /// The wire-format string for this kind. Used as the `type_` field
    /// in the JSON request body and as the discriminator in
    /// `attrs_from_spec` (see `api.rs`).
    pub fn wire_str(self) -> &'static str {
        match self {
            ToxicKind::Latency => "latency",
            ToxicKind::Bandwidth => "bandwidth",
            ToxicKind::ResetPeer => "reset_peer",
            ToxicKind::Timeout => "timeout",
            ToxicKind::SlowClose => "slow_close",
            ToxicKind::ChaosmonkeyProcessKill => "chaosmonkey_process_kill",
            ToxicKind::DockerContainerKill => "docker_container_kill",
            ToxicKind::PveVmKill => "pve_vm_kill",
            ToxicKind::LxcContainerKill => "lxc_container_kill",
            ToxicKind::K8sPodKill => "k8s_pod_kill",
            ToxicKind::SpinInstanceKill => "spin_instance_kill",
            ToxicKind::WasmTrapInject => "wasm_trap_inject",
            ToxicKind::ArcboxSandboxReset => "arcbox_sandbox_reset",
            ToxicKind::MicrosandboxJail => "microsandbox_jail",
        }
    }

    pub fn from_wire(s: &str) -> Option<Self> {
        Some(match s {
            "latency" => ToxicKind::Latency,
            "bandwidth" => ToxicKind::Bandwidth,
            "reset_peer" => ToxicKind::ResetPeer,
            "timeout" => ToxicKind::Timeout,
            "slow_close" => ToxicKind::SlowClose,
            "chaosmonkey_process_kill" => ToxicKind::ChaosmonkeyProcessKill,
            "docker_container_kill" => ToxicKind::DockerContainerKill,
            "pve_vm_kill" => ToxicKind::PveVmKill,
            "lxc_container_kill" => ToxicKind::LxcContainerKill,
            "k8s_pod_kill" => ToxicKind::K8sPodKill,
            "spin_instance_kill" => ToxicKind::SpinInstanceKill,
            "wasm_trap_inject" => ToxicKind::WasmTrapInject,
            "arcbox_sandbox_reset" => ToxicKind::ArcboxSandboxReset,
            "microsandbox_jail" => ToxicKind::MicrosandboxJail,
            _ => return None,
        })
    }
}

/// Per-kind toxic attributes. Each kind uses the subset relevant
/// to it; the unused fields stay None.
#[derive(Debug, Clone, Default)]
pub struct ToxicAttrs {
    /// Latency in milliseconds (Latency, SlowClose).
    pub latency_ms: Option<u64>,
    /// Jitter in milliseconds (Latency).
    pub jitter_ms: Option<u64>,
    /// Bandwidth in KB/s (Bandwidth).
    pub rate_kbps: Option<u64>,
    /// Idle timeout in ms before closing (Timeout).
    pub timeout_ms: Option<u64>,
    /// Process name pattern (ChaosmonkeyProcessKill).
    pub process_pattern: Option<String>,
    /// Container ID (Docker, Lxc).
    pub container_id: Option<String>,
    /// VMID (Pve).
    pub vmid: Option<u64>,
    /// K8s namespace + pod name.
    pub k8s_namespace: Option<String>,
    pub k8s_pod: Option<String>,
    /// WASM module hash (Wasm).
    pub wasm_module_hash: Option<String>,
    /// Spin app id (Spin).
    pub spin_app_id: Option<String>,
    /// Arcbox profile name.
    pub arcbox_profile: Option<String>,
    /// Microsandbox profile.
    pub microsandbox_profile: Option<String>,
}

impl ToxicAttrs {
    /// Build the JSON SyntaxTerm that represents this attributes set.
    /// Used by `api.rs` when rendering the wire-format response.
    pub fn to_term(&self) -> SyntaxTerm {
        let mut fields: Vec<(String, SyntaxTerm)> = Vec::new();
        if let Some(v) = self.latency_ms {
            fields.push(("latency_ms".into(), SyntaxTerm::B(Atom::Num(v.to_string()))));
        }
        if let Some(v) = self.jitter_ms {
            fields.push(("jitter_ms".into(), SyntaxTerm::B(Atom::Num(v.to_string()))));
        }
        if let Some(v) = self.rate_kbps {
            fields.push(("rate_kbps".into(), SyntaxTerm::B(Atom::Num(v.to_string()))));
        }
        if let Some(v) = self.timeout_ms {
            fields.push(("timeout_ms".into(), SyntaxTerm::B(Atom::Num(v.to_string()))));
        }
        if let Some(v) = &self.process_pattern {
            fields.push(("process_pattern".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.container_id {
            fields.push(("container_id".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = self.vmid {
            fields.push(("vmid".into(), SyntaxTerm::B(Atom::Num(v.to_string()))));
        }
        if let Some(v) = &self.k8s_namespace {
            fields.push(("k8s_namespace".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.k8s_pod {
            fields.push(("k8s_pod".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.wasm_module_hash {
            fields.push(("wasm_module_hash".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.spin_app_id {
            fields.push(("spin_app_id".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.arcbox_profile {
            fields.push(("arcbox_profile".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        if let Some(v) = &self.microsandbox_profile {
            fields.push(("microsandbox_profile".into(), SyntaxTerm::B(Atom::Str(v.clone()))));
        }
        SyntaxTerm::Bu(fields.into_iter().collect())
    }
}

/// The data-plane hook. Implemented per-toxic.
#[async_trait]
pub trait ToxicImpl: Send + Sync {
    fn kind(&self) -> ToxicKind;
    fn latency(&self, rng: &mut impl Rng) -> Duration { Duration::ZERO }
    fn should_drop(&self, rng: &mut impl Rng) -> bool { let _ = rng; false }
    fn bandwidth_bps(&self) -> u64 { 0 }
}
