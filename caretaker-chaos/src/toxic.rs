//! The `Toxic` value: one structural shape for every fault.
//!
//! `Toxic = { name, kind, attributes, stream }`. `kind` selects what is attacked (bytes on a TCP
//! connection, a container, a VM, a pod, a process, ...), `attributes` parameterises it and `stream` is
//! the per-occurrence probability for probabilistic kinds.

use rand::RngCore;
use serde_json::{json, Map, Value};

use crate::Result;

/// A fault attached to a proxy.
#[derive(Debug, Clone)]
pub struct Toxic {
    pub name: String,
    pub kind: ToxicKind,
    pub attributes: ToxicAttrs,
    /// 0.0..=1.0; used by probabilistic toxics (`reset_peer` and the external-target kinds).
    pub stream: f64,
}

macro_rules! kinds {
    ($($variant:ident => $wire:literal),+ $(,)?) => {
        /// What a toxic attacks.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ToxicKind { $($variant),+ }

        impl ToxicKind {
            /// Every kind, in declaration order.
            pub const ALL: &'static [ToxicKind] = &[$(ToxicKind::$variant),+];

            /// The wire-format discriminator used in the REST `type` field.
            pub fn wire_str(self) -> &'static str {
                match self { $(ToxicKind::$variant => $wire),+ }
            }

            /// Inverse of [`ToxicKind::wire_str`].
            pub fn from_wire(s: &str) -> Option<Self> {
                match s { $($wire => Some(ToxicKind::$variant),)+ _ => None }
            }
        }
    };
}

kinds! {
    Latency => "latency",
    Bandwidth => "bandwidth",
    ResetPeer => "reset_peer",
    Timeout => "timeout",
    SlowClose => "slow_close",
    ChaosmonkeyProcessKill => "chaosmonkey_process_kill",
    DockerContainerKill => "docker_container_kill",
    PveVmKill => "pve_vm_kill",
    LxcContainerKill => "lxc_container_kill",
    K8sPodKill => "k8s_pod_kill",
    SpinInstanceKill => "spin_instance_kill",
    WasmTrapInject => "wasm_trap_inject",
    ArcboxSandboxReset => "arcbox_sandbox_reset",
    MicrosandboxJail => "microsandbox_jail",
}

impl ToxicKind {
    /// True for the kinds the TCP data plane applies itself; the rest act on external targets through
    /// [`crate::kinds::fire`].
    pub fn is_network(self) -> bool {
        matches!(
            self,
            ToxicKind::Latency
                | ToxicKind::Bandwidth
                | ToxicKind::ResetPeer
                | ToxicKind::Timeout
                | ToxicKind::SlowClose
        )
    }
}

/// Per-kind attributes. Each kind uses the subset relevant to it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToxicAttrs {
    /// Latency in milliseconds (`latency`, `slow_close`).
    pub latency_ms: Option<u64>,
    /// Jitter in milliseconds (`latency`).
    pub jitter_ms: Option<u64>,
    /// Bandwidth in KB/s (`bandwidth`).
    pub rate_kbps: Option<u64>,
    /// Idle timeout in ms before closing (`timeout`).
    pub timeout_ms: Option<u64>,
    pub process_pattern: Option<String>,
    /// Container id (docker) or name (LXD).
    pub container_id: Option<String>,
    pub vmid: Option<u64>,
    pub k8s_namespace: Option<String>,
    pub k8s_pod: Option<String>,
    pub wasm_module_hash: Option<String>,
    pub spin_app_id: Option<String>,
    pub arcbox_profile: Option<String>,
    pub microsandbox_profile: Option<String>,
}

impl ToxicAttrs {
    /// The attributes as a JSON object holding only the set fields.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        let nums = [
            ("latency_ms", self.latency_ms),
            ("jitter_ms", self.jitter_ms),
            ("rate_kbps", self.rate_kbps),
            ("timeout_ms", self.timeout_ms),
            ("vmid", self.vmid),
        ];
        for (k, v) in nums {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        let strs = [
            ("process_pattern", &self.process_pattern),
            ("container_id", &self.container_id),
            ("k8s_namespace", &self.k8s_namespace),
            ("k8s_pod", &self.k8s_pod),
            ("wasm_module_hash", &self.wasm_module_hash),
            ("spin_app_id", &self.spin_app_id),
            ("arcbox_profile", &self.arcbox_profile),
            ("microsandbox_profile", &self.microsandbox_profile),
        ];
        for (k, v) in strs {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
        Value::Object(m)
    }

    /// Build the attributes for `kind` from the REST `attributes` object, using toxiproxy's attribute
    /// names (`latency`, `jitter`, `rate`, `timeout`, `delay`, ...).
    pub fn from_spec(kind: ToxicKind, attributes: &Value) -> Result<Self> {
        let obj = attributes
            .as_object()
            .ok_or_else(|| crate::ChaosError::InvalidSpec("attributes must be an object".into()))?;
        let num = |k: &str| -> Result<u64> {
            obj.get(k).and_then(Value::as_u64).ok_or_else(|| {
                crate::ChaosError::InvalidAttr(format!("{k} missing or not a non-negative integer"))
            })
        };
        let text = |k: &str| -> Result<String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| crate::ChaosError::InvalidAttr(format!("{k} missing or not a string")))
        };
        let mut a = ToxicAttrs::default();
        match kind {
            ToxicKind::Latency => {
                a.latency_ms = Some(num("latency")?);
                a.jitter_ms = obj.get("jitter").and_then(Value::as_u64);
            }
            ToxicKind::Bandwidth => a.rate_kbps = Some(num("rate")?),
            ToxicKind::Timeout => a.timeout_ms = Some(num("timeout")?),
            ToxicKind::SlowClose => a.latency_ms = Some(num("delay")?),
            ToxicKind::ResetPeer => {}
            ToxicKind::ChaosmonkeyProcessKill => a.process_pattern = Some(text("process")?),
            ToxicKind::DockerContainerKill | ToxicKind::LxcContainerKill => {
                a.container_id = Some(text("container")?)
            }
            ToxicKind::PveVmKill => a.vmid = Some(num("vmid")?),
            ToxicKind::K8sPodKill => {
                a.k8s_namespace = Some(text("namespace")?);
                a.k8s_pod = Some(text("pod")?);
            }
            ToxicKind::SpinInstanceKill => a.spin_app_id = Some(text("app")?),
            ToxicKind::WasmTrapInject => a.wasm_module_hash = Some(text("module")?),
            ToxicKind::ArcboxSandboxReset => a.arcbox_profile = Some(text("profile")?),
            ToxicKind::MicrosandboxJail => a.microsandbox_profile = Some(text("profile")?),
        }
        Ok(a)
    }
}

impl Toxic {
    /// The REST representation of this toxic.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("name".into(), json!(self.name));
        m.insert("kind".into(), json!(self.kind.wire_str()));
        m.insert("stream".into(), json!(self.stream));
        if let Value::Object(a) = self.attributes.to_json() {
            if !a.is_empty() {
                m.insert("attributes".into(), Value::Object(a));
            }
        }
        Value::Object(m)
    }

    /// True when this toxic fires on this draw (`stream` is the probability).
    pub fn fires(&self, rng: &mut dyn RngCore) -> bool {
        use rand::Rng;
        rng.random::<f64>() < self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn wire_names_round_trip_for_every_kind() {
        for k in ToxicKind::ALL {
            assert_eq!(ToxicKind::from_wire(k.wire_str()), Some(*k));
        }
        assert_eq!(ToxicKind::from_wire("nope"), None);
    }

    #[test]
    fn attrs_parse_toxiproxy_names_and_reject_missing() {
        let a = ToxicAttrs::from_spec(ToxicKind::Latency, &json!({"latency": 120, "jitter": 5})).unwrap();
        assert_eq!((a.latency_ms, a.jitter_ms), (Some(120), Some(5)));
        assert!(ToxicAttrs::from_spec(ToxicKind::Latency, &json!({"jitter": 5})).is_err());
        assert!(ToxicAttrs::from_spec(ToxicKind::Bandwidth, &json!({"rate": "fast"})).is_err());
        assert!(ToxicAttrs::from_spec(ToxicKind::PveVmKill, &json!([])).is_err());
    }

    #[test]
    fn stream_is_a_probability() {
        let mut rng = StdRng::seed_from_u64(7);
        let mk = |s| Toxic {
            name: "t".into(),
            kind: ToxicKind::ResetPeer,
            attributes: ToxicAttrs::default(),
            stream: s,
        };
        assert!((0..100).all(|_| !mk(0.0).fires(&mut rng)));
        assert!((0..100).all(|_| mk(1.0).fires(&mut rng)));
    }

    #[test]
    fn json_omits_unset_attributes() {
        let t = Toxic {
            name: "x".into(),
            kind: ToxicKind::ResetPeer,
            attributes: ToxicAttrs::default(),
            stream: 1.0,
        };
        assert!(t.to_json().get("attributes").is_none());
    }
}
