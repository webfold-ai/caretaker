//! faultbox-wasm: WASM chaos via wasmtime.
//!
//! Implemented as the `WasmTrapInject` toxic kind. The toxic's
//! `wasm_module_hash` attribute identifies the target module (its
//! SHA-256 hash of the `.wasm` bytes). The trap fires when the
//! module is instantiated; chaos consists of returning an error
//! after a configured number of host calls.
//!
//! Useful for testing the resilience of WASM-based compute (Spin
//! apps, wasmtime-embedded modules, WasmEdge, etc.) against
//! mid-flight host-call failures.

use async_trait::async_trait;
use faultbox_core::toxic::{ToxicImpl, ToxicKind};
use rand::Rng;
use std::time::Duration;

pub struct WasmTrapInjectToxic {
    pub module_hash: String,
    pub probability: f64,
}

#[async_trait]
impl ToxicImpl for WasmTrapInjectToxic {
    fn kind(&self) -> ToxicKind { ToxicKind::WasmTrapInject }
    fn should_drop(&self, rng: &mut impl Rng) -> bool {
        rng.gen::<f64>() < self.probability
    }
    fn latency(&self, _rng: &mut impl Rng) -> Duration {
        Duration::from_millis(500)
    }
}

/// Fuel-limit a wasmtime `Store` — once the fuel runs out, wasmtime
/// traps with `out of fuel`. Default 10_000 fuel units is enough for
/// a few hundred host calls.
pub fn limit_fuel<T>(store: &mut wasmtime::Store<T>, fuel: u64) {
    store.set_fuel(fuel);
}

/// Build a wasmtime engine with a fuel-limit policy wired.
pub fn engine_with_fuel_policy() -> anyhow::Result<wasmtime::Engine> {
    let mut config = wasmtime::Config::new();
    config.consume_fuel(true);
    Ok(wasmtime::Engine::new(&config)?)
}
