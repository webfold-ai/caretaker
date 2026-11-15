//! WASM trap injection without a WASM runtime.
//!
//! The imported crate pulled in `wasmtime` for two one-line helpers (`Store::set_fuel`,
//! `Config::consume_fuel`). A runtime embedder can set fuel itself; what chaos needs is a budget of host
//! calls after which the next one fails, which is a counter.

use std::sync::atomic::{AtomicU64, Ordering};

/// The injected failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("injected wasm trap: host-call budget of {budget} exhausted")]
pub struct Trap {
    pub budget: u64,
}

/// A budget of host calls. Call [`HostCallBudget::spend`] at the top of each host function; once the budget is
/// used up every call returns [`Trap`], which the embedder turns into a trap.
#[derive(Debug)]
pub struct HostCallBudget {
    budget: u64,
    used: AtomicU64,
}

impl HostCallBudget {
    pub fn new(budget: u64) -> Self {
        HostCallBudget {
            budget,
            used: AtomicU64::new(0),
        }
    }

    pub fn spend(&self) -> Result<(), Trap> {
        if self.used.fetch_add(1, Ordering::Relaxed) < self.budget {
            Ok(())
        } else {
            Err(Trap { budget: self.budget })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traps_exactly_after_the_budget() {
        let b = HostCallBudget::new(3);
        assert!((0..3).all(|_| b.spend().is_ok()));
        assert_eq!(b.spend(), Err(Trap { budget: 3 }));
        assert_eq!(b.spend(), Err(Trap { budget: 3 }));
        assert!(HostCallBudget::new(0).spend().is_err());
    }
}
