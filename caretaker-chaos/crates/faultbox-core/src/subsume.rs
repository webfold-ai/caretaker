//! Ptyktos subsumption convention — one Term at a different applicative.
//!
//! Every toxic, across every faultbox sub-crate, collapses to the
//! same structural shape:
//!
//! ```text
//! Toxic = { name, kind, attributes, stream }
//! ```
//!
//! The `kind` selects the applicative (latency on bytes, kill on a
//! process, kill on a docker container, kill on a k8s pod, trap on a
//! wasm module, reset on an arcbox sandbox, etc). `attributes`
//! parameterises it. `stream` is the per-occurrence probability for
//! the probabilistic kinds.
//!
//! spbench's collapse pattern: one Term per kind, the rest is
//! substitution. faultbox's collapse pattern: one Toxic struct, the
//! rest is which applicative + which attributes.

use crate::toxic::{Toxic, ToxicAttrs, ToxicKind};
// (Serialize removed — JSON goes through hashtrinity::codec::syntax::SyntaxTerm)

/// The single collapsed Term — every toxic serialises to this.
#[derive(Debug, Clone)]
pub struct CollapsedToxic<'a> {
    pub name: &'a str,
    pub kind: ToxicKind,
    pub attributes: &'a ToxicAttrs,
    pub stream: f64,
}

impl<'a> From<&'a Toxic> for CollapsedToxic<'a> {
    fn from(t: &'a Toxic) -> Self {
        CollapsedToxic {
            name: &t.name,
            kind: t.kind,
            attributes: &t.attributes,
            stream: t.stream,
        }
    }
}
