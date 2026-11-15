# Third-party notices — `spbench`

## `proptest-rs/proptest` (Apache-2.0 OR MIT)

Files in `src/property.rs` lift the proptest `ValueTree` trait shape
and a handful of canonical shrinkers (`IntShrinker`, `VecShrinker`,
`IntStrategy`).

| This crate | Upstream |
|---|---|
| `src/property.rs::ValueTree` trait | `proptest/src/strategy/traits.rs::ValueTree` |
| `src/property.rs::Strategy` trait | `proptest/src/strategy/traits.rs::Strategy` |
| `src/property.rs::IntShrinker` | `proptest/src/sample.rs::Shrink::Int` (shape) |
| `src/property.rs::VecShrinker` | `proptest/src/sample.rs::Shrink::Vec` (shape) |
| `src/property.rs::IntStrategy` | `proptest/src/num` and `proptest/src/sample.rs::subsequence` (shape) |

### License

Apache-2.0 OR MIT (dual). `SPDX-License-Identifier: Apache-2.0` on
the file; choose either per the dual-license grant. Original
copyright: 2017, 2018 The proptest developers / Jason Lingle.

### Modifications

- Removed proptest's deep combinator tree (`Filter`, `FilterMap`,
  `Flatten`, `Fuse`, `Lazy`, `Map`, `Recursive`, `Shuffle`). We lift
  only the trait + a small set of canonical impls; the rest is ~3 MB
  of proptest infrastructure we don't need.
- Replaced proptest's `Rng::gen()` call site with a deterministic
  `seed % span` mapping in `IntStrategy::new_tree`. proptest uses a
  more sophisticated distribution that requires its `TestRunner`
  infrastructure; the simple uniform mapping is correct enough for
  property-driven bench regression detection and reproducible from
  the seed.

## `antithesishq/fluke` (MIT) — concept only

`src/impurity.rs` lifts the *idea* of a deterministic impurity log:
hash a structured set of run-affecting inputs (env vars, file mtimes,
file content hashes, kernel release, binary hash, git HEAD) into a
content-addressed fingerprint; diff fingerprints across runs to
surface "what changed between run N and run N+1".

fluke's actual implementation is Nix-specific — it patches Nix to
emit structured impurity metadata during a Nix evaluation, which is
unrelated to a single bench run. We lift the schema, not the code;
this is consistent with fluke's own README:

> "Fluke is a tracing-based Nix evaluation cacher, which tracks a
>  given evaluation's impurities... primarily by using Watchman"

### License

The lifted code is original (no source from fluke). The conceptual
attribution is in the file's header comment.

## `antithesishq/testscript-rs` (Apache-2.0)

Not lifted in this crate. Lifted into caretaker-harness/src/scenario.rs.
