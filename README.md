# spbench

Persona-driven benchmark runner (forgefold). The persona library drives benchmarks; webfold provides CDP tasks; modelfold is the model under test. Ptyktos primitives underneath.

## What it is

spbench is part of the Ptyktos substrate — a Rust-native stack extracted from
the Ptyktos fold monorepo and now published as a stand-alone crate.

## Build

```sh
cargo build --release
```

## Surfaces

| Surface | Where |
|---|---|
| Crate root | `src/lib.rs` |
| Binary (if any) | `src/bin/<bin>` |

## Integration

Pin via Cargo:

```toml
[dependencies]
spbench = { path = "../spbench" }
```

Ptyktos substrate: crates.io: `spbench`

## License

SPDX: `Apache-2.0`. Ptyktos substrate (fold-extracted).
