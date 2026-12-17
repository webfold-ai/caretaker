# conduit-redact, vendored

| | |
|---|---|
| Upstream | `conduit/redact` in https://github.com/webfold-ai/telos (it moved here from the conduit tree) |
| Upstream commit | `d19c7802` (telos main; the output-redaction seam, Orca item 621) |
| Licence | Apache-2.0 (see `LIFTED-FROM.md`; the vendored betterleaks rules are MIT, `LICENSE-betterleaks`) |
| Local delta | one label in `src/entropy.rs`: `h1:` (the Go module hash) joins the digest labels, because the merged core exempts `sha256:` but not `h1:` and the item names Go `h1:` as a shape that must pass. Recorded to upstream, not forked per consumer. `rustfmt.toml` (the crate's own formatting config) and this file are the other additions; `cargo fmt --all` also reflowed `tests/ksuid_ids.rs` and `tests/detect_categories.rs` (whitespace only, no behaviour change). |

## Why vendored instead of a Cargo git dependency

`conduit-redact` is not published to crates.io, and it is its own workspace
(`redact/Cargo.toml` has `[workspace] members = []`), so Cargo cannot address it
as a package inside a git dependency on the telos repository. The source is
copied verbatim at the commit above rather than reimplemented: this is the one
secret-redaction implementation in caretaker. `caretaker-redact` composes it
with the PII detector and is the one function every emission seam calls.

When the crate is published (or made a workspace member), delete this
directory and replace the path dependency with the version/tag dependency.

## Regenerating

Extract `conduit/redact` from telos at a named commit
(`git archive <sha> conduit/redact | tar -x`), keep `LIFTED-FROM.md`,
`LICENSE-betterleaks`, `rustfmt.toml` and this file, and run the crate's own
tests (`cargo test --manifest-path third_party/conduit-redact/Cargo.toml`).
