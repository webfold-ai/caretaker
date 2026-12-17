# conduit-redact, vendored

| | |
|---|---|
| Upstream | `conduit/redact` in https://github.com/webfold-ai/conduit |
| Upstream commit | `73b1ba667de9b10c49c118f142eade4105cd3d27` (2026-11-27) |
| Licence | Apache-2.0 (see `LIFTED-FROM.md`; the vendored betterleaks rules are MIT, `LICENSE-betterleaks`) |
| Local delta | one addition in `src/bearer.rs`: a general `Authorization: Bearer <token>` rule (the vendored corpus only carries a curl-header composite). `src/lib.rs` registers it in `redact` and `detect_categories`. The Stripe-shaped fixture in `tests/detect_categories.rs` was made obviously synthetic (`sk_live_SYNTHETIC...`) because GitHub push protection refuses the upstream literal; it still exercises the same vendor rule. Everything else is upstream verbatim. |

## Why vendored instead of a Cargo git dependency

`conduit-redact` is not published to crates.io, and it is its own workspace
(`redact/Cargo.toml` has `[workspace] members = []`), so Cargo cannot address it
as a package inside a git dependency on the conduit repository. The source is
copied verbatim at the commit above rather than reimplemented: this is the one
secret-redaction implementation in caretaker, and `caretaker-domain/src/redact.rs`
is the one function every emission seam calls.

When conduit publishes the crate (or makes it a workspace member), delete this
directory and replace the path dependency with the version/tag dependency.

## Regenerating

Copy `conduit/redact` at a named commit, keep `LIFTED-FROM.md`,
`LICENSE-betterleaks` and this file, and run the crate's own tests
(`cargo test --manifest-path third_party/conduit-redact/Cargo.toml`).
