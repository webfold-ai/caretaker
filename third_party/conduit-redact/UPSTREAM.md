# conduit-redact, vendored

| | |
|---|---|
| Upstream | `conduit/redact` in https://github.com/webfold-ai/telos |
| Upstream commit | `f33c9ee9e84985e5751b262bfc35ba4ff6c435f2` (telos main after PR 30; the prefixed-KSUID fix and the allowlisted resource prefixes) |
| Licence | Apache-2.0 (see `LIFTED-FROM.md`; the vendored betterleaks rules are MIT, `LICENSE-betterleaks`) |
| Diff result | every vendored file byte-identical at that sha; the only entries `diff -rq` reports are this file and `rustfmt.toml` |
| Local delta | one label in `src/entropy.rs`: `h1:` (the Go module hash) joins the digest labels, because the merged core exempts `sha256:` but not `h1:` and item 626 names Go `h1:` as a shape that must pass. Recorded to upstream, not forked per consumer. `cargo fmt --all` also reflowed two test files (whitespace only). |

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
`LICENSE-betterleaks`, `rustfmt.toml` and this file, re-apply the one `h1:` label
if upstream still lacks it, and run the crate's own tests
(`cargo test --manifest-path third_party/conduit-redact/Cargo.toml`).
