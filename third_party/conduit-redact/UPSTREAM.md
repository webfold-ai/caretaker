# conduit-redact, vendored

| | |
|---|---|
| Upstream | `conduit/redact` in https://github.com/webfold-ai/telos |
| Upstream commit | `cc6867a949239ba088b4da2e9635826a239ace34` (telos main after PR 33 and PR 34: caretaker's prefixed and bare ULIDs survive the seam; the clock-aware entry point `redact_output_at(text, now_unix_ms)`, with the clock read and the clock-less entries compiled out on wasm32) |
| Licence | Apache-2.0 (see `LIFTED-FROM.md`; the vendored betterleaks rules are MIT, `LICENSE-betterleaks`) |
| Diff result | after the copy, 31 of the 32 upstream files are byte-identical at that sha; the one that differs is `src/entropy.rs` (the local delta below). The only files here that upstream does not ship are this file and `rustfmt.toml`. Before the copy, against the previous vendoring (`f33c9ee9`): 21 of the 25 files in common already byte-identical, 4 changed upstream (`README.md`, `src/credential.rs`, `src/entropy.rs`, `src/lib.rs`), 7 new upstream (`scripts/check-wasm32.sh`, `scripts/wasm32-probe.js`, `tests/clock.rs`, `tests/fixtures/caretaker-ulids.txt`, `tests/ulid_ids.rs`, `wasm/Cargo.toml`, `wasm/src/lib.rs`) |
| Local delta | one label in `src/entropy.rs`: `h1:` (the Go module hash) joins the digest labels, because the core exempts `sha256:` but not `h1:` and item 626 names Go `h1:` as a shape that must pass. Re-applied after every copy. Recorded to upstream, not forked per consumer. |
| Tests here | the crate's own suite at that sha, on the build box: 168 passed, 0 failed (`cargo test --manifest-path third_party/conduit-redact/Cargo.toml`). `wasm/` and `scripts/` are carried so the copy is whole; caretaker neither builds nor runs them (the wasm32 gate needs the target and node, and is telos's). `caretaker-redact/tests/typed_ids.rs` is caretaker's own control over this copy: a `chg_` and a `polrec_` evidence line survive unchanged, `token_chg_<ulid>` does not. |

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

Extract `conduit/redact` from telos at a named commit (`git archive <sha> conduit/redact | tar -x`),
copy every upstream file over this directory, and keep the two files of this repository's own (`UPSTREAM.md`,
`rustfmt.toml`). Record the per-file result before the copy (which files in common are already byte-identical,
which changed upstream, which are new) and after it (only `src/entropy.rs` may differ). Re-apply the one `h1:`
label if upstream still lacks it, then run the crate's own tests
(`cargo test --manifest-path third_party/conduit-redact/Cargo.toml`) and caretaker's controls over it
(`cargo test -p caretaker-redact`). `cargo fmt --all` of the workspace formats this directory too (a path
dependency is formatted with its dependents; the review of round 2 measured it), so the copy is held to caretaker's
fmt gate: after a copy, run it, and count every file it changes as part of the local delta (`src/entropy.rs` wraps
the label's line). The crate's own test run writes a `Cargo.lock` beside it, its own workspace's; upstream ships none
and it is not committed.
