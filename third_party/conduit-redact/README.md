# conduit-redact

Atlas's single source of truth for secret redaction. String in, redacted string
out, plus a tally of what was replaced.

```rust
let out = conduit_redact::redact("deploy with API_KEY=supersecretvalue123");
assert!(out.text.contains("[REDACTED]"));
assert_eq!(out.counts.total(), 1);
```

## Where it sits

Redaction runs **before persistence, not before upload**. Atlas records agent
Sessions to disk; an agent that reads a `.env` puts its contents verbatim into
the transcript, and a shell command that prints a token puts it in the tool
result. Scrubbing on the way in means the local store is never itself a place a
secret lives, so every downstream feature inherits the guarantee instead of
needing its own pass — and there is exactly one code path that can be forgotten
rather than two.

The crate is pure: no I/O, no async, no logging of the content it processes, no
Tauri runtime. That is what makes it testable as a flat table and cheap enough to
sit on the turn-completion path.

## The six layers

A string is redacted if **any** layer flags it. Each catches a class the others
provably miss:

| Layer | Catches | Why the others miss it |
| --- | --- | --- |
| Shannon entropy | random-looking tokens | the only layer that works on a format nobody has a rule for |
| Vendored rules | ~310 known provider formats | entropy too low, or alphabet too narrow, to clear the threshold |
| Provider prefixes | `sk-`, `ghp_`, `xox…`, `sb_secret_` | corpus rules are length-pinned or composite, and miss a key quoted alone |
| Credentialed URIs | `scheme://user:pass@host` | memorable passwords have low entropy and match no vendor format |
| Connection strings | JDBC, keyword DSN, semicolon | the credential is structural, not a token |
| Credential key/value | `DB_PASSWORD=…` | the *key* is the only evidence; the value has no shape |

## Over-redaction is a failure too

A transcript reduced to `[REDACTED]` is as useless as one that leaks, and it is
the failure nobody reports — there is no raw copy to recover from, so a false
positive is permanent, silent data loss. Documentation placeholders, `${VAR}`
expansions, mask runs, ordinary identifiers (`token_count`, `cache_key`, `PWD`)
and git SHAs are held out deliberately, and `tests/negatives.rs` is load-bearing
rather than decorative.

That property is also what makes redaction **idempotent**: the placeholder is
itself recognised as a placeholder, so a second pass is a no-op.

Identifiers are held out too, and an identifier inside a compound one still
is. A KSUID or ULID whose timestamp is plausible, bare or behind a prefix its
issuer mints (the LangWatch fork's id constructors - `resources.ts` and the
`generate("…")` call sites its source carries, `authzcmd` among them - and
caretaker's `typed_id!`), is not a secret; the fork's environment segment is a
shape (`local_`, `e2e_`, any `[a-z][a-z0-9]{0,15}_`), because the fork has no
environment enum. Two of the fork's names are not ids but **capability tokens**
and are the token class instead: `ait`, the connected agent's session token, and
`invite`, the invite code in the accept link - `[env_](ait|invite)_<29>` is
replaced whole on every seam and in a link's query, whatever its entropy. The
entropy layer reads one segment of a compound at a time - `:` `.` `,` `;` `|`
`/` and the JSON punctuation cut it - so `<org-id>:billing-source`,
`custom_role_changed:<event>:<org>:<holder>` and `/orgs/<id>/billing` keep every
id and every separator, while a credential segment among them (`token_<opaque>`,
a provider token, an opaque key) is still replaced and only it. The resource
allowlist is what stops a credential from buying the exemption (`token_<suffix>`
is a word; `token_project_<suffix>` is shape-valid as an id and the credential
layer still redacts its value), and a label beats an id: a value of an id's
shape behind a credential word is a labelled credential on every seam, in the
flat forms (`token:<id>`, `token: <id>`, `token=<id>`) and under a JSON key
the walk otherwise reads as nothing (`{"token":"<id>"}`). `tests/compound_ids.rs`
carries the staging shapes, the fork's own `local_` ids at 0 of 200 changed per
resource, and the labelled-id rows.

## The clock, and the wasm32 binding

One rule in the crate reads a clock: the ULID window, which accepts a caretaker
id minted up to a day ahead of now. `wasm32-unknown-unknown` — the target the
LangWatch binding builds for — has no clock: `std::time::SystemTime::now()`
compiles there and panics at run time ("time not implemented on this
platform"), and no `unwrap_or` downstream catches a panic. Before the clock
became a parameter (Orca item 635 follow-up) the binding trapped with
`unreachable` on the first bare ULID and, independently, on the first prefixed
one; the 600 KSUID controls survived because their window is a constant.

So the read lives in one function, `now_unix_ms()`, gated
`#[cfg(not(target_arch = "wasm32"))]`, and every entry that needs it is the
clock-less twin of the clock-aware one:

| entry | compiled | clock |
| --- | --- | --- |
| `redact_output_at(text, now_unix_ms) -> Redacted` | every target | the caller's, milliseconds since the Unix epoch, read once per call |
| `redact_output_text_at(text, now_unix_ms) -> String` | every target | the same, returning the text an ABI hands back |
| `redact_output`, `redact`, `redact_auto`, `redact_output_auto`, `redact_json`, `redact_output_json`, `redact_bytes`, `detect_categories`, `detect_output_categories` | off wasm32 only | read once inside the call, as before |

A wrapper that calls a clock-less entry on wasm32 gets a compile error (`E0425`:
the function is not there), not a trap on the first id. Natively nothing
changes: `redact_output(text)` is `redact_output_at(text, now_unix_ms())`, and
`tests/clock.rs` holds the two equal on caretaker's fixture at one read of the
clock.

### The binding contract (LangWatch)

The wasm binding calls `conduit_redact::redact_output_at(text, Date.now())` —
the host's clock passed in — and the module imports nothing. The exports, exactly:

| export | Rust signature | wasm | meaning |
| --- | --- | --- | --- |
| `lw_alloc` | `fn lw_alloc(len: usize) -> *mut u8` | `(i32) -> i32` | a buffer the host writes UTF-8 input into |
| `lw_free` | `fn lw_free(ptr: *mut u8, len: usize)` | `(i32, i32) -> ()` | free a buffer from `lw_alloc` with the same length |
| `lw_redact_output_at` | `fn lw_redact_output_at(ptr: *const u8, len: usize, now_unix_ms: u64) -> usize` | `(i32, i32, i64) -> i32` | redact the input at the output seam against `now_unix_ms`; returns the output length, or `0xffffffff` (`usize::MAX`) when the input was not UTF-8 |
| `lw_output_ptr` | `fn lw_output_ptr() -> *const u8` | `() -> i32` | start of the last successful output, valid until the next call |

On the TypeScript side that is
`exports.lw_redact_output_at(ptr, byteLength, BigInt(Date.now()))` —
`now_unix_ms` is an `i64`, so it must be a `BigInt`; a `Number` is a `TypeError`
at the boundary, never a silently wrong clock. The output is read from
`lw_output_ptr()` for the returned length *after* the call returns (the buffer
may grow), then `lw_free(ptr, byteLength)`. A trap, a missing export or
`0xffffffff` is `RedactionUnavailableError`; the caller never falls back to the
input.

`lw_redact_output(ptr, len)` is retired: the clock-less entry it called is not
compiled on wasm32. `wasm/src/lib.rs` is the reference binding this table is
stated by — `redact_output_text_at(input, now_unix_ms)` into a thread-local
output buffer — and the gate below builds it and runs the fixture through it.

The clock only ever moves the window: a clock that is behind makes a genuinely
new id look like a key and replaces it (over-redaction, never a leak), and a
clock that is ahead widens the window by the day's skew and no further.

### The gate

```sh
rustup target add wasm32-unknown-unknown   # once, on the build host
conduit/redact/scripts/check-wasm32.sh     # needs node for the last step
```

`cargo check --locked --target wasm32-unknown-unknown` cannot see a clock read
— it compiles — so the gate also builds the rlib a binding links, builds the
reference binding (a cdylib, the crate type the LangWatch binding is) with the
binding's release profile, and runs every ULID of
`tests/fixtures/caretaker-ulids.txt` bare and behind `chg_`, plus the credential
controls, through it in node (`scripts/wasm32-probe.js`): no trap, 400 of 400
ids kept, every credential redacted. Without node the gate fails and says why;
it never skips silently. The crate ships no `Cargo.lock` (the repo ignores
dependency lockfiles) and `--locked` refuses to create one, so the gate
generates the lockfile where it is missing and holds every step to it; the
file stays untracked.

## Vendored rules

`src/vendor_rules.rs` is generated from the
[betterleaks](https://github.com/betterleaks/betterleaks) default configuration
(MIT, © 2026 Zachary Rice). Regenerate with:

```sh
python3 scripts/gen_vendor_rules.py path/to/betterleaks.toml
cargo test   # `every_vendored_rule_compiles_under_the_rust_regex_crate` is the gate
```

The generator documents every exclusion and every pattern rewrite, so a dropped
rule is a recorded decision rather than a silent gap. Rules compile lazily and
are gated behind a keyword prefilter, so a typical call touches a handful of the
310 and the rest never compile at all.

The layered approach — entropy, vendor corpus, provider prefixes, credentialed
URIs, connection strings, bounded credential pairs — is what lets each layer
stay narrow: no single detector has to catch every secret shape, so none has to
be loose enough to flag ordinary text. Provenance for the borrowed pieces is in
`LICENSE-betterleaks`.
