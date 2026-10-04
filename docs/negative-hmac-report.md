# caretakerd — negative webhook HMAC test coverage + mutation control

Worktree: `/home/ctown/orca/workspaces/caretaker/caretakerd-negative-hmac`
Base commit: `c591c17`
Commits: `0807b71`, `caa8203`, `8010b8f`
Files touched across all three commits: **`caretakerd/src/webhook.rs` only.**

## 1. Where the verification lives

The comparison the task asked for is not in `caretakerd` itself; `caretakerd`
owns the HTTP boundary and delegates to the forge adapters:

- **GitHub** — `caretaker-forge-github/src/lib.rs:198` `GitHubAdapter::verify_signature`.
  `X-Hub-Signature-256` = `sha256=` + `HMAC_SHA256(secret, body)`, compared with
  the constant-time `Self::ct_eq`. Fails closed on `webhook_secret.is_empty()`.
  This is the path exercised by the new tests.
- **GitLab** — `caretaker-forge-gitlab/src/lib.rs:196` `verify_token`;
  `X-Gitlab-Token` is a constant-time compare of the raw shared token.
- **Gitea** — `caretaker-forge-gitea/src/lib.rs:186` `verify_signature`;
  hex HMAC over the body, secret taken from the
  `x-caretaker-webhook-secret-test` header.

`caretakerd/src/webhook.rs:receive` calls `adapter.verify_webhook(...)` and maps
any error to `401 "signature verification failed"`. The tests drive that real
handler over a real `axum::serve` listener on an ephemeral port, so they assert
genuine HTTP status codes and delivery counts — not mock interactions.

## 2. Tests added (13, all in `caretakerd/src/webhook.rs`)

`caretakerd` bin test count went **28 → 41**.

Positive control (1)
- `correctly_signed_delivery_is_accepted` — a correctly signed delivery still
  returns 200 with `"accepted":0`. Without this, every "rejected" assertion below
  could be satisfied by a router that rejects everything.

Bad signature (4)
- `signature_over_a_different_body_is_rejected`
- `signature_from_the_wrong_secret_is_rejected`
- `signature_with_a_single_flipped_nibble_is_rejected`
- `missing_signature_header_is_rejected`

Replayed delivery id (2)
- `replayed_delivery_id_is_rejected` — byte-identical resend of an accepted
  delivery → 401, and `deliveries()` stays at 1.
- `a_refused_delivery_releases_its_id_for_a_genuine_retry` — fail-closed on the
  signature must not poison the replay guard; the forge's genuine retry of the
  same id still lands (200).

Missing secret (2)
- `an_empty_configured_secret_refuses_every_delivery` — refuses even a signature
  that is *correct* for the empty key.
- `an_empty_configured_secret_refuses_even_without_a_header`

Known-gap pins (2) — see §4
- `short_secret_is_accepted_today_known_gap`
- `webhook_signatures_carry_no_timestamp_known_gap`

Oracle self-check (2)
- `hmac_oracle_matches_rfc4231_test_case_1`
- `hmac_oracle_matches_rfc4231_test_case_2`

### Signing oracle

Signing uses an **independent** RFC 2104 HMAC-SHA256 built on `sha2` (already a
`caretakerd` dependency), deliberately not the `hmac` crate. A shared
implementation would make the tests tautological. The oracle is pinned to the two
published RFC 4231 vectors, so a bug in the oracle cannot mask a bug in
production. This avoided adding a dependency (and `Cargo.lock` churn).

## 3. Mutation control

Inverted the comparison in `caretaker-forge-github/src/lib.rs`:

```diff
-   if Self::ct_eq(sig_hex.as_bytes(), expected.as_bytes()) {
+   if !Self::ct_eq(sig_hex.as_bytes(), expected.as_bytes()) {
```

`cargo test -p caretakerd --bin caretakerd webhook::hmac_negative` went **RED on
8 tests**, then **GREEN on 41/41** after restoring the line.

Red test names:
```
webhook::hmac_negative::correctly_signed_delivery_is_accepted
webhook::hmac_negative::signature_over_a_different_body_is_rejected
webhook::hmac_negative::signature_from_the_wrong_secret_is_rejected
webhook::hmac_negative::signature_with_a_single_flipped_nibble_is_rejected
webhook::hmac_negative::replayed_delivery_id_is_rejected
webhook::hmac_negative::a_refused_delivery_releases_its_id_for_a_genuine_retry
webhook::hmac_negative::short_secret_is_accepted_today_known_gap
webhook::hmac_negative::webhook_signatures_carry_no_timestamp_known_gap
```

The five that correctly stayed green are the ones that must *not* depend on the
comparison: the two RFC 4231 oracle vectors, the two empty-secret refusals
(which short-circuit before the comparison), and the missing-header case.

The mutation was reverted before committing; `git diff` on
`caretaker-forge-github` is empty.

### Bug this caught (in the test, not in production)

The first draft of `signature_with_a_single_flipped_nibble_is_rejected` flipped
the **first** byte of the header — which is the `s` of `sha256=`. It was only
ever testing the prefix check, and it stayed green under the mutation, which is
exactly what a mutation control is for. It now flips the **last** hex digit of
the digest, preserving both the `sha256=` prefix and the 64-char length, and it
goes red under the mutation as it must. No production behaviour was changed.

## 4. Two requested cases have no production behaviour — NOT IMPLEMENTED

The task listed five negative outcomes. Three exist and are tested. The other two
**do not exist anywhere in production code** (grepped `skew|tolerance|short|MIN`
across `caretakerd`, `caretaker-forge`, `-github`, `-gitlab`, `-gitea`).

**Clock skew — does not exist.** GitHub, Gitea and GitLab all sign a body that
carries no signing timestamp, so there is no skew window to bound. Implementing
one would reject every real GitHub delivery. `webhook_signatures_carry_no_timestamp_known_gap`
pins the current behaviour: a captured body+signature replayed later under a
*fresh* delivery id is accepted (200), because the delivery-id replay guard is
the only defence.

**Short secret — does not exist.** `verify_signature` guards only
`webhook_secret.is_empty()`; there is no minimum-length check, so a 1-byte secret
is a live configuration. `short_secret_is_accepted_today_known_gap` pins that.

### SUPERSEDED (see §8): the minimum secret length guard has since landed

**A 16-byte (or any) minimum-secret-length guard was NOT implemented.** It was
raised with the coordinator as a blocking decision (`ask` msg_b817995f36db) and
the 600s timeout expired unanswered, so the task's own guardrail was followed:
*"do not weaken or change production behaviour except where a test proves a real
bug."* A min-length check is new production behaviour, not a bug fix proven by a
test, and it can refuse a currently-working deployment's configured secret.
**This needs an explicit go/no-go before anyone lands it.**

Note `caretaker-emit/src/lib.rs:253` already enforces `secret.len() >= 32` for
its own signing path — so the repo has a precedent for a bound, and the forge
webhook path is inconsistent with it. That is worth a decision, not a silent
change from a test task.

## 5. Merge gate (verbatim)

### `cargo fmt --all -- --check` — RED, pre-existing
16 diffs remain, all in files this task never touched. `caretakerd/src/webhook.rs`
is **clean** (it was fmt-clean'd in `8010b8f`; before that commit the count was 24,
so this change strictly reduces the debt).
```
2 caretakerctl/src/main.rs
2 caretaker-dashboard/src/lib.rs
8 caretaker-emit/src/lib.rs
1 caretaker-harness/src/harness.rs
2 caretaker-harness/src/integrations/faultbox.rs
1 caretaker-harness/src/manifest.rs
```
Cause: `rustfmt.toml` sets nightly-only options (`format_strings`,
`imports_granularity`, `group_imports`, `condense_wildcard_suffixes`,
`normalize_comments`) that the pinned stable rustfmt ignores, so it wants to
reformat them the other way. Pre-existing on base commit `c591c17`.

### `cargo check --workspace --all-targets --quiet` — GREEN, exit 0

### `cargo clippy --workspace --all-targets -- -D warnings` — RED, pre-existing
8 errors, all `uninlined_format_args` / `should_implement_trait`, all in crates
this task never touched:
```
caretaker-cargo/src/schedule.rs:66:34
caretaker-emit/src/lib.rs:85:5
caretaker-emit/src/lib.rs:120:5
caretaker-emit/src/lib.rs:157:5
caretaker-emit/src/lib.rs:217:17
caretaker-harness/src/integrations/faultbox.rs:46:20
caretaker-harness/src/integrations/faultbox.rs:47:19
caretaker-harness/src/integrations/faultbox.rs:74:19
```
**Zero diagnostics attributable to this change.** Proof: re-running the whole
workspace clippy with only those two pre-existing lint classes allowed
(`-A clippy::uninlined_format_args -A clippy::should_implement_trait`) yields
**0 diagnostics across every crate and target, including the 13 new tests.**

### `cargo test --workspace --quiet -j2 -- --skip scripts_emit_compatible_jsonl` — GREEN
All unit and integration binaries passed, `caretakerd` 41/41.
One intermediate run reported `E0463: can't find crate` for the `caretaker` facade
doctest step (`extern location ... does not exist` for 18 sibling rlibs). That is
rlib eviction in the **shared** `CARGO_TARGET_DIR` under disk pressure (root was
at 98%), not a test failure: re-running `cargo test -p caretaker --doc` standalone
gives `test result: ok. 0 passed; 0 failed`. Worth a separate ticket — a shared
target dir at 98% full can produce phantom failures.

### `cargo deny check advisories` — RED, pre-existing
```
error[unsound]: Potential undefined behavior when calling Remote::list()
error[unsound]: Potential undefined behavior when dereferencing Buf struct
error[unsound]: Potential undefined behavior with Signature from a buffer-created BlameHunk
warning[yanked]: detected yanked crate (try `cargo update -p yoke-derive`)
```
All from `git2 v0.18.3` (via `caretaker-bump`) and `yoke-derive`. Pre-existing,
unrelated to this change.

## 6. Separate pre-existing finding: unbounded test recursion

`benchmarks/collect_evidence.sh:83` runs `cargo test --workspace` **with no
`--skip`**, which runs the `scripts_emit_compatible_jsonl` test, which runs that
same script again — unbounded recursion. This hung two `cargo test --workspace`
runs (killed with SIGTERM, exit 143) before the `--skip` form was used.

**`benchmarks/collect_evidence.sh:83` has no recursion guard.** Recommend a
re-entrancy env guard (e.g. bail if already inside the script) so the script
cannot invoke the suite that invokes the script.

## 8. Addendum: the minimum-secret guard landed at 32 bytes

§4 and the verdict below describe the state at the time that report was written.
The go/no-go this section was blocked on has since been given, and the guard is
now implemented in production code.

**Behaviour (small, intended).** `caretaker-forge::MIN_WEBHOOK_SECRET_BYTES = 32`
is the single declared minimum. Every adapter that uses a shared secret now
fails closed below it — GitHub `X-Hub-Signature-256`, Gitea `X-Gitea-Signature`
and GitLab `X-Gitlab-Token` all return the same `ForgeError::WebhookSignature`
the bad-signature path returns (caretakerd maps both to 401) even when the
presented signature or token is byte-correct. The empty-secret refusal is
unchanged. One length-only warning is logged at adapter construction (GitHub,
GitLab) or first use (Gitea, where the secret arrives per request); the value is
never logged. No clock-skew check was added —
`webhook_signatures_carry_no_timestamp_known_gap` is untouched.

**Why 32, not 16:** `caretaker-emit/src/lib.rs:253` already refuses to *sign*
with a secret under 32 bytes. The inbound path now matches that outbound bound
rather than inventing a second number. `caretaker-emit` has no dependency on
`caretaker-forge`, so emit keeps its own literal and the constant is declared in
the shared crate all three adapters already depend on.

**Tests replaced/added.** `short_secret_is_accepted_today_known_gap` is replaced
by `a_31_byte_secret_is_refused_even_with_a_correct_signature` (401, zero
deliveries persisted) and `a_32_byte_secret_still_verifies_a_valid_signature`
(200, one delivery). The same refusal/acceptance pair was added to the Gitea and
GitLab adapter unit tests. **Mutation control:** deleting the three length guards
turned exactly those four refusal tests RED
(`caretaker-forge-github tests::a_31_byte_secret_is_refused_even_with_a_correct_signature`,
`caretaker-forge-gitea …`, `caretaker-forge-gitlab tests::a_31_byte_secret_is_refused_even_with_a_correct_token`,
`caretakerd webhook::hmac_negative::a_31_byte_secret_is_refused_even_with_a_correct_signature`);
restoring them returned all of them to GREEN.

**Fixtures lengthened** (all were shorter than 32 bytes and reached a verification
path): `caretakerd/src/webhook.rs` `test-webhook-secret` (15 sites) and
`attacker-guessed-secret` (2 sites — lengthened so the wrong-secret test still
exercises a length-valid mismatch rather than tripping the new guard),
`caretaker-forge-github` `shared-secret` (3 sites),
`caretaker-forge-gitlab` `right` in `verify_token_accepts_only_matching_string`,
and `caretaker-forge-gitea` `b"super-secret"` / `b"wrong-secret"` in
`signature_round_trip`. Deliberately left short because they never reach a
verification path: `shared-secret-1234` in both adapters' `Debug`-redaction tests
and `bench-secret-shhh` in `caretaker-bench/benches/bench_webhook.rs`.

**Gate at the time of landing** (rebased onto `13b00d6`, the recursion-guard
merge): `cargo fmt --all -- --check` = the same 16 pre-existing hunks in the same
6 files, none in a touched file; `cargo check --workspace --all-targets --quiet`
= GREEN; `cargo clippy --workspace --all-targets -- -D warnings` = only the four
pre-existing `caretaker-emit` errors listed in §5; `cargo test --workspace
--quiet -j2` with **no** `--skip` (the §6 recursion guard has landed) = GREEN;
`cargo deny check advisories` = the pre-existing `git2` unsound advisories and
the yanked `yoke-derive`. §6's missing recursion guard is now closed upstream, so
the `--skip` in §5 is no longer required.

## 7. Verdict

**BLOCKED-WITH-REASON** — not on the substance of this change.

The delivered work is complete and self-verified: 13 negative-path tests over the
real HTTP boundary, mutation control proven red-then-green, zero new lints, zero
new fmt debt, no production behaviour altered.

It cannot be marked READY-TO-MERGE because:
1. Three of the five gate steps are red **on the base commit `c591c17`**, in
   crates this task never touched (`cargo fmt`, `cargo clippy -D warnings`,
   `cargo deny check advisories`). Merging on top of a red gate needs an explicit
   decision, not a silent pass.
2. The 16-byte minimum-secret guard the coordinator's message referenced was
   **never implemented** — it was escalated and unanswered, and it is a
   production behaviour change requiring sign-off.