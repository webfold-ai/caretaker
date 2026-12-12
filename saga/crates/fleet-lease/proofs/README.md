# `fleet-lease` formal extraction and proofs (g11 / g11b / g1b / g11c)

> **STATUS.** T1–T4, and R1–R4 / E1–E2 for the `Renewed` / `Expired` events
> (g1b), are proved **over the Aeneas extraction of the shipped
> Rust** (`lean/Extracted.lean`, generated from `crates/fleet-lease/src/`
> by Charon 0.1.273 + Aeneas 44601605). There is no hand model. Every map
> operation the fold calls is a plain definition in the extraction (sorted
> `Vec<(u64, V)>` storage, `src/sorted_map.rs`), so `#print axioms` for every
> theorem shows only `propext`, `Classical.choice`, `Quot.sound`, and each
> `#print axioms` is pinned by `#guard_msgs` (a `sorry` or a new axiom fails
> `lake build`).
> `regen.sh --check` gates both the byte-for-byte extraction and the full
> `lake build`. One negative result: T2 does **not** hold for
> `ReleasedNoLease`, whose handler ignores its fence (proved below).
>
> **g11c (durable log).** L1–L4 (longest valid prefix, idempotence,
> append-then-recover, any truncation recovers a prefix) are proved over a
> second extraction, `lean/ExtractedLog.lean`, of `src/frame.rs`: the pure
> framing / CRC32 / torn-tail recovery core that `FileLog` now calls. Same
> tools, same gate, same axiom pins; see
> [Durable log: L1–L4](#durable-log-l1l4-g11c).

## Scope: what these proofs cover, and what they do not

**The theorems above are about `fold::apply` (and, for L1–L4, `frame::recover` /
`frame::encode_frame`) and nothing else.** They say the pure state machine rejects stale fences
and never double-creates a lease. They say **nothing** about the effects the host performs
after the fold has spoken: `Backend::spawn` / `Backend::destroy`, the order of the log append and
the backend call, restart reconciliation, or who is allowed to append.

Two host-level obligations used to be implicit and are now stated, implemented, **tested, and
explicitly UNPROVEN** (prose only; no `.lean` file was touched, and `lean/Extracted.lean` is
unchanged — the fold is not modified):

1. **Fence-at-target (unproven).** *A resource is destroyed only under the fence it was created
   under.* The per-lease `Fence` the fold issues is qualified by the owner epoch that issued the
   lease (`(epoch << 32) | fence`, `fleet_lease::LeaseLog::target_fence`), passed to
   `Backend::spawn` / `Backend::destroy`, recorded ON the target at creation (OCI annotation
   `io.tascloud.saga.fence`, or the Firecracker VM's `owner` file) and compared by the target on
   every `destroy`. Evidence: the C6 conformance scenario and its mutant
   (`saga-runner-backend/tests/conformance.rs`), `runnerd/tests/fence_at_target.rs`,
   `fleet-lease-store/tests/orphans.rs`. Not proved: that every `Backend` adapter implements the
   comparison (the real libcontainer / Firecracker adapters were only type-checked in the
   sandbox, not run), and that no code path calls an adapter with a fence other than the lease's.
2. **Single writer, monotone owner epoch (unproven).** *At most one process appends to a state
   directory, and each owner's epoch is greater than every earlier owner's.* Enforced by an
   exclusive `flock` on `<state_dir>/LOCK` held for the life of the store and an `OwnerEpoch`
   meta record appended at every open. Evidence: `fleet-lease-store/tests/single_writer.rs`,
   `runnerd/tests/binary.rs::a_second_daemon_on_the_same_state_dir_is_refused`. `flock` is
   advisory and per-host; a directory COPIED to another host is a second writer this cannot
   see — the epoch's clock floor and the per-namespace container naming are the (probabilistic)
   second layer, see `docs/SECURITY-NOTES.md`.

The write-ahead rule the fold's replay story depends on ("`Requested` is durable before
`backend.spawn`") is also host behaviour, not a theorem; its failure mode (crash between
`spawn` and `Spawned`) is closed by reconciliation, see the same notes.

## Files

| File | What it is |
|------|------------|
| `lean/Extracted.lean` | Aeneas output for `fold::apply` and everything it calls. Generated, never hand-edited; `regen.sh --check` regenerates and diffs it. |
| `lean/VecMap.lean` | The sorted-Vec map, proved once: list model of what the extracted `position`/`get`/`lease_info`/`get_mut`/`insert`/`remove` compute, get-after-put, sortedness preservation, `ok`-result inversion. |
| `lean/Theorems.lean` | T1–T4 and R1–R4 / E1–E2 over `extract_fold.fold.apply`, the `ReleasedNoLease` counterexample, `#print axioms` pinned by `#guard_msgs`. |
| `lean/ExtractedLog.lean` | Aeneas output for `frame::recover` and `frame::encode_frame` (crate name `extract_log`, so no Lean module sees both extractions). Generated, never hand-edited. |
| `lean/LogTheorems.lean` | L1–L4 over `extract_log.frame.*`, the list-level characterisation of `frame_end` they rest on, `#print axioms` pinned by `#guard_msgs`. |
| `regen.sh` | `write`: regenerate both extractions (local charon/aeneas). `--check`: regenerate, diff both byte-for-byte, then `lake build` everything on the build box via `box-run` (mirror named after the worktree root; override with `FLEET_LEASE_BOXRUN_DIR`). |

## Theorems

All statements are about `extract_fold.fold.apply : model.State → model.Event
→ Result (model.State × Vec model.Effect)`. `mget`/`mins`/`mset`/`mrem` are
list functions that `VecMap.lean` **proves** the extracted map operations
compute (e.g. `lease_info_eq`, `insert_eq'`, `get_mut_eq'`, `remove_eq`);
they are vocabulary, not assumptions.

| # | Lean name(s) | Statement | Proved | Over extracted code | Lines of proof |
|---|--------------|-----------|--------|---------------------|----------------|
| T1 | `T1_apply_total` | For every state with `Capacity` and every event, `apply s e = ok (s', effs)`: no panic, no overflow, no divergence. Rejections are the explicit `Effect::Reject` inside the `ok`. | yes | yes | 92 (+125 shared helpers: `tick` loops, `LeaseState` eq, clone) |
| T2 | `T2_stale_fence_eq_kinds` | For `Spawned`, `SpawnFailed`, `MarkedBusy`, `Released`, `Destroyed`, `DestroyFailed`, `Renewed`, `Expired`: if job `j` has a live lease `l` and the event fence `f ≠ l.fence`, then `apply s e = ok (s, [Reject j (StaleFence f l.fence)])` — state unchanged. | yes | yes | 77 for all T2 lemmas |
| T2 | `T2_stale_fence_requested` | `Requested` with `f < l.fence` for a live lease: same state, exactly one rejection (`AlreadyRetired` if the job is retired — that check runs first — else `StaleFence f l.fence`). | yes | yes | (in the 77) |
| T2 | `T2_stale_fence_requested_new` | `Requested` with no lease and `f > next_fence`: same state, one rejection. | yes | yes | (in the 77) |
| T2 | `released_no_lease_stale_changes_state`, `released_no_lease_ignores_fence` | **Negative result.** `ReleasedNoLease` ignores its fence (`apply` gives the same result for every fence) and, for a live lease with fence `F` and any `f < F`, still changes the state (job joins `retired`). T2 is false for this kind on the shipped code; behaviour was kept identical, not changed. `Tick` carries no fence. | yes (the counterexample) | yes | (in the 77) |
| T3 | `T3_duplicate_requested_idempotent` | If `apply s (Requested j p sp f) = ok (s1, _)` then `apply s1 (Requested j p sp f) = ok (s1, effs2)` and every effect in `effs2` is `Reject j _` (no second `Spawn`). No hypotheses. | yes | yes | 54 for both T3 lemmas |
| T3 | `T3_retry_with_issued_fence` | After a `Requested` that emitted `Spawn j _ F`, any `Requested j _ _ F` returns `ok (s1, [])`. | yes | yes | (in the 54) |
| T4 | `T4_lease_inv_preserved`, `T4_at_most_one_live_lease_per_job` | `LeaseInv s` (lease keys strictly increasing, each key equal to its lease's `job_id`) is preserved by `apply` for every event; under it no two live leases share a `job_id`. | yes | yes | 225 (incl. replay form) |
| T4 | `T4_replay` | From any state with an empty lease map (e.g. `State::default()`), every state reached by folding events through the extracted `apply` has at most one live lease per job id. | yes | yes (fold over extracted `apply`) | (in the 225) |
| R1 | `R1_renew_never_shortens` | Under `LeaseInv` (every reachable state): if `apply s (Renewed j f d) = ok (s', _)`, every lease present in `s` is present in `s'` with the same fence and state and a deadline `≥` the old one. | yes | yes | 126 for all R/E lemmas (incl. `renewed_cases`) |
| R1 | `R1_renew_sets_later_deadline` | If `Renewed` changes the state, the renewed lease's new deadline is exactly `d` and strictly later than the old one. | yes | yes | (in the 126) |
| R2 | `R2_renew_stale_fence_noop` | `Renewed` with `f ≠ l.fence` for a live lease: same state, one `StaleFence` rejection (the `Renewed` case of T2). | yes | yes | (in the 126) |
| R3 | `R3_renew_terminal_noop`, `R3_renew_no_lease_noop` | `Renewed` on a `Draining` (released) or `Expired` lease, for every fence and deadline: same state, only `Reject j _` effects. With no lease (destroyed, never created): same state, one `UnknownJob`. Renewal never resurrects. | yes | yes | (in the 126) |
| R4 | `R4_renew_idempotent` | Applying the same `Renewed` to the state it produced returns that state (a redelivered heartbeat applies once). No hypotheses. | yes | yes | (in the 126) |
| E1 | `E1_expire_terminal_noop` | `Expired` with the live fence on a `Draining`/`Expired` lease: `ok (s, [])`. (Other fences: the `Expired` case of T2.) | yes | yes | (in the 126) |
| E2 | `E2_expire_no_lease_noop` | `Expired` for a job with no lease: same state, one `UnknownJob`. | yes | yes | (in the 126) |
| — | `VecMap.lean` | Vec-map lemmas: `position_eq`, `get_eq`, `lease_info_eq`, `renew_info_eq`, `contains_eq`, `get_mut_eq'`, `insert_eq'`, `insert_ok_inv`, `insert_new_full`, `remove_eq`; `mget_mins` (get after put), `mget_mset_self` (read back a write-back), `mget_mset_ne` (a write-back leaves other keys alone, sorted lists), `sorted_mins` (put keeps sorted + unique), `sorted_mset`, `sorted_mrem`, `mget_of_mem`, `sorted_key_unique`. | yes | yes | 951 |

Total: 1,800 lines (`VecMap.lean` 951, `Theorems.lean` 849), zero `sorry`.
T1 and T4 gained `renewed_ok`/`expired_ok` and `renewed_inv`/`expired_inv`
(12 and 30 lines), shaped like the existing per-handler lemmas.

`Renewed { job_id, fence, new_deadline_tick }` is absolute (not a delta), so
idempotence (R4) holds without a sequence number. `Expired { job_id, fence }`
is the explicit, per-lease expiry a clock or heartbeat source can log;
deadline-driven expiry is still `Tick`, which now acts on the renewed
deadline. `renewed` reads the lease through `SortedMap::renew_info` (a
sibling of `lease_info` that projects the deadline instead of the handle):
holding `Option<&Lease>` from `get` across the match made Aeneas fail with an
internal error (`Interp.ml` line 617), the same reason `lease_info` exists.

### Hypotheses, named

* `Capacity s` (T1 only): each of the three maps holds fewer than
  `usize::MAX` entries. The Lean model of `Vec::push`/`Vec::insert` fails
  with `maximumSizeExceeded` at that bound; a Rust `Vec<(u64, _)>` cannot
  reach it (the allocation would exceed `isize::MAX` bytes). It is the only
  failure path in the extracted code (`insert_new_full` proves the failure is
  real when the bound is hit). T2, T3, T4 need no capacity hypothesis: they
  invert an `ok` result (`insert_ok_inv`).
* `LeaseInv s` (T4): the invariant itself; it holds for the empty map
  (`listInv_nil`) and `T4_replay` discharges it for every replay.

### `#print axioms` (pinned by `#guard_msgs` in `Theorems.lean`)

A theorem that picks up `sorryAx` or any other axiom changes its message and
fails the build: replacing the proof of `R1_renew_never_shortens` by `sorry`
(scratch copy) fails with `declaration uses 'sorry'` and the `#guard_msgs`
mismatch `[propext, sorryAx, Classical.choice, Quot.sound]`.

```
T1_apply_total                     [propext, Classical.choice, Quot.sound]
R1_renew_never_shortens, R1_renew_sets_later_deadline, R2_renew_stale_fence_noop,
R3_renew_terminal_noop, R3_renew_no_lease_noop, R4_renew_idempotent,
E1_expire_terminal_noop, E2_expire_no_lease_noop, mget_mset_ne, renew_info_eq
                                   [propext, Classical.choice, Quot.sound]
mget_mset_self                     [propext]
T2_stale_fence_eq_kinds            [propext, Classical.choice, Quot.sound]
T2_stale_fence_requested           [propext, Classical.choice, Quot.sound]
T2_stale_fence_requested_new       [propext, Classical.choice, Quot.sound]
released_no_lease_ignores_fence    [propext, Classical.choice, Quot.sound]
released_no_lease_stale_changes_state [propext, Classical.choice, Quot.sound]
T3_duplicate_requested_idempotent  [propext, Classical.choice, Quot.sound]
T3_retry_with_issued_fence         [propext, Classical.choice, Quot.sound]
T4_lease_inv_preserved             [propext, Classical.choice, Quot.sound]
T4_at_most_one_live_lease_per_job  [propext, Classical.choice, Quot.sound]
T4_replay                          [propext, Classical.choice, Quot.sound]
mget_mins                          [propext]
sorted_mins                        [propext, Quot.sound]
insert_eq' / get_mut_eq' / remove_eq / lease_info_eq / position_eq
                                   [propext, Classical.choice, Quot.sound]
```

### Negative controls for the proofs (real code vs mutants)

The same Lean files were checked against the extraction of the real crate
(build passes) and of four one-line mutants of the real Rust, each
re-extracted with the same charon+aeneas command:

| Mutant (Rust change) | Proof that rejects it |
|----------------------|-----------------------|
| `spawned`: `if fence != current_fence` → `if fence < current_fence` | `T2_stale_fence_eq_kinds` |
| `requested`: drop `return (state, Vec::new())` for an existing lease | `T3_duplicate_requested_idempotent`, `T3_retry_with_issued_fence` |
| `requested`: `next_fence.saturating_add(1)` → `next_fence + 1` | `requested_ok` (T1); T3/T4 scripts also stop |
| `SortedMap::insert`: `entries.insert(i, ..)` → `entries.push(..)` | `insert_eq`, `insert_new_full` (Vec-map put lemmas that T4 relies on) |

g1b, the same procedure on `renewed` (one-point change, re-extracted, same
`lake build`; the real extraction builds):

| Mutant (Rust change in `renewed`) | Theorems that no longer build |
|-----------------------------------|-------------------------------|
| L1 renew shortens: `new_deadline_tick <= current_deadline` → `==` | `renewed_cases`, so `R1_renew_never_shortens`, `R1_renew_sets_later_deadline`, `R4_renew_idempotent` |
| L2 renew ignores fence: `fence != current_fence` → `fence != current_fence && false` | `T2_stale_fence_eq_kinds`, `R2_renew_stale_fence_noop`, `R3_renew_terminal_noop`, and (through `renewed_cases`) R1, R4 |
| L3 renew resurrects a terminal lease: the `Draining \|\| Expired` check → `false` | `R3_renew_terminal_noop`, and (through `renewed_cases`) R1, R4 |

R1 and R4 rest on `renewed_cases` (the full characterisation of `renewed`),
so they fail for every mutant that changes it; the targeted theorems (R2 for
L2, R3 for L3) fail on their own statements.

## Rust side (same box; quality, speed, baseline)

| Measure | Baseline `main` 7a71551 | This branch (merged with 7a71551) |
|---------|-------------------------|-----------------------------------|
| `fleet-lease` tests passing | 41 / 41 | 45 / 45 (the 41 + 4 `tests/sorted_map.rs`) |
| `fleet-lease` `cargo test --release` wall time | 11.1 s | 8.6 s |
| `fleet-lease-store` tests | 15 / 15 | 15 / 15 |
| `runnerd` tests | 28 / 28 | 28 / 28 |
| Bounded model check, depth 6, 2 jobs × 2 handles | no violation | no violation |
| Mutation table (`tests/hardening.rs`) | 7 / 7 caught (M1 P1, M2 P3, M3 P4, M4–M7 P6/P7) | identical |
| clippy `-D warnings --no-deps` (3 crates), `cargo fmt --check` | not measured | clean |

g1b (`Renewed` / `Expired`), build box, validation workspace, debug profile,
baseline `main` 0d3c40e:

| Measure | Baseline `main` 0d3c40e | This branch |
|---------|-------------------------|-------------|
| `fleet-lease` tests passing | 45 / 45 | 53 / 53 (+8 `tests/renewal.rs`) |
| Renewal-law checker (`check_renewal_laws`, depth 5) | n/a (no renewal) | real fold: 0 violations over 1,187 states; 5 / 5 mutants rejected (table in `crates/runnerd/VALIDATION.md`) |
| `tests/renewal.rs` wall time (8 tests incl. 6 checker runs) | n/a | 0.36 s |
| `regen.sh --check` (extraction diff + `lake build`) | not re-run on 0d3c40e here | green, 19.8 s; `Theorems` builds in 4.8 s |

Before the merge with PR #7 the same comparison against 3a20ba6 gave 34 / 34
(11.0 s) vs 38 / 38 (8.7 s), mutation table 7 / 7 with 627,101 states per
mutant on both. `saga-runner-backend` (byte-identical to `main`, untouched here) fails
workspace clippy, which is why the lint row uses `--no-deps`.

Merge note: PR #7 added `check_p1`/`check_p4` to the model-check block, which
this branch moved out of `fold.rs`; they now live in `src/model_check.rs`
and are re-exported from `fold` and the crate root, so `fold.rs` stays the
extraction target with no model-check code.

The storage change (commit 966a19c) replaces `BTreeMap`/`BTreeSet` in
`State` with `SortedMap`/`SortedSet` (`src/sorted_map.rs`): a
`Vec<(u64, V)>` kept sorted by key, with `position` (index loop), `get`,
`get_mut`, `insert`, `remove` written with `match` on slices — no iterator
adapters, no `Option::map`. Equivalence evidence: the identical model-check
and mutation-table results above, `tests/sorted_map.rs` (SYNTHETIC bounded
traces compared against `BTreeMap`, plus a removed-replacement mutant caught
by the same checker), and the Lean lemmas (`sorted_mins`, `mget_mins`,
`mget_of_mem`) which show the map is an ordered association list with unique
keys. `RejectReason::InvalidTransition.event` changed from `&'static str` to
a `u8` tag (`EVT_*`); the log byte format is unchanged.

## What the proofs cover that the model check does not, and vice versa

* Proofs: every state and event, unbounded — any number of jobs, handles,
  fences, ticks, TTLs, map sizes; totality (no panic/overflow) for all
  inputs; T2–T4 for all fence values, not the two the checker generates.
* Model check: `check_p1` (one lease per job id — the bounded analogue of
  T4 — and one job per handle), P3, P4, `check_p4`, and the P6/P7
  differential check of `src/model_check.rs`, over the reachable space at
  depth 6 with 2 jobs × 2 handles. The handle↔job bookkeeping (P1 handle
  half, P3, P4) has no Lean statement here. The tests also
  exercise the `replay`/`file_log` path, which is outside the extraction.
* Neither the proofs nor the model check cover `file_log.rs` I/O (only its
  tests do) or the host carrying out effects. Its recovery decision, frame
  encoding and decoding are `frame.rs`, covered by L1–L4 (g11c, below).

## Durable log: L1–L4 (g11c)

### What was extracted, and the refactor that made it extractable

`FileLog::open` used to decide recovery inside `scan_tail(&mut File, ..)`
(early `return` in a loop, `std::fs`; not extractable, see the table below).
The decision is now a pure function over bytes in the extracted crate,
`src/frame.rs`:

* `encode_frame(payload) -> Option<Vec<u8>>`: `[len u32 BE][crc32 u32 BE][payload]`,
  the `iotadb-log` frame `fleet-lease-store` writes; `None` for an empty or
  over-`MAX_LEN` (1 GiB) payload.
* `frame_end(bytes, start) -> Option<usize>`: the end of the frame at
  `start` if it is whole, its length is 1..=`MAX_LEN` and its CRC32 matches.
* `recover(bytes) -> Recovered { records, valid_len }`: walk `frame_end`
  from 0, stop at the first rejection.
* `crc32`: IEEE / zlib CRC32, bitwise (no table, so no global to evaluate).

`FileLog` keeps only I/O: `open` reads the file, calls `recover`, `set_len`s
to `valid_len`; `append` writes `encode_frame`; `read_from` decodes the
records `recover` returns. The event payload codec (`encode_event` /
`decode_event`) is unchanged and outside the extraction (boundary below).

### Theorems (`lean/LogTheorems.lean`)

All statements are about `extract_log.frame.recover` /
`extract_log.frame.encode_frame` / `extract_log.frame.frame_end`. `feL`,
`beAt`, `crcL`, `encL` are vocabulary that lemmas *prove* the extracted code
computes (`frame_end_eq`, `read_be_u32_eq`, `crc32_eq`, `encode_frame_some`);
`Walk` is defined directly over the extracted `frame_end`.

| # | Lean name | Statement | Lines (section) |
|---|-----------|-----------|-----------------|
| L1 | `L1_recover_longest_valid_prefix` | For every byte slice `b`, `recover b = ok R` (total: no panic, no overflow) and `Walk b 0 R.records R.valid_len`: the extracted `frame_end` accepts frame after frame from offset 0, the records are exactly those frames' payload bytes in order, and `frame_end` **rejects** the frame at `valid_len` (so no longer valid prefix exists; the walk is deterministic, `Path.det`). `valid_len ≤ b.len`. | 66 |
| L1 | `L1_accepted_frame` | Never invents a record: every frame `frame_end` accepts has its length field = payload length, `1 ≤ len ≤ MAX_LEN`, lies inside `b`, and the CRC32 the extracted `crc32` computes over the payload equals the header's CRC field. | (in the 66) |
| L2 | `L2_recover_idempotent` | `recover b = ok R` and `b'` = the first `R.valid_len` bytes of `b` ⇒ `recover b' = ok R`. | 16 |
| L3 | `L3_append_then_recover` | `recover b = ok R`, `encode_frame p = ok (some f)`, `b'` = `b[..valid_len] ++ f` (what `FileLog::open` + `append` produce) ⇒ `recover b'` returns `R.records ++ [p]` and `valid_len = R.valid_len + f.len = b'.len`. | 36 (+58 `feL_encL`, shared with L4) |
| L4 | `L4_truncation_recovers_prefix` | `Framed ps w` (`w` = the payloads `ps` framed one after another by the extracted `encode_frame`): for **every** byte offset `t`, `recover (w[..t])` returns exactly the first `k` records of `ps` for some `k ≤ ps.len`, `valid_len ≤ t`, and `k = ps.len` when `t ≥ w.len` (nothing cut ⇒ everything back). The crash-safety statement. | 66 (incl. `feL_cut`, `trunc_path`) |

Shared machinery (proved once): CRC32 totality (56 lines), `Vec`/`Slice`
library helpers (30), header read (33), `frame_end_eq` (106), big-endian
round trip `from_to_be` / `beAt_be` (41), `encode_frame` some/none/inverse
(81), `feL` facts and locality (59), `Path` walk + determinism (60),
`recover` loop invariant (91), decoding what `encode_frame` wrote (58),
axiom pins (37). Total **874 lines**, 53 theorems, zero `sorry`.

### `#print axioms` (pinned by `#guard_msgs` in `LogTheorems.lean`)

```
L1_recover_longest_valid_prefix  [propext, Classical.choice, Quot.sound]
L1_accepted_frame                [propext, Classical.choice, Quot.sound]
L2_recover_idempotent            [propext, Classical.choice, Quot.sound]
L3_append_then_recover           [propext, Classical.choice, Quot.sound]
L4_truncation_recovers_prefix    [propext, Classical.choice, Quot.sound]
frame_end_eq                     [propext, Classical.choice, Quot.sound]
encode_frame_some                [propext, Classical.choice, Quot.sound]
```

`regen.sh --check` on the build box: both extractions byte-identical,
`Build completed successfully (1711 jobs)`, 22 s wall; `ExtractedLog` 1.4 s,
`LogTheorems` 4.7 s. `Extracted.lean` (the fold) is byte-identical to `main`.

### What the Lean statements cover, and what they do not

Covered, for all inputs (any bytes, any length up to `usize::MAX`, any
payloads, any truncation offset): the recovery decision, frame encoding,
frame decoding with the CRC check, and totality of all three.

Not covered (outside the extraction; say so in any claim that cites L1–L4):

* **I/O.** `read_to_end`, `set_len`, `seek`, `write_all` in `FileLog` are
  trusted to deliver / truncate / append exactly the bytes the statements
  quantify over. L3 assumes the frame lands at `valid_len`.
* **fsync and ordering.** `FileLog` flushes, it does not fsync; nothing here
  says what reaches the disk or in which order. L4 models a crash as a
  *truncation*; a filesystem that persists later bytes before earlier ones
  (or zero-fills a tail) produces other byte strings, for which L1 still
  holds (never invents, stops at the first bad frame) but L4's "prefix of
  what was appended" is not claimed.
* **CRC strength.** "Valid" means "CRC32 matches". A corruption that keeps
  the CRC32 equal (probability 2^-32 per frame) is accepted; L1 says the
  record is a CRC-valid frame of the input, not that it was written.
* **CRC32 = IEEE.** Proved total, not proved equal to the IEEE polynomial
  spec; `tests/frame.rs` pins the check value `crc32("123456789") =
  0xCBF43926` and `fleet-lease-store/tests/frame_differential.rs` compares
  it with iotadb-log's table CRC on 601 inputs.
* **The event payload codec** (`file_log::decode_event`), `read_from`'s
  offset arithmetic, and `Store` (`fleet-lease-store`), whose recovery is
  iotadb-log's own code and is tied to `frame::recover` only by the
  differential test below.

### Negative controls: three mutants of the real `frame.rs`, same gate

Each mutant was applied to `src/frame.rs`, re-extracted with `regen.sh
write`, and run through `regen.sh --check` (same charon/aeneas, same `lake
build`) and through the Rust tests on the build box. The real code passes
both.

| Mutant (one-point change) | `regen.sh --check` / `lake build` | Rust tests that fail |
|---------------------------|-----------------------------------|----------------------|
| M1 recover keeps a torn tail: `None => scanning = false` → `None => { pos = bytes.len(); scanning = false }` | **fails**: `recover_loop_spec` (stop branch); `#print axioms` of L1, L2, L3, L4 gain `sorryAx` | 6 of 9 `tests/frame.rs` (incl. the old/new differential), `file_log::torn_final_record_is_dropped_on_reopen`, the iotadb-log differential |
| M2 recover drops a valid last record: skip the frame when `end == bytes.len()` | **fails**: `recover_loop_spec` (step branch); L1–L4 gain `sorryAx` | 6 of 9 `tests/frame.rs`, all 4 `tests/file_log.rs`, `renewal_and_expiry_survive_the_file_log`, the iotadb-log differential |
| M3 decode accepts a bad checksum: the CRC comparison → `Some(end)` | **fails**: `frame_end_eq` (CRC branch); `frame_end_eq`, `L1_accepted_frame`, L1–L4 gain `sorryAx` | `a_flipped_bit_in_the_last_frame_drops_only_that_frame`, the iotadb-log differential (the 4 old `file_log` tests pass: they never corrupt a CRC) |

The statements are false for each mutant (not only the proof scripts): M1
breaks L1 (the walk does not reach a torn `valid_len`), M2 breaks L1 and
L3, M3 breaks `L1_accepted_frame`.

### Differential tests (Rust, SYNTHETIC data)

* **Old vs new `FileLog` recovery** (`tests/frame.rs`): the pre-refactor
  `scan_tail` + `set_len` + `read_from`, copied line for line, against the
  new `FileLog` on every torn-tail shape of an 11-event log (a cut `j` bytes
  into record `i`, 279 shapes). The new log keeps exactly the whole records
  and truncates to them in all 279. The old one agrees on the **83** shapes
  it handled correctly (any clean boundary; any tear with at most one whole
  record before it). On the other **196** it was wrong: `scan_tail` summed
  absolute offsets (`end += next`), so `set_len` moved the end *past* the
  torn bytes, zero-padding the file; in **160** of those the old read path
  then decoded the zero-padded torn record into an event that was never
  appended, and records appended after such a reopen were unreadable.
  `records_appended_after_a_torn_reopen_are_kept` and
  `a_zero_filled_tail_is_truncated` pin the fixed behaviour.
* **iotadb-log vs `frame::recover`** (`fleet-lease-store/tests/frame_differential.rs`):
  the same bytes opened by `iotadb_log::Log::open` (what `Store::open` runs)
  and by `frame::recover`: every truncation, every single-bit flip, six junk
  tails of a 7-event production-codec log, **2,014 inputs**. Records equal on
  all; truncation length equal on **2,012**. The other **2** are all-zero
  tails: iotadb-log's recovery scan keeps an 8-byte zero header as a valid
  empty frame (CRC32 of nothing is 0) while its own read path rejects length
  0 (`InvalidLength(0)`), so `Store::open` on a zero-filled tail fails
  instead of truncating. `frame` rejects length 0 (lease payloads are never
  empty). This is a iotadb-log inconsistency, reported, not fixed here.
  Frames and CRCs are byte-identical to iotadb-log's encoder.

### Rust side (build box, validation workspace, debug unless noted)

| Measure | Baseline `main` 5fb69a1 | This branch |
|---------|-------------------------|-------------|
| 5-package suite (`saga-pipeline`, `saga-runner-backend`, `runnerd`, `fleet-lease`, `fleet-lease-store`) | 266 passed, 0 failed, 45 binaries (126 s wall incl. a partial build) | 277 passed, 0 failed, 47 binaries (65 s wall incl. an incremental build; the two walls are not comparable) |
| `fleet-lease` | 53 passed | 62 passed (+9 `tests/frame.rs`; the 53 unchanged and passing) |
| `fleet-lease-store` | 16 passed | 18 passed (+2 `tests/frame_differential.rs`) |
| clippy `--all-targets --no-deps`, `fleet-lease` + `fleet-lease-store` | not measured (box disk gate) | 0 warnings |
| rustfmt `--check`, touched files | n/a | clean |
| Recovery, SYNTHETIC 20,000 events, release, in memory (`examples/recover_bench.rs`), median of 21 | old `scan_tail` (lengths only): 28 µs / 580 KB (20.7 GB/s) | `frame::recover` (CRC32 every payload, copies records): 3,384 µs / 660 KB (195 MB/s); bitwise `crc32` alone 173 MB/s |

The new recovery is ~120x slower than the length-only scan because it reads
and checks every byte (bitwise CRC32, no table: a const table would be an
Aeneas global whose evaluation the totality proof would have to unfold).
3.4 ms per 20,000-event reopen for a test-only log. `Store`'s production
path is untouched, so its speed is unchanged by construction.

## What still blocks extraction of the rest of the crate (verified by running charon+aeneas on it)

| File | Construct | Aeneas result |
|------|-----------|---------------|
| `src/log.rs` | `InMemoryLog::from_events<I: IntoIterator>` — generic `IntoIterator` loop (same shape as `fold::replay`) | `Could not find: type_var_id` |
| `src/log.rs` | `read_from`: `iter().skip().enumerate().map().collect()`; `VecDeque` storage | translated only as opaque axioms (15 in the partial file) |
| `src/file_log.rs` | `scan_tail`: early `return` inside a loop | `Early returns inside of loops are not supported yet`. **Gone in g11c**: the recovery decision is `frame::recover` (extracted, L1–L4); `FileLog` keeps only the I/O. |
| `src/file_log.rs` | `read_string`: `from_utf8(..).ok().map(str::to_owned)` (the event payload codec, `decode_event` / `encode_event`) | `Unimplemented` + internal error on `str::to_owned` passed as an `FnOnce`. Re-run in g11c with `--start-from file_log::decode_event --start-from file_log::encode_event`: same errors, partial file with 9 axioms. One attempt; the codec stays outside the extraction. |
| `src/file_log.rs` | `std::io::Write`, `io::Error`, `?` on `Option`, `Option::map`, `Result::map`/`unwrap_or` | opaque axioms (38 in the partial file) |
| `src/model_check.rs` | `fn` pointer type `ApplyFn`, `break` to an outer loop | excluded from the extraction (`--exclude`) |
| `src/fold.rs` | `replay`, `replay_with_effects` (generic `IntoIterator`) | excluded; `T4_replay` restates the fold over a list in Lean |

## Reproducing

```sh
# Byte-for-byte extraction check + lake build gate (box-run required).
./crates/fleet-lease/proofs/regen.sh --check

# Re-generate the checked-in Lean (local charon/aeneas; no lake build).
./crates/fleet-lease/proofs/regen.sh write

# Rust tests, model check, mutation table.
box-run crates/fleet-lease -- cargo test --offline --release

# g11c: validation workspace (crates/runnerd/validation-workspace.toml as the
# root Cargo.toml + the 5 crates) mirrored under a unique name, then
#   cargo test -p fleet-lease --test frame -p fleet-lease-store --test frame_differential -- --nocapture
#   cargo run --release -p fleet-lease --example recover_bench
```

Tool versions: Charon `0.1.273 (4bd5a29f)`, Aeneas `44601605`, Lean
`leanprover/lean4:v4.31.0`. The lakefile requires Aeneas by path
(`AENEAS_LEAN_PATH`, default `/usr/local/lib/aeneas-lean`
on the build box, where Mathlib and the Aeneas library are prebuilt).
