# Worker report — caretaker x entireio: forgemark integration

Task: `caretaker-x-entireio-the-BhNS3POjQZeiyiXjCzTwcJ` (space Ptyktos)
Dispatch: `task_b4261b59c982` / `ctx_aec4878f3120`
Worktree: `/home/ctown/orca/workspaces/caretaker/entireio`, branch `yokoszn/caretaker-entireio`
PR: **https://github.com/Ptyktos/caretaker/pull/4** — commits `d956371`, `edf95cb`

## 1. Definition of done, item by item

| DoD item | Status | Evidence |
|---|---|---|
| Read PLAN.md items (~283, ~343, ~377) and forgemark's primary sources | done | forgemark cloned to `/home/ctown/.cache/forgemark`; read `README.md`, `internal/results/results.go`, `internal/bench/stats.go` |
| State precisely what "the entireio side" requires | done | `docs/forgemark-integration.md` §"The entireio side, precisely", every claim cited to a file/line |
| Implement the open items in caretaker | done | `EvidenceEvent::ForgeBench`, `caretaker-evidence/src/forgemark.rs`, `benchmarks/forgemark_evidence.sh`, COMPLIANCE §3.13, PLAN.md items closed |
| Run forgemark and record the measured result | done (github.com) / UNVERIFIED (Entire) | §3 below, raw doc committed as fixture |
| Wire it into caretaker's evidence pipeline | done | script emits `kind:"forge_bench"` JSONL; test parses that output back into the Rust event |
| PR against main with tests incl. negative control | done | PR #4; §4 |
| Workspace tests not worse than main (57 suites / 336 passed) | done | §4 |
| Operately comment with the same numbers | **NOT DONE — tool defect** | §6 |

## 2. What the entireio side requires (primary sources, read 2026-10-05)

- ForgeMark measures sustained push/clone throughput against any smart-HTTP git forge (`README.md`, "What it measures").
- **Entire is selected by supplying BOTH `-token-url` and `-jurisdiction`**; "their presence selects the Entire path" (`README.md`, "Entire", "Key flags").
- In that mode the credential is an **account access token** — "entiredb authorizes every push live, so one token covers every repo you can reach" — passed through the same `-token-file` / `$ACCESS_TOKEN` channel, never a flag. `-client-id` is accepted and unused.
- Repos live on **one cluster**, so `-remote` is that cluster's base URL (`https://aws-us-east-2.entire.io` in the README example) and the jurisdiction host is separate (`https://us.entire.io`). `-object-format auto` probes the entiredb advertisement; generic forges default to sha1.
- ForgeMark never creates repos: an Entire target needs the `entire` CLI (`entire project create`, `entire repo create … --cluster-host`, or `entire repo mirror create`).
- Mirror mode "pushes through a GitHub mirror, which write-throughs to GitHub on every push — that benchmarks the sync flow and can never beat GitHub itself". Native mode (`FM_ENTIRE_NATIVE=1`) benchmarks the forge directly.
- "`-repos` is appended **verbatim** — ForgeMark does no path rewriting".
- "Only run ForgeMark against infrastructure you own or are explicitly authorized to load-test."

**UNVERIFIED:** subject-token issuance, jurisdiction/cluster discovery, and the exact `-repos` path form on a real Entire deployment. The README defers all three: "Deployment-specific setup … lives in Entire's own runbook" — that runbook is not in this repository, and this workspace has no `entire` CLI login (only `gh auth status` on github.com). **No Entire measurement is claimed.**

## 3. Measured forgemark run

Built from source (`go build ./cmd/forgemark` → `/home/ctown/.cache/bin/forgemark`), run against a throwaway private repository on github.com — infrastructure this workspace owns — at the concurrency forgemark's README sanctions for github.com.

```bash
gh auth token | forgemark -remote https://github.com -token-file - \
  -repos yokoszn/forgemark-throwaway \
  -concurrency 1,4 -duration 30s -warmup 5s \
  -out results/forgemark-<id>.json
```

| c | ops/s | p50 ms | p95 ms | p99 ms | attempts | ok | cas | errors |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.767 | 1200.4 | 1276.0 | 1397.0 | 23 | 23 | 0 | 0 |
| 4 | 1.933 | 1190.1 | 1261.4 | 1301.9 | 99 | 58 | 0 | 41 |

Raw document (unmodified) committed as
`caretaker-evidence/tests/fixtures/forgemark-github-branch-2026-10-05.json`.
Normalised errors at c=4: `push: command error on <ref> failed` (35), `… failure` (3), `… missing necessary objects` (2), `unpack index-pack failed` (1).

Honest reading: ~1.2 s end-to-end push latency from this machine, and latency barely moves between c=1 and c=4 — the signature the README's caveat describes for "you are measuring the pipe, not the forge". The run bounds the network path and says nothing about github.com's ceiling. A real forge-transport figure needs the generator next to the forge (self-hosted Gitea/GitLab, or Entire in native mode) — UNVERIFIED here.

## 4. Test numbers (all via `/home/ctown/.local/bin/cargo-slot`, private `CARGO_TARGET_DIR=/home/ctown/.cache/cargo-target-entireio`)

| command | result |
|---|---|
| `cargo-slot test -p caretaker-evidence --test forgemark_bench --quiet` | **12 passed / 0 failed** (final commit `edf95cb`) |
| `cargo-slot test --workspace --quiet` | **58 suites, 355 passed, 0 failed** (on `d956371`) |
| baseline named in the task (main, 2026-10-05) | 57 suites / 336 passed |
| delta | **+1 suite** (the new integration-test binary), **+19 passed**, **0 failed — not worse than main** |
| `cargo-slot clippy -p caretaker-evidence --all-targets -- -D warnings` | **clean** |
| `cargo-slot fmt -p caretaker-evidence -- --check` | **clean** |

Negative control (required): the concurrency validation was deleted from
`validate_level` in `caretaker-evidence/src/forgemark.rs` and the same
test binary re-run — `rejects_level_with_zero_concurrency` **FAILED (0
passed; 1 failed)**. The check was restored (`git checkout`) and the
binary re-run: **12 passed / 0 failed** again. The control is real, not
decorative. Four further negative controls ship as tests: negative
throughput, empty level set, credential-bearing target (rejected without
echoing the secret), credential-carrying error message (dropped), plus
the shell producer refusing a tampered document.

Recursion guard: `cargo test --workspace --quiet` completed **without**
`--skip scripts_emit_compatible_jsonl`, as AGENTS.md requires.

### Pre-existing gate failures on main, not caused by this PR

This diff touches no `Cargo.toml`, adds no dependency, and names none of these files:

- `cargo-slot clippy --workspace --all-targets -- -D warnings` → `clippy::uninlined_format_args`, `caretaker-cargo/src/schedule.rs:66`.
- `cargo-slot fmt --all -- --check` → drift in `caretakerctl/src/main.rs`, `caretaker-emit/src/lib.rs`, `caretaker-harness/{manifest.rs,integrations/faultbox.rs}`, `caretaker-dashboard/src/lib.rs`. (Only my crate was reformatted; the rest is a separate slice.)
- `cargo-slot deny check advisories` → `advisories FAILED`, 6 RUSTSEC entries in transitive deps.

## 5. What shipped

- `caretaker-evidence/src/forgemark.rs` — reads both on-disk result shapes (format 1 CLI, format 2 server) and projects one `ForgeBenchResult` per measured concurrency level. **Fails closed**: invalid level, empty level set, missing `run_id`, or a target that is not a bare `scheme://host[:port]` origin aborts the whole projection; a credential-bearing target is rejected, not redacted.
- `EvidenceEvent::ForgeBench` (`kind: "forge_bench"`) — `docs/COMPLIANCE.md` §3.13.
- `benchmarks/forgemark_evidence.sh --run|--ingest` — the stream producer; secret by file/stdin, never argv; jq projection mirroring the Rust one field-for-field.
- `benchmarks/README.md` — the previously documented invocations could not have run (`GITEA_TOKEN`, `ENTIRE_TOKEN` are not forgemark inputs; `/tmp` is off-limits here). Corrected, with a correction table.
- `docs/forgemark-integration.md`, `docs/PLAN.md` item updates.

## 6. Blocked / tooling defect

`create_comment` on this Operately MCP server rejects **every** valid parameter
combination tried — `content` as markdown string and as ProseMirror doc,
`parent_type` ∈ {`task`, `Task`, `tasks`}, with the verified task id
`caretaker-x-entireio-the-BhNS3POjQZeiyiXjCzTwcJ` (confirmed present in
space `ptyktos-FUD37oUnimKxO4b3wP7A1X` via `list_spaces`) — always
`{"code":-32602,"message":"Invalid params"}`. `bind_task` likewise reports
`NOT bound: Operately has no task caretaker-x-entireio-…`, while `get_task`
reads it fine. **The numbers above therefore live here and in the PR instead;
someone with working write access should paste §4 onto the task.**

## 7. Left

- Entire native and mirror-mode measurements: need a subject token, a
  cluster, jurisdiction discovery and load-test authorisation (UNVERIFIED).
- A real forge-transport ceiling: needs the generator co-located with a
  self-hosted forge; the github.com run above cannot supply one.
- The three pre-existing main gate failures in §4.