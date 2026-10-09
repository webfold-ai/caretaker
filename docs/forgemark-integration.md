# forgemark integration: what the Entire side requires, and what caretaker does with the number

Status: implemented for the caretaker side on 2026-10-05 (PR "forgemark:
project forge-transport runs onto the evidence stream"). The Entire-side
measurements themselves are **UNVERIFIED** — see [Entire](#entire) below
for exactly why, and what would unblock them.

Primary sources, read 2026-10-05:

| claim | source |
|---|---|
| ForgeMark measures sustained push/clone throughput against any smart-HTTP forge | <https://github.com/entireio/forgemark> `README.md` §"What it measures" |
| Entire is selected by supplying **both** `-token-url` and `-jurisdiction` | `README.md` §"Entire", §"Key flags" |
| The credential is a file or `$ACCESS_TOKEN`, never a flag | `README.md` §"Usage", §"Environment variables" |
| `-repos` is appended **verbatim**; no path rewriting | `README.md` §"Usage" |
| Four strategies: `branch`, `repo`, `clone`, `session` | `README.md` §"Strategies" |
| Two result-document shapes (format 1 CLI, format 2 server) | `internal/results/results.go` (package doc) |
| Per-level field names (`ok`, `cas_failures`, `other_errors`, `ops_per_sec`, `p50_ms`…) | `internal/bench/stats.go` (`LevelResult`) |
| github.com abuse detection throttles high-concurrency writes | `README.md` §"github.com" |
| Only run against forges you own or are authorised to load-test | `README.md` (top warning), `AGENTS.md` in this repo |

## The entireio side, precisely

"Run forgemark" decomposes into three separable questions. Only the
third is caretaker's to answer.

1. **What does the run need?** A credential and a target.
   - *Generic forge* (GitHub / GitLab / Gitea / GitHub Enterprise):
     `-remote <base url>` plus `-token-file <path|->` (or `$ACCESS_TOKEN`),
     and `-repos <path>` naming a repo the credential can push.
     `branch`/`repo` need empty repos; `clone`/`session` need a **seeded**
     base branch, or the read side measures an unseeded no-read orphan.
   - *Entire*: `README.md` is explicit that "Entire needs two extra flags —
     `-token-url` and `-jurisdiction`; their presence selects the Entire
     path", and that the credential in that mode is an **account access
     token** ("entiredb authorizes every push live, so one token covers
     every repo you can reach"), passed through the same `-token-file` /
     `$ACCESS_TOKEN` channel — never `-token`. `-client-id` is accepted
     and unused. Repos live on **one cluster**, so `-remote` is that
     cluster's base URL (`https://aws-us-east-2.entire.io` in the README
     example) and the jurisdiction host is separate
     (`https://us.entire.io`). `-object-format auto` probes the entiredb
     advertisement for sha1 vs sha256; generic forges default to sha1.
2. **Where does the target repo come from?** ForgeMark never creates
   repos. For Entire that means the `entire` CLI
   (`entire project create`, `entire repo create … --cluster-host`, or
   `entire repo mirror create <github-url> <cluster>`), and it means
   choosing **mirror** vs **native** deliberately: per the README,
   "mirror mode … pushes through a GitHub mirror, which write-throughs
   to GitHub on every push — that benchmarks the sync flow and can never
   beat GitHub itself". Native mode (`FM_ENTIRE_NATIVE=1` in forgemark's
   own `scripts/pushrace.sh`) benchmarks the forge directly.
3. **Who is allowed to point a tight push loop at it?** Forgemark's own
   README: "Only run ForgeMark against infrastructure you own or are
   explicitly authorized to load-test." `scripts/compare-local.sh` and
   `scripts/pushrace.sh` exist so nobody has to paste a token to compare
   GitHub vs Entire.

**What we cannot verify from here (UNVERIFIED):** the subject-token
issuance flow, the jurisdiction/cluster discovery, and the exact `-repos`
path form on a real Entire deployment. `README.md` defers all three:
"Deployment-specific setup (obtaining the subject token, target
provisioning) and methodology notes live in Entire's own runbook." That
runbook is not in this repository and no Entire account/cluster is
configured in this workspace (`gh auth status` shows only github.com;
there is no `entire` CLI login). So: **no Entire measurement is claimed
here.** The measurement below is github.com, and it is labelled as such.

## What caretaker does with the number

`caretaker-bench` measures caretaker's own overhead; forgemark measures
the forge underneath. The two compose into one attribution: if the
daemon saturates at 9k webhook/s against a forge rated 50k, the daemon
is the floor; against a forge rated 10k, the forge is and no amount of
daemon tuning helps. That judgement is an audit statement, so it belongs
in the signed, append-only stream — not in a developer's terminal.

Implemented:

- `caretaker-evidence/src/forgemark.rs` — reads a forgemark result
  document (both shapes) and projects one `ForgeBenchResult` per
  measured concurrency level. Fails closed: an invalid level, an empty
  level set, a missing `run_id`, or a `target` that is not a bare
  `scheme://host[:port]` origin aborts the whole projection with no
  partial output. A credential-bearing target is **rejected, not
  redacted** — forgemark authenticates out of band, so credentials in
  `target` mean the input was hand-edited.
- `EvidenceEvent::ForgeBench` (`kind: "forge_bench"`) in
  `caretaker-evidence`, §3.13 of `docs/COMPLIANCE.md`.
- `benchmarks/forgemark_evidence.sh` — `--run` invokes the external
  binary, `--ingest` projects an existing document with no network, no
  credential and no cargo. The secret is passed by file, never argv.
- `caretaker-evidence/tests/forgemark_bench.rs` — the fixture-driven
  projection tests, the negative controls, and the test that parses the
  script's stdout back into the Rust event so the two producers cannot
  drift.

## Measured result

Taken 2026-10-05 with forgemark built from source at
`/home/ctown/.cache/forgemark` (`go build ./cmd/forgemark`), against the
throwaway private repository `yokoszn/forgemark-throwaway` on
github.com — infrastructure this workspace owns, at the concurrency the
README sanctions for github.com. Command shape:

```bash
gh auth token | forgemark -remote https://github.com -token-file - \
  -repos yokoszn/forgemark-throwaway \
  -concurrency 1,4 -duration 30s -warmup 5s \
  -out results/forgemark-<id>.json
```

Raw document (committed as the test fixture, unmodified):
`caretaker-evidence/tests/fixtures/forgemark-github-branch-2026-10-05.json`.

| c | ops/s | p50 ms | p95 ms | p99 ms | attempts | ok | cas | errors |
|---|---|---|---|---|---|---|---|---|
| 1 | 0.767 | 1200.4 | 1276.0 | 1397.0 | 23 | 23 | 0 | 0 |
| 4 | 1.933 | 1190.1 | 1261.4 | 1301.9 | 99 | 58 | 0 | 41 |

Reading it honestly:

- **Sub-2 ops/s is the network path, not the forge.** Push latency from
  this machine to github.com is ~1.2 s end to end, and latency barely
  moves between c=1 and c=4 — the classic "you are measuring the pipe"
  signature the README's caveat describes. The useful conclusion from
  this run is negative: it says nothing about github.com's ceiling, and
  it must not be used as one.
- **c=4 shows 41 errors against 58 successes.** The normalised messages
  are `push: command error on <ref> failed` (35),
  `… failure` (3), `… missing necessary objects` (2), and one
  `unpack index-pack failed`. Multiple agents force-pushing their own
  branches to one repo, plus the ~1.2 s RTT, is enough to trip
  github.com's write path. The number is reported, not smoothed.
- **A real forge-transport run needs the generator next to the forge.**
  Against a self-hosted Gitea/GitLab, or Entire in native mode, the same
  command shape is the measurement; that run remains UNVERIFIED here.

## Corrections to the previous `benchmarks/README.md` forgemark section

The old section could not have been run as written:

| old text | why it was wrong | now |
|---|---|---|
| `git clone … /tmp/forgemark` | `/tmp` is off-limits for this workspace | `$HOME/.cache/forgemark` |
| `GITEA_TOKEN=… go run github.com/entireio/forgemark/cmd/forgemark@latest` | forgemark has no `GITEA_TOKEN`; the only credential channels are `-token-file` and `$ACCESS_TOKEN` | `go build` once, then `-token-file` |
| `/tmp/forgemark/scripts/compare-local.sh` with `ENTIRE_TOKEN=…` | `ENTIRE_TOKEN` does not exist in forgemark; native Entire mode needs `-token-url` + `-jurisdiction` plus an account access token | documented in the Entire section above; needs a real deployment |
| "The output goes to `results/forgemark-<id>.json` — version it" | true for the default `-out`; the script's `--run` mode names the file deterministically and `--ingest` accepts any path | see `benchmarks/forgemark_evidence.sh` |