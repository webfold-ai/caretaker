# caretaker benchmarks

Two complementary benchmark suites, one inside this repo (`caretaker-bench`),
one external ([`forgemark`](https://github.com/entireio/forgemark)). Each
measures a different layer of the forge-bound fleet control plane.

| layer | bench | what it measures |
|---|---|---|
| **Forge transport** | [`forgemark`](https://github.com/entireio/forgemark) (external, Go) | concurrent git push/clone throughput against any smart-HTTP forge (GitHub, GitLab, Gitea, Bitbucket, Entire) |
| **Caretaker daemon** | `caretaker-bench` (this repo, Rust + criterion.rs) | webhook verify/normalise cost; merge-candidate state machine; planner `choose_target`; inventory classification; cargo manifest parse + edit round-trip |

The two compose: forgemark tells you the forge's ceiling, `caretaker-bench`
tells you caretaker's overhead on top. A caretaker run that bottlenecks at
10k webhook/s against a forge rated for 50k webhook/s means the daemon is the
floor; a run that bottlenecks at 10k against a forge rated for 10k means the
forge is the floor and there's no room to optimise caretaker up.

## Run forgemark

Forgemark is external; you bring a forge to point it at. The Ptyktos-owned
forges (`sanguinehost`, `TWN-Systems`, `Tasmanian-Cloud`) can be used for
internal benchmarking once the operator grants load-test authorisation.

```bash
# one-time
git clone --depth 1 https://github.com/entireio/forgemark.git /tmp/forgemark

# headline single-repo throughput against the local Gitea instance
GITEA_TOKEN=… \
go run github.com/entireio/forgemark/cmd/forgemark@latest \
    -remote https://gitea.example \
    -token-file - \
    -repos org/forgemark-target \
    -concurrency 1,8,32 -duration 2m

# Compare against Ptyktos infrastructure (mirror mode) once authorised
GITEA_TOKEN=… \
ENTIRE_TOKEN=… \
/tmp/forgemark/scripts/compare-local.sh
```

The output goes to `results/forgemark-<id>.json` — version it; the bench
sweep is exactly the comparison caretakers needs to justify per-tenant rate
limits in `caretaker-datasource`.

Forgemark's own AGENTS files (`/tmp/forgemark/.claude`,
`/tmp/forgemark/.codex`) forbid running it against forges you don't own.
Read them before pointing it at anything.

## Run `caretaker-bench`

```bash
cargo bench --workspace --bench bench_webhook
cargo bench --workspace --bench bench_candidate
cargo bench --workspace --bench bench_planner
cargo bench --workspace --bench bench_inventory
cargo bench --workspace --bench bench_manifest
```

Each bench writes Criterion HTML reports to
`target/criterion/<bench_name>/report/index.html` and prints NDJSON lines
suitable for ingestion by Ptyktos's `sang-codspeed` / `spbench`.

### What the numbers should be when this slice is right

These are the floors we want to defend; the bench arms don't yet gate
the merge, they're here so we can spot a regression early.

| bench | target | rationale |
|---|---|---|
| `candidate_state_machine/allocate_only` | < 500 ns | floor on candidate-build cost; one merge = one candidate, so this is the per-merge ceiling |
| `candidate_state_machine/authorise_round_trip` | < 1 µs | Cedar-stub authorisation cost per merge attempt |
| `candidate_state_machine/serialise_roundtrip` | < 10 µs | sangdb write cost per merge event |
| `webhook_receive/verify_signed_valid` | < 50 µs | forge signature verification per webhook |
| `webhook_receive/register_lookup_roundtrip` | < 1 µs | parking_lot BTreeMap write — pure overhead |
| `planner_choose_target/cold_100_versions` | < 10 µs | per-dep cost; 30 repos × 100 deps = 3000 calls / tick |
| `planner_choose_target/cold_500_versions` | < 50 µs | bound on worst-case crate (popular, long history) |
| `inventory_classify/rust_small_18_files` | < 500 ns | floor — typical library |
| `inventory_classify/rust_large_10k_files` | < 500 µs | bound on monorepo |
| `manifest_parse_edit_reserialise/workspace_200_deps` | < 1 ms | bound on the largest workspace we'll ever see |

If any of those move by an order of magnitude, the PR should call it out.

## Future benchmarks (Phase 2/3)

- **`cargo_deny_check` invocation cost** — wrap `cargo deny check
  advisories bans licenses sources` as a `caretaker-verification` driver
  and bench it; this is the rank-0 merge gate, so its variance is
  load-bearing.
- **`caretakerd::run` end-to-end** — boot the daemon, send N concurrent
  webhooks, measure ingress latency + state-machine depth.
- **sangdb event-log write throughput** — once `caretaker-evidence` opens
  a real `sangdb::Client`, the `sangdb` substrate has its own micro-bench
  for the append-only write path; we should mirror it.
- **`forge_capability_matrix`** — for each `ForgeCapabilities` variant,
  measure how the adapter fallback path performs vs the native path.
- **Stack traversal cost** — `ChangeDependency` graph walk for a 50-change
  stack, including rebase invalidation propagation.

Forgemark has a `#race/<run-id>` mode that would slot in cleanly as the
"compare forge vendors" arm of the Phase 2 acceptance tests.

## Evidence collection

Two shell scripts in this directory also produce the §3 compliance
evidence stream:

| Script | Purpose | When |
|---|---|---|
| `collect_evidence.sh` | runs the rank-0 merge gates + `cargo audit` + `cargo deny`; emits one `Rank0GateResult` + `CargoAuditResult` + `CargoDenyResult` per run | every PR; every protected-branch commit; on demand by an auditor |
| `record_bench_evidence.sh` | runs `cargo bench` then parses criterion's `target/criterion/*/new/estimates.json`; emits one `BenchResult` per bench | weekly cadence; after every merge-queue change |

Both scripts accept the same env vars:

| Env var | Effect |
|---|---|
| `CARETAKER_EVIDENCE_FILE` | write events to this file (in addition to stdout). Phase 2: S3 path or `/var/log/evidence.jsonl`. |
| `CARETAKER_EVIDENCE_RUNNER` | the `runner` field on every `Rank0GateResult` (default `ci`; set to `auditor-oncall` etc.) |
| `CARETAKER_WORKSPACE_TARGET` | override the cargo target dir (default: `$HOME/.cache/cargo-target`) |

The JSONL output is the auditor's primary interface. Example
queries:

```bash
# All gate results for a given commit
$ grep '"commit":"afe9804f' /var/log/evidence.jsonl | jq 'select(.kind=="rank0_gate")'

# All authorizer decisions for tenant_01 in the last 30 days
$ grep '"tenant_id":"tenant_01"' /var/log/evidence.jsonl | jq 'select(.kind=="authorizer_verdict")'

# Every denied merge attempt
$ grep '"decision":"deny"' /var/log/evidence.jsonl | jq 'select(.kind=="merge_attempt")'
```

The wire format is the same `caretaker_evidence::EvidenceEvent` enum
that the daemon emits at runtime, signed with ED25519 over the
canonical JSON of the event.

## Verifying script output

The integration test
`caretaker-evidence/tests/scripts_emit_compatible_jsonl.rs` runs
`collect_evidence.sh` at CI time and asserts that every JSONL line
is parseable as `caretaker_evidence::SignedEvidence`. A drift
between the script and the Rust schema fails-fast the PR.

## SLO gate (spbench)

When `sang-codspeed` (the Ptyktos CodSpeed fork) is on PATH, the
benchmarks are run through `benchmarks/spbench_evidence.sh` and
the SLO gate is enforced by `benchmarks/spbench_slo_gate.sh`.
The gate fails the run when any bench regresses > ±10% of its
baseline (configurable via `CARETAKER_SLO_DRIFT_PCT`).

```bash
# Capture this run as the new baseline.
CARETAKER_EVIDENCE_FILE=/var/log/bench.jsonl \
    benchmarks/spbench_evidence.sh

# Compare the current stream against yesterday's baseline.
CARETAKER_EVIDENCE_FILE=/var/log/bench.jsonl \
CARETAKER_BASELINE_FILE=/var/log/bench-baseline.jsonl \
    benchmarks/spbench_slo_gate.sh
```

The gate emits a `Rank0GateResult` event with `gate=spbench-slo`
on both PASS and FAIL paths, so the auditor's stream shows the
SLO check ran. Failures list the regressing benches with their
baseline + head + drift values.

The `codspeed.yml` at the repo root is the configuration spbench
reads when running as `sang-codspeed run`. The SLO thresholds
and warmup/measurement time are pinned there.
