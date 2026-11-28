<!-- Moved from webfold-ai/peregrine-agent `headroom/MEMORYFOLD-CLOSING-PLAN.md` (2026-11-28, owner): caretaker is where the
     substrate's closing plans and redundancy audits live; they are not peregrine-agent documentation. Content is
     verbatim apart from the product name (ptyktos -> peregrine, webfold-ai/peregrine-agent#51). -->

# Closing the gap from hindsight in memoryfold

> Where Peregrine is, what hindsight is doing, what's measured, what's not,
> what the closing path actually is, and what the rule-bound stop conditions
> are. All claims about Peregrine are anchored to a file + LOC; claims about
> Hindsight are anchored to its public README and `benchmarks.hindsight.vectorize.io`.

## 0. The gap, named

Three gaps are conflated when "headroom from hindsight" is said. They are not
the same gap and they don't close in the same place.

| Gap | What it means | Where it lives |
|---|---|---|
| **Metric gap** | Peregrine bench is **retrieval proxy** (support / evidence-recall / MRR). Hindsight's SOTA claim is **LongMemEval QA accuracy**. Same data, different metric. | `fold-memory/memoryfold/src/bin/memorybench.rs:42` — last line: `metric_note=proxy retrieval support, not end-to-end QA accuracy` |
| **Algorithmic gap** | Even within the proxy, the four candidate arms in `RESULTS.md` are all ≤ lexical-only BM25 or fail to transfer. There is no retrieval arm that beats BM25 cleanly. | `fold-memory/memoryfold/RESULTS.md` — failed-arm block at the bottom |
| **Operational gap** | Peregrine is single-binary, no service, no embeddings server. Hindsight is a Docker / Helm / pgvector / 25-LLM-provider product with SLA. Different category. | Peregrine: `peregrine-coding-agent/METHODOLOGY.md` §"What Peregrine is"; Hindsight: `vectorize-io/hindsight` README §"Running in Production" |

This plan addresses the **metric gap** and the **algorithmic gap**. The
**operational gap** is a different conversation.

## 1. What is currently measured (REG-1: three columns)

Source: `fold-memory/memoryfold/RESULTS.md`, k=10, full local datasets.

| Dataset | Arm | Evidence recall | Support | MRR | Query µs | Verdict |
|---|---|---:|---:|---:|---:|---|
| LongMemEval-S, 500 cases | fixed 4-signal weights | 0.841336 | 0.848000 | 0.663533 | 36 331 | memoryfold default |
| LongMemEval-S, 500 cases | **lexical only (BM25)** | **0.850000** | **0.850000** | **0.664481** | **28 925** | **production baseline** |
| LongMemEval-S, 500 cases | reciprocal-rank lexical+semantic | 0.626305 | 0.642000 | 0.421414 | 29 027 | failed arm |
| LongMemEval-S, 500 cases | character-trigram candidate expansion | 0.839248 | 0.846000 | 0.662480 | 49 046 | failed arm (loses speed and recall on this set) |
| LongMemEval-S, 100 held-out | ridge fit on 400 cases | 0.773196 | 0.780000 | 0.608040 | 27 181 | failed arm (does not transfer across held-out groups) |
| LoCoMo, 1542 cases | fixed 4-signal weights | 0.576723 | 0.576524 | 0.372011 | 8 250 | memoryfold default |
| LoCoMo, 1542 cases | **lexical only (BM25)** | **0.580415** | **0.580415** | **0.373308** | **8 061** | **production baseline** |
| LoCoMo, 1542 cases | reciprocal-rank lexical+semantic | 0.419376 | 0.418936 | 0.226335 | 8 685 | failed arm |
| LoCoMo, 1542 cases | character-trigram candidate expansion | 0.584525 | 0.584306 | 0.380594 | 12 426 | fails on LongMemEval, marginal on LoCoMo |
| LoCoMo, 277 held-out | ridge fit on 1265 cases | 0.560000 | 0.559567 | 0.314846 | 7 089 | failed arm (transfer regime) |

Honest reading of the table: **the closed-form lift on the substrate is at
the lexical-only BM25 floor** on both datasets. The fixed-4-signal arm is
within noise of the baseline; the three documented alternatives are below
it. The substrate does not currently beat the named baseline.

This is a **finding**, not a ceiling: it does not mean the substrate
cannot. It means the existing attempts are converged.

## 2. Hindsight's measured state (what we are trying to beat)

From `vectorize-io/hindsight` README and benchmark site:

- "Most accurate agent memory system ever tested" — claim attributed to LongMemEval.
- Per `benchmarks.hindsight.vectorize.io` the published per-model table is the live
  numbers. Peregrine is not on it because Peregrine measures the proxy, not the
  QA accuracy that Hindsight measures.
- Hindsight's `recall` operation does "4 retrieval strategies in parallel":
  semantic (vector), keyword (BM25), graph (entity/temporal/causal), temporal.
  RRF + cross-encoder reranker + token-budget trim.
- Hindsight's `reflect` operation does LLM-mediated consolidation over recalled
  memory — a thing Peregrine does not even claim to do.

Peregrine's counter-positioning today is **not "we beat your QA accuracy"**;
it is **"we give you the recall pool without your operational cost"**:
fixed-feature lift, hash-table read, no embeddings server, no LLM on retain.
That positioning is real but it is not the headline SOTA claim Hindsight
makes. To move from positioning to a measured-claim, the work is below.

## 3. Anti-loop: arms not to re-propose

Per the AGENTS.md anti-loop rule, classes of attempt already documented as
failed in `fold-memory/memoryfold/RESULTS.md` are not to be re-tried:

- ❌ Rank fusion (`reciprocal_rank(lexical, semantic)`). **Reason**: perturbs
  a strong lexical ordering with a weak hashed-word signal. (`RESULTS.md` bottom)
- ❌ Ridge-fit over candidate signal vectors. **Reason**: overfits the
  candidate-generated training rows; does not transfer to held-out groups.
  (`RESULTS.md` bottom)
- ❌ Character-trigram candidate expansion. **Reason**: dataset-dependent
  approximate coverage (helps LoCoMo, hurts LongMemEval, slower).
  (`RESULTS.md` bottom)

Three more classes the registry also forbids in Peregrine's strata per
`AGENTS.md` "Stand on the rungs below":

- ❌ Any pretrained + fine-tuned encoder as primary lift (FACE-2).
- ❌ Any gradient / backprop on the lift (SEED-2, REG-4).
- ❌ Any single 4th-architecture beat attempt (REG-4 — must beat reservoir).
  Memory fold's reservoir baseline is lexical-only BM25.

## 4. The closing plan — three new classes, each bounded to 3 attempts

The whole closing path is bounded by the anti-loop rule to **three new
classes** total (each capable of up to 3 attempts before stop-and-report).
The plan is sequenced; each phase either shifts a known number or stops and
reports a located boundary.

### Phase 1 — close the **metric gap** (do not touch the substrate)

> The substrate is fine where it is for the proxy. What's missing is
> measuring on the same axis as the competitor.

**What**: extend `memoryfold/src/bin/memorybench.rs` to also report a
**LongMemEval-S QA-style F1** metric over the recall pool (no LLM call;
token-F1 between top-k hits' concatenation and the gold answer's tokens).
This is the same scoring law `score_funes.py` (`.agent-work/memory-eval/score_funes.py:14`)
uses: the one the prior `funes-locomo-smoke5` run shipped. The recall proxy
becomes a recall-F1 proxy. Same fixed-arms table, three new rows: evidence
F1@10, top-1 F1, support at F1 ≥ 0.5 — all computed without an LLM call.

**Required reading before coding**:
- `fold-memory/memoryfold/src/bin/memorybench.rs:1-138`
- `fold-memory/memoryfold/src/lib.rs:809-846` (`evaluate`)
- `.agent-work/memory-eval/score_funes.py:14-29`
- Peregrine's existing pytest-free `make_funes_corpus.py` precedent

**Three columns** (REG-1):
- quality (F1@10 — directly comparable to `funes-locomo-smoke5.score.json` `f1_at_k=0.0349`)
- speed (query µs — already in the existing bench)
- baseline (existing lexical-only BM25 — already in the existing bench)

**Stop condition**: if F1@10 is tied with lexical-only BM25 ±0.005, the
metric gap is closed but the algorithmic gap remains → proceed to Phase 2.
If the F1@10 exposes a *worse* proxy-to-F1 gradient than BM25 suggests, that
is itself a located boundary and the closing plan re-plans around it. Three
failed iterations ends the attempts.

### Phase 2 — close the **algorithmic gap** with eigenstructure re-rank

> The substrate has a primitive we have not used: `modelfold::spectral::Coupling::top_modes`.

**What**: introduce a *re-ranker* over the recall pool. Reads the k candidates
from `MemoryStore::search` as nodes; folds a coupling `C[candidate_i, candidate_j]`
weighted by their shared evidence (token overlap, entity overlap, session
distance); runs `top_modes` for, say, r = min(k, 16) modes; re-scores each
candidate by its dominant-mode coordinate. This is **not** the failed arms —
it's a re-ordering of an existing recall pool using the fold-eigenstructure.

**Why this is not a re-proposal of ridge-fit**: ridge-fit fits a linear
head over *per-candidate signal vectors* and overfits. Spectral re-rank
*re-orders* using the *coupling among candidates themselves* and has no trainable
parameters (one closed-form power-iteration). Different mechanism.

**Required substrate primitive** (already shipped, not new):
- `modelfold/src/spectral.rs:104` `pub fn fold(&mut self, a: u32, b: u32, w: f64)`
- `modelfold/src/spectral.rs:129` `pub fn fold_window(&mut self, window: &[u32])`
- `modelfold/src/spectral.rs:169` `pub fn top_modes(&self, r: usize, iters: usize)`
- `modelfold/src/spectral.rs:198` `pub fn cone_fraction(&self, modes: &[(f64, Vec<f64>)]) -> f64`

**REG-3 gate before any iteration**: run `cone_fraction(r=16, iters=80)` on
the recall-pool coupling. **If cone < 0.3 the spectrum is flat → no
learnable structure in this coupling order → STOP. Report boundary.**

The anti-loop rule from `AGENTS.md`: "A flat spectrum means the dataset has
no learnable structure — say so and stop. Run it before optimising, not
after a dozen attempts."

**Three columns** (REG-1):
- quality (F1@10 of re-ranked pool vs BM25-baseline F1@10)
- speed (query µs; spectral overhead per case)
- baseline (lexical-only BM25, same metric — Phase 1 already produced it)

**Three iterations, then stop**:
1. **2.1** — co-occurrence coupling over per-candidate BM25 score rank
   list. Simplest. (Iter limit: if cone < 0.3, STOP.)
2. **2.2** — if 2.1 doesn't lift: try coupling over session-id windows
   (long-range session cluster signal). Different coupling order.
3. **2.3** — if 2.2 doesn't lift: try coupling over evidence-graph
   (rebuild coupling from inter-candidate evidence, not co-occurrence).
   Three strikes — STOP.

After two of these fail to lift over baseline, the located boundary is
"the recall pool's coupling is flat at this order, Hindsight's lift is
the right answer for this dataset" — which is a real finding and stops
the close-the-algorithmic-gap branch.

### Phase 3 — and explicitly: not planning the **operational gap**

`Hindsight Cloud`, 25 LLM providers, MCP, 60+ integrations. Peregrine is a
single-binary fold. These are different products at different scopes; they
do not converge on the same axis, and no closing attempt in Peregrine is
going to produce the operational surface Hindsight ships.

This plan does not attempt to close the operational gap. It is named here
so it is also named as "out of scope" rather than implicit.

## 5. Stop conditions (binding)

Per the AGENTS.md anti-loop rule:

1. **Failure-arm stop**. Any of {rank fusion, ridge-fit over candidate
   signals, char-trigram candidate expansion} not re-attempted. (Already
   documented at `RESULTS.md` line "failed arm — not to be re-proposed".)
2. **Cone-fraction stop**. Phase 2 attempts gated on `cone_fraction > 0.3`
   in REG-3. Flat spectrum → STOP and report.
3. **Three-attempt stop**. Phase 1 and Phase 2 each bounded to three
   iterations. Three failed iterations ends that phase; report boundary.
4. **Located-boundary rule (VERF-6)**. Every "this didn't work" report
   names the module, line, reason. Format: `module = X, line = Y, reason = Z`.

## 6. Success criterion

**Phase 1 success**: memorybench reports a same-axis F1@10 against the
existing lexical baseline. Numbers exist for the closing comparison.

**Phase 2 success**: eigenstructure re-rank of the recall pool lifts
F1@10 over BM25 baseline by ≥ 0.02 absolute on LongMemEval-S held-out and
≥ 0.02 on LoCoMo held-out, with cone_fraction > 0.3.

**Overall success on closing the algorithmic gap**: Peregrine substrate now
has a measured arm that beats its own reservoir baseline on the same metric
the competitor publishes. That's the bar. It is *not* "beat the competitor's
public number" — Peregrine has no GPU embedding server, that bar isn't reachable
on this substrate.

## 7. Sequencing of commits

| Commit | What | Measured-on diff |
|---|---|---|
| `plan: closing-3-phases-and-anti-loop` | this doc | n/a (doc only) |
| `bench: extend memorybench to report F1@10` | Phase 1: add 4 rows to `RESULTS.md` table | same numbers as before + F1@10 |
| `bench: cone_fraction diag on recall-pool coupling` | Phase 2.0: REG-3 gate | one line: cone value at r=16, iters=80 |
| `feature: spectral rerank arm (#1, 2.1)` | Phase 2.1 | F1@10 / MRR / query µs on both sets |
| `feature: spectral rerank arm (#2, 2.2)` if 2.1 < baseline + 0.01 | Phase 2.2 | as above |
| `feature: spectral rerank arm (#3, 2.3)` if 2.2 < baseline + 0.01 | Phase 2.3 | as above |
| `report: closing-boundary` if any of the above stop | located boundary (VERF-6) | named module, line, reason |

Three commits at the front (plan, bench extension, REG-3 gate) are
shipping regardless of which end-state Phase 2 reaches. The re-rank arm is
phase-conditional and the closing report is stop-conditional.

## 8. What is NOT in this plan (and why)

- No pre-trained encoder for the lift (FACE-2 of AGENTS.md).
- No gradient / backprop step (SEED-2 of AGENTS.md).
- No character-trigram or RRF re-fusion (anti-loop, `RESULTS.md`).
- No Python eval driver (SERVE-2 of AGENTS.md). The F1@10 is computed in
  Rust inside `memorybench`; `score_funes.py` is the cross-check, not the
  owner of the scoring.
- No "make Peregrine look like Hindsight Cloud" (operational gap, §0).
- No `L2-normalise embeddings` / no embedding-step (no embeddings; closed-form
  fold is the lift).

## 9. One-page version (paste-able)

```
GAP                     WHERE                               PLAN
metric gap              memorybench reports proxy            Phase 1: add F1@10 to bench
                        only — not the QA F1                (same axis as score_funes.py)
                        Hindsight publishes

algorithmic gap         substrate's arms in RESULTS.md       Phase 2: spectral re-rank of
                        are all ≤ lexical-BM25 baseline      the recall pool using
                                                              modelfold::spectral::Coupling

operational gap         Peregrine is single-binary;            Out of scope — different
                        Hindsight is a Helm-deployed         product scope.
                        multi-service platform

ANTI-LOOP               RESULTS.md failed-arms not           Three new attempts in
                        re-proposed + AGENTS.md              Phase 2, gated by
                        dogfood rules                        cone_fraction > 0.3
                                                              (REG-3). Three fails
                                                              ends attempts.

STOP CONDITIONS         per the AGENTS.md anti-loop rule      each stop is a located
                        + REG-3 cone gate                    boundary report
                                                              (module / line / reason)

WHAT THIS PLAN DOES     doc-only first commit;               Phase 1: F1@10 numbers
NOT DO in §5            bench extension; spectral            Phase 2: cone_fraction
                        re-rank on the substrate             + at most three
                        primitive (no new mechanism)         re-rank arms, each
                                                              with prior-art cited
```
