# AutoFA and the failure bank: what exists, what it does, and what we would build

**Owner request (2026-11-24):** find anything like NVIDIA/AutoFA outside `rightnow-ai/auto`, and
learn from all of those sources. The companion to `why-our-agents-wrap-up.md`: that document
found the always-on steering and the missing instrument; this one is the part that finds the
*real* failure modes on the owner's own sessions, because a synthetic probe does not reproduce
the complaint.

## 1. The incumbent, read from source

**NVIDIA/AutoFA** — <https://github.com/NVIDIA/AutoFA> — ★10, Apache-2.0 | CC-BY-4.0, pushed
2026-11-24. *Verified, and the README **is** retrievable* (the earlier answer's "couldn't
retrieve its README" was wrong).

Its own words: *"A reward tells you **that** an agent failed, not **why**. AUTOFA is a toolkit for
reading completed evaluation runs (local NeMo Gym and Harbor folders or remote EvalRDL runs) and
explaining their failures from complementary angles: bottom-up discovery and top-down taxonomy
classification run in parallel on the same data."*

What it actually provides, from the README and the repository tree:

| capability | AutoFA's mechanism |
|---|---|
| screen for gaming | *preflight checks that flag rollouts where the agent gamed the evaluation* |
| discover emerging failures | bottom-up: Claude Code / Codex mine traces for recurring mechanisms and **write reusable Python detectors**, then measure each detector's **coverage and supporting evidence** |
| classify known failures | top-down: label every failed rollout with one mode from a **fixed taxonomy**, using an LLM or agentic judge, **separating model faults from harness faults** |
| measure | tokens, **context**, turns, tool use and cost **between correct and incorrect rollouts** |
| reuse | a local library of failure cards + detectors, publishable and re-runnable on new runs |
| delegate | a bundled driver skill so a coding agent can set the whole thing up |

The two-lens split is the idea worth taking: *discovery* answers "what keeps going wrong in this
run?", *classification* answers "how are failures distributed across known modes?" — and a
taxonomy bucket is the starting cohort for discovery, so discovery surfaces mechanisms the
taxonomy never anticipated.

It needs `uv` plus a signed-in Claude Code or Codex, and it reads **eval-run** folders
(NeMo Gym / Harbor / EvalRDL). It does not read a coding agent's own session transcripts, which
is what we have.

## 2. The landscape, verified against the repositories

Every row was fetched with `gh api` on 2026-11-24: existence, stars, licence, last push, and the
repository's own description. "Advertised" vs "implemented" is the column that matters.

| project | ★ | licence | last push | what it is | the four AutoFA properties it covers |
|---|---:|---|---|---|---|
| **NVIDIA/AutoFA** | 10 | Apache-2.0 \| CC-BY-4.0 | 2026-11-24 | failure analysis for models and agent harnesses; bottom-up discovery + top-down taxonomy, in parallel | all four — it *is* the reference |
| **RightNow-AI/auto** | 131 | Apache-2.0 | 2026-07-07 | "the agi compiler": records LLM agent behaviour, proves what repeats, compiles it into verified sandboxed WASM | none of the diagnosis properties; it is behaviour *reuse*, a different layer |
| **TransluceAI/docent** | 151 | NOASSERTION | 2026-11-13 | analyses agent transcripts, develops behavioural rubrics, locates matching behaviours with explanations, quantifies patterns across runs | known-failure diagnosis ✓, knowledge bank ✓; emerging discovery ✗ (analyst-guided, not unattended) |
| **Arize-ai/phoenix** | 12,406 | NOASSERTION | 2026-11-24 | observability + evaluation platform; ships `.agents/skills/phoenix-error-analysis` (sample traces → grounded observations → failure dimensions → counts) | taxonomy ✓, measurement ✓, library ✓; emerging discovery ~ (skill-driven) |
| **ag2ai/Agents_Failure_Attribution** | 396 | MIT | 2026-10-30 | automatic attribution of which agent/step caused a failed multi-agent task (Who&When benchmark, ICML 2025 Spotlight). **Uses the name AutoFA — not NVIDIA's** | attribution ✓; a benchmark, not a knowledge bank |
| **wzhSteve/DCFA** | 2 | none | 2026-11-22 | dual-view causal-inspired attribution for multi-agent failure reasoning (EMNLP 2026) | attribution ✓; 2 stars, no licence — read, do not adopt |
| **GeoffreyWang1117/AgentTrace** | 1 | Apache-2.0 | 2026-10-02 | zero-inference failure localisation: reconstructs causal graphs from logs, traces back from errors, ranks candidate root causes (arXiv:2603.14688) | attribution ✓ **without an LLM at debug time** — the most interesting alternative to the judge-based approach |
| **uptrain-ai/uptrain** | 2,365 | Apache-2.0 | 2024-08-18 | evaluation platform with root-cause analysis on low-scoring outputs | measurement ✓; last push 2024-08 — **stale**; its README lists failure-pattern recognition as "coming soon" |
| **agentscope-ai/OpenJudge** | 1,123 | Apache-2.0 | 2026-11-24 | unified framework for holistic agent evaluation and quality rewards | taxonomy/judge ✓; rewards, not a failure bank |
| **adiii-dhande/AgentDoctor-AI-Agent-Failure-Debugger** | 0 | none | 2026-11-03 | "analyzes AI-agent traces, identifies recurring root causes, proposes fixes" — the closest *description* to AutoFA outside it, and the least mature (0 stars, no licence) | discovery ✓ (claimed), knowledge bank ~ |
| **mala-lab/Awesome-LLM-Multi-Agent-Failure-Detection-and-Attribution** | 10 | none | 2026-11-19 | curated papers separating detection / attribution / recovery / learning | index, not a tool |
| **vectara/awesome-agent-failures** | 224 | Apache-2.0 | 2026-10-30 | curated collection of agent failure modes and fixes | a **seed taxonomy**, free |
| **belinwu/agents-failure-attribution** | 0 | MIT | 2025-05-02 | attribution in agent systems | attribution; dormant |
| **mira-ai-lab/agent-systems-book** | 13 | none | 2026-11-23 | a book on agent systems | background |
| **calebevans/gha-failure-analysis** | 11 | Apache-2.0 | 2026-07-20 | root-cause analysis for GitHub Actions failures | a working precedent for "failure → cause → fix" in one tool |
| **microsoft/TraceACE** | — | — | — | **404 under that name** (the OpenReview "TraceACE" link in the earlier answer does not resolve to a GitHub repo) | — |

Also verified: `NVIDIA/AutoFA` exists and is described exactly as advertised; the earlier answer's
"could not retrieve its README" was a retrieval failure, not a missing repository.

### What the earlier answer got wrong or missed

- It listed `TraceACE` (from an OpenReview link) without checking whether the repository exists —
  it does not resolve under that name.
- It did not verify licences: `wzhSteve/DCFA` (2★) and `AgentDoctor` (0★) have **no licence
  file**, and `docent`, `phoenix`, the `mala-lab` index and the book have `NOASSERTION` — that
  matters for anything we would vendor or fork.
- It missed the two most useful *practical* sources: **AgentTrace** (causal-graph localisation
  with no LLM at debug time — the answer to "do we need a judge to attribute a failure?") and
  **AgentDoctor** (the only other project whose stated scope is AutoFA's).
- It did not note that `uptrain` has not been pushed since **August 2024**, while its README
  advertises failure-pattern recognition as "coming soon" — the classic "advertised ≠
  implemented" case, and the reason the column exists.

## 3. What we would build, and why that is not "port AutoFA"

**The question, and the shape of its answer.** The question is *which failure mode does this
session's behaviour belong to, and how much of the fleet does it cover?* The shape of the answer
is a **distribution over modes**, with per-mode evidence and a coverage number — not a score, and
not a free-text diagnosis. That is AutoFA's own shape, and it is the shape our substrate already
has a read for (a count over a folded statistic, not a trained classifier).

**Our substrate, which AutoFA does not have:**

| ingredient | where it lives | what it gives |
|---|---|---|
| the transcript | the pi session JSONL (`~/.pi/agent/sessions/**/*.jsonl`) — the same artefact AutoFA's detectors would read | messages, tool calls, **usage** (tokens per turn), reasoning blocks |
| the event log | intent's append-only event log | the same run as *typed* events (tool requested, result appended, decision) |
| the storage | **iotadb / Lorelake** (MIG-4: no new store) | the failure cards and the detector results as rows, queryable |
| the read | **statfold** | Wilson intervals for the coverage of each mode, exact McNemar for a before/after comparison of a detector |
| the taxonomy seed | our own October 2026 census of the owner's pushbacks, already computed from the transcripts | *synthetic / fake / shallow output* (21), *wrong repo / clone / wrong tool* (18), *stopped short / still broken / too slow* (12), *ignored an earlier rule* (10), *re-diagnosis / amnesia / ignored docs* (9) |

**The seed taxonomy is the point.** AutoFA starts from a taxonomy; ours does not need one
invented, it has one measured from the only corpus that matters — the owner's own corrections.
And we already have a *precedent for the instrument*: the census was computed by a script over
the transcripts (`tools/agent-context-audit.py`, added with `why-our-agents-wrap-up.md`).

**What we would take from each source, and what we would not:**

- from **AutoFA**: the two-lens split (bottom-up discovery beside top-down classification), the
  *detector with coverage and evidence* as the unit of knowledge, the **gaming screen** (a
  preflight that flags a run where the agent gamed the evaluation — this is our reward-hacking
  detector), and the columns (tokens, context, turns, tool use, cost) compared between correct
  and incorrect runs.
- from **docent**: the behavioural **rubric** as a first-class artefact — a written, versioned
  statement of what a failure mode *is*, against which evidence is matched. Ours: the rubric
  becomes a row in the failure bank, and the LLM judge's job is *locating* matching behaviour
  with citations, not deciding truth.
- from **AgentTrace**: attribution **without an LLM at debug time** — reconstruct the causal
  chain from the event log, rank candidate causes. On our substrate this is the fold: the event
  log is the graph, and the Gram over it is the sufficient statistic. This is the part that
  composes with apeiron instead of competing with it.
- from **phoenix**: the *card* as the unit (a failure card = mode + evidence + detector + a
  link back to the runs), and the habit of counting before ranking.
- from **Phoenix's skill / OpenJudge**: a judge is a *labeler*, and a labeler must never be the
  only evidence — the card carries the cited events.
- **not taken**: anything that adds a store (AutoFA's local library is fine for it; we have
  iotadb), anything that requires a separate eval-run format (we have the transcripts), and
  anything whose licence is `NOASSERTION` or absent if we would vendor it.

**The smallest slice that can be measured in a day.** Take the *existing* October census forward:
a script that, for every session file, computes the same taxonomy counts **per day** and the
per-mode *coverage* (the share of owner pushbacks the modes explain), and writes the cards into
iotadb. The measurement is then immediate and honest: does the mode distribution move when the
steering fix lands (the `why-our-agents-wrap-up.md` change)? **A mode's share falling after a
change is the causal evidence** — and the negative control is the shuffled-session control
(same sessions, modes assigned by a shuffled mapping: the distribution must not move).

**Do not build a third taxonomy, and do not buy the judge.** The regime is the same as the ML
standard's: a fold is a count, not a trained classifier; and a claim about an agent's failure
mode is a claim about *that agent's* transcript, so the evidence must be the cited events.

## Evidence grade

The table's existence, stars, licences and last-push dates are verified by `gh api` on
2026-11-24 (the command is in the commit message). The "covers which of AutoFA's four
properties" column is read from each project's README and tree, not from a description — and it
is a judgement, marked as such. AutoFA's own capability list is quoted from its README, which is
retrievable. The design in §3 is a design, not a measurement; the one measurement it claims is
the October census, which is ours and is cited.
