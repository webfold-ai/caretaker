# entireio: what each of their components does, our home for it, and the gaps

Entire (`entire.com`, org `entireio`) is a Git forge for agent–human collaboration, open source under
MIT. This is the like-for-like map the repo uses for every such study (W52 `openrig`, `omnix` +
`superposition`, `agent-substrate`): what they build, read from their own READMEs, beside the place
in our stack that already owns the capability — and a ranked list of gaps where every item is a
*connection* to an existing home, never greenfield code.

**Evidence grades.** `[README]` = read from their repository's README on 2026-11-26 (the copies are
in `.agent-work/scratch/entire-map/`). `[repo]` = the repository exists and was resolved with `gh`
that day. `[src]` = read from source. `[VERIFIED-HOME]` = I opened the path in our tree or listed it
through the GitHub API this session. `UNVERIFIED` marks anything I did not open.

**One correction to our own notes, because it is the drift that keeps biting:** `memoryfold`,
`lexigraph` and `codebasegraph` do **not** exist as repositories under `webfold-ai` or `Ptyktos`
today (`gh repo view` → 404 for all three). Anything below that used to point at them points at
**iotadb** instead, which is live (pushed 2026-11-26) and whose `src/` carries the faces.

## The map

| their component | what it does (their words, abbreviated) | our home | grade |
|---|---|---|---|
| **`cli`** | "host repositories on Entire's Git-compatible server, or mirror your GitHub ones"; **Trails** — "instead of reviewing a diff, get a heads-up display for every change, with customizable evals that agents score on every push"; **agent sessions** — "capture every agent session as a checkpoint linked to your commits" | sessions: the pi transcripts (the agent harness's binding) + `telos-runtime`; commits and gates: **`telos-gate`**; receipts: **`telos-receipt`**; forge transport: webfold/relayfold | `[README][repo]` |
| **`entire-brain`** | "continuous memory": relevant decisions, code locations and suggested tests before an agent starts; save facts by hand or extract them from past sessions **then check their source references against the repository**; search facts/history/docs by keyword or meaning; read PDFs, Word, Excel, PowerPoint under `docs/`; signed webhooks on brain change | iotadb (`event_log`, posting + vector faces) + our document extraction (webfold/superdocuments); the fact read is `telos-receipt`'s store | `[README][repo][VERIFIED-HOME: iotadb/src/event_log.rs]` |
| **`entire-graph`** | ranked code search "from plain-language task descriptions", lexical across bodies/identifiers/signatures/paths **plus graph relationships**; callers/callees/inheritance/type usage; change-impact with transitive callers; entity-level semantic diffs between revisions; NDJSON snapshots, stable symbol ids, experimental SCIP; "no network, no model calls, no API keys, no telemetry" | iotadb **`codeface`** — `codeface_git.rs`, `codeface_http.rs`, `codeface.rs` are already the code-index face; ranking is the cell-first search path (postings hold cells, `norm_form` ranks, bounds carry the cannot-tell) | `[README][repo][VERIFIED-HOME: iotadb/src listing]` |
| **`entire-rsl`** | `entire rsl` shows what a **gittuf Reference State Log** records for a branch, tag or checkpoint: **who pushed it, when, and whether gittuf verification passes**; read-only except `refresh`/`--fetch`; releases carry SPDX SBOM + Sigstore + GitHub provenance | **`telos-receipt`** (signed receipts: `receipt.rs`, `persist.rs`, `store`) + iotadb artifact digests. We have the *event*, not the *per-ref custody record*. | `[README][repo]` |
| **`git-sync`** | "mirror git refs from a source remote to a target remote **without a local checkout**" | relayfold / transport (mirror without a worktree) | `[README][repo]` — our side UNVERIFIED |
| **`xet-go`** | "a native, CGO-free Go implementation of the **Xet v1.1 data plane**" — content-addressed storage: upload/download, repository-scoped CAS credentials, serve a CAS | iotadb/Lorelake chunk store (`put_chunk`, `read_chunk_into` with blake3 re-verification, content-addressed chunks) + `codebook` | `[README][repo][VERIFIED-HOME: iotadb/src/codebook.rs]` |
| **`skills`** | "cross-agent skills that help coding agents use Entire context"; an install path per agent | `.peregrine/skills/` (we landed `signal-only` there today: the agent harness repository#27) + `crates/agent-skill` (adapters: addyosmani, ecc, hallmark, pocock, system_design_primer) | `[README][repo][VERIFIED-HOME: the agent harness .peregrine/skills, crates/agent-skill/src/adapter]` |
| **`external-agents`** | "standalone external agent binaries that extend the Entire CLI" — an agent-integration protocol with lifecycle/e2e tests | our Pi extension set in the agent harness (`extensions/`, the governance binding) over **`telos-gate`** | `[README][repo]` — their **AIP** is worth reading in full; UNVERIFIED |
| **`cli-checkpoints`, `entire-intellij`, `entire-vscode`, `entire-branch-source-plugin`, `plugin-index`, `setup-entire`, `scoop-bucket`, `homebrew-tap`, `shared`, `go-nuts`, `blake3`** | distribution, IDE surfaces, CI integration, plugin indexing, and two libraries | not our problem to port; the *plugin index* shape is the one data pattern worth taking (see gap 8) | `[repo]` |

## Ranked gaps — each one a connection, not a build

1. **A session is not linked to the commit it produced.** We capture sessions (pi JSONL) and `telos-runtime`; every commit passes through `telos-gate`, but
   nothing joins them. Entire's
   checkpoint is exactly that join. *Connection:* the Pi governance adapter already intercepts the
   `git commit` tool call — a `commit-msg` hook calling a `telos-gate` verb that appends `Session-Id:` + turn range
   (or an iotadb `event_log` row keyed by the commit sha). No new store, no new service. **Measurable:** % of agent commits
   carrying a session reference — today 0 by construction, target 100 % over the next N commits.
2. **No per-change eval score in the evidence stream.** Their Trails score every push against
   customizable evals; caretaker has the gate but not the score as a typed event. *Connection:*
   a `telos-receipt` receipt kind + a runner under `benchmarks/`, exactly the fork
   `forgemark_evidence.sh` already uses. **Measurable:** an eval score per push, recorded, with the schema test.
3. **Ranked plain-language code search with relations.** iotadb has `codeface` (git and http
   variants) but our ranking story for it is the *search core*, not a code-specific read. Their
   graph does lexical + relation fusion and publishes a coverage/warning contract. *Connection:* the
   cell-first path (`query_plan` + apeiron `Cell`) over `codeface`, with the cannot-tell bounds as
   the missing-relation report. **Measurable:** nDCG@10 vs `grep` and vs the cell-first baseline on a
   fixed query set — the same three columns we use everywhere.
4. **Fact extraction whose source references are checked against the repo.** Brain's distinguishing
   detail is not "memory", it is *"check their source references against the repository"*. We have
   citations (byte range + digest) and no checker that re-resolves them on every read. *Connection:*
   a `prove(claim)` read over the citation index — the design already written for the Webfold corpus
   (P0 in the Exa study). **Measurable:** verifiable-answer rate (ours targets 100 % offline).
5. **Per-ref chain of custody.** Theirs is gittuf's RSL: who pushed the ref, when, verified. Ours is
   an append-only evidence event that says a gate ran. The honest recommendation is **adopt gittuf's
   RSL format** rather than invent a rival: it is a Go tool and a signed log format, so we consume
   the format and keep the store in iotadb. Do not reimplement.
6. **Mirror refs without a checkout.** `git-sync` is ~166 lines of README for a narrow job we
   probably already do inside relayfold/hosting-runtime. *Action:* verify the home first (UNVERIFIED
   here); if it is missing, this is the smallest of the eight and still not worth writing before
   that check.
7. **Content-defined chunking in the CAS.** This is the most measurable slice. Our Lorelake chunking
   is fixed-size and measured: dedup **0.625 at 64 KiB and at 4 KiB**, 0.633 at 1 MiB, against a
   1.000 unique-noise baseline in the same run (SYNTHETIC, 256 MiB image). Xet's data plane is
   content-defined, which is the standard answer to the boundary-shift problem that makes fixed-size
   dedup lose on insert-heavy data. *Connection:* a gear-hash chunker in front of `put_chunk`, and a
   replay of the same bytes. **Measurable:** dedup ratio CDC vs the 0.625 fixed-size baseline on the
   same corpus, plus chunk-and-store throughput — three columns, one run.
8. **Skills are not portable.** We now have a skills directory, but no pack format, no index, no
   per-agent install path. Theirs is `skills/` + `plugin-index` + `setup-entire`. *Connection:* adopt
   their `plugins/index.json` shape for `.peregrine/skills` — data, not code, and it is the piece that
   makes a skill reusable across Pi, Claude Code and Codex.

## What not to take

- **Go.** `xet-go`, `git-sync`, `entire-rsl`, the CLI are Go. We consume formats and binaries; we do
  not adopt the runtime. This is the same rule that produced the no-logic-in-TypeScript law: the
  decision lives in Rust (telos), the wire is a subprocess or a parsed format.
- **Their forge.** Mirroring, clusters, regional replication and the GitHub App are a hosting
  product. Our hosting answer is hosting-runtime + relayfold + iotadb; taking theirs would be a
  second control plane.
- **Their memory as a service.** `entire-brain` embeds its own store. Our rule is MIG-4: the store is
  iotadb. Take the *read* (facts with verified source references), not the stack.
- **A second code index.** `entire-graph` ships its own grammars and snapshot format. iotadb's
  `codeface` is ours; the borrowable part is the *contract* (coverage, warnings, stable symbol ids,
  relation confidence), not the index.

## What I verified, and what I did not

- Verified this session: the eight READMEs (copies in scratch), the existence and last-push date of
  every repo named, and that `iotadb/src/` contains `codeface*.rs`, `codebook.rs`, `event_log.rs`.
- Not verified: the relayfold/transport mirror path (gap 6), any Entire cluster or credential (there
  is no `entire` CLI on this host and no Entire account configured — which is also why
  `docs/forgemark-integration.md` still says **UNVERIFIED** for the Entire side of the throughput
  run), and every path I did not open.
- The forgemark integration itself is **merged on caretaker main** (`docs/forgemark-integration.md`,
  `caretaker-evidence/src/forgemark.rs`, `benchmarks/forgemark_evidence.sh`); its measured result is
  github.com, honestly labelled sub-2 ops/s as "the network path, not the forge".

## Next, in order

1. Gap 1 (session → commit trailer), because it is the smallest change with a 0 %→100 % number.
2. Gap 7 (CDC chunker + dedup replay), because it is the only item here that produces a quality,
   speed and baseline column in one sitting.
3. Gap 2 (eval score as a typed event) once 1 lands, because it reuses the same seam.

## Naming, corrected

There is no `intent` in the agent loop: the harness is **`telos`** (`telos-gate`, `telos-runtime`,
`telos-receipt`, `telos-policy`) and **the agent harness** (the Pi binding, the extensions, the skills,
`crates/agent-skill`). Every "intent" reference in this document's first draft came from older notes
and was wrong; the homes above are the verified ones.

One piece of drift is worth fixing while it is cheap: **telos still carries 92 paths whose names
contain `intent`**, including `telos-agent/src/bin/intent-mcp-fixture-server.rs`. That is a rename,
not a behaviour change - and it is the same class of stale name that made this document wrong on its
first draft.
