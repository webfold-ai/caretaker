<!-- Moved from webfold-ai/peregrine-agent `headroom/PTYKTOS-REDUNDANCY.md` (2026-11-28, owner): caretaker is where the
     substrate's closing plans and redundancy audits live; they are not peregrine-agent documentation. Content is
     verbatim apart from the product name (ptyktos -> peregrine, webfold-ai/peregrine-agent#51). -->

# Peregrine redundancy analysis for vendored Headroom

Detailed analysis of where the vendored headroom/ tree overlaps with the
existing Peregrine ecosystem, and the canonical Peregrine answer to each.

## TL;DR

| headroom piece | Peregrine canonical | Action |
|---|---|---|
| `crates/headroom-proxy/` (axum reverse proxy) | `ai-gateway` (already has headroom as middleware) | **Delete headroom-proxy** — it's a parallel implementation. ai-gateway's `pipelines/headroom_compress.rs` is the canonical integration point. |
| `crates/headroom-simulators/` (LLM API mocks) | **No canonical owner** — neither service-twin nor any other Peregrine crate hosts LLM mocking | **Keep** as the Peregrine `provider-simulator` crate, or move to its own repo. Not service-twin. |
| `crates/headroom-core/src/relevance/{bm25,hybrid}.rs` | `memoryfold::FusionModel::with_bm25` | Replace with path-dep to memoryfold. |
| `crates/headroom-core/src/ccr/backends/sqlite.rs` | `kleis::AOF` (append-only KV log) | Re-implement SQLite backend on top of kleis. |
| `crates/headroom-core/src/signals/` | `modelfold::auto::AutoUnit` decision substrate | Replace with modelfold path-dep. |
| `crates/headroom-core/src/{tokenizer,cache_control,auth_mode}/` | (stays headroom-specific — Anthropic cache marker format is vendor-specific) | Keep. |
| `crates/headroom-core/src/transforms/live_zone.rs` | (real work — REALIGNMENT/04 identified this as the only piece worth keeping) | Keep. |
| `crates/headroom-core/src/transforms/{smart_crusher,text_crusher,pipeline}/` | `wirefold::Table` + `modelfold::spectral::Coupling` (fold primitives) | Path-dep the substrate; keep headroom's pipeline orchestration. |
| `crates/headroom-core/src/transforms/{code,log,diff,search}_compressor.rs` | (stays — content-type-specific transforms are headroom's real value-add) | Keep. |
| axum (in headroom-proxy Cargo.toml) | **biota/http-server** (the Peregrine-native HTTP framework, 324K extracted from bedrock) | Moot: headroom-proxy is being deleted. |
| axum (in headroom-compress dependencies used by ai-gateway) | **biota/http-server** | Open question for ai-gateway: should ai-gateway also move to biota? That's an ai-gateway refactor, not a headroom one. |

## Detailed analysis

### 1. Should `headroom-simulators` go to `service-twin`?

**No.** They are different abstractions:

- **service-twin** (`/home/ctown/projects/service-twin`): "the digital-twin
  projection loop over bedrock's existing ontology — canonical service
  identity, alias resolution, observed/desired/**simulated**/historical
  state, reconciliation, an approval gate, and usage attribution." The
  "simulated" here is one of four state projections over an ontology
  entity — *it simulates the state of a real service*, not the wire protocol
  of an external API.

- **headroom-simulators**: "Configurable local provider simulators for
  Headroom validation pipelines" — HTTP servers that mock Anthropic
  Bedrock, Vertex AI, and OpenAI APIs. It implements the wire protocol of
  external services so the CCR pipeline can be tested without hitting
  real cloud APIs.

These are unrelated. headroom-simulators is closer to `mockito`/`wiremock`
than to service-twin. There's no Peregrine repo for LLM API mocking today.
Two reasonable homes:
- Standalone `provider-simulator` repo
- A module inside ai-gateway's test fixtures (`ai-gateway/src/providers/<name>/test.rs`
  already exists for bedrock; extend that pattern)

**Recommendation**: keep `headroom-simulators` in the headroom tree as the
canonical Peregrine LLM API mocking layer; ai-gateway's test fixtures can
depend on it via path-dep.

### 2. Why axum and not biota?

**You're right — biota is the canonical Peregrine HTTP framework.** biota/http-server's
own description:

> HTTP server core — routing, middleware, response handling. 324K of
> serving primitives extracted from bedrock.

20,467 lines of code across:
- `lib.rs` (7380 lines) — actix/httpx/graphql/webhook/s3_gateway/masquerade compat
- `kernel.rs` (5059 lines) — routing, federation, ACME
- `helpers.rs` (518 lines)
- `kernel/acme.rs`, `kernel/platform.rs`, `kernel/runtime.rs`, `kernel/sangdb.rs`

headroom-proxy uses axum + tower + tower-http. That's the wrong framework
for a Peregrine-native service — it should use biota/http-server.

**However**: this becomes moot because **headroom-proxy should be deleted entirely**
(see §3). ai-gateway already integrates headroom-core as a middleware, and
ai-gateway itself uses axum. The biota-vs-axum question is an ai-gateway
question, not a headroom question.

### 3. Redundancy vs conduit, telos, ai-gateway, peregrine-coding-agent

#### vs **conduit** (`/home/ctown/projects/conduit`)

> "MCP client + upstream tool-server federation, hcom coordination bus,
> artifact server — resource/context aggregation middleware between agent
> runtimes and the model"

Conduit is the **MCP + artifact + hcom bus layer** — it sits between an
agent runtime and the model. headroom-proxy sits **in front of an LLM
provider API**. Different layers. No overlap.

**However**, if ai-gateway is to be the canonical LLM proxy, conduit's
"resource/context aggregation middleware" should probably be one of its
plugins. Currently ai-gateway doesn't depend on conduit (only on headroom-core
and telos-client). Worth a follow-up.

#### vs **telos** (`/home/ctown/projects/twn-group/telos`)

> Cedar + ZEN JDM policy gate, decision receipts.

telos already integrates with ai-gateway via `pipelines/telos_gate.rs`
(policy gate middleware). headroom has its own `cache_control.rs` (Anthropic
prompt cache marker logic) and `auth_mode.rs` (PAYG/OAuth/subscription
fingerprint prevention). These are **cache-control + auth decisions** that
could be telos decision receipts but currently aren't.

`ai-gateway/src/policies.rs` shows the pattern: `sangsec` substring rules
evaluated in addition to existing sentryfold and PII checks. The same
pattern should apply to headroom's auth_mode: emit telos receipts for
PAYG-vs-OAuth-vs-subscription routing decisions, so the policy layer has
visibility into the auth decisions.

**Action**: Replace headroom's ad-hoc auth_mode dispatch with telos
decision receipts. Track as follow-up.

#### vs **ai-gateway** (`/home/ctown/projects/ai-gateway`)

**This is the big one.** ai-gateway already has headroom integrated:

```rust
// ai-gateway/src/pipelines/headroom_compress.rs
use headroom_core::ccr::InMemoryCcrStore;
use headroom_core::transforms::{detect, CompressionContext, CompressionPipeline, ContentType, PipelineConfig};
```

`headroom-core` is a real Cargo dependency in ai-gateway's Cargo.toml
(`github.com/Peregrine/headroom` at rev `356f80b5...`). The compression
runs as router-wide middleware ahead of `ModelRouter`/`SwitchyardRouter`.

So the Peregrine canonical architecture is:

```
[ client ]
   |
   v
[ ai-gateway (axum) ]
   |
   +-- pipelines::telos_gate       (policy decision)
   +-- pipelines::headroom_compress (CCR compression)    <-- already here
   +-- pipelines::rtk_filter       (comment/boilerplate stripping)
   +-- pipelines::switchyard       (modelfold::auto::switchyard)
   |
   v
[ providers::bedrock | providers::openai | providers::vertexai | providers::anthropic | providers::azure ]
```

The `headroom-proxy` crate is a **parallel implementation** of the same
function (axum reverse proxy that applies CCR compression). The split
was useful when headroom was Python and Peregrine wanted to integrate it
without rewriting; now that headroom is Rust and already wired into
ai-gateway, headroom-proxy is duplicate code.

**Action: delete `crates/headroom-proxy/`.** Move any unique
functionality (cache_stabilization, observability, websocket proxy,
sse parser, vertex-specific handlers, headers handling) into ai-gateway
as additional modules. ai-gateway already has handlers for bedrock/openai/
vertexai; the headroom-specific bits augment those.

#### vs **peregrine-coding-agent** (the pi-coding-agent Peregrine fork)

peregrine-coding-agent = "Rust-first rebase of pi-coding-agent where every
persistence surface (memory, checkpoint, gate, event ledger, ontology
projection) is backed by the Peregrine substrate." It hooks pi's lifecycle
events into the Peregrine daemon.

headroom-proxy is a separate HTTP service that lives **outside the
agent runtime**. It sits between the LLM provider API and whatever
caller hits it (could be peregrine-coding-agent, could be syndesi, could
be anything).

So they're complementary in principle: peregrine-coding-agent could route
through headroom (via ai-gateway) for CCR compression. But they don't
overlap in code.

**No redundancy** at the code level. The headroom CCR cache (hash →
original payload) is a different concept from peregrine-coding-agent's
memoryfold (episodic memory). Both are persistent key-value lookups
but for different purposes.

## Recommended cleanup sequence

1. **Delete `crates/headroom-proxy/`**. Move the unique bits to
   ai-gateway (or expose as headroom-core utilities that ai-gateway
   consumes).
2. **Keep `crates/headroom-core/`** as the canonical Peregrine CCR engine.
   Make it the public path-dep for ai-gateway, peregrine-coding-agent,
   and any other consumer.
3. **Keep `crates/headroom-simulators/`** as the canonical Peregrine LLM
   API mocking layer. Path-dep from ai-gateway's tests.
4. **Keep `crates/headroom-py/`** as the pyo3 binding for downstream
   consumers that still want Python (e.g., MCP server mode).
5. **Delete `crates/headroom-parity/`** — its job (Rust↔Python parity
   verification) ends once the Python implementation is fully removed
   and any parity issues are exposed by integration tests against the
   Rust port.
6. **Refactor `crates/headroom-core/src/relevance/{bm25,hybrid}.rs`** to
   use `memoryfold::FusionModel` via path-dep.
7. **Refactor `crates/headroom-core/src/ccr/backends/sqlite.rs`** to
   use `kleis::AOF` instead of rusqlite directly (kleis is the Peregrine
   canonical KV log).
8. **Refactor `crates/headroom-core/src/signals/`** to use
   `modelfold::auto::AutoUnit` instead of headroom's own scoring.

After these, headroom's only Rust-specific code is the CCR pipeline
+ content-type-specific compressors + live-zone dispatch + Anthropic
cache marker format. Roughly 60% of the current Rust port is Peregrine-
replaceable substrate work that already exists elsewhere.
