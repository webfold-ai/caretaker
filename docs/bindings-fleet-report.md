# Bindings fleet report

Produced by `caretaker-bindings fleet <dir>` over the checkouts available on 2026-11-12. Counts are
types that derive the named trait, from a source scan (see the limits in
[bindings-standard.md](bindings-standard.md)). Re-run the command to refresh; do not edit this table.

| Repository | Class | serde | Facet | JsonSchema | Largest packages (serde types) | Findings |
|---|---|---:|---:|---:|---|---|
| ai-gateway | serde-only | 142 | 0 | 0 | hub (142) | BND001 |
| caretaker | schemars | 410 | 0 | 4 | caretaker-domain (113), caretaker-verification (32), caretaker-forge (28) | BND002 |
| fleet-health | serde-only | 10 | 0 | 0 | fleet-health (10) | BND001 |
| glossa | serde-only | 38 | 0 | 0 | glossa (38) | BND001 |
| hosting-runtime | serde-only | 482 | 0 | 0 | hosting-core (126), tas-replicate-gateway (35), notification-service (30) | BND001 |
| spbench | serde-only | 9 | 0 | 0 | loom (8), spbench (1) | BND001 |
| webfold | serde-only | 225 | 0 | 0 | webfold (107), computer-gateway (28), atspi-perception (23) | BND001 |
| webfold-fleet | serde-only | 8 | 0 | 0 | webfold-fleet (8) | BND001 |
| webfold-saas-api | schemars | 78 | 0 | 2 | ptyktos-api (73), ptyktos-mcp-server (3), ptyktos-code-mode-mcp (2) | BND002 |
| webfold-sdk | serde-only | 16 | 0 | 0 | ptyktos (16) | BND001 |
| wirefold | serde-only | 1 | 0 | 0 | wirefold-bench (1) | BND001 |
| corpusforge, faultbox, fleet-daemon, service-planes, web-agents-marketing, webfold-bench, webfold-webgui, webfold-website, .github | no-types | 0 | 0 | 0 | | none |

## What the table says

- **No repository in the fleet derives `Facet`.** The Facet path is built and tested but has no user
  yet; it becomes reachable per repository once types derive it.
- **Only two repositories derive `JsonSchema`, and neither is a clean case.** In `webfold-saas-api` the
  two derives are in `ptyktos-code-mode-mcp`, a binary-only crate whose types are MCP tool parameters
  (BND009 if listed; the right entry is `[[ignore]]` with that reason). The API's real request and
  response types are in `ptyktos-api` (73 serde types) and have no schema derive. In `caretaker` the
  four derives are in `caretaker-domain` and `caretaker-verification`, which are libraries.
- **Eight repositories are `serde-only`.** They have a wire form and no schema, so nothing can be
  generated yet (BND001, a warning). The largest are `hosting-runtime` (482), `webfold` (225) and
  `ai-gateway` (142).

## Where to start

The standard can generate nothing until types derive a schema, and which types those are is a
decision about each repository's public API. The places where the drift problem is real, in order:

1. **`webfold-saas-api` (`ptyktos-api`) and `webfold-sdk`.** The SDK's TypeScript and Python types
   (`src/types.ts`, `python/ptyktos/types.py`) are hand-written mirrors of the API's types. Deriving a
   schema on the API's request and response types, then generating the SDK types, removes the mirror.
2. **`hosting-runtime`, starting with `deploy-api` and the public types of `hosting-core`.** The
   largest serde surface in the fleet, and the one a platform's other-language clients would use.
3. **`webfold`'s `computer-gateway` and `atspi-perception`**, if other languages consume them.

For each: derive `schemars::JsonSchema` (JSON Schema out) or `facet::Facet` (Python, TypeScript, Go
and JSON Schema out) on the chosen types, then `caretaker-bindings plan --apply` and run the
generators.

## Blocked here, not in the fleet

None of these repositories could be built in the session that produced this report, so no
generator was run against a real fleet repository and no schema derive was added to any of them
(the standard's own end-to-end tests compile and run generators on fixture repositories). The cause
is dependency resolution: several repositories pin `Ptyktos/apeiron`, which has moved to
`webfold-ai/apeiron`, and `hosting-runtime` has path dependencies on sibling checkouts (`/saga`).
