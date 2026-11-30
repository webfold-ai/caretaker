# Practice: source-first security audit

Source: [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill), MIT,
Copyright (c) 2025-2026 Cloudflare, Inc., read at commit `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8`.
The attack-class checklists under `security-audit/attack-classes/` are verbatim copies; the licence
text sits beside them. The validators are Rust ports (`caretaker-gates`). See `NOTICE`.

## What the practice is

Find vulnerabilities that cross a real trust boundary, and hand owners the source evidence, a safe
reproduction, a priority and the smallest effective fix. A candidate without a concrete attacker, a
violated boundary and a meaningful result is not a finding.

Two modes. **Guidance mode** answers a security question or reviews one thing with the relevant
checklist; it creates no files. **Full audit mode** runs when someone asks for an audit, and runs six
phases: reconnaissance, coverage planning (the ledger), hunting, candidate validation, independent
verification of `confirmed` records, and reporting. Profiles `quick | standard | deep` change breadth
and redundancy, never the evidence bar. A scoped run records everything outside scope as
`out_of_scope`, never `covered`.

Verdicts are exactly three: `confirmed` (independently demonstrated), `needs_validation` (a named
external dependency blocks proof; carries a validation plan, never a severity), `rejected`.

## The two artifacts and their gates

| Artifact | Contract | Gate |
|---|---|---|
| `findings.json` | `caretaker-gates/schemas/report-schema.json` (verbatim upstream) plus semantic rules: sorted unique fingerprints, safe repository-relative paths, trace shape, severity never above demonstrated impact, branch-specific forbidden fields | `caretaker-gate findings <file>` |
| `coverage-ledger.json` | canonical percent-encoded coverage ids, one id per semantic tuple, status/evidence invariants, fresh owner on every reassignment, artifacts owned by the agent that made them | `caretaker-gate ledger <file>` |

`caretaker-gate profile security-audit --findings F --ledger L` runs both; a missing input fails.

Both gates read the file with `O_NOFOLLOW | O_NONBLOCK`, refuse non-regular files and anything over
5 MiB, bound nesting depth and collection sizes before parsing, never echo parser text, and escape
terminal-control and invisible characters in every diagnostic, so a hostile findings file cannot attack
the reviewer who runs the gate. Output is capped at 100 errors.

## Sandbox rules for anything that runs target code

These apply in both modes. Source inspection is read-only. A target-controlled build, test, process,
browser, fuzzer or fixture runs only inside an OS-enforced sandbox with all of:

- **no network**, except an isolated loopback namespace when a check needs local client/server traffic;
- an **empty environment** filled from an explicit allowlist with safe values, with scratch-local `HOME`,
  temporary directory and caches;
- a **read-only target and toolchain**; the process writes only inside its assigned `scratch/`;
- explicit low CPU, memory, process, file-size, disk and wall-clock limits.

Dummy principals, fixtures and secrets only. No probing of deployed endpoints, shared infrastructure,
production identities or other users' data. `webfold-coding-agent` implements these rules as a policy
type that its tool runner consults before any target-controlled command (`crates/webfold-audit-sandbox`).

## Attack-class checklists

`security-audit/attack-classes/ATTACK-CLASSES.md` is the base list (injection, access control, and the
rest); the domain files extend it. Pick by target type: native and binary targets
(`MEMORY-SAFETY-AND-BINARY.md`), AI and agent targets (`AI-AND-LLM.md`), web and identity targets
(`WEB-PROTOCOL-AND-AUTH.md`), browser and client code (`CLIENT-SIDE.md`), supply chain and release
(`SUPPLY-CHAIN-AND-RELEASE.md`), cloud and deployment (`CLOUD-AND-DEPLOYMENT.md`), protocols and
messaging (`PROTOCOLS-RPC-AND-MESSAGING.md`), resource exhaustion (`RESOURCE-EXHAUSTION-AND-AVAILABILITY.md`),
data isolation and lifecycle (`DATA-ISOLATION-AND-LIFECYCLE.md`), desktop, mobile and local IPC
(`DESKTOP-MOBILE-AND-LOCAL-IPC.md`). A ledger unit names its block as `FILE.md#Heading`, so the file
names here are kept exactly as upstream.

Not vendored: the upstream `SKILL.md`, `HUNTING.md`, `RECONNAISSANCE.md` and `VALIDATION-AND-REPORTING.md`
orchestration prompts. They describe an agent harness we do not run; the gates above are the part of the
workflow that is mechanical.

## Differences from the upstream validators

Every upstream test is accounted for in `caretaker-gates/tests/PORT-LEDGER.md`. The ports are not
byte-identical in behaviour in three small ways, all stated in the crate docs: object keys iterate
sorted, so the order of messages inside one object can differ; a lone UTF-16 surrogate in the JSON text
is carried as the sentinel U+10FFFF, so a genuine U+10FFFF in prose is rejected; and there is no
prototype chain or object cycle in a parsed value, so the tests for those two attacks have no Rust
equivalent.
