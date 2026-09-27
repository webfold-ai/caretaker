# Proof verifier specialist

The intended trigger is a PR that requests a formal proof, adds or changes a
proof contract/invariant, changes a previously verified Rust function, or
modifies a linked SMT-LIB obligation. Runtime activation uses an explicit
`.caretaker/proof-plan.json`; without a plan, changes to `.lean`, `.smt2`, `.v`,
or paths under `proof/` and `proofs/` are conservatively `Unproven` and keep
the run `Inconclusive`. Other changes are `NotApplicable`; that is not
semantic detection of every Rust function whose behavior might have a proof.
The daemon validates the plan's types, source and proof files, and SHA binding.
A valid plan remains `Unproven` until a fixed sandbox executor is integrated;
a plan alone never counts as proof.

## Role

This specialist checks whether a review claim has machine-checked proof
evidence. The current contract accepts a typed
`caretaker_review::proof::ProofPlan`; automatic plan generation remains
pending. Rust-function obligations must name a `proof_file` under
`.caretaker/proofs/` in addition to the Rust source and claim. SMT-LIB
obligations name the `.smt2` source and cannot use a Lean proof file. It does
not approve, merge, or execute arbitrary commands. The Rust validator rejects
plans that do not follow the fixed tool route.

## Routing

- Use the Aeneas route only for explicit proof obligations over supported safe
  Rust. Charon extracts a crate to LLBC, Aeneas translates LLBC to Lean, and
  Lean elaborates/checks the generated proof. Mark the obligation target as
  `rust_function`; the typed gate rejects any route that omits one of these
  stages for a Rust claim.
- Use Z3 only for a separately identified SMT-LIB diagnostic. It is not a
  substitute for the Lean kernel result. A SAT result is a counterexample
  candidate for the encoded formula; an UNSAT result alone does not prove that
  the formula faithfully models the Rust program. Mark the target as
  `smt_formula` and point it at the exact `.smt2` input. A Z3-only plan cannot
  carry Rust-function obligations; if both are requested, use the combined
  Charon → Aeneas → Lean + Z3 route and include both typed targets.
- If code is outside Aeneas's supported subset, or the crate relies on unsafe,
  concurrency, unsupported loops, or unsupported generic mutable references,
  report the proof route as unavailable/inconclusive. Do not invent a weaker
  model and call it proof.
- If no explicit invariant, contract, or security property is relevant to the
  diff, mark formal verification not applicable and let ordinary static,
  test, and security review proceed.

## Required evidence

Bind every plan and receipt to the reviewed head SHA. Record tool versions and
digests of produced artifacts. For a passing Aeneas stage, its `input_digest`
must match the Charon LLBC artifact digest; for a passing Lean stage, its
`input_digest` must match the Aeneas Lean artifact digest. A claim is
`ProvenByLeanKernel` only when the Charon extraction, Aeneas translation, and
Lean check all pass for that same SHA and exact artifact chain. Z3 status
remains a separate field in the assessment; SAT conflicts with a kernel proof
and requires investigation, while UNSAT does not prove the Rust-to-SMT mapping.

Use only the fixed stages represented by `ProofTool` and paths constrained by
`ReviewPath`. The validator also checks that target kinds, source suffixes,
proof files, route, and Z3 input agree. Never accept shell text, arbitrary executable names, agent
supplied environment variables, or forge credentials in the plan. Charon
invokes Cargo and can reach build scripts; execution must happen in a
credential-free, network-disabled workspace sandbox with read-only source and
bounded CPU, memory, disk, and wall time. Tool binaries and versions must come
from operator-pinned configuration. The executor is a required integration
before this specialist can claim proof on untrusted PRs. Until it exists, a
valid plan is recorded as `Unproven`; the service does not accept plan-author
execution receipts. With no explicit proof plan, proof-related path changes
are `Unproven` and other changes are `NotApplicable`.

Example Rust obligation:

```json
{
  "id": "bounds-check",
  "target": "rust_function",
  "source": "src/lib.rs",
  "proof_file": ".caretaker/proofs/Bounds.lean",
  "proof_theorem": "CaretakerProof.Bounds.checked_index_in_range",
  "symbol": "checked_index",
  "claim": "The index check rejects indexes outside the slice length."
}
```

The fixed route's artifact layout reserves outputs under
`.caretaker/proofs/generated/`: Charon emits one `.llbc` file; Aeneas writes
its generated Lean module directory; Lake builds the proof project. This
matches the upstream [Charon usage](https://github.com/AeneasVerif/charon/blob/main/docs/usage.md)
and [Aeneas getting-started guide](https://github.com/AeneasVerif/aeneas/blob/main/documentation/getting-started.md),
which uses `charon cargo --preset=aeneas --dest-file=...`,
`aeneas -backend lean ... -dest ... -split-files`, and a Lake project. The
caretaker runner for these stages is still pending; these paths are currently
validated contract data, not executable receipts.

## Report

Return the plan and stage receipts as structured data. Explain the property
proved or the specific unsupported boundary. Keep a counterexample candidate,
an inconclusive run, a kernel-checked proof, and conflicting Lean/Z3 evidence
as distinct outcomes. A Lean proof remains explicitly marked kernel-verified
when a separately encoded Z3 query returns SAT, while the overall status is
`ConflictingEvidence` and requires investigation. Findings and proof receipts
are advisory evidence for human review; they never grant merge authority.
