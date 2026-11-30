# Practice: the goldfish review loop

Source: [google/elephant-goldfish-model](https://github.com/google/elephant-goldfish-model) (EGM),
Apache-2.0, read at commit `e4747323aab66157812cd3a71755f6447b2803a2`. The ideas, the loop rules and the
reviewer role split are EGM's; the record format and the gate are ours. See `NOTICE`.

## The idea

A model that has worked on a design for an hour cannot see what it never wrote down. EGM splits the work:

| Role | Context | Job |
|---|---|---|
| Elephant | the whole project, every earlier decision | explore the problem, draft, apply approved fixes |
| Goldfish | the draft and the source it references, nothing else | find unstated assumptions, unclear requirements, implementation risk |
| Human | the goals and constraints | resolve trade-offs, approve the design |

A review done in the same context is not a goldfish review. If the harness cannot start a fresh
subagent, the review stops; it does not fall back to reviewing in place.

## Rules we hold a loop to

1. **Fresh context.** Each reviewer is a new subagent with no conversation history. Its inputs are the
   draft, source files the draft references, the standard it is judged against, and its persona.
   Transcripts, memory, session notes and earlier reports are not inputs.
2. **Read-only.** A reviewer has `Read`, `Grep`, `Glob`. It cannot write, run or fix.
3. **A reviewer that fails did not review.** Retry it once; if it fails again record it `not_run`. A
   `not_run` reviewer is never "zero findings", and it makes the round not clean.
4. **Finding ids** are `<reviewer>-<round>-<n>`.
5. **Settled findings** (contested, or accepted as a recorded risk) are not re-opened by a later
   reviewer. A fixed finding that a later reviewer raises again is re-opened: the fix failed.
6. **Clean round**: no reviewer raised a blocker or major finding that is not settled, and none is
   `not_run`. Nits do not block. Decide it from the review results, before applying that round's fixes.
7. **Converged**: two consecutive clean rounds. One clean round is not enough; the next fresh
   reviewer can find a different gap in the same text.
8. **Cap**: 5 rounds. On the cap, or on churn (a new finding at the scope of an applied fix, where
   reverting the fix would resolve it), stop and put the open findings in front of the human.
9. **Fresh every round.** A reviewer instance is never reused in a later round.

## What caretaker adds: a record and a gate

A runner leaves a `caretaker.review-loop/1` record; `caretaker-gate review-loop <record>` (library:
`caretaker_gates::review_loop`) fails the change when the record breaks any rule above. The gate does
not run reviewers and cannot prove a reviewer was truly isolated; it proves the record is internally
consistent and claims isolation, and that a claim of cleanliness matches the findings and statuses.
Isolation itself is enforced where the reviewer is started (the coding-agent flow, below).

```json
{
  "schema": "caretaker.review-loop/1",
  "target": "docs/designs/webhooks.md",
  "harness": {"fresh_context_spawn": true},
  "draft_references": ["src/webhooks.rs"],
  "rounds": [{
    "round": 1, "clean": false,
    "reviewers": [{
      "reviewer": "design_critic", "instance": "design_critic-r1-a",
      "status": "completed", "attempts": 1, "conversation_history": false,
      "tools": ["Read", "Grep", "Glob"],
      "inputs": [{"role": "draft", "path": "docs/designs/webhooks.md"},
                 {"role": "referenced_source", "path": "src/webhooks.rs"}],
      "findings": [{"id": "design_critic-1-1", "severity": "major", "scope": "Retries", "settled": false}]
    }]
  }],
  "outcome": "halted"
}
```

The gate fails on, among others: `fresh_context_spawn` not true; an input role other than
`draft | referenced_source | standard | persona`; a `referenced_source` the draft does not list; any
extra field such as `transcript`; a tool other than `Read | Grep | Glob`; `conversation_history` not
`false`; a reused instance; `not_run` without the retry, or with findings; a `clean` flag that
disagrees with the recomputed value; `converged` without two clean final rounds; more than 5 rounds.

## The verify profile

`caretaker-gate profile review-loop --review-loop <record>` runs exactly one gate and fails if no
record is supplied ("not run" is a failure, never a skip). It is the profile a repository names for any
change that carries a design or specification document. The seeded-bad and clean inputs the gate was
demonstrated on are `caretaker-gates/tests/fixtures/review-loop-*.json`.

## Where the loop is implemented

`webfold-coding-agent` carries the flow: reviewer prompts adapted from EGM's personas, a context
builder that cannot include the conversation, and the loop driver. See that repository's
`crates/webfold-goldfish`.

## Limits

The loop catches what a fresh reader can see. It does not replace tests or human judgment, and a
clean loop is not a proof. EGM states the same limit in its own documentation.
