# Harness policy by deployment (pointer)

The owner floors of the agent harness (the rules `telos-hook` enforces at every tool call) become a reviewed,
signed policy artefact in caretaker, distributed by meshd, deployed by a Galvanize unit through a saga, with builds
through caretaker's gates. The one source page for that design is in telos, which owns the harness:

* [`telos/docs/harness-policy/target-architecture.md`](https://github.com/webfold-ai/telos/blob/main/docs/harness-policy/target-architecture.md) -
  where each rule lands at file level: the seams that exist on today's main (caretaker `20d70c7`, transport
  `7385a16`, Galvanize `e4adb92`, saga `35c5224`, telos `f33c9ee9`), what T3-T8 add, the sequence for one policy
  change from PR to a running agent's refusal, and the seams table T10 measures.
* [`telos/docs/harness-policy/floors-as-data.md`](https://github.com/webfold-ai/telos/blob/main/docs/harness-policy/floors-as-data.md) -
  the inventory: every floor rule in force, where it lives, its recorded false positives, a KEEP / MOVE / RETIRE
  verdict per rule (proposed; the owner confirms them on the Operately task).

Operately: project "Harness policy by deployment" (`harness-policy-by-the-by-EEIhE4lnHq3lXH6gNRHlb6`), milestone M0
(tasks `t1-the-floors-as-data-in-FowaGtve6xZKWsr2ctfQhd`, `t2-the-target-page-dial-C8s8Mtom6PvsdV96vGQtcm`). The
caretaker-side work is M1: T3, the policy artefact, its signed evidence and its apply receipt. T3's schema is
`caretaker-domain::harness_policy`, its signed record is `caretaker-evidence`'s `policy_apply` event, and its change
path (`caretakerctl policy check | sign | apply | show | load`) is `caretaker-harness-policy`; the page is
[`policy.md`](policy.md). The schema is a module of the domain crate rather than of `caretaker-policy`: that crate
is the merge policy, four layers up, and its loader is lenient where the artefact must be strict. Measured
at `20d70c7`: caretaker has no harness-floor evaluation, no signed policy bundle and no apply receipt yet; the
inventory page names each seam and the task that adds it.

Nothing in this repository changes with this page: it is the pointer, so a reader of `docs/` finds the source.
