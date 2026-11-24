# Control: the agent's context is a number it can read, and its length follows the work

Written 2026-11-25 from the root-cause pass on Operately task
`pi-agents-root-cause-the-G4URQ7SeNBht3kHTcc2MMQ` (evidence:
`/home/ctown/projects/.agent-work/scratch/pi-low-context/ROOT-CAUSE-2026-11-25.md`).
Labels: "measured 2026-11-25" = observed in that workspace on that day; "code path" = read
in the installed file at the cited line; "Not verified" = what the pass did not establish.

This is a **control**, not advice: each statement is testable, has a named incumbent, and
names what a PASS and a FAIL look like.

---

## 1. The problem this control exists to prevent

An agent that believes it is out of context stops doing the work and starts summarising.
The steering that produced that belief was injected into every Pi session, and the
steering that corrects it was not: the harness told the model *"read the number; do not
narrate it"* and printed no number, while the skill carrying the correction was dropped
from the prompt by a frontmatter that no longer parsed.

Neither half was visible from inside a session. That is the class this control closes:
**a steering change is credited only when it is proven to reach the prompt.**

## 2. Controls

### AGENT-CTX-1 — The context line carries a number, or says plainly that it has none

**Class:** mandatory. **Applies to:** every Pi agent harness that injects a context line.

**Statement:** The harness MUST NOT place a non-numeric placeholder in a numeric slot of
the injected context line. When the used-token count is unavailable, the line MUST either
report the count it can compute, or state that the count is unavailable for this turn and
that compaction is automatic. It MUST NOT simultaneously instruct the model to read a
number that the line does not carry.

**Incumbent:** `~/.pi/agent/extensions/peregrine-governance/index.ts:279-291`
(`contextLine`), composed into the system prompt at `index.ts:310`.
Rule 8 ("CONTEXT IS A NUMBER, NOT A FEELING… read the number; do not narrate it") is at
`index.ts:105-110`.

**Why the number was missing (code path):** `dist/core/agent-session.js:2855` estimates
from `this.messages`; `agent-session.js:1023` emits `before_agent_start` before the new
user message is appended, so on the first turn of a session the estimate is `0`; and
`agent-session.js:2852` returns `tokens: null` after a compaction until the next
assistant reply. `index.ts:287-288` maps both cases to the string `not yet measured`.

**Measured 2026-11-25:** the line a live session received was
`CONTEXT: not yet measured of 1000000 tokens used (not yet measured).` — the window was
known, the count was not, and the same prompt instructed the model to read the number.

**Verification:** PASS — the injected line contains a numeric count, or a sentence that
says the count is unavailable for this turn, and does not tell the model to read a number
that is not there. FAIL — a numeric slot holds a placeholder string, or the prompt asks
for a number the prompt does not carry.

### AGENT-CTX-2 — A steering change counts only when it is proven to be in the prompt

**Class:** mandatory. **Applies to:** every skill, extension or prompt fragment that
carries steering.

**Statement:** Steering delivered through a skill MUST be verified present in a live
session's system prompt before it is credited as a fix. A skill whose frontmatter fails
to parse MUST be treated as absent, and the loader's diagnostics MUST be read rather than
ignored: the failure is silent to the model and to the reader of the transcript.

**Incumbent:** `dist/core/skills.js:226` — a frontmatter parse error returns `skill: null`;
`dist/core/skills.js:276` — only skills that parsed are listed in the prompt.

**Measured 2026-11-25:** the steering skill `~/.agents/skills/signal-only/SKILL.md`, whose
description contains an unquoted `": "`, loaded **0 skills** with the diagnostic
*"Nested mappings are not allowed in compact mappings at line 2, column 14"*; with the
description quoted it loads **1 skill, no diagnostics**. The skill was absent from the
live session's `<available_skills>` block while all 28 of its siblings were present.

**Verification:** PASS — the loader that pi actually uses reports the skill as loaded
with no parse diagnostic, and the skill is present in a live session's skill list. FAIL —
the skill is credited as steering while the loader drops it.

### AGENT-CTX-3 — Length follows the work, and terseness is not a proxy for pressure

**Class:** mandatory. **Applies to:** every agent output.

**Statement:** An agent MUST NOT stop early, summarise in place of doing the work, or
declare a boundary because it believes its context is exhausted. The length of an answer
follows the work; the harness's own measurement is the only admissible evidence about
context pressure.

**Incumbent:** the steering text (skill description and harness rules) that reaches the
prompt — see AGENT-CTX-1 and AGENT-CTX-2 for whether it reaches the prompt at all.

**Measured 2026-11-25 (negative result, kept because it is the control's baseline):**
over 88 real compactions, the turn after the compaction made a tool call in **83/88
(94.3%)** against **48/88 (54.5%)** in the control window before the compaction, and a
wrap-up-shaped turn in **0/88**; the owner had to prod the agent after a compaction in
**1/88 (1.1%)**. Compaction makes the agent keep working; it is not the trigger for
wrapping up. Of 92 compaction summaries, **1** mentions context.

**Verification:** PASS — on a task whose method the prompt does not spell out, the agent
does the work and reports what it measured. FAIL — the agent returns a summary where the
work was available, or reports a context boundary it did not measure.

### AGENT-CTX-4 — A steering A/B must switch one thing, and its probe must be able to fail

**Class:** mandatory. **Applies to:** every measurement of a steering change.

**Statement:** A measurement of a steering change MUST (a) switch exactly one variable per
condition, and (b) use a probe whose failure mode is the symptom under test, so that the
probe can fail. A probe in which every arm passes is not evidence for the change; it is
evidence that the probe is blind.

**Measured 2026-11-25:** the steering switch `index.ts:68`
(`PEREGRINE_STEERING_FIX=0`) removes the rules **and** the CONTEXT line together, so the
two cannot be separated. The corpus probe used for the A/B states the method in the brief
("read each file: do not infer any value you have not read"), and **8/8 arms across both
conditions read all 12 files correctly**, while the one-word control was answered
`Canberra` in 8 characters in 4/4 arms. The probe has no power to detect the symptom.

**Verification:** PASS — the conditions differ in one variable, and at least one arm fails
on the probe in the baseline condition. FAIL — every arm passes, or the conditions differ
in several variables at once.

## 3. Not verified

* No before/after measurement of AGENT-CTX-1 or AGENT-CTX-2 on a probe with power: such a
  probe does not yet exist, and AGENT-CTX-4 forbids using a blind one.
* The occurrence rate of the owner's own complaint ("low context", terse summary) in the
  Pi transcript corpus is **2 messages among ~116,000** assistant messages (702 session
  files) for the strict pattern; the one
  measurable instance was made at 85.13% of the 1,000,000-token window, i.e. it was
  correct. The pass did not establish a prevalence for the complaint; it established that
  the claim is unfalsifiable from inside a session.
* Whether the harness's context pack (`index.ts:127-140`, `intent context --task`) should
  inject its 696-byte usage banner at all is the owner's call; not measured here.
* This control has no enforcement hook yet. The enforcement that exists today is the
  loader check in AGENT-CTX-2, run by hand with pi's own `loadSkillsFromDir`.
