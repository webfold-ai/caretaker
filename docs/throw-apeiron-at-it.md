# Throw Apeiron at it — the operating model

*The bastardized ELI5 version of `ml-architecture-standard.md`. Same discipline, no vocabulary.
If you read one page before starting a workload, read this one. The standard says what is
normative; this says what to do.*

---

## 0. The whole thing in six lines

1. **Say the question first.** One sentence. "What is the answer?" If you cannot say it, you do
   not have a workload yet.
2. **The answer's shape picks the tool.** Ranking → the fold. Bound → the cell. Count → the
   count. Molecule → you need a generator, and if you do not have one, *that is your answer*.
3. **One tool per question.** Justify the tool against the shape. Never stack a Gram on a cell.
4. **Diagnose the object the question is about.** The cone measures capacity. Capacity of *what*?
5. **Two controls, always.** A floor in the same family as your tool, and a **shuffled** control —
   the same pipeline over a correspondence you destroyed. A floor can be beaten by a tool that
   carries no signal at all; only the shuffle tells them apart.
6. **If the tool answers a different question, that is the result.** Write it as a fact about the
   tool. Do not rename it a finding about the workload.

## 1. The question, and its shape

| your answer is | the tool | the law that licenses it |
|---|---|---|
| a **ranking** among candidates | the fold: Gram, cone, ridge solve | the Gram's merge is exact and order-free |
| a **bound** or interval | the cell: `ofBounds`, `meet`, `normForm` | `meet_ofBounds_iff` — the meet is the values compatible with both |
| a **count** over a corpus | the count language model | Kneser–Ney backoff |
| a **label** | the fold read as a scored candidate set | as above |
| a **molecule** (or any sample) | a generative instrument | name one, or say the question is open |

Write the question *and* the shape into the arm's declaration, before any code:

```
question:    which other reagents do organoid protocols report?
shape:       a ranking among candidate reagents
instrument:  the fold (Gram + ridge)          <- follows from the shape
```

## 2. The labels you score against are the source's labels

Before scoring, ask: **what does the source say this pair is?** If the source only knows
"present" where your task needs "absent", or "extracted" where your task needs "not extracted",
then your score is against a **conflation** and the number measures the conflation, not the
world. Say so in the same sentence as the number. Where a neighbouring standard already defines
the label vocabulary (the four-state extractor in `medical::report`), use it, and count how many
of your pairs land in the ambiguous state.

## 3. The two controls

- **The floor** — the cheapest thing in your own family. Ridge → random features + ridge. Meet →
  the unconstrained meet. Count → the marginal count. If your tool cannot beat the floor, it is
  drag.
- **The shuffled control** — the same pipeline with the correspondence destroyed (labels
  permuted, quotes shuffled, pairs crossed). A tool that beats the floor but not the shuffle
  carries **no signal**. In this workspace that control caught a real result being wrong.

## 4. Licence your aggregation

If you aggregate over many records, cite the law that licenses it, or declare the aggregation
unlicensed. "The average of the intervals" is not a range; "the meet of the cells" is, and
`meet_ofBounds_iff` is why. An unlicensed aggregation presented as exact is the most expensive
kind of wrong.

## 5. When the tool does not fit

You will hit a question the table does not cover. That is the interesting case. What is not fine
is answering a *different* question with the tool you have and reporting it as the answer. The
two honest moves:

- **Scope it as a baseline.** "This is what the tool can do; the question needs something else."
  A baseline is a contribution. A substitution is a lie.
- **Say the question is open.** "No closed form we hold samples this; the instrument for it does
  not exist on this platform." That is a finding, and it ends the loop.

## 6. What "throw Apeiron at it" actually means

Apeiron is **not** the tool. Apeiron is the *substrate*: exact sufficient statistics, certified
tables, an exact spectrum, one SPD solve, and a proof corpus with an interval cell whose meet is
a theorem. "Throw Apeiron at it" means: **find the algebra the question's answer lives in, and
use the substrate's closed forms there.** If the algebra is the interval cell, throw Apeiron's
cell at it. If it is a count, throw the count language model at it. If it is a ranking, throw the
fold at it. If it is a molecule and none of those is the answer, do not throw anything — say so.

## Evidence: the model against the incumbent

`scripts/replay_operating_model.py docs/arms.replay.json` replays the six arms that ran in this
workspace: the flags are **computed** from each arm's declaration, the outcomes **recorded** from
the arms' own claims tables. Six arms, two of which shipped a claim that later died — a case
study, not a trial. This model caught **2 of 2** defective arms and blocked **0 of 4** sound
ones; the incumbent procedure caught **0 of 2** and would have blocked **4 of 4** — it fails every
arm that did the right thing (a port, an audit, a cell, a store) and passes both that shipped
claims it could not support.

*Companion: `ml-architecture-standard.md` (normative).*
