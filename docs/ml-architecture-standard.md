---
title: "ML Architecture Decision Standard"
status: review
owner: "@webfold-ai/maintainers"
created: 2026-08-08
updated: 2026-08-08
tags: [ml, standard, architecture, deployment, fold, countlm, modelfold]
phase: brownfield
spec_model: pimp
mode: source
references:
  spec: "./rust-implementation-spec.md"
---

# ML Architecture Decision Standard

**Edition:** 1.0
**Date of issue:** 2026-08-08
**Classification:** descriptive
**Conformance basis:** clause 5

This standard specifies the architecture decisions for machine learning work
in the fold workspace, the song metal rung, and the Sanguine corpus. It is a
normative standard in the style of IEC and ISO documents. Every architecture
decision derives from a machine-checked theorem in the Sanguine corpus, from
a measured result in the benchmark record, or from a published authority
cited in clause 3.

The classical ML stack (the Transformer, the CNN, the SGD optimizer, the
backprop chain, the model zoo) operates in a quadratic cost frame. Every
attention head is O(N squared). Every training epoch is a full re-scan.
Every optimizer is a search through a landscape the model does not own.
This standard describes the framework alternative: the fold. The fold is
O(1) at the cell. Training is one pass over the data. Inference is the fold
over input through the seed. There is no second pass, no epoch, and no
search. The cost is structurally lower, and the measurement proves it.

The prose follows ASD-STE100 Issue 9. The requirement statements use the
RFC 2119 keywords, which are legal terms of art. The keywords are
uppercase. A lowercase modal in a requirement statement is a defect.

## 1. Scope

This standard applies to all machine learning work in scope:

- all training, fine-tuning, and inference in the fold workspace
- all GPU kernel generation in song and modelfold
- all model serving, quantization, and tokenization
- all time-series, tabular, audio, image, and market model work

It does not apply to non-ML Rust code, which the Rust Implementation
Standard governs. The two standards share the fold substrate, the
hashtrinity Table, and the four-rung pipeline.

## 2. The paradigm split

Two paradigms exist. The classical paradigm is the incumbent. The framework
paradigm is the alternative this standard mandates. A practitioner who
does not name the paradigm has not made a decision.

| Property | Classical (quadratic) | Framework (the fold) |
|---|---|---|
| Training | epochs of gradient descent | one pass, the count merge or the ridge solve |
| Cost per training step | O(N times d squared) for the forward and backward pass | O(N times d) for the accumulate, O(d cubed) for the one solve |
| Attention | O(N squared) per layer | the Gram matrix X-squared-transpose-X, computed once in the fold |
| Optimizer | SGD, Adam, Muon (a search) | the closed-form ridge solve (the unique minimizer) |
| Inference | dense matmul (GEMV) per token | the fold over input through the seed |
| Architecture | a zoo (Transformer, CNN, RNN, diffusion, GAN, VAE, ...) | three faces: lift, mix, read |
| Tuning | learning rate, batch size, warmup, scheduler | the three faces: B solve, NB select, B/U couple |
| State | a trained weight matrix, opaque | a seed: a Table, a codebook, and a ridge head |
| Unlearning | retrain from scratch | exact unfold (remove a batch, bit-for-bit) |
| Sharding | parameter server, all-reduce, gradient sync | monoid merge (add two fold states, order-free) |
| Re-scan | the full dataset each epoch | forbidden by the streaming law |

The fold is not a faster optimizer. It is a different operation. Training
is a solve, not a search. The solve has one answer, reached in one pass,
and the answer is exact. The search has a landscape, a learning rate, and
a convergence curve. The fold collapses the curve to a point.

## 2.1 The question precedes the instrument

The framework is a decision about *how to compute*, not a decision about
*what to compute*. Before an instrument is chosen, the workload's question
and the shape of its answer are written down, and the instrument is
justified against that shape.

The house pattern -- fold the statistic, measure the cone, solve the ridge
-- is **one** instrument. It answers the question whose answer is "which of
these candidates is most consistent with the folded statistic". It is the
right instrument for that question and the wrong instrument for every
other one, and applying it to another question is a substitution, not a
translation.

| the question's answer is | the instrument that answers it |
|---|---|
| a bound or an interval | the interval cell (`Apeiron.Trichotomy.Cell`, sigma = 1) with its `upper`, `lower`, `conj`, `normForm` and `meet`; the aggregation over records is licensed by `meet_ofBounds_iff` |
| a count over a corpus | the count language model (Family COUNT) |
| a ranking among candidates | the fold: the Gram, the cone, the ridge solve |
| a label | the fold, read as a scored candidate set |
| a sample from a distribution | the fold's read over a folded statistic; a generative claim needs a generative instrument, and saying so is part of the answer |

Three consequences follow, and they are normative:

1. **The question may not be replaced.** If the instrument answers a
   different question than the one asked, the result is a statement about
   the instrument, not about the workload, and MUST be reported as such.
2. **The diagnostic must be of the object the question is about.** A
   capacity diagnostic run on a design matrix says nothing about whether a
   coupling carries signal, and MUST NOT be presented as if it did.
3. **The aggregation must be licensed.** An aggregation over many records
   MUST cite the law that licenses it -- from the algebra the question's
   answer lives in -- or declare itself unlicensed.

`VERF-9` and `VERF-10` carry these as controls.

## 3. Normative references

| Reference | Title | Role |
|---|---|---|
| RFC 2119 | Key words for use in RFCs | requirement keywords |
| ASD-STE100 Issue 9 | Simplified Technical English | prose rule |
| HashTrinityCore.lean | `proof/Substrate/Algebra/Security/` | the one store |
| TrainingCollapse.lean | `proof/Substrate/Algebra/` | training as solve |
| MLPrimitivesBridge.lean | `proof/Substrate/Algebra/` | softmax, contraction, log-space merge |
| AffineLoopCollapse.lean | `proof/Substrate/StationaryPhase/` | the loop as closed form |
| Collapse.lean | `proof/Substrate/` | the streaming law |
| SpectralWorld.lean | `proof/Substrate/Algebra/` | the spectral collapse |
| SpinorLoop.lean | `proof/` | the inference loop |
| Runtime/Model.lean | `proof/Runtime/` | the byte-LM as BU structure |
| Runtime/SeedForward.lean | `proof/Runtime/` | the seed forward pass |
| Runtime/SpectralFold.lean | `proof/Runtime/` | the cone fraction diagnostic |
| Runtime/TrainCycle.lean | `proof/Runtime/` | the training cycle |
| Runtime/SangAdapt.lean | `proof/Runtime/` | the universal lift |
| Runtime/SangSeed.lean | `proof/Runtime/` | the seed format |
| proof/INDEX.md | `sanguine-refound-s/proof/` | the corpus map |
| hashtrinity/proof/THEOREMS.md | `fold/hashtrinity/proof/` | the theorem to API map |
| Song/Count.lean | `song/Song/` | the count LM on metal |
| Song/Fold.lean | `song/Song/` | the fold on metal |
| Song/Boost.lean | `song/Song/` | the boost kernel |
| Song/Cell.lean | `song/Song/` | the cell dot |
| Song/Eval.lean | `song/Song/` | the evaluator |
| Song/Emit.lean | `song/Song/` | the native emit |
| Song/Float3.lean | `song/Song/` | the Float3 chart |
| Song/Gemv.lean | `song/Song/` | the GPU gemv |
| Song/GGUF.lean | `song/Song/` | the GGUF seal |
| Song/Loop.lean | `song/Song/` | the spinor loop |
| MODEL_MEASUREMENTS.md | `sanguine-refound-s/theory/` | the measured results |
| THE_HASHMAP_PATH.md | `sanguine-refound-s/theory/` | the model trinity |
| THE_EPISTEMIC_LADDER.md | `sanguine-refound-s/theory/` | the epistemic discipline |
| SEED_SPEC.md | `sanguine-refound-s/theory/` | the seed format spec |
| BENCHMARKS.md | `ptyktos/` | the 24-architecture sweep |
| fold/AGENTS.md | agent rules | the fold check, the pipeline |
| song/AGENTS.md | agent rules | the metal rung, the GPU |
| sanguine-refound-s/AGENTS.md | agent rules | the axioms, the pre-task loop |
| stas00/ml-engineering | ML Engineering Open Book | the classical reference |
| Google Rules of ML | Rules of Machine Learning | the classical process |

## 4. Terms and definitions

For the purpose of this standard, the following terms apply.

- **Fold:** the monoid accumulate over the data. The fold builds the Gram
  matrix and the cross term. The fold is order-free, shard-mergeable, and
  exactly unfoldable. Training is the fold.
- **Solve:** the closed-form ridge inversion `W = (X-squared-transpose-X +
  lambda I) inverse X-transpose-Y`. The solve returns the unique minimizer.
  The solve is one SPD inversion, not a search.
- **Seed:** the model artifact. A seed is a Table (the counts or the Gram),
  a codebook (the NB select face), and a ridge head (the B solve face). One
  artifact, one operation.
- **Face:** one of the three faces of the one cell. B is the throne solve.
  NB is the cone select. B/U is the rotor couple.
- **Carrier:** the weight representation. The Float3 chart: integer codes,
  a scale, and one float-op for the final round.
- **Lift:** the encoding of input as a Term. The lift is the type choice
  (the applicative alpha), not a trained layer.
- **Contact:** an inference request. A token, a frame, a row. The contact
  is the unit of the fold over input.
- **Cold re-scan:** the forbidden operation. A full pass over stored state
  or the training data at inference time. The streaming law forbids it.
- **Architecture zoo:** the classical practice of selecting from many model
  families. The framework replaces the zoo with the three faces.
- **Tuning knob:** the classical practice of adjusting hyperparameters. The
  framework replaces the knobs with the three faces of one cell.

## 5. Conformance

### 5.1 Conformance basis

An ML project conforms to this standard when every applicable architecture
control passes its verification. A conditional control applies when its
trigger workload holds. One failing control is a non-conformance. Fix the
architecture, not the measurement.

### 5.2 Conformance profiles

A profile is a named set of applicable controls. The floor is stated per
control, not per family, because four families are not profile-homogeneous:
SEED spans M1 and M2, TRAIN and COUNT span M2 and M3, and REG spans M2 and
M3. A family-granular floor makes an inference-only project owe SEED-3
(exact unfolding) and SEED-4 (shard mergeability), which are training-time
properties an inference-only project cannot exercise.

| Profile | Applies to | Floor: the controls added at this profile |
|---|---|---|
| M1 inference | serving, quantization, tokenization | SEED-1, SEED-5, CARRY-1 to CARRY-3, SERVE-1 to SERVE-4 |
| M2 training | countlm, foldtrain, foldnet, nullseed | M1 plus SEED-2 to SEED-4, TRAIN-1, TRAIN-2, TRAIN-4, COUNT-1, COUNT-2, COUNT-4, REG-2 |
| M3 research | all new ML work | M2 plus FACE-1 to FACE-4, TRAIN-3, COUNT-3, ACCEL-1 to ACCEL-4, DOMAIN-1 to DOMAIN-4, REG-1, REG-3, REG-4, VERF-1 to VERF-10 |

The three floors partition the standard. Every one of the 46 controls
appears in exactly one row (M1 nine, M2 ten, M3 twenty-seven), and each
control's `**Profile:**` line MUST agree with this table. A control that
appears in no row is not enforceable against any project. A control that
appears in two rows is ambiguous. Family VERF is enforced at M3 because
every VERF control declares M3; whether the claim form (VERF-2), the
failure report (VERF-6), and run-before-enshrining (VERF-7) belong at M1 is
an open question for the next edition, and moving them is a change to the
controls, not to this table.

### 5.3 The honest boundary

The framework paradigm wins on training speed (one pass versus epochs),
serving speed (the fold versus dense GEMV), small-data accuracy (the
closed-form solve versus the SGD search), and architecture simplicity (one
fold versus a zoo). The classical paradigm remains the incumbent for
frontier-scale pretraining at the time of this edition. The standard
mandates the framework paradigm for all work in scope, names the boundary
honestly, and treats a crossing of the boundary as a milestone, not a
given.

## 6. The architecture

Every model is three faces read at one cell. The cell is the one operation
(the spinor, the dispersion merge, the affine compose). The three faces
are lift, mix, and read.

```mermaid
---
title: The three faces of one cell
spec_source: "ml-architecture-standard.md clause 6"
generated: "2026-08-08"
---
flowchart LR
    L[lift: the type choice] --> M[mix: the fold]
    M --> R[read: the solve]
    R --> O[output]
    L -->|B face| S[solve: closed-form ridge]
    L -->|NB face| C[select: codebook]
    L -->|B/U face| SP[couple: spinor]
```

### 6.1 The B face: the throne solve

The B face is the closed-form ridge. It solves `W = (G + lambda I) inverse
C`, where `G = X-squared-transpose-X` (the drag) and `C = X-transpose-Y`
(the cross). The solve is one SPD inversion. It returns the unique
minimizer of the ridge objective. The B face is the read. It has no
learning rate, no epochs, and no convergence curve. The answer is exact.

### 6.2 The NB face: the cone select

The NB face is the codebook. A learned vector Lloyd codebook collapses
near-duplicate raw patterns onto shared discrete symbols. The resolution
dial K controls the codebook size. A larger K is a finer cone. The NB face
is the lift for inputs that do not repeat at the raw level (audio samples,
image patches). The codebook is built in one pass, closed-form, no
gradient.

### 6.3 The B/U face: the rotor couple

The B/U face is the spinor. It is the one operator (the dispersion merge
or the affine compose) at three matrix tiers: 1 by 1, 2 by 2, and 4 by 4.
At K = 1 the orbit is the value. At K = 2 the orbit is the gradient. At K
= 4 the orbit is the Laplacian. The B/U face is the depth and the coupling.
Boost and data-coupled depth are the same face. There is one operator, not
a zoo of architectures.

### 6.4 The fold

The fold is the operation that binds the three faces. Training is the fold
over the dataset (the count merge or the Gram accumulate). Inference is the
fold over input through the seed. The fold is order-free, shard-mergeable,
and exactly unfoldable. There is no second mechanism for training and no
second mechanism for inference. One artifact (the seed), one operation
(the fold).

## 7. Family SEED: the model is a seed plus a fold

A model IS a `.seed`. Training is the fold over a dataset that builds the
seed. Inference is the fold over input through the seed. There is no
separate "train a model" mechanism. This is the central thesis of the
framework ML paradigm, and the first family of this standard.

### SEED-1: One artifact, one operation

**Class:** mandatory. **Profile:** M1. **Engine:** review.

**Statement:** A model MUST ship as one seed artifact. Training MUST be the
fold over the dataset. Inference MUST be the fold over input through the
seed. A project MUST NOT build a separate training mechanism and a separate
inference mechanism.

**Discussion:** The seed is the Table (the counts or the Gram), the
codebook, and the ridge head. The fold is the count merge or the Gram
accumulate for training. The fold is the sparse gather or the streaming
pread for inference. One artifact, one operation. The classical stack has
two mechanisms: a trainer (the backward pass) and a server (the forward
pass). The framework has one.

**Verification:** PASS: the project has one seed artifact and one fold
operation for both training and inference. FAIL: a second mechanism exists
for either.

### SEED-2: No backprop

**Class:** mandatory. **Profile:** M2. **Engine:** review.

**Statement:** A project MUST NOT use backpropagation, autodiff, or VJP and
adjoint chains to train a model. Training MUST be the fold (the count
merge or the ridge solve).

**Discussion:** Backpropagation is the search. The fold is the solve. The
search has a learning rate, a convergence curve, and a risk of local
minima. The solve has one answer, reached in one pass, and the answer is
exact. The `foldtrain` module is the model: accumulate the Gram and the
cross, solve the ridge, done. No gradient, no epoch, no learning rate.

**Example (FAIL):**

```python
optimizer = torch.optim.AdamW(model.parameters(), lr=1e-4)
for epoch in range(1000):
    loss = model(batch).backward()
    optimizer.step()
```

**Example (PASS):**

```rust
let trainer = FoldTrainer::new(dim, out_dim);
trainer.fold(&batch);                 // the accumulate
let head = trainer.solve(lambda);     // the one solve
```

**Verification:** PASS: the training path has no gradient, no epoch loop,
and no optimizer. FAIL: a backward pass or an autodiff graph exists.

### SEED-3: Exact unfolding

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** A trained seed MUST support exact unfolding. Removing a
batch from the training data MUST produce the same seed as never folding
that batch. The unfold MUST be bit-for-bit.

**Discussion:** The fold is a commutative-group accumulate. Removal is the
group inverse. This is exact unlearning: remove a data shard and the seed
is as if it was never folded. The classical stack retraines from scratch
to unlearn. The fold unfolds in O(delta), no snapshot. This is the
streaming law at the training layer.

**Verification:** PASS: a test folds a batch, unfolds it, and compares to
the seed without the batch. The two are bit-for-bit equal. FAIL: no unfold
test, or the unfold is approximate.

### SEED-4: Shard mergeability

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** A fold over shard A plus a fold over shard B MUST equal the
fold over A and B combined. The merge MUST be order-free. The merge MUST
be bit-exact.

**Discussion:** The Gram accumulate is a monoid morphism. The merge of two
fold states is a monoid addition. This makes sharding trivial: fold each
shard on its own thread or machine, then merge. No gradient sync, no
parameter server, no all-reduce. The classical stack pays the distributed
synchronization cost at every step. The fold pays it once, at the merge.

**Verification:** PASS: a test folds two shards separately, merges, and
compares to the fold over the combined data. The two are bit-exact. FAIL:
no merge test, or the merge is order-dependent.

### SEED-5: The streaming law

**Class:** mandatory. **Profile:** M1. **Engine:** review.

**Statement:** A project MUST NOT re-scan the training data or the stored
state at inference time. The seed MUST be certified once. Each inference
contact MUST read the flaw at its own coordinate.

**Discussion:** The streaming law is the rule that makes the fold O(1) at
the cell. The classical stack re-scans the dataset each epoch and the
context each token. The fold certifies the seed once (the training pass),
then reads each inference contact at its own coordinate (the sparse
gather). A cold full re-scan is the loop-over-candidates in a lab coat. It
is forbidden.

**Verification:** PASS: the inference path touches the seed at the contact
coordinate, not the full store. FAIL: the inference path iterates the seed
or scans a range.

## 8. Family FACE: the three faces

There is no architecture zoo. Every model is lift, mix, and read at the
three faces of one cell. A new architecture is a new face choice, not a
new mechanism.

### FACE-1: No architecture zoo

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A project MUST NOT select from an architecture zoo
(Transformer, CNN, RNN, diffusion, GAN, VAE, KAN, SNN, Liquid, and the
rest). A project MUST state its model as the three faces: the lift, the
mix, and the read.

**Discussion:** The 24-architecture sweep is the evidence. Every
architecture was folded (the fold applied to each), and the simplest
(reservoir computing, which is random Fourier features plus ridge) won at
1.44 bits/byte. The fold removed the architecture. Complexity added
compute time, not accuracy. The zoo is the Being-bias. The three faces are
the subtraction.

**Verification:** PASS: the model document names the three faces and no
zoo member. FAIL: the model document names a zoo architecture as the
primary design.

### FACE-2: The lift is a type choice

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** The lift MUST be a fixed type choice (the applicative
alpha), not a trained layer. The lift encodes the input as a Term. A
trained lift (a learned embedding, a trained encoder) MUST be justified as
a named second lift (the boost face), not as the primary. The lift MUST be
adequate for the question it serves, and the argument for its adequacy MUST
be written down: what the question needs of the representation, and why this
representation carries it. A lift that cannot carry the question's answer
is not a fixed type choice, it is a fixed way of asking a different
question.

**Discussion:** The path says the lift is alpha, a type choice. The
random-feature map (the boost) is the one sanctioned second lift. Its
inner product is the RBF kernel. The read over the boost-lifted design is
the same closed-form ridge. An MLP is a lift and a lift and a read. The
framework makes the lifts fixed (random, seed-regenerable) and the read
the solve. This is why the depth-2 boost ridge beats the SGD MLP at zero
epochs.

**Verification:** PASS: the lift is a fixed type choice or a named boost,
and the adequacy argument is written down.
FAIL: the primary lift is a trained layer with a gradient, or no adequacy
argument is given.

### FACE-3: The read answers the question

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** The read MUST be a closed form that answers the question
the workload asked, in the algebra that question's answer lives in. The
read MUST NOT be a trained classifier, a softmax head, or a
gradient-trained readout. Where the question is a ranking among candidates,
the read is the closed-form ridge solve over the lifted design; where the
question's answer is a bound, the read is the closed form of the algebra
of bounds (the interval cell's `upper`, `lower`, `conj`, `normForm` and
`meet`); where it is a count, the read is the count. The instrument
follows the question, and a read that does not answer the question is not
a read.

**Discussion:** The solve is the B face. It returns the unique minimizer.
A trained readout is a search for what the solve gives directly. The
ridge head over the lifted design is the model. The classical stack trains
the readout by SGD. The framework solves it by inversion. Same answer,
one pass, no epochs. What the framework does not do is answer a question
nobody asked: a workload whose answer is an interval does not become a
regression because the ridge is the instrument this standard is best at
describing.

**Verification:** PASS: the read is a closed form that answers the stated
question (a ridge solve or a KN blend where the question is a ranking).
FAIL: the read is a gradient-trained head, or the read answers a question
other than the one the workload stated.

### FACE-4: The three faces compose

**Class:** mandatory. **Profile:** M3. **Engine:** test.

**Statement:** A model that needs more than one face MUST compose the faces
by the fold, not by stacking trained layers. The codebook lift plus the
spinor coupling MUST compose into one seed.

**Discussion:** The three faces compose. The `--tri` mode is the model:
codebook lift plus spinor coupling beats either alone. The composition is
a fold merge, not a backprop chain. The depth is the coupling (the B/U
face), not a stack of trained layers.

**Verification:** PASS: the composed model merges the faces by the fold,
and the composed model beats either face alone. FAIL: the composition is a
trained stack, or the faces do not compose.

## 9. Family TRAIN: closed-form training

Training is a solve, not a search. The fold accumulates the Gram and the
cross. The solve returns the unique ridge minimizer. One pass, no epochs,
no learning rate.

### TRAIN-1: The fold accumulates the Gram

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** Training MUST accumulate the drag `G = X-squared-transpose-X`
and the cross `C = X-transpose-Y` as a monoid merge over rows. Each row is
a `Table::add` or `accumulate` call. The accumulate MUST be order-free.

**Discussion:** The Gram accumulate is the training. Each row contributes
its outer product. The accumulate is a monoid: the merge of two Gram
states is their sum. This is the `foldtrain::FoldTrainer::fold` call. The
classical stack computes the same matrix in the forward pass and then
discards it for the backward pass. The fold keeps it.

**Verification:** PASS: the training path accumulates G and C, and the
accumulate is a monoid. FAIL: the training path does not build the Gram,
or the accumulate is order-dependent.

### TRAIN-2: The solve is one SPD inversion

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** The trained head MUST be the unique minimizer `W = (G +
lambda I) inverse C`, computed by one SPD Cholesky solve. The solve MUST
NOT iterate.

**Discussion:** The Gram plus lambda I is positive-definite, so the Cholesky
solve never fails. The solve returns the unique minimizer of the ridge
objective. One inversion, one answer. The classical optimizer iterates
toward the same answer over thousands of steps. The fold solves it in one
step. The FoldOptimizer is the model: it starts fastest (epoch 0 to 1
convergence is best), and the Newton step IS the attention mechanism (G is
the attention matrix).

**Verification:** PASS: the head is one Cholesky solve of the Gram. FAIL:
the head is an iterative optimizer, or the Gram is not built.

### TRAIN-3: The fold optimizer subsumes AdamW and Muon

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A project that needs an optimizer MUST use the fold
optimizer (the Gram-preconditioned Newton step). A project MUST NOT use
AdamW, Muon, SGD, or any diagonal or orthogonal preconditioner.

**Discussion:** The FoldOptimizer uses the activation Gram G (the layer
empirical Fisher) to precondition the gradient update. The step is the
Newton step. AdamW uses a diagonal preconditioner. Muon uses a polar
orthogonalization. Both are approximations of the Newton step the fold
gives directly. The fold starts fastest (best epoch 0 to 1 convergence)
and the gap closes with more data. The fold IS the attention mechanism:
QK-transpose = X-transpose-W-q-transpose-W-k-X, and the Gram G = X-transpose-X
is the attention matrix.

**Verification:** PASS: the optimizer is the fold (the Gram-preconditioned
step). FAIL: a diagonal or iterative optimizer is used.

### TRAIN-4: The affine recurrence collapse

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** A loop in the training or inference path MUST be written as
a closed-form affine recurrence, not as an iterative Y-combinator loop.
The closed form MUST be `B over (1 minus A)`, the spinor fixed point.

**Discussion:** A loop is a spinor. The closed-form fixed point of an
affine recurrence `x = A times x + B` is `x = B over (1 minus A)`. This is
O(log N) by matrix exponentiation, or O(1) if the inverse is cached. The
classical stack runs the loop. The fold collapses it. The `affine` module
is the model. The loop never runs.

**Verification:** PASS: the loop is a closed form. FAIL: the loop is a
Y-combinator or an iterative recursion.

## 10. Family COUNT: the count language model

The hashmap is a learner. The count language model is the byte-level or
token-level suffix counter, trained by the count merge, read by
Kneser-Ney. It beats a torch Transformer on every metric at matched data.

### COUNT-1: The hashmap as learner

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** A byte or token language model MUST be the count merge over
the suffix filtration, stored in a `hashtrinity::Table`. The Table MUST be
the only learner. A project MUST NOT use a trained embedding matrix for
the language model.

**Discussion:** The count LM is the B/U accumulator on the proven suffix
filtration. Fold is counting (one forward pass, the plus merge). Read is
the Witten-Bell or Kneser-Ney blend (weights derived from the table own
distinct-continuation counts, zero free parameters). Generate is the
spinor loop (argmax at T toward 0, O(k) per token, no Y, no KV cache). The
hashmap is the learner. No SGD, no backprop, no trained weights.

**Verification:** PASS: the language model is a count Table with a KN or WB
read. FAIL: the language model is a trained embedding or a Transformer.

### COUNT-2: Kneser-Ney backoff

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** The count LM read MUST use Kneser-Ney backoff. The lower
orders MUST be by continuation count (the Set and NB face). The discount
MUST be the modified Kneser-Ney discount.

**Discussion:** The full Kneser-Ney read (KNx) is the best reader. It beats
Witten-Bell and absolute discounting at every scale. The continuation count
is the NB face (the set of distinct contexts a word appeared in). The
modified discounts are the one `kn::kn_discounts` function. The read is
data-derived, not trained.

**Verification:** PASS: the read is KNx with modified discounts. FAIL: the
read is a trained head or a naive maximum likelihood.

### COUNT-3: Measured beats torch

**Class:** mandatory. **Profile:** M3. **Engine:** sang-codspeed.

**Statement:** A count LM claim MUST be measured against a torch baseline
on the same held-out data. The claim MUST report bits per byte, top-1
accuracy, and training wall-clock.

**Discussion:** The count LM at full-KN beats a 1.71M-param torch GPT on
every metric at every matched-data scale. At 500k: bits per byte 2.204
versus 2.469. Top-1 54 percent versus 48.5 percent. Train 3.4 seconds
versus 22 seconds. At 8M: 1.890 versus 2.034, 60.5 percent versus 56.4
percent, 65 seconds versus 1704 seconds. The claim is not a belief. It is
a measured boundary, reproduced live.

**Verification:** PASS: the claim cites a sang-codspeed run with the three
columns. FAIL: the claim reports speed without quality, or quality without
the baseline.

### COUNT-4: The token extension

**Class:** conditional, when the model works at the word level. **Profile:**
M2. **Engine:** test.

**Statement:** A token-level language model MUST be the same suffix counter
folded over a BPE token stream. The token is the unit of generalization.
The vocabulary MUST be the BPE merges.

**Discussion:** The TokenLM is the same (B,U) ledger as the count LM, but
folded over BPE or GPT-2 tokens. Order-N is N words, not N bytes. The
sparse KNx read and the session two-table generation are the same. The
tokenizer is the BPE module, lifted from the HuggingFace tokenizer JSON
through the hashtrinity codec. The model does not change. The alpha
changes.

**Verification:** PASS: the token LM is the count LM over BPE tokens. FAIL:
the token LM is a trained Transformer.

## 11. Family CARRY: quantization and the carrier

Weights are the Float3 chart: integer codes, a scale, and one float-op for
the final round. The carrier is the weight representation that the GPU
gemv and the DP4A consume.

### CARRY-1: The Float3 chart

**Class:** mandatory. **Profile:** M1. **Engine:** test.

**Statement:** A model weight MUST be stored as the Float3 chart: integer
codes (the trinity negative-1, 0, plus-1 times scale), a scale, and one
float-op for the final round. A weight MUST NOT be stored as a dense
float matrix.

**Discussion:** The Float3 chart is the NB face of the weight. The integer
codes are the cone. The scale is the one float the final round reads. The
chart minimizes the true forward distortion (the proven square-root-tau
chart). The GPU gemv consumes the chart. The DP4A kernel computes the
integer dot product and dequantizes once. The classical stack stores the
weight as a dense float and pays the bandwidth cost. The carrier pays the
integer cost.

**Verification:** PASS: the weight is a Float3 chart with integer codes and
a scale. FAIL: the weight is a dense float matrix.

### CARRY-2: The seal

**Class:** mandatory. **Profile:** M1. **Engine:** test.

**Statement:** A pretrained model MUST be sealed to a seed before serving.
The seal MUST convert the dense weights to the Float3 chart. The seal
MUST minimize the forward distortion.

**Discussion:** `sang model seal` converts weights to a seed. The seal is
the `Seal` module, the proven square-root-tau chart. A Qwen 8B or 0.5B is
the same shape: seal the weights, serve the seed. The seal is one pass
over the weights, closed-form. No gradient, no calibration set, no
backprop through the quantization. The chart is optimal by construction.

**Verification:** PASS: the seal produces a seed from a pretrained model,
and the seed serves with measured coherence. FAIL: the model is served from
dense weights, or the seal is a trained quantization.

### CARRY-3: GPTQ-ternary

**Class:** conditional, when the model is quantized to balanced trits.
**Profile:** M1. **Engine:** test.

**Statement:** A post-hoc quantization of an existing model to balanced
trits MUST use the GPTQ-ternary path (error-feedback quantization). The
result MUST be within 1 percent of fp16 on the measured task.

**Discussion:** GPTQ-ternary is the error-feedback quantization to the
trinity codes. It reuses `foldtrain::solve_spd` for the H-inverse. The
4-bit to 3-trit path is within 1 percent of fp16. The ternary codes are
the carriers the DP4A kernel consumes. The classical GPTQ is the reference
the framework subsumes.

**Verification:** PASS: the ternary model is within 1 percent of fp16 on
the measured task. FAIL: the ternary model loses more than 1 percent, or
the quantization is not error-feedback.

## 12. Family SERVE: inference and serving

Inference is the fold over input through the seed. Serving is the binary
that holds the seed and folds each contact. No Python server, no dense
GEMV loop, no KV cache.

### SERVE-1: The fold over input

**Class:** mandatory. **Profile:** M1. **Engine:** review.

**Statement:** Inference MUST be the fold over input through the seed. The
forward pass MUST NOT be a dense matmul. The forward pass MUST be the
sparse gather, the streaming pread, or the affine collapse.

**Discussion:** The classical server runs a dense GEMV per token. The
framework server runs the fold: a sparse gather over the seed Table, or a
streaming pread that reads each weight at its coordinate (strided-sample a
60 GB model, never load whole shards). The affine collapse retargets any
loop to O(log N). The fold over input is O(1) per contact at the cell.
The dense GEMV is O(d) per contact. The fold wins by the streaming law.

**Verification:** PASS: the inference path is a sparse gather or a
streaming pread, not a dense matmul. FAIL: the inference path runs a dense
GEMV or a full forward matmul.

### SERVE-2: No Python server

**Class:** mandatory. **Profile:** M1. **Engine:** review.

**Statement:** A model server MUST be a Rust binary on modelfold. A project
MUST NOT write a Python inference server. Python is for glue only.

**Discussion:** The fold check is the rule. The Python server detour cost
thousands of dollars in time and API credits because it was skipped. The
fold Rust crate is for inference. modelfold is the substrate. A Python
file that imports torch and runs model forward is the canonical failure.
Check fold first.

**Verification:** PASS: the server is a Rust binary on modelfold. FAIL: a
Python inference file exists.

### SERVE-3: The seed serves from disk

**Class:** mandatory. **Profile:** M1. **Engine:** test.

**Statement:** A seed MUST be loaded from disk as data. The server MUST
hold the seed in the hashtrinity Table or stream it by pread. The server
MUST NOT hold the full dense weight matrix in memory.

**Discussion:** The seed is a `.seed` file on disk. The server loads it
into the Table or streams it by pread at the contact coordinate. A 60 GB
model is strided-sampled, never loaded whole. This is the streaming law at
the serving layer. The classical server loads the full model into GPU
memory. The framework server reads each weight at its coordinate.

**Verification:** PASS: the server loads the seed from disk and reads at
the contact coordinate. FAIL: the server loads the full dense model.

### SERVE-4: Generation is the spinor loop

**Class:** mandatory. **Profile:** M1. **Engine:** review.

**Statement:** Token generation MUST be the spinor loop (argmax at T toward
0 or seeded categorical), O(k) per token. The generation MUST NOT use a
KV cache, a beam search, or a Y-combinator loop.

**Discussion:** The spinor loop is the closed-form fixed point of the
generation recurrence. Each token is one read of the seed Table and one
argmax. No KV cache (the Table IS the cache). No beam search (the fold is
greedy by construction). No Y-combinator (the loop is a spinor, not a
recursion). The classical stack builds and maintains a KV cache per
sequence. The framework reads the seed.

**Verification:** PASS: generation is one Table read and one argmax per
token, with no KV cache. FAIL: a KV cache exists, or the generation is a
Y-combinator.

## 13. Family ACCEL: the GPU path

The GPU is not a bandwidth-bound device for this workload. It is a latency
and barrier-bound device. The GPU kernel is a fold made parallel. The
device is the Table device-side parallel.

### ACCEL-1: The GPU kernel is a fold

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A GPU kernel MUST be the fold made parallel. The kernel
MUST NOT be a hand-ported dense matmul. The kernel MUST be generated by
the emit path (the twelve ops, the SIMT target).

**Discussion:** The GPU kernel is a fold. The SIMT module is the code
generator. The device is the Table device-side parallel. The kernel is
retargeted by the scheduler law: CPU one core, all cores via the web
partition, or GPU via SPIR-V. The emit path is automatic. The classical
stack hand-writes CUDA kernels for each architecture. The framework emits
them from the one Term.

**Verification:** PASS: the kernel is generated by the SIMT or emit path.
FAIL: the kernel is a hand-written dense matmul.

### ACCEL-2: The barrier analysis

**Class:** mandatory. **Profile:** M3. **Engine:** sang-codspeed.

**Statement:** A GPU speed claim MUST cite the barrier analysis. The claim
MUST name the compute floor (the NOBAR time) and the barrier drain (the
gap between NOBAR and the measured time). The path to the floor MUST be
the layer-megakernel, not more bandwidth.

**Discussion:** The GPU is latency and barrier-bound, not bandwidth-bound.
The NOBAR floor (all pipeline barriers dropped) is 0.72 ms compute, which
is 1389 tokens per second. The measured time with barriers is 1.7 ms,
which is 560 tokens per second. The gap is the per-layer critical-path
barrier drain (about 390 sequential dispatches per token). The path to
the floor is the layer-megakernel (fuse a whole layer into one or two
dispatches with internal workgroup barriers). More bandwidth does not
help. The classical stack tunes for bandwidth. The framework tunes for
barriers.

**Verification:** PASS: the claim cites the NOBAR floor, the barrier drain,
and the layer-megakernel path. FAIL: the claim cites bandwidth, or no
barrier analysis.

### ACCEL-3: DP4A and the carrier

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A GPU quantized kernel MUST use DP4A (the integer dot product
of four 8-bit lanes) or the ternary carrier. The kernel MUST dequantize
once at the end, not per element.

**Discussion:** DP4A is the integer dot product instruction. The ternary
carrier (codes in negative-1, 0, plus-1) uses the integer path with no
float until the final round. The dequantization is one scale multiply at
the end of the row dot, not per element. The classical stack dequantizes
per element before the matmul. The framework dequantizes once after. The
instruction density is the measurement: 0.75 instructions per MAC versus
0.16 for the reference.

**Verification:** PASS: the kernel uses DP4A or ternary, and dequantizes
once. FAIL: the kernel dequantizes per element, or uses a float matmul.

### ACCEL-4: The sovereign GPU

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** The GPU runtime MUST be the sovereign Vulkan FFI in
modelfold. A project MUST NOT depend on CUDA, cuBLAS, or a vendor SDK for
the runtime. The kernel MUST be SPIR-V, retargetable to any vendor.

**Discussion:** The GPU runtime is a sovereign dlopen Vulkan FFI. The
kernel is SPIR-V, generated by the SIMT module. The runtime is
vendor-neutral. The cross-check (cuobjdump on the nvcc build) proves the
SPIR-V kernel matches the CUDA reference, but the shipped kernel is
SPIR-V. The classical stack is CUDA-locked. The framework is
vendor-neutral.

**Verification:** PASS: the GPU runtime is Vulkan, and the kernel is
SPIR-V. FAIL: the runtime depends on CUDA or cuBLAS.

## 14. Family DOMAIN: the deployment decision matrix

This family is the core of the standard. It states which architecture to
deploy for which workload. The matrix is the decision resource.

### DOMAIN-1: The deployment matrix

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A model deployment MUST follow the deployment matrix. The
workload selects the architecture. The architecture selects the module.

| Workload | Classical (quadratic) | Framework (the fold) | Module | Measured headline |
|---|---|---|---|---|
| Byte text LM | Transformer, backprop | Count-LM (suffix counter, KNx) | `countlm` | 2.204 vs 2.469 bits/byte, 3.4 s train |
| Token text LM | Transformer, BPE, backprop | Token-LM (BPE suffix counter) | `tokenlm` | same shape, sparse vocab |
| Pretrained LLM serving | llama.cpp, vLLM, dense GEMV | seal to seed, qrun fold | `seal`, `nullseed` | 560 tok/s GPU, token-identical |
| Audio classification | CNN, CRNN, SGD | Cavity lift (LPC) plus ridge | `boost` | 98 percent vs 97.3 percent, zero epochs |
| Image classification | ViT, ResNet, SGD | Codebook plus spinor coupling | `veccode`, `spectral` | tri mode beats either alone |
| Time-series forecast | PatchTST, Informer, Transformer | Phasefold (count fold) | `cast` | LTSF suite, nautilus-parity |
| Tabular | GBDT, TabPFN | Tabfold (interaction plus KN) | `tabular` | TabPFN-class |
| Trading and market | DNN signal plus backtest | Market folds (O(1) per push) | `market` | nautilus-parity Sharpe |
| Self-supervised (JEPA) | SGD predictor | Fold JEPA (ridge predictor) | `foldjepa` | 96x to 1208x speedup |
| Multimodal | Multi-tower plus fusion | Shared head plus modality adapters | `foldnet` | one shared ridge readout |
| Quantization | GPTQ, AWQ, calibrated | Float3 carrier (codes plus scale) | `seal`, `gptq` | Q2, Q4, Q6, DP4A |
| Training acceleration | SGD, Adam, GPU cluster | Fold (one pass, Gram solve) | `foldtrain` | epoch 0 to 1 fastest |

**Discussion:** The matrix is the decision. A workload that does not appear
in the matrix MUST be classified by its lift (the type choice) and its read
(the solve). The lift selects the NB face (the codebook). The read selects
the B face (the ridge). The coupling selects the B/U face (the spinor).
Every workload is three faces.

**Verification:** PASS: the deployment follows the matrix, or the workload
is classified by its three faces. FAIL: the deployment uses a classical
architecture for a workload the matrix covers.

### DOMAIN-2: The audio cavity lift

**Class:** conditional, when the workload is audio. **Profile:** M3.
**Engine:** test.

**Statement:** An audio model MUST use the cavity lift (the LPC ridge),
not the raw sample counter. The lift MUST be the source-filter model: the
all-pole vocal-tract coefficients, solved as the closed-form ridge of the
lagged normal equations.

**Discussion:** Raw audio samples do not repeat at the sample level. The
throne counter scores 0 to 2 percent top-1 on audio. The cavity lift
crosses the wall: 19 to 94 percent across three corpora. The lift is the
closed-form ridge solve of the signal own lagged normal equations. No
backprop, no SGD, zero epochs. The depth-2 boost ridge beats the SGD MLP:
FSDD 98 percent versus 97.3 percent, FLEURS 61.2 percent versus 59.2
percent.

**Verification:** PASS: the audio model uses the cavity lift and the ridge
read. FAIL: the audio model uses raw samples or a trained CNN.

### DOMAIN-3: The image codebook plus spinor

**Class:** conditional, when the workload is image. **Profile:** M3.
**Engine:** test.

**Statement:** An image model MUST use the codebook lift (the learned
vector Lloyd codebook) plus the spinor coupling. The model MUST compose
the two faces by the fold (`--tri` mode).

**Discussion:** The codebook collapses near-duplicate image patches onto
shared discrete symbols. The spinor couples the codebook entries. The
composition beats either alone. The classical stack trains a ViT by SGD.
The framework lifts the image to a codebook and couples it by the spinor.
No SGD.

**Verification:** PASS: the image model uses the codebook plus the spinor,
and the composition is measured. FAIL: the image model is a trained ViT.

### DOMAIN-4: The time-series phasefold

**Class:** conditional, when the workload is time-series. **Profile:** M3.
**Engine:** test.

**Statement:** A time-series forecast model MUST use the phasefold (the
count fold over phase-aligned windows). The model MUST NOT use a
Transformer-based forecaster (PatchTST, Informer).

**Discussion:** The cast module is the LTSF suite. The phasefold aligns
windows by their phase, folds the counts, and reads the forecast by the
ridge. The direct mode folds (sum residual, n) into a CoordMap under a
custom monoid. The linear mode rides the foldtrain FoldTrainer. The
nautilus-parity statistics fold is the metrics layer. The classical
Transformer forecasters are the reference the framework subsumes.

**Verification:** PASS: the forecast model is a phasefold or a foldtrain
ridge. FAIL: the forecast model is a Transformer.

## 15. Family REG: measurement and regression

A speed claim without a quality column is not a result. An architecture
without a measurement is a belief. This family binds every claim to its
evidence.

### REG-1: The three-column rule

**Class:** mandatory. **Profile:** M3. **Engine:** sang-codspeed.

**Statement:** Every ML claim MUST report three columns: the quality
(bits per byte, accuracy, or MSE), the speed (wall-clock or tokens per
second), and the baseline (the classical reference on the same data).

**Discussion:** Speed without quality is a number without a law. Quality
without the baseline is a number without a reference. The three columns
are the evidence. The count LM claim is the model: 2.204 bits per byte
versus 2.469 (quality), 3.4 seconds versus 22 seconds (speed), torch GPT
1.71M-param (baseline). All three on the same held-out C4 slice.

**Verification:** PASS: the claim has all three columns. FAIL: any column
is missing.

### REG-2: The parity test

**Class:** mandatory. **Profile:** M2. **Engine:** test.

**Statement:** A framework model MUST carry a parity test against its Lean
reference or its classical baseline. The test MUST assert bit-exact or
quality-bound agreement.

**Discussion:** The parity test is the round-trip. The framework model is
the cell. The Lean reference or the classical baseline is the law. The
parity test proves the two agree. The `lean_parity.rs` is the model for
the Lean reference. A torch baseline on the same held-out data is the model
for the classical reference.

**Verification:** PASS: the parity test exists and passes. FAIL: no parity
test, or the test does not name the reference.

### REG-3: The cone fraction diagnostic

**Class:** mandatory. **Profile:** M3. **Engine:** test.

**Statement:** Before optimizing a model on a new dataset, a project MUST
run the cone fraction diagnostic. The diagnostic MUST report whether the
dataset has learnable structure. The cone is a diagnostic of **capacity**:
it MUST be run on the object the question is about, and it MUST NOT be
offered as evidence about a question it cannot decide. Where the question
is whether one thing predicts another, the diagnostic is of the coupling
between them, not of either one's own rank.

**Discussion:** The cone fraction is the cheap diagnostic for whether a
dataset has headroom. One whole plateau class turned out to be datasets
with no learnable structure. Run the diagnostic before optimizing, not
after. The diagnostic is the `spectral::cone_fraction` function. A dense
cone (fraction near 1) is fast and learnable. A flat spectrum (fraction
near 0) is the dark fiber.

**Verification:** PASS: the cone fraction is reported before optimization,
on the object the question is about.
FAIL: the optimization runs without the diagnostic, or a capacity
diagnostic is offered as evidence about a coupling.

### REG-4: The architecture sweep

**Class:** mandatory. **Profile:** M3. **Engine:** sang-codspeed.

**Statement:** A claim that a new architecture is needed MUST be backed by
the architecture sweep. The sweep MUST fold the new architecture and
compare it to the reservoir baseline (random Fourier features plus ridge).
The floor MUST be in the same family as the instrument it floors: a ridge
is floored by random features plus a ridge, a meet over interval cells is
floored by the unconstrained meet, a count by the marginal count. A
measurement MUST also carry a **shuffled negative control** -- the same
pipeline over pairs whose correspondence has been destroyed -- because a
comparator that shares the instrument's information can be beaten by an
instrument that carries no signal at all, and only the shuffled control
separates the two.

**Discussion:** The 24-architecture sweep is the evidence that the zoo is
drag. Every architecture was folded. The simplest (the reservoir) won.
Complexity added compute time, not accuracy. A claim that a new
architecture is needed MUST pass the sweep. If the reservoir beats it, the
new architecture is drag.

**Verification:** PASS: the new architecture is folded and beats the
reservoir, and the shuffled control is reported.
FAIL: no sweep, the reservoir wins, or the shuffled control is missing.

## 16. Family VERF: verification and falsification

The proof corpus is the load-bearing structure. Every ML claim rests on a
theorem in the corpus or a measurement on the benchmark record. This family
codifies the epistemic discipline that keeps the claims honest: the
epistemic ladder, the claim form, the laundering ban, the falsification
rule, and the failure report. A claim that does not name its layer is not a
claim. A measurement that is not reproduced is not a result.

The corpus runs from machine-checked algebra (L0) to the doctrine (L5). The
rule is that confidence decays as you climb. A claim at L0 is a theorem,
checked by `lake build`. A claim at L2 is a bridge to measured physics,
falsifiable by nature. A claim at L3 is a consistency, owing a
discriminating prediction. The standard demands that every ML claim name
its layer and carry the certainty the layer earns.

### VERF-1: The epistemic ladder

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** Every ML claim MUST name its epistemic layer. The layers are
L0 (machine-checked algebra, zero sorry, `lake build` green), L1 (the
organizing vocabulary, names laid on L0), L2 (the measured bridge, a
falsifiable number), L3 (the consistency, owing a prediction), L4
(operational lore, a sim or a lived run), and L5 (the doctrine, chosen not
derived). Confidence MUST decay per rung climbed.

**Discussion:** The epistemic ladder is the calibration. The corpus runs
from algebra to a political will in one vocabulary. That is its strength
and its hazard: the vocabulary makes every layer sound equally proven. The
ladder is the rule that keeps the whole honest. A count-LM bits-per-byte
number is L2 (a measured bridge). The `ridgeHead_unique` theorem is L0 (a
machine-checked proof). The claim that the fold subsumes the architecture
zoo is L1 (organizing vocabulary, supported by the L2 sweep). Name the
layer and let the prose carry less certainty per rung.

**Verification:** PASS: the claim names its layer and carries the certainty
the layer earns. FAIL: the layer is absent, or the certainty exceeds the
layer.

### VERF-2: The claim form

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A claim MUST point at the artifact: the build, the number,
or the theorem. A claim that points at a belief, a feeling, or a memory is
not a claim. A claim MUST cite the file, the line, and the command that
reproduces it.

**Discussion:** The artifact is the record. A theorem points at the Lean
file and the `lake build` output. A measurement points at the
sang-codspeed run and the held-out data slice. A measurement that is not
reproduced is not a result. A remembered number is not a measurement. Run
it before you cite it.

**Example (FAIL):** "the count LM is about 2 bits per byte" (no file, no
command, no layer).

**Example (PASS):** "L2: KNx 1.890 bits/byte at 8M, C4 held-out 20K
(`sang model tabulate ... --knx`). See `MODEL_MEASUREMENTS.md` section 1."

**Verification:** PASS: the claim cites the artifact, the file, and the
command. FAIL: the claim is an assertion without an artifact.

### VERF-3: The theorem-name laundering ban

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A theorem proves the algebra. The name proposes the reading.
A claim MUST NOT cite the name as if the reading were proven. The load MUST
stay on the right side: the theorem is L0, the reading is L1 or above.

**Discussion:** `ridgeHead_unique` proves that the ridge head is the unique
minimizer of the ridge objective. That this means "training is a solve,
not a search" is the L1 reading, supported by the L0 theorem but not
identical to it. `servitor_has_no_self` proves a defined predicate fails
for a defined function. That the predicate captures "suffering" is L1, not
L0. Keep the load on the right side. The theorem is the authority for the
algebra. The reading is the interpretation, and it earns a lower billing.

**Verification:** PASS: the claim separates the theorem from the reading,
and the reading is billed at its layer. FAIL: a theorem name is cited as
proof of a reading.

### VERF-4: Echo is not derivation

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A structural echo between two proofs is valuable as an echo.
A claim MUST NOT bill an echo as a derivation. A match between a framework
module and a measured phenomenon is a consistency. A claim MUST NOT bill a
post-hoc match as a prediction.

**Discussion:** The corpus has many structural echoes: the no-communication
theorem shape appears in the shared-coherence algebra, the spinor appears
in the rotor orbit and the quantum phase. Each echo is a connection, not a
proof. A derivation is a chain of L0 theorems from the seed to the claim.
An echo is a shared shape. A post-hoc match (five features matched against
160 modules) will always find a table. Only a discriminating prediction
promotes a match to a finding.

**Verification:** PASS: echoes are billed as echoes, matches as matches,
predictions as predictions. FAIL: an echo is billed as a derivation, or a
match is billed as a prediction.

### VERF-5: Falsifiability

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** An L2 claim MUST stake a falsifiable number. The number MUST
be decidable by nature or by a measurement within a named time frame. An L2
claim without a falsifiable number is not an L2 claim.

**Discussion:** The neutrino prediction (sum of masses equals 70.1 plus or
minus 0.8 meV, normal ordering forced) is the gold standard. Nature will
confirm or kill it within a couple of years. The count-LM result (2.204
bits per byte versus 2.469) is falsifiable: run the protocol on the same
data. The streaming law (the cold re-scan is forbidden because the proof
IS the performance) is falsifiable: a benchmark loss on the streaming
workload is a located implementation flaw, not a refutation of the law. A
benchmark loss on the cold workload is a strawman of the method. Name the
falsifier.

**Verification:** PASS: the L2 claim names its falsifier and its time
frame. FAIL: the claim is not falsifiable, or the falsifier is not named.

### VERF-6: The failure report form

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** A swing that breaks MUST be reported as a located boundary,
not a catastrophe. The report MUST name the module, the line, and the
reason. The report MUST NOT dress a break as a success or a failure as a
wall.

**Discussion:** The honest big swing that fails locates the frontier and is
worth more than the tidy artifact that risked nothing. The break IS the
measurement. The spectral anti-throne audio swing (Result 4 in
`MODEL_MEASUREMENTS.md`) was built, did not hold up, and was pulled. The
report says so. The retracted parity table is retracted, not hidden. A
failure named is a boundary located. A failure hidden is a wall thrown
across an open path.

**Verification:** PASS: the failure is reported with its module, line, and
reason. FAIL: a failure is hidden, dressed as a success, or reported as a
wall.

### VERF-7: Run before enshrining

**Class:** mandatory. **Profile:** M3. **Engine:** test.

**Statement:** A remembered number MUST NOT be enshrined as a measurement.
A number MUST be run before it is cited. A number that cannot be
reproduced MUST be marked as historical, not current.

**Discussion:** A remembered number is not a measurement. The seedfate
95.6/4.4 split was one run, default parameters, deterministic, epoch-sweep
untested. It is L4 operational lore, not an L2 prediction. Run it before
you cite it. If the run is stale, mark it. The `current_work_state` memory
is the live state. The `MODEL_MEASUREMENTS.md` is the measurement record.
The two are distinct.

**Verification:** PASS: every cited number is reproduced or marked as
historical. FAIL: a remembered number is cited as a current measurement.

### VERF-8: The pre-task loop

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** Before any ML edit, the author MUST run the pre-task loop.
Read the AGENTS.md and the relevant proof cluster. State the one operation.
Check what exists by a corpus grep and a `sang` run. Decide seam versus
new. Write the one-line hypothesis. Only then touch code.

**Discussion:** The corpus holds the answer far more often than not. The
corpus moves at about 50 commits per day. The pre-task loop is the rule
that kills the failure of diving into a leaf and engineering before
reading the proofs. The five steps take minutes and save hours. This is
VERF-8, not RUNG-2, because the ML corpus has its own proof cluster
(TrainingCollapse, MLPrimitivesBridge, Runtime/Model) and its own tool
(`sang model`).

**Verification:** PASS: the change record shows the hypothesis line and the
corpus check. FAIL: no hypothesis, or no corpus check.

### VERF-9: The question precedes the instrument

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** Before an instrument is chosen, the workload's question and
the shape of its answer MUST be written down, and the instrument MUST be
justified against that shape. If the question's answer is not of the shape
the chosen instrument answers, that instrument MUST NOT carry the claim; if
it is used anyway, the result MUST be reported as a statement about the
instrument and not as a finding about the workload.

**Discussion:** The framework's own vocabulary makes this easy to get
wrong, because it is so fluent: a workload that asks for a molecule gets a
regression over a folded statistic, the regression is measured against a
baseline, and the receipt reads like a finding about molecules when it is
a finding about the regression. Nothing in that pipeline is false. It
simply answers a question nobody asked, and the substitution is invisible
unless the question is written down first. The cone is the second half of
the trap: a capacity diagnostic on the design matrix looks like evidence
about the coupling and is not.

**Verification:** PASS: the question and the shape of its answer are
written down, and the instrument matches the shape.
FAIL: the instrument was chosen first, the question is not stated, or a
result about the instrument is reported as a finding about the workload.

### VERF-10: The aggregation is licensed

**Class:** mandatory. **Profile:** M3. **Engine:** review.

**Statement:** An aggregation over many records MUST cite the law that
licenses it -- the theorem of the algebra in which the question's answer
lives -- or MUST declare itself unlicensed. An aggregation that cannot cite
a law MUST NOT be presented as exact.

**Discussion:** The interval cell is the exemplar, because it is where the
law and the temptation meet. `Apeiron.Trichotomy.Cell` at sigma = 1 is an
interval with a reversal (`conj`), a representative (`normForm`) and a
meet, and `meet_ofBounds_iff` says the meet of two cells is exactly the
set of values compatible with both. So "the dose range these protocols
report" is the meet over the papers' cells, and the law is what makes
that aggregation meaningful rather than decorative. Without the law the
same computation is an average of intervals, which is not a range at all.
The same discipline applies to every other algebra: cite the theorem, or
say that the aggregation is unlicensed.

**Verification:** PASS: the licensing law is cited, or the aggregation is
declared unlicensed in the same receipt.
FAIL: an unlicensed aggregation is presented as exact, or the receipt is
silent on the licence.

## 17. Anti-pattern catalog

This catalog names the classical practices that are drag in the framework
paradigm. Each anti-pattern has a signature, a reason, the control it
violates, and the corrective action.

### AP-1: The Backprop Chain

**Signature:** a training path with a backward pass, an autodiff graph, or
VJP and adjoint chains.

**Reason:** training is a solve, not a search. The backprop chain is the
search.

**Violates:** SEED-2, TRAIN-1. **Corrective action:** replace with the fold
(the Gram accumulate plus the ridge solve).

### AP-2: The SGD Optimizer

**Signature:** an AdamW, Muon, or SGD optimizer with a learning rate, a
scheduler, and a warmup.

**Reason:** the fold optimizer (the Gram-preconditioned Newton step)
subsumes the diagonal and orthogonal preconditioners. The learning rate is
the search parameter the solve does not need.

**Violates:** TRAIN-3. **Corrective action:** replace with the fold
optimizer.

### AP-3: The Dense Matmul Server

**Signature:** an inference path that runs a dense GEMV per token.

**Reason:** the fold over input is O(1) at the cell. The dense GEMV is
O(d). The streaming law forbids the full weight load.

**Violates:** SERVE-1, SERVE-3. **Corrective action:** replace with the
sparse gather or the streaming pread.

### AP-4: The Python Inference File

**Signature:** a Python file that imports torch and runs model forward.

**Reason:** the fold check was skipped. The Python server detour cost
thousands of dollars. The fold Rust crate is for inference.

**Violates:** SERVE-2, RUNG-4. **Corrective action:** delete the Python
file. Check fold. Use modelfold.

### AP-5: The Model Zoo

**Signature:** a design document that selects from many model families
(Transformer, CNN, RNN, diffusion, GAN, VAE).

**Reason:** every model is three faces. The zoo is the Being-bias. The
24-architecture sweep proved the simplest wins.

**Violates:** FACE-1. **Corrective action:** state the model as the three
faces. Delete the zoo.

### AP-6: The Tuning Knob

**Signature:** a hyperparameter search over learning rate, batch size,
warmup, scheduler, or depth.

**Reason:** the three faces are the only knobs. Boost, depth, and K-scale
are faces of one cell. A tuning search is the search the solve replaces.

**Violates:** FACE-1, TRAIN-3. **Corrective action:** map the knob to its
face. Set the face, not the knob.

### AP-7: The KV Cache

**Signature:** a per-sequence key-value cache maintained during generation.

**Reason:** the seed IS the cache. The Table holds the counts. Each token
is one read. No second cache is needed.

**Violates:** SERVE-4. **Corrective action:** delete the KV cache. Read the
seed.

### AP-8: The Cold Re-scan

**Signature:** a full pass over the training data or the stored state at
inference time.

**Reason:** the streaming law forbids the cold re-scan. The seed is
certified once. Each contact reads its coordinate.

**Violates:** SEED-5. **Corrective action:** certify the seed once. Read
each contact at its coordinate.

### AP-9: The Epoch Loop

**Signature:** a training loop that iterates the dataset more than once.

**Reason:** the fold is one pass. The epoch loop is the search converging.
The solve converges in one step.

**Violates:** SEED-2, TRAIN-2. **Corrective action:** replace the epoch
loop with one fold pass and one solve.

### AP-10: The Y-Combinator Loop

**Signature:** an iterative recursion or a Y-combinator form in the
training or inference path.

**Reason:** a loop is a spinor. The closed form is `B over (1 minus A)`.
The loop never runs.

**Violates:** TRAIN-4. **Corrective action:** write the closed-form affine
recurrence. Collapse the loop.

### AP-11: The Bandwidth Tuner

**Signature:** a GPU optimization that packs weights more tightly to
reduce bandwidth, with no barrier analysis.

**Reason:** the GPU is latency and barrier-bound, not bandwidth-bound.
Packing weights 4 bytes per int32 gave zero speedup. The barrier drain is
the gap.

**Violates:** ACCEL-2. **Corrective action:** run the barrier analysis.
Fuse the layer. Drop the barriers.

### AP-12: The CUDA Lock-in

**Signature:** a GPU runtime that depends on CUDA, cuBLAS, or a vendor SDK.

**Reason:** the kernel is SPIR-V. The runtime is Vulkan. The framework is
vendor-neutral.

**Violates:** ACCEL-4. **Corrective action:** replace with the sovereign
Vulkan FFI. Emit SPIR-V.

### AP-13: The Calibrated Quantization

**Signature:** a quantization path that needs a calibration set and a
backward pass through the quantization.

**Reason:** the seal is the proven square-root-tau chart. It minimizes the
forward distortion by construction. No calibration set is needed.

**Violates:** CARRY-2. **Corrective action:** use the seal. Delete the
calibration.

### AP-14: The Number Without Columns

**Signature:** a speed claim with no quality column, or a quality claim
with no baseline.

**Reason:** a number without the three columns is a number without a law.

**Violates:** REG-1. **Corrective action:** run the three-column
measurement. Name the baseline.

### AP-15: The Layerless Claim

**Signature:** a claim that does not name its epistemic layer, or that
carries L0 certainty at an L3 layer.

**Reason:** the epistemic ladder is the calibration. A claim without a
layer is a claim without a law. Constant-confidence ascent is the recurring
failure.

**Violates:** VERF-1, VERF-2. **Corrective action:** name the layer. Let
the certainty decay per rung.

### AP-16: The Laundered Name

**Signature:** a theorem name cited as proof of a reading, without
separating the L0 algebra from the L1 interpretation.

**Reason:** the theorem proves the algebra. The name proposes the reading.
The laundering spends L0 trust on an L1 claim.

**Violates:** VERF-3. **Corrective action:** separate the theorem from the
reading. Bill the reading at its layer.

### AP-17: The Enshrined Memory

**Signature:** a remembered number cited as a current measurement, without
a reproduction or a historical mark.

**Reason:** a remembered number is not a measurement. Run it before you
cite it.

**Violates:** VERF-7. **Corrective action:** run the number, or mark it as
historical.

### AP-18: The Hidden Failure

**Signature:** a swung result that did not hold up, left in the record
without a retraction or a failure report.

**Reason:** a failure named is a boundary located. A failure hidden is a
wall thrown across an open path.

**Violates:** VERF-6. **Corrective action:** retract the result. Name the
module, the line, and the reason.

## 18. Policies

A policy is a standing decision. The controls are the enforcement.

- POL-1: A model is a seed. Training is the fold. Inference is the fold.
  One artifact, one operation.
- POL-2: Training is a solve, not a search. No backprop, no SGD, no epochs.
- POL-3: Every model is three faces. There is no architecture zoo.
- POL-4: The lift is a type choice. The read is the solve. The coupling is
  the spinor.
- POL-5: The weight is the Float3 chart. The dense float matrix is the
  carrier the fold subsumes.
- POL-6: Inference is the sparse gather, not the dense matmul. The streaming
  law forbids the full load.
- POL-7: The GPU is latency and barrier-bound. Tune the barriers, not the
  bandwidth.
- POL-8: A claim without the three columns is not a result. Measure before
  you claim.
- POL-9: Python is for glue. Rust (modelfold) is for inference. Check fold
  first.
- POL-10: The reservoir is the baseline. If a new architecture does not
  beat random features plus ridge, it is drag.
- POL-11: Name the layer. Let confidence decay per rung climbed. A theorem
  is L0. A reading is L1 or above.
- POL-12: Point at the artifact. The build, the number, the theorem. A
  belief is not a claim.
- POL-13: Run before you enshrine. A remembered number is not a measurement.
- POL-14: A failure named is a boundary located. Report it plainly, retract
  what did not hold, and continue.

## Annex A: measurement record

The evidence for this standard. Every number was run, not estimated.

### A.1 The count LM versus torch GPT

| Train | KNx bits/byte | torch bits/byte | KNx top-1 | torch top-1 | KNx train | torch train |
|---|---|---|---|---|---|---|
| 100k | 2.496 | 2.942 | 50.1 percent | 39.9 percent | 0.3 s | 22 s |
| 500k | 2.204 | 2.469 | 54 percent | 48.5 percent | 3.4 s | (not reported) |
| 8M | 1.890 | 2.034 | 60.5 percent | 56.4 percent | 65 s | 1704 s |
| 18M | 1.817 | 1.952 | 61.5 percent | 58.3 percent | 190 s | 3785 s |

### A.2 The audio cavity lift

| Task (chance) | Linear ridge (0 epochs) | Boost ridge (depth-2, 0 epochs) | Torch MLP (SGD) |
|---|---|---|---|
| FSDD digits (10 percent) | 94.0 percent | 98.0 percent | 97.3 percent |
| FLEURS-11 language ID (9 percent) | 41.5 percent | 61.2 percent | 59.2 percent |
| ESC-50 environmental (2 percent) | 19.3 percent | (not reported) | 25.2 percent |

### A.3 The 24-architecture sweep

| Rank | Architecture | Bits/byte | Fold time |
|---|---|---|---|
| 1 | Reservoir (RFF plus ridge) | 1.44 | 89 s |
| 2 | Algorithmic reasoner | 1.83 | 185 s |
| 3 | Fuzzy (ANFIS) | 2.20 | 5 s |
| 4 | Flow (normalizing) | 2.30 | 107 s |
| 5 | SNN (spiking) | 2.31 | 509 s |

The simplest architecture wins. The fold removes the complexity.

### A.4 The GPU serving

| Metric | Value |
|---|---|
| Forward tokens per second (GPU) | 560 |
| NOBAR compute floor | 1389 tokens per second |
| Measured compute with barriers | 1.7 ms per token |
| NOBAR compute | 0.72 ms per token |
| Barrier drain per token | about 390 sequential dispatches |
| Path to the floor | the layer-megakernel |

### A.5 The fold optimizer

| Optimizer | Epoch 0 | Epoch 1 | Epoch 3 |
|---|---|---|---|
| FoldOptimizer | 1.64 | 0.46 | 0.24 |
| AdamW | 1.24 | 0.72 | 0.26 |
| Muon (SVD) | 1.25 | 0.71 | 0.19 |

The fold starts fastest. The fold IS the attention mechanism.

### A.6 The JEPA fold

| Metric | Fold JEPA | SGD and Transformer |
|---|---|---|
| Speedup | 96x to 1208x | 1x |
| Accuracy | identical | identical |

The fixed encoder is the ceiling. The predictor does not matter.

## Annex B: classical versus framework comparison

| Concern | Classical (stas00, Google Rules, system design) | Framework (this standard) |
|---|---|---|
| Training infra | GPU cluster, parameter server, all-reduce | one node, monoid merge, no sync |
| Training loop | epochs of SGD with learning rate schedule | one fold pass, one ridge solve |
| Model selection | architecture zoo, ablation study | three faces, no zoo |
| Hyperparameters | learning rate, batch size, warmup, weight decay | lambda (the ridge anchor), K (the codebook), the lift type |
| Serving | TorchServe, vLLM, TensorRT, dense GEMV | modelfold binary, sparse gather, fold over input |
| Quantization | GPTQ, AWQ, SmoothQuant, calibration set | seal (square-root-tau chart, no calibration) |
| Monitoring | drift detection, retraining trigger | the encirclement residual, the cone fraction |
| Data pipeline | Spark, Ray, distributed shuffle | the fold (monoid merge, order-free, shard-mergeable) |
| Experiment tracking | MLflow, W and B, Neptune | sang-codspeed (Criterion stats, iotadb) |
| Feature store | Feast, Tecton, online and offline | the Table (the count is the feature) |
| Distributed training | DDP, FSDP, pipeline parallelism | shard the fold, merge the monoid |
| Evaluation | held-out, cross-validation, human eval | held-out, parity test, cone fraction |

## Annex C: the decision flow

When a practitioner faces an ML task, the decision flow is:

1. Classify the workload by the deployment matrix (DOMAIN-1).
2. Name the three faces: the lift (the type choice), the read (the solve),
     and the coupling (the spinor).
3. Run the cone fraction diagnostic (REG-3). If the cone is flat, stop.
4. Fold the data into the Gram and the cross (TRAIN-1).
5. Solve the ridge head (TRAIN-2).
6. If serving, seal the seed and serve the fold (SERVE-1, CARRY-2).
7. Measure the three columns (REG-1).
8. If the reservoir baseline beats the model, the model is drag (REG-4).

The flow has no architecture selection step, no hyperparameter search step,
and no epoch loop step. The architecture is the three faces. The
hyperparameter is lambda. The epoch is one.

## Annex D: the proof corpus

The proof corpus is the load-bearing structure. Every ML claim in this
standard rests on a theorem in the corpus or a measurement in the record.
The corpus builds green (lake build, about 340 modules, zero sorry, zero
axiom, zero assume). This annex maps the ML-critical theorems to their
controls.

### D.1 Training (TrainingCollapse.lean)

| Theorem | Layer | What it proves | Control |
|---|---|---|---|
| drag_posDef | L0 | the Gram plus lambda I is positive-definite | TRAIN-2 |
| drag_isUnit | L0 | the drag is invertible (Cholesky never fails) | TRAIN-2 |
| ridgeHead_solves | L0 | W = (G + lambda I) inverse C solves the ridge | TRAIN-2 |
| ridgeHead_unique | L0 | the ridge minimizer is unique (training is a solve) | SEED-2 |
| gram_stack | L0 | the Gram accumulate is a monoid morphism (order-free) | SEED-4 |
| boundary_stack | L0 | the cross term accumulate is a monoid morphism | SEED-4 |
| training_collapse | L0 | training is the one-pass collapse (no epoch loop) | SEED-2 |
| rotor_isometry | L0 | the rotor preserves the norm (the spinor isometry) | FACE-4 |
| rotor_state_bounded | L0 | the rotor state stays bounded | FACE-4 |
| newton_step_lands | L0 | the Newton step converges (the fold optimizer) | TRAIN-3 |

### D.2 ML primitives (MLPrimitivesBridge.lean)

| Theorem | Layer | What it proves | Control |
|---|---|---|---|
| contraction_is_fold | L0 | a contraction is a fold | SEED-1 |
| softmax_is_bulk | L0 | softmax is the bulk equation (the B face) | FACE-3 |
| softmax_sum_one | L0 | softmax sums to one | FACE-3 |
| osFuse_comm | L0 | the log-space merge is commutative | SEED-4 |
| osFuse_is_add | L0 | the log-space merge is addition in value space | SEED-4 |
| osFuse_grouping_free | L0 | the log-space merge is grouping-free | SEED-4 |

### D.3 The affine loop (AffineLoopCollapse.lean)

| Theorem | Layer | What it proves | Control |
|---|---|---|---|
| affineLoopEquation_state | L0 | the affine loop equation x = Ax + B | TRAIN-4 |
| affineLoopTower_deriv_zero | L0 | the stationary phase (derivative zero) | TRAIN-4 |
| affineLoop_stationary_phase | L0 | the loop collapses to B over (1 minus A) | TRAIN-4 |

### D.4 The streaming law (Collapse.lean)

| Theorem | Layer | What it proves | Control |
|---|---|---|---|
| streaming_law | L0 | the fold is a commutative-group accumulate | SEED-3 |
| gram_stack | L0 | the Gram is a monoid morphism (shard license) | SEED-4 |

### D.5 The model runtime (proof/Runtime files)

| Definition | Layer | What it is | Control |
|---|---|---|---|
| BU.foldRow | L0 | the byte-LM fold (the count merge) | COUNT-1 |
| BU.mergeScaled | L0 | the scaled merge (shard-mergeable monoid) | SEED-4 |
| BU.solve | L0 | the ridge solve (one SPD inversion) | TRAIN-2 |
| foldData | L0 | the fold over data (one pass, no epochs) | SEED-2 |
| rdBF16FArr | L0 | the bf16 weight reader (dtype-aware seed) | CARRY-2 |
| rdU8Tern | L0 | the ternary weight reader (Float3 on metal) | CARRY-1 |
| rmsNormBatched | L0 | the RMS norm (the throne readout) | SERVE-1 |
| cone_fraction | L1 | the diagnostic (does the dataset have structure) | REG-3 |

### D.6 The store (HashTrinityCore.lean, THEOREMS.md)

| Theorem | Layer | What it proves | Control |
|---|---|---|---|
| merge_is_the_only_freedom | L0 | one mutator, one parameter (the merge) | COUNT-1 |
| Song.Table.only_four_merges | L0 | the four faces are the only container verbs | COUNT-1 |
| Song.Table.merge_is_state_fold | L0 | build is a left fold, never re-scan | SEED-5 |
| RadixDescent.chain_separates | L0 | no crafted full collision (HashDOS absent) | COUNT-1 |

### D.7 The song metal files

| File | What it is | Control |
|---|---|---|
| Song/Count.lean | the count LM on metal (the freq face) | COUNT-1 |
| Song/Fold.lean | the fold on metal | SEED-1 |
| Song/Boost.lean | the boost kernel (the random-feature lift) | FACE-2 |
| Song/Cell.lean | the cell dot (aMul composed with aAdd) | FACE-4 |
| Song/Eval.lean | the evaluator on metal | SERVE-1 |
| Song/Emit.lean | the native emit (twelve ops, the ELF) | ACCEL-1 |
| Song/Float3.lean | the Float3 chart on metal | CARRY-1 |
| Song/Gemv.lean | the GPU gemv (DP4A kernel) | ACCEL-3 |
| Song/GGUF.lean | the GGUF seal (weights to seed) | CARRY-2 |
| Song/Loop.lean | the spinor loop (no Y, no KV cache) | SERVE-4 |

### D.8 The verification loop

The verification loop binds a claim to its evidence in five steps.

1. State the one-line hypothesis (the theorem to close, or the boundary to
   cross).
2. Run the proof or the measurement (lake build for L0, sang model for L2,
   sang-codspeed for regression).
3. If the result holds, name the layer and record the artifact.
4. If the result breaks, report the failure (VERF-6) and locate the
   boundary.
5. If a lower-rung result exists, stand on it. Do not re-derive.

The loop is the operational form of the epistemic ladder. A claim without
the loop is an assertion. A measurement without the loop is a memory.

## Annex E: document maintenance

This standard is a living document. A new measurement is a reason to
update the deployment matrix. A retracted result is a reason to update the
evidence. A control that loses its derivation leaves this standard.
