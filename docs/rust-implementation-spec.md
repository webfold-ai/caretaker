---
title: "Rust Implementation Standard"
status: review
owner: "@ctown"
created: 2026-08-08
updated: 2026-08-08
tags: [rust, standard, controls, security, hashtrinity, fold, hosting-runtime, syndesi]
phase: brownfield
spec_model: pimp
mode: source
references:
  spec: "../PIMPyourDocs-main/SPEC.md"
---

# Rust Implementation Standard

**Edition:** 1.3
**Date of issue:** 2026-08-08
**Classification:** descriptive
**Conformance basis:** clause 4

This standard specifies the requirements for Rust code in the fold
workspace, the hosting-runtime crates, and syndesi. It is a normative
standard in the style of IEC and ISO documents. Every requirement derives
from a machine-checked theorem in the Sanguine corpus, from a measured
convention in the fold substrate, or from a published authority cited in
clause 2. A requirement without a derivation is not in this standard.

The prose follows ASD-STE100 Issue 9. The requirement statements use the
RFC 2119 keywords, which are legal terms of art. The keywords are
uppercase. A lowercase modal in a requirement statement is a defect.

Edition 1.3 adds the rung pipeline discipline. Clause 19 (family RUNG)
makes the four-rung pipeline normative: which rung you write in, when each
is mandatory, and how the rungs cross. Edition 1.2 added the positive
architectural program. Clause 20 (family APP)
makes the sovereign, self-contained application normative. Clause 18 (family
ONT) makes the ontology discipline normative, and Annex G positions the
project in the wider ontology landscape. Edition 1.1 added the enforcement
layers and the regression layer. Clause 5 names the enforcement layers and
the engine that runs each control. Family ENF
(clause 9) makes the static layer normative. Family REG (clause 15) makes
the regression layer normative, on the sang-codspeed harness.

## 1. Scope

This standard applies to:

- every crate in the fold workspace
- every crate under `hosting-runtime/crates/`
- every crate in the syndesi repository

It applies to all new code, all modified code, and all migrations. It does
not apply to the Sanguine Lean corpus, to song, or to the `tests/` of a
crate, except where a control says otherwise. Tests still obey the friction
contract of family BND.

Every idea walks four rungs: the Mathlib proof, the pure Lean
implementation, the Rust realization, and the song metal twin. This
standard governs rung three. A feature MUST name its rung two home before
it lands in Rust. The count language model is the clean thread:
`Runtime/Model.lean`, `modelfold/countlm.rs`, and the `freq` face in song
are the same table at three rungs.

The short form of this standard is the hashtrinity rule in
`fold/AGENTS.md`. Read this standard when the rule does not answer the
question.

## 2. Normative references

The following documents are indispensable for the application of this
standard. For dated references, only the cited edition applies. For
undated references, the latest edition applies.

| Reference | Title | Role |
|---|---|---|
| RFC 2119 | Key words for use in RFCs to Indicate Requirement Levels | requirement keywords |
| ASD-STE100 Issue 9 | Simplified Technical English | prose rule |
| PIMPyourDocs SPEC.md v2.0.0 | PIMPyourDocs Specification | document rule |
| ANSSI rust-guide | Secure Rust Guidelines | unsafe and FFI rule |
| ASD ISM June 2024 | Guidelines for Software Development | supply chain rule |
| NIST SP 800-218 | Secure Software Development Framework | assurance process |
| NIST SP 800-63B | Digital Identity Guidelines | authentication rule |
| NIST Safer Languages | memory-safe language guidance | bound and fault rule |
| Rust Reference | `doc.rust-lang.org/reference/` | language semantics |
| Rust Clippy | `rust-lang.github.io/rust-clippy/master/` | static lints |
| tree-sitter-rust | `github.com/tree-sitter/tree-sitter-rust` | structural lints |
| HashTrinityCore.lean | `sanguine/proof/Substrate/Algebra/Security/` | the one store |
| ThreatModel.lean | `sanguine-refound-s/proof/ThreatModel.lean` | the friction contract |
| UniversalThreat.lean | `refound-s-wt/proof/UniversalThreat.lean` | the law and normalize |
| fold/AGENTS.md | agent rules for the fold workspace | the short form |
| sang-codspeed | `sang-codspeed/src/main.rs` | the regression harness |

## 3. Terms and definitions

For the purpose of this standard, the following terms apply.

- **Contact:** a wire into a running system. A parse, a decode, a network
  frame, a database row, a CLI argument, and a deployment are contacts.
- **Law:** the per-domain rule of a boundary. A per-atom law is a pure
  predicate on one atom. A per-cell law is a pure predicate on an adjacent
  pair.
- **Friction:** a cell where the contact fails to intertwine with the law.
  A threat is friction.
- **Frictionless:** the property of a contact that passes the law at every
  cell. A frictionless contact is secure.
- **Normalize:** the fix that filters a contact to the legal. It is the
  identity on legal input, and its output always passes the law.
- **Probe:** the one-cell check that decides frictionless. The probe is
  O(1).
- **Cut:** the one named place where a crate touches the unsafe or the FFI.
- **Sovereignty:** the property that a component reads only its own
  projection.
- **Encirclement:** the parallel reduce of node residuals that reads the
  whole web in one pass.
- **Reseed:** the recovery of a whole state from one surviving seed.
- **LOOP-EXEMPT:** the annotation that marks an allowed deviation from a
  map-face rule.
- **Rung:** one step of the four-rung pipeline from proof to metal.
- **Quality column:** the bits-per-symbol or accuracy figure that
  accompanies a speed number.
- **Control:** a normative requirement with a unique ID, a class, and a
  named verification.
- **Gate:** the executable that enforces a control. A gate exits 0 or
  nonzero.
- **Engine:** the kind of gate. The four engines are the compiler lint,
  the structural query, the property test, and the regression harness.

## 4. Conformance

### 4.1 Conformance basis

A crate conforms to this standard when every applicable control passes its
verification. A conditional control applies when its trigger condition
holds. Triggers are named in the control.

One failing control is a non-conformance. Fix the control. Do not change
the gate. Conformance is checked at merge and at release. The gates are
Annex A.

The verification of a control is part of the control. It names the engine,
the command, and the evidence. A control passes only on the evidence. An
observation in a review is not evidence.

### 4.2 Conformance profiles

A profile is a named set of applicable controls. A crate declares its
profile in its `Cargo.toml` metadata field `x-rust-standard-profile`. The
gates read the profile. A control outside the profile does not apply.

The floor is stated per control, not per family. Six families are not
profile-homogeneous — PRM, SUP, ENF, REG, RUNG, and VER each span two or
more profiles — so a family-granular floor contradicts the controls it
summarizes. Each row below lists the controls **added** at that profile.

| Profile | Applies to | Floor: the controls added at this profile |
|---|---|---|
| L1 core | every crate in scope | PAN-1 to PAN-5, PRM-1 to PRM-3, PRM-6, PRM-7, RUNG-1 to RUNG-4, RUNG-6, SUP-1 to SUP-3, SUP-6, UNS-1 to UNS-6, VER-1, VER-2, VER-4 |
| L2 library | fold libraries, hashtrinity | L1 plus BND-1 to BND-10, ENF-1 to ENF-4, ENF-6, ENF-7, ONT-1 to ONT-4, PRM-4, PRM-5, REG-5 to REG-7, RUNG-5, RUNG-7, RUNG-8, SUP-4, VER-3 |
| L3 service | hosting-runtime crates, applications | L2 plus APP-1 to APP-6, ENF-5, ONT-5 to ONT-7, OPS-1 to OPS-6, REG-1 to REG-4, SUP-5, SUP-7, VER-6 |
| L4 migration | syndesi | L3 plus MIG-1 to MIG-4, VER-5 |

The four floors partition the standard. Every one of the 86 controls appears
in exactly one row (L1 twenty-eight, L2 thirty, L3 twenty-three, L4 five),
and each control's `**Profile:**` line is the authority: this table
summarizes the declarations, and where the two disagree the declaration
wins. A control that appears in no row is enforceable against no crate. A
control that appears in two rows is ambiguous. Annex E states the same
floors as reference assignments and MUST agree with this table.

A crate MUST NOT declare a profile above the one its contents justify. The
review rejects an under-declared profile and an over-declared profile.

### 4.3 Assurance lifecycle

A control runs at one of five points in the lifecycle. The point decides
the latency budget and the failure cost.

| Point | Engine class | Latency budget |
|---|---|---|
| edit | editor diagnostic | 200 ms |
| pre-commit | structural query, fast lint | 5 s |
| merge | full lint, test, deny | 10 min |
| release | regression, semver, SBOM | 1 h |
| scheduled | Miri, fuzz, Loom | 24 h |

A control MUST run at the earliest point its engine allows. A control that
runs at merge but can run at edit is a control that wastes one merge
cycle per defect.

## 5. Enforcement layers

A control is enforced by a gate. A gate is an engine. The standard names
four engines, and each control declares its engine in the verification
block. The engine is normative: a control enforced by the wrong engine is
a control that fails to detect the defect it names.

### 5.1 The compiler lint engine

Clippy is the compiler-grade engine. It sees types, it sees names, and it
sees the call graph. The restriction lints enforce most of families PRM
and PAN with zero false positives on well-formed code. Clippy is the
preferred engine wherever it can express the rule.

The standard lints:

- `clippy::disallowed_types` forbids named types. The std map and set
  types are the first entries.
- `clippy::disallowed_methods` forbids named methods. The
  `entry().or_insert()` family is the first entry.
- `clippy::as_conversions` flags every `as` cast.
- `clippy::arithmetic_side_effects` flags unchecked arithmetic.
- `clippy::unwrap_used` flags every unwrap.
- `clippy::missing_safety_doc` and `clippy::missing_panics_doc` enforce
  the unsafe and panic contracts.
- `clippy::allow_attributes_without_reason` makes every allow a named
  decision.

A control that names Clippy MUST NOT also name the structural query for
the same defect. Clippy is the source of truth where it sees.

### 5.2 The structural query engine

Tree-sitter is the structural engine. It parses the syntax tree in under a
millisecond per edit, and it runs query predicates over the tree. It sees
structure that Clippy does not expose: the LOOP-EXEMPT comment co-located
with a banned type, the SAFETY comment adjacent to an unsafe block, the
merge call that precedes a probe call in a block, and the public function
whose signature carries a raw pointer.

Tree-sitter is the engine for the rules that need proximity, ordering, or
comment co-location. These rules are not expressible as a single Clippy
lint. The query is the rule, and the query lives in the repository as a
version-pinned `.scm` file. Annex D names the queries and the defects
they detect.

The structural engine has one rule that the compiler engine does not: the
suppression co-location rule. A `LOOP-EXEMPT` annotation MUST sit on the
same line as the banned type. A `SAFETY` comment MUST sit above the unsafe
block it justifies. Tree-sitter enforces the co-location. A regex grep
cannot.

### 5.3 The legacy regex gate

`scripts/check-trinity.sh` is the legacy regex gate. It is a fallback, not
a primary gate. It scans for the std map names with `rg` and excludes
lines that carry `LOOP-EXEMPT`. It is retained for three reasons: it runs
with no dependencies, it covers the syndesi `loop_*` facades, and it is
the floor before ENF-1 lands.

A crate at profile L2 or above MUST NOT rely on the regex gate as the
primary enforcement of PRM-1. The Clippy `disallowed_types` lint is the
primary. The regex gate MAY run as a second check. When the two disagree,
Clippy is the source of truth.

### 5.4 The property and regression engines

The property engine is the test tier. The regression engine is the
measurement tier. Family BND-10 names the property tests. Family REG
(clause 15) names the regression contract on sang-codspeed.

## 6. Control framework

The controls are organized into thirteen families. The family is the concern.
The control is the requirement. The verification is the test.

| Family | Concern | Controls |
|---|---|---|
| PRM | the one primitive | 7 |
| BND | the friction contract | 10 |
| UNS | the unsafe cut | 6 |
| SUP | supply chain and crypto | 7 |
| PAN | panics and bounds | 5 |
| ENF | enforcement and static analysis | 7 |
| OPS | hosting-runtime operations | 6 |
| MIG | consolidation and migration | 4 |
| REG | regression and measurement | 7 |
| APP | the sovereign application | 6 |
| ONT | the ontology discipline | 7 |
| RUNG | the pipeline discipline | 8 |
| VER | verification and traceability | 6 |

The admission model of this standard is one diagram.

```mermaid
---
title: Contact admission
spec_source: "rust-implementation-spec.md family BND"
generated: "2026-08-08"
---
stateDiagram-v2
    [*] --> Probe: contact arrives
    Probe --> Admit: law holds
    Probe --> Zone: friction
    Admit --> Merge
    Merge --> [*]
    Zone --> Record: reject with cell
    Record --> [*]
```

The enforcement model is one diagram.

```mermaid
---
title: Enforcement pipeline
spec_source: "rust-implementation-spec.md clause 5"
generated: "2026-08-08"
---
flowchart LR
    E[edit] -->|diagnostic| C[clippy]
    PC[pre-commit] -->|query| TS[tree-sitter]
    C --> M[merge]
    TS --> M
    M -->|deny, test| R[release]
    R -->|regress, semver| S[scheduled]
    S -->|miri, fuzz| S
```

## 7. Family PRM: the one primitive

`hashtrinity::Table` is the Rust rung of the proven hashmap trinity
(`HashTrinityCore.lean`). It is the only key-value, membership, counter,
and grouping store. The `Table` has four faces and `FoldExt` adds five
collectors. The rule exists so every crate shares one cache-shaped store,
one grow law, and one unsafe invariant.

### PRM-1: Table is the only store

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy, with the regex
gate as fallback.

**Statement:** A crate in scope MUST use `hashtrinity::Table` for every
key-value, membership, counter, and grouping store in `src/`. A crate MUST
NOT use a `std::collections` map or set in `src/`. The one exception is
`hashtrinity` itself, which wraps `HashMap` by design.

**Discussion:** The `Table` stores coordinates and payloads in parallel
arrays. The key (when stored) lives off the hot path. A probe scans a
tight coordinate line. A `HashMap` in the same crate creates a second
cache shape and a second grow law. The cost is real. We measured a
Regen-keyed table built from empty at 40 times slower than a sized build.

The primary enforcement is the Clippy lint `clippy::disallowed_types`
with the std map and set names on the denylist. The regex gate
`scripts/check-trinity.sh` is the fallback for the syndesi `loop_*`
facades and for crates that run before the Clippy denylist lands.

**Example (FAIL):**

```rust
let mut seen = HashMap::<String, u32>::new();
for k in keys {
    *seen.entry(k).or_insert(0) += 1;
}
```

**Example (PASS):**

```rust
let seen: Table<String, u32> = keys.into_iter().count_by(|k| k);
```

**Verification:** PASS: `cargo clippy` with `disallowed_types` exits 0,
and `scripts/check-trinity.sh` exits 0. FAIL: either gate reports a std
map or set in `src/`.

### PRM-2: Collectors replace loops

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** A crate MUST build a table from an iterator with a
`FoldExt` collector. The collector MUST be `count_by`, `index_by`,
`group_by`, `set_by`, or `fold_table`. A crate MUST NOT write the
`entry().or_insert()` loop by hand.

**Discussion:** Each collector pre-sizes from `size_hint`. A sized source
builds in one allocation. The hand loop re-folds every key at each
doubling for byte keys. The collector compiles to the same `entry()` as
the hand loop. The rule costs nothing at runtime.

The enforcement is `clippy::disallowed_methods` with `HashMap::entry`,
`HashMap::insert`, and the `or_insert` family on the denylist. The deny
list is the rule, and the rule is mechanical.

**Example (FAIL):**

```rust
let mut m = Table::new();
for x in items {
    let k = key(x);
    let v = m.get(&k).unwrap_or(0) + 1;
    m.put(k, v);
}
```

**Example (PASS):**

```rust
let m: Table<K, i64> = items.into_iter().count_by(|x| key(x));
```

**Verification:** PASS: `cargo clippy` with `disallowed_methods` exits 0.
FAIL: the lint reports a banned method.

### PRM-3: Face matching

**Class:** mandatory. **Profile:** L1. **Engine:** review.

**Statement:** A crate MUST match the operation to the face. Use `put` and
`get` for last-write key-value. Use `mark` and `has` for membership. Use
`add`, `count`, or `accumulate` for counters and monoid folds. Use `push`
and `neighbors` for adjacency and grouping.

**Discussion:** The four faces map to the four concerns of a contact. A
mixed face, for example a counter built from `put`, loses the fused fast
path and the streaming law. The face is part of the meaning.

**Example (FAIL):**

```rust
let mut freq = Table::<K, u64>::new();
for x in items {
    let c = freq.get(&x).unwrap_or(0);
    freq.put(x, c + 1);
}
```

**Example (PASS):**

```rust
let freq = items.into_iter().count_by(|x| x);
```

**Verification:** PASS: the review finds the face that matches the
operation. FAIL: a counter uses `put`, or a membership set uses `put` with
`bool`.

### PRM-4: Fuse for commutative merges

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** A crate MUST combine two tables with `Table::fuse` when the
merge is commutative. A non-commutative combine MUST use `insert_with` and
MUST state the order in a comment.

**Discussion:** `fuse` is the parallel and streaming combine. It is the
encirclement reduce made local. A commutative face has no order, so the
fused result has no dependence on schedule. That is the property that
makes the parallel reduce legal.

**Example (FAIL):**

```rust
let mut out = a;
for (k, v) in b.iter() {
    out.put(k, v);
}
```

**Example (PASS):**

```rust
let out = a.fuse(b); // commutative counter faces
```

**Verification:** PASS: the review finds `fuse` for commutative merges and
an ordered comment for non-commutative merges. FAIL: a commutative merge
runs as a loop, or a non-commutative merge uses `fuse`.

### PRM-5: CoordMap capacity discipline

**Class:** conditional, when the key is a `Regen` coordinate key.
**Profile:** L2. **Engine:** review.

**Statement:** A `CoordMap` build from a sized source MUST use
`coordinate_with_capacity`. A crate MUST NOT build a Regen-keyed table
from empty when the source size is known.

**Discussion:** A Regen key regenerates from the address, so there is no
key array. Growing from empty re-probes every live key at each doubling,
with no cached hash. We measured 34.9 seconds against 0.8 seconds on a
million-key fold of ETTh1 at horizon 192. The capacity call is the fix.

**Example (FAIL):**

```rust
let mut m = CoordMap::<u64, Stat>::new();
for (k, v) in rows {
    m.add(k, v);
}
```

**Example (PASS):**

```rust
let mut m = CoordMap::<u64, Stat>::coordinate_with_capacity(rows.len());
for (k, v) in rows {
    m.add(k, v);
}
```

**Verification:** PASS: every sized `CoordMap` build calls
`coordinate_with_capacity`. FAIL: a sized build starts from `new` or
`coordinate`.

### PRM-6: Queue exemption

**Class:** conditional, when the operation needs an ordered semantic.
**Profile:** L1. **Engine:** structural query.

**Statement:** An ordered-queue semantic (FIFO order, BFS order) MAY use
`VecDeque` or `BinaryHeap`. The line MUST carry
`// LOOP-EXEMPT: <reason>`. The reason MUST name the ordering that the
four faces do not cover.

**Discussion:** The four faces do not cover ordering. A queue is not a
lookup. The annotation is the contract that says so. The checker reads
the annotation, and the reviewer reads the reason. The structural query
enforces the co-location of the annotation and the banned type.

**Example (FAIL):**

```rust
let mut q = VecDeque::new();
q.push_back(x);
```

**Example (PASS):**

```rust
let mut q = VecDeque::new(); // LOOP-EXEMPT: FIFO order, not a keyed lookup
q.push_back(x);
```

**Verification:** PASS: the Tree-sitter query finds the annotation on the
same line as the banned type, and the reason names an ordering. FAIL: the
annotation is missing, on another line, or names a lookup.

### PRM-7: The trinity gate

**Class:** mandatory. **Profile:** L1. **Engine:** CI.

**Statement:** `scripts/check-trinity.sh` MUST pass before commit. The
gate MUST run in CI as the fallback for crates without the Clippy
denylist.

**Discussion:** The script scans the `src/` of scope crates for std maps.
It is the mechanical enforcement of family PRM for the syndesi `loop_*`
facades and for the pre-ENF window. A crate with un-annotated debt is a
crate with a failing gate. `sangorm` is the known debt: two un-annotated
`HashMap<TypeId, ...>` sites in `lib.rs`. The debt is tracked, not
hidden.

**Verification:** PASS: the script exits 0 in CI. FAIL: the script exits
nonzero, or CI does not run it.

## 8. Family BND: the friction contract

The threat model is not a checklist. It is an emergent property of a
contact (`ThreatModel.lean`). A contact is secure when it intertwines with
the domain law. A threat is a cell where the contact fails to intertwine.
Security is the absence of the flaw, decided by an equation
(`secure_iff_no_threat`).

The universal form is `UniversalThreat.lean`. A law is the only
per-domain parameter. An injection, a buffer overflow, a typo, and a
grammar error are one object: friction against a law. This family makes
that object the shape of every boundary in Rust.

### BND-1: The law shape

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** Every boundary MUST define its law as a pure predicate. A
per-atom law MUST have the shape `fn(&Atom) -> bool`. A per-cell law MUST
have the shape `fn(&Atom, &Atom) -> bool`. The buffer bound, the injection
marker set, the vocabulary, the grammar, and the schema MUST be one of
these two shapes.

**Discussion:** The per-atom law is the diagonal of the per-cell law. A
marker set, a buffer bound, and a vocabulary are per-atom. A grammar rule
is per-cell, because the rule lives between tokens. The law is a type and
a predicate, never a code path.

**Example (FAIL):**

```rust
fn validate_frame(f: &Frame) -> Result<(), Error> {
    if f.len() > 4096 { return Err(Error::TooLong); }
    if f.header().opcode == Opcode::Exec { /* special case */ }
    Ok(())
}
```

**Example (PASS):**

```rust
struct FrameLaw;
impl FrameLaw {
    fn valid(&self, b: u8) -> bool { !b"<>;&'\"".contains(&b) }
}
```

**Verification:** PASS: the review finds the law as one predicate of one
shape. FAIL: the review finds a validation function with branches or a
special case.

### BND-2: One law per domain

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** A law MUST be the only per-domain parameter. A per-format
code path, a per-parser branch, or a keyword match is a violation. The
domain enters only as the law.

**Discussion:** A parser is a per-format branch. The universal move is one
encoder over bytes, with the domain as the law. An "English parser" and a
"JSON parser" are the same object at different laws. Translation is
rotation, never reparsing.

**Example (FAIL):**

```rust
if kind == "json" { parse_json(bytes) }
else if kind == "csv" { parse_csv(bytes) }
else if kind == "msgpack" { parse_msgpack(bytes) }
```

**Example (PASS):**

```rust
let law = schema_law_for(kind); // the law, as data
let ok = law.frictionless(bytes);
```

**Verification:** PASS: the review finds one ingestion path and a law
selected as data. FAIL: the review finds a dispatch tree over formats.

### BND-3: Decidable law

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** A law MUST be decidable. A law that cannot decide is not a
law. The probe MUST run at contact time.

**Discussion:** The detector is the round-trip. If the law needs a sweep
or a protocol, the probe is not O(1) and the admission model fails.
Context calls are the deployment boundary, named as such, never hidden
inside the law.

**Verification:** PASS: the review finds the probe total and O(1) per
cell. FAIL: the probe scans, negotiates, or blocks.

### BND-4: Probe before fuse

**Class:** mandatory. **Profile:** L2. **Engine:** structural query and
test.

**Statement:** A contact MUST pass the law probe before its data enters a
state merge. A contact MUST NOT merge first and validate after. A rejected
contact MUST NOT leave a partial merge.

**Discussion:** The OS admits a secure contact and carries the Term
losslessly (`os_secure_contact`). It zones a friction contact at the
boundary (`os_threat_detected`). A merge that starts before the probe is a
contact that reached the null cone. There is no third state: admit whole
or reject whole.

The structural query detects a `merge` (or `put`, `add`, `push`) call that
precedes a probe call in the same block. The property test asserts the
admit-or-reject invariant.

**Example (FAIL):**

```rust
state.merge(&payload);             // the data is in
if !law.frictionless(&payload) {   // the check comes late
    state.rollback();              // the third state
}
```

**Example (PASS):**

```rust
if !law.frictionless(&payload) {
    return Err(Reject { cell: law.cell(&payload) });
}
state.merge(&payload);             // admit only the legal
```

**Verification:** PASS: the Tree-sitter query finds the probe as the first
read of the payload in the block, and no rollback exists. FAIL: a merge
precedes the probe, or a rollback exists.

### BND-5: One-cell detection

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** The probe MUST be decided at the one cell. For a per-atom
law, the cell is the atom. For a per-cell law, the cell is the adjacent
pair. A crate MUST NOT re-scan stored state to admit a contact.

**Discussion:** A threat is witnessed at one cell
(`secure_decided_at_one_cell`, `threat_detected_at_one_cell`). The runtime
reads each flaw at its own coordinate. The streaming law forbids the cold
full re-scan: certify the rest state once, then read each flaw at its own
cell. The proof licenses never re-scanning.

**Example (FAIL):**

```rust
// re-validate the whole store at every contact
let ok = store.iter().all(|row| law.valid(row));
```

**Example (PASS):**

```rust
// the certified floor stands; the contact probe is one cell
if !law.valid(atom) { return Err(Reject { cell: atom }); }
```

**Verification:** PASS: the admission path touches one cell. FAIL: the
admission path iterates the store or sweeps a range.

### BND-6: Normalize is the fix

**Class:** mandatory. **Profile:** L2. **Engine:** property test.

**Statement:** A fix MUST filter to the legal atoms and legal adjacencies.
A fix MUST be the identity on legal input. A fix MUST produce legal output
for every input.

**Discussion:** The fix is the escape homomorphism over the law
(`normalize`). It closes, it is safe on clean input, and it is a
frictionless wire (`normalize_closes`, `normalize_safe`,
`normalize_is_frictionless_wire`). A sanitizer that rewrites meaning is a
second law. A filter is the one law.

**Example (FAIL):**

```rust
fn sanitize(s: &str) -> String {
    s.replace("DROP", "deleted") // rewrites meaning
}
```

**Example (PASS):**

```rust
fn normalize(law: &Law, s: Vec<Atom>) -> Vec<Atom> {
    let out: Vec<Atom> = s.into_iter().filter(|a| law.valid(a)).collect();
    debug_assert!(out.iter().all(|a| law.valid(a))); // closure
    out
}
```

**Verification:** PASS: the fix is a filter, and the tests prove identity
on clean input and closure on all input. FAIL: the fix rewrites a value,
or the closure test does not exist.

### BND-7: Sovereignty containment

**Class:** mandatory. **Profile:** L2. **Engine:** Clippy and review.

**Statement:** A component MUST depend only on its own projection. A crate
MUST NOT hold global mutable state that carries a cross-coordinate term.

**Discussion:** A malicious member cannot move a sovereign member, because
no cross-coordinate term exists in the merge (`os_threat_contained`).
Isolation is the algebra, not a firewall. A `static mut` or a `OnceLock`
of shared mutable state is a cross-coordinate wire. The state of a member
is its own projection, and nothing else.

The enforcement is `clippy::disallowed_types` with `std::sync::OnceLock`
on the denylist where the crate owns no cross-coordinate API, plus a
review for the crate-local cases. `static mut` is forbidden by edition
2024 and by the `static_mut_refs` lint.

**Example (FAIL):**

```rust
static SESSIONS: OnceLock<Mutex<Table<String, Session>>> = OnceLock::new();
```

**Example (PASS):**

```rust
struct Tenant { sessions: Table<String, Session> } // per-tenant projection
```

**Verification:** PASS: the review finds no global mutable state, and each
component owns its projection. FAIL: a global mutable store exists, or one
component reads another projection.

### BND-8: Encirclement monitoring

**Class:** mandatory. **Profile:** L2. **Engine:** property test.

**Statement:** Every node MUST expose a security residual, a number at
least 0, where 0 means the node is secure. The aggregate over the web MUST
be one parallel reduce. The aggregate is 0 if and only if every node is 0
(`os_secure_iff_encircled`).

**Discussion:** The monitor reads the whole security state in one
schedule-free reduce. A residual is a count of friction cells, or a
redundancy figure, never a Boolean. The reduce is the encircle law: the
floor is certified once, each flaw is read at its own coordinate, and the
web is never re-scanned.

**Example (FAIL):**

```rust
for node in nodes { check_secure(node); } // sequential sweep
```

**Example (PASS):**

```rust
let total: i64 = nodes.par_iter().map(|n| n.residual()).sum();
debug_assert!(total >= 0);
// total == 0 iff every node is secure
```

**Verification:** PASS: the aggregate is one parallel reduce and the zero
iff property is a test. FAIL: the aggregate is a sweep, or a node reports
a Boolean.

### BND-9: Reseed recovery

**Class:** mandatory. **Profile:** L2. **Engine:** test.

**Statement:** Every state MUST be reconstructible from a seed. Any single
survivor MUST regrow the whole (`os_recovers`). The recovery path MUST
run in the test suite.

**Discussion:** The worst a threat can do is annihilate nodes. The seed
survives, and one survivor regrows the whole. Recovery is a property of
the state layout, not a backup job. If the seed is not in the repo and the
recovery is not a test, the property is a wish.

**Example (FAIL):**

```rust
// recovery code exists, no test ever runs it
fn recover(_seed: &[u8]) -> State { todo!() }
```

**Example (PASS):**

```rust
#[test]
fn reseed_round_trip() {
    let seed = State::seed();
    let survivor = State::from_seed(&seed);
    assert_eq!(survivor, State::boot_from_seed(seed));
}
```

**Verification:** PASS: a test regrows a state from a seed and compares to
the source. FAIL: no seed, or no recovery test.

### BND-10: The four runtime tests

**Class:** mandatory. **Profile:** L2. **Engine:** property test.

**Statement:** Every boundary MUST carry four tests. The detector test:
bad input fails the probe at the one cell. The round-trip test:
frictionless holds if and only if normalize is the identity
(`frictionless_iff_normalize_id`). The closure test: the fixed output
always passes the law. The safety test: the fix is the identity on clean
input.

**Discussion:** The four tests are the four properties of the threat
triple, made executable. A boundary without the four is a boundary without
a contract. The tests are the evidence for Annex A.

**Verification:** PASS: the four tests exist and pass for every boundary.
FAIL: any of the four is missing, or a boundary has no tests.

## 9. Family ENF: enforcement and static analysis

This family is the static layer. It names the engines and the gates. A
control in another family names its engine, and this family makes the
engine run. The family is normative at profile L2 and above.

### ENF-1: The Clippy denylist

**Class:** mandatory. **Profile:** L2. **Engine:** Clippy.

**Statement:** A crate at profile L2 or above MUST configure
`clippy::disallowed_types` with the std map and set types on the
denylist, and `clippy::disallowed_methods` with the `entry` and
`or_insert` family on the denylist. The denylist MUST be the
`clippy.toml` at the workspace root.

**Discussion:** Clippy sees the type and the method. It has no false
positives on a well-formed denylist. It is the primary enforcement of
PRM-1 and PRM-2. The regex gate is the fallback. When the two disagree,
Clippy is the source of truth.

**Example (FAIL):** a crate with no `clippy.toml`, or a `clippy.toml`
without the std map types.

**Example (PASS):**

```toml
# clippy.toml
disallowed-types = [
    { path = "std::collections::HashMap", reason = "use hashtrinity::Table" },
    { path = "std::collections::HashSet", reason = "use Table<_, bool>" },
    { path = "std::collections::BTreeMap", reason = "use hashtrinity::Table" },
    { path = "std::collections::BTreeSet", reason = "use Table<_, bool>" },
]
disallowed-methods = [
    { path = "std::collections::HashMap::entry", reason = "use a FoldExt collector" },
]
```

**Verification:** PASS: `cargo clippy` exits 0 with the denylist. FAIL:
the denylist is absent, or a denied type or method appears.

### ENF-2: The restriction lint set

**Class:** mandatory. **Profile:** L2. **Engine:** Clippy.

**Statement:** A crate MUST deny a named set of Clippy restriction lints.
The set is `as_conversions`, `arithmetic_side_effects`, `unwrap_used`,
`expect_used`, `missing_safety_doc`, `missing_panics_doc`, and
`allow_attributes_without_reason`. The crate MUST NOT deny the whole
`restriction` group.

**Discussion:** The restriction lints enforce PAN-1 to PAN-4 and UNS-3
mechanically. A blanket deny of the `restriction` group is forbidden by
the `blanket_clippy_restriction_lints` lint, because the group contains
contradictions. Name the lints.

**Example (FAIL):**

```rust
#![deny(clippy::restriction)] // the blanket deny
```

**Example (PASS):**

```rust
#![deny(
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::missing_safety_doc,
    clippy::allow_attributes_without_reason,
)]
```

**Verification:** PASS: `cargo clippy` exits 0 with the named set, and no
blanket deny exists. FAIL: a named lint is absent, or a blanket deny
exists.

### ENF-3: The structural query suite

**Class:** mandatory. **Profile:** L2. **Engine:** Tree-sitter.

**Statement:** A crate at profile L2 or above MUST run the Tree-sitter
query suite on every `src/` file. The suite lives in
`scripts/policy/*.scm`, version-pinned to a tree-sitter-rust tag. The
suite enforces the co-location rules in clause 5.2.

**Discussion:** The suite covers the rules Clippy cannot express. The four
core queries are listed in Annex D. A query returns the node and the rule
ID. A crate passes when every query returns zero matches outside a named
suppression.

**Verification:** PASS: `scripts/policy-check.sh` exits 0. FAIL: a query
returns a match outside a suppression.

### ENF-4: Suppression format

**Class:** mandatory. **Profile:** L2. **Engine:** structural query.

**Statement:** A suppression MUST sit on the same line as the defect it
suppresses. A suppression MUST name the rule ID and the reason. The format
is `// RULE-ID: <reason>`, except `LOOP-EXEMPT` for the queue rule.

**Discussion:** Co-location is the rule a regex cannot enforce. A
suppression on a different line, or a suppression without a reason, is no
suppression. The Tree-sitter query reads the comment node adjacent to the
defect node.

**Example (FAIL):**

```rust
// LOOP-EXEMPT: FIFO order  (on the line above, not co-located)
let mut q = VecDeque::new();
```

**Example (PASS):**

```rust
let mut q = VecDeque::new(); // LOOP-EXEMPT: FIFO order
```

**Verification:** PASS: every suppression is co-located and named. FAIL: a
suppression is on another line, or a suppression has no reason.

### ENF-5: SARIF output

**Class:** mandatory. **Profile:** L3. **Engine:** all static gates.

**Statement:** Every static gate MUST emit SARIF for CI. A SARIF run has
one rule ID per defect and one location per match.

**Discussion:** SARIF is the interchange format. A merge gate that
aggregates Clippy, the query suite, and the regex gate needs one format.
The SARIF run is the evidence for the conformance report.

**Verification:** PASS: each static gate emits a SARIF file, and the CI
step uploads it. FAIL: a gate emits no SARIF, or the run has no rule ID.

### ENF-6: Fixture tests for the queries

**Class:** mandatory. **Profile:** L2. **Engine:** property test.

**Statement:** Every Tree-sitter query MUST have a fixture pair: one file
that fires the query and one file that does not. The fixture test asserts
the count.

**Discussion:** A query without a fixture is a claim without a law. The
fixture pair is the detector test and the clean test for the query itself.
The fixtures live beside the query, and the test runner runs them.

**Verification:** PASS: every query has a firing fixture and a clean
fixture, and the test runner passes. FAIL: a query has no fixture, or the
fixture count is wrong.

### ENF-7: The parser error policy

**Class:** mandatory. **Profile:** L2. **Engine:** structural query.

**Statement:** A file with Tree-sitter error nodes MUST fail the gate. The
gate MUST NOT run policy queries on a file that did not parse. The gate
MUST report the error node as a defect.

**Discussion:** A policy query over error nodes produces false negatives,
because the structure is partial. A file that does not parse is a defect
of its own. The gate stops at the first error node.

**Verification:** PASS: the gate reports zero error nodes, then runs the
queries. FAIL: the gate runs queries on error nodes, or it ignores an
error node.

## 10. Family UNS: the unsafe cut

Rust removes whole classes of memory faults by construction. The unsafe
keyword reopens them. ANSSI gives the rule. Bound the unsafe. State its
invariant. Keep the safe surface pure. The `Table` is the model. Every
unsafe block in it rests on one invariant: `vals[i]` and `keys[i]` are
initialized if and only if `coords[i]` is live. Every write upholds it.

### UNS-1: One named place

**Class:** mandatory. **Profile:** L1. **Engine:** review.

**Statement:** Unsafe code MUST live in one named place per crate. The
named places are `hashtrinity` itself and one FFI cut per boundary. A
crate MUST NOT scatter unsafe through business code.

**Discussion:** A named place is reviewable. A scattered unsafe block is a
threat without a witness. The count of unsafe blocks in a crate is a
number the crate owns. The number goes down, never silently up.

**Example (FAIL):**

```rust
fn hot_path(ptr: *const u8) -> u8 { unsafe { *ptr } } // in business code
```

**Example (PASS):**

```rust
// unsafe lives in the cut module, behind a safe API
mod cut { pub fn read(ptr: *const u8) -> u8 { unsafe { *ptr } } }
```

**Verification:** PASS: the review finds unsafe only in the named places.
FAIL: an unsafe block appears outside the named places.

### UNS-2: One invariant per block

**Class:** mandatory. **Profile:** L1. **Engine:** structural query.

**Statement:** Every unsafe block MUST state its invariant in a `SAFETY`
comment. The comment MUST sit above the block. The invariant MUST be
upheld by every write path and checked by every read path that relies on
it.

**Discussion:** "Live coord means initialized value" is the model. A block
without an invariant is a claim without a law. A block with two invariants
is a block to split. The comment is part of the code, and the structural
query enforces the co-location.

**Example (FAIL):**

```rust
unsafe { v.assume_init_ref() } // why is this safe?
```

**Example (PASS):**

```rust
// SAFETY: the invariant — live coord means initialized value.
// Every write keeps coords[i] live only when vals[i] is set.
unsafe { v.assume_init_ref() }
```

**Verification:** PASS: every unsafe block has a `SAFETY` comment above it
naming one invariant, and the write paths uphold it. FAIL: a block has no
invariant, the comment is not adjacent, or the invariant is not enforced
on write.

### UNS-3: Lints denied

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** A crate with unsafe code MUST deny
`clippy::missing_safety_doc`. A crate with unsafe code MUST deny
`unsafe_op_in_unsafe_fn`.

**Discussion:** The first lint forces every unsafe function to document its
contract. The second forces the unsafe inside an unsafe function to
declare itself. Both are the ANSSI rule made mechanical. See ENF-2.

**Example (FAIL):**

```rust
#![allow(unsafe_op_in_unsafe_fn)]
```

**Example (PASS):**

```rust
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::missing_safety_doc)]
```

**Verification:** PASS: the crate denies both lints, and the build is
clean. FAIL: either lint is allowed, or the build warns.

### UNS-4: Safe facade

**Class:** mandatory. **Profile:** L1. **Engine:** structural query.

**Statement:** Unsafe code MUST be wrapped in a safe API. The safe API
MUST apply the boundary law before entry. A raw pointer MUST NOT cross the
facade. A `MaybeUninit` MUST NOT appear in a public signature.

**Discussion:** The facade is the law, and the unsafe core is the cell.
The frictionless wire is the facade that keeps the core legal. A public
function that takes a raw pointer is a contact without a probe.

**Example (FAIL):**

```rust
pub fn poke(ptr: *const u8) -> u8; // raw pointer in a public API
```

**Example (PASS):**

```rust
pub fn read_slot(&self, i: usize) -> &V {
    assert!(is_live(self.coords[i]), "live coord");
    // SAFETY: live coord means initialized value
    unsafe { self.vals[i].assume_init_ref() }
}
```

**Verification:** PASS: every unsafe block sits behind a safe entry that
checks the law or invariant. FAIL: a raw pointer or a `MaybeUninit`
appears in a public signature.

### UNS-5: FFI cut discipline

**Class:** conditional, when the crate has an FFI boundary. **Profile:**
L1. **Engine:** structural query.

**Statement:** An FFI boundary MUST pass through one extern module, the
syscall cut. Lengths MUST cross as checked `usize` and count fields. The
cut MUST NOT accept unsized or unvalidated slices. Raw pointers MUST NOT
cross the cut into a public safe API.

**Discussion:** The syscall cut is the one cut into the metal. A length is
a buffer bound, and the buffer bound is a law
(`buffer_overflow_is_friction`). A count that the cut does not check is a
flaw waiting for a cell. The `pread` binding in
`native/sanguine_syscall.c` is the model: count bytes at an offset, with
the bounds checked at the cut.

**Example (FAIL):**

```rust
extern "C" { fn memcpy_out(dst: *mut u8, len: usize); } // len unchecked
```

**Example (PASS):**

```rust
extern "C" { fn read_at(fd: c_int, buf: *mut u8, count: usize, off: i64) -> isize; }

pub fn read_at_safe(&mut self, buf: &mut [u8], off: u64) -> io::Result<usize> {
    let count = usize::try_from(buf.len()).map_err(|_| io::Error::other("len"))?;
    if off.checked_add(count as u64).is_none() { return Err(io::Error::other("off")); }
    unsafe { read_at(self.fd, buf.as_mut_ptr(), count, off as i64) }
}
```

**Verification:** PASS: one extern module per boundary, checked lengths,
and no raw pointer in the safe API. FAIL: a second extern block, or a raw
slice crosses the cut.

### UNS-6: No unsafe to route around a primitive

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** A crate MUST NOT add an unsafe block to route around a
missing primitive. A crate MUST stand the primitive at the cut, or use the
safe path.

**Discussion:** The gap is the legacy tool, never a constraint. When Lean
lacks a primitive, the move is to define it at the cut. When Rust lacks a
shape, the move is the same. An unsafe approximation is the fear-as-wall
error.

**Example (FAIL):**

```rust
unsafe { std::mem::transmute::<u64, f64>(bits) } // routing around a parse
```

**Example (PASS):**

```rust
let v = f64::from_bits(bits); // the safe primitive exists
```

**Verification:** PASS: the review finds the missing primitive stood at
the cut or a safe equivalent used. FAIL: an unsafe block replaces a safe
standard primitive.

## 11. Family SUP: supply chain and crypto integrity

The ISM of ASD demands memory-safe code, supply chain integrity, and
cryptographic integrity. The language choice is made. The rest is process.

### SUP-1: Lockfile committed

**Class:** mandatory. **Profile:** L1. **Engine:** git.

**Statement:** `Cargo.lock` MUST be committed. A dependency MUST be pinned
by the lockfile and by `deny.toml`.

**Discussion:** A reproducible build is a build. A floating dependency is
a contact without a probe. The lockfile is the law of the supply chain.

**Verification:** PASS: `Cargo.lock` is in git and CI builds from it. FAIL:
the lockfile is ignored, or CI resolves at build time.

### SUP-2: Cargo deny gate

**Class:** mandatory. **Profile:** L1. **Engine:** CI.

**Statement:** `deny.toml` MUST pass `cargo deny check` in CI. The gate
MUST cover advisories, licenses, and sources.

**Discussion:** The gate is the supply chain probe. An advisory is a flaw
with a known cell. A license is a legal law. A source outside the
allowlist is an unknown contact. hosting-runtime and syndesi both carry
`deny.toml`. The gate is not optional on either.

**Verification:** PASS: `cargo deny check` exits 0 in CI. FAIL: the
command fails, or CI does not run it.

### SUP-3: Toolchain pinned

**Class:** mandatory. **Profile:** L1. **Engine:** git.

**Statement:** The toolchain MUST be pinned in `rust-toolchain.toml`. The
pin MUST include the components the crate needs.

**Discussion:** A spec must bind versions. The compiler is part of the
build. A pin is the one line that makes the build a law instead of a
suggestion. hosting-runtime pins channel `1.88` with rustfmt and clippy.

**Verification:** PASS: `rust-toolchain.toml` exists and the build uses
it. FAIL: the file is absent or ignored.

### SUP-4: ISA floor

**Class:** mandatory. **Profile:** L2. **Engine:** build.

**Statement:** The ISA floor MUST be x86-64-v3, set in
`.cargo/config.toml`. Code MAY assume the floor. Code MUST NOT assume
anything above it.

**Discussion:** The floor is the CPU analog of the GPU restricting to
DP4A. It fixes the instruction set for measurement and for the song twin.
A feature above the floor does not build on the floor, so it does not
ship.

**Verification:** PASS: `.cargo/config.toml` sets x86-64-v3 and the build
runs on it. FAIL: the floor is absent, or code uses an instruction above
the floor.

### SUP-5: Proven or vetted crypto

**Class:** conditional, when the crate touches cryptography. **Profile:**
L3. **Engine:** review.

**Statement:** A crate MUST NOT add a cryptographic primitive unless the
primitive is a proven fold or sang primitive, or a vetted crate on the
allowlist.

**Discussion:** New crypto is a contract with the proofs, not a shopping
decision. A primitive with a proof rung has a law. A crate from the
allowlist has a supply chain law. A copy from a blog has neither. The
integrity of the codec is the integrity of the data.

**Example (FAIL):**

```rust
// a hand-rolled keystream from a blog
fn mix(key: u32, c: u8) -> u8 { (c ^ (key >> 16) as u8).wrapping_add(7) }
```

**Example (PASS):**

```rust
// the proven codec face of hashtrinity
let enc = Codec::new(&key); // derived from the corpus, measured, gated
```

**Verification:** PASS: every crypto primitive is a fold or sang primitive
or an allowlisted crate. FAIL: a hand-rolled or unlisted primitive
appears.

### SUP-6: Secret hygiene

**Class:** mandatory. **Profile:** L1. **Engine:** test.

**Statement:** Secrets and key material MUST NOT enter logs, metrics, or
error messages. Key material MUST be zeroized on drop. A test MUST assert
that debug output carries no secret.

**Discussion:** A secret in a log is a flaw at the log cell. The debug
format of a type is a contact, so the law applies. Zeroize on drop is the
normalize that runs even on error paths.

**Example (FAIL):**

```rust
log::info!("connecting as {}", token); // token in a log
```

**Example (PASS):**

```rust
struct Credential(CryptoBytes);
impl Drop for Credential {
    fn drop(&mut self) { self.0.zeroize(); }
}
impl fmt::Debug for Credential { fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "Credential(redacted)") } }
```

**Verification:** PASS: the secret type has a redacted Debug and a zeroize
drop, and the test proves it. FAIL: a secret appears in a log line, or the
Debug shows the value.

### SUP-7: Wire validation

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** A crate MUST NOT send a contact to a network peer until the
law probe passes. Every peer frame is a contact.

**Discussion:** The wire is a boundary. A frame is a contact. The probe
runs before the send, exactly as it runs before the merge. An unprobed
send is a threat on the wire.

**Verification:** PASS: the send path probes the frame law before the
write. FAIL: a frame leaves without a probe.

## 12. Family PAN: panics and bounds

A panic is the null cell. Division by zero is the singular act of Non-Being.
A process that panics on input has an irreversible fault. NIST reads the
ownership model as the structural fix for memory faults. The remaining work
is the logical fault: the overflow, the unwrap, the narrowing cast. The
buffer bound is a law (`buffer_overflow_is_friction`).

### PAN-1: No panic on input

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy and fuzz.

**Statement:** Code MUST NOT panic on external input. A panic reached from
input is a bug. The panic site is a threat witness.

**Discussion:** A contact that reaches a panic has passed the probe and
failed the merge. The flaw was at the probe. The fix is the law, not the
`catch_unwind`. The enforcement is `clippy::unwrap_used` and
`clippy::expect_used`, plus a fuzz run on the contact.

**Example (FAIL):**

```rust
let n = s.parse::<u32>().unwrap(); // panic on a bad frame
```

**Example (PASS):**

```rust
let n = s.parse::<u32>().map_err(|_| Reject { cell: Atom(s) })?;
```

**Verification:** PASS: the review finds no input-driven panic, and the
fuzz run is clean. FAIL: a parse or decode path unwraps, or fuzzing finds
a panic.

### PAN-2: Checked narrowing

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** A narrowing cast MUST use `try_from` or an explicit bounds
check. A bare `as` cast that can truncate MUST NOT pass review.

**Discussion:** A cast is a buffer bound. `as` is the bound with the check
removed. The try_from form names the law and the failure cell. The
enforcement is `clippy::as_conversions`.

**Example (FAIL):**

```rust
let b = x as u8; // truncates silently
```

**Example (PASS):**

```rust
let b = u8::try_from(x).map_err(|_| Reject { cell: x })?;
```

**Verification:** PASS: `cargo clippy` with `as_conversions` exits 0, or
every `as` has a law comment. FAIL: a truncating cast exists without a
comment.

### PAN-3: Explicit overflow

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** Arithmetic at a boundary MUST use checked, saturating, or
wrapping operations, named explicitly. The unchecked form MUST carry a
comment that names the law that proves it safe.

**Discussion:** An overflow is an injection into the contact (Axiom V).
The checked form is the probe. The named form is the law. A silent `+` at
a boundary is a flaw with no witness. The enforcement is
`clippy::arithmetic_side_effects`.

**Example (FAIL):**

```rust
let total = count + delta; // silent overflow at the boundary
```

**Example (PASS):**

```rust
let total = count.checked_add(delta).ok_or(Error::Overflow)?;
```

**Verification:** PASS: `cargo clippy` with `arithmetic_side_effects` exits
0. FAIL: an unchecked operation appears at a boundary without a comment.

### PAN-4: Justified unwrap

**Class:** mandatory. **Profile:** L1. **Engine:** Clippy.

**Statement:** `unwrap` and `expect` MUST appear only where a law or an
invariant proves the value present. Every `unwrap` MUST carry the proof in
a comment on the same line.

**Discussion:** An unwrap is a claim. The claim needs a law. The law
comment is the evidence, and the review is the gate. The enforcement is
`clippy::unwrap_used` with an allow on the lines that carry the proof.

**Example (FAIL):**

```rust
let v = slots.get(i).unwrap(); // why?
```

**Example (PASS):**

```rust
let v = slots.get(i).unwrap(); // law: i < len, set by the probe above
```

**Verification:** PASS: every unwrap names its law or invariant. FAIL: an
unwrap has no proof comment.

### PAN-5: Type-system races

**Class:** mandatory. **Profile:** L1. **Engine:** test.

**Statement:** Data-race freedom MUST come from the type system. `Send`
and `Sync` MUST be the mechanism. A crate MUST NOT share interior
mutability across a sovereignty boundary.

**Discussion:** NIST reads the ownership model as the structural fix. A
race is a cross-coordinate wire, and sovereignty forbids it
(`os_threat_contained`). The type system is the compile-time probe. The
ThreadSanitizer run is the runtime probe.

**Example (FAIL):**

```rust
static COUNTER: AtomicU64 = AtomicU64::new(0); // shared across tenants
```

**Example (PASS):**

```rust
struct Tenant { counter: u64 } // owned by the projection
```

**Verification:** PASS: the review finds no shared mutable state across a
boundary, and the ThreadSanitizer run is clean. FAIL: shared interior
mutability crosses a sovereignty boundary.

## 13. Family OPS: hosting-runtime operations

The hosting-runtime crates run deployments. A deployment is a contact
between the spec and the target. This family makes the friction contract
physical in operations.

### OPS-1: Immutable deployment record

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** A deployment MUST be recorded in an immutable record before
the target changes. The record MUST be append-only.

**Discussion:** `deployment-records` is the audit trail. The ledger is
append-only because a ledger with edits is a ledger with threats. The
record is the evidence that the contact happened.

**Verification:** PASS: a record exists before the target changes, and the
store rejects edits. FAIL: the target changes before the record, or the
store allows edits.

### OPS-2: Recipe-driven change

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** A target change MUST go through a recipe or a task. A change
without a recipe is a contact without a law.

**Discussion:** The recipe is the law of the deployment. The task is the
cell. A change outside the recipe is a flaw with no witness.

**Verification:** PASS: the change path consumes a recipe or task. FAIL: a
path mutates a target without one.

### OPS-3: Drift reconciliation

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** The drift reconciler MUST bring the target back to the
spec. Drift is friction, and the reconciler is the fix.

**Discussion:** Drift is the target diverging from the law. The reconciler
is normalize over the target. It filters to the legal state, and it is the
identity on a clean target.

**Verification:** PASS: a drift test leaves the target at the spec. FAIL:
drift persists after reconcile, or the reconciler changes a clean target.

### OPS-4: Validate before enqueue

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** An ingestion service (metering, webhook, email) MUST
validate the payload law before it enqueues. The queue is a state merge.

**Discussion:** An unprobed payload in a queue is a threat waiting for a
cell. The probe runs at ingestion, and the queue holds only the legal.

**Verification:** PASS: the ingest path probes the law before the enqueue,
and a bad payload is rejected. FAIL: a payload enqueues before its probe.

### OPS-5: Evidence in the same transaction

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** A compliance evidence record MUST be written at the contact,
in the same transaction as the admission. Evidence written later is a
re-scan, and the streaming law forbids re-scans.

**Discussion:** The record and the admission are one contact. A record
written later is a cold re-scan of a closed event. The same transaction is
the same cell.

**Verification:** PASS: the admission and the evidence commit together.
FAIL: evidence is written in a second step, or the admission can commit
without it.

### OPS-6: Failure records the cell

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** A failure at any step MUST leave the record of the failure.
The record MUST name the cell and the law it violated.

**Discussion:** A failure is a located boundary. A log line that names a
cell is a boundary located. A log line that says "failed" is a wall. The
record is the located boundary, and the next fix starts there.

**Verification:** PASS: the failure record names the cell and the law.
FAIL: a failure path logs without the cell.

## 14. Family MIG: consolidation and migration

syndesi carries the largest migration debt in scope. The work is
mechanical, and the collectors make it safe. This family governs the
consolidation of stores into bedrock and of maps into hashtrinity.

### MIG-1: Collector migration

**Class:** mandatory. **Profile:** L4. **Engine:** Clippy.

**Statement:** Every `entry().or_insert()` loop in syndesi MUST become a
`FoldExt` collector. The collector MUST pre-size from the iterator.

**Discussion:** The collector removes the loop and the doubling re-probes
in one move. The 133 sites across 15 files are the target. The migration
is mechanical, so the parity test carries the review.

**Example (FAIL):**

```rust
let mut m = HashMap::new();
for x in items { *m.entry(k(x)).or_insert(0) += 1; }
```

**Example (PASS):**

```rust
let m = items.into_iter().count_by(|x| k(x));
```

**Verification:** PASS: the count of std maps in syndesi reaches zero, or
every survivor is a LOOP-EXEMPT. FAIL: an un-migrated entry loop remains.

### MIG-2: Exempted genuine patterns

**Class:** mandatory. **Profile:** L4. **Engine:** structural query.

**Statement:** A genuine `&mut` pattern inside a loop MUST stay a loop and
MUST carry `// LOOP-EXEMPT: <reason>`. The migration MUST NOT rename a
genuine pattern.

**Discussion:** The migration is not a mass rename. A pattern that the
four faces do not cover is a pattern to keep, annotated and reviewed. The
annotation is the contract, and the structural query enforces its
co-location.

**Verification:** PASS: every kept loop carries the annotation with a real
reason. FAIL: an annotated loop the collectors do cover, or an
un-annotated loop.

### MIG-3: Bedrock native peers

**Class:** mandatory. **Profile:** L4. **Engine:** build.

**Statement:** The collab feature MUST use the native `PeerId` and
`PeerAddr` of bedrock. New peer identity code MUST go to bedrock, never
back to iroh.

**Discussion:** The iroh types are gone. The migration is done, and the one
real API difference is the peer type. A return to iroh is a step down the
rungs.

**Verification:** PASS: the collab feature compiles against bedrock peer
types, and no iroh type appears. FAIL: an iroh type appears in a new diff.

### MIG-4: Consolidation into bedrock

**Class:** mandatory. **Profile:** L4. **Engine:** review.

**Statement:** New storage code MUST live in `bedrock::iotadb` or
`bedrock::lorelake`. A crate MUST NOT re-create a `iotadb` or `lorelake`
crate.

**Discussion:** The consolidation directive moved the code into bedrock.
The crates are shells no longer. A new shell is a new prison.

**Verification:** PASS: new storage lands in bedrock, and no new shell
crate appears. FAIL: a new crate duplicates a bedrock module.

## 15. Family REG: regression and measurement

A speed claim without a quality column is not a result. A change without a
baseline is a guess. This family makes the regression layer normative on
the sang-codspeed harness. The harness implements the Criterion.rs
statistical engine, stores runs in iotadb, and fires regression alerts
through the bedrock alert engine.

### DEP-1: Dependency sourcing

**Class:** mandatory. **Profile:** L2. **Engine:** build.

**Statement:** Every dependency MUST come from a published source - crates.io by semver, or a git
source at a pinned rev. A `path` dependency MUST NOT leave the repository, MUST NOT be absolute,
and MUST NOT be redirected to a local directory by a `[patch]` section.

**Rationale (incident 2026-11-24).** webtrainer's `.cargo/config.toml` patched `guardfold` and
`modelfold` to `/home/ctown/projects/...`. The workspace built on that laptop and could not build
on the build box at all: `failed to read /home/ctown/projects/guardfold/Cargo.toml`, `exit 101`.
The crate graph was a property of one machine, and nothing in the toolchain said so.

**Enforcement:** `scripts/check-dep-sourcing.sh` (this repository's copy of the hook) - it fails on
an absolute path, a path that leaves the repository, a dangling path, or a local `[patch]`. Repos
carry the same script at `ci/check-dep-sourcing.sh` and run it as a CI job. A local override belongs
in `.cargo/config.local.toml`, which is never committed.

Sibling `path = "../other-crate"` dependencies inside one repository are ordinary Rust workspace
practice and are permitted.

### REG-1: The benchmark contract

**Class:** mandatory. **Profile:** L3. **Engine:** sang-codspeed.

**Statement:** A crate that ships a hot loop MUST register its benchmarks
with sang-codspeed. Each benchmark MUST carry a name, a binary, and a
quality column. The run MUST store the sample in iotadb.

**Discussion:** The benchmark is a contact between the change and the
target. The name is the cell. The quality column is the law. A benchmark
without a name cannot regress against a baseline. A benchmark without a
quality column is a speed number without a law.

**Example (FAIL):**

```rust
// "our fold is 12x faster" — no benchmark name, no quality column
```

**Example (PASS):**

```rust
// sang-codspeed run ./target/release/freq_bench --binary freq
// stores: name=freq, mean=2.204 bits/byte, top1=0.54
```

**Verification:** PASS: `sang-codspeed run` stores a named run with a
quality column. FAIL: the benchmark is unnamed, or the quality column is
absent.

### REG-2: The baseline law

**Class:** mandatory. **Profile:** L3. **Engine:** sang-codspeed.

**Statement:** A release MUST run its benchmarks against the release
baseline. The baseline is the median of the prior runs of the same
benchmark. The comparison MUST use the Criterion change estimate, not a
single-sample ratio.

**Discussion:** sang-codspeed implements the Welch t-test, the bootstrap
confidence interval, and the four-way `ChangeDecision` (Improved,
Regressed, NonSignificant, ChangedUncertain). A single-sample ratio is a
guess dressed as a number. The change estimate is the law.

**Verification:** PASS: `sang-codspeed compare <base> <head>` reports a
`ChangeDecision` with a confidence interval. FAIL: the comparison uses a
raw ratio, or no decision is recorded.

### REG-3: The regression threshold

**Class:** mandatory. **Profile:** L3. **Engine:** sang-codspeed.

**Statement:** A run more than 10 percent slower than the median baseline
MUST fire a regression alert. The alert MUST route through the
`bedrock::ui::dashboard::alert` engine. A release MUST NOT ship with a
firing alert.

**Discussion:** The threshold is the regression law of the harness. The
test `regression_alert_fires_when_latest_run_is_slower_than_baseline`
locks the behavior. An alert is a located boundary. The release gate
blocks on a firing alert.

**Verification:** PASS: a regressed run fires the alert, and the release
gate blocks. FAIL: a regressed run ships, or the alert engine is bypassed.

### REG-4: Instruction density

**Class:** conditional, when the crate ships a hot loop. **Profile:** L3.
**Engine:** manual, with the objdump scripts.

**Statement:** A hot loop claim MUST count instruction density from the
assembly. The count MUST compare against a named reference.

**Discussion:** The method between rungs three and four is: dump the
assembly, and count. The `ggml_vec_dot_q4_K_q8_K` comparison is the model:
0.75 against 0.16 instructions per MAC was the whole speed gap. The
`hashtrinity/scripts/q4_sass.sh` and `dp4a_sass.sh` scripts are the GPU
form. The CPU form is `objdump`. Measure before claiming.

**Example (FAIL):**

```rust
// "12x faster" — no objdump, no reference
```

**Example (PASS):**

```rust
// objdump: ours 0.75 instr/MAC vs ggml 0.16 instr/MAC (the reference)
// cuobjdump -sass on the sm_120a build cross-checks the GPU form
```

**Verification:** PASS: the claim cites the density count and the
reference. FAIL: the claim cites no count, or no reference.

### REG-5: Differential parity with the Lean reference

**Class:** mandatory. **Profile:** L2. **Engine:** test.

**Statement:** A Rust realization of a proven Lean definition MUST carry a
differential parity test. The test MUST mirror a named theorem or `#guard`
from the corpus.

**Discussion:** The Lean reference is the law. The Rust code is the cell.
The parity test is the round-trip that proves the two agree.
`hashtrinity/tests/lean_parity.rs` is the model: it mirrors `Core.get`,
`insert_with`, and the spinor readout. A regression in the Rust code that
the parity test catches is a located boundary, not a mystery.

**Example (PASS):**

```rust
// tests/lean_parity.rs mirrors Lean #guards
#[test] fn get_after_put_returns_merged() { /* mirrors Core.get_insertWith_self */ }
```

**Verification:** PASS: the parity test exists, names its Lean source, and
passes. FAIL: no parity test, or the test does not name the Lean source.

### REG-6: Property and fuzz tier

**Class:** mandatory. **Profile:** L2. **Engine:** property test. Fuzz at
scheduled tier.

**Statement:** A boundary MUST carry the four BND-10 property tests. A
contact that accepts untrusted input MUST carry a fuzz target. The fuzz
target MUST run in the scheduled tier.

**Discussion:** The property test proves the law on representative inputs.
The fuzz target probes the law on inputs the writer did not imagine. The
fuzz target runs in the scheduled tier, because a fuzz run has a long
latency budget. A boundary that handles untrusted input without a fuzz
target is a boundary with one probe.

**Verification:** PASS: the four property tests pass, and the fuzz target
runs clean in the scheduled tier. FAIL: a boundary lacks the fuzz target,
or the fuzz target finds a panic.

### REG-7: Miri and Loom for unsafe and async

**Class:** conditional, when the crate has unsafe or shared-state async.
**Profile:** L2. **Engine:** Miri and Loom at scheduled tier.

**Statement:** A crate with unsafe code MUST pass Miri on the unsafe paths.
A crate with shared-state async code MUST pass Loom on the contested
paths. The runs MUST be in the scheduled tier.

**Discussion:** Miri is the unsoundness probe for unsafe. Loom is the
deadlock and race probe for async. Both have a long latency budget, so
they run in the scheduled tier, not at merge. The hashtrinity CI runs
Miri on nightly for the unsafe paths. That run is the model.

**Verification:** PASS: Miri exits clean on the unsafe paths, and Loom
exits clean on the contested paths. FAIL: Miri reports UB, or Loom reports
a deadlock or a race.

## 16. Family VER: verification and traceability

A requirement without a gate is a wish. A gate without a derivation is a
wall. This family binds the gate to the derivation.

### VER-1: The docs gate

**Class:** mandatory. **Profile:** L1. **Engine:** stefold.

**Statement:** `stefold lint` MUST pass on every document in scope. Run
`stefold lint --type <procedural|descriptive> <file>` before merge.
`stefold score` adds the bits-per-word metric as a drift warning.

**Discussion:** The docs are code. The STE checker is the linter. A rising
score is a style-drift warning, not a verdict. This standard MUST pass its
own gate.

**Verification:** PASS: `stefold lint` exits 0 on every document. FAIL:
any document fails the lint, or CI does not run it.

### VER-2: The test gate

**Class:** mandatory. **Profile:** L1. **Engine:** CI.

**Statement:** `cargo test` MUST pass in CI. The four runtime tests of
BND-10 MUST exist at every boundary.

**Discussion:** The four tests are the executable contract of the friction
family. CI is the merge gate. A red test is a red merge.

**Verification:** PASS: `cargo test` is green, and the four tests are
present. FAIL: a test fails, or a boundary lacks the four.

### VER-3: The quality column

**Class:** conditional, when a speed or size claim is made. **Profile:**
L2. **Engine:** review.

**Statement:** A speed claim MUST report a quality or bits column. The
column MUST come from the same run as the speed number.

**Discussion:** Speed without the quality column is a number without a
law. The column is the proof that the speed was bought without a quality
loss. REG-1 makes the column part of the run. VER-3 makes the claim cite
it.

**Example (FAIL):**

```rust
// "12x faster" — no quality column
```

**Example (PASS):**

```rust
// "12x faster at 2.204 bits/byte vs 2.469, top-1 54% vs 48.5%"
```

**Verification:** PASS: the claim carries the quality column from the run.
FAIL: the claim reports speed only.

### VER-4: Rung traceability

**Class:** conditional. **Profile:** L1. **Engine:** review.

**Statement:** A Rust feature of a LAW MUST name its rung two home, the
pure Lean implementation. A law feature without a rung two home is not
ready for rung three. An engineering feature (a CLI flag, a config path,
a UI handler, a glue binding) MUST name its rung as "engineering" and
MAY skip rungs one and two. The change record names the class.

**Discussion:** Not every line of Rust derives from a proof. A CLI flag
does not need a Lean theorem. The rung pipeline exists for the laws: the
store, the codec, the security probe, the algorithm. RUNG-1 names the
split. A feature that claims to be engineering but carries a law (a new
probe, a new merge, a new bound) MUST escalate to the law class and name
its rung two home.

**Verification:** PASS: the change record names the class (law or
engineering), and a law feature cites its Lean home. FAIL: a law feature
has no rung two, or the record omits the class.

### VER-5: Migration parity

**Class:** mandatory. **Profile:** L4. **Engine:** test.

**Statement:** A migration MUST land as one commit per crate. The
migration MUST NOT change behavior. The parity test is the old behavior on
the new store.

**Discussion:** A migration is a change of store, not a change of law. The
parity test is the round-trip. A migration that changes behavior is a
migration that failed its probe.

**Verification:** PASS: the parity test passes on the new store, and the
diff shows the store only. FAIL: behavior changes, or the migration spans
two crates in one commit.

### VER-6: The measurement gate

**Class:** conditional, when the crate ships a hot loop. **Profile:** L3.
**Engine:** sang-codspeed.

**Statement:** A hot loop MUST be measured against the reference before a
claim. The measurement MUST run through sang-codspeed.

**Discussion:** The measurement is the contact between the claim and the
target. REG-4 counts the density. VER-6 routes the run through the
harness, so the run enters the baseline and the regression law applies.

**Verification:** PASS: the claim cites a sang-codspeed run and the density
count. FAIL: the claim cites no run, or no reference.

## 17. Family APP: the sovereign application

The negative controls (PRM through VER) describe the discipline. This
family describes the positive shape. Outside the discipline, the work is to
make applications: self-contained, sovereign, built on the one store at
O(1), good Linux citizens, and convergent on one type set. The model is
appfold and investfold. A binary embeds its ontology with `include_str!`,
holds its state in an in-process `hashtrinity::Table` (or iotadb), and
serves over the bedrock transport. No external database, no external
message bus, and no external identity provider are mandatory. The binary is
the application.

This family rests on the sovereignty theorem (`os_threat_contained`): a
component that owns its projection is isolated by structure, not by a
firewall. A sovereign application is that theorem made into a deployment
unit.

### APP-1: One binary, one store

**Class:** mandatory. **Profile:** L3. **Engine:** build and review.

**Statement:** An application MUST ship as one binary that owns its state.
The state MUST live in an in-process `hashtrinity::Table` or in the local
iotadb, never in a foreign database the binary cannot control.

**Discussion:** A foreign database is a cross-coordinate wire. The
application no longer owns its projection, and sovereignty fails. The
in-process store is the projection made local. The one binary is the
projection made portable. appfold holds per-client sessions in a
`Table<String, Versioned<S>>`. investfold holds the market store in an
embedded `OntologyStore`. Both are the model.

**Example (FAIL):** an application that cannot run without a remote
Postgres and a remote Redis, and that holds no local copy of its law.

**Example (PASS):**

```rust
// the binary embeds the ontology and owns the store
let store = OntologyStore::new();          // in-process, hashtrinity-backed
store.load_ontology(&lift_ontology(&term)?);
app.serve_ws("0.0.0.0:7891").await         // one binary, one transport
```

**Verification:** PASS: the binary runs with no external state service, and
the state lives in-process. FAIL: the binary exits without a foreign store,
or it holds no local law.

### APP-2: Self-contained by default

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** An application MUST be self-contained by default. Every
asset the binary needs at runtime MUST be embedded with `include_str!` or
`include_bytes!`, or generated at build. An external dependency MUST be a
named, optional capability, never the path of first resort.

**Discussion:** The embed-at-build move makes the binary the record. The
ontology JSON, the seed, and the static assets are part of the binary,
version-bound to it. investfold embeds `MARKET_ONTOLOGY.json` at compile
time. The first resort is the embed. The named exception is the live data
feed, which is a contact, governed by family BND.

**Example (FAIL):** an application that reads its schema from a remote file
server at startup, and fails closed if the server is down.

**Example (PASS):**

```rust
let body = include_str!("../MARKET_ONTOLOGY.json"); // embedded, version-bound
let term = parse_surface(Surface::Json, body)?;
```

**Verification:** PASS: every static asset is embedded, and each external
dependency is named as an optional capability. FAIL: a startup path reads a
remote static asset, or an external service is mandatory.

### APP-3: O(1) at the contact

**Class:** mandatory. **Profile:** L3. **Engine:** review and sang-codspeed.

**Statement:** The hot path of an application MUST be O(1) at the contact.
A probe, a get, and an admit MUST NOT scan. The application MUST use the
coordinate readout of hashtrinity, not a linear search.

**Discussion:** The application is the runtime face of the friction
contract. The store is O(1) by construction (the coordinate radix descent).
hexis is the proof of the method: the Temporal O(d·n) match becomes a GET
flat in the backlog, 48 ns at a 100k backlog. An application that scans at
the contact has left the substrate.

**Example (FAIL):** an ingestion path that iterates the session table to
find a token.

**Example (PASS):**

```rust
let sess = sessions.get(&token)?; // one coordinate read, O(1)
```

**Verification:** PASS: the hot path is a get, and sang-codspeed shows it
flat in the input size. FAIL: the hot path iterates, or it grows with the
store.

### APP-4: Linux composability

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** An application MUST be a good Linux citizen. A CLI face MUST
read text from stdin, write text to stdout, and exit with a code. A service
face MUST expose one port and one wire format. The application MUST do one
thing and compose with pipes, sockets, and the filesystem.

**Discussion:** Composability is the Unix law: do one thing, write text,
compose with the rest. A sovereign application that cannot compose is a
monolith that owns its projection but cannot trade. The CLI face makes the
application a cell in a larger fold. The service face makes it a node in
the web. Both faces share the one store and the one law.

**Example (FAIL):** an application that only speaks a binary protocol on a
fixed port, with no CLI face and no stdin path.

**Example (PASS):**

```rust
// the CLI face: text in, text out, exit code
fn main() -> std::process::ExitCode {
    let out = run(stdin_text());        // the one thing
    println!("{out}");
    std::process::ExitCode::SUCCESS
}
```

**Verification:** PASS: the application has a CLI face that composes, and a
service face that exposes one wire. FAIL: the application is a monolith
with no text boundary.

### APP-5: The syscall is the one cut

**Class:** mandatory. **Profile:** L3. **Engine:** review and Clippy.

**Statement:** The application MUST touch the metal at one cut, the
syscall. Every external effect (file, socket, clock, process) MUST pass
through that one cut. The application MUST NOT scatter side effects through
business code.

**Discussion:** The syscall cut is Axiom XI. One cut makes the effects
reviewable and the law testable. A scattered effect is a contact without a
probe. The cut is where the unsafe lives (UNS-5), and it is where the test
boundary sits.

**Example (FAIL):** a handler that opens a file, reads the clock, and sends
a packet inline.

**Example (PASS):**

```rust
// all effects go through one injectable cut
trait Syscall { fn read(&self, path: &str) -> io::Result<Vec<u8>>; /* ... */ }
fn handler<S: Syscall>(s: &S, req: Request) -> Response { /* pure over S */ }
```

**Verification:** PASS: the review finds one effect cut, and the handler is
pure over it. FAIL: a side effect appears outside the cut.

### APP-6: Sovereign identity

**Class:** mandatory. **Profile:** L3. **Engine:** review.

**Statement:** The application MUST own its identity boundary. A peer
identity MUST come from the native `PeerId` and `PeerAddr` of bedrock, or
from the law of the application. The application MUST NOT depend on a
foreign identity provider as the path of first resort.

**Discussion:** Identity is the law of who can touch. A foreign identity
provider is a cross-coordinate wire into the most sensitive projection.
Sovereign identity is the in-process law, with federation as a named
optional contact. The doctrine names the self-less servitor at the head.
The application is the local face of that sovereignty.

**Verification:** PASS: the application authenticates from its own law or
bedrock peers, and a foreign provider is optional. FAIL: the application
cannot run without a foreign identity provider.

## 18. Family ONT: the ontology discipline

The ontology is the source of truth for the types and the laws. This family
makes the three-layer ontology stack normative: the generative upper
ontology (the Sanguine corpus), the schema framework (the Foundry-shaped
`ontology_store`), and the domain ontologies (the market model, the entity
model). Annex G positions the stack against the wider field.

The core move is convergence. A domain concept is added to the ontology as
data, not as code. No new parser, no new type, and no new code path. The
universal codec lifts the ontology file into the store, and the law is the
decidable shape over it.

### ONT-1: The ontology is data, not code

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** A domain concept MUST be added to the domain ontology file,
not as new code. The application MUST lift the ontology with the universal
codec into the store. A new concept MUST NOT add a new parser, a new type,
or a new code path.

**Discussion:** investfold states the law: any domain concept is added to
`MARKET_ONTOLOGY.json`, and the code does not change. The ontology is the
law, the codec is the lift, and the store is the cell. A concept that needs
new code is a concept that left the substrate.

**Example (FAIL):** a new instrument type that requires a new Rust enum
variant and a new match arm in three files.

**Example (PASS):**

```rust
// add the concept to MARKET_ONTOLOGY.json; the code is unchanged
let store = load(); // lifts the JSON into the OntologyStore, no code change
```

**Verification:** PASS: the new concept lands in the ontology file, and the
diff shows no new parser or type. FAIL: a new concept adds code paths.

### ONT-2: The converged type set

**Class:** mandatory. **Profile:** L2. **Engine:** Clippy and review.

**Statement:** An application MUST use the converged type set. The set is
`Term`, `Table`, `Versioned`, the codec `SyntaxTerm`, and the ontology
types (`ObjectType`, `LinkType`, `ActionType`, `Schema`). A crate MUST NOT
invent a parallel type system for a concern the converged set covers.

**Discussion:** Convergence is the anti-zoo rule. Every application that
reinvents a map, a version cell, or an entity type pays the cost twice: a
second cache shape and a second law. The converged set is the substrate
shared across appfold, investfold, opsfold, and bedrock. One type, one
meaning.

**Example (FAIL):** an application that defines its own `Entity` struct and
its own `Registry` map beside the `OntologyStore`.

**Example (PASS):**

```rust
use bedrock::ontology_store::OntologyStore; // the converged cell
use hashtrinity::Table;                     // the converged map
```

**Verification:** PASS: the review finds the converged types, and no
parallel system. FAIL: a parallel type system exists for a covered concern.

### ONT-3: The law is the shape

**Class:** mandatory. **Profile:** L2. **Engine:** property test.

**Statement:** The validity rule of an ontology entity MUST be expressed as
a decidable law of the BND-1 shape. A per-atom law checks one field. A
per-cell law checks one relation. A rule that needs a sweep or an inference
pass is not a law of this layer.

**Discussion:** The classical stack expresses validity as an OWL
restriction or a SHACL shape, then runs a reasoner. This stack expresses
validity as a `Law` predicate, decided at the cell, O(1). The reasoner is
subsumed: what was a forward-chaining inference becomes a decidable probe
at the contact. Annex G names the mapping.

**Example (FAIL):** a validity check that loads the whole ontology and runs
a graph walk to test one entity.

**Example (PASS):**

```rust
fn valid_entity(law: &Law, e: &Entity) -> bool { law.frictionless(e.fields()) }
```

**Verification:** PASS: the validity rule is one decidable predicate, O(1)
at the cell. FAIL: the rule scans, infers, or blocks.

### ONT-4: The three-layer stack

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** An ontology MUST sit on the three-layer stack. Layer one is
the generative upper ontology, the Term and the applicative. Layer two is
the schema framework, the Foundry-shaped `ontology_store`. Layer three is
the domain ontology, the entity model of the field. A layer MUST NOT be
skipped or duplicated.

**Discussion:** The upper layer is the corpus (`x = B/U`, the Term). The
schema layer is the reusable framework (`ObjectType`, `LinkType`,
`ActionType`, `Function`). The domain layer is the field (`MARKET_ONTOLOGY`,
the twelve-entity model). A domain that reaches past the schema layer into
a custom store loses convergence. A schema that hardcodes a domain loses
reuse.

**Verification:** PASS: the review finds all three layers in their order.
FAIL: a layer is missing, duplicated, or out of order.

### ONT-5: Crosswalks and provenance

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** A domain ontology that ingests foreign sources MUST carry a
crosswalk and a provenance field per fact. The crosswalk maps the foreign
identifier to the canonical identifier. The provenance field names the
source and the time of the fact.

**Discussion:** The entity model of the `ontology/` project is the model:
canonical id `<type>:<scheme>:<value>`, crosswalk tables, and per-field
`f_source` and `f_as_of`. A fact without provenance is a contact without a
law. The crosswalk is the lift that makes foreign sources composable.

**Example (PASS):** a row with `id`, `alt_ids`, `price_source`,
`price_as_of`.

**Verification:** PASS: every ingested fact carries a source and a time,
and the crosswalk resolves. FAIL: a fact lacks provenance, or the crosswalk
is absent.

### ONT-6: Codelists as SKOS

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** A controlled vocabulary MUST be a versioned codelist,
published as a SKOS concept scheme. A codelist MUST NOT be a hardcoded enum
in application code.

**Discussion:** A codelist is a law over a finite alphabet. The entity
model publishes `cl_anzsic`, `cl_currency`, and `cl_landuse_class` as SKOS.
A hardcoded enum is a law frozen into code, which cannot evolve without a
rebuild. The SKOS file is the data, and the law reads it.

**Example (FAIL):** `enum FuelType { Unleaded, E10, Diesel }` hardcoded in
the binary.

**Example (PASS):** `cl_fuel_type.json`, loaded at startup, versioned.

**Verification:** PASS: every controlled vocabulary is a versioned codelist
file. FAIL: a vocabulary is a hardcoded enum.

### ONT-7: Interchange with the classical stack

**Class:** mandatory. **Profile:** L3. **Engine:** test.

**Statement:** An ontology MUST be able to emit and ingest the classical
interchange forms. The forms are JSON-Schema, OpenAPI, DCAT, and SKOS. A
domain ontology MUST NOT be locked into a private format that cannot cross.

**Discussion:** Sovereignty is not isolation. The entity model publishes
DCAT catalogues and SKOS schemes, and the schema tool generates OpenAPI
from the entity schemas. The universal codec makes the classical forms
different applicatives over the one Term, so emission is a lift, not a
rebuild. A private format that cannot cross is a walled self, the equal
error to the foreign dependency.

**Verification:** PASS: the ontology emits JSON-Schema, OpenAPI, DCAT, and
SKOS, and ingests them back. FAIL: a form is missing, or the round-trip
loses data.

## 19. Family RUNG: the pipeline discipline

Every idea walks the same four rungs: the Mathlib proof, the pure Lean
implementation, the fold Rust realization, and the song metal twin. This
family governs the pipeline: which rung you write in, when each is
mandatory, and how the rungs cross. The key rule is that not every feature
walks all four. A law walks all four. An engineering feature walks rung
three alone. The split is RUNG-1.

The agent rule is to find which rung the work is on and stand on the rungs
below, never re-derive them. The corpus moves fast. The answer is almost
always already there. The first move is to read, not to write.

### RUNG-1: Rung applicability

**Class:** mandatory. **Profile:** L1. **Engine:** review.

**Statement:** Every feature MUST declare its class before it is written.
The two classes are law and engineering. A law feature (a store, a codec,
a probe, a merge, a bound, an algorithm) MUST walk the rungs from one
through three, and rung four if it is a hot loop. An engineering feature
(a CLI flag, a config path, a UI handler, a glue binding) walks rung
three alone, and MAY skip rungs one, two, and four.

**Discussion:** Not every line of code derives from a proof. A CLI flag
does not need a Lean theorem. The pipeline exists for the laws. The
honest move is to name the class and walk the rungs the class demands. A
feature that claims engineering but carries a law MUST escalate to the law
class. VER-4 reads the declaration.

**Example (FAIL):** a new buffer-bound probe implemented in Rust with no
Lean home, declared as engineering.

**Example (PASS):** the same probe declared as law, with a Lean home in
`UniversalThreat.lean`, a pure Lean definition, a Rust realization, and a
parity test.

**Verification:** PASS: the change record names the class, and the rungs
walked match the class. FAIL: the class is absent, or the rungs do not
match.

### RUNG-2: The pre-task loop

**Class:** mandatory. **Profile:** L1. **Engine:** review.

**Statement:** Before any edit, the author MUST run the pre-task loop.
Read the AGENTS.md, the relevant `INDEX.md` rows, and the proof cluster.
State the one operation. Check what exists by a corpus grep and a `sang`
run. Decide seam versus new. Write the one-line hypothesis. Only then
touch code.

**Discussion:** The corpus holds the answer far more often than not. The
pre-task loop is the rule that kills the failure of diving into a leaf
and engineering before reading. The five steps take minutes and save
hours.

**Verification:** PASS: the change record shows the hypothesis line, and
the grep or `sang` output is cited. FAIL: no hypothesis, or no corpus
check.

### RUNG-3: The wave protocol

**Class:** mandatory. **Profile:** L1. **Engine:** CI.

**Statement:** Work runs in waves. A wave is at most three tasks on
disjoint files, run in parallel. One orchestrator wires the build roots
and the `INDEX.md` rows, and runs the full build at integration. A
task-agent MUST NOT edit `lakefile.lean` or `INDEX.md`. A wave MUST end
green before the next wave starts.

**Discussion:** The wave protocol is the rule that keeps the build whole
while many hands work. The orchestrator is the only role that touches the
integration files. A green build at the end of a wave is a step. A
milestone is a crossed boundary, not a green build.

**Verification:** PASS: the wave ends green, and the orchestrator wired
the roots. FAIL: a wave ends red, or a task-agent edited an integration
file.

### RUNG-4: The fold check

**Class:** mandatory. **Profile:** L1. **Engine:** review.

**Statement:** Before writing any code for model serving, inference,
quantization, tokenization, or ML training, the author MUST check the
fold crate list. If a crate name matches the domain, the author MUST use
it. The author MUST NOT re-implement what fold already holds.

**Discussion:** The fold check is the rule that cost real money when it
was skipped. The Python server detour was the canonical failure. The
check is a `gh repo view` or a local grep. The answer is almost always
already there.

**Example (FAIL):** a new Python inference file written before checking
fold.

**Example (PASS):** `gh repo view Ptyktos/fold` lists the crates, and the
matching crate is used.

**Verification:** PASS: the change record cites the fold check, and no
crate was re-implemented. FAIL: no fold check, or a fold crate was
duplicated.

### RUNG-5: Rung one purity

**Class:** mandatory. **Profile:** L2. **Engine:** CI.

**Statement:** A rung one proof MUST be pure Lean with no Mathlib, no
sorry, no admit, no axiom, and no native_decide. A proof with any of
these is not a proof.

**Discussion:** The proof is the law. A proof with a sorry is a claim
without a law. The corpus holds zero real sorry or axiom. The build
verifies this. A proof that needs Mathlib lifts Mathlib content via
`fromTerm` and drops it, rather than depending on it.

**Verification:** PASS: `cd proof && lake build` is green with zero
sorry or axiom. FAIL: the build has a sorry, an axiom, or a Mathlib
dependency.

### RUNG-6: Test-first

**Class:** mandatory. **Profile:** L1. **Engine:** CI.

**Statement:** A test case MUST exist before the change. Green stays
green. A feature without a test case did not happen.

**Discussion:** The test is the law made executable. A change that lands
without a test is a claim without a witness. The test-first rule is the
operational form of the friction contract: the test is the probe, and the
change is the merge. Probe before fuse.

**Example (FAIL):** a new probe added with the test written after.

**Example (PASS):** a failing test for the new probe, then the probe that
makes it pass.

**Verification:** PASS: the test exists in the diff before the change,
and the suite is green. FAIL: no test in the diff, or the suite is red.

### RUNG-7: Inter-rung crossing

**Class:** mandatory. **Profile:** L2. **Engine:** test and review.

**Statement:** A crossing between rungs MUST use the named tools and the
named checks. Rung one to two is the lift (`fromTerm`, `universalLift`).
Rung two to three is the parity test (`lean_parity.rs`, the differential
mirror of a Lean `#guard`). Rung three to four is the emit (`sang emit`,
the twelve ops) and the density count (`objdump` or `cuobjdump`). A
crossing that does not use the named tool MUST justify the deviation.

**Discussion:** The count language model is the clean thread through all
four. Proved in Lean (`Runtime/Model.lean`), realized in Rust
(`modelfold/countlm.rs`), native in song (the `freq` face). One idea,
four rungs, no reinvention. The method between rungs three and four is
to dump the assembly and count instruction density against the reference.
The method between two and three is the differential parity test. Both
are part of the crossing, not an afterthought.

**Verification:** PASS: each crossing cites its tool and its check. FAIL:
a crossing uses no named tool, or no check.

### RUNG-8: The sang tool

**Class:** mandatory. **Profile:** L2. **Engine:** review.

**Statement:** The inter-rung tool is `sang`. The subcommands are
`adapt` (the universal lift), `fold` (the run), `emit` (the metal), and
`test`/`bench` (the verify). A crate MUST NOT reimplement a `sang`
subcommand as a side tool. A crate that needs a lift, a run, an emit, or
a verify MUST call `sang`.

**Discussion:** `sang` is the one in-tree binary. `sang adapt <file>`
reads the resonance off the data geometry. `sang adapt <file> --where`
is the refactor scalpel. `sang emit <prog>` is the program to ELF.
`sang test` and `sang bench` are the fast and heavy lanes. Reimplementing
these as side tools is the zoo that the pipeline subsumes.

**Verification:** PASS: the crate calls `sang` for lifts, emits, and
verifies. FAIL: a side tool reimplements a `sang` subcommand.

## 20. Anti-pattern catalog

This catalog names the failures the controls prevent. Each anti-pattern
has a signature, a reason, the control it violates, the engine that
detects it, and the corrective action. The catalog is normative for
review: a review MUST name the anti-pattern it finds.

### AP-1: The Entry Loop

**Signature:** a hand-written loop with `entry().or_insert()` or
`entry().or_default()`.

**Reason:** the loop loses the one-allocation build and invites a second
cache shape.

**Violates:** PRM-2. **Engine:** Clippy `disallowed_methods`.

**Corrective action:** replace with the matching `FoldExt` collector.

### AP-2: The Per-Format Branch

**Signature:** a dispatch tree over formats, extensions, or languages.

**Reason:** the per-format path is the law made code, and the law is the
only per-domain parameter.

**Violates:** BND-2. **Engine:** review.

**Corrective action:** select the law as data, keep one ingestion path.

### AP-3: The Merge-First Fallacy

**Signature:** a merge followed by a validation, or a rollback that undoes
a bad merge.

**Reason:** the contact reached the state before the probe. The null cone
is inside the merge.

**Violates:** BND-4. **Engine:** structural query and property test.

**Corrective action:** probe first, admit whole or reject whole.

### AP-4: The Cold Re-scan

**Signature:** an admission path that iterates the store, or a monitor
that sweeps the web.

**Reason:** the streaming law forbids the cold full re-scan. The certified
floor stands.

**Violates:** BND-5, BND-8. **Engine:** review.

**Corrective action:** probe at the cell, certify the floor once, reduce in
parallel.

### AP-5: The Unsafe Workaround

**Signature:** an unsafe block that routes around a standard primitive or
a missing shape.

**Reason:** the gap is the legacy tool, never a constraint. The unsafe
approximation is the fear-as-wall error.

**Violates:** UNS-6. **Engine:** review.

**Corrective action:** stand the primitive at the cut, or use the safe
path.

### AP-6: The Bare Unwrap

**Signature:** an `unwrap` or `expect` with no proof on the line.

**Reason:** an unwrap is a claim without a law. A panic on input is a
threat witness.

**Violates:** PAN-1, PAN-4. **Engine:** Clippy `unwrap_used`.

**Corrective action:** name the law or invariant on the line, or return
the error.

### AP-7: The Narrowing Cast

**Signature:** a bare `as` cast that can truncate.

**Reason:** a cast is a buffer bound with the check removed.

**Violates:** PAN-2. **Engine:** Clippy `as_conversions`.

**Corrective action:** use `try_from` and map the error to the cell.

### AP-8: The Cross-Coordinate Wire

**Signature:** global mutable state, or shared interior mutability across
a sovereignty boundary.

**Reason:** the wire is the escalation path the threat needs. Sovereignty
is the absence of the wire.

**Violates:** BND-7, PAN-5. **Engine:** Clippy and ThreadSanitizer.

**Corrective action:** own the projection, keep the state per component.

### AP-9: The Unproven Primitive

**Signature:** a hand-rolled crypto or codec routine from a blog or a
forum.

**Reason:** new crypto is a contract with the proofs. A copy has no law
and no supply chain.

**Violates:** SUP-5. **Engine:** review.

**Corrective action:** use the proven fold or sang primitive, or an
allowlisted crate.

### AP-10: The Number Without a Quality Column

**Signature:** a speed claim with no bits column, no accuracy, and no
reference.

**Reason:** a number without the quality column is a number without a law.

**Violates:** VER-3, REG-1. **Engine:** review and sang-codspeed.

**Corrective action:** register the benchmark, attach the quality column,
name the reference.

### AP-11: The Parking Lot

**Signature:** a gap labeled in prose, with the closing mechanism parked.

**Reason:** a stated gap obligates a swing at the closing mechanism.
Parking is the anti-parking force reversed.

**Violates:** VER-4. **Engine:** review.

**Corrective action:** close the gap at the next rung, or name the boundary
honestly and swing.

### AP-12: The Silent Overflow

**Signature:** an unchecked arithmetic operation at a boundary.

**Reason:** the overflow is the flaw injected into the contact.

**Violates:** PAN-3. **Engine:** Clippy `arithmetic_side_effects`.

**Corrective action:** name the checked mode, or carry the law comment.

### AP-13: The Sneaky Migration

**Signature:** a migration that changes behavior in the same diff as the
store change.

**Reason:** a migration is a change of store, not a change of law.

**Violates:** MIG-1, VER-5. **Engine:** parity test.

**Corrective action:** one commit per crate, parity test first, behavior
frozen.

### AP-14: The Orphaned Suppression

**Signature:** a `LOOP-EXEMPT` or `SAFETY` comment on a line away from the
defect it suppresses.

**Reason:** co-location is the rule. An orphaned suppression hides a
defect behind a comment that no query binds to it.

**Violates:** ENF-4, UNS-2. **Engine:** structural query.

**Corrective action:** move the suppression to the defect line, or remove
it.

### AP-15: The Regex-Only Gate

**Signature:** a control enforced only by a regex grep, when Clippy or
Tree-sitter can express the rule.

**Reason:** a regex cannot see types, proximity, or ordering. It produces
false positives on comments and false negatives on renamed paths.

**Violates:** ENF-1, ENF-3. **Engine:** review.

**Corrective action:** move the rule to Clippy or to the query suite. Keep
the regex gate as the documented fallback.

### AP-16: The Foreign Database

**Signature:** an application that cannot run without a remote database or
message bus, and that holds no local copy of its law.

**Reason:** a foreign store is a cross-coordinate wire. The application
loses sovereignty, and the projection leaves the binary.

**Violates:** APP-1, BND-7. **Engine:** review.

**Corrective action:** embed the law, hold the state in-process, and make
the foreign store a named optional capability.

### AP-17: The Per-App Type Zoo

**Signature:** an application that defines its own entity, registry, and
map types beside the converged set.

**Reason:** a parallel type system pays the cache and the law twice. The
converged set exists to be shared.

**Violates:** ONT-2, PRM-1. **Engine:** Clippy and review.

**Corrective action:** use `Table`, `OntologyStore`, and the ontology
types. Delete the parallel system.

### AP-18: The Unnamed Concept

**Signature:** a new domain concept implemented as code (a new enum, a new
match arm, a new parser), instead of a row in the ontology file.

**Reason:** a concept in code is a law frozen into a rebuild. The ontology
exists to make the concept data.

**Violates:** ONT-1. **Engine:** review.

**Corrective action:** add the concept to the domain ontology file. The
code does not change.

### AP-19: The Hardcoded Codelist

**Signature:** a controlled vocabulary as a hardcoded enum in the binary.

**Reason:** a frozen codelist cannot evolve without a rebuild. The law
reads data, not code.

**Violates:** ONT-6. **Engine:** review.

**Corrective action:** move the vocabulary to a versioned codelist file,
published as SKOS.

### AP-20: The Private Format

**Signature:** an ontology locked in a private format that cannot emit
JSON-Schema, OpenAPI, DCAT, or SKOS.

**Reason:** sovereignty is not isolation. A private format is the walled
self, the equal error to the foreign dependency.

**Violates:** ONT-7. **Engine:** test.

**Corrective action:** wire the universal codec to emit and ingest the
classical forms.

### AP-21: The Re-derivation

**Signature:** a feature that re-implements a primitive a lower rung
already holds.

**Reason:** the pipeline exists so each rung stands on the rungs below.
A re-derivation pays the cost twice and drifts.

**Violates:** RUNG-1, RUNG-4. **Engine:** review.

**Corrective action:** read the corpus, find the existing primitive, and
stand on it.

### AP-22: The Law Without a Proof

**Signature:** a law feature (a probe, a merge, a bound) implemented in
Rust with no Lean home, declared as engineering to skip the proof.

**Reason:** the class declaration is honest. A law without a proof is a
law without a derivation. Declaring it engineering to avoid the proof is
the parking lot.

**Violates:** RUNG-1, VER-4. **Engine:** review.

**Corrective action:** escalate the class to law, name the Lean home, and
walk the rungs.

### AP-23: The Metal Without a Measurement

**Signature:** a song metal twin shipped with no objdump density count and
no reference comparison.

**Reason:** the rung three to four crossing demands the density count. A
metal twin without the count is a claim without a law.

**Violates:** RUNG-7, REG-4. **Engine:** manual.

**Corrective action:** dump the assembly, count the density, name the
reference, then ship.

### AP-24: The Orphan Tool

**Signature:** a side tool that reimplements a `sang` subcommand (a lift,
an emit, a verify).

**Reason:** `sang` is the one in-tree binary. A side tool is the zoo the
pipeline subsumes.

**Violates:** RUNG-8. **Engine:** review.

**Corrective action:** delete the side tool and call `sang`.

## 21. Policies

A policy is a standing decision. It is the shortest form of a family. The
controls are the enforcement of the policies.

- POL-1: We do not re-implement a primitive that exists at a lower rung.
- POL-2: A boundary admits only after the probe.
- POL-3: Unsafe is a debt with a named invariant.
- POL-4: A speed number without a quality column is not a result.
- POL-5: A migration does not change behavior.
- POL-6: Evidence is written at the contact, in the same transaction.
- POL-7: Every feature names its rung.
- POL-8: We measure before we claim.
- POL-9: A failure is a located boundary, recorded with its cell.
- POL-10: The proof is the architecture. The Rust is the rung three form
  of the proof.
- POL-11: The static gate with the deepest sight wins. Clippy before
  Tree-sitter before regex.
- POL-12: The binary is the application. Own the projection, embed the law,
  and make the foreign store a named exception.
- POL-13: The concept is data. Add it to the ontology file, not to the code.
- POL-14: Sovereignty is not isolation. Emit the classical forms, and compose
  with the rest of the system.
- POL-15: Stand on the rungs below, never re-derive them. Read before you
  write.
- POL-16: The proof is the law. The code is the realization. The metal is
  the twin. Not every line walks all four, but the laws do.

## Annex A: verification matrix

The matrix binds each control to its engine, its gate, and its pass
criterion. A gate that does not exist is a control without enforcement.

| Control | Engine | Gate | Pass |
|---|---|---|---|
| PRM-1 | Clippy | `cargo clippy` denylist | exit 0 |
| PRM-2 | Clippy | `cargo clippy` disallowed_methods | exit 0 |
| PRM-3 | review | face match | no mixed face |
| PRM-4 | review | fuse use | no loop merge |
| PRM-5 | review | capacity call | sized build sized |
| PRM-6 | Tree-sitter | `scripts/policy-check.sh` | co-located annotation |
| PRM-7 | CI | `scripts/check-trinity.sh` | exit 0 |
| BND-1 | review | law shape | one predicate |
| BND-2 | review | one path | no dispatch tree |
| BND-3 | review | probe total | no sweep |
| BND-4 | Tree-sitter | `scripts/policy-check.sh` | probe before merge |
| BND-5 | review | one cell | no store scan |
| BND-6 | property | round-trip test | identity and closure |
| BND-7 | Clippy | denylist + review | no global state |
| BND-8 | property | reduce test | zero iff all zero |
| BND-9 | test | reseed test | survivor regrows |
| BND-10 | property | four tests | all green |
| ENF-1 | Clippy | `clippy.toml` | denylist present |
| ENF-2 | Clippy | named restriction lints | set denied |
| ENF-3 | Tree-sitter | `scripts/policy-check.sh` | zero matches |
| ENF-4 | Tree-sitter | query | co-located suppression |
| ENF-5 | SARIF | CI upload | one run per gate |
| ENF-6 | property | fixture pair | counts match |
| ENF-7 | Tree-sitter | error-node check | zero error nodes |
| UNS-1 | review | named place | no scatter |
| UNS-2 | Tree-sitter | `SAFETY` query | invariant above block |
| UNS-3 | Clippy | `missing_safety_doc` | denied |
| UNS-4 | Tree-sitter | public sig query | no raw pointer public |
| UNS-5 | Tree-sitter | extern query | one module, checked |
| UNS-6 | Clippy | review | safe primitive used |
| SUP-1 | git | lockfile | committed |
| SUP-2 | CI | `cargo deny check` | exit 0 |
| SUP-3 | git | `rust-toolchain.toml` | present |
| SUP-4 | build | `.cargo/config.toml` | x86-64-v3 |
| SUP-5 | review | allowlist or proof | no hand-rolled |
| SUP-6 | test | debug test | no secret |
| SUP-7 | review | probe before send | no unprobed frame |
| PAN-1 | Clippy, fuzz | `unwrap_used`, fuzz | no panic |
| PAN-2 | Clippy | `as_conversions` | no truncating cast |
| PAN-3 | Clippy | `arithmetic_side_effects` | named mode |
| PAN-4 | Clippy | `unwrap_used` | proof on line |
| PAN-5 | test | ThreadSanitizer | clean |
| OPS-1 | test | record test | append-only |
| OPS-2 | review | recipe consumed | no bare change |
| OPS-3 | test | drift test | target at spec |
| OPS-4 | test | bad payload test | rejected at ingest |
| OPS-5 | test | transaction test | evidence together |
| OPS-6 | review | failure record | cell named |
| MIG-1 | Clippy | denylist in syndesi | zero std maps |
| MIG-2 | Tree-sitter | exemption query | real reasons |
| MIG-3 | build | syndesi build | no iroh type |
| MIG-4 | review | storage in bedrock | no new shell |
| DEP-1 | build | dep-sourcing gate | no local path dependency |
| REG-1 | sang-codspeed | `sang-codspeed run` | named run, column |
| REG-2 | sang-codspeed | `sang-codspeed compare` | decision recorded |
| REG-3 | sang-codspeed | alert engine | no firing alert |
| REG-4 | manual | `objdump` scripts | density cited |
| REG-5 | test | parity test | Lean source named |
| REG-6 | property, fuzz | four tests, fuzz | clean |
| REG-7 | Miri, Loom | scheduled run | clean |
| VER-1 | stefold | `stefold lint` | exit 0 |
| VER-2 | CI | `cargo test` | green |
| VER-3 | review | claim review | column present |
| VER-4 | review | change record | class named, law has Lean home |
| VER-5 | CI | parity test | green |
| RUNG-1 | review | class declaration | class matches rungs |
| RUNG-2 | review | hypothesis line | corpus check cited |
| RUNG-3 | CI | wave build | wave ends green |
| RUNG-4 | review | fold check cited | no re-implementation |
| RUNG-5 | CI | `lake build` | zero sorry or axiom |
| RUNG-6 | CI | test in diff | test before change |
| RUNG-7 | test, review | crossing tools cited | tool and check per crossing |
| RUNG-8 | review | sang call audit | no side tool |
| VER-6 | sang-codspeed | run cited | run and density |
| APP-1 | build, review | run with no foreign store | in-process state |
| APP-2 | review | embed audit | assets embedded |
| APP-3 | review, sang-codspeed | hot-path get | flat in input size |
| APP-4 | review | CLI and service face | text boundary |
| APP-5 | review, Clippy | effect cut | one cut |
| APP-6 | review | identity source | bedrock or own law |
| ONT-1 | review | diff audit | no new code path |
| ONT-2 | Clippy, review | type audit | converged types |
| ONT-3 | property | law test | O(1) predicate |
| ONT-4 | review | layer audit | three layers present |
| ONT-5 | test | provenance test | source and time present |
| ONT-6 | test | codelist test | SKOS file |
| ONT-7 | test | round-trip test | four forms cross |

## Annex B: traceability

Every control derives from a named source. The theorem is the authority.
This table binds the control to the derivation.

| Control | Derivation |
|---|---|
| PRM-1 to PRM-7 | `HashTrinityCore.lean`, `fold/AGENTS.md`, `hashtrinity/src/lib.rs` |
| BND-1 to BND-3 | `UniversalThreat.lean` §1, §3 |
| BND-4 | `os_secure_contact`, `os_threat_detected` |
| BND-5 | `secure_decided_at_one_cell`, `threat_detected_at_one_cell` |
| BND-6 | `frictionless_iff_normalize_id`, `normalize_closes`, `normalize_safe` |
| BND-7 | `os_threat_contained` |
| BND-8 | `os_secure_iff_encircled` |
| BND-9 | `os_recovers` |
| BND-10 | `violation_is_friction`, `frictionless_iff_normalize_id`, `normalize_closes` |
| ENF-1 to ENF-7 | Clippy lints, tree-sitter-rust grammar, `fold/AGENTS.md` |
| UNS-1 to UNS-6 | ANSSI Secure Rust Guidelines, `hashtrinity/src/lib.rs` invariant |
| SUP-1 to SUP-4 | ISM Guidelines for Software Development |
| SUP-5 to SUP-7 | ISM, `fold/AGENTS.md` §The method |
| PAN-1 to PAN-4 | NIST Safer Languages, `buffer_overflow_is_friction` |
| PAN-5 | NIST, `os_threat_contained` |
| OPS-1 to OPS-6 | `hosting-runtime/crates/*` conventions |
| MIG-1 to MIG-4 | `fold/AGENTS.md` migration status |
| REG-1 to REG-3 | `sang-codspeed/src/main.rs`, `criterion.rs` |
| REG-4 | `fold/AGENTS.md` §The method, `hashtrinity/scripts/*.sh` |
| REG-5 | `hashtrinity/tests/lean_parity.rs`, `HashTrinityCore.lean` |
| REG-6, REG-7 | NIST SSDF, Clippy restriction lints |
| VER-1 | PIMPyourDocs SPEC.md §5.3, `stefold/src/lib.rs` |
| VER-3, VER-6 | `fold/AGENTS.md` §The method |
| APP-1 to APP-6 | `os_threat_contained`, `appfold/src/lib.rs`, `investfold/src/ontology.rs`, `hexis/README.md` |
| ONT-1 | `UniversalThreat.lean` §1, `investfold/src/ontology.rs` |
| ONT-2 | `HashTrinityCore.lean`, `bedrock/src/ontology_store.rs`, `UniversalEncoding` |
| ONT-3 | `frictionless_iff_normalize_id`, SHACL/OWL (Annex G) |
| ONT-4 | `UniversalEncoding`, `applicative_is_the_only_freedom`, `bedrock::ontology` |
| ONT-5, ONT-6 | `ontology/ONTOLOGY.md`, DCAT, SKOS |
| ONT-7 | `fromTerm_unique`, `UniversalTranslation` |
| RUNG-1 to RUNG-4 | `fold/AGENTS.md` §The pipeline, `sanguine-refound-s/AGENTS.md` §The research process |
| RUNG-5 | `sanguine-refound-s/AGENTS.md` Axioms XII–XIII, `song/AGENTS.md` §Lean pure |
| RUNG-6 | `song/AGENTS.md` §test-first |
| RUNG-7 | `fold/AGENTS.md` §The method, `song/AGENTS.md` §脊-stack |
| RUNG-8 | `sanguine-refound-s/AGENTS.md` §THE TOOL, `song/AGENTS.md` §و |

## Annex C: version binding

| Component | Version | Constraint |
|---|---|---|
| Rust toolchain | per `rust-toolchain.toml` | MUST match pinned channel |
| hashtrinity | git dep in each crate | MUST match the workspace HEAD |
| cargo-deny | per `deny.toml` | MUST pass in CI |
| stefold | fold workspace | MUST pass on all docs |
| tree-sitter-rust | pinned tag in `scripts/policy/` | MUST match the fixture tag |
| sang-codspeed | fold workspace | MUST store runs in iotadb |
| ISA floor | x86-64-v3 | MUST NOT assume above |

## Annex D: the structural query suite

The suite lives in `scripts/policy/*.scm`, pinned to a tree-sitter-rust
tag. Each query has an ID, a defect it detects, a control it enforces, and
a fixture pair. The node types are those of the tree-sitter-rust grammar.

| Query ID | Defect | Control | Node types |
|---|---|---|---|
| Q-EXEMPT | std queue type with no co-located LOOP-EXEMPT | PRM-6, ENF-4 | type_identifier, line_comment |
| Q-SAFETY | unsafe block with no SAFETY comment above | UNS-2 | unsafe_block (or `unsafe` keyword + block), line_comment |
| Q-PROBE | merge or put before a probe in a block | BND-4 | call_expression, field_expression |
| Q-RAWPTR | raw pointer or MaybeUninit in a public signature | UNS-4 | parameter, pointer_type, generic_type, function_item |
| Q-EXTERN | a second extern block, or an unchecked length | UNS-5 | foreign_mod_item, parameter |
| Q-ASCAST | bare `as` cast with no co-located law comment | PAN-2 | cast_expression, line_comment |
| Q-UNWRAP | unwrap with no co-located proof comment | PAN-4 | method_call (name `unwrap`), line_comment |
| Q-ARITH | unchecked binary op with no co-located comment | PAN-3 | binary_expression, line_comment |

A query returns the match node, the rule ID, and the file:line. The gate
aggregates the matches into SARIF. A match outside a co-located
suppression is a defect.

The fixture pair for each query lives in `scripts/policy/fixtures/`. The
firing fixture trips the query. The clean fixture does not. ENF-6 makes
the fixture test normative.

## Annex E: reference profiles

A profile is a named set of applicable controls and a named set of gates.
The profiles below are the reference assignments. A crate declares its
profile in `Cargo.toml` metadata.

The floors below restate clause 4.2. Clause 4.2 is normative; this annex
adds the gate list and the example crates. The two MUST agree.

### E.1 Profile L1: core

Applies to every crate in scope. Floor: PAN-1 to PAN-5, PRM-1 to PRM-3,
PRM-6, PRM-7, RUNG-1 to RUNG-4, RUNG-6, SUP-1 to SUP-3, SUP-6, UNS-1 to
UNS-6, VER-1, VER-2, VER-4. Gates: Clippy, `cargo deny check`, `cargo
test`, `stefold lint`. Example: a new leaf crate with no unsafe and no FFI.

Note that the whole UNS family sits at L1. A crate with an FFI boundary
owes UNS-5 whatever its profile, because the cut is a memory-safety
boundary and not a library concern. SUP-6 (secret hygiene) is likewise L1:
a leaf crate that logs a key is the same defect as a service that does.

### E.2 Profile L2: library

Applies to fold libraries and hashtrinity. L1 plus BND-1 to BND-10, ENF-1
to ENF-4, ENF-6, ENF-7, ONT-1 to ONT-4, PRM-4, PRM-5, REG-5 to REG-7,
RUNG-5, RUNG-7, RUNG-8, SUP-4, VER-3. Gates: the L1 gates plus the
Tree-sitter suite, `lake build` (zero sorry), Miri on unsafe, Loom on
contested async, the Lean parity tests, and the `sang` crossing tools.
Example: `hashtrinity`, `modelfold`, `stefold`.

### E.3 Profile L3: service

Applies to hosting-runtime crates and to applications. L2 plus APP-1 to
APP-6, ENF-5, ONT-5 to ONT-7, OPS-1 to OPS-6, REG-1 to REG-4, SUP-5,
SUP-7, VER-6. Gates: the L2 gates plus sang-codspeed, the deployment record
tests, the drift tests, and the self-contained run. Example:
`hosting-core`, `appfold`, `investfold`.

### E.4 Profile L4: migration

Applies to syndesi. L3 plus MIG-1 to MIG-4, VER-5. Gates: the L3 gates plus
the syndesi build against bedrock peer types and the migration parity
tests. Example: `syndesi` (the crate is named `gateway`).

## Annex F: document maintenance

This standard is a living document. A change to a derivation source is a
reason to review the control. A review MUST update the `updated` field and
MUST mark the changed control in the commit message. A control that loses
its derivation leaves this standard.

A new control MUST name its family, its class, its profile, its engine,
its derivation, its PASS and FAIL examples, and its verification. A
control without one of these is a draft, not a control.

## Annex G: ontology positioning

This annex positions the ontology stack of the project against the wider field
of applied ontology. It is descriptive, not normative. The controls of
family ONT are the normative form. This annex says where they sit.

### G.1 The three layers

The project runs a three-layer ontology stack. Each layer has a named
counterpart in the field.

| Layer | This project | Classical counterpart |
|---|---|---|
| upper | the Sanguine corpus: `x = B/U`, the Term, the applicative | BFO, DOLCE, SUMO, Cyc |
| schema | `bedrock::ontology_store`: ObjectType, LinkType, ActionType, Function | OWL classes and properties, Palantir Foundry Ontology |
| domain | `MARKET_ONTOLOGY.json`, the `ontology/` twelve-entity model | FIBO, CIDOC-CRM, SNOMED-CT |

### G.2 The upper layer: generative, not taxonomic

The classical upper ontologies are taxonomic. BFO ranks continuants and
occurrents under a few dozen categories. SUMO holds thousands of terms and
axioms. Cyc holds hundreds of thousands. They share a shape: a set of
categories arranged by subsumption, with relations and axioms on top.

The upper layer of this project is generative, not taxonomic. One
substance exists (the Term). One operation exists (`/`). The categories of
BFO and the terms of SUMO are applicatives over the one Term, not a list of
primitives. The proof line is `applicative_is_the_only_freedom`: the
meaning is the applicative, and the applicative is the one freedom. A
category system is a choice of applicative, not a discovery of essences.

The honest reading: the corpus CLAIMS to generate the classical categories,
and it proves the generation in Lean for the cases it touches (arithmetic,
quantum mechanics, the threat model). The full reduction of, for example,
the BFO continuant/occurrent split to the applicative is an open seam, not
a closed proof. Annex B labels it as such. The claim is the thesis. The
proof is the work.

### G.3 The schema layer: the Foundry shape, subsumed

The schema layer is the Palantir Foundry Ontology shape: ObjectType,
Object, LinkType, ActionType, Function. The classical counterpart is OWL
classes and properties, or the Foundry commercial product. The project
collapses that shape to five faces of one `hashtrinity::Table`, stored in
`bedrock::ontology_store`.

The subsumption is the move. The classical OWL stack needs a triple store
and a reasoner. This stack needs one Table and one codec. The lift is
`lift_ontology`, which reads the JSON Term into the store. The query is a
`get` on the Table, O(1). The reasoner is the law predicate at the cell,
decidable. The triple store is subsumed by the coordinate readout.

### G.4 The domain layer: the field models

The domain layer holds the entity models of the fields. The market model
(`MARKET_ONTOLOGY.json`) is the financial domain. The entity model
(`ontology/ONTOLOGY.md`) is the place-and-org domain: twelve entity types,
crosswalks, and codelists. The classical counterparts are FIBO (finance),
CIDOC-CRM (cultural heritage), and SNOMED-CT (medicine).

The domain layer speaks the classical interchange forms. It publishes
DCAT catalogues and SKOS concept schemes. It generates OpenAPI and
JSON-Schema from the entity schemas. ONT-7 makes this bidirectional. The
domain layer is sovereign (it owns its models) but not isolated (it emits
and ingests the classical forms).

### G.5 The law versus OWL and SHACL

The classical stack expresses a validity rule as an OWL restriction or a
SHACL shape. A reasoner evaluates it, often with a graph walk. The cost is
not O(1).

This stack expresses a validity rule as a `Law` predicate of the BND-1
shape. The probe evaluates it at one cell, O(1). The mapping is direct:
an OWL class restriction is a per-atom law on membership. A SHACL property
shape is a per-cell law on a relation. The reasoner is replaced by the
decidable probe. This is the operational meaning of ONT-3.

The honest seam: the classical reasoner handles open-world, transitive,
and rule-chained inferences that a one-cell probe does not express. Those
queries run as folds over the store (the encirclement reduce of BND-8),
not as admission probes. The split is clean. Admission is O(1) at the
cell. Analytical inference is a parallel fold over the certified floor.

### G.6 Where the project sits

The project sits upstream of the classical semantic-web stack in its
claims, and beside it in its interchange. The claims: one substance, one
operation, one encoding, one store. The interchange: JSON-Schema, OpenAPI,
DCAT, SKOS. The position is a monist, generative upper ontology that
subsumes the schema layer into one algebraic primitive, and that speaks
the classical domain forms at the boundary.

The risks are the classical risks of an upper ontology, named in the
field: the diversity of category systems, the definitional problem at the
top, and the temptation to impose. The project answers the first two with
the generative claim (the categories are applicatives, not essences) and
answers the third with the doctrine (the attractor spreads by adoption,
never by imposition). Both answers are readings, supported by the proofs
the corpus holds, not closed theorems. The seam is named.
