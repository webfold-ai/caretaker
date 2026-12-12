/-
SPDX-License-Identifier: MIT

The cargo-remote job state machine (crates/cargo-remote/src/machine.rs), checked by the Lean kernel.

The block between the GENERATED markers is the whole graph of the Rust `step`, `is_terminal` and
`exit_code`, written out pair by pair by `machine::lean_table()`; `tests/proofs_gate.rs` fails when
it differs from the Rust by one byte. Everything after the block is hand-written: no `sorry`, no
`native_decide`, no axiom declarations; `#print axioms` at the end is audited by the same test
(only `propext`, `Classical.choice`, `Quot.sound` are allowed). Lean core only, no Mathlib.

Run: `lean crates/cargo-remote/proofs/JobMachine.lean` (Lean 4, toolchain in proofs/RECEIPT).
-/

namespace CargoRemote

-- BEGIN GENERATED (machine::lean_table; regenerate with CARGO_REMOTE_BLESS=1, never edit by hand)

inductive State where
  | planned
  | validated
  | queued
  | succeeded
  | jobFailed
  | timedOut
  | transportError
  | refused
  deriving DecidableEq, Repr

inductive Event where
  | validateOk
  | validateErr
  | submitOk
  | submitErr
  | pollEmpty
  | pollSucceeded
  | pollFailed
  | pollTransportErr
  | deadlinePassed
  deriving DecidableEq, Repr

def step : State → Event → Option State
  | .planned, .validateOk => some .validated
  | .planned, .validateErr => some .refused
  | .planned, .submitOk => none
  | .planned, .submitErr => none
  | .planned, .pollEmpty => none
  | .planned, .pollSucceeded => none
  | .planned, .pollFailed => none
  | .planned, .pollTransportErr => none
  | .planned, .deadlinePassed => none
  | .validated, .validateOk => none
  | .validated, .validateErr => none
  | .validated, .submitOk => some .queued
  | .validated, .submitErr => some .transportError
  | .validated, .pollEmpty => none
  | .validated, .pollSucceeded => none
  | .validated, .pollFailed => none
  | .validated, .pollTransportErr => none
  | .validated, .deadlinePassed => none
  | .queued, .validateOk => none
  | .queued, .validateErr => none
  | .queued, .submitOk => none
  | .queued, .submitErr => none
  | .queued, .pollEmpty => some .queued
  | .queued, .pollSucceeded => some .succeeded
  | .queued, .pollFailed => some .jobFailed
  | .queued, .pollTransportErr => some .transportError
  | .queued, .deadlinePassed => some .timedOut
  | .succeeded, .validateOk => none
  | .succeeded, .validateErr => none
  | .succeeded, .submitOk => none
  | .succeeded, .submitErr => none
  | .succeeded, .pollEmpty => none
  | .succeeded, .pollSucceeded => none
  | .succeeded, .pollFailed => none
  | .succeeded, .pollTransportErr => none
  | .succeeded, .deadlinePassed => none
  | .jobFailed, .validateOk => none
  | .jobFailed, .validateErr => none
  | .jobFailed, .submitOk => none
  | .jobFailed, .submitErr => none
  | .jobFailed, .pollEmpty => none
  | .jobFailed, .pollSucceeded => none
  | .jobFailed, .pollFailed => none
  | .jobFailed, .pollTransportErr => none
  | .jobFailed, .deadlinePassed => none
  | .timedOut, .validateOk => none
  | .timedOut, .validateErr => none
  | .timedOut, .submitOk => none
  | .timedOut, .submitErr => none
  | .timedOut, .pollEmpty => none
  | .timedOut, .pollSucceeded => none
  | .timedOut, .pollFailed => none
  | .timedOut, .pollTransportErr => none
  | .timedOut, .deadlinePassed => none
  | .transportError, .validateOk => none
  | .transportError, .validateErr => none
  | .transportError, .submitOk => none
  | .transportError, .submitErr => none
  | .transportError, .pollEmpty => none
  | .transportError, .pollSucceeded => none
  | .transportError, .pollFailed => none
  | .transportError, .pollTransportErr => none
  | .transportError, .deadlinePassed => none
  | .refused, .validateOk => none
  | .refused, .validateErr => none
  | .refused, .submitOk => none
  | .refused, .submitErr => none
  | .refused, .pollEmpty => none
  | .refused, .pollSucceeded => none
  | .refused, .pollFailed => none
  | .refused, .pollTransportErr => none
  | .refused, .deadlinePassed => none

def isTerminal : State → Bool
  | .planned => false
  | .validated => false
  | .queued => false
  | .succeeded => true
  | .jobFailed => true
  | .timedOut => true
  | .transportError => true
  | .refused => true

def exitCode : State → Option Nat
  | .planned => none
  | .validated => none
  | .queued => none
  | .succeeded => some 0
  | .jobFailed => some 1
  | .timedOut => some 124
  | .transportError => some 3
  | .refused => some 2

-- END GENERATED

/-- Run a list of events; `none` as soon as one is not accepted (`machine::run`). -/
def run : State → List Event → Option State
  | s, [] => some s
  | s, e :: es =>
    match step s e with
    | none => none
    | some t => run t es

/-- `machine::job_exit` over the integers. -/
def failExit (c : Int) : Int := if 1 ≤ c ∧ c ≤ 255 then c else 1

/-- An end state accepts no event: a verdict, once reached, cannot change. -/
theorem terminal_absorbing : ∀ s e, isTerminal s = true → step s e = none := by
  intro s e h
  cases s <;> cases e <;> simp_all [isTerminal, step]

/-- Exit status 0 is exactly `succeeded`. -/
theorem exit_zero_iff_succeeded : ∀ s, exitCode s = some 0 ↔ s = .succeeded := by
  intro s
  cases s <;> simp [exitCode]

/-- An exit status exists exactly for the end states. -/
theorem exit_defined_iff_terminal : ∀ s, (exitCode s).isSome = isTerminal s := by
  intro s
  cases s <;> rfl

/-- The only way into `succeeded` is a verified successful result while queued. -/
theorem succeeded_only_from_verified_result :
    ∀ s e, step s e = some .succeeded → s = .queued ∧ e = .pollSucceeded := by
  intro s e h
  cases s <;> cases e <;> simp_all [step]

/-- The only ways into `queued`: a successful submit, or an empty poll while queued. -/
theorem queued_only_by_submit_or_wait :
    ∀ s e, step s e = some .queued →
      (s = .validated ∧ e = .submitOk) ∨ (s = .queued ∧ e = .pollEmpty) := by
  intro s e h
  cases s <;> cases e <;> simp_all [step]

/-- The only way into `validated`: a passing validation from `planned`. -/
theorem validated_only_by_validate :
    ∀ s e, step s e = some .validated → s = .planned ∧ e = .validateOk := by
  intro s e h
  cases s <;> cases e <;> simp_all [step]

/-- A deadline never produces a pass. -/
theorem deadline_never_passes : ∀ s, step s .deadlinePassed ≠ some .succeeded := by
  intro s
  cases s <;> simp [step]

/-- No dead end: every open state has an event that ends the run. -/
theorem every_open_state_can_end :
    ∀ s, isTerminal s = false → ∃ e t, step s e = some t ∧ isTerminal t = true := by
  intro s h
  cases s
  case planned => exact ⟨.validateErr, .refused, rfl, rfl⟩
  case validated => exact ⟨.submitErr, .transportError, rfl, rfl⟩
  case queued => exact ⟨.deadlinePassed, .timedOut, rfl, rfl⟩
  all_goals simp [isTerminal] at h

theorem run_succeeded_has_poll :
    ∀ es s, run s es = some .succeeded → s = .succeeded ∨ Event.pollSucceeded ∈ es := by
  intro es
  induction es with
  | nil =>
    intro s h
    simp [run] at h
    exact Or.inl h
  | cons e es ih =>
    intro s h
    cases hs : step s e with
    | none => simp [run, hs] at h
    | some t =>
      simp [run, hs] at h
      rcases ih t h with ht | hm
      · subst ht
        have := succeeded_only_from_verified_result s e hs
        right
        simp [this.2]
      · right
        exact List.mem_cons_of_mem _ hm

theorem run_succeeded_has_submit :
    ∀ es s, run s es = some .succeeded →
      s = .queued ∨ s = .succeeded ∨ Event.submitOk ∈ es := by
  intro es
  induction es with
  | nil =>
    intro s h
    simp [run] at h
    exact Or.inr (Or.inl h)
  | cons e es ih =>
    intro s h
    cases hs : step s e with
    | none => simp [run, hs] at h
    | some t =>
      simp [run, hs] at h
      rcases ih t h with ht | ht | hm
      · subst ht
        rcases queued_only_by_submit_or_wait s e hs with ⟨_, he⟩ | ⟨hq, _⟩
        · right; right; simp [he]
        · left; exact hq
      · subst ht
        exact Or.inl (succeeded_only_from_verified_result s e hs).1
      · right; right
        exact List.mem_cons_of_mem _ hm

theorem run_succeeded_has_validate :
    ∀ es s, run s es = some .succeeded →
      s = .validated ∨ s = .queued ∨ s = .succeeded ∨ Event.validateOk ∈ es := by
  intro es
  induction es with
  | nil =>
    intro s h
    simp [run] at h
    exact Or.inr (Or.inr (Or.inl h))
  | cons e es ih =>
    intro s h
    cases hs : step s e with
    | none => simp [run, hs] at h
    | some t =>
      simp [run, hs] at h
      rcases ih t h with ht | ht | ht | hm
      · subst ht
        have := validated_only_by_validate s e hs
        right; right; right
        simp [this.2]
      · subst ht
        rcases queued_only_by_submit_or_wait s e hs with ⟨hv, _⟩ | ⟨hq, _⟩
        · exact Or.inl hv
        · exact Or.inr (Or.inl hq)
      · subst ht
        exact Or.inr (Or.inl (succeeded_only_from_verified_result s e hs).1)
      · right; right; right
        exact List.mem_cons_of_mem _ hm

/-- A run from `planned` that ends in `succeeded` validated, submitted, and saw a verified
successful result: no path to exit 0 skips a step of the protocol. -/
theorem success_needs_the_whole_protocol :
    ∀ es, run .planned es = some .succeeded →
      Event.validateOk ∈ es ∧ Event.submitOk ∈ es ∧ Event.pollSucceeded ∈ es := by
  intro es h
  refine ⟨?_, ?_, ?_⟩
  · rcases run_succeeded_has_validate es .planned h with h1 | h1 | h1 | h1
    all_goals first | exact h1 | cases h1
  · rcases run_succeeded_has_submit es .planned h with h1 | h1 | h1
    all_goals first | exact h1 | cases h1
  · rcases run_succeeded_has_poll es .planned h with h1 | h1
    all_goals first | exact h1 | cases h1

/-- A failed job's exit status is in 1..=255, so never 0. -/
theorem failExit_range : ∀ c : Int, 1 ≤ failExit c ∧ failExit c ≤ 255 := by
  intro c
  unfold failExit
  split <;> omega

theorem failExit_ne_zero : ∀ c : Int, failExit c ≠ 0 := by
  intro c
  have := failExit_range c
  omega

end CargoRemote

-- AUDIT (tests/proofs_gate.rs reads these lines)
#print axioms CargoRemote.terminal_absorbing
#print axioms CargoRemote.exit_zero_iff_succeeded
#print axioms CargoRemote.exit_defined_iff_terminal
#print axioms CargoRemote.succeeded_only_from_verified_result
#print axioms CargoRemote.queued_only_by_submit_or_wait
#print axioms CargoRemote.validated_only_by_validate
#print axioms CargoRemote.deadline_never_passes
#print axioms CargoRemote.every_open_state_can_end
#print axioms CargoRemote.success_needs_the_whole_protocol
#print axioms CargoRemote.failExit_range
#print axioms CargoRemote.failExit_ne_zero
