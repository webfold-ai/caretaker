import VecMap

/-!
# T1–T4 and R1–R4 over the extracted `fold::apply`

Every statement below is about `extract_fold.fold.apply`, the Aeneas
translation of `crates/fleet-lease/src/fold.rs` (`Extracted.lean`). There is
no hand model of the fold. The list functions `mget`/`mins`/`mset`/`mrem`
from `VecMap.lean` are *proved* to be what the extracted map operations
compute; they are vocabulary for the statements, not assumptions.

No `sorry`; `#print axioms`, pinned by `#guard_msgs`, at the end of the file.
-/

open Aeneas Aeneas.Std Result ControlFlow Error
open extract_fold
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.unusedTactic false
set_option linter.unusedSimpArgs false

namespace FleetLeaseProofs

/-! ## Small extracted helpers -/

deriving instance DecidableEq for model.LeaseState

theorem lstate_eq (a b : model.LeaseState) :
    model.LeaseState.Insts.CoreCmpPartialEqLeaseState.eq a b = ok (decide (a = b)) := by
  cases a <;> cases b <;>
    simp [model.LeaseState.Insts.CoreCmpPartialEqLeaseState.eq, read_discriminant,
      model.LeaseState.read_discriminant]

theorem lstate_ne (a b : model.LeaseState) :
    core.cmp.PartialEq.ne.trait_default model.LeaseState.Insts.CoreCmpPartialEqLeaseState a b =
      ok (decide (a ≠ b)) := by
  simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, lstate_eq]

theorem spec_clone (sp : model.Spec) : model.Spec.Insts.CoreCloneClone.clone sp = ok sp := by
  simp [model.Spec.Insts.CoreCloneClone.clone, lift]

/-! ## `tick` -/

theorem slice_iter_next_lt {T : Type} (it : core.slice.iter.Iter T) (h : it.i < it.slice.length) :
    ∃ x, core.slice.iter.IteratorSliceIter.next it = ok (some x, { it with i := it.i + 1 }) := by
  unfold core.slice.iter.IteratorSliceIter.next
  split
  · exact ⟨_, rfl⟩
  · rename_i hn; exfalso; apply hn; simpa [Slice.len_val] using h

theorem slice_iter_next_ge {T : Type} (it : core.slice.iter.Iter T)
    (h : ¬ it.i < it.slice.length) :
    core.slice.iter.IteratorSliceIter.next it = ok (none, it) := by
  unfold core.slice.iter.IteratorSliceIter.next
  split
  · rename_i hn; exfalso; apply h; simpa [Slice.len_val] using hn
  · rfl

/-- The scan pass never overflows its accumulator and terminates. -/
theorem tick_loop0_spec (now : Std.U64) (it : core.slice.iter.Iter (Std.U64 × model.Lease))
    (acc : alloc.vec.Vec Std.U64) (hacc : acc.val.length ≤ it.i) :
    fold.tick_loop0 it now acc ⦃ _ => True ⦄ := by
  unfold fold.tick_loop0
  apply loop.spec_decr_nat
    (fun (p : core.slice.iter.Iter (Std.U64 × model.Lease) × alloc.vec.Vec Std.U64) =>
      p.1.slice.length - p.1.i)
    (fun p => p.1.slice = it.slice ∧ p.2.val.length ≤ p.1.i)
  · intro p hp
    rcases p with ⟨it1, acc1⟩
    rcases hp with ⟨hs, ha⟩
    simp only at hs ha
    unfold fold.tick_loop0.body
    dsimp only
    by_cases hlt : it1.i < it1.slice.length
    · obtain ⟨x, hx⟩ := slice_iter_next_lt it1 hlt
      rcases x with ⟨job, lease⟩
      have hpush : acc1.val.length < Std.Usize.max := by
        have := it1.slice.property; simp only [Slice.length] at hlt; omega
      obtain ⟨v1, hv1, hv1val⟩ :=
        WP.spec_imp_exists (alloc.vec.Vec.push_spec acc1 job hpush)
      have hlen1 : v1.val.length ≤ it1.i + 1 := by rw [hv1val]; simp; omega
      have hdec : it1.slice.length - (it1.i + 1) < it1.slice.length - it1.i := by omega
      have ha1 : acc1.val.length ≤ it1.i + 1 := by omega
      have hdec' : it.slice.val.length - (it1.i + 1) < it.slice.val.length - it1.i := by
        rw [← hs]; simp only [Slice.length] at hdec; exact hdec
      simp only [hx, bind_ok, lstate_ne]
      by_cases h1 : lease.state = model.LeaseState.Draining <;>
      by_cases h2 : lease.state = model.LeaseState.Expired <;>
      by_cases h3 : lease.deadline_tick.val ≤ now.val <;>
      simp [h1, h2, h3, hv1, hs, hlen1, ha1, hdec, hdec']
    · rw [slice_iter_next_ge it1 hlt]
      simp
  · exact ⟨rfl, hacc⟩

/-- The expire pass: each step is a `get_mut` write-back of an `Expired`
copy of the looked-up lease, so any property of the lease list that such a
step preserves holds at the end. -/
theorem tick_loop1_spec (P : List (Std.U64 × model.Lease) → Prop)
    (it : alloc.vec.into_iter.IntoIter Std.U64) (sm : sorted_map.SortedMap model.Lease)
    (h0 : P sm.entries.val)
    (hstep : ∀ l k lease, P l → mget k l = some lease →
      P (mset k { lease with state := model.LeaseState.Expired } l)) :
    fold.tick_loop1 it sm ⦃ sm' => P sm'.entries.val ⦄ := by
  unfold fold.tick_loop1
  apply loop.spec_decr_nat
    (fun (p : alloc.vec.into_iter.IntoIter Std.U64 × sorted_map.SortedMap model.Lease) =>
      p.1.val.length)
    (fun p => P p.2.entries.val)
  · intro p hp
    rcases p with ⟨it1, sm1⟩
    simp only at hp
    unfold fold.tick_loop1.body
    dsimp only
    cases hit : it1.val with
    | nil =>
      rw [into_iter_next_nil it1 hit]
      simp [hp]
    | cons job tl =>
      obtain ⟨it', hnext, hit'⟩ := into_iter_next_cons it1 job tl hit
      obtain ⟨back, hgm, hb1, hb2⟩ := get_mut_eq sm1 job
      have hdec : it'.val.length < it1.val.length := by rw [hit, hit']; simp
      rw [hnext]
      cases hg : mget job sm1.entries.val with
      | none =>
        have hP : P (back none).entries.val := by rw [hb2]; exact hp
        simp [hgm, hg, hP, hdec, hit']
      | some lease =>
        have hP : P (back (some { lease with state := model.LeaseState.Expired })).entries.val := by
          rw [hb1]; exact hstep _ _ _ hp hg
        simp [hgm, hg, hP, hdec, hit']
  · exact h0

theorem tick_eq (s : model.State) (now : Std.U64) (P : List (Std.U64 × model.Lease) → Prop)
    (h0 : P s.leases.entries.val)
    (hstep : ∀ l k lease, P l → mget k l = some lease →
      P (mset k { lease with state := model.LeaseState.Expired } l)) :
    ∃ sm : sorted_map.SortedMap model.Lease,
      fold.tick s now = ok ({ s with now := now, leases := sm }, alloc.vec.Vec.new model.Effect) ∧
      P sm.entries.val := by
  obtain ⟨te, hte, -⟩ := WP.spec_imp_exists
    (tick_loop0_spec now ⟨alloc.vec.Vec.deref s.leases.entries, 0⟩ (alloc.vec.Vec.new Std.U64)
      (by simp [alloc.vec.Vec.new]))
  obtain ⟨sm, hsm, hP⟩ := WP.spec_imp_exists
    (tick_loop1_spec P (te : alloc.vec.into_iter.IntoIter Std.U64) s.leases h0 hstep)
  refine ⟨sm, ?_, hP⟩
  simp [fold.tick, sorted_map.SortedMap.iter, core.slice.Slice.iter, hte,
    alloc.vec.IntoIteratorVec.into_iter, hsm]

/-! ## T1: `apply` returns `ok` for every state and event

The only failure the extracted code can raise is `Vec::push`/`Vec::insert`
exceeding `usize::MAX` elements (`maximumSizeExceeded`). `Capacity` states
that each map has room for one more element; a Rust `Vec<(u64, _)>` cannot
hold `usize::MAX` elements (the allocation would exceed `isize::MAX` bytes),
so this is the Rust allocation limit, not a restriction on fold inputs.
Everything else — every lookup, loop, `saturating_add`, rejection — is proved
to return `ok`; rejections are the explicit `Effect::Reject` value inside it. -/

def Capacity (s : model.State) : Prop :=
  s.leases.entries.val.length < Std.Usize.max ∧
  s.handle_to_job.entries.val.length < Std.Usize.max ∧
  s.retired.entries.entries.val.length < Std.Usize.max

theorem requested_ok (s : model.State) (j : Std.U64) (p : String) (sp : model.Spec)
    (f : Std.U64) (hcap : s.leases.entries.val.length < Std.Usize.max) :
    ∃ r, fold.requested s j p sp f = ok r := by
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.requested, contains_eq, lease_info_eq, insert_eq' _ _ _ hcap, spec_clone, lift, hr, hm]
  all_goals (repeat' split) <;> simp

theorem spawned_ok (s : model.State) (j h f : Std.U64)
    (hcap : s.handle_to_job.entries.val.length < Std.Usize.max) :
    ∃ r, fold.spawned s j h f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  cases hh : mget h s.handle_to_job.entries.val <;>
  simp [fold.spawned, lease_info_eq, lstate_ne, get_cloned_u64_eq, get_mut_eq',
    insert_eq' _ _ _ hcap, lift, hm, hh]
  all_goals (repeat' split) <;> simp

theorem spawn_failed_ok (s : model.State) (j f : Std.U64) :
    ∃ r, fold.spawn_failed s j f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.spawn_failed, lease_info_eq, lstate_eq, get_mut_eq', lift, hm]
  all_goals (repeat' split) <;> simp

theorem marked_busy_ok (s : model.State) (j f : Std.U64) :
    ∃ r, fold.marked_busy s j f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.marked_busy, lease_info_eq, lstate_ne, get_mut_eq', lift, hm]
  all_goals (repeat' split) <;> simp

theorem released_ok (s : model.State) (j f : Std.U64) :
    ∃ r, fold.released s j f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.released, lease_info_eq, lstate_eq, get_mut_eq', lift, hm]
  all_goals (repeat' split) <;> simp

theorem destroyed_ok (s : model.State) (j h f : Std.U64)
    (hcap : s.retired.entries.entries.val.length < Std.Usize.max) :
    ∃ r, fold.destroyed s j h f = ok r := by
  obtain ⟨o1, m1, hr1, -⟩ := remove_eq s.handle_to_job h
  obtain ⟨o2, m2, hr2, -⟩ := remove_eq s.leases j
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.destroyed, lease_info_eq, hr1, hr2, set_insert_eq' _ _ hcap, lift, hm]
  all_goals (repeat' split) <;> simp

theorem destroy_failed_ok (s : model.State) (j h f : Std.U64) :
    ∃ r, fold.destroy_failed s j h f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.destroy_failed, lease_info_eq, lift, hm]
  all_goals (repeat' split) <;> simp

theorem released_no_lease_ok (s : model.State) (j f : Std.U64)
    (hcap : s.retired.entries.entries.val.length < Std.Usize.max) :
    ∃ r, fold.released_no_lease s j f = ok r := by
  simp [fold.released_no_lease, set_insert_eq' _ _ hcap]

theorem renewed_ok (s : model.State) (j f d : Std.U64) :
    ∃ r, fold.renewed s j f d = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.renewed, renew_info_eq, lstate_eq, get_mut_eq', lift, hm]
  all_goals (repeat' split) <;> simp

theorem expired_ok (s : model.State) (j f : Std.U64) :
    ∃ r, fold.expired s j f = ok r := by
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.expired, lease_info_eq, lstate_eq, get_mut_eq', lift, hm]
  all_goals (repeat' split) <;> simp

/-- **T1.** `apply` is total: for every state with map capacity and every
event it returns `ok (state', effects)` — never a panic, overflow or
divergence. -/
theorem T1_apply_total (s : model.State) (e : model.Event) (hcap : Capacity s) :
    ∃ s' effs, fold.apply s e = ok (s', effs) := by
  obtain ⟨hl, hh, hr⟩ := hcap
  have key : ∃ r, fold.apply s e = ok r := by
    cases e with
    | Tick now =>
      obtain ⟨sm, h, -⟩ := tick_eq s now (fun _ => True) trivial (fun _ _ _ _ _ => trivial)
      exact ⟨_, h⟩
    | Requested j p sp f => exact requested_ok s j p sp f hl
    | Spawned j h f => exact spawned_ok s j h f hh
    | SpawnFailed j f => exact spawn_failed_ok s j f
    | MarkedBusy j f => exact marked_busy_ok s j f
    | Released j f => exact released_ok s j f
    | Destroyed j h f => exact destroyed_ok s j h f hr
    | DestroyFailed j h f => exact destroy_failed_ok s j h f
    | ReleasedNoLease j f => exact released_no_lease_ok s j f hr
    | Renewed j f d => exact renewed_ok s j f d
    | Expired j f => exact expired_ok s j f
  obtain ⟨⟨s', effs⟩, h⟩ := key
  exact ⟨s', effs, h⟩

/-! ## T2: a stale fence leaves the state unchanged -/

@[simp] theorem one_effect_val (e : model.Effect) (h) :
    (alloc.slice.Slice.into_vec (Std.Array.to_slice (Array.make 1#usize [e] h))).val = [e] := by
  simp [alloc.slice.Slice.into_vec, Std.Array.to_slice, alloc.vec.Vec.val]

/-- The eight event kinds whose handler requires the event fence to *equal*
the live lease's fence. -/
inductive EqFenced (j f : Std.U64) : model.Event → Prop
  | spawned (h : Std.U64) : EqFenced j f (.Spawned j h f)
  | spawnFailed : EqFenced j f (.SpawnFailed j f)
  | markedBusy : EqFenced j f (.MarkedBusy j f)
  | released : EqFenced j f (.Released j f)
  | destroyed (h : Std.U64) : EqFenced j f (.Destroyed j h f)
  | destroyFailed (h : Std.U64) : EqFenced j f (.DestroyFailed j h f)
  | renewed (d : Std.U64) : EqFenced j f (.Renewed j f d)
  | expired : EqFenced j f (.Expired j f)

/-- **T2 (Spawned, SpawnFailed, MarkedBusy, Released, Destroyed,
DestroyFailed, Renewed, Expired).** If job `j` has a live lease whose fence
differs from the event's, `apply` returns the *same* state and exactly one
`Reject (StaleFence f lease.fence)`. -/
theorem T2_stale_fence_eq_kinds (s : model.State) (j f : Std.U64) (l : model.Lease)
    (e : model.Event) (he : EqFenced j f e)
    (hl : mget j s.leases.entries.val = some l) (hf : f ≠ l.fence) :
    ∃ effs, fold.apply s e = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j (model.RejectReason.StaleFence f l.fence)] := by
  have hf' : f.val ≠ l.fence.val := u64_ne_val hf
  cases he <;>
  simp [fold.apply, fold.spawned, fold.spawn_failed, fold.marked_busy, fold.released,
    fold.destroyed, fold.destroy_failed, fold.renewed, fold.expired, lease_info_eq,
    renew_info_eq, hl, hf', lift]

/-- **T2 (Requested, live lease).** A `Requested` whose fence is below the
live lease's fence returns the same state and exactly one rejection
(`StaleFence`, or `AlreadyRetired` when the job id is retired — that check
runs first in `fold.rs`). -/
theorem T2_stale_fence_requested (s : model.State) (j : Std.U64) (p : String)
    (sp : model.Spec) (f : Std.U64) (l : model.Lease)
    (hl : mget j s.leases.entries.val = some l) (hf : f.val < l.fence.val) :
    ∃ effs, fold.apply s (.Requested j p sp f) = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j
        (if (mget j s.retired.entries.entries.val).isSome then .AlreadyRetired
         else .StaleFence f l.fence)] := by
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  simp [fold.apply, fold.requested, contains_eq, lease_info_eq, hl, hf, hr, lift]

/-- **T2 (Requested, no lease).** A `Requested` for a job with no lease whose
fence is above the fence counter is rejected and leaves the state unchanged. -/
theorem T2_stale_fence_requested_new (s : model.State) (j : Std.U64) (p : String)
    (sp : model.Spec) (f : Std.U64)
    (hl : mget j s.leases.entries.val = none) (hf : s.next_fence.val < f.val) :
    ∃ effs, fold.apply s (.Requested j p sp f) = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j
        (if (mget j s.retired.entries.entries.val).isSome then .AlreadyRetired
         else .StaleFence f s.next_fence)] := by
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  simp [fold.apply, fold.requested, contains_eq, lease_info_eq, hl, hf, hr, lift]

/-- `ReleasedNoLease` carries a fence that its handler ignores (`_fence` in
`fold.rs`): the result is independent of the fence. -/
theorem released_no_lease_ignores_fence (s : model.State) (j f f' : Std.U64) :
    fold.apply s (.ReleasedNoLease j f) = fold.apply s (.ReleasedNoLease j f') := rfl

/-- **T2 is false for `ReleasedNoLease` on the shipped code.** With a live
lease of fence `F`, a `ReleasedNoLease` carrying any fence `f < F` for a
not-yet-retired job still changes the state (the job id joins `retired`). -/
theorem released_no_lease_stale_changes_state (s : model.State) (j f : Std.U64)
    (l : model.Lease) (hl : mget j s.leases.entries.val = some l) (hf : f.val < l.fence.val)
    (hnr : mget j s.retired.entries.entries.val = none)
    (hcap : s.retired.entries.entries.val.length < Std.Usize.max) :
    ∃ s' effs, fold.apply s (.ReleasedNoLease j f) = ok (s', effs) ∧ s' ≠ s := by
  have hc : fold.apply s (.ReleasedNoLease j f) =
      ok ({ s with retired := minsSet j s.retired hcap }, alloc.vec.Vec.new model.Effect) := by
    simp [fold.apply, fold.released_no_lease, set_insert_eq' _ _ hcap]
  refine ⟨_, _, hc, ?_⟩
  intro heq
  have h1 := congrArg (fun st : model.State => mget j st.retired.entries.entries.val) heq
  simp [minsSet, mget_mins, hnr] at h1

/-! ## T4: at most one live lease per job id, preserved by `apply` -/

/-- Keys strictly increasing, and every entry's key is its lease's `job_id`. -/
def ListInv (l : List (Std.U64 × model.Lease)) : Prop :=
  Sorted l ∧ ∀ p ∈ l, p.2.job_id = p.1

def LeaseInv (s : model.State) : Prop := ListInv s.leases.entries.val

theorem listInv_mset {l : List (Std.U64 × model.Lease)} (hi : ListInv l) {k : Std.U64}
    {lease : model.Lease} (hg : mget k l = some lease) (nl : model.Lease)
    (hnl : nl.job_id = lease.job_id) : ListInv (mset k nl l) := by
  refine ⟨sorted_mset hi.1, ?_⟩
  intro p hp
  rcases mem_mset hp with hp | rfl
  · exact hi.2 p hp
  · simp only; rw [hnl]; exact hi.2 _ (mem_of_mget hg)

theorem listInv_mins {l : List (Std.U64 × model.Lease)} (hi : ListInv l) (k : Std.U64)
    (nl : model.Lease) (hnl : nl.job_id = k) : ListInv (mins k nl l) := by
  refine ⟨sorted_mins hi.1, ?_⟩
  intro p hp
  rcases mem_mins hp with hp | rfl
  · exact hi.2 p hp
  · exact hnl

theorem listInv_mrem {l : List (Std.U64 × model.Lease)} (hi : ListInv l) (k : Std.U64) :
    ListInv (mrem k l) :=
  ⟨sorted_mrem hi.1, fun p hp => hi.2 p (mem_mrem hp)⟩

/-- `ListInv` means: no two entries share a lease `job_id`. -/
theorem at_most_one_of_listInv {l : List (Std.U64 × model.Lease)} (hi : ListInv l)
    {a b : Nat} (ha : a < l.length) (hb : b < l.length)
    (hj : (l[a]).2.job_id = (l[b]).2.job_id) : a = b := by
  apply sorted_key_unique hi.1 ha hb
  rw [← hi.2 _ (List.getElem_mem ha), ← hi.2 _ (List.getElem_mem hb), hj]

theorem marked_busy_inv (s : model.State) (j f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.marked_busy s j f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.marked_busy, lease_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    simp [fold.marked_busy, lease_info_eq, lstate_ne, get_mut_eq', hm, lift] at h
    split_ifs at h <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact hi
      | (simp only [msetBack_some_val]; exact listInv_mset hi hm _ rfl)

theorem released_inv (s : model.State) (j f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.released s j f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.released, lease_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    simp [fold.released, lease_info_eq, lstate_eq, get_mut_eq', hm, lift] at h
    split_ifs at h <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact hi
      | (simp only [msetBack_some_val]; exact listInv_mset hi hm _ rfl)

theorem spawn_failed_inv (s : model.State) (j f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.spawn_failed s j f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.spawn_failed, lease_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    simp [fold.spawn_failed, lease_info_eq, lstate_eq, get_mut_eq', hm, lift] at h
    split_ifs at h <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact hi
      | (simp only [msetBack_some_val]; exact listInv_mset hi hm _ rfl)

theorem renewed_inv (s : model.State) (j f d : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.renewed s j f d = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.renewed, renew_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    simp [fold.renewed, renew_info_eq, lstate_eq, get_mut_eq', hm, lift] at h
    split_ifs at h <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact hi
      | (simp only [msetBack_some_val]; exact listInv_mset hi hm _ rfl)

theorem expired_inv (s : model.State) (j f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.expired s j f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.expired, lease_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    simp [fold.expired, lease_info_eq, lstate_eq, get_mut_eq', hm, lift] at h
    split_ifs at h <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact hi
      | (simp only [msetBack_some_val]; exact listInv_mset hi hm _ rfl)

theorem destroy_failed_inv (s : model.State) (j h f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.destroy_failed s j h f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.destroy_failed, lease_info_eq, hm, lift] at h
  all_goals (try split_ifs at h)
  all_goals ((try simp at h); obtain ⟨rfl, -⟩ := h; exact hi)

theorem released_no_lease_inv (s : model.State) (j f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.released_no_lease s j f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  unfold fold.released_no_lease at h
  obtain ⟨⟨b, ss⟩, -, h2⟩ := bind_eq_ok h
  simp at h2
  obtain ⟨rfl, -⟩ := h2
  exact hi

theorem requested_inv (s : model.State) (j : Std.U64) (p : String) (sp : model.Spec)
    (f : Std.U64) {s' : model.State} {effs : alloc.vec.Vec model.Effect}
    (h : fold.requested s j p sp f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.requested, contains_eq, lease_info_eq, spec_clone, lift, hr, hm] at h
  all_goals (try split_ifs at h)
  all_goals first
    | ((try simp at h); obtain ⟨rfl, -⟩ := h; exact hi)
    | (obtain ⟨⟨o, sm⟩, hins, h2⟩ := bind_eq_ok h
       simp at h2
       obtain ⟨rfl, -⟩ := h2
       simp only
       rw [(insert_ok_inv hins).2]
       exact listInv_mins hi j _ rfl)

theorem spawned_inv (s : model.State) (j hd f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.spawned s j hd f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.spawned, lease_info_eq, hm, lift] at h
    obtain ⟨rfl, -⟩ := h; exact hi
  | some lease =>
    cases hh : mget hd s.handle_to_job.entries.val <;>
    simp [fold.spawned, lease_info_eq, lstate_ne, get_cloned_u64_eq, get_mut_eq', hm, hh,
      lift] at h
    all_goals (try split_ifs at h)
    all_goals first
      | ((try simp at h); obtain ⟨rfl, -⟩ := h; exact hi)
      | (obtain ⟨⟨o, sm⟩, -, h2⟩ := bind_eq_ok h
         simp at h2
         obtain ⟨rfl, -⟩ := h2
         simp only [msetBack_some_val]
         exact listInv_mset hi hm _ rfl)

theorem destroyed_inv (s : model.State) (j hd f : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.destroyed s j hd f = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  obtain ⟨o1, m1, hr1, -⟩ := remove_eq s.handle_to_job hd
  obtain ⟨o2, m2, hr2, hm2⟩ := remove_eq s.leases j
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.destroyed, lease_info_eq, hr1, hr2, hm, lift] at h
  all_goals (try split_ifs at h)
  all_goals (try split at h)
  all_goals (try split_ifs at h)
  all_goals first
    | ((try simp at h); obtain ⟨rfl, -⟩ := h; exact hi)
    | (obtain ⟨⟨b, ss⟩, -, h2⟩ := bind_eq_ok h
       simp at h2
       obtain ⟨rfl, -⟩ := h2
       simp only
       rw [hm2]
       exact listInv_mrem hi j)

theorem tick_inv (s : model.State) (now : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.tick s now = ok (s', effs)) (hi : LeaseInv s) : LeaseInv s' := by
  unfold LeaseInv at *
  obtain ⟨sm, ht, hP⟩ := tick_eq s now ListInv hi
    (fun l k lease hl hg => listInv_mset hl hg _ rfl)
  rw [ht] at h
  simp at h
  obtain ⟨rfl, -⟩ := h
  exact hP

/-- **T4.** If every live lease is keyed by its own `job_id` in a strictly
sorted vector (`LeaseInv`), then so is the state `apply` returns, for every
event. -/
theorem T4_lease_inv_preserved (s : model.State) (e : model.Event) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (hi : LeaseInv s) (h : fold.apply s e = ok (s', effs)) : LeaseInv s' := by
  cases e with
  | Tick now => exact tick_inv s now h hi
  | Requested j p sp f => exact requested_inv s j p sp f h hi
  | Spawned j hd f => exact spawned_inv s j hd f h hi
  | SpawnFailed j f => exact spawn_failed_inv s j f h hi
  | MarkedBusy j f => exact marked_busy_inv s j f h hi
  | Released j f => exact released_inv s j f h hi
  | Destroyed j hd f => exact destroyed_inv s j hd f h hi
  | DestroyFailed j hd f => exact destroy_failed_inv s j hd f h hi
  | ReleasedNoLease j f => exact released_no_lease_inv s j f h hi
  | Renewed j f d => exact renewed_inv s j f d h hi
  | Expired j f => exact expired_inv s j f h hi

/-- **T4 (statement form).** In every state `apply` returns from a state
satisfying `LeaseInv`, no two live leases have the same `job_id`. -/
theorem T4_at_most_one_live_lease_per_job (s : model.State) (e : model.Event)
    {s' : model.State} {effs : alloc.vec.Vec model.Effect}
    (hi : LeaseInv s) (h : fold.apply s e = ok (s', effs))
    (a b : Nat) (ha : a < s'.leases.entries.val.length) (hb : b < s'.leases.entries.val.length)
    (hj : (s'.leases.entries.val[a]).2.job_id = (s'.leases.entries.val[b]).2.job_id) :
    a = b :=
  at_most_one_of_listInv (T4_lease_inv_preserved s e hi h) ha hb hj

/-- The invariant holds for the empty lease map, so by induction it holds on
every state reachable by `apply` from `State::default()`. -/
theorem listInv_nil : ListInv [] := ⟨List.Pairwise.nil, by simp⟩

/-! ## T3: a duplicate `Requested` is idempotent -/

theorem vec_new_val {T : Type} : (alloc.vec.Vec.new T).val = [] := by
  simp [alloc.vec.Vec.new]

/-- **T3.** Applying the same `Requested` event a second time returns exactly
the state the first application produced (whatever that state was), and the
second application's only possible effect is a rejection for that job — in
particular no second `Spawn`, so no second lease. -/
theorem T3_duplicate_requested_idempotent (s : model.State) (j : Std.U64) (p : String)
    (sp : model.Spec) (f : Std.U64) {s1 : model.State} {effs1 : alloc.vec.Vec model.Effect}
    (h1 : fold.apply s (.Requested j p sp f) = ok (s1, effs1)) :
    ∃ effs2, fold.apply s1 (.Requested j p sp f) = ok (s1, effs2) ∧
      ∀ x ∈ effs2.val, ∃ r, x = model.Effect.Reject j r := by
  simp only [fold.apply] at h1 ⊢
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.requested, contains_eq, lease_info_eq, spec_clone, lift, hr, hm] at h1
  all_goals (try split_ifs at h1)
  all_goals first
    | ((try simp at h1); obtain ⟨rfl, -⟩ := h1
       simp [fold.requested, contains_eq, lease_info_eq, lift, hr, hm, vec_new_val]
       try (split_ifs <;> simp [vec_new_val]))
    | (obtain ⟨⟨o, sm⟩, hins, h2⟩ := bind_eq_ok h1
       simp at h2
       obtain ⟨rfl, -⟩ := h2
       have hsm := (insert_ok_inv hins).2
       simp [fold.requested, contains_eq, lease_info_eq, lift, hr, hsm, mget_mins, vec_new_val]
       try (split_ifs <;> simp [vec_new_val]))

/-- **T3 (retry form).** After a `Requested` that created a lease (its effects
contain `Spawn j _ F`), any further `Requested` for `j` carrying the issued
fence `F` is a no-op: same state, no effects. -/
theorem T3_retry_with_issued_fence (s : model.State) (j : Std.U64) (p : String)
    (sp : model.Spec) (f : Std.U64) {s1 : model.State} {effs1 : alloc.vec.Vec model.Effect}
    (h1 : fold.apply s (.Requested j p sp f) = ok (s1, effs1))
    (F : Std.U64) (sp1 : model.Spec) (hspawn : model.Effect.Spawn j sp1 F ∈ effs1.val)
    (p' : String) (sp' : model.Spec) :
    fold.apply s1 (.Requested j p' sp' F) = ok (s1, alloc.vec.Vec.new model.Effect) := by
  simp only [fold.apply] at h1 ⊢
  cases hr : (mget j s.retired.entries.entries.val).isSome <;>
  cases hm : mget j s.leases.entries.val <;>
  simp [fold.requested, contains_eq, lease_info_eq, spec_clone, lift, hr, hm] at h1
  all_goals (try split_ifs at h1)
  all_goals first
    | ((try simp at h1); obtain ⟨rfl, rfl⟩ := h1; simp at hspawn)
    | (obtain ⟨⟨o, sm⟩, hins, h2⟩ := bind_eq_ok h1
       simp at h2
       obtain ⟨rfl, rfl⟩ := h2
       simp at hspawn
       obtain ⟨-, -, rfl⟩ := hspawn
       have hsm := (insert_ok_inv hins).2
       simp [fold.requested, contains_eq, lease_info_eq, lift, hr, hsm, mget_mins])

/-! ## T4 over whole replays -/

/-- Fold a list of events through the extracted `apply`, discarding effects
(the shape of `fold::replay`, which itself is not in the extraction). -/
def applyAll : model.State → List model.Event → Result model.State
  | s, [] => ok s
  | s, e :: es => do
    let (s', _) ← fold.apply s e
    applyAll s' es

/-- **T4 (replay form).** Starting from any state with an empty lease map
(e.g. `State::default()`), every state reached by applying events with the
extracted `apply` has at most one live lease per job id. -/
theorem T4_replay (s : model.State) (hempty : s.leases.entries.val = [])
    (es : List model.Event) {s' : model.State} (h : applyAll s es = ok s') :
    LeaseInv s' := by
  have hi : LeaseInv s := by unfold LeaseInv; rw [hempty]; exact listInv_nil
  clear hempty
  induction es generalizing s with
  | nil => simp [applyAll] at h; rw [← h]; exact hi
  | cons e es ih =>
    simp only [applyAll] at h
    obtain ⟨⟨s1, effs⟩, h1, h2⟩ := bind_eq_ok h
    exact ih s1 h2 (T4_lease_inv_preserved s e hi h1)

/-! ## R1–R4: `Renewed` only extends, only under the live fence, never on a terminal lease -/

/-- Every outcome of `renewed`: either the state is returned unchanged, or the
job has a live lease with the event's fence, not `Draining`/`Expired`, whose
deadline is below `d`, and the only change is that lease's deadline becoming
`d` (the `get_mut` write-back at `j`). -/
theorem renewed_cases (s : model.State) (j f d : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect} (h : fold.renewed s j f d = ok (s', effs)) :
    s' = s ∨ ∃ l, mget j s.leases.entries.val = some l ∧ f = l.fence ∧
      l.state ≠ model.LeaseState.Draining ∧ l.state ≠ model.LeaseState.Expired ∧
      l.deadline_tick.val < d.val ∧
      s' = { s with leases := msetBack j s.leases (some { l with deadline_tick := d }) } := by
  cases hm : mget j s.leases.entries.val with
  | none =>
    simp [fold.renewed, renew_info_eq, hm, lift] at h
    exact Or.inl h.1.symm
  | some lease =>
    simp [fold.renewed, renew_info_eq, lstate_eq, get_mut_eq', hm, lift] at h
    split_ifs at h with h1 h2 h3 h4 <;> simp at h <;> obtain ⟨rfl, -⟩ := h
    all_goals first
      | exact Or.inl rfl
      | (refine Or.inr ⟨lease, rfl, ?_, ?_, ?_, ?_, rfl⟩
         all_goals (simp_all; try scalar_tac))

/-- **R1.** `Renewed` never shortens a deadline and never drops a lease: in a
state satisfying `LeaseInv` (every reachable state, `T4_replay`), every lease
present before the event is present after it with the same fence and state and
a deadline at least as late. -/
theorem R1_renew_never_shortens (s : model.State) (j f d : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect} (hi : LeaseInv s)
    (h : fold.apply s (.Renewed j f d) = ok (s', effs))
    (k : Std.U64) (l : model.Lease) (hl : mget k s.leases.entries.val = some l) :
    ∃ l', mget k s'.leases.entries.val = some l' ∧
      l.deadline_tick.val ≤ l'.deadline_tick.val ∧ l'.fence = l.fence ∧ l'.state = l.state := by
  simp only [fold.apply] at h
  rcases renewed_cases s j f d h with rfl | ⟨l0, hl0, -, -, -, hlt, rfl⟩
  · exact ⟨l, hl, le_refl _, rfl, rfl⟩
  · simp only [msetBack_some_val]
    by_cases hk : k = j
    · subst hk
      have he : l0 = l := Option.some.inj (hl0.symm.trans hl)
      subst he
      exact ⟨_, mget_mset_self _ hl0, by simp; omega, rfl, rfl⟩
    · rw [mget_mset_ne hi.1 hk]
      exact ⟨l, hl, le_refl _, rfl, rfl⟩

/-- **R1 (exact form).** When `Renewed` changes the state, the renewed lease's
deadline is exactly the event's `new_deadline_tick`, which is strictly later
than the old one. -/
theorem R1_renew_sets_later_deadline (s : model.State) (j f d : Std.U64) {s' : model.State}
    {effs : alloc.vec.Vec model.Effect}
    (h : fold.apply s (.Renewed j f d) = ok (s', effs)) (hne : s' ≠ s) :
    ∃ l l', mget j s.leases.entries.val = some l ∧ mget j s'.leases.entries.val = some l' ∧
      l.deadline_tick.val < l'.deadline_tick.val ∧ l'.deadline_tick = d := by
  simp only [fold.apply] at h
  rcases renewed_cases s j f d h with rfl | ⟨l0, hl0, -, -, -, hlt, rfl⟩
  · exact absurd rfl hne
  · refine ⟨l0, { l0 with deadline_tick := d }, hl0, ?_, ?_, rfl⟩
    · simp only [msetBack_some_val]; exact mget_mset_self _ hl0
    · simpa using hlt

/-- **R2.** A `Renewed` whose fence is not the live lease's fence (stale, or
from the future) is a no-op: same state, one `StaleFence` rejection. -/
theorem R2_renew_stale_fence_noop (s : model.State) (j f d : Std.U64) (l : model.Lease)
    (hl : mget j s.leases.entries.val = some l) (hf : f ≠ l.fence) :
    ∃ effs, fold.apply s (.Renewed j f d) = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j (model.RejectReason.StaleFence f l.fence)] :=
  T2_stale_fence_eq_kinds s j f l _ (.renewed d) hl hf

/-- **R3.** `Renewed` on a terminal lease (`Draining` after `Released`, or
`Expired`) is a no-op whatever its fence and deadline: same state, and the
only effect is a rejection for that job. -/
theorem R3_renew_terminal_noop (s : model.State) (j f d : Std.U64) (l : model.Lease)
    (hl : mget j s.leases.entries.val = some l)
    (ht : l.state = model.LeaseState.Draining ∨ l.state = model.LeaseState.Expired) :
    ∃ effs, fold.apply s (.Renewed j f d) = ok (s, effs) ∧
      ∀ x ∈ effs.val, ∃ r, x = model.Effect.Reject j r := by
  by_cases hf : f = l.fence
  · subst hf
    rcases ht with ht | ht <;>
    simp [fold.apply, fold.renewed, renew_info_eq, lstate_eq, hl, ht, lift]
  · obtain ⟨effs, h, hv⟩ := R2_renew_stale_fence_noop s j f d l hl hf
    exact ⟨effs, h, by simp [hv]⟩

/-- **R3 (no lease).** A job whose lease was destroyed (or never existed) is
not resurrected by `Renewed`: same state, one `UnknownJob` rejection. -/
theorem R3_renew_no_lease_noop (s : model.State) (j f d : Std.U64)
    (hl : mget j s.leases.entries.val = none) :
    ∃ effs, fold.apply s (.Renewed j f d) = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j model.RejectReason.UnknownJob] := by
  simp [fold.apply, fold.renewed, renew_info_eq, hl, lift]

/-- **R4.** `Renewed` is idempotent: applying the same event to the state it
produced returns that state again (a redelivered heartbeat applies once). -/
theorem R4_renew_idempotent (s : model.State) (j f d : Std.U64) {s1 : model.State}
    {effs1 : alloc.vec.Vec model.Effect}
    (h1 : fold.apply s (.Renewed j f d) = ok (s1, effs1)) :
    ∃ effs2, fold.apply s1 (.Renewed j f d) = ok (s1, effs2) := by
  simp only [fold.apply] at h1 ⊢
  rcases renewed_cases s j f d h1 with rfl | ⟨l0, hl0, hf, hd, hx, -, rfl⟩
  · exact ⟨_, h1⟩
  · have hm : mget j (mset j { l0 with deadline_tick := d } s.leases.entries.val) =
        some { l0 with deadline_tick := d } := mget_mset_self _ hl0
    subst hf
    simp [fold.renewed, renew_info_eq, lstate_eq, hm, hd, hx, lift]

/-! ## `Expired` -/

/-- **E1.** `Expired` on a lease that is already `Draining` or `Expired`, with
the live fence, changes nothing and emits nothing. With any other fence it is
the `StaleFence` no-op of `T2_stale_fence_eq_kinds`. -/
theorem E1_expire_terminal_noop (s : model.State) (j : Std.U64) (l : model.Lease)
    (hl : mget j s.leases.entries.val = some l)
    (ht : l.state = model.LeaseState.Draining ∨ l.state = model.LeaseState.Expired) :
    fold.apply s (.Expired j l.fence) = ok (s, alloc.vec.Vec.new model.Effect) := by
  rcases ht with ht | ht <;>
  simp [fold.apply, fold.expired, lease_info_eq, lstate_eq, hl, ht, lift]

/-- **E2.** `Expired` never resurrects: with no lease for the job, same state
and one `UnknownJob` rejection. -/
theorem E2_expire_no_lease_noop (s : model.State) (j f : Std.U64)
    (hl : mget j s.leases.entries.val = none) :
    ∃ effs, fold.apply s (.Expired j f) = ok (s, effs) ∧
      effs.val = [model.Effect.Reject j model.RejectReason.UnknownJob] := by
  simp [fold.apply, fold.expired, lease_info_eq, hl, lift]

/-! ## Axioms

Each `#print axioms` is pinned by `#guard_msgs`: if any theorem below starts
depending on `sorryAx` or on any axiom other than `propext`,
`Classical.choice`, `Quot.sound`, the message changes and `lake build` fails. -/

/-- info: 'FleetLeaseProofs.T1_apply_total' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T1_apply_total
/-- info: 'FleetLeaseProofs.T2_stale_fence_eq_kinds' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T2_stale_fence_eq_kinds
/-- info: 'FleetLeaseProofs.T2_stale_fence_requested' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T2_stale_fence_requested
/-- info: 'FleetLeaseProofs.T2_stale_fence_requested_new' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T2_stale_fence_requested_new
/-- info: 'FleetLeaseProofs.released_no_lease_ignores_fence' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms released_no_lease_ignores_fence
/-- info: 'FleetLeaseProofs.released_no_lease_stale_changes_state' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms released_no_lease_stale_changes_state
/-- info: 'FleetLeaseProofs.T3_duplicate_requested_idempotent' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T3_duplicate_requested_idempotent
/-- info: 'FleetLeaseProofs.T3_retry_with_issued_fence' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T3_retry_with_issued_fence
/-- info: 'FleetLeaseProofs.T4_lease_inv_preserved' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T4_lease_inv_preserved
/-- info: 'FleetLeaseProofs.T4_at_most_one_live_lease_per_job' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T4_at_most_one_live_lease_per_job
/-- info: 'FleetLeaseProofs.T4_replay' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms T4_replay
/-- info: 'FleetLeaseProofs.R1_renew_never_shortens' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R1_renew_never_shortens
/-- info: 'FleetLeaseProofs.R1_renew_sets_later_deadline' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R1_renew_sets_later_deadline
/-- info: 'FleetLeaseProofs.R2_renew_stale_fence_noop' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R2_renew_stale_fence_noop
/-- info: 'FleetLeaseProofs.R3_renew_terminal_noop' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R3_renew_terminal_noop
/-- info: 'FleetLeaseProofs.R3_renew_no_lease_noop' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R3_renew_no_lease_noop
/-- info: 'FleetLeaseProofs.R4_renew_idempotent' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms R4_renew_idempotent
/-- info: 'FleetLeaseProofs.E1_expire_terminal_noop' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms E1_expire_terminal_noop
/-- info: 'FleetLeaseProofs.E2_expire_no_lease_noop' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms E2_expire_no_lease_noop
/-- info: 'FleetLeaseProofs.mget_mset_self' depends on axioms: [propext] -/
#guard_msgs in #print axioms mget_mset_self
/-- info: 'FleetLeaseProofs.mget_mset_ne' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms mget_mset_ne
/-- info: 'FleetLeaseProofs.renew_info_eq' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms renew_info_eq
/-- info: 'FleetLeaseProofs.mget_mins' depends on axioms: [propext] -/
#guard_msgs in #print axioms mget_mins
/-- info: 'FleetLeaseProofs.sorted_mins' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms sorted_mins
/-- info: 'FleetLeaseProofs.sorted_mrem' depends on axioms: [propext] -/
#guard_msgs in #print axioms sorted_mrem
/-- info: 'FleetLeaseProofs.sorted_mset' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in #print axioms sorted_mset
/-- info: 'FleetLeaseProofs.mget_of_mem' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms mget_of_mem
/-- info: 'FleetLeaseProofs.position_eq' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms position_eq
/-- info: 'FleetLeaseProofs.get_eq' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms get_eq
/-- info: 'FleetLeaseProofs.lease_info_eq' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms lease_info_eq
/-- info: 'FleetLeaseProofs.get_mut_eq'' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms get_mut_eq'
/-- info: 'FleetLeaseProofs.insert_eq'' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms insert_eq'
/-- info: 'FleetLeaseProofs.insert_ok_inv' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms insert_ok_inv
/-- info: 'FleetLeaseProofs.insert_new_full' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms insert_new_full
/-- info: 'FleetLeaseProofs.remove_eq' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in #print axioms remove_eq

end FleetLeaseProofs
