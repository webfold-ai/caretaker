import Extracted

/-!
# The sorted-Vec map, proved once

`crates/fleet-lease/src/sorted_map.rs` stores a map as a `Vec<(u64, V)>`.
This file gives a list model of what the *extracted* operations compute and
proves, once, the lemmas the fold theorems need:

* `position` returns the length of the prefix of keys below the query
  (`pre`), so every operation acts at the boundary `pre k l ++ suf k l`;
* get after put: `mget k (mins k v l) = some v` (any list);
* put keeps the list sorted and unique: `Sorted l → Sorted (mins k v l)`;
* `mset` (the `get_mut` write-back) keeps every key; `mrem` (remove) keeps
  the list sorted and only drops pairs whose key is the removed one;
* every extracted map operation returns `ok` (`insert` needs room for one
  more element, which is the only overflow in the module).

No `sorry`, no new axioms.
-/

open Aeneas Aeneas.Std Result ControlFlow Error
open extract_fold
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.unusedTactic false
set_option linter.unusedSimpArgs false

namespace FleetLeaseProofs

/-! ## List model -/

section ListModel
variable {V : Type} {α : Type}

/-- Entries scanned past by `position`: the maximal prefix with keys `< k`. -/
def pre (k : Std.U64) : List (Std.U64 × V) → List (Std.U64 × V)
  | [] => []
  | p :: t => if p.1.val < k.val then p :: pre k t else []

/-- The rest of the list, starting at the index `position` returns. -/
def suf (k : Std.U64) : List (Std.U64 × V) → List (Std.U64 × V)
  | [] => []
  | p :: t => if p.1.val < k.val then suf k t else p :: t

/-- What `get` / `lease_info` / `contains_key` read. -/
def mget (k : Std.U64) (l : List (Std.U64 × V)) : Option V :=
  match suf k l with
  | (k', v) :: _ => if k' = k then some v else none
  | [] => none

/-- What `insert` writes: replace the value at `k`, or insert `(k, v)` at the
boundary. -/
def mins (k : Std.U64) (v : V) (l : List (Std.U64 × V)) : List (Std.U64 × V) :=
  pre k l ++ (k, v) ::
    (match suf k l with
     | (k', v') :: t => if k' = k then t else (k', v') :: t
     | [] => [])

/-- What `get_mut` writes back: the value at `k` (if present) becomes `v`. -/
def mset (k : Std.U64) (v : V) (l : List (Std.U64 × V)) : List (Std.U64 × V) :=
  pre k l ++
    (match suf k l with
     | (k', v') :: t => if k' = k then (k', v) :: t else (k', v') :: t
     | [] => [])

/-- What `remove` writes: every pair whose key is not `k`, in order. -/
def mrem (k : Std.U64) (l : List (Std.U64 × V)) : List (Std.U64 × V) :=
  l.filter (fun p => !decide (p.1 = k))

/-- Strictly increasing keys (hence unique keys). -/
def Sorted (l : List (Std.U64 × V)) : Prop :=
  l.Pairwise (fun a b => a.1.val < b.1.val)

theorem u64_ne_val {a b : Std.U64} (h : a ≠ b) : a.val ≠ b.val := by
  intro hv; exact h (UScalar.val_eq_imp a b hv)

theorem pre_append_suf (k : Std.U64) (l : List (Std.U64 × V)) :
    pre k l ++ suf k l = l := by
  induction l with
  | nil => rfl
  | cons p t ih => by_cases h : p.1.val < k.val <;> simp [pre, suf, h, ih]

theorem lt_of_mem_pre {k : Std.U64} {l : List (Std.U64 × V)} {p : Std.U64 × V}
    (h : p ∈ pre k l) : p.1.val < k.val := by
  induction l with
  | nil => simp [pre] at h
  | cons q t ih =>
    by_cases hq : q.1.val < k.val
    · simp only [pre, hq, reduceIte, List.mem_cons] at h
      rcases h with h | h
      · subst h; exact hq
      · exact ih h
    · simp [pre, hq] at h

theorem le_of_suf_cons {k : Std.U64} {l t : List (Std.U64 × V)} {q : Std.U64 × V}
    (h : suf k l = q :: t) : k.val ≤ q.1.val := by
  induction l with
  | nil => simp [suf] at h
  | cons p r ih =>
    by_cases hp : p.1.val < k.val
    · simp only [suf, hp, reduceIte] at h; exact ih h
    · simp only [suf, hp, reduceIte, List.cons.injEq] at h
      rcases h with ⟨rfl, -⟩; omega

theorem pre_of_all_lt {k : Std.U64} (a b : List (Std.U64 × V))
    (h : ∀ p ∈ a, p.1.val < k.val) : pre k (a ++ b) = a ++ pre k b := by
  induction a with
  | nil => rfl
  | cons p t ih =>
    have hp : p.1.val < k.val := h p (by simp)
    simp [pre, hp, ih (fun q hq => h q (by simp [hq]))]

theorem suf_of_all_lt {k : Std.U64} (a b : List (Std.U64 × V))
    (h : ∀ p ∈ a, p.1.val < k.val) : suf k (a ++ b) = suf k b := by
  induction a with
  | nil => rfl
  | cons p t ih =>
    have hp : p.1.val < k.val := h p (by simp)
    simp [suf, hp, ih (fun q hq => h q (by simp [hq]))]

theorem suf_cons_ge {k : Std.U64} (q : Std.U64 × V) (t : List (Std.U64 × V))
    (h : ¬ q.1.val < k.val) : suf k (q :: t) = q :: t := by
  simp [suf, h]

theorem pre_cons_ge {k : Std.U64} (q : Std.U64 × V) (t : List (Std.U64 × V))
    (h : ¬ q.1.val < k.val) : pre k (q :: t) = [] := by
  simp [pre, h]

theorem getElem?_pre_length (k : Std.U64) (l : List (Std.U64 × V)) :
    l[(pre k l).length]? = (suf k l).head? := by
  have h := pre_append_suf k l
  have e : (pre k l ++ suf k l)[(pre k l).length]? = (suf k l).head? := by
    cases suf k l <;> simp
  rw [h] at e; exact e

/-- The index characterisation of `position`'s result is unique. -/
theorem eq_pre_length (k : Std.U64) (l : List (Std.U64 × V)) (i : Nat)
    (hle : i ≤ l.length)
    (hlt : ∀ n < i, ∀ p, l[n]? = some p → p.1.val < k.val)
    (hge : ∀ p, l[i]? = some p → k.val ≤ p.1.val) :
    i = (pre k l).length := by
  induction l generalizing i with
  | nil => simp at hle; simp [pre, hle]
  | cons q t ih =>
    by_cases hq : q.1.val < k.val
    · cases i with
      | zero => have := hge q (by simp); omega
      | succ i =>
        simp only [pre, hq, reduceIte, List.length_cons, Nat.add_right_cancel_iff]
        apply ih i (by simp at hle; omega)
        · intro n hn p hp; exact hlt (n + 1) (by omega) p (by simpa using hp)
        · intro p hp; exact hge p (by simpa using hp)
    · cases i with
      | zero => simp [pre, hq]
      | succ i => have := hlt 0 (by omega) q (by simp); omega

theorem set_opt_none (l : List α) (i : Nat) : l.set_opt i none = l := by
  induction l generalizing i with
  | nil => simp
  | cons x t ih => cases i <;> simp [List.set_opt, ih]

theorem set_opt_self (l : List α) (i : Nat) (x : α) (h : l[i]? = some x) :
    l.set_opt i (some x) = l := by
  induction l generalizing i with
  | nil => simp at h
  | cons y t ih =>
    cases i with
    | zero => simp at h; simp [List.set_opt, h]
    | succ i => simp at h; simp [List.set_opt, ih i h]

theorem set_opt_append (a b : List α) (x : α) :
    (a ++ b).set_opt a.length (some x) = a ++ b.set_opt 0 (some x) := by
  induction a with
  | nil => simp
  | cons y t ih => simp [List.set_opt, ih]

theorem insertIdx_append (a b : List α) (x : α) :
    (a ++ b).insertIdx a.length x = a ++ x :: b := by
  induction a with
  | nil => simp
  | cons y t ih => simp [ih]

/-! ### get after put, key preservation, membership -/

theorem mget_mins (k : Std.U64) (v : V) (l : List (Std.U64 × V)) :
    mget k (mins k v l) = some v := by
  unfold mget mins
  rw [suf_of_all_lt _ _ (fun p hp => lt_of_mem_pre hp), suf_cons_ge _ _ (by simp)]
  simp

theorem mset_of_mget_none {k : Std.U64} {l : List (Std.U64 × V)} (v : V)
    (h : mget k l = none) : mset k v l = l := by
  unfold mget at h
  unfold mset
  conv => rhs; rw [← pre_append_suf k l]
  congr 1
  cases hs : suf k l with
  | nil => rfl
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at h
    by_cases hk : k' = k <;> simp_all

theorem mem_of_mget {k : Std.U64} {l : List (Std.U64 × V)} {v : V}
    (h : mget k l = some v) : (k, v) ∈ l := by
  unfold mget at h
  cases hs : suf k l with
  | nil => rw [hs] at h; simp at h
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at h
    by_cases hk : k' = k
    · simp [hk] at h
      have hm : (k', v') ∈ l := by rw [← pre_append_suf k l, hs]; simp
      rw [hk, h] at hm; exact hm
    · simp [hk] at h

theorem map_fst_mset (k : Std.U64) (v : V) (l : List (Std.U64 × V)) :
    (mset k v l).map Prod.fst = l.map Prod.fst := by
  unfold mset
  conv => rhs; rw [← pre_append_suf k l]
  simp only [List.map_append]
  congr 1
  cases suf k l with
  | nil => rfl
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k <;> simp [hk]

theorem mem_mset {k : Std.U64} {v : V} {l : List (Std.U64 × V)} {p : Std.U64 × V}
    (h : p ∈ mset k v l) : p ∈ l ∨ p = (k, v) := by
  unfold mset at h
  rw [← pre_append_suf k l]
  cases hs : suf k l with
  | nil => rw [hs] at h; simp_all
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at h
    by_cases hk : k' = k
    · subst hk; simp at h; simp; tauto
    · simp [hk] at h; simp; tauto

theorem mem_mins {k : Std.U64} {v : V} {l : List (Std.U64 × V)} {p : Std.U64 × V}
    (h : p ∈ mins k v l) : p ∈ l ∨ p = (k, v) := by
  unfold mins at h
  rw [← pre_append_suf k l]
  cases hs : suf k l with
  | nil => rw [hs] at h; simp_all
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at h
    by_cases hk : k' = k
    · subst hk; simp at h; simp; tauto
    · simp [hk] at h; simp; tauto

theorem mem_mrem {k : Std.U64} {l : List (Std.U64 × V)} {p : Std.U64 × V}
    (h : p ∈ mrem k l) : p ∈ l := by
  unfold mrem at h; exact (List.mem_filter.mp h).1

/-! ### put / write-back / remove keep the list sorted -/

theorem sorted_iff_map (l : List (Std.U64 × V)) :
    Sorted l ↔ (l.map Prod.fst).Pairwise (fun a b => a.val < b.val) := by
  simp [Sorted, List.pairwise_map]

theorem sorted_mset {k : Std.U64} {v : V} {l : List (Std.U64 × V)}
    (h : Sorted l) : Sorted (mset k v l) := by
  rw [sorted_iff_map, map_fst_mset, ← sorted_iff_map]; exact h

theorem sorted_mrem {k : Std.U64} {l : List (Std.U64 × V)}
    (h : Sorted l) : Sorted (mrem k l) := by
  unfold mrem Sorted at *; exact h.filter _

theorem sorted_mins {k : Std.U64} {v : V} {l : List (Std.U64 × V)}
    (h : Sorted l) : Sorted (mins k v l) := by
  have hsplit := pre_append_suf k l
  have h' : Sorted (pre k l ++ suf k l) := by rw [hsplit]; exact h
  unfold Sorted at h'
  rw [List.pairwise_append] at h'
  obtain ⟨hpre, hsuf, hcross⟩ := h'
  unfold mins Sorted
  rw [List.pairwise_append]
  -- `R` is the tail kept after the new pair.
  cases hs : suf k l with
  | nil =>
    simp only [List.pairwise_cons, List.not_mem_nil, false_implies, implies_true,
      List.Pairwise.nil, and_self, List.mem_cons, or_false, forall_eq, true_and]
    exact ⟨hpre, fun a ha => lt_of_mem_pre ha⟩
  | cons q t =>
    rcases q with ⟨k', v'⟩
    have hge : k.val ≤ k'.val := le_of_suf_cons hs
    rw [hs] at hsuf hcross
    rw [List.pairwise_cons] at hsuf
    obtain ⟨hhead, htail⟩ := hsuf
    by_cases hk : k' = k
    · subst hk
      simp only [reduceIte]
      refine ⟨hpre, ?_, ?_⟩
      · rw [List.pairwise_cons]; exact ⟨fun b hb => hhead b hb, htail⟩
      · intro a ha b hb
        simp only [List.mem_cons] at hb
        rcases hb with rfl | hb
        · exact lt_of_mem_pre ha
        · exact hcross a ha b (by simp [hb])
    · have hlt : k.val < k'.val := by have := u64_ne_val hk; omega
      simp only [hk, reduceIte]
      refine ⟨hpre, ?_, ?_⟩
      · rw [List.pairwise_cons]
        refine ⟨?_, ?_⟩
        · intro b hb
          simp only [List.mem_cons] at hb
          rcases hb with rfl | hb
          · exact hlt
          · have := hhead b hb; dsimp only at this ⊢; omega
        · rw [List.pairwise_cons]; exact ⟨hhead, htail⟩
      · intro a ha b hb
        simp only [List.mem_cons] at hb
        rcases hb with rfl | hb
        · exact lt_of_mem_pre ha
        · exact hcross a ha b (by simpa using hb)

/-- In a sorted list a key appears at most once. -/
theorem sorted_key_unique {l : List (Std.U64 × V)} (h : Sorted l)
    {i j : Nat} (hi : i < l.length) (hj : j < l.length)
    (hk : (l[i]).1 = (l[j]).1) : i = j := by
  unfold Sorted at h
  rw [List.pairwise_iff_getElem] at h
  by_contra hne
  rcases Nat.lt_or_gt_of_ne hne with hlt | hlt
  · have := h i j hi hj hlt; rw [hk] at this; omega
  · have := h j i hj hi hlt; rw [hk] at this; omega

/-- For a sorted list, `mget` is ordinary association-list lookup. -/
theorem mget_of_mem {l : List (Std.U64 × V)} (h : Sorted l) {k : Std.U64} {v : V}
    (hm : (k, v) ∈ l) : mget k l = some v := by
  have hsplit := pre_append_suf k l
  have h' : Sorted (pre k l ++ suf k l) := by rw [hsplit]; exact h
  unfold Sorted at h'
  rw [List.pairwise_append] at h'
  obtain ⟨-, hsuf, -⟩ := h'
  rw [← hsplit, List.mem_append] at hm
  rcases hm with hm | hm
  · have := lt_of_mem_pre hm; simp at this
  · unfold mget
    cases hs : suf k l with
    | nil => rw [hs] at hm; simp at hm
    | cons q t =>
      rcases q with ⟨k', v'⟩
      have hge : k.val ≤ k'.val := le_of_suf_cons hs
      rw [hs] at hm hsuf
      rw [List.pairwise_cons] at hsuf
      simp only [List.mem_cons] at hm
      rcases hm with hm | hm
      · simp only [Prod.mk.injEq] at hm
        obtain ⟨rfl, rfl⟩ := hm
        simp
      · have := hsuf.1 (k, v) hm; dsimp only at this; omega

/-- Reading back a `get_mut` write-back at a present key gives the written value. -/
theorem mget_mset_self {k : Std.U64} {l : List (Std.U64 × V)} {v0 : V} (v : V)
    (h : mget k l = some v0) : mget k (mset k v l) = some v := by
  unfold mget at h
  unfold mget mset
  rw [suf_of_all_lt _ _ (fun p hp => lt_of_mem_pre hp)]
  cases hs : suf k l with
  | nil => rw [hs] at h; simp at h
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at h
    by_cases hk : k' = k
    · subst hk; simp [suf]
    · simp [hk] at h

/-- A write-back at `k` keeps every pair whose key is not `k`. -/
theorem mem_mset_of_ne {k : Std.U64} {v : V} {l : List (Std.U64 × V)} {p : Std.U64 × V}
    (hp : p ∈ l) (hne : p.1 ≠ k) : p ∈ mset k v l := by
  unfold mset
  rw [← pre_append_suf k l, List.mem_append] at hp
  rw [List.mem_append]
  rcases hp with hp | hp
  · exact Or.inl hp
  · right
    cases hs : suf k l with
    | nil => rw [hs] at hp; simp at hp
    | cons q t =>
      rcases q with ⟨k', v'⟩
      rw [hs] at hp
      by_cases hk : k' = k
      · subst hk
        simp only [List.mem_cons] at hp
        rcases hp with rfl | hp
        · exact absurd rfl hne
        · simp [hp]
      · simpa [hk] using hp

/-- For a sorted list, a write-back at `j` does not change the lookup of any other key. -/
theorem mget_mset_ne {l : List (Std.U64 × V)} (h : Sorted l) {j k : Std.U64} (hne : k ≠ j)
    (v : V) : mget k (mset j v l) = mget k l := by
  cases hg : mget k l with
  | some w => exact mget_of_mem (sorted_mset h) (mem_mset_of_ne (mem_of_mget hg) hne)
  | none =>
    cases hg' : mget k (mset j v l) with
    | none => rfl
    | some w =>
      rcases mem_mset (mem_of_mget hg') with hm | hm
      · rw [mget_of_mem h hm] at hg; cases hg
      · simp only [Prod.mk.injEq] at hm; exact absurd hm.1 hne

end ListModel

/-! ## The extracted operations compute the list model -/

section Extracted
variable {V : Type}

theorem slice_get_eq {T : Type} (s : Slice T) (i : Std.Usize) :
    core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice T) s i =
      ok (s.val[i.val]?) := by
  simp [core.slice.Slice.get, core.slice.index.SliceIndexUsizeSlice]

theorem slice_get_mut_eq {T : Type} (s : Slice T) (i : Std.Usize) :
    core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice T) s i =
      ok (s.val[i.val]?, s.set_opt i) := by
  simp [core.slice.Slice.get_mut, core.slice.index.SliceIndexUsizeSlice]

/-- `position` terminates inside the bounds; every scanned key is below the
query and the stopping key is not. -/
theorem position_order_spec (m : sorted_map.SortedMap V) (key : Std.U64) :
    sorted_map.SortedMap.position m key ⦃ i =>
      i.val ≤ m.entries.val.length ∧
      (∀ n < i.val, ∀ pair, m.entries.val[n]? = some pair → pair.1.val < key.val) ∧
      (∀ pair, m.entries.val[i.val]? = some pair → key.val ≤ pair.1.val) ⦄ := by
  unfold sorted_map.SortedMap.position sorted_map.SortedMap.position_loop
  apply loop.spec_decr_nat
    (fun (p : Std.Usize × Bool) =>
      2 * (m.entries.val.length - p.1.val) + if p.2 then 1 else 0)
    (fun p => p.1.val ≤ m.entries.val.length ∧
      (∀ n < p.1.val, ∀ pair, m.entries.val[n]? = some pair → pair.1.val < key.val) ∧
      (p.2 = false → ∀ pair, m.entries.val[p.1.val]? = some pair → key.val ≤ pair.1.val))
  · intro p hp
    rcases p with ⟨i, searching⟩
    rcases hp with ⟨hbound, hprefix, hstop⟩
    simp only [Prod.fst, Prod.snd] at hbound hprefix hstop
    unfold sorted_map.SortedMap.position_loop.body
    cases searching <;> simp only [Bool.false_eq_true, Bool.true_eq, reduceIte]
    · simp only [WP.spec_ok]
      exact ⟨hbound, hprefix, hstop rfl⟩
    · by_cases hi : i.val < m.entries.val.length
      · have hi' : i < alloc.vec.Vec.len m.entries := by scalar_tac
        simp only [hi', reduceIte, slice_get_eq, bind_ok]
        simp only [alloc.vec.Vec.deref, Slice.from_val]
        cases ho : m.entries.val[i.val]? with
        | none =>
          simp only [List.getElem?_eq_none_iff] at ho
          omega
        | some pair =>
          rcases pair with ⟨stored, value⟩
          by_cases hk : stored.val < key.val
          · simp [hk]
            have hadd : i.val + (1#usize).val ≤ Std.Usize.max := by
              have hlen := m.entries.property
              scalar_tac
            step with UScalar.add_spec as ⟨next, hnext⟩
            refine ⟨?_, ?_, ?_, ?_⟩
            · scalar_tac
            · intro n hn a b he
              by_cases hni : n < i.val
              · exact hprefix n hni (a, b) he
              · have heq : n = i.val := by scalar_tac
                subst n
                rw [ho] at he
                simp only [Option.some.injEq, Prod.mk.injEq] at he
                rw [← he.1]; exact hk
            · simp
            · scalar_tac
          · simp [hk]
            refine ⟨hbound, ?_, ?_⟩
            · intro n hn a b he
              exact hprefix n hn (a, b) he
            · intro a b he
              rw [ho] at he
              simp only [Option.some.injEq, Prod.mk.injEq] at he
              rw [← he.1]; omega
      · have hi' : ¬ i < alloc.vec.Vec.len m.entries := by scalar_tac
        simp only [hi', reduceIte, WP.spec_ok]
        refine ⟨hbound, hprefix, ?_⟩
        intro pair he
        have hnone : m.entries.val[i.val]? = none := by
          simp only [List.getElem?_eq_none_iff]; omega
        simp [hnone] at he
  · simp

/-- `position` returns the length of the scanned prefix `pre`. -/
theorem position_eq (m : sorted_map.SortedMap V) (key : Std.U64) :
    ∃ i : Std.Usize, sorted_map.SortedMap.position m key = ok i ∧
      i.val = (pre key m.entries.val).length := by
  obtain ⟨i, hi, hb, hlt, hge⟩ := WP.spec_imp_exists (position_order_spec m key)
  exact ⟨i, hi, eq_pre_length key _ _ hb hlt hge⟩

theorem at_position {m : sorted_map.SortedMap V} {key : Std.U64} {i : Std.Usize}
    (hiv : i.val = (pre key m.entries.val).length) :
    m.entries.val[i.val]? = (suf key m.entries.val).head? := by
  rw [hiv, getElem?_pre_length]

theorem get_eq (m : sorted_map.SortedMap V) (k : Std.U64) :
    sorted_map.SortedMap.get m k = ok (mget k m.entries.val) := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  simp only [sorted_map.SortedMap.get, hi, bind_ok, slice_get_eq, alloc.vec.Vec.deref,
    Slice.from_val]
  rw [hat]
  unfold mget
  cases suf k m.entries.val with
  | nil => simp
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k <;> simp [hk]

theorem get_cloned_u64_eq (m : sorted_map.SortedMap Std.U64) (k : Std.U64) :
    sorted_map.SortedMap.get_cloned core.clone.CloneU64 m k = ok (mget k m.entries.val) := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  simp only [sorted_map.SortedMap.get_cloned, hi, bind_ok, slice_get_eq, alloc.vec.Vec.deref,
    Slice.from_val]
  rw [hat]
  unfold mget
  cases suf k m.entries.val with
  | nil => simp
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k <;> simp [hk, core.clone.CloneU64]

theorem lease_info_eq (m : sorted_map.SortedMap model.Lease) (k : Std.U64) :
    sorted_map.SortedMapLease.lease_info m k =
      ok (match mget k m.entries.val with
          | some l => some (l.fence, l.state, l.handle)
          | none => none) := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  simp only [sorted_map.SortedMapLease.lease_info, hi, bind_ok, slice_get_eq,
    alloc.vec.Vec.deref, Slice.from_val]
  rw [hat]
  unfold mget
  cases suf k m.entries.val with
  | nil => simp
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k <;> simp [hk]

theorem renew_info_eq (m : sorted_map.SortedMap model.Lease) (k : Std.U64) :
    sorted_map.SortedMapLease.renew_info m k =
      ok (match mget k m.entries.val with
          | some l => some (l.fence, l.state, l.deadline_tick)
          | none => none) := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  simp only [sorted_map.SortedMapLease.renew_info, hi, bind_ok, slice_get_eq,
    alloc.vec.Vec.deref, Slice.from_val]
  rw [hat]
  unfold mget
  cases suf k m.entries.val with
  | nil => simp
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k <;> simp [hk]

theorem contains_key_eq (m : sorted_map.SortedMap V) (k : Std.U64) :
    sorted_map.SortedMap.contains_key m k = ok (mget k m.entries.val).isSome := by
  simp only [sorted_map.SortedMap.contains_key, get_eq, bind_ok]
  cases mget k m.entries.val <;> simp

theorem contains_eq (s : sorted_map.SortedSet) (k : Std.U64) :
    sorted_map.SortedSet.contains s k = ok (mget k s.entries.entries.val).isSome := by
  simp only [sorted_map.SortedSet.contains, contains_key_eq]

theorem set_opt_at_pre (k : Std.U64) (l : List (Std.U64 × V)) (x : Std.U64 × V) :
    l.set_opt (pre k l).length (some x) = pre k l ++ (suf k l).set_opt 0 (some x) := by
  have h := set_opt_append (pre k l) (suf k l) x
  rw [pre_append_suf] at h; exact h

theorem insertIdx_at_pre (k : Std.U64) (l : List (Std.U64 × V)) (x : Std.U64 × V) :
    l.insertIdx (pre k l).length x = pre k l ++ x :: suf k l := by
  have h := insertIdx_append (pre k l) (suf k l) x
  rw [pre_append_suf] at h; exact h

theorem vec_val_mk {T : Type} (s : Slice T) :
    (({ slice := s } : alloc.vec.Vec T)).val = s.val := rfl

theorem slice_set_opt_none {T : Type} (s : Slice T) (i : Std.Usize) : s.set_opt i none = s := by
  rw [Slice.eq_iff, Slice.set_opt_val_eq, set_opt_none]

theorem slice_set_opt_self {T : Type} (s : Slice T) (i : Std.Usize) (x : T)
    (h : s.val[i.val]? = some x) : s.set_opt i (some x) = s := by
  rw [Slice.eq_iff, Slice.set_opt_val_eq, set_opt_self _ _ _ h]

@[simp] theorem vec_mk_slice {T : Type} (v : alloc.vec.Vec T) : alloc.vec.Vec.mk v.slice = v :=
  rfl

/-- `get_mut` reads `mget` and its write-back is `mset` (or the identity). -/
theorem get_mut_eq (m : sorted_map.SortedMap V) (k : Std.U64) :
    ∃ back : Option V → sorted_map.SortedMap V,
      sorted_map.SortedMap.get_mut m k = ok (mget k m.entries.val, back) ∧
      (∀ y, (back (some y)).entries.val = mset k y m.entries.val) ∧
      (back none).entries.val = m.entries.val := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  have hat' : m.entries.slice.val[i.val]? = (suf k m.entries.val).head? := hat
  have hsplit := pre_append_suf k m.entries.val
  unfold mget mset
  cases hs : suf k m.entries.val with
  | nil =>
    rw [hs] at hat'
    simp only [List.head?_nil] at hat'
    rw [hs, List.append_nil] at hsplit
    simp [sorted_map.SortedMap.get_mut, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
      hat', slice_set_opt_none]
    intro _; exact hsplit.symm
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at hat'
    simp only [List.head?_cons] at hat'
    by_cases hk : k' = k
    · subst hk
      simp [sorted_map.SortedMap.get_mut, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
        hat']
      refine ⟨?_, ?_⟩
      · intro y
        simp only [vec_val_mk, Slice.set_opt_val_eq]
        change m.entries.val.set_opt i.val (some (k', y)) = _
        rw [hiv, set_opt_at_pre, hs]; simp
      · simp only [vec_val_mk, slice_set_opt_self _ _ _ hat']; rfl
    · simp [sorted_map.SortedMap.get_mut, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
        hat', hk, slice_set_opt_self _ _ _ hat']
      rw [hs] at hsplit; intro _; exact hsplit.symm

/-- Put: `insert` returns the previous value and writes `mins`. It needs room
for one more element only when the key is new. -/
theorem insert_eq (m : sorted_map.SortedMap V) (k : Std.U64) (v : V)
    (hcap : (mget k m.entries.val).isSome ∨ m.entries.val.length < Std.Usize.max) :
    ∃ m' : sorted_map.SortedMap V,
      sorted_map.SortedMap.insert m k v = ok (mget k m.entries.val, m') ∧
      m'.entries.val = mins k v m.entries.val := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  have hat' : m.entries.slice.val[i.val]? = (suf k m.entries.val).head? := hat
  have hsplit := pre_append_suf k m.entries.val
  unfold mget mins
  unfold mget at hcap
  cases hs : suf k m.entries.val with
  | nil =>
    rw [hs] at hat'
    simp only [List.head?_nil] at hat'
    have hroom : m.entries.val.length < Std.Usize.max := by rw [hs] at hcap; simpa using hcap
    rw [hs, List.append_nil] at hsplit
    have hlen : i.val = m.entries.val.length := by
      rw [hiv]; conv => rhs; rw [← hsplit]
    obtain ⟨v1, hv1, hv1val⟩ :=
      WP.spec_imp_exists (alloc.vec.Vec.push_spec m.entries (k, v) hroom)
    simp [sorted_map.SortedMap.insert, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
      hat', slice_set_opt_none]
    split
    · rw [hv1]; simp only [bind_ok]
      refine ⟨_, rfl, ?_⟩
      rw [hv1val]; conv => lhs; rw [← hsplit]
    · rename_i hne
      exfalso; apply hne
      apply UScalar.val_eq_imp
      simp [hlen]
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at hat'
    simp only [List.head?_cons] at hat'
    by_cases hk : k' = k
    · subst hk
      simp [sorted_map.SortedMap.insert, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
        hat', core.mem.replace]
      simp only [vec_val_mk, Slice.set_opt_val_eq]
      change m.entries.val.set_opt i.val (some (k', v)) = _
      rw [hiv, set_opt_at_pre, hs]; simp
    · have hlt : i.val < m.entries.val.length := by
        rw [hiv]; conv => rhs; rw [← hsplit]
        rw [hs]; simp
      have hroom : m.entries.val.length < Std.Usize.max := by
        rw [hs] at hcap; simpa [hk] using hcap
      obtain ⟨v1, hv1, hv1val⟩ :=
        WP.spec_imp_exists (alloc.vec.Vec.insert_spec m.entries i (k, v) hlt hroom)
      simp [sorted_map.SortedMap.insert, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
        hat', hk, slice_set_opt_self _ _ _ hat']
      split
      · rename_i heq
        exfalso
        have := congrArg UScalar.val heq
        simp at this; omega
      · rw [hv1]; simp only [bind_ok]
        refine ⟨_, rfl, ?_⟩
        rw [hv1val, hiv, insertIdx_at_pre, hs]

theorem set_insert_eq (s : sorted_map.SortedSet) (k : Std.U64)
    (hcap : s.entries.entries.val.length < Std.Usize.max) :
    ∃ b s', sorted_map.SortedSet.insert s k = ok (b, s') ∧
      s'.entries.entries.val = mins k () s.entries.entries.val := by
  obtain ⟨m', hm, hval⟩ := insert_eq s.entries k () (Or.inr hcap)
  simp only [sorted_map.SortedSet.insert, hm, bind_ok]
  cases mget k s.entries.entries.val <;> exact ⟨_, _, rfl, hval⟩

theorem into_iter_next_nil {T : Type} (it : alloc.vec.into_iter.IntoIter T) (h : it.val = []) :
    alloc.vec.into_iter.IteratorIntoIter.next it = ok (none, it) := by
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split <;> first | rfl | simp_all

theorem into_iter_next_cons {T : Type} (it : alloc.vec.into_iter.IntoIter T) (hd : T) (tl : List T)
    (h : it.val = hd :: tl) :
    ∃ it' : alloc.vec.into_iter.IntoIter T,
      alloc.vec.into_iter.IteratorIntoIter.next it = ok (some hd, it') ∧ it'.val = tl := by
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split
  · simp_all
  · rename_i hd' tl' h'
    rw [h] at h'
    simp only [List.cons.injEq] at h'
    obtain ⟨rfl, rfl⟩ := h'
    exact ⟨_, rfl, by simp⟩

theorem remove_loop_spec (key : Std.U64) (it : alloc.vec.into_iter.IntoIter (Std.U64 × V))
    (acc : alloc.vec.Vec (Std.U64 × V))
    (removed : Option V) (hlen : acc.val.length + it.val.length ≤ Std.Usize.max) :
    sorted_map.SortedMap.remove_loop it acc key removed ⦃ r =>
      r.1.val = acc.val ++ mrem key it.val ⦄ := by
  unfold sorted_map.SortedMap.remove_loop
  apply loop.spec_decr_nat
    (fun (p : alloc.vec.into_iter.IntoIter (Std.U64 × V) × alloc.vec.Vec (Std.U64 × V) ×
        Option V) =>
      p.1.val.length)
    (fun p => p.2.1.val ++ mrem key p.1.val = acc.val ++ mrem key it.val ∧
      p.2.1.val.length + p.1.val.length ≤ Std.Usize.max)
  · intro p hp
    rcases p with ⟨it1, acc1, rem1⟩
    rcases hp with ⟨hinv, hb⟩
    simp only at hinv hb
    unfold sorted_map.SortedMap.remove_loop.body
    dsimp only
    cases hit : it1.val with
    | nil =>
      rw [into_iter_next_nil it1 hit]
      have h1 : acc1.val = acc.val ++ mrem key it.val := by
        rw [← hinv, hit]; simp [mrem]
      simp [h1]
    | cons hd tl =>
      obtain ⟨it', hnext, hit'⟩ := into_iter_next_cons it1 hd tl hit
      rw [hnext]
      rcases hd with ⟨stored, value⟩
      rw [hit] at hb; simp only [List.length_cons] at hb
      have h3 : it'.val.length < it1.val.length := by rw [hit, hit']; simp
      by_cases hk : stored = key
      · have h1 : acc1.val ++ mrem key it'.val = acc.val ++ mrem key it.val := by
          rw [← hinv, hit, hit']; simp [mrem, hk]
        have h2 : acc1.val.length + it'.val.length ≤ Std.Usize.max := by
          rw [hit']; omega
        simp [hk, h1, h2, h3]; simp [hit']
      · have hpush : acc1.val.length < Std.Usize.max := by omega
        obtain ⟨v1, hv1, hv1val⟩ :=
          WP.spec_imp_exists (alloc.vec.Vec.push_spec acc1 (stored, value) hpush)
        have h1 : v1.val ++ mrem key it'.val = acc.val ++ mrem key it.val := by
          rw [← hinv, hv1val, hit, hit']; simp [mrem, hk]
        have h2 : v1.val.length + it'.val.length ≤ Std.Usize.max := by
          rw [hv1val, hit']; simp; omega
        simp [hk, hv1, h1, h2, h3]; simp [hit']
  · exact ⟨rfl, hlen⟩

/-- Remove keeps exactly the pairs whose key differs, in order. -/
theorem remove_eq (m : sorted_map.SortedMap V) (k : Std.U64) :
    ∃ o m', sorted_map.SortedMap.remove m k = ok (o, m') ∧
      m'.entries.val = mrem k m.entries.val := by
  have hlen : (alloc.vec.Vec.new (Std.U64 × V)).val.length + m.entries.val.length ≤
      Std.Usize.max := by
    simp [alloc.vec.Vec.new]
  obtain ⟨⟨r1, r2⟩, hr, hrval⟩ :=
    WP.spec_imp_exists (remove_loop_spec k (m.entries : alloc.vec.into_iter.IntoIter _)
      (alloc.vec.Vec.new _) none hlen)
  have h1 : r1.val = mrem k m.entries.val := by rw [hrval]; simp [alloc.vec.Vec.new]
  have h2 : sorted_map.SortedMap.remove m k = ok (r2, ⟨r1⟩) := by
    simp [sorted_map.SortedMap.remove, core.mem.replace, alloc.vec.IntoIteratorVec.into_iter, hr]
  exact ⟨_, _, h2, h1⟩

/-! ### Rewrite-ready forms (explicit results) -/

theorem length_mset (k : Std.U64) (v : V) (l : List (Std.U64 × V)) :
    (mset k v l).length = l.length := by
  have := congrArg List.length (map_fst_mset k v l); simpa using this

theorem length_mins_le (k : Std.U64) (v : V) (l : List (Std.U64 × V)) :
    (mins k v l).length ≤ l.length + 1 := by
  have h := pre_append_suf k l
  unfold mins
  conv => rhs; rw [← h]
  cases suf k l with
  | nil => simp
  | cons q t =>
    rcases q with ⟨k', v'⟩
    by_cases hk : k' = k
    · simp [hk]
    · simp [hk]; omega

theorem sortedmap_ext {a b : sorted_map.SortedMap V} (h : a.entries.val = b.entries.val) :
    a = b := by
  cases a; cases b; simp only [sorted_map.SortedMap.mk.injEq]; exact alloc.vec.Vec.ext _ _ h

/-- The write-back closure `get_mut` returns, as a function of the list model. -/
def msetBack (k : Std.U64) (m : sorted_map.SortedMap V) : Option V → sorted_map.SortedMap V
  | some y => ⟨alloc.vec.Vec.from (mset k y m.entries.val)
      (by rw [length_mset]; exact m.entries.property)⟩
  | none => m

theorem get_mut_eq' (m : sorted_map.SortedMap V) (k : Std.U64) :
    sorted_map.SortedMap.get_mut m k = ok (mget k m.entries.val, msetBack k m) := by
  obtain ⟨back, h, h1, h2⟩ := get_mut_eq m k
  rw [h]
  have : back = msetBack k m := by
    funext o
    cases o with
    | none => exact sortedmap_ext h2
    | some y => apply sortedmap_ext; rw [h1]; simp [msetBack]
  rw [this]

/-- The map `insert` writes, as a function of the list model. -/
def minsMap (k : Std.U64) (v : V) (m : sorted_map.SortedMap V)
    (hcap : m.entries.val.length < Std.Usize.max) : sorted_map.SortedMap V :=
  ⟨alloc.vec.Vec.from (mins k v m.entries.val)
    (by have := length_mins_le k v m.entries.val; omega)⟩

theorem insert_eq' (m : sorted_map.SortedMap V) (k : Std.U64) (v : V)
    (hcap : m.entries.val.length < Std.Usize.max) :
    sorted_map.SortedMap.insert m k v = ok (mget k m.entries.val, minsMap k v m hcap) := by
  obtain ⟨m', h, h1⟩ := insert_eq m k v (Or.inr hcap)
  rw [h]
  have : m' = minsMap k v m hcap := by
    apply sortedmap_ext; rw [h1]; simp [minsMap]
  rw [this]

def minsSet (k : Std.U64) (s : sorted_map.SortedSet)
    (hcap : s.entries.entries.val.length < Std.Usize.max) : sorted_map.SortedSet :=
  ⟨minsMap k () s.entries hcap⟩

theorem set_insert_eq' (s : sorted_map.SortedSet) (k : Std.U64)
    (hcap : s.entries.entries.val.length < Std.Usize.max) :
    sorted_map.SortedSet.insert s k =
      ok ((mget k s.entries.entries.val).isNone, minsSet k s hcap) := by
  simp only [sorted_map.SortedSet.insert, insert_eq' _ _ _ hcap, bind_ok, minsSet]
  cases mget k s.entries.entries.val <;> rfl

@[simp] theorem minsMap_val (k : Std.U64) (v : V) (m : sorted_map.SortedMap V) (hcap) :
    (minsMap k v m hcap).entries.val = mins k v m.entries.val := by
  simp [minsMap]

@[simp] theorem msetBack_some_val (k : Std.U64) (m : sorted_map.SortedMap V) (y : V) :
    (msetBack k m (some y)).entries.val = mset k y m.entries.val := by
  simp [msetBack]

/-! ### Inverting an `ok` result (no capacity assumption) -/

theorem bind_eq_ok {α β : Type} {x : Result α} {f : α → Result β} {y : β}
    (h : (x >>= f) = ok y) : ∃ a, x = ok a ∧ f a = ok y := by
  cases x using Result.cases with
  | ret a => exact ⟨a, rfl, by simpa using h⟩
  | vis e k => simp at h
  | div => simp at h

theorem push_full {T : Type} (v : alloc.vec.Vec T) (x : T) (h : v.val.length = Std.Usize.max) :
    alloc.vec.Vec.push v x = fail .maximumSizeExceeded := by
  unfold alloc.vec.Vec.push
  have hu : Std.U32.max ≤ Std.Usize.max := by scalar_tac
  rw [dif_neg (by simp [h]; omega)]

theorem vec_insert_full {T : Type} (v : alloc.vec.Vec T) (i : Std.Usize) (x : T)
    (hi : i.val < v.val.length) (h : v.val.length = Std.Usize.max) :
    alloc.vec.Vec.insert v i x = fail .maximumSizeExceeded := by
  have hi' : i.val < Std.Usize.max := by omega
  simp [alloc.vec.Vec.insert, hi, h, hi']

/-- A new key cannot be inserted into a vector already holding `usize::MAX`
entries: `insert` fails (this is the only failure in the module). -/
theorem insert_new_full (m : sorted_map.SortedMap V) (k : Std.U64) (v : V)
    (hg : mget k m.entries.val = none) (hfull : m.entries.val.length = Std.Usize.max) :
    sorted_map.SortedMap.insert m k v = fail .maximumSizeExceeded := by
  obtain ⟨i, hi, hiv⟩ := position_eq m k
  have hat := at_position hiv
  have hat' : m.entries.slice.val[i.val]? = (suf k m.entries.val).head? := hat
  have hsplit := pre_append_suf k m.entries.val
  unfold mget at hg
  cases hs : suf k m.entries.val with
  | nil =>
    rw [hs] at hat'
    simp only [List.head?_nil] at hat'
    rw [hs, List.append_nil] at hsplit
    have hlen : i.val = m.entries.val.length := by
      rw [hiv]; conv => rhs; rw [← hsplit]
    simp [sorted_map.SortedMap.insert, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
      hat', slice_set_opt_none]
    split
    · rw [push_full _ _ hfull]; simp
    · rename_i hne
      exfalso; apply hne
      apply UScalar.val_eq_imp
      simp [hlen]
  | cons q t =>
    rcases q with ⟨k', v'⟩
    rw [hs] at hat' hg
    simp only [List.head?_cons] at hat'
    by_cases hk : k' = k
    · simp [hk] at hg
    · have hlt : i.val < m.entries.val.length := by
        rw [hiv]; conv => rhs; rw [← hsplit]
        rw [hs]; simp
      simp [sorted_map.SortedMap.insert, hi, lift, alloc.vec.Vec.deref_mut, slice_get_mut_eq,
        hat', hk, slice_set_opt_self _ _ _ hat']
      split
      · rename_i heq
        exfalso
        have := congrArg UScalar.val heq
        simp at this; omega
      · rw [vec_insert_full _ _ _ hlt hfull]; simp

/-- Whenever `insert` returns `ok`, it returned the previous value and wrote
`mins` — whether or not the vector had spare capacity. -/
theorem insert_ok_inv {m : sorted_map.SortedMap V} {k : Std.U64} {v : V}
    {o : Option V} {m' : sorted_map.SortedMap V}
    (h : sorted_map.SortedMap.insert m k v = ok (o, m')) :
    o = mget k m.entries.val ∧ m'.entries.val = mins k v m.entries.val := by
  by_cases hcap : (mget k m.entries.val).isSome ∨ m.entries.val.length < Std.Usize.max
  · obtain ⟨m'', h', h1⟩ := insert_eq m k v hcap
    rw [h'] at h
    simp only [Result.ok.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨rfl, h1⟩
  · simp only [not_or, Option.not_isSome, Option.isNone_iff_eq_none, not_lt] at hcap
    have hfull : m.entries.val.length = Std.Usize.max := by
      have := m.entries.property; omega
    rw [insert_new_full m k v (by simpa using hcap.1) hfull] at h
    simp at h

theorem set_insert_ok_inv {s : sorted_map.SortedSet} {k : Std.U64} {b : Bool}
    {s' : sorted_map.SortedSet}
    (h : sorted_map.SortedSet.insert s k = ok (b, s')) :
    s'.entries.entries.val = mins k () s.entries.entries.val := by
  unfold sorted_map.SortedSet.insert at h
  obtain ⟨⟨o, sm⟩, hins, h2⟩ := bind_eq_ok h
  have := (insert_ok_inv hins).2
  cases o <;> simp at h2 <;> rw [← h2.2] <;> exact this

end Extracted
