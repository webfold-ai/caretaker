import ExtractedLog

/-!
# L1–L4 over the extracted `frame::recover` / `frame::encode_frame`

Every statement is about `extract_log.frame.*`, the Aeneas translation of
`crates/fleet-lease/src/frame.rs` (`ExtractedLog.lean`). There is no hand
model: `feL` below is a list function that `frame_end_eq` *proves* the
extracted `frame_end` computes, and `crcL` is defined as the result of the
extracted `crc32`.

No `sorry`; `#print axioms`, pinned by `#guard_msgs`, at the end of the file.
-/

open Aeneas Aeneas.Std Result ControlFlow Error
open extract_log
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.unusedTactic false
set_option linter.unusedSimpArgs false

namespace FleetLeaseProofs.Log

/-! ## CRC32 is total -/

theorem crc_bit_ok (c : Std.U32) : ∃ r, frame.crc_bit c = ok r := by
  obtain ⟨z, hz, -⟩ := WP.spec_imp_exists
    (UScalar.ShiftRight_IScalar_spec c (1#i32) (by scalar_tac) (by scalar_tac))
  unfold frame.crc_bit
  by_cases h : (c &&& 1#u32) = 1#u32
  · exact ⟨z ^^^ frame.POLY, by simp [lift, h, hz]⟩
  · exact ⟨z, by simp [lift, h, hz]⟩

theorem crc_byte_ok (c : Std.U32) (b : Std.U8) : ∃ r, frame.crc_byte c b = ok r := by
  unfold frame.crc_byte
  obtain ⟨r1, h1⟩ := crc_bit_ok (c ^^^ UScalar.cast .U32 b)
  obtain ⟨r2, h2⟩ := crc_bit_ok r1
  obtain ⟨r3, h3⟩ := crc_bit_ok r2
  obtain ⟨r4, h4⟩ := crc_bit_ok r3
  obtain ⟨r5, h5⟩ := crc_bit_ok r4
  obtain ⟨r6, h6⟩ := crc_bit_ok r5
  obtain ⟨r7, h7⟩ := crc_bit_ok r6
  obtain ⟨r8, h8⟩ := crc_bit_ok r7
  exact ⟨r8, by simp [lift, h1, h2, h3, h4, h5, h6, h7, h8]⟩

theorem crc32_loop_ok (bytes : Slice Std.U8) (c : Std.U32) (k : Std.Usize) :
    frame.crc32_loop bytes c k ⦃ _ => True ⦄ := by
  unfold frame.crc32_loop
  apply loop.spec_decr_nat
    (fun (p : Std.U32 × Std.Usize) => bytes.length - p.2.val)
    (fun _ => True)
  · intro p _
    rcases p with ⟨c1, k1⟩
    unfold frame.crc32_loop.body
    by_cases hk : k1 < Slice.len bytes
    · have hkv : k1.val < bytes.length := by scalar_tac
      obtain ⟨x, hx, -⟩ := WP.spec_imp_exists (Slice.index_usize_spec bytes k1 hkv)
      obtain ⟨c2, hc2⟩ := crc_byte_ok c1 x
      have hadd : k1.val + (1#usize).val ≤ UScalar.max .Usize := by
        have := bytes.property; scalar_tac
      obtain ⟨k2, hk2, hk2v⟩ := WP.spec_imp_exists (UScalar.add_spec hadd)
      simp only [hk, reduceIte, hx, hc2, hk2, bind_ok, WP.spec_ok, true_and]
      scalar_tac
    · simp [hk]
  · trivial

theorem crc32_ok (bytes : Slice Std.U8) : ∃ c, frame.crc32 bytes = ok c := by
  obtain ⟨c, hc, -⟩ := WP.spec_imp_exists (crc32_loop_ok bytes 4294967295#u32 0#usize)
  exact ⟨c ^^^ 4294967295#u32, by simp [frame.crc32, hc]⟩

/-- The CRC32 the extracted code computes for a byte list (as a slice). -/
noncomputable def crcL (l : List Std.U8) : Std.U32 :=
  if h : l.length ≤ Std.Usize.max then Classical.choose (crc32_ok (Slice.from l h)) else 0#u32

theorem crc32_eq (s : Slice Std.U8) : frame.crc32 s = ok (crcL s.val) := by
  have hs := s.property
  rw [crcL, dif_pos hs]
  calc frame.crc32 s = frame.crc32 (Slice.from s.val hs) := by rw [Slice.val_from]
    _ = _ := Classical.choose_spec (crc32_ok (Slice.from s.val hs))

/-! ## Library helpers: cloning bytes, `extend_from_slice`, `to_vec` -/

theorem clone_u8 (s : Slice Std.U8) :
    Slice.clone (liftFun1 core.clone.impls.CloneU8.clone) s = ok s := by
  obtain ⟨s', hs', he⟩ := WP.spec_imp_exists
    (Slice.clone_spec (clone := liftFun1 core.clone.impls.CloneU8.clone) (s := s)
      (by intro x _; simp [liftFun1]))
  rw [hs', he]

theorem extend_spec (v : alloc.vec.Vec Std.U8) (s : Slice Std.U8)
    (h : v.length + s.length ≤ Std.Usize.max) :
    alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v s ⦃ v' =>
      v'.val = v.val ++ s.val ⦄ := by
  unfold alloc.vec.Vec.extend_from_slice
  rw [dif_pos h]
  split
  · rename_i s' h'
    simp only [core.clone.CloneU8, clone_u8, Result.match.ok] at h'
    cases h'
    simp
  · rename_i h'
    simp only [core.clone.CloneU8, clone_u8, Result.match.ok] at h'
    cases h'
  · rename_i h'
    simp only [core.clone.CloneU8, clone_u8, Result.match.ok] at h'
    cases h'

theorem to_vec_eq (s : Slice Std.U8) :
    alloc.slice.Slice.to_vec core.clone.CloneU8 s = ok { slice := s } := by
  simp [alloc.slice.Slice.to_vec, clone_u8]

/-! ## Reading a frame header -/

/-- Byte `i` of `l`, `0` past the end. -/
def byteAt (l : List Std.U8) (i : Nat) : Std.U8 := l.getD i 0#u8

/-- The big-endian `u32` at `l[s..s+4]`, as the extracted `read_be_u32` reads it. -/
def beAt (l : List Std.U8) (s : Nat) : Std.U32 :=
  core.num.U32.from_be_bytes
    (Array.make 4#usize [byteAt l s, byteAt l (s + 1), byteAt l (s + 2), byteAt l (s + 3)])

theorem read_be_u32_eq (b : Slice Std.U8) (at' : Std.Usize) (h : at'.val + 4 ≤ b.length) :
    frame.read_be_u32 b at' = ok (beAt b.val at'.val) := by
  unfold frame.read_be_u32
  have hL := b.property
  obtain ⟨x0, h0, hx0⟩ := WP.spec_imp_exists (Slice.index_usize_spec b at' (by omega))
  obtain ⟨i1, hi1, hi1v⟩ := WP.spec_imp_exists
    (UScalar.add_spec (x := at') (y := 1#usize) (by scalar_tac))
  obtain ⟨x1, h1, hx1⟩ := WP.spec_imp_exists (Slice.index_usize_spec b i1 (by scalar_tac))
  obtain ⟨i3, hi3, hi3v⟩ := WP.spec_imp_exists
    (UScalar.add_spec (x := at') (y := 2#usize) (by scalar_tac))
  obtain ⟨x2, h2, hx2⟩ := WP.spec_imp_exists (Slice.index_usize_spec b i3 (by scalar_tac))
  obtain ⟨i5, hi5, hi5v⟩ := WP.spec_imp_exists
    (UScalar.add_spec (x := at') (y := 3#usize) (by scalar_tac))
  obtain ⟨x3, h3, hx3⟩ := WP.spec_imp_exists (Slice.index_usize_spec b i5 (by scalar_tac))
  simp only [h0, hi1, h1, hi3, h2, hi5, h3, bind_ok]
  have e1 : i1.val = at'.val + 1 := by scalar_tac
  have e3 : i3.val = at'.val + 2 := by scalar_tac
  have e5 : i5.val = at'.val + 3 := by scalar_tac
  simp only [beAt, byteAt, List.getD_eq_getElem?_getD, hx0, hx1, hx2, hx3, e1, e3, e5]
  simp [List.getElem?_eq_getElem, show at'.val < b.val.length by simp at h; omega,
    show at'.val + 1 < b.val.length by simp at h; omega,
    show at'.val + 2 < b.val.length by simp at h; omega,
    show at'.val + 3 < b.val.length by simp at h; omega]

/-! ## `frame_end` as a list function -/

/-- `MAX_LEN` as a number. -/
def maxLen : Nat := 1073741824

/-- What the extracted `frame_end` computes, on the byte list. -/
noncomputable def feL (l : List Std.U8) (s : Nat) : Option Nat :=
  if l.length < s + 8 then none
  else if beAt l s = 0#u32 then none
  else if maxLen < (beAt l s).val then none
  else if l.length < s + 8 + (beAt l s).val then none
  else if crcL (l.slice (s + 8) (s + 8 + (beAt l s).val)) = beAt l (s + 4) then
    some (s + 8 + (beAt l s).val)
  else none

theorem max_len_val : frame.MAX_LEN.val = maxLen := by
  simp [frame.MAX_LEN, maxLen]

theorem header_len_val : frame.HEADER_LEN.val = 8 := by
  simp [frame.HEADER_LEN]

theorem u32_le_usize (x : Std.U32) : x.val ≤ Std.Usize.max := by
  have hu : Std.U32.max ≤ Std.Usize.max := by scalar_tac
  scalar_tac

theorem cast_usize_val (x : Std.U32) : (UScalar.cast .Usize x).val = x.val := by
  have := u32_le_usize x
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have : Std.Usize.max < 2 ^ UScalarTy.Usize.numBits := by
    have := Nat.two_pow_pos System.Platform.numBits
    simp [Std.Usize.max, Std.Usize.numBits]
  omega

theorem frame_end_eq (b : Slice Std.U8) (start : Std.Usize) :
    ∃ r : Option Std.Usize, frame.frame_end b start = ok r ∧
      r.map (fun e => e.val) = feL b.val start.val := by
  have hL := b.property
  unfold frame.frame_end
  by_cases h1 : Slice.len b < start
  · refine ⟨none, by simp [h1], ?_⟩
    have : b.val.length < start.val + 8 := by scalar_tac
    simp [feL, this]
  · obtain ⟨i2, hi2, hi2v⟩ := WP.spec_imp_exists
      (UScalar.sub_spec (x := Slice.len b) (y := start) (by scalar_tac))
    simp only [h1, reduceIte, hi2, bind_ok]
    by_cases h2 : i2 < frame.HEADER_LEN
    · refine ⟨none, by simp [h2], ?_⟩
      have : b.val.length < start.val + 8 := by
        have := header_len_val; scalar_tac
      simp [feL, this]
    · have h2' : start.val + 8 ≤ b.val.length := by
        have := header_len_val; scalar_tac
      have hn8 : ¬ b.val.length < start.val + 8 := by omega
      rw [read_be_u32_eq b start (by simp; omega)]
      obtain ⟨i3, hi3, hi3v⟩ := WP.spec_imp_exists
        (UScalar.add_spec (x := start) (y := 4#usize) (by scalar_tac))
      have e3 : i3.val = start.val + 4 := by scalar_tac
      simp only [h2, reduceIte, bind_ok, hi3]
      rw [read_be_u32_eq b i3 (by simp; omega)]
      simp only [bind_ok, e3]
      by_cases h3 : beAt b.val start.val = 0#u32
      · refine ⟨none, by simp [h3], ?_⟩
        simp [feL, hn8, h3]
      · simp only [h3, reduceIte]
        by_cases h4 : beAt b.val start.val > frame.MAX_LEN
        · refine ⟨none, by simp [h4], ?_⟩
          have : maxLen < (beAt b.val start.val).val := by
            have := max_len_val; scalar_tac
          simp [feL, hn8, h3, this]
        · have h4' : ¬ maxLen < (beAt b.val start.val).val := by
            have := max_len_val; scalar_tac
          simp only [h4, reduceIte]
          obtain ⟨ps, hps, hpsv⟩ := WP.spec_imp_exists
            (UScalar.add_spec (x := start) (y := frame.HEADER_LEN)
              (by have := header_len_val; scalar_tac))
          have eps : ps.val = start.val + 8 := by have := header_len_val; scalar_tac
          obtain ⟨i5, hi5, hi5v⟩ := WP.spec_imp_exists
            (UScalar.sub_spec (x := Slice.len b) (y := ps) (by scalar_tac))
          have ecast := cast_usize_val (beAt b.val start.val)
          simp only [hps, bind_ok, hi5, lift]
          by_cases h5 : i5 < UScalar.cast .Usize (beAt b.val start.val)
          · refine ⟨none, by simp [h5], ?_⟩
            have : b.val.length < start.val + 8 + (beAt b.val start.val).val := by
              scalar_tac
            simp [feL, hn8, h3, h4', this]
          · have h5' : ¬ b.val.length < start.val + 8 + (beAt b.val start.val).val := by
              scalar_tac
            simp only [h5, reduceIte]
            obtain ⟨e, he, hev⟩ := WP.spec_imp_exists
              (UScalar.add_spec (x := ps) (y := UScalar.cast .Usize (beAt b.val start.val))
                (by scalar_tac))
            have ee : e.val = start.val + 8 + (beAt b.val start.val).val := by scalar_tac
            have hrange : ps ≤ e ∧ e ≤ Slice.length b := by
              constructor <;> scalar_tac
            simp only [he, bind_ok, core.slice.index.Slice.index,
              core.slice.index.SliceIndexRangeUsizeSlice,
              core.slice.index.SliceIndexRangeUsizeSlice.index]
            rw [if_pos (by simp only [Slice.length] at hrange ⊢; scalar_tac)]
            simp only [bind_ok, crc32_eq, Slice.from_val, eps, ee]
            by_cases h6 : crcL (b.val.slice (start.val + 8) (start.val + 8 + (beAt b.val start.val).val))
                = beAt b.val (start.val + 4)
            · refine ⟨some e, by simp [h6], ?_⟩
              simp [feL, hn8, h3, h4', h5', h6, ee]
            · refine ⟨none, by simp [h6], ?_⟩
              simp [feL, hn8, h3, h4', h5', h6]

/-! ## Writing a frame header: big-endian round trip -/

theorem from_to_be (v : Std.U32) :
    core.num.U32.from_be_bytes (core.num.U32.to_be_bytes v) = v := by
  apply UScalar.val_eq_imp
  rcases v with ⟨bv⟩
  simp only [UScalar.val, core.num.U32.from_be_bytes, core.num.U32.to_be_bytes,
    BitVec.toNat_cast, BitVec.fromBEBytes, BitVec.toBEBytes]
  rw [Array.from_val, List.map_map, U8.bv_UScalar_mk, List.map_id, List.reverse_reverse,
    BitVec.fromLEBytes_toLEBytes (by simp)]
  simp

theorem from_be_congr (a b : Array Std.U8 4#usize) (h : a.val = b.val) :
    core.num.U32.from_be_bytes a = core.num.U32.from_be_bytes b := by
  rw [Aeneas.Std.Array.ext a b h]

theorem to_be_length (v : Std.U32) : (core.num.U32.to_be_bytes v).val.length = 4 := by
  simp [core.num.U32.to_be_bytes]

theorem byteAt_append_left (l r : List Std.U8) (i : Nat) (h : i < l.length) :
    byteAt (l ++ r) i = byteAt l i := by
  simp [byteAt, List.getD_eq_getElem?_getD, List.getElem?_append_left h]

theorem byteAt_append_right (l r : List Std.U8) (i : Nat) :
    byteAt (l ++ r) (l.length + i) = byteAt r i := by
  simp [byteAt, List.getD_eq_getElem?_getD, List.getElem?_append_right]

/-- Reading back a written `u32`, wherever it sits. -/
theorem beAt_be (v : Std.U32) (pre rest : List Std.U8) :
    beAt (pre ++ ((core.num.U32.to_be_bytes v).val ++ rest)) pre.length = v := by
  have h4 := to_be_length v
  obtain ⟨a0, a1, a2, a3, hx⟩ :
      ∃ a0 a1 a2 a3, (core.num.U32.to_be_bytes v).val = [a0, a1, a2, a3] := by
    rcases hx : (core.num.U32.to_be_bytes v).val with
      _ | ⟨a0, _ | ⟨a1, _ | ⟨a2, _ | ⟨a3, _ | ⟨a4, t⟩⟩⟩⟩⟩ <;> rw [hx] at h4 <;> simp at h4
    exact ⟨a0, a1, a2, a3, rfl⟩
  unfold beAt
  rw [from_be_congr _ (core.num.U32.to_be_bytes v) (by
    rw [Array.make_val, hx]
    simp [byteAt, List.getD_eq_getElem?_getD, List.getElem?_append_right])]
  exact from_to_be v

/-! ## `encode_frame` -/

/-- The bytes the extracted `encode_frame` writes for `p`. -/
noncomputable def encL (p : Slice Std.U8) : List Std.U8 :=
  (core.num.U32.to_be_bytes (UScalar.cast .U32 (Slice.len p))).val ++
    ((core.num.U32.to_be_bytes (crcL p.val)).val ++ p.val)

/-- A payload `encode_frame` accepts. -/
def Fits (p : Slice Std.U8) : Prop := p.val ≠ [] ∧ p.val.length ≤ maxLen

theorem encL_length (p : Slice Std.U8) : (encL p).length = 8 + p.val.length := by
  simp [encL, to_be_length]; omega

theorem len_cast_val (p : Slice Std.U8) (h : p.val.length ≤ maxLen) :
    (UScalar.cast .U32 (Slice.len p)).val = p.val.length := by
  rw [UScalar.cast_val_eq]
  simp [maxLen] at h
  simp [Slice.len_val]
  omega

theorem with_capacity_val (n : Std.Usize) :
    (alloc.vec.Vec.with_capacity Std.U8 n).val = [] := by
  simp [alloc.vec.Vec.with_capacity]

theorem encode_frame_some (p : Slice Std.U8) (h : Fits p) :
    ∃ f, frame.encode_frame p = ok (some f) ∧ f.val = encL p := by
  obtain ⟨hne, hle⟩ := h
  simp only [maxLen] at hle
  have hlen : p.val.length ≠ 0 := by simpa using hne
  have hpl : (Slice.len p).val = p.val.length := Slice.len_val p
  have hu : Std.U32.max ≤ Std.Usize.max := by scalar_tac
  have hcm : (UScalar.cast .Usize frame.MAX_LEN).val = 1073741824 := by
    rw [cast_usize_val, max_len_val]; rfl
  have hh := header_len_val
  unfold frame.encode_frame
  simp only [core.slice.Slice.is_empty, bind_ok, lift]
  have hnot : ¬ (Slice.len p > UScalar.cast .Usize frame.MAX_LEN) := by scalar_tac
  obtain ⟨i4, hi4, -⟩ := WP.spec_imp_exists
    (UScalar.add_spec (x := frame.HEADER_LEN) (y := Slice.len p) (by scalar_tac))
  obtain ⟨o1, ho1, ho1v⟩ := WP.spec_imp_exists
    (extend_spec (alloc.vec.Vec.with_capacity Std.U8 i4)
      (Array.to_slice (core.num.U32.to_be_bytes (UScalar.cast .U32 (Slice.len p))))
      (by simp [with_capacity_val, Array.to_slice, to_be_length]; scalar_tac))
  obtain ⟨o2, ho2, ho2v⟩ := WP.spec_imp_exists
    (extend_spec o1 (Array.to_slice (core.num.U32.to_be_bytes (crcL p.val)))
      (by simp [ho1v, with_capacity_val, Array.to_slice, to_be_length]; scalar_tac))
  obtain ⟨o3, ho3, ho3v⟩ := WP.spec_imp_exists
    (extend_spec o2 p
      (by simp [ho2v, ho1v, with_capacity_val, Array.to_slice, to_be_length]; scalar_tac))
  refine ⟨o3, ?_, ?_⟩
  · have hl0 : ¬ Slice.length p = 0 := by simpa [Slice.length] using hlen
    simp [hl0, hnot, hi4, ho1, crc32_eq, ho2, ho3]
  · simp [ho3v, ho2v, ho1v, with_capacity_val, encL, Array.to_slice]

theorem encode_frame_none (p : Slice Std.U8) (h : ¬ Fits p) :
    frame.encode_frame p = ok none := by
  have hmax := max_len_val
  have hcm : (UScalar.cast .Usize frame.MAX_LEN).val = maxLen := by
    rw [cast_usize_val, max_len_val]
  unfold frame.encode_frame
  simp only [core.slice.Slice.is_empty, bind_ok, lift]
  by_cases hne : p.val = []
  · have : Slice.length p = 0 := by simp [Slice.length, hne]
    simp [this]
  · have hgt : maxLen < p.val.length := by
      simp only [Fits, not_and, not_le] at h; exact h hne
    have h0 : ¬ Slice.length p = 0 := by simpa [Slice.length] using hne
    have hgt' : Slice.len p > UScalar.cast .Usize frame.MAX_LEN := by scalar_tac
    simp [h0, hgt']

/-- What `encode_frame` returned `some` for: a fitting payload, framed. -/
theorem encode_frame_inv {p : Slice Std.U8} {f : alloc.vec.Vec Std.U8}
    (h : frame.encode_frame p = ok (some f)) : Fits p ∧ f.val = encL p := by
  by_cases hp : Fits p
  · obtain ⟨f', hf', hv⟩ := encode_frame_some p hp
    rw [hf'] at h
    simp at h
    subst h
    exact ⟨hp, hv⟩
  · rw [encode_frame_none p hp] at h
    simp at h

/-! ## Facts about `feL` -/

theorem ne_zero_val {x : Std.U32} (h : x ≠ 0#u32) : x.val ≠ 0 := by
  intro hz; apply h; apply UScalar.val_eq_imp; simp [hz]

theorem feL_some {l : List Std.U8} {s e : Nat} (h : feL l s = some e) :
    e = s + 8 + (beAt l s).val ∧ 0 < (beAt l s).val ∧ (beAt l s).val ≤ maxLen ∧
      e ≤ l.length ∧ crcL (l.slice (s + 8) e) = beAt l (s + 4) := by
  unfold feL at h
  by_cases h1 : l.length < s + 8
  · simp [h1] at h
  by_cases h2 : beAt l s = 0#u32
  · simp [h1, h2] at h
  by_cases h3 : maxLen < (beAt l s).val
  · simp [h1, h2, h3] at h
  by_cases h4 : l.length < s + 8 + (beAt l s).val
  · simp [h1, h2, h3, h4] at h
  by_cases h5 : crcL (l.slice (s + 8) (s + 8 + (beAt l s).val)) = beAt l (s + 4)
  · simp only [h1, h2, h3, h4, h5, if_false, if_true, Option.some.injEq] at h
    subst h
    have := ne_zero_val h2
    exact ⟨rfl, by omega, by omega, by omega, h5⟩
  · simp [h1, h2, h3, h4, h5] at h

theorem feL_none_short {l : List Std.U8} {s : Nat} (h : l.length < s + 8) : feL l s = none := by
  simp [feL, h]

theorem byteAt_take {l : List Std.U8} {n i : Nat} (h : i < n) :
    byteAt (l.take n) i = byteAt l i := by
  simp [byteAt, List.getD_eq_getElem?_getD, List.getElem?_take, h]

theorem beAt_congr {l l' : List Std.U8} {s n : Nat} (hs : s + 4 ≤ n)
    (h : l'.take n = l.take n) : beAt l' s = beAt l s := by
  have hb : ∀ i, i < n → byteAt l' i = byteAt l i := by
    intro i hi; rw [← byteAt_take (l := l') hi, h, byteAt_take hi]
  unfold beAt
  rw [hb s (by omega), hb (s + 1) (by omega), hb (s + 2) (by omega), hb (s + 3) (by omega)]

theorem slice_take {m : List Std.U8} {a b n : Nat} (hb : b ≤ n) :
    m.slice a b = (m.take n).slice a b := by
  simp only [List.slice, List.drop_take, List.take_take]
  congr 1; omega

theorem slice_congr {l l' : List Std.U8} {a b n : Nat} (hb : b ≤ n)
    (h : l'.take n = l.take n) : l'.slice a b = l.slice a b := by
  rw [slice_take (m := l') hb, slice_take (m := l) hb, h]

/-- `feL` reads only the bytes of the frame it accepts. -/
theorem feL_congr {l l' : List Std.U8} {s e : Nat} (h : feL l s = some e)
    (ht : l'.take e = l.take e) (hlen : e ≤ l'.length) : feL l' s = some e := by
  obtain ⟨he, hpos, hmx, hle, hcrc⟩ := feL_some h
  have hb0 : beAt l' s = beAt l s := beAt_congr (by omega) ht
  have hb4 : beAt l' (s + 4) = beAt l (s + 4) := beAt_congr (by omega) ht
  have hsl : l'.slice (s + 8) e = l.slice (s + 8) e := slice_congr le_rfl ht
  have hnz : beAt l s ≠ 0#u32 := by intro hz; rw [hz] at hpos; simp at hpos
  unfold feL
  rw [hb0, hb4, ← he, hsl]
  simp [hnz, hcrc, show ¬ l'.length < s + 8 by omega, show ¬ maxLen < (beAt l s).val by omega,
    show ¬ l'.length < e by omega]

/-! ## Walking frames -/

/-- `Path l s rs n`: from offset `s`, `feL` accepts frame after frame of `l`,
their payloads are `rs`, and the walk stands at `n`. -/
inductive Path (l : List Std.U8) : Nat → List (List Std.U8) → Nat → Prop
  | nil (s : Nat) : Path l s [] s
  | cons {s e : Nat} {rs : List (List Std.U8)} {n : Nat} :
      feL l s = some e → Path l e rs n → Path l s (l.slice (s + 8) e :: rs) n

theorem Path.le {l : List Std.U8} {s n : Nat} {rs : List (List Std.U8)}
    (h : Path l s rs n) : s ≤ n := by
  induction h with
  | nil => exact le_rfl
  | cons hf _ ih => have := (feL_some hf).1; omega

theorem Path.le_len {l : List Std.U8} {s n : Nat} {rs : List (List Std.U8)}
    (h : Path l s rs n) (hs : s ≤ l.length) : n ≤ l.length := by
  induction h with
  | nil => exact hs
  | cons hf _ ih => exact ih (feL_some hf).2.2.2.1

theorem Path.snoc {l : List Std.U8} {s n e : Nat} {rs : List (List Std.U8)}
    (h : Path l s rs n) (hf : feL l n = some e) :
    Path l s (rs ++ [l.slice (n + 8) e]) e := by
  induction h with
  | nil s => exact Path.cons hf (Path.nil e)
  | cons hf' _ ih => exact Path.cons hf' (ih hf)

/-- A walk that ends at a rejected frame is unique. -/
theorem Path.det {l : List Std.U8} {s n n' : Nat} {rs rs' : List (List Std.U8)}
    (h : Path l s rs n) (hn : feL l n = none)
    (h' : Path l s rs' n') (hn' : feL l n' = none) : rs = rs' ∧ n = n' := by
  induction h generalizing rs' n' with
  | nil s =>
    cases h' with
    | nil => exact ⟨rfl, rfl⟩
    | cons hf _ => rw [hn] at hf; cases hf
  | cons hf hp ih =>
    cases h' with
    | nil => rw [hn'] at hf; cases hf
    | cons hf' hp' =>
      rw [hf] at hf'
      cases hf'
      obtain ⟨h1, h2⟩ := ih hn hp' hn'
      exact ⟨by rw [h1], h2⟩

/-- A walk only depends on the bytes up to where it stands. -/
theorem Path.congr {l l' : List Std.U8} {s n : Nat} {rs : List (List Std.U8)}
    (h : Path l s rs n) (ht : l'.take n = l.take n) (hlen : n ≤ l'.length) :
    Path l' s rs n := by
  induction h with
  | nil s => exact Path.nil s
  | @cons s e rs n hf hp ih =>
    have hen : e ≤ n := hp.le
    have hte : l'.take e = l.take e := by
      have := congrArg (List.take e) ht
      simpa [List.take_take, Nat.min_eq_left hen] using this
    have hsl : l'.slice (s + 8) e = l.slice (s + 8) e := slice_congr le_rfl hte
    rw [← hsl]
    exact Path.cons (feL_congr hf hte (by omega)) (ih ht hlen)

/-! ## `recover` walks the frames -/

theorem vec_val_mk (s : Slice Std.U8) : ({ slice := s } : alloc.vec.Vec Std.U8).val = s.val := rfl

theorem recover_loop_spec (b : Slice Std.U8) (records : alloc.vec.Vec (alloc.vec.Vec Std.U8))
    (pos : Std.Usize) (scanning : Bool)
    (hp : Path b.val 0 (records.val.map (·.val)) pos.val)
    (hs : scanning = false → feL b.val pos.val = none)
    (hr : records.val.length ≤ pos.val) :
    frame.recover_loop b records pos scanning ⦃ r =>
      Path b.val 0 (r.1.val.map (·.val)) r.2.val ∧ feL b.val r.2.val = none ⦄ := by
  unfold frame.recover_loop
  apply loop.spec_decr_nat
    (fun (p : alloc.vec.Vec (alloc.vec.Vec Std.U8) × Std.Usize × Bool) =>
      2 * (b.val.length - p.2.1.val) + if p.2.2 then 1 else 0)
    (fun p => Path b.val 0 (p.1.val.map (·.val)) p.2.1.val ∧
      (p.2.2 = false → feL b.val p.2.1.val = none) ∧ p.1.val.length ≤ p.2.1.val)
  · intro p hinv
    rcases p with ⟨recs, ps, sc⟩
    rcases hinv with ⟨hpath, hstop, hlen⟩
    simp only at hpath hstop hlen
    have hpl : ps.val ≤ b.val.length := hpath.le_len (Nat.zero_le _)
    have hL := b.property
    unfold frame.recover_loop.body
    cases sc
    · simp only [Bool.false_eq_true, reduceIte, WP.spec_ok]
      exact ⟨hpath, hstop rfl⟩
    · simp only [reduceIte]
      obtain ⟨r, hr, hrv⟩ := frame_end_eq b ps
      simp only [hr, bind_ok]
      cases r with
      | none =>
        have hn : feL b.val ps.val = none := by simpa using hrv.symm
        simp only [WP.spec_ok]
        refine ⟨⟨hpath, fun _ => hn, hlen⟩, ?_⟩
        simp
      | some e =>
        have hfe : feL b.val ps.val = some e.val := by simpa using hrv.symm
        obtain ⟨he, hpos, hmx, hle, hcrc⟩ := feL_some hfe
        have hh := header_len_val
        obtain ⟨i, hi, hiv⟩ := WP.spec_imp_exists
          (UScalar.add_spec (x := ps) (y := frame.HEADER_LEN) (by scalar_tac))
        have hi8 : i.val = ps.val + 8 := by scalar_tac
        simp only [hi, bind_ok, core.slice.index.Slice.index,
          core.slice.index.SliceIndexRangeUsizeSlice,
          core.slice.index.SliceIndexRangeUsizeSlice.index]
        rw [if_pos (by simp only [Slice.length]; constructor <;> scalar_tac)]
        simp only [bind_ok, to_vec_eq]
        have hroom : recs.val.length < Std.Usize.max := by omega
        obtain ⟨recs', hpush, hpv⟩ := WP.spec_imp_exists
          (alloc.vec.Vec.push_spec recs { slice := Slice.from (b.val.slice i.val e.val) (by
            have := List.slice_length_le i.val e.val b.val; omega) } hroom)
        simp only [hpush, bind_ok, WP.spec_ok]
        refine ⟨⟨?_, by simp, ?_⟩, ?_⟩
        · rw [hpv, List.map_append]
          simp only [List.map_cons, List.map_nil, vec_val_mk, Slice.from_val, hi8]
          exact hpath.snoc hfe
        · rw [hpv]; simp; omega
        · simp; omega
  · exact ⟨hp, hs, hr⟩

theorem recover_spec (b : Slice Std.U8) :
    ∃ R, frame.recover b = ok R ∧
      Path b.val 0 (R.records.val.map (·.val)) R.valid_len.val ∧
      feL b.val R.valid_len.val = none := by
  obtain ⟨r, hr, hp, hn⟩ := WP.spec_imp_exists
    (recover_loop_spec b (alloc.vec.Vec.new _) 0#usize true
      (by simpa using Path.nil 0) (by simp) (by simp))
  rcases r with ⟨r1, r2⟩
  refine ⟨{ records := r1, valid_len := r2 }, ?_, hp, hn⟩
  simp [frame.recover, hr]

theorem recovered_ext {R R' : frame.Recovered}
    (h1 : R.records.val.map (·.val) = R'.records.val.map (·.val))
    (h2 : R.valid_len.val = R'.valid_len.val) : R = R' := by
  rcases R with ⟨rs, n⟩
  rcases R' with ⟨rs', n'⟩
  simp only at h1 h2
  have hrs : rs = rs' := by
    apply alloc.vec.Vec.ext
    exact List.map_injective_iff.mpr (fun a b h => alloc.vec.Vec.ext a b h) h1
  have hn : n = n' := UScalar.val_eq_imp n n' h2
  rw [hrs, hn]

/-- What `recover` returns is determined by any terminated walk from 0. -/
theorem recover_of_path {b : Slice Std.U8} {rs : List (List Std.U8)} {n : Nat}
    (hp : Path b.val 0 rs n) (hn : feL b.val n = none) :
    ∃ R, frame.recover b = ok R ∧ R.records.val.map (·.val) = rs ∧ R.valid_len.val = n := by
  obtain ⟨R, hR, hp', hn'⟩ := recover_spec b
  obtain ⟨e1, e2⟩ := Path.det hp' hn' hp hn
  exact ⟨R, hR, e1, e2⟩

/-! ## Decoding a frame `encode_frame` wrote -/

theorem feL_encL (pre rest : List Std.U8) (p : Slice Std.U8) (hp : Fits p) :
    feL (pre ++ (encL p ++ rest)) pre.length = some (pre.length + 8 + p.val.length) ∧
      (pre ++ (encL p ++ rest)).slice (pre.length + 8) (pre.length + 8 + p.val.length) =
        p.val := by
  obtain ⟨hne, hle⟩ := hp
  have hlen0 : p.val.length ≠ 0 := by simpa using hne
  have e0 : beAt (pre ++ (encL p ++ rest)) pre.length = UScalar.cast .U32 (Slice.len p) := by
    simp only [encL, List.append_assoc]
    exact beAt_be _ pre _
  have e4 : beAt (pre ++ (encL p ++ rest)) (pre.length + 4) = crcL p.val := by
    have hl : (pre ++ (core.num.U32.to_be_bytes (UScalar.cast .U32 (Slice.len p))).val).length =
        pre.length + 4 := by simp [to_be_length]
    have := beAt_be (crcL p.val)
      (pre ++ (core.num.U32.to_be_bytes (UScalar.cast .U32 (Slice.len p))).val) (p.val ++ rest)
    rw [hl] at this
    simpa [encL, List.append_assoc] using this
  have ev : (UScalar.cast .U32 (Slice.len p)).val = p.val.length := len_cast_val p hle
  have hsl : (pre ++ (encL p ++ rest)).slice (pre.length + 8) (pre.length + 8 + p.val.length) =
      p.val := by
    simp [encL, List.slice, List.append_assoc, List.drop_append, to_be_length]
  have hnz : UScalar.cast .U32 (Slice.len p) ≠ 0#u32 := by
    intro hz
    have h0 : (0#u32 : Std.U32).val = 0 := by simp
    rw [hz, h0] at ev
    omega
  refine ⟨?_, hsl⟩
  have hlenl : (pre ++ (encL p ++ rest)).length = pre.length + 8 + p.val.length + rest.length := by
    simp [encL_length]; omega
  unfold feL
  rw [e0, e4, ev, hsl]
  simp [hnz, hlenl, show ¬ maxLen < p.val.length by omega]
  omega

/-- A torn frame (any proper prefix of what `encode_frame` wrote) is rejected. -/
theorem feL_cut (pre : List Std.U8) (p : Slice Std.U8) (hp : Fits p) (t : Nat)
    (ht : t < (encL p).length) : feL (pre ++ (encL p).take t) pre.length = none := by
  have hlen : (pre ++ (encL p).take t).length = pre.length + t := by
    simp [List.length_take]; omega
  by_cases h8 : t < 8
  · exact feL_none_short (by omega)
  · have e0 : beAt (pre ++ (encL p).take t) pre.length = beAt (pre ++ encL p) pre.length := by
      apply beAt_congr (n := pre.length + t) (by omega)
      simp [List.take_append, List.take_take]
    have e0' : beAt (pre ++ encL p) pre.length = UScalar.cast .U32 (Slice.len p) := by
      have := (feL_encL pre [] p hp)
      simp only [encL, List.append_assoc, List.append_nil]
      exact beAt_be _ pre _
    have ev : (UScalar.cast .U32 (Slice.len p)).val = p.val.length := len_cast_val p hp.2
    have hshort : (pre ++ (encL p).take t).length <
        pre.length + 8 + (beAt (pre ++ (encL p).take t) pre.length).val := by
      rw [e0, e0', ev, hlen]; rw [encL_length] at ht; omega
    cases h : feL (pre ++ (encL p).take t) pre.length with
    | none => rfl
    | some e =>
      obtain ⟨he, -, -, hle, -⟩ := feL_some h
      omega

/-! ## L1: `recover` returns the longest prefix of valid frames -/

/-- The frame walk in terms of the extracted `frame_end` itself: from offset
`s`, `frame_end` accepts frame after frame (their payloads, in order, are
`rs`) and rejects the frame at `n`. -/
inductive Walk (b : Slice Std.U8) : Std.Usize → List (List Std.U8) → Std.Usize → Prop
  | stop {s : Std.Usize} : frame.frame_end b s = ok none → Walk b s [] s
  | next {s e n : Std.Usize} {rs : List (List Std.U8)} :
      frame.frame_end b s = ok (some e) → Walk b e rs n →
      Walk b s (b.val.slice (s.val + 8) e.val :: rs) n

theorem walk_of_path {b : Slice Std.U8} {sv n : Nat} {rs : List (List Std.U8)}
    (h : Path b.val sv rs n) (hn : feL b.val n = none) :
    ∀ s : Std.Usize, s.val = sv → ∃ n' : Std.Usize, n'.val = n ∧ Walk b s rs n' := by
  induction h with
  | nil sv =>
    intro s hs
    obtain ⟨r, hr, hrv⟩ := frame_end_eq b s
    rw [hs, hn] at hrv
    cases r with
    | none => exact ⟨s, hs, Walk.stop hr⟩
    | some _ => simp at hrv
  | @cons sv e rs n hf hp ih =>
    intro s hs
    obtain ⟨r, hr, hrv⟩ := frame_end_eq b s
    rw [hs, hf] at hrv
    cases r with
    | none => simp at hrv
    | some e' =>
      have he' : e'.val = e := by simpa using hrv
      obtain ⟨n', hn', hw⟩ := ih hn e' he'
      refine ⟨n', hn', ?_⟩
      have := Walk.next hr hw
      rwa [hs, he'] at this

/-- **L1.** `recover` returns exactly the frames the extracted `frame_end`
accepts walking from offset 0, in order, and stops at the first frame
`frame_end` rejects: the longest valid prefix. Its records are the payload
bytes of those frames (nothing else), and `valid_len` is inside the input. -/
theorem L1_recover_longest_valid_prefix (b : Slice Std.U8) :
    ∃ R, frame.recover b = ok R ∧
      Walk b 0#usize (R.records.val.map (·.val)) R.valid_len ∧
      R.valid_len.val ≤ b.val.length := by
  obtain ⟨R, hR, hp, hn⟩ := recover_spec b
  obtain ⟨n', hn', hw⟩ := walk_of_path hp hn 0#usize (by simp)
  have : n' = R.valid_len := UScalar.val_eq_imp _ _ hn'
  subst this
  exact ⟨_, hR, hw, hp.le_len (Nat.zero_le _)⟩

/-- **L1, never invents.** Every frame `frame_end` accepts (so every record
`recover` returns, by L1) is a real frame of the input: its length field is
the payload length, between 1 and `MAX_LEN`, it lies inside the input, and
the CRC32 the extracted `crc32` computes over the payload equals the
header's CRC field. -/
theorem L1_accepted_frame (b : Slice Std.U8) (s e : Std.Usize)
    (h : frame.frame_end b s = ok (some e)) :
    (beAt b.val s.val).val = e.val - s.val - 8 ∧ 0 < (beAt b.val s.val).val ∧
      (beAt b.val s.val).val ≤ maxLen ∧ e.val ≤ b.val.length ∧
      crcL (b.val.slice (s.val + 8) e.val) = beAt b.val (s.val + 4) := by
  obtain ⟨r, hr, hrv⟩ := frame_end_eq b s
  rw [h] at hr
  simp at hr
  subst hr
  have hf : feL b.val s.val = some e.val := by simpa using hrv.symm
  obtain ⟨he, hpos, hmx, hle, hcrc⟩ := feL_some hf
  exact ⟨by omega, hpos, hmx, hle, hcrc⟩

/-! ## L2: `recover` is idempotent -/

/-- **L2.** Recovering the recovered prefix gives the same result. -/
theorem L2_recover_idempotent (b b' : Slice Std.U8) (R : frame.Recovered)
    (h : frame.recover b = ok R) (h' : b'.val = b.val.take R.valid_len.val) :
    frame.recover b' = ok R := by
  obtain ⟨R1, h1, hp, hn⟩ := recover_spec b
  rw [h] at h1
  simp at h1
  subst h1
  have hle : R.valid_len.val ≤ b.val.length := hp.le_len (Nat.zero_le _)
  have hp' := hp.congr (l' := b'.val) (by rw [h', List.take_take, Nat.min_self])
    (by rw [h']; simp; omega)
  have hn' : feL b'.val R.valid_len.val = none := feL_none_short (by rw [h']; simp)
  obtain ⟨R2, h2, e1, e2⟩ := recover_of_path hp' hn'
  rw [h2, recovered_ext e1 e2]

/-! ## L3: append, then recover -/

/-- **L3.** Truncate to the recovered prefix (what `FileLog::open` does),
append the frame `encode_frame` builds for `p`, and recover: the result is
the previous records followed by `p`, covering the whole log. -/
theorem L3_append_then_recover (b b' p : Slice Std.U8) (f : alloc.vec.Vec Std.U8)
    (R : frame.Recovered) (h : frame.recover b = ok R)
    (hf : frame.encode_frame p = ok (some f))
    (h' : b'.val = b.val.take R.valid_len.val ++ f.val) :
    ∃ R', frame.recover b' = ok R' ∧
      R'.records.val.map (·.val) = R.records.val.map (·.val) ++ [p.val] ∧
      R'.valid_len.val = R.valid_len.val + f.val.length ∧
      R'.valid_len.val = b'.val.length := by
  obtain ⟨hfits, hfv⟩ := encode_frame_inv hf
  obtain ⟨R1, h1, hp, hn⟩ := recover_spec b
  rw [h] at h1
  simp at h1
  subst h1
  set n := R.valid_len.val with hn_def
  have hle : n ≤ b.val.length := hp.le_len (Nat.zero_le _)
  have hpre : (b.val.take n).length = n := by simp; omega
  have hb' : b'.val = b.val.take n ++ (encL p ++ []) := by rw [h', hfv, List.append_nil]
  have hp' := hp.congr (l' := b'.val)
    (by rw [hb', List.take_append, hpre]; simp [List.take_take])
    (by rw [hb']; simp; omega)
  obtain ⟨hfe, hsl⟩ := feL_encL (b.val.take n) [] p hfits
  rw [hpre, ← hb'] at hfe hsl
  have hp'' := hp'.snoc hfe
  rw [hsl] at hp''
  have hlen' : b'.val.length = n + 8 + p.val.length := by
    rw [hb']; simp [encL_length]; omega
  have hn'' : feL b'.val (n + 8 + p.val.length) = none := feL_none_short (by omega)
  obtain ⟨R', hR', e1, e2⟩ := recover_of_path hp'' hn''
  refine ⟨R', hR', e1, ?_, ?_⟩
  · rw [e2, hfv, encL_length]; omega
  · rw [e2, hlen']

/-! ## L4: any truncation of a well-formed log recovers a prefix -/

/-- `w` is the payloads `ps` framed one after another by the extracted
`encode_frame` (a log written only by appends that completed). -/
inductive Framed : List (Slice Std.U8) → List Std.U8 → Prop
  | nil : Framed [] []
  | cons {p : Slice Std.U8} {f : alloc.vec.Vec Std.U8} {ps : List (Slice Std.U8)}
      {w : List Std.U8} :
      frame.encode_frame p = ok (some f) → Framed ps w → Framed (p :: ps) (f.val ++ w)

theorem trunc_path {ps : List (Slice Std.U8)} {w : List Std.U8} (hw : Framed ps w) :
    ∀ (pre : List Std.U8) (t : Nat), ∃ k n, k ≤ ps.length ∧
      Path (pre ++ w.take t) pre.length ((ps.take k).map (·.val)) n ∧
      feL (pre ++ w.take t) n = none ∧ (w.length ≤ t → k = ps.length) := by
  induction hw with
  | nil =>
    intro pre t
    refine ⟨0, pre.length, by simp, by simpa using Path.nil pre.length, ?_, by simp⟩
    exact feL_none_short (by simp)
  | @cons p f ps w hf hw ih =>
    intro pre t
    obtain ⟨hfits, hfv⟩ := encode_frame_inv hf
    by_cases ht : (encL p).length ≤ t
    · have htake : (f.val ++ w).take t = encL p ++ w.take (t - (encL p).length) := by
        rw [hfv, List.take_append, List.take_of_length_le ht]
      obtain ⟨k, n, hk, hpath, hn, hall⟩ := ih (pre ++ encL p) (t - (encL p).length)
      obtain ⟨hfe, hsl⟩ := feL_encL pre (w.take (t - (encL p).length)) p hfits
      have hpl : (pre ++ encL p).length = pre.length + 8 + p.val.length := by
        simp [encL_length]; omega
      rw [List.append_assoc] at hpath hn
      rw [hpl] at hpath
      refine ⟨k + 1, n, by simp; omega, ?_, ?_, ?_⟩
      · rw [htake]
        have := Path.cons hfe hpath
        rw [hsl] at this
        simpa using this
      · rw [htake]; exact hn
      · intro hlen
        have : w.length ≤ t - (encL p).length := by
          rw [hfv] at hlen; simp at hlen; omega
        simp [hall this]
    · have htake : (f.val ++ w).take t = (encL p).take t := by
        rw [hfv, List.take_append]
        simp [show t - (encL p).length = 0 by omega]
      refine ⟨0, pre.length, by simp, by simpa using Path.nil pre.length, ?_, ?_⟩
      · rw [htake]; exact feL_cut pre p hfits t (by omega)
      · intro hlen; rw [hfv] at hlen; simp at hlen; omega

/-- **L4 (crash safety).** Cut a well-formed log at any byte offset `t`
(a crash during an append, or a lost tail of any length): `recover` returns
the first `k` of the original records, exactly, for some `k`, and all of
them when nothing was cut. -/
theorem L4_truncation_recovers_prefix {ps : List (Slice Std.U8)} {w : List Std.U8}
    (hw : Framed ps w) (t : Nat) (b : Slice Std.U8) (hb : b.val = w.take t) :
    ∃ R k, frame.recover b = ok R ∧ k ≤ ps.length ∧
      R.records.val.map (·.val) = (ps.take k).map (·.val) ∧
      R.valid_len.val ≤ t ∧ (w.length ≤ t → k = ps.length) := by
  obtain ⟨k, n, hk, hpath, hn, hall⟩ := trunc_path hw [] t
  simp only [List.nil_append, List.length_nil] at hpath hn
  rw [← hb] at hpath hn
  obtain ⟨R, hR, e1, e2⟩ := recover_of_path hpath hn
  refine ⟨R, k, hR, hk, e1, ?_, hall⟩
  have := hpath.le_len (Nat.zero_le _)
  rw [hb] at this
  simp at this
  omega

/-! ## `#print axioms`, pinned -/

/--
info: 'FleetLeaseProofs.Log.L1_recover_longest_valid_prefix' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms L1_recover_longest_valid_prefix

/--
info: 'FleetLeaseProofs.Log.L1_accepted_frame' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms L1_accepted_frame

/--
info: 'FleetLeaseProofs.Log.L2_recover_idempotent' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms L2_recover_idempotent

/--
info: 'FleetLeaseProofs.Log.L3_append_then_recover' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms L3_append_then_recover

/--
info: 'FleetLeaseProofs.Log.L4_truncation_recovers_prefix' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms L4_truncation_recovers_prefix

/--
info: 'FleetLeaseProofs.Log.frame_end_eq' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms frame_end_eq

/--
info: 'FleetLeaseProofs.Log.encode_frame_some' depends on axioms: [propext, Classical.choice, Quot.sound]
-/
#guard_msgs in #print axioms encode_frame_some

end FleetLeaseProofs.Log
