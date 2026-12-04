-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `subnet` of crates/nft-subnet-core answers, in the terms of the
-- reference rule `inSubnet` (Model.lean): the loops that build the mask and the data write exactly
-- `prefixMask` and the net under it, and the loop of the whole bytes copies them, so the
-- expressions `in_subnet` builds from the answer are `inSubnet`.
-- Why it is needed: Reference.lean says what `inSubnet` accepts; this file says `subnet` is it.
-- How: what each loop has built at the place `i` is `prefixMask len i` and the net's first `i`
-- bytes under it; one turn adds the byte `i` (`masked_loop_spec`).
-- Read before this file: Spec.lean and Reference.lean.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
--    and its answer `r` satisfies `P`"; `step` goes through one line of the Rust function and
--    `scalar_tac` proves a fact about machine numbers by arithmetic; `↑x` (or `x.val`) is the number
--    a machine integer is; `l.take n` is the first `n` elements of `l`; `l ++ l'` is `l` and `l'`.
import NftSubnetCore.Spec
import NftSubnetCore.Reference
open Aeneas Aeneas.Std Result velarx_nft_subnet_core
namespace NftSubnetCore

/-- The number of bits of the prefix that fall in the byte after `fr` bits. -/
theorem bits_spec (len fr : Std.Usize) :
    (if len ≤ fr then ok 0#usize else do
        let i2 ← len - fr
        if i2 < 8#usize then ok i2 else ok 8#usize) ⦃ b => b.val = min 8 (len.val - fr.val) ⦄ := by
  by_cases h : len ≤ fr
  · simp only [h, ↓reduceIte, WP.spec_ok]; scalar_tac
  · simp only [h, ↓reduceIte]
    step as ⟨d, hd⟩
    by_cases h8 : d < 8#usize
    · simp only [h8, ↓reduceIte, WP.spec_ok]; scalar_tac
    · simp only [h8, ↓reduceIte, WP.spec_ok]; scalar_tac

/-- The mask byte of the Rust, `(0xffu16 << (8 - bits)) as u8`, is the one of the model. -/
theorem mask_byte_cast (b : Nat) (hb : b ≤ 8) :
    ((255#16 : BitVec 16) <<< (8 - b)).setWidth 8 = maskByte b := by
  unfold maskByte
  have : b = 0 ∨ b = 1 ∨ b = 2 ∨ b = 3 ∨ b = 4 ∨ b = 5 ∨ b = 6 ∨ b = 7 ∨ b = 8 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

/-- Setting the mask of the prefix one byte further. -/
theorem prefix_mask_snoc (len i : Nat) :
    prefixMask len (i + 1) = prefixMask len i ++ [maskByte (min 8 (len - i * 8))] := by
  simp [prefixMask, List.range_succ]

theorem masked_loop_spec (net : Slice Std.U8) (len : Std.Usize) (hl : 8 * net.length ≤ Std.Usize.max) :
    masked_loop net len (alloc.vec.Vec.new Std.U8) (alloc.vec.Vec.new Std.U8) 0#usize ⦃ r =>
      toBytes r.1.val = prefixMask len.val net.length ∧
      toBytes r.2.val = List.zipWith (· &&& ·) (toBytes net.val) (prefixMask len.val net.length) ⦄ := by
  unfold masked_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × alloc.vec.Vec Std.U8 × Std.Usize) =>
      net.length - q.2.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × alloc.vec.Vec Std.U8 × Std.Usize) =>
      q.2.2.val ≤ net.length ∧ toBytes q.1.val = prefixMask len.val q.2.2.val ∧
      toBytes q.2.1.val = List.zipWith (· &&& ·) (toBytes (net.val.take q.2.2.val))
        (prefixMask len.val q.2.2.val))
    (fun (r : alloc.vec.Vec Std.U8 × alloc.vec.Vec Std.U8) =>
      toBytes r.1.val = prefixMask len.val net.length ∧
      toBytes r.2.val = List.zipWith (· &&& ·) (toBytes net.val) (prefixMask len.val net.length))
  · rintro ⟨mask, data, i⟩ ⟨h1, h2, h3⟩
    simp only at h1 h2 h3 ⊢
    unfold masked_loop.body
    by_cases lt : i < net.len
    · simp only [lt, ↓reduceIte]
      have hlt : i.val < net.length := by scalar_tac
      step as ⟨fr, hfr⟩
      step with bits_spec len fr as ⟨b, hbv⟩
      have hml : mask.val.length = i.val := by
        have := congrArg List.length h2; simpa [toBytes, prefixMask] using this
      have hdl : data.val.length = i.val := by
        have := congrArg List.length h3
        simp [toBytes, prefixMask, List.length_zipWith, List.length_take] at this
        have : net.length = net.val.length := rfl
        omega
      step as ⟨i2, hi2, hi2b⟩
      step as ⟨i3, hi3b, hi3⟩
      step as ⟨m, hm⟩
      step as ⟨mask1, hmask1⟩
      step as ⟨i4, hi4⟩
      step as ⟨i5, hi5, hi5b⟩
      step as ⟨data1, hdata1⟩
      step as ⟨i6, hi6⟩
      have hbm : m.bv = maskByte (min 8 (len.val - i.val * 8)) := by
        have e : (UScalar.cast UScalarTy.U8 i3).bv = i3.bv.setWidth 8 := UScalar.cast_bv_eq _ _
        rw [hm]
        refine e.trans ?_
        refine (congrArg (BitVec.setWidth 8) hi3).trans ?_
        have : (U16.bv 255#u16 : BitVec 16) = 255#16 := rfl
        simp only [this, show i2.val = 8 - b.val by scalar_tac, hbv, hfr]
        exact mask_byte_cast _ (by omega)
      have hnl : net.length = net.val.length := rfl
      have hnet : (List.take i.val net.val).length = i.val := by
        simp [List.length_take]; omega
      have hpm : (prefixMask len.val i.val).length = i.val := by simp [prefixMask]
      have htake : List.take (i.val + 1) net.val = List.take i.val net.val ++ [net.val[i.val]] :=
        List.take_succ_eq_append_getElem (by omega)
      refine ⟨by scalar_tac, ?_, ?_, by scalar_tac⟩
      · rw [hmask1, hi6, prefix_mask_snoc, ← h2]
        simp [toBytes, hbm]
      · rw [hdata1, hi6, htake, prefix_mask_snoc]
        have e1 : toBytes (data.val ++ [i5]) = toBytes data.val ++ [i5.bv] := by simp [toBytes]
        rw [e1, h3]
        have hz : (toBytes (List.take i.val net.val)).length = (prefixMask len.val i.val).length := by
          simp [toBytes, hpm]; omega
        rw [show toBytes (List.take i.val net.val ++ [net.val[i.val]]) =
            toBytes (List.take i.val net.val) ++ [(net.val[i.val]).bv] by
              simp only [toBytes, List.map_append, List.map_cons, List.map_nil],
          List.zipWith_append hz]
        simp only [toBytes, hi5b, hi4, hbm, List.zipWith_cons_cons, List.zipWith_nil_left]
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      have hi : i.val = net.length := by scalar_tac
      refine ⟨?_, ?_⟩
      · rw [h2, hi]
      · rw [h3, hi]
        have : net.length = net.val.length := rfl
        rw [this, List.take_length]
  · refine ⟨by simp, ?_, ?_⟩ <;> simp [toBytes, prefixMask]

theorem subnet_loop_spec (net : Slice Std.U8) (n : Std.Usize) (hn : n.val ≤ net.length)
    (hl : 8 * net.length ≤ Std.Usize.max) :
    subnet_loop net n (alloc.vec.Vec.new Std.U8) 0#usize ⦃ r =>
      toBytes r.val = (toBytes net.val).take n.val ⦄ := by
  unfold subnet_loop
  apply loop.spec_decr_nat (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) => n.val - q.2.val)
    (fun (q : alloc.vec.Vec Std.U8 × Std.Usize) =>
      q.2.val ≤ n.val ∧ toBytes q.1.val = (toBytes net.val).take q.2.val)
    (fun (r : alloc.vec.Vec Std.U8) => toBytes r.val = (toBytes net.val).take n.val)
  · rintro ⟨data, i⟩ ⟨h1, h2⟩
    simp only at h1 h2 ⊢
    unfold subnet_loop.body
    by_cases lt : i < n
    · simp only [lt, ↓reduceIte]
      have hnl : net.length = net.val.length := rfl
      have hlt : i.val < n.val := by scalar_tac
      have hi : i.val < net.val.length := by omega
      have hdl : data.val.length = i.val := by
        have := congrArg List.length h2
        simp [toBytes, List.length_take] at this
        omega
      step as ⟨i1, hi1⟩
      step as ⟨data1, hdata1⟩
      step as ⟨i2, hi2⟩
      refine ⟨by scalar_tac, ?_, by scalar_tac⟩
      have htake : List.take (i.val + 1) (toBytes net.val) =
          List.take i.val (toBytes net.val) ++ [(net.val[i.val]).bv] := by
        unfold toBytes
        rw [← List.map_take, ← List.map_take, List.take_succ_eq_append_getElem hi, List.map_append]
        rfl
      rw [hdata1, hi2, htake, ← h2, hi1]
      simp [toBytes]
    · simp only [lt, ↓reduceIte, WP.spec_ok]
      have : i.val = n.val := by scalar_tac
      rw [h2, this]
  · exact ⟨by scalar_tac, by simp [toBytes]⟩

/-- The mask and the data of the answer for a prefix that is not whole bytes are the expressions of
the reference rule. -/
theorem masked_exprs (net : Slice Std.U8) (len : Std.Usize) (hl : 8 * net.length ≤ Std.Usize.max) :
    masked net len ⦃ s => ∀ (w : Nat) (ne : Bool), exprsOf w ne s =
      [.load w, .bitwise (prefixMask len.val net.length),
        .cmp ne (List.zipWith (· &&& ·) (toBytes net.val) (prefixMask len.val net.length))] ⦄ := by
  unfold masked
  step with masked_loop_spec net len hl as ⟨mask, data, h1, h2⟩
  intro w ne
  simp only [exprsOf, h1, h2]

/-- **What `subnet` answers is the reference rule.**  The expressions of its answer are
`inSubnet`, the rule of Model.lean, for every net, every length and every `w` and `ne`. -/
theorem subnet_exprs (net : Slice Std.U8) (len : Std.Usize) (hs : Short net.val) :
    subnet net len ⦃ s => ∀ (w : Nat) (ne : Bool),
      exprsOf w ne s = inSubnet w (toBytes net.val) len.val ne ⦄ := by
  have hl : 8 * net.length ≤ Std.Usize.max := hs
  have hnl : (toBytes net.val).length = net.length := by simp [toBytes, Slice.length]
  have key : ∀ len1 : Std.Usize, len1.val = min len.val (8 * net.length) →
      (if len1 = 0#usize then masked net len1 else do
        let i2 ← len1 % 8#usize
        if i2 != 0#usize then masked net len1 else do
          let n ← len1 / 8#usize
          let data ← subnet_loop net n (alloc.vec.Vec.new Std.U8) 0#usize
          ok (Subnet.Bytes n data)) ⦃ s => ∀ (w : Nat) (ne : Bool),
        exprsOf w ne s = inSubnet w (toBytes net.val) len.val ne ⦄ := by
    intro len1 hv
    have hc : min len.val (8 * (toBytes net.val).length) = len1.val := by rw [hnl]; omega
    unfold inSubnet
    simp only [hc]
    by_cases z : len1 = 0#usize
    · have z' : len1.val = 0 := by scalar_tac
      simp only [eq_true z, ↓reduceIte]
      simp only [z', ne_eq, not_true_eq_false, false_and, ↓reduceIte]
      refine WP.spec_mono (masked_exprs net len1 hl) (fun s h => ?_)
      intro w ne
      rw [h w ne, hnl, z']
    · have z' : len1.val ≠ 0 := by scalar_tac
      simp only [eq_false z, ↓reduceIte]
      step as ⟨i2, hi2⟩
      by_cases m : i2 != 0#usize
      · simp only [m, ↓reduceIte]
        have m' : ¬ len1.val % 8 = 0 := by simp at m; scalar_tac
        simp only [m', and_false, ↓reduceIte]
        refine WP.spec_mono (masked_exprs net len1 hl) (fun s h => ?_)
        intro w ne
        rw [h w ne, hnl]
      · simp only [m, Bool.false_eq_true, ↓reduceIte]
        have m' : len1.val % 8 = 0 := by simp at m; scalar_tac
        simp only [z', m', ne_eq, not_false_eq_true, and_self, ↓reduceIte]
        step as ⟨n, hn⟩
        step with subnet_loop_spec net n (by scalar_tac) hl as ⟨data, hdata⟩
        intro w ne
        simp only [exprsOf]
        rw [hdata, hn]
  unfold subnet
  step as ⟨i1, hi1⟩
  by_cases lt : len < i1
  · simp only [lt, ↓reduceIte, bind_ok]
    exact key len (by scalar_tac)
  · simp only [lt, ↓reduceIte]
    step as ⟨i2, hi2⟩
    exact key i2 (by scalar_tac)
