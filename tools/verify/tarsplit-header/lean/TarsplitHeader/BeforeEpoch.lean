-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of `BeforeEpochReadsTwosComplement` and
-- `BeforeEpochLeavesTheRest` (Spec.lean): what `before_epoch` of crates/tarsplit-header returns,
-- the reader of a time before 1970 in a base-256 field.
--
-- Why it is needed: the times of the entries of a layer come from archives that are not trusted;
-- a reader that lost a bit of a negative one would still never panic.
--
-- The loop is that of `base256` (Base256.lean) over the inverted bytes, with the bound of an
-- `i64`: it notes in `overflow` that the value was 2^55 or more before a shift.
--
-- Read before this file: Base256.lean and the statements in Spec.lean.
import TarsplitHeader.Base256

open Aeneas Aeneas.Std Result velarx_tarsplit_header

namespace TarsplitHeader

/-- One more byte at the end is one more step of the number. -/
theorem complementFold_snoc (v : Nat) (l : List Std.U8) (b : Std.U8) :
    complementFold v (l ++ [b]) = 256 * complementFold v l + (255 - b.val) := by
  simp [complementFold]

/-- The bits of a byte inverted are 255 less its value. -/
theorem not_val (b : Std.U8) : (~~~ b).val = 255 - b.val := by
  have h : (~~~ b).val = (~~~ b.bv).toNat := rfl
  rw [h, BitVec.toNat_not]
  rfl

/-- The arithmetic of the steps, on plain numbers. -/
theorem complement_bounds (F b : Nat) (hb : b < 256) :
    (F < 2 ^ 55 → 256 * F + b < 2 ^ 63) ∧ (2 ^ 55 ≤ F → 2 ^ 63 ≤ 256 * F + b) ∧
      (2 ^ 63 ≤ F → 2 ^ 63 ≤ 256 * F + b) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;> omega

/-- The loop of `complement256`: with no overflow seen the value is the number of the inverted
bytes read and is below 2^63; with one seen the number is 2^63 or more. -/
theorem complement256_loop_value (s : Slice Std.U8) (v0 : Std.U64) (h0 : v0.val < 2 ^ 63) :
    complement256_loop ⟨s, 0⟩ v0 false ⦃ r =>
      (r.2 = false → r.1.val = complementFold v0.val s.val ∧
        complementFold v0.val s.val < 2 ^ 63) ∧
      (r.2 = true → 2 ^ 63 ≤ complementFold v0.val s.val) ⦄ := by
  unfold complement256_loop
  apply loop.spec_decr_nat (fun p => s.length - p.1.i)
    (fun p => p.1.slice = s ∧ p.1.i ≤ s.length ∧
      (p.2.2 = false → p.2.1.val = complementFold v0.val (s.val.take p.1.i) ∧
        complementFold v0.val (s.val.take p.1.i) < 2 ^ 63) ∧
      (p.2.2 = true → 2 ^ 63 ≤ complementFold v0.val (s.val.take p.1.i)))
  · rintro ⟨it, value, overflow⟩ ⟨hs, hi, hno, hover⟩
    simp only at hs hi hno hover ⊢
    unfold complement256_loop.body
    simp only [core.slice.iter.IteratorSliceIter.next, Slice.len]
    split
    · simp only [Std.bind_ok]
      rename_i inside
      step*
      simp only [lift, Std.bind_ok, Std.WP.spec_ok]
      subst hs
      have hlt : it.i < it.slice.val.length := by scalar_tac
      have hlt' : it.i < it.slice.length := by scalar_tac
      refine ⟨rfl, hlt', ?_⟩
      rw [← and_assoc]
      refine ⟨?_, by omega⟩
      have step_value : complementFold v0.val (List.take (it.i + 1) it.slice.val) =
          256 * complementFold v0.val (List.take it.i it.slice.val) +
            (255 - it.slice[it.i].val) := by
        rw [List.take_add_one, List.getElem?_eq_getElem hlt]
        exact complementFold_snoc _ _ _
      have top : i.val = value.val / 2 ^ 55 := by rw [i_post, Nat.shiftRight_eq_div_pow]
      have hb : 255 - it.slice[it.i].val < 256 := by omega
      have bounds := fun F => complement_bounds F _ hb
      by_cases old : overflow = true
      · have := hover old
        refine ⟨by simp [old], fun _ => ?_⟩
        exact ((bounds _).2.2 this).trans_eq step_value.symm
      · have old : overflow = false := by simpa using old
        obtain ⟨hval, hfit⟩ := hno old
        by_cases big : value.val < 2 ^ 55
        · have zero : i = 0#u64 := UScalar.eq_of_val_eq (by rw [top]; simp; omega)
          have inverted : (core.convert.num.FromU64U8.from i2).val = 255 - it.slice[it.i].val := by
            have : (core.convert.num.FromU64U8.from i2).val = i2.val := by scalar_tac
            rw [this, i2_post, not_val]
            rfl
          have shifted := shift_in_byte value i1 (core.convert.num.FromU64U8.from i2) i2
            (by omega) i1_post (by scalar_tac)
          rw [show i2.val = 255 - it.slice[it.i].val by rw [i2_post, not_val]; rfl] at shifted
          refine ⟨fun _ => ⟨?_, ?_⟩, by simp [old, zero]⟩
          · exact (shifted.trans (by rw [hval])).trans step_value.symm
          · exact step_value ▸ ((bounds _).1 (hval ▸ big))
        · have nonzero : i != 0#u64 := by
            simp only [bne_iff_ne, ne_eq]
            intro h0
            rw [h0] at top
            have : (0#u64).val = 0 := rfl
            omega
          refine ⟨by simp [old, nonzero], fun _ => ?_⟩
          exact ((bounds _).2.1 (hval ▸ (not_lt.mp big))).trans_eq step_value.symm
    · simp
      subst hs
      have : it.slice.val.length ≤ it.i := by scalar_tac
      rw [List.take_of_length_le this] at hno hover
      exact ⟨hno, hover⟩
  · simp only [complementFold, List.take_zero, List.foldl_nil]
    exact ⟨trivial, Nat.zero_le _, fun _ => ⟨trivial, h0⟩, fun h => absurd h (by simp)⟩

theorem before_epoch_reads_twos_complement : BeforeEpochReadsTwosComplement := by
  intro field first rest hf high
  have nonempty : 0 < field.length := by simp [Slice.length, hf]
  have byte : first.val < 2 ^ 8 := by
    have := first.hBounds
    simpa [UScalarTy.numBits] using this
  have mask : first &&& 192#u8 = 192#u8 := by
    apply UScalar.eq_of_val_eq
    rw [UScalar.val_and]
    have all : ∀ x : Nat, x < 2 ^ 8 → 192 ≤ x → x &&& 192 = 192 := by decide +kernel
    exact all first.val byte high
  unfold before_epoch
  step as ⟨ empty, hempty ⟩
  split
  · exfalso
    rename_i is_empty
    have : field.length = 0 := Eq.mp hempty is_empty
    simp [Slice.length, hf] at this
  step as ⟨ first', hfirst' ⟩
  have hfirst : first' = first := by rw [hfirst']; simp [hf]
  simp only [lift, Std.bind_ok, hfirst, mask, ↓reduceIte]
  unfold complement256
  step as ⟨ i, i_post ⟩
  have hi : i = first := by rw [i_post]; simp [hf]
  simp only [lift, Std.bind_ok]
  step as ⟨ tail, htail ⟩
  step as ⟨ iter, hiter, hstart ⟩
  obtain rfl : iter = ⟨tail, 0⟩ := by cases iter; simp_all
  have htail_val : tail.val = rest := by rw [htail, hf]; rfl
  have hv0 : (core.convert.num.FromU64U8.from (~~~ i &&& 63#u8)).val = 63 - first.val % 64 := by
    have wide : (core.convert.num.FromU64U8.from (~~~ i &&& 63#u8)).val =
        (~~~ i &&& 63#u8).val := by scalar_tac
    rw [wide, UScalar.val_and, not_val, hi,
      show (63#u8).val = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
    omega
  step with complement256_loop_value tail _ (by rw [hv0]; omega) as ⟨ result, hno, hover ⟩
  obtain ⟨value, overflow⟩ := result
  simp only at hno hover ⊢
  rw [hv0, htail_val] at hno hover
  by_cases ho : overflow = true
  · have no_fit : ¬ complementValue first rest < 2 ^ 63 := not_lt.mpr (hover ho)
    simp [ho]
    exact hover ho
  · obtain ⟨hval, hfit⟩ := hno (by simpa using ho)
    have fit : complementValue first rest < 2 ^ 63 := hfit
    have small : value.val < 2 ^ 63 := by rw [hval]; exact hfit
    have cast : (UScalar.hcast .I64 value).val = (value.val : Int) := by
      rw [UScalar.hcast_val_eq]
      have fits : (value.val : Int) < 9223372036854775808 := by
        have : value.val < 9223372036854775808 := small
        omega
      have width : IScalarTy.I64.numBits = 64 := rfl
      rw [width, Int.bmod_def]
      have modulus : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := by norm_num
      rw [modulus, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    have unseen : overflow = false := by simpa using ho
    subst unseen
    simp
    step with HNeg.hNeg.step (UScalar.hcast .I64 value) (by
      intro h
      rw [h] at cast
      have low : IScalar.min IScalarTy.I64 < 0 := by scalar_tac
      omega) as ⟨ neg, hneg ⟩
    step as ⟨ res, hres ⟩
    have same : (value.val : Int) = complementValue first rest := by exact_mod_cast hval
    split
    · exact ⟨res, rfl, by omega⟩
    · rename_i no_fit
      exact absurd fit no_fit

theorem before_epoch_leaves_the_rest : BeforeEpochLeavesTheRest := by
  intro field low
  unfold before_epoch
  step as ⟨ empty, hempty ⟩
  split
  · simp
  rename_i not_empty
  have nonempty : 0 < field.length := by
    rcases Nat.eq_zero_or_pos field.length with h | h
    · exact absurd (Eq.mpr hempty h) not_empty
    · exact h
  step as ⟨ first, hfirst ⟩
  have small : first.val < 192 := by
    apply low first
    simp [List.head?_eq_getElem?, hfirst]
  have other : ¬ first &&& 192#u8 = 192#u8 := by
    intro h
    have value := congrArg UScalar.val h
    rw [UScalar.val_and, show (192#u8).val = 192 from rfl] at value
    have : first.val &&& 192 ≤ first.val := Nat.and_le_left
    omega
  simp only [lift, Std.bind_ok, other, ↓reduceIte, Std.WP.spec_ok]

end TarsplitHeader
