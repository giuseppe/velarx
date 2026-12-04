-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proof of `NumberReadsBase256` (Spec.lean): what `base256` of
-- crates/tarsplit-header returns for a field with the marker bit.
--
-- Why it is needed: the sizes of the entries of a layer come from archives that are not trusted,
-- and a base-256 field is the way to write one above what octal holds; a reader that lost a bit
-- of it, or took a negative value for a size, would still never panic, so the claims that say
-- only that `number` returns do not see it.
--
-- The loop shifts the value by 8 and puts the next byte in, and notes in `overflow` that the value
-- had its top byte set before the shift (a bit may be lost then).  It keeps, after `i` bytes:
-- no overflow seen, and the value is the number of the bytes (and below 2^64); or an overflow seen,
-- and the number of the bytes is 2^64 or more.
--
-- Read before this file: Number.lean (the shape of a loop proof and `shift_in_digit`) and the
-- statements in Spec.lean.
--
-- Notation: as in Cstr.lean and Number.lean.  `base256Fold v l` is `v` followed by the bytes `l`
-- read as base 256 (Spec.lean); `x <<< n` shifts `x` left by `n` bits.
import TarsplitHeader.Number

open Aeneas Aeneas.Std Result velarx_tarsplit_header

namespace TarsplitHeader

/-- What one more byte does to the value read so far, in the bits. -/
theorem shift_in_byte (value i1 i2 : Std.U64) (b : Std.U8)
    (small : value.val < 2 ^ 56) (shifted : i1.val = value.val <<< 8 % U64.size)
    (wide : i2.val = b.val) :
    (i1 ||| i2).val = 256 * value.val + b.val := by
  have h1 : i1.val = 256 * value.val := by
    rw [shifted, Nat.shiftLeft_eq]
    simp [U64.size, U64.numBits]
    omega
  have h3 : i2.val < 2 ^ 8 := by have := b.hBounds; simp [UScalarTy.numBits] at this; omega
  rw [UScalar.val_or, show i1.val = value.val <<< 8 by rw [h1, Nat.shiftLeft_eq]; omega,
    ← Nat.shiftLeft_add_eq_or_of_lt h3, Nat.shiftLeft_eq]
  omega

/-- The arithmetic of the steps, on plain numbers. -/
theorem step_bounds (F b : Nat) (hb : b < 256) :
    (F < 2 ^ 56 → 256 * F + b < 2 ^ 64) ∧ (2 ^ 56 ≤ F → 2 ^ 64 ≤ 256 * F + b) ∧
      (2 ^ 64 ≤ F → 2 ^ 64 ≤ 256 * F + b) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;> omega

/-- One more byte at the end is one more step of the number. -/
theorem base256Fold_snoc (v : Nat) (l : List Std.U8) (b : Std.U8) :
    base256Fold v (l ++ [b]) = 256 * base256Fold v l + b.val := by
  simp [base256Fold]

/-- The loop of `base256`: with no overflow seen the value is the number of the bytes read and is
below 2^64; with one seen the number is 2^64 or more. -/
theorem base256_loop_value (s : Slice Std.U8) (v0 : Std.U64) :
    base256_loop ⟨s, 0⟩ v0 false ⦃ r =>
      (r.2 = false → r.1.val = base256Fold v0.val s.val ∧ base256Fold v0.val s.val < 2 ^ 64) ∧
      (r.2 = true → 2 ^ 64 ≤ base256Fold v0.val s.val) ⦄ := by
  unfold base256_loop
  apply loop.spec_decr_nat (fun p => s.length - p.1.i)
    (fun p => p.1.slice = s ∧ p.1.i ≤ s.length ∧
      (p.2.2 = false → p.2.1.val = base256Fold v0.val (s.val.take p.1.i) ∧
        base256Fold v0.val (s.val.take p.1.i) < 2 ^ 64) ∧
      (p.2.2 = true → 2 ^ 64 ≤ base256Fold v0.val (s.val.take p.1.i)))
  · rintro ⟨it, value, overflow⟩ ⟨hs, hi, hno, hover⟩
    simp only at hs hi hno hover ⊢
    unfold base256_loop.body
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
      have step_value : base256Fold v0.val (List.take (it.i + 1) it.slice.val) =
          256 * base256Fold v0.val (List.take it.i it.slice.val) + it.slice[it.i].val := by
        rw [List.take_add_one, List.getElem?_eq_getElem hlt]
        exact base256Fold_snoc _ _ _
      have top : i.val = value.val / 2 ^ 56 := by rw [i_post, Nat.shiftRight_eq_div_pow]
      have wide : (core.convert.num.FromU64U8.from it.slice[it.i]).val = it.slice[it.i].val := by
        scalar_tac
      have hb : it.slice[it.i].val < 256 := by scalar_tac
      have bounds := fun F => step_bounds F _ hb
      by_cases old : overflow = true
      · have := hover old
        refine ⟨by simp [old], fun _ => ?_⟩
        exact ((bounds _).2.2 this).trans_eq step_value.symm
      · have old : overflow = false := by simpa using old
        obtain ⟨hval, hfit⟩ := hno old
        by_cases big : value.val < 2 ^ 56
        · have zero : i = 0#u64 := UScalar.eq_of_val_eq (by rw [top]; simp; omega)
          have shifted := shift_in_byte value i1 _ it.slice[it.i] big i1_post wide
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
  · simp only [base256Fold, List.take_zero, List.foldl_nil]
    exact ⟨trivial, Nat.zero_le _, fun _ => ⟨trivial, by simpa [UScalarTy.numBits] using v0.hBounds⟩,
      fun h => absurd h (by simp)⟩

/-- `base256` of a field `first :: rest`. -/
theorem base256_spec (field : Slice Std.U8) (first : Std.U8) (rest : List Std.U8)
    (hf : field.val = first :: rest) :
    base256 field ⦃ r =>
      if 64 ≤ first.val % 128 then r = core.result.Result.Err NumError.Negative
      else if base256Value first rest < 2 ^ 64 then
        ∃ n : Std.U64, r = core.result.Result.Ok n ∧ n.val = base256Value first rest
      else r = core.result.Result.Err NumError.Overflow ⦄ := by
  unfold base256
  have nonempty : 0 < field.length := by simp [Slice.length, hf]
  step*
  simp only [lift, Std.bind_ok]
  step as ⟨ tail, htail ⟩
  step as ⟨ iter, hiter, hfirst ⟩
  obtain rfl : iter = ⟨tail, 0⟩ := by cases iter; simp_all
  step with base256_loop_value tail _ as ⟨ value1, overflow, hno, hover ⟩
  step as ⟨ i2, hi2 ⟩
  have hi_first : i = first := by rw [i_post]; simp [hf]
  have hi2_first : i2 = first := by rw [hi2]; simp [hf]
  have htail_val : tail.val = rest := by rw [htail, hf]; rfl
  have hv0 : (core.convert.num.FromU64U8.from i1).val = first.val % 64 := by
    have : (core.convert.num.FromU64U8.from i1).val = i1.val := by scalar_tac
    rw [this, i1_post, UScalar.val_and, hi_first,
      show (63#u8).val = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  have hmask : (i2 &&& 64#u8 != 0#u8) = true ↔ 64 ≤ first.val % 128 := by
    rw [hi2_first]
    have := first.hBounds
    simp only [UScalarTy.numBits] at this
    have all : ∀ x : Nat, x < 2 ^ 8 → (x &&& 64 ≠ 0 ↔ 64 ≤ x % 128) := by decide +kernel
    rw [← all first.val this]
    simp only [bne_iff_ne, ne_eq]
    constructor
    · intro h h0
      exact h (UScalar.eq_of_val_eq (by rw [UScalar.val_and]; simpa using h0))
    · intro h h0
      apply h
      have := congrArg UScalar.val h0
      rw [UScalar.val_and] at this
      simpa using this
  rw [hv0, htail_val] at hno hover
  by_cases neg : 64 ≤ first.val % 128
  · simp [hmask.mpr neg, neg]
  · have not_neg : ¬ (i2 &&& 64#u8 != 0#u8) = true := fun h => neg (hmask.mp h)
    by_cases ho : overflow = true
    · simp only [not_neg, neg, ho, Bool.false_eq_true, ↓reduceIte, Std.WP.spec_ok]
      have := hover ho
      have no_fit : ¬ base256Value first rest < 2 ^ 64 := not_lt.mpr this
      simp only [no_fit, ↓reduceIte]
    · simp only [not_neg, neg, ho, Bool.false_eq_true, ↓reduceIte, Std.WP.spec_ok]
      obtain ⟨hval, hfit⟩ := hno (by simpa using ho)
      have : base256Value first rest < 2 ^ 64 := hfit
      simp only [this, ↓reduceIte]
      exact ⟨value1, rfl, hval⟩

/-- `number` of a field whose first byte has the marker bit is `base256` of it. -/
theorem number_of_high (field : Slice Std.U8) (first : Std.U8) (rest : List Std.U8)
    (hf : field.val = first :: rest) (high : 128 ≤ first.val)
    (P : WP.Post (core.result.Result Std.U64 NumError))
    (h : base256 field ⦃ P ⦄) : number field ⦃ P ⦄ := by
  unfold number
  step as ⟨ empty, hempty ⟩
  split
  · exfalso
    rename_i is_empty
    have : field.length = 0 := Eq.mp hempty is_empty
    simp [Slice.length, hf] at this
  rename_i nonempty
  step as ⟨ first', hfirst' ⟩
  step as ⟨ marker, hmarker ⟩
  split
  · exact h
  · rename_i unmarked
    exfalso
    have hfirst : first' = first := by rw [hfirst']; simp [hf]
    have all : ∀ x : Nat, x < 2 ^ 8 → 128 ≤ x → x &&& 128 = 128 := by decide +kernel
    have := first.hBounds
    simp only [UScalarTy.numBits] at this
    have hm : marker.val = 128 := by
      rw [hmarker, UScalar.val_and, hfirst]
      exact all first.val this high
    have : marker = 0#u8 := by
      by_contra ne
      apply unmarked
      simpa using ne
    rw [this] at hm
    exact absurd hm (by decide)

/-- `number` reads a base-256 field as its value, as Spec.lean says. -/
theorem number_reads_base256 : NumberReadsBase256 :=
  fun field first rest hf high =>
    number_of_high field first rest hf high _ (base256_spec field first rest hf)

end TarsplitHeader
