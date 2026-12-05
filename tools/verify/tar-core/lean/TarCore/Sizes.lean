-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of the claims about numbers: `ExtensionSizeCapAndPadding`,
-- `ExtensionsAreBounded`, `StepIsTheSmallerOfTheTwo`, `ConsumeSubtractsWithoutUnderflow`,
-- `ModeBitsAreTheLow12Bits`, `IdsFitOrAreRefused` and `MtimeIsTheNumberOrZero` (Spec.lean).
--
-- Why it is needed: these are the sums that stand between a number of an archive and what the
-- reader does with it: the Rust would stop (panic) on an overflow, so "the function returns" is
-- also "nothing overflowed", and the proofs say why: a size above 1 MiB never reaches the
-- remainder and the subtraction of the padding, `got` is taken from `left` only when it is below,
-- a cast is made only of a number that fits.  The casts between `usize` and `u64` (the same width
-- on a 64-bit machine, narrower on a 32-bit one) are the two small facts proved first.
--
-- Read before this file: the statements in Spec.lean.
--
-- Notation: as in Flags.lean; `scalar_tac` and `omega` decide facts about whole numbers and
-- machine integers; `x.val` is the number a machine integer is.
import TarCore.Spec

open Aeneas Aeneas.Std Result velarx_tar_core

namespace TarCore

/-- A `usize` read as a `u64` keeps its value (on a 32-bit machine and on a 64-bit one). -/
theorem usize_as_u64 (x : Std.Usize) : (UScalar.cast .U64 x).val = x.val := by
  rw [UScalar.cast_val_eq]
  have hx : x.val < 2 ^ System.Platform.numBits := by scalar_tac
  rcases System.Platform.numBits_eq with h | h <;> rw [h] at hx <;> simp <;> omega

/-- A `u64` that is below a `usize` read as a `usize` keeps its value: it is smaller than a number that fits. -/
theorem u64_as_usize (x : Std.U64) (y : Std.Usize) (h : x.val < y.val) :
    (UScalar.cast .Usize x).val = x.val := by
  rw [UScalar.cast_val_eq]
  have hy : y.val < 2 ^ System.Platform.numBits := by scalar_tac
  exact Nat.mod_eq_of_lt (by simpa using Nat.lt_trans h hy)

/-- The 17th extension header is refused: `may_extend` compares with 16. -/
theorem extensions_are_bounded : ExtensionsAreBounded := by
  intro before
  unfold may_extend
  have : MAX_EXTENSION_HEADERS.val = 16 := by simp [MAX_EXTENSION_HEADERS]
  split <;> simp <;> scalar_tac

/-- `step` is the smaller of `left` and `room`.  The cast of `left` to `usize` is made only when it
is below `room`, so it does not cut it. -/
theorem step_is_the_smaller_of_the_two : StepIsTheSmallerOfTheTwo := by
  intro left room
  unfold step
  step as ⟨ i, hi ⟩
  split
  · rename_i below
    have h1 := usize_as_u64 room
    simp only [Std.WP.spec_ok]
    have hb : left.val < room.val := by scalar_tac
    have h2 := u64_as_usize left room hb
    constructor <;> omega
  · simp only [Std.WP.spec_ok]
    have h1 := usize_as_u64 room
    rw [hi] at *
    simp_all

/-- `consume` is `left - got`, or 0: the subtraction is made only when `got` is below `left`. -/
theorem consume_subtracts_without_underflow : ConsumeSubtractsWithoutUnderflow := by
  intro left got
  unfold consume
  step as ⟨ i, hi ⟩
  split
  · simp only [Std.WP.spec_ok]; have := usize_as_u64 got; scalar_tac
  · step as ⟨ j, hj ⟩
    have := usize_as_u64 got
    step as ⟨ k, hk ⟩
    scalar_tac

/-- The cap and the padding of an extension header: above 1 MiB the answer is the refusal; below it
the remainder of the size by 512 is taken (never a division by zero) and the padding is 512 minus it
(never below zero, as the remainder is below 512), or 0. -/
theorem extension_size_cap_and_padding : ExtensionSizeCapAndPadding := by
  intro size
  unfold extension_padding MAX_EXTENSION_SIZE
  step as ⟨ cap, hcap ⟩
  split
  · rename_i big
    simp only [Std.WP.spec_ok]
    refine ⟨fun h => by scalar_tac, fun _ => trivial⟩
  · rename_i small
    have hb : (UScalar.cast .U64 BLOCK).val = 512 := by
      rw [usize_as_u64]; simp [BLOCK]
    step as ⟨ b, hb' ⟩
    step as ⟨ rest, hrest ⟩
    split
    · rename_i zero
      simp only [Std.WP.spec_ok]
      refine ⟨fun h => ⟨0#u64, rfl, by scalar_tac, by scalar_tac, by scalar_tac⟩, fun h => by scalar_tac⟩
    · rename_i nonzero
      step as ⟨ b2, hb2 ⟩
      step as ⟨ pad, hpad ⟩
      refine ⟨fun h => ⟨pad, rfl, by scalar_tac, by scalar_tac, by scalar_tac⟩, fun h => by scalar_tac⟩

/-- `mode_bits` is the mode ANDed with 0o7777, that is, its rest modulo 4096, which fits 32 bits. -/
theorem mode_bits_are_the_low_12_bits : ModeBitsAreTheLow12Bits := by
  intro mode
  unfold mode_bits
  step as ⟨ i, hi ⟩
  have hm : MODE_MASK.val = 4095 := by unfold MODE_MASK; rfl
  have hv : i.val = mode.val % 4096 := by
    rw [hi, UScalar.val_and, hm]
    exact Nat.and_two_pow_sub_one_eq_mod mode.val 12
  have hc := UScalar.cast_val_eq .U32 i
  simp only [UScalarTy.U32_numBits_eq] at hc
  have : i.val < 4096 := by omega
  omega

/-- `fits_u32` compares with the largest `u32` before it casts, so the cast does not cut. -/
theorem ids_fit_or_are_refused : IdsFitOrAreRefused := by
  intro n
  unfold fits_u32
  step as ⟨ m, hm ⟩
  have hm' : m.val = 4294967295 := by
    rw [hm, UScalar.cast_val_eq]; decide
  split
  · simp only [Std.WP.spec_ok]; refine ⟨by scalar_tac, fun _ => trivial⟩
  · step as ⟨ k, hk ⟩
    refine ⟨fun h => ⟨k, rfl, ?_⟩, by scalar_tac⟩
    rw [hk, UScalar.cast_val_eq]; simp only [UScalarTy.U32_numBits_eq]; omega

/-- `mtime_secs` compares with the largest `i64` before it casts, so the cast does not wrap. -/
theorem mtime_is_the_number_or_zero : MtimeIsTheNumberOrZero := by
  intro n
  unfold mtime_secs
  step as ⟨ m, hm ⟩
  have hm' : m.val = 9223372036854775807 := by
    rw [hm, IScalar.hcast_val_eq]; decide
  split
  · simp only [Std.WP.spec_ok]; refine ⟨by scalar_tac, fun _ => by simp⟩
  · simp only [Std.WP.spec_ok]
    refine ⟨fun h => ?_, by scalar_tac⟩
    rw [UScalar.hcast_val_eq]
    simp only [IScalarTy.I64_numBits_eq]
    simp only [Int.bmod]
    split <;> omega
end TarCore
