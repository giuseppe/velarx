-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: three facts about the bits of a byte (the top bit, the low seven bits, the
-- low four bits) and one about a number that fits in a `usize`.
--
-- Why it is needed: the head is read with `&` and the claim of Spec.lean is about the numbers the
-- bytes are: the top bit is set exactly when the byte is at least 128, the low seven bits are the
-- byte modulo 128, and so on.
--
-- Read before this file: WsCore/Spec.lean.
--
-- Notation: `x &&& y` is the bitwise and; `x.val` the number a byte is; `decide P` is the boolean
-- that says whether `P` holds.
import WsCore.Numbers
open Aeneas Aeneas.Std Result velarx_ws_core
namespace WsCore

theorem and_127 (x : Std.U8) : (x &&& 127#u8).val = x.val % 128 := by
  rw [UScalar.val_and]
  have := Nat.and_two_pow_sub_one_eq_mod x.val 7
  simpa using this

theorem and_15 (x : Std.U8) : (x &&& 15#u8).val = x.val % 16 := by
  rw [UScalar.val_and]
  have := Nat.and_two_pow_sub_one_eq_mod x.val 4
  simpa using this

theorem and_128 (x : Std.U8) : ((x &&& 128#u8) != 0#u8) = decide (x.val ≥ 128) := by
  have h : x.val < 256 := by scalar_tac
  have key : (x.val &&& 128 ≠ 0) ↔ x.val ≥ 128 := by
    generalize x.val = n at h
    revert n
    set_option maxRecDepth 100000 in decide
  have val : (x &&& 128#u8).val = x.val &&& 128 := by rw [UScalar.val_and]; rfl
  by_cases big : x.val ≥ 128
  · have : (x &&& 128#u8) ≠ 0#u8 := by
      intro e; have := congrArg UScalar.val e; rw [val] at this; simp at this; exact (key.mpr big) this
    simp [this, big]
  · have : (x &&& 128#u8) = 0#u8 := by
      apply UScalar.eq_of_val_eq; rw [val]; simp
      by_contra h2; exact big (key.mp h2)
    simp [this, big]

/-- A `u64` of fewer than 2^32 is the same number as a `usize` (which has 32 bits or more). -/
theorem usize_holds (x : Std.U64) (small : x.val < 2 ^ 32) : (UScalar.cast .Usize x).val = x.val := by
  apply UScalar.cast_val_mod_pow_of_inBounds_eq
  rw [UScalarTy.Usize_numBits_eq]
  rcases System.Platform.numBits_eq with h | h <;> rw [h]
  · exact small
  · exact lt_of_lt_of_le small (Nat.pow_le_pow_right (by omega) (by omega))

end WsCore
