-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what `be32` and `put_be32` of crates/ttrpc-core do: `be32` reads the
-- number that four bytes of a slice make, the first the most significant, and `put_be32` writes a
-- number as four bytes in their place.
--
-- Why it is needed: both heads of ttrpc are numbers in big endian.  Every claim of Spec.lean about
-- a head rests on these two: the head says what the bytes say (`be32`), and a head that is written
-- is read back (`put_be32`).  The two have no loop (they are arithmetic on bytes: a byte times
-- 2^24, times 2^16, times 2^8), so the proof is the steps of the function and arithmetic, without
-- overflow because each byte is under 256.
--
-- Read before this file: TtrpcCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns (it does not panic)
-- and its answer `r` satisfies `P r`.  `l.val` is the list of bytes of a slice; `a :: l` the list
-- `l` with `a` before it; `step` goes through one line of the Rust function; `scalar_tac` and
-- `omega` prove facts about numbers by arithmetic; `∀ x, P` is "for every x, P"; `∃` "there is".
import TtrpcCore.Spec
open Aeneas Aeneas.Std Result velarx_ttrpc_core
namespace TtrpcCore

/-- A `u32` is the same number as a `usize` (which has 32 bits or more). -/
theorem cast_usize (x : Std.U32) : (UScalar.cast .Usize x).val = x.val := by
  apply UScalar.cast_val_mod_pow_of_inBounds_eq
  rw [UScalarTy.Usize_numBits_eq]
  have : x.val < 2 ^ 32 := by scalar_tac
  rcases System.Platform.numBits_eq with h | h <;> rw [h]
  · exact this
  · exact lt_of_lt_of_le this (Nat.pow_le_pow_right (by omega) (by omega))

/-- `be32` answers the number of the four bytes `a b c d` that are in the slice at the place
`at_` (the `pre` bytes before them are `at_` many). -/
theorem be32_spec (buf : Slice Std.U8) (at_ : Std.Usize) (pre post : List Std.U8) (a b c d : Std.U8)
    (hbuf : buf.val = pre ++ a :: b :: c :: d :: post) (hpre : pre.length = at_.val) :
    be32 buf at_ ⦃ r => r.val = Be a b c d ⦄ := by
  have ea : ∀ h : at_.val < buf.val.length, buf.val[at_.val] = a := by intro h; simp [hbuf, ← hpre]
  have eb : ∀ h : at_.val + 1 < buf.val.length, buf.val[at_.val + 1] = b := by
    intro h; simp [hbuf, ← hpre, List.getElem_append_right]
  have ec : ∀ h : at_.val + 2 < buf.val.length, buf.val[at_.val + 2] = c := by
    intro h; simp [hbuf, ← hpre, List.getElem_append_right]
  have ed : ∀ h : at_.val + 3 < buf.val.length, buf.val[at_.val + 3] = d := by
    intro h; simp [hbuf, ← hpre, List.getElem_append_right]
  have len : buf.val.length = pre.length + 4 + post.length := by simp [hbuf]; omega
  unfold be32
  step as ⟨ x0, hx0 ⟩
  simp only [lift, Std.bind_ok]
  have f0 := core.convert.num.FromU32U8.from_val_eq x0
  have l0 : x0.val < 256 := by scalar_tac
  step as ⟨ m0, hm0 ⟩
  step as ⟨ i3, hi3 ⟩
  step as ⟨ x1, hx1 ⟩
  have f1 := core.convert.num.FromU32U8.from_val_eq x1
  have l1 : x1.val < 256 := by scalar_tac
  step as ⟨ m1, hm1 ⟩
  step as ⟨ s1, hs1 ⟩
  step as ⟨ i8, hi8 ⟩
  step as ⟨ x2, hx2 ⟩
  have f2 := core.convert.num.FromU32U8.from_val_eq x2
  have l2 : x2.val < 256 := by scalar_tac
  step as ⟨ m2, hm2 ⟩
  step as ⟨ s2, hs2 ⟩
  step as ⟨ i13, hi13 ⟩
  step as ⟨ x3, hx3 ⟩
  have f3 := core.convert.num.FromU32U8.from_val_eq x3
  have l3 : x3.val < 256 := by scalar_tac
  step as ⟨ r, hr ⟩
  have e0 : x0 = a := by rw [hx0]; exact ea (by omega)
  have e1 : x1 = b := by rw [hx1]; have := eb (by omega); simpa [hi3] using this
  have e2 : x2 = c := by rw [hx2]; have := ec (by omega); simpa [hi8] using this
  have e3 : x3 = d := by rw [hx3]; have := ed (by omega); simpa [hi13] using this
  subst e0 e1 e2 e3
  simp only [Be]
  omega

/-- `put_be32` writes the number `n` as four bytes in the place of the four bytes `w x y z`
that were there at `at_`: the others are as they were. -/
theorem put_be32_spec (out : Slice Std.U8) (at_ : Std.Usize) (pre post : List Std.U8)
    (w x y z : Std.U8) (n : Std.U32)
    (hout : out.val = pre ++ w :: x :: y :: z :: post) (hpre : pre.length = at_.val) :
    put_be32 out at_ n ⦃ r => ∃ b0 b1 b2 b3 : Std.U8,
      r.val = pre ++ b0 :: b1 :: b2 :: b3 :: post ∧ Be b0 b1 b2 b3 = n.val ⦄ := by
  have len : out.length = pre.length + 4 + post.length := by simp [Slice.length, hout]; omega
  unfold put_be32
  step as ⟨ q0, hq0 ⟩
  simp only [lift, Std.bind_ok]
  step as ⟨ o1, ho1 ⟩
  step as ⟨ q1, hq1 ⟩
  step as ⟨ r1, hr1 ⟩
  step as ⟨ i4, hi4 ⟩
  step as ⟨ o2, ho2 ⟩
  step as ⟨ q2, hq2 ⟩
  step as ⟨ r2, hr2 ⟩
  step as ⟨ i8, hi8 ⟩
  step as ⟨ o3, ho3 ⟩
  step as ⟨ r3, hr3 ⟩
  step as ⟨ i11, hi11 ⟩
  step as ⟨ o4, ho4 ⟩
  case hbound =>
    have l1 : o1.length = out.length := by simp [ho1, Slice.length, Slice.set_val_eq]
    have l2 : o2.length = out.length := by simp [ho2, Slice.length, Slice.set_val_eq] at l1 ⊢; omega
    have l3 : o3.length = out.length := by simp [ho3, Slice.length, Slice.set_val_eq] at l2 ⊢; omega
    omega
  case a =>
    refine ⟨UScalar.cast .U8 q0, UScalar.cast .U8 r1, UScalar.cast .U8 r2, UScalar.cast .U8 r3, ?_, ?_⟩
    · rw [ho4, ho3, ho2, ho1]
      simp only [Slice.set_val_eq, hi4, hi8, hi11, hout, ← hpre]
      simp
    · have n_small : n.val < 4294967296 := by scalar_tac
      simp only [Be, UScalar.cast_val_eq]
      simp
      omega

end TtrpcCore
