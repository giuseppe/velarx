-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: three facts about machine numbers that the other files use: a `usize` cast to a `u64` keeps its value, `checked_add` of two `u64` is the sum or `None`, `saturating_sub` is the difference or 0.
-- Why it is needed: the Rust of the crate casts lengths to `u64` and adds with `checked_add` and `saturating_sub`; the claims are about numbers.
-- Read before this file: nothing.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop, and its answer `r` satisfies `P`"; `step as ⟨ x, hx ⟩` runs one line of a Rust function and names its result `x` and what is known of it `hx`; `scalar_tac` and `omega` prove facts about machine numbers by arithmetic; `x.val` is the number a machine integer holds.
import Steps
import Extracted.Funs
open Aeneas Aeneas.Std Result velarx_xchg_core
namespace XchgCore

/-- A `usize` cast to a `u64` is the same number. -/
theorem cast_usize_u64 (x : Std.Usize) : (UScalar.cast .U64 x).val = x.val := by
  simp only [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  have : x.val ≤ Std.Usize.max := by scalar_tac
  cases System.Platform.numBits_eq <;> simp_all [Usize.max, Usize.numBits] <;> omega

/-- `checked_add` of two `u64` is the sum when it fits, and `None` when it does not. -/
theorem checked_add_cases (x y : Std.U64) :
    (∃ z, Std.U64.checked_add x y = some z ∧ z.val = x.val + y.val ∧ x.val + y.val ≤ Std.U64.max) ∨
    (Std.U64.checked_add x y = none ∧ Std.U64.max < x.val + y.val) := by
  have := Std.U64.checked_add_bv_spec x y
  cases h : Std.U64.checked_add x y with
  | none => rw [h] at this; exact Or.inr ⟨rfl, this⟩
  | some z => rw [h] at this; exact Or.inl ⟨z, rfl, this.2.1, this.1⟩

/-- `saturating_sub` of two `u64` is the difference, or 0. -/
theorem saturating_sub_val (x y : Std.U64) :
    (core.num.U64.saturating_sub x y).val = x.val - y.val := by
  simp only [core.num.U64.saturating_sub, UScalar.saturating_sub, UScalar.val, BitVec.toNat_ofNat]
  have : x.val - y.val < 2 ^ UScalarTy.U64.numBits := by
    have := x.hBounds
    omega
  have e1 : (x.val : Nat) = x.bv.toNat := rfl
  have e2 : (y.val : Nat) = y.bv.toNat := rfl
  rw [e1, e2] at this
  rw [Nat.zero_max]
  exact Nat.mod_eq_of_lt this


end XchgCore
