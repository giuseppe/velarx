-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: small facts about what Aeneas gives (the `Result` of a call, a `Vec`, the
-- saturating sum of a `u64`) that the proofs of several crates use, so that each is proved once
-- here and not copied into every crate (./run copies this file next to Ok.lean; a crate lists
-- `lean_lib Steps` in its lakefile.lean.in and writes `import Steps`).
-- Read before this file: nothing.
-- Notation: `f x ⦃ r => P r ⦄` is "the Rust `f` returns on `x`, with no panic and no endless loop,
-- and its answer `r` satisfies `P`" (tools/verify/README.md); `x.val` is the number a machine
-- integer holds; `ok x` is the answer of a call that returned `x`.
import Aeneas

open Aeneas Aeneas.Std Aeneas.Data.Coinductive Result

unseal Result in
attribute [local implicit_reducible] Result in
/-- A call that returns what a claim says returns something: the call is `ok x` for an `x` that
satisfies the claim. -/
theorem spec_ok_eq {α : Type} {m : Result α} {P : α → Prop} (h : m ⦃ r => P r ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases m using ITree.cases with
  | ret x => exact ⟨x, rfl, (WP.spec_ok x).mp h⟩
  | vis e k => exact ((WP.spec_vis e k).mp h).elim
  | div => exact (WP.spec_div.mp h).elim

/-- The length of a `Vec` is the length of the list inside it. -/
theorem vec_length_is_the_list_length {α : Type} (v : alloc.vec.Vec α) :
    v.length = v.val.length := rfl

/-- `saturating_add` of two `u64` is the sum, or the largest `u64` if that is more. -/
theorem saturating_add_val (x y : Std.U64) :
    (core.num.U64.saturating_add x y).val = min Std.U64.max (x.val + y.val) := by
  simp only [core.num.U64.saturating_add, UScalar.saturating_add, UScalar.val, BitVec.toNat_ofNat]
  have positive : 0 < 2 ^ UScalarTy.U64.numBits := by positivity
  have same : Std.U64.max = UScalar.max UScalarTy.U64 := by simp [Std.U64.max]
  rw [same]
  apply Nat.mod_eq_of_lt (by simp only [UScalar.max]; omega)
