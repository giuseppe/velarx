-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that cloning a key, and cloning a list of keys, answers what it is given.
--
-- Why it is needed: the code copies the keys it keeps (`Vec::clone`), and the claims are about
-- the keys, so each copy must be the key.  Aeneas models `clone` of a vector by cloning each
-- element; for a byte that is the byte, so a key is its copy, and a list of keys its copy.
--
-- Read before this file: ReconcileCore/Spec.lean.
--
-- Notation: `f x ⦃ r => P r ⦄` reads: the Rust function `f`, given `x`, returns and its answer `r`
-- satisfies `P r`.  `@[step]` makes a statement one that `step` uses when it meets the function.
import ReconcileCore.Spec
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- Cloning a list whose elements clone to themselves answers the list. -/
theorem clone_list_ok {α : Type _} (clone : α → Result α) (l : List α)
    (h : ∀ x ∈ l, clone x = ok x) : List.clone clone l = ok ⟨l, rfl⟩ := by
  simp only [List.clone]
  induction l with
  | nil => simp [List.mapM_with_length, pure]
  | cons a tl ih =>
    have rest := ih (fun x hx => h x (by simp [hx]))
    simp [List.mapM_with_length, pure, h a (by simp)]
    rw [rest]
    simp

/-- Cloning a list of elements that clone to themselves is the list, as `Vec::clone` has it. -/
theorem clone_vec_ok {α : Type _} (inst : core.clone.Clone α) (v : alloc.vec.Vec α)
    (h : ∀ x ∈ v.val, inst.clone x = ok x) : alloc.vec.CloneVec.clone inst v = ok v := by
  unfold alloc.vec.CloneVec.clone
  have list := clone_list_ok inst.clone v.slice.val h
  have slice : Slice.clone inst.clone v.slice = ok v.slice := by
    simp only [Slice.clone, list]
    simp
  rw [slice]
  simp

/-- A key cloned is the key. -/
@[step]
theorem clone_key (v : alloc.vec.Vec Std.U8) :
    alloc.vec.CloneVec.clone core.clone.CloneU8 v ⦃ r => r = v ⦄ := by
  rw [clone_vec_ok core.clone.CloneU8 v (fun x _ => rfl)]
  exact (WP.spec_ok _).mpr rfl

/-- A list of keys cloned is the list. -/
@[step]
theorem clone_keys (v : alloc.vec.Vec (alloc.vec.Vec Std.U8)) :
    alloc.vec.CloneVec.clone (core.clone.CloneallocvecVec core.clone.CloneU8) v ⦃ r => r = v ⦄ := by
  rw [clone_vec_ok (core.clone.CloneallocvecVec core.clone.CloneU8) v
    (fun x _ => clone_vec_ok core.clone.CloneU8 x (fun y _ => rfl))]
  exact (WP.spec_ok _).mpr rfl

end ReconcileCore
