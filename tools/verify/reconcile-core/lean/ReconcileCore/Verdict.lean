-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: the proofs of what an engine finds when it claims its tenant again:
-- `verdict` says `Fresh`, `OtherStore`, `StoreBehind` or `Same` exactly as Spec.lean says
-- (`BehindIsExact`), a store that never went back is never found behind, and what an engine
-- records never goes down (`NoFalseAlarm`).
--
-- Why it is needed: an engine that took a store that went back for the same store would trust
-- layers the store lacks, and one that took a store that did not go back for one that did would
-- pull again for nothing.  `verdict` compares the id with `compare` (ReconcileCore/Compare.lean)
-- and the generations as numbers.
--
-- Read before this file: ReconcileCore/Spec.lean and ReconcileCore/Compare.lean.
--
-- Notation: as in Compare.lean; `cases x` takes the ways `x` can be apart.
import ReconcileCore.Compare
open Aeneas Aeneas.Std Result velarx_reconcile_core
namespace ReconcileCore

/-- `!=` on an `Order` answers whether the two are not the same. -/
@[step]
theorem order_ne (o : Order) :
    core.cmp.PartialEq.ne.trait_default Order.Insts.CoreCmpPartialEqOrder o Order.Equal ⦃ b =>
      b = true ↔ o ≠ Order.Equal ⦄ := by
  cases o <;>
    simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
      Order.Insts.CoreCmpPartialEqOrder.eq] <;>
    simp [Order.read_discriminant]

/-- **What `verdict` answers**, the four ways in one statement. -/
theorem verdict_cases (recorded : Option Recorded) (found : Slice Std.U8) (generation : Std.U64) :
    verdict recorded found generation ⦃ v =>
      (recorded = none ∧ v = Verdict.Fresh) ∨
      (∃ r, recorded = some r ∧ r.store.val ≠ found.val ∧ v = Verdict.OtherStore) ∨
      (∃ r, recorded = some r ∧ r.store.val = found.val ∧ generation.val < r.generation.val ∧
        v = Verdict.StoreBehind) ∨
      (∃ r, recorded = some r ∧ r.store.val = found.val ∧ r.generation.val ≤ generation.val ∧
        v = Verdict.Same) ⦄ := by
  unfold verdict
  cases recorded with
  | none => exact (WP.spec_ok _).mpr (Or.inl ⟨rfl, rfl⟩)
  | some r =>
    simp only
    step as ⟨ o, is_o ⟩
    step as ⟨ b, is_b ⟩
    have same_store : o = Order.Equal ↔ r.store.val = found.val := by
      have hs : (alloc.vec.Vec.deref r.store).val = r.store.val := by simp [alloc.vec.Vec.deref]
      rw [hs] at is_o
      exact is_o.2.1
    by_cases differs : b = true
    · simp only [differs, ite_true]
      refine (WP.spec_ok _).mpr (Or.inr (Or.inl ⟨r, rfl, ?_, rfl⟩))
      intro eq
      exact (is_b.mp differs) (same_store.mpr eq)
    · simp only [differs, ite_false, Bool.false_eq_true]
      have equal : o = Order.Equal := by
        by_contra no
        exact differs (is_b.mpr no)
      have eq := same_store.mp equal
      by_cases behind : generation < r.generation
      · simp only [behind, ite_true]
        refine (WP.spec_ok _).mpr (Or.inr (Or.inr (Or.inl ⟨r, rfl, eq, by scalar_tac, rfl⟩)))
      · simp only [behind, ite_false]
        exact (WP.spec_ok _).mpr (Or.inr (Or.inr (Or.inr ⟨r, rfl, eq, by scalar_tac, rfl⟩)))

/-- **`verdict` says what the engine found, exactly** (`BehindIsExact` of Spec.lean). -/
theorem behind_is_exact : BehindIsExact := by
  intro recorded found generation
  refine WP.spec_mono (verdict_cases recorded found generation) ?_
  intro v cases
  rcases cases with ⟨none, is_v⟩ | ⟨r, some, differs, is_v⟩ | ⟨r, some, eq, behind, is_v⟩ |
    ⟨r, some, eq, ahead, is_v⟩ <;> subst is_v
  · simp [none]
  · simp [some, differs]
  · simp [some, eq, behind]
  · simp [some, eq, ahead]

/-- **A store that never went back is never found behind, and what an engine records never goes
down** (`NoFalseAlarm` of Spec.lean). -/
theorem no_false_alarm : NoFalseAlarm := by
  refine ⟨?_, ?_⟩
  · intro recorded found generation never_back
    refine WP.spec_mono (verdict_cases recorded found generation) ?_
    intro v cases
    rcases cases with ⟨_, is_v⟩ | ⟨r, _, _, is_v⟩ | ⟨r, some, _, behind, is_v⟩ | ⟨r, _, _, _, is_v⟩ <;>
      subst is_v
    · simp
    · simp
    · have := never_back r some
      omega
    · simp
  · intro recorded returned
    unfold record
    by_cases bigger : returned > recorded
    · simp only [bigger, ite_true]
      refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, Or.inr rfl⟩
    · simp only [bigger, ite_false]
      refine (WP.spec_ok _).mpr ⟨by scalar_tac, by scalar_tac, Or.inl rfl⟩

end ReconcileCore
